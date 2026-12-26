"""Local command channel. Authenticate on the server before resolving any ID."""
import json
import os
import re
import socket
import socketserver
import sqlite3
import struct
import threading

from containerguard.storage import snapshots
from containerguard.policies.publication import ConfirmationRequired, VersionConflict
from .explain import advice
from .assistant import Assistant
from .panel_assistant import PanelAssistant

from containerguard.authz.server import decode

ADDRESS = "/run/cg10-control/guard.sock"
COMMANDS = ("status", "rules", "reload", "logs", "violations", "stats", "inspect", "explain")


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        uid = struct.unpack("3i", self.connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
        self.connection.settimeout(4)
        try:
            request = decode(self.rfile.readline(4096))
            data = self.server.control.execute(uid, request)
            reply = {"ok": True, "data": data}
        except PermissionError:
            reply = {"ok": False, "code": "forbidden", "error": "Доступ запрещён"}
        except VersionConflict:
            reply = {"ok": False, "code": "conflict", "error": "Версия политики изменилась. Обновите правила."}
        except ConfirmationRequired:
            reply = {"ok": False, "code": "confirmation", "error": "Подтвердите отключение правил"}
        except ValueError:
            reply = {"ok": False, "code": "invalid", "error": "Некорректные параметры, ID или файл политики YAML"}
        except Exception:
            reply = {"ok": False, "code": "unavailable", "error": "Команда недоступна"}
        self.wfile.write(json.dumps(reply, ensure_ascii=False).encode() + b"\n")


class Local(socketserver.ThreadingUnixStreamServer):
    daemon_threads = True

    def handle_error(self, *_):
        pass


def start(control, path=ADDRESS):
    server = Local(path, Handler)
    server.control = control
    os.chmod(path, 0o600)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


class Control:
    def __init__(self, controller, plugin):
        self.ctl = controller
        self.journal = controller.journal
        self.plugin = plugin
        snapshots.setup(self.journal)
        self.assistant = Assistant(self.journal)
        self.panel_assistant = PanelAssistant(self.journal)

    def execute(self, uid, request):
        cmd = request["command"]
        role = self.ctl.roles.get(uid)
        if cmd == "panel-explain":
            return self.panel_assistant.serve(uid, self.ctl.roles, request)
        if cmd == "explain":
            return self.assistant.handle(uid, role, request)
        if role not in ("admin", "operator", "reviewer"):
            self.ctl.record(uid, "cli", "denied")
            raise PermissionError
        if cmd == "snapshot":
            if role != "admin":
                self.ctl.record(uid, "snapshot", "denied")
                raise PermissionError
            source = request["source"]
            if source not in ("podman", "containerd"):
                raise ValueError
            return snapshots.save(self.journal, self.ctl.profile, source, request["id"],
                                  None if request.get("unavailable") else request["facts"])
        if cmd == "set-rules":
            return describe(self.ctl.set_rules(uid, request))
        if cmd not in COMMANDS:
            raise ValueError
        if cmd == "reload":
            return self.ctl.reload(uid, confirm=request.get("confirm", False))
        profile = self.ctl.profile
        if cmd == "status":
            try:
                with self.journal.transaction() as con:
                    ready = con.execute("PRAGMA quick_check(1)").fetchone()[0] == "ok"
                    con.execute("UPDATE checks SET action=action WHERE 0")
                    con.rollback()
                    adapters = snapshots.health(self.journal)
            except sqlite3.Error:
                ready = False
                adapters = {s: {"mode": "audit", "last": "journal unavailable"}
                            for s in ("podman", "containerd")}
            return {"pid": os.getpid(), "version": profile.version, "docker": profile.mode,
                    "sqlite": ready, "authz": self.plugin.connected(),
                    "monitor": self.plugin.monitor.connected,
                    **adapters}
        if cmd == "rules":
            return describe(profile)
        scope = {"subject": uid if role == "operator" else None}
        if "op" in request:
            if request["op"] not in ("create", "start", "restart", "snapshot"):
                raise ValueError
            scope["op"] = request["op"]
        for field in ("since", "until"):
            if field in request:
                if type(request[field]) is not int or not 0 <= request[field] < 2**63:
                    raise ValueError
                scope[field] = request[field]
        if cmd == "stats":
            return self.journal.stats(**scope)
        key = request.get("id")
        if cmd == "inspect":
            if not key or not re.fullmatch("[a-f0-9]{64}", key):
                raise ValueError
            source = request.get("source", "docker")
            if source != "docker":
                if source not in ("podman", "containerd") or role == "operator":
                    raise PermissionError
                return snapshots.inspect(self.journal, source, key)
            from containerguard.core.rules import FIELDS, audit_snapshot
            state = self.journal.inspect(key, **scope)
            facts = state["snapshot"] or {}
            gaps = {f: state["gap"] or "Нет признака " + f for f in FIELDS if f not in facts}
            if facts.get("uid") is None:
                gaps["uid"] = "Исходный числовой UID не подтверждён"
            result = profile.active(audit_snapshot(facts, gaps, profile.allowed_uids))
            state["snapshot_version"] = profile.version
            state["enabled"] = profile.enabled
            state["snapshot_rules"] = [
                {"code": r.code, "violated": r.violated, "reason": r.reason if r.violated is not False else ""}
                for r in result]
            return state
        if key and not re.fullmatch("[a-f0-9]{32}", key):
            raise ValueError
        if cmd in ("logs", "violations"):
            rows = self.journal.list_checks(**scope, key=key, violations=cmd == "violations")
            for row in rows:
                for rule in row["rules"]:
                    if rule["violated"]:
                        rule["advice"] = advice(rule["code"])
            return rows
        raise ValueError


def describe(profile):
    from containerguard.core.rules import FIELDS, evaluate
    rules = [{"id": item.code, "field": item.field, "condition": item.reason,
              "enabled": item.code not in profile.disabled}
             for item in evaluate(dict.fromkeys(FIELDS, False))]
    return {"version": profile.version, "mode": profile.mode,
            "allowed_uids": profile.allowed_uids, "rules": rules}
