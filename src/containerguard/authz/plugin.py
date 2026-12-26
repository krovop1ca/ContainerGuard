"""Enforce decisions on the requesting Engine. No outbound Docker calls."""
import hmac
import json
import os
import socket
import threading
import re
import secrets
import sys
import uuid

from containerguard.adapters.docker import features, operation, payload
from containerguard.adapters.launch import project
from containerguard.authz.server import serve
from containerguard.core.rules import evaluate
from containerguard.storage.journal import Journal
from containerguard.policies.profile import Profile


def full_id(ref):
    if not isinstance(ref, str) or not re.fullmatch("[a-f0-9]{64}", ref):
        raise ValueError("unconfirmed ID")
    return ref


class Plugin:
    def __init__(self, journal, profile=Profile(), exchanges=None):
        self.exchanges = exchanges
        self.controller = None
        self.pings = {}
        self.profile = profile
        self.journal = journal
        self.secret = secrets.token_bytes(32)

    def connected(self):
        token = secrets.token_hex(16)
        seen = self.pings[token] = threading.Event()
        try:
            with socket.socket(socket.AF_UNIX) as sock:
                sock.settimeout(2)
                sock.connect("/run/cg10-engine/docker.sock")
                sock.sendall(f"GET /_ping?cg={token} HTTP/1.1\r\nHost: docker\r\nConnection: close\r\n\r\n".encode())
                return b" 200 " in sock.recv(256) and seen.is_set()
        except OSError:
            return False
        finally:
            self.pings.pop(token, None)

    def correlation(self, event):
        # Ephemeral per-process key. Never persist payload, URI or client-supplied headers.
        data = [event["RequestMethod"], event.get("RequestUri", event.get("RequestURI")),
                event.get("RequestBody") or ""]
        return hmac.digest(self.secret, json.dumps(data).encode(), "sha256").hex()

    def after(self, event, op, ref, correlation):
        status = event.get("ResponseStatusCode")
        if type(status) is not int or not 100 <= status <= 599:
            status = None
        facts = None
        if op == "create" and status == 201:
            ref = full_id(payload(event, "ResponseBody")["Id"])
            facts = json.dumps(features(payload(event)))
        elif op != "create":
            ref = full_id(ref)
        if not self.journal.complete(correlation, status, ref, facts):
            print("unconfirmed response", file=sys.stderr, flush=True)

    def __call__(self, response, event):
        key = uuid.uuid4().hex
        op, ref, subject = "unknown", None, None
        profile = self.controller.profile if self.controller else self.profile
        version, mode = profile.version, profile.mode
        try:
            op, ref = operation(event)
            if op is None:
                uri = event.get("RequestUri", event.get("RequestURI", ""))
                if not response and uri.startswith("/_ping?cg="):
                    signal = self.pings.get(uri.split("=", 1)[1])
                    if signal:
                        signal.set()
                return {"Allow": True}
            if self.exchanges:
                subject, correlation, snapshot = self.exchanges.verify(event, None if response else key)
            else:
                correlation = self.correlation(event)
            if response:
                self.after(event, op, ref, correlation)
                return {"Allow": True}
            if op == "create":
                data = payload(event)
                facts = features(data)
            else:
                facts = json.loads(self.journal.lookup(full_id(ref)))
                if self.exchanges and (snapshot is None or snapshot != facts):
                    raise ValueError("unconfirmed current settings")
            results = profile.active(evaluate(facts, profile.allowed_uids))
            violations = [r for r in results if r.violated]
            action = profile.action(violations)
        except Exception as exc:
            print("incomplete", key, type(exc).__name__, file=sys.stderr, flush=True)
            if response:
                # The engine may have completed the operation. Do not mask its result.
                return {"Allow": True}
            action, ref, results = "error", None, ()
        preview = None
        if op == "create" and action == "deny":
            try:
                preview = project(data, profile.allowed_uids)
            except (TypeError, ValueError, KeyError, AttributeError, IndexError):
                # Optional presentation data must not change the decision.
                pass
        try:
            self.journal.record(key, op, version, mode, action,
                                "incomplete" if action == "error" else None, ref,
                                correlation if action in ("allow", "warn") else None, results, subject,
                                None if self.controller else profile.enabled, preview)
        except Exception as exc:
            print("journal failure", key, type(exc).__name__, file=sys.stderr, flush=True)
            action = "error"
        if action == "error":
            msg = f"ContainerGuard {key}: technical failure"
            return {"Allow": False, "Msg": msg, "Err": msg}
        if action == "deny":
            why = ", ".join(r.code + " " + r.reason for r in violations)
            return {"Allow": False, "Msg": f"ContainerGuard {key}: {why}"}
        return {"Allow": True}


if __name__ == "__main__":
    os.umask(0o077)
    from containerguard.authz.gateway import Exchanges, start

    journal = Journal(".state/guard.sqlite3")
    exchanges = Exchanges()
    from containerguard.policies.controller import Controller
    from containerguard.cli import control
    from containerguard.cli.roles import roles

    plugin = Plugin(journal, exchanges=exchanges)
    plugin.controller = Controller(".state/policy.yaml", journal, roles(".state/roles.json"))
    start(exchanges, journal, "/run/cg10-control/client.sock")
    from containerguard.monitoring.docker import Monitor
    plugin.monitor = Monitor(journal)
    plugin.monitor.start()
    control.start(control.Control(plugin.controller, plugin))
    serve("/run/cg10-plugin/cg10.sock", plugin)
