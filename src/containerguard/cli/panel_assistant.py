"""Внутренний вызов панели. Сеанс не наследует права владельца сокета."""
import json
import os
import re
import threading
import time

from . import model
from .assistant import Assistant
from .proposal import exchange
from containerguard.adapters.launch import render
from containerguard.adapters.model_command import checked_command, request_fields, reviewable_command


def capability_flags(shape):
    if not shape:
        return None
    drop, add = shape.get("drop"), shape.get("add")
    if type(drop) is bool and type(add) is bool and (not drop or add):
        return dict(drop_all=drop, add=add)
    return None


def describe_launch(issues, shape, retention):
    """Use recorded parameters to describe only the changes relevant to this denial."""
    flags = capability_flags(shape)
    network = "bridge" if shape["ports"] else "none"
    changes = {
        "R01": ("Запрошен режим --privileged.", "Уберите --privileged."),
        "R02": ("Запрошена сеть хоста через --network host.", f"Замените её на --network {network}."),
        "R03": ("Запрошено пространство процессов хоста через --pid host.", "Уберите --pid host."),
        "R05": ("Значение --user не соответствует разрешённым UID." if shape["given"] else
                "В запросе не указан --user.", f"Укажите --user {shape['user']}."),
        "R06": ("Не включён запрет повышения привилегий.",
                "Укажите --security-opt no-new-privileges=true."),
        "R08": ("Указано --security-opt seccomp=unconfined.",
                "Уберите эту опцию, чтобы использовать штатный профиль seccomp."),
    }
    if flags:
        changes["R07"] = model.capability_change(flags)
    if retention:
        storage = "tmpfs" if retention == "temporary" else "именованный том"
        changes["R04"] = ("Каталог хоста подключён напрямую.", f"Замените bind на {storage}.")
    for item in issues:
        if item["code"] in changes:
            item["reason"], item["advice"] = changes[item["code"]]


def simulate(payload):
    card = json.loads(payload)
    volume = "tmpfs" if card["retention"] == "temporary" else "named_volume"
    return dict(engine=card["engine"], mode=card["mode"],
                fix={code: model.FIX.get(code, volume) for code in card["codes"]})


class PanelAssistant(Assistant):
    def __init__(self, journal, mode=None):
        super().__init__(journal)
        self.mode = os.getenv("CG10_PANEL_AI", "off") if mode is None else mode
        self.approved = os.getenv("CG10_PANEL_EXAMPLE")
        self.slot = threading.Lock()

    def eligible(self, row, answer, status):
        if (status != "ready" or row["source"] != "docker" or row["action"] != "deny"
                or row["effective"] != "enforce" or answer["gaps"]):
            return False
        if self.mode == "simulation":
            return True
        return (self.mode == "live" and self.approved == row["id"] and row["op"] == "create"
                and [item["code"] for item in answer["issues"]] == ["R04"])

    def serve(self, peer, roles, req):
        result = self._serve(peer, roles, req)
        if (result and req.get("viewer") == os.getuid() and result.get("action") == "deny"
                and result.get("engine") == "docker" and result.get("issues")):
            shape = self.db.launch_preview(req["id"])
            if shape:
                retention = (result.get("saved_yandex", {}).get("retention")
                             or result.get("retention", req.get("retention")))
                describe_launch(result["issues"], shape, result.get("retention", req.get("retention")))
                result["original_preview"] = render(shape, None, corrected=False)
                if not result.get("needs_retention"):
                    result["launch_preview"] = render(shape, retention, corrected=True)
                self.attach_command(result, shape, retention)
            if not result.get("saved_yandex") and req["stage"] in ("candidate", "local"):
                with self.db.transaction() as con:
                    prior = con.execute(
                        "SELECT id, outcome FROM explanations WHERE check_id=? AND outcome GLOB 'yandex_*' "
                        "ORDER BY id DESC LIMIT 1", (req["id"],)).fetchone()
                if prior and prior[1][7:] in model.CONTENT_ERRORS:
                    result["previous_failure"] = dict(request_id=prior[0], reason=prior[1][7:])
                    result["unavailable_reason"] = "attempted"
                    result.pop("provider", None)
        return result

    def attach_command(self, result, shape, retention):
        """Only the owner can see the command. Do not relabel old local drafts."""
        fields = request_fields(shape)
        saved = result.get("saved_yandex")
        if not saved:
            if result.get("provider") == "live" and fields:
                result["model_input"] = fields["command"]
            return
        with self.db.transaction() as con:
            row = con.execute("SELECT model_command, command_review, model_text FROM verified_explanation_answers "
                              "WHERE explanation_id=?", (saved["request_id"],)).fetchone()
        if not row or row[0] is None:
            return
        if fields:
            result["model_input"] = fields["command"]
        card = dict(fields, retention=retention, codes=list(saved["selected"]))
        if not saved.get("text") and row[2]:
            text = model.display_text(card, json.loads(row[2]))
            if text:
                saved["text"] = text
                result["text_review"] = True
        command = checked_command(card, row[0])
        if command:
            result["launch_preview"] = command
            result["command_source"] = "yandex"
        elif review := reviewable_command(card, row[1]):
            result["command_review"] = review
            result["command_source"] = "yandex_review"
            result.pop("launch_preview", None)
        else:
            result["command_source"] = "local_fallback"

    def _serve(self, peer, roles, req):
        viewer = req.get("viewer")
        owner = os.getuid()
        if peer != owner or roles.get(peer) != "admin" or type(viewer) is not int:
            self.record(peer, None, {"source": "local"}, "denied")
            raise PermissionError
        role = roles.get(viewer)
        key = req.get("id")
        retention = req.get("retention")
        stage = req.get("stage")
        received_at = time.time_ns() if stage == "settle" else None
        managed = stage in ("candidate", "reserve", "settle")
        allowed = {"command", "viewer", "id", "stage", "retention"}
        if stage == "settle":
            allowed.update(("receipt", "answer"))
        if (role not in ("operator", "reviewer", "admin")
                or req.keys() - allowed
                or stage not in ("local", "proposal", "candidate", "reserve", "settle")
                or not isinstance(key, str) or not re.fullmatch("[a-f0-9]{32}", key)
                or ("retention" in req and retention not in ("temporary", "persistent"))
                or ((managed or stage == "proposal") and viewer != owner)):
            self.record(viewer, None, {"source": "local"}, "denied")
            raise PermissionError
        rows = self.db.list_checks(subject=viewer if role == "operator" else None, key=key)
        if not rows:
            self.record(viewer, None, {"source": "local"}, "denied" if role == "operator"
                        else "unavailable_id")
            return None
        row, = rows
        if row["error"] or row["action"] == "error":
            row = dict(row, rules=[], error="incomplete")
        saved = self.saved_yandex(key) if stage in ("local", "candidate", "proposal") else None
        if saved and stage == "proposal":
            self.record(viewer, key, {"source": "local"}, "denied")
            raise PermissionError
        if saved and retention is None:
            retention = saved.get("retention")
        answer, status = self.describe(row, retention)
        answer["gaps"] = list(answer["gaps"])
        answer["needs_retention"] = status == "clarify"
        outcome = "clarify" if answer["needs_retention"] else "local"
        if saved:
            answer.update(saved_yandex=saved, retention=retention)
            return self.record(viewer, key, answer, outcome)
        if managed:
            return self.managed(viewer, key, row, answer, retention, status, req, received_at)
        eligible = viewer == owner and self.eligible(row, answer, status)
        if stage == "local":
            if eligible:
                answer["provider"] = self.mode
        elif not eligible:
            self.record(viewer, key, answer, "denied")
            raise PermissionError
        elif not self.slot.acquire(False):
            answer["model"] = outcome = "busy"
        else:
            try:
                if self.mode == "simulation":
                    outcome = self.choose(answer, retention, simulate, "simulation")
                elif self.approved == key:
                    self.approved = None
                    outcome = self.choose(answer, retention, lambda payload: exchange(key, payload), "yandex")
                else:
                    answer["model"] = outcome = "unavailable"
            finally:
                self.slot.release()
        return self.record(viewer, key, answer, outcome, retention=retention)

    def managed(self, viewer, key, row, answer, retention, status, req, received_at):
        stage = req["stage"]
        card = dict(engine=row["source"], mode=row["effective"], gaps=answer["gaps"],
                    codes=[item["code"] for item in answer["issues"]], retention=retention)
        shape = self.db.launch_preview(key)
        card.update(request_fields(shape))
        if "R07" in card["codes"]:
            flags = capability_flags(shape)
            if flags:
                card["capabilities"] = flags
        allowed = (status == "ready" and row["action"] == "deny" and row["op"] == "create"
                   and row["scope"] == "cg10" and model.valid_card(card))
        if stage == "candidate":
            if allowed:
                with self.db.transaction() as con:
                    allowed = not self.attempted(con, key)
                if not allowed:
                    answer["unavailable_reason"] = "attempted"
            else:
                answer["unavailable_reason"] = "retention" if status == "clarify" else "unsupported"
            if allowed:
                answer["provider"] = "live"
            return self.record(viewer, key, answer, "clarify" if status == "clarify" else "local")
        if not allowed:
            raise PermissionError
        pending = "yandex_pending_" + (retention or "none")
        with self.db.transaction() as con:
            con.execute("BEGIN IMMEDIATE")
            if stage == "reserve":
                if self.attempted(con, key):
                    return None
                cursor = con.execute(
                    "INSERT INTO explanations(ts,uid,check_id,source,outcome) VALUES(?,?,?,?,?)",
                    (time.time_ns(), viewer, key, "local", pending))
                return {"receipt": cursor.lastrowid, "card": card}
            receipt = req.get("receipt")
            if type(receipt) is not int or not 1 <= receipt < 2**63:
                raise ValueError
            selected = {}
            outcome = model.verify_explanation(card, req.get("answer"), selected=selected)
            reported = outcome if outcome == "verified" else "yandex_" + outcome
            if outcome == "verified":
                answer.update(source="yandex", selected=selected)
            cursor = con.execute(
                "UPDATE explanations SET source=?,outcome=? WHERE id=? AND uid=? AND check_id=? AND outcome=?",
                (answer["source"], reported, receipt, viewer, key, pending))
            if cursor.rowcount != 1:
                raise PermissionError
            if outcome == "verified":
                text = model.display_text(card, req["answer"].get("text"))
                answer["saved_yandex"] = self.store_verified(con, receipt, received_at,
                                                              retention, selected, text)
                if "command" in card:
                    command = checked_command(card, req["answer"].get("command"))
                    review = None if command else reviewable_command(card, req["answer"].get("command"))
                    # NULL identifies older explanations. An empty value records a failed command check.
                    con.execute("UPDATE verified_explanation_answers SET model_command=?, command_review=? "
                                "WHERE explanation_id=?", (command or "", review, receipt))
        return dict(answer, model=outcome, request_id=receipt)

    @staticmethod
    def attempted(con, key):
        return con.execute(
            "SELECT 1 FROM explanations WHERE check_id=? AND (source='yandex' OR outcome GLOB 'yandex_*') LIMIT 1",
            (key,)).fetchone() is not None
