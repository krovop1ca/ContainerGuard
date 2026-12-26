"""Audit one request without persisting user text or inaccessible identifiers."""
import json
import re
import time

from . import model
from .explain import explain

RISK = {
    "R01": "Расширенные привилегии ослабляют изоляцию от узла.",
    "R02": "Контейнер разделяет сеть узла.",
    "R03": "Контейнер видит процессы узла.",
    "R04": "Прямой доступ к каталогу узла создаёт риск чтения или изменения его файлов.",
    "R05": "Без разрешённого UID нельзя подтвердить ограничение прав процесса.",
    "R06": "Запуск программы может повысить привилегии процесса.",
    "R07": "У процесса могут остаться избыточные права.",
    "R08": "Отсутствует штатная фильтрация системных вызовов.",
}


class Assistant:
    def __init__(self, journal, provider=None, limit=model.LIMIT):
        self.db = journal
        self.provider = provider
        self.limit = limit

    def record(self, uid, key, result, outcome, *, retention=None):
        now = time.time_ns()
        with self.db.transaction() as con:
            row = con.execute("INSERT INTO explanations(ts,uid,check_id,source,outcome) VALUES(?,?,?,?,?)",
                              (now, uid, key, result["source"], outcome))
            if outcome not in ("denied", "unavailable_id"):
                result["request_id"] = row.lastrowid
            if outcome == "verified" and result["source"] == "yandex":
                result["saved_yandex"] = self.store_verified(con, row.lastrowid, now,
                                                              retention, result["selected"])
        return result

    @staticmethod
    def stored_result(request_id, ts, retention=None, selected=None, text=None):
        result = dict(source="yandex", request_id=request_id, timestamp=ts // 1_000_000)
        if selected is not None:
            result.update(retention=retention, selected=selected)
            if text is not None and model.valid_text(text, selected, retention):
                result["text"] = text
        return result

    def store_verified(self, con, request_id, ts, retention, selected, text=None):
        con.execute("""INSERT INTO verified_explanation_answers
            (explanation_id, verified_at, retention, selected, model_text) VALUES (?,?,?,?,?)""",
            (request_id, ts, retention, json.dumps(selected, separators=(",", ":")),
             json.dumps(text, ensure_ascii=False) if text is not None else None))
        return self.stored_result(request_id, ts, retention, selected, text)

    def saved_yandex(self, key):
        with self.db.transaction() as con:
            row = con.execute("""
                SELECT e.id, COALESCE(a.verified_at, e.ts), a.retention, a.selected, a.model_text
                FROM explanations e LEFT JOIN verified_explanation_answers a ON a.explanation_id=e.id
                WHERE e.check_id=? AND e.source='yandex' AND e.outcome='verified'
                ORDER BY e.id DESC LIMIT 1
            """, (key,)).fetchone()
        if row is not None:
            request_id, ts, retention, selected, text = row
            return self.stored_result(request_id, ts, retention,
                                      json.loads(selected) if selected is not None else None,
                                      json.loads(text) if text is not None else None)

    def handle(self, uid, role, req):
        def denied():
            self.record(uid, None, {"source": "local"}, "denied")
            raise PermissionError

        allowed = {"command","id","retention","days","model_uri","credential"}
        remote = bool({"model_uri","credential"}.intersection(req))
        if role not in ("admin","operator","reviewer") or set(req) - allowed:
            return denied()
        if remote and (role != "admin" or "credential" not in req or "model_uri" not in req):
            return denied()
        key, retention = req.get("id"), req.get("retention")
        if retention not in (None, "temporary", "persistent"):
            return denied()
        scope = {"subject": uid if role == "operator" else None}
        if "days" in req:
            days = req["days"]
            if key or remote or type(days) is not int or not 1 <= days <= 365:
                raise ValueError
            now = time.time_ns()
            scope.update(since=now - days * 86400 * 10**9, until=now)
            counts = self.db.stats(**scope)["hits"]
            return self.record(uid, None, {"source":"local", "days":days,
                               "since":scope["since"], "until":now,
                               "hits":sorted(counts.items(), key=lambda item: -item[1])}, "aggregate")
        if not key:
            return self.record(uid, None, {"source":"local", "note":
                "Уточните ID решения или время события."}, "clarify")
        if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{32}", key):
            self.record(uid, None, {"source":"local"}, "invalid")
            raise ValueError
        rows = self.db.list_checks(**scope, key=key)
        if not rows:
            return self.record(uid, None, {"source":"local", "note":
                "Уточните ID доступного решения."}, "denied" if role == "operator" else "unavailable_id")
        row, = rows
        answer, outcome = self.describe(row, retention)
        if outcome != "ready":
            return self.record(uid, key, answer, outcome)
        provider = model.yandex(req["model_uri"], req["credential"]) if remote else self.provider
        if not provider:
            return self.record(uid, key, answer, "local")
        outcome = self.choose(answer, retention, provider, "yandex" if remote else "simulation")
        return self.record(uid, key, answer, outcome, retention=retention)

    @staticmethod
    def describe(row, retention):
        answer = explain(row, retention)
        answer["gaps"] = {r["code"]: r["gap"] for r in row["rules"] if r["gap"]}
        if row["source"] == "containerd":
            answer["client"] = "nerdctl"
        for item in answer["issues"]:
            item["risk"] = RISK[item["code"]]
        codes = [item["code"] for item in answer["issues"]]
        if not codes:
            return answer, "local"
        if "R04" in codes and not retention:
            answer["note"] = "Нужны ли данные после удаления контейнера?"
            return answer, "clarify"
        answer["verify"] = ("На тестовой копии повторите запуск с тем же образом. "
                            "Проверьте UID, запись и чтение файла и код завершения.")
        if retention == "persistent" and "R04" in codes:
            answer["verify"] += " Пересоздайте контейнер с тем же томом и прочитайте прежний файл."
        if row["source"] != "docker":
            answer["verify"] += " Повторите inspect и сопоставьте доступные признаки."
        return answer, "ready"

    def choose(self, answer, retention, provider, source):
        card = dict(engine=answer["engine"], mode=answer["mode"],
                    codes=[item["code"] for item in answer["issues"]],
                    gaps=list(answer["gaps"]), retention=retention)
        selected = {}
        outcome = model.select(card, provider, self.limit, selected=selected)
        answer["model"] = outcome
        if outcome == "verified":
            answer["selected"] = selected
            answer["source"] = source
        return outcome
