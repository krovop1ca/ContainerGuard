"""Audit one request without persisting user text or inaccessible identifiers."""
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

    def record(self, uid, key, result, outcome):
        with self.db.transaction() as con:
            row = con.execute("INSERT INTO explanations(ts,uid,check_id,source,outcome) VALUES(?,?,?,?,?)",
                              (time.time_ns(), uid, key, result["source"], outcome))
            if outcome not in ("denied", "unavailable_id"):
                result["request_id"] = row.lastrowid
        return result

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
        answer = explain(row, retention)
        answer["gaps"] = {r["code"]: r["gap"] for r in row["rules"] if r["gap"]}
        if row["source"] == "containerd":
            answer["client"] = "nerdctl"
        for item in answer["issues"]:
            item["risk"] = RISK[item["code"]]
        codes = [item["code"] for item in answer["issues"]]
        if not codes:
            return self.record(uid, key, answer, "local")
        if "R04" in codes and not retention:
            answer["note"] = "Нужны ли данные после удаления контейнера?"
            return self.record(uid, key, answer, "clarify")
        answer["verify"] = ("На тестовой копии повторите запуск с тем же образом. "
                            "Проверьте UID, запись и чтение файла и код завершения.")
        if retention == "persistent" and "R04" in codes:
            answer["verify"] += " Пересоздайте контейнер с тем же томом и прочитайте прежний файл."
        if row["source"] != "docker":
            answer["verify"] += " Повторите inspect и сопоставьте доступные признаки."
        provider = model.yandex(req["model_uri"], req["credential"]) if remote else self.provider
        outcome = "local"
        if provider:
            card = dict(engine=row["source"], mode=row["effective"], codes=codes,
                        gaps=list(answer["gaps"]), retention=retention)
            selected = {}
            outcome = model.select(card, provider, self.limit, selected=selected)
            answer["model"] = outcome
            if outcome == "verified":
                answer["selected"] = selected
                answer["source"] = "yandex" if remote else "simulation"
        return self.record(uid, key, answer, outcome)
