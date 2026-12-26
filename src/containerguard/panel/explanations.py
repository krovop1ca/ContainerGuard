"""Разбор одного решения. Подтверждение связано с HTTP-сессией и вариантом правки."""
import os
import re
import secrets
import threading
import time


class Problem(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


class Explanations:
    def __init__(self, control):
        self.control = control
        self.lock = threading.Lock()
        self.pending = {}

    def handle(self, uid, role, session, data, settings=None):
        if not session or role not in ("admin", "operator", "reviewer"):
            raise Problem(403, "Доступ запрещён.")
        proposal = data.get("stage") == "proposal"
        allowed = {"stage", "id", "retention"}
        if proposal:
            allowed.add("confirmation_id")
        if (data.keys() - allowed or data.get("stage") not in ("local", "proposal")
                or not isinstance(data.get("id"), str) or not re.fullmatch("[a-f0-9]{32}", data["id"])
                or ("retention" in data and data["retention"] not in ("temporary", "persistent"))):
            raise Problem(400, "Проверьте параметры разбора.")
        owner = uid == os.getuid() and role == "admin"
        identity = (session, uid, data["id"], data.get("retention"))
        if proposal:
            ticket = data.get("confirmation_id")
            if not isinstance(ticket, str) or not re.fullmatch("[a-f0-9]{32}", ticket):
                raise Problem(400, "Требуется подтверждение.")
            with self.lock:
                expires, scope, lease = self.pending.get(ticket, (0, None, None))
                if owner and scope is not None and scope[:2] == identity[:2]:
                    self.pending.pop(ticket)
            if not owner or scope != identity or time.monotonic() >= expires:
                raise Problem(403, "Откройте разбор заново для подтверждения.")
        # Доверенный UID берётся лишь из сессии, cookie и подтверждение не покидают панель.
        params = {k: data[k] for k in ("stage", "id", "retention") if k in data}
        request = dict(params, viewer=uid, command="panel-explain")
        if proposal and lease:
            return self.propose(request, settings, session, lease)
        lease = settings.scope(session) if settings and owner else None
        if not proposal and lease:
            request["stage"] = "candidate"
        result = self.result(self.control(request))
        if result is None:
            raise Problem(404, "Событие недоступно.")
        if not proposal and not result.get("provider") and "saved_yandex" not in result:
            result.setdefault("unavailable_reason", "owner" if not owner else
                              "direct" if settings is None else "disconnected")
        if owner and not proposal and result.get("provider") in ("simulation", "live"):
            ticket = secrets.token_hex(16)
            with self.lock:
                now = time.monotonic()
                self.pending = {k: v for k, v in self.pending.items()
                                if v[0] > now and v[1][0] != session}
                if len(self.pending) >= 128:
                    self.pending.pop(next(iter(self.pending)))
                self.pending[ticket] = (now + 90, identity, lease)
            result["confirmation_id"] = ticket
        return result

    def propose(self, request, settings, session, lease):
        if settings is None:
            raise Problem(403, "Для модели требуется локальный доступ.")
        receipt, answer = settings.propose(session, lease, lambda: self.result(
            self.control(dict(request, stage="reserve"))))
        if receipt is None:
            local = self.result(self.control(dict(request, stage="candidate")))
            if local is None:
                raise Problem(404, "Событие недоступно.")
            local.pop("provider", None)
            if "saved_yandex" in local:
                return local
            return dict(local, model=answer)
        return self.result(self.control(dict(request, stage="settle", receipt=receipt["receipt"],
                                             answer=answer)))

    @staticmethod
    def result(reply):
        if not reply.get("ok"):
            if reply.get("code") == "forbidden":
                raise Problem(403, "Разбор недоступен для этой учётной записи.")
            raise Problem(503, "Служба разбора недоступна.")
        return reply["data"]
