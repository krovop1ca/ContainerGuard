"""Session-bound lease for the YandexGPT transport."""
from dataclasses import dataclass
import json
import os
import queue
import re
import secrets
import subprocess
import sys
import threading
import time

from containerguard.cli import model
from .ai_worker import MODEL
from .explanations import Problem


class Worker:
    def __init__(self):
        self.process = subprocess.Popen(
            [sys.executable, "-I", "-m", "containerguard.panel.ai_worker"],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        self.replies = queue.Queue()
        threading.Thread(target=self.read, daemon=True).start()

    def read(self):
        try:
            with self.process.stdout as output:
                for line in iter(lambda: output.readline(8192), b""):
                    self.replies.put(json.loads(line))
        except (OSError, ValueError):
            pass
        finally:
            self.replies.put("unavailable")

    def ask(self, data, timeout):
        try:
            self.process.stdin.write(json.dumps(data).encode() + b"\n")
            self.process.stdin.flush()
            return self.replies.get(timeout=timeout)
        except queue.Empty:
            return "timeout"
        except (OSError, ValueError):
            return "unavailable"

    def close(self):
        self.process.kill()
        self.process.stdin.close()
        self.process.wait()


@dataclass
class Lease:
    session: str
    worker: Worker
    expires: float
    scope: str
    ticket: str = ""
    checked: int = 0
    connected: bool = False


class Settings:
    def __init__(self, worker=Worker, clock=time.monotonic):
        self.worker, self.clock = worker, clock
        self.lock = threading.RLock()
        self.slot = threading.Lock()
        self.lease = None

    @staticmethod
    def owner(uid, role):
        return uid == os.getuid() and role == "admin"

    def clear(self, session=None):
        with self.lock:
            if self.lease and (session is None or self.lease.session == session):
                lease, self.lease = self.lease, None
                lease.worker.close()

    def current(self):
        if self.lease and self.clock() >= self.lease.expires:
            self.clear()
        return self.lease

    def state(self, session):
        with self.lock:
            lease = self.current()
            own = lease and lease.session == session and lease.connected
            return dict(available=True, connected=bool(own), model=MODEL,
                        checked_at=lease.checked if own else None)

    def scope(self, session):
        with self.lock:
            lease = self.current()
            if lease and lease.session == session and lease.connected:
                return lease.scope

    def handle(self, uid, role, session, data, deadline, active):
        if not self.owner(uid, role):
            raise Problem(403, "Настройки доступны владельцу панели.")
        if self.clock() >= deadline:
            raise Problem(401, "Сеанс завершён.")
        action = data.get("action")
        if action == "disconnect" and data.keys() == {"action"}:
            self.clear(session)
            return dict(ok=True, **self.state(session))
        if action == "connect" and data.keys() == {"action", "check_id"}:
            with self.lock:
                lease = self.current()
                if (not lease or not lease.ticket or lease.session != session
                        or lease.ticket != data["check_id"] or self.clock() >= deadline):
                    raise Problem(403, "Проверка истекла. Проверьте подключение заново.")
                lease.ticket = ""
                lease.expires = deadline
                lease.connected = True
                return dict(ok=True, **self.state(session))
        if action != "check" or data.keys() != {
            "action", "credential", "credential_kind", "service_account_id", "folder_id"
        }:
            raise Problem(400, "Проверьте параметры подключения.")
        credential, kind, account, folder = (data.pop(k) for k in (
            "credential", "credential_kind", "service_account_id", "folder_id"))
        if (not all(isinstance(v, str) for v in (credential, kind, account, folder))
                or not re.fullmatch(r"[a-z0-9-]{5,64}", account)
                or not re.fullmatch(r"[a-z0-9-]{5,64}", folder)):
            raise Problem(400, "Проверьте ID аккаунта, ID каталога и токен.")
        model.authorization(credential, kind)
        if not self.slot.acquire(False):
            raise Problem(409, "Предыдущая операция с моделью ещё выполняется.")
        lease = None
        keep = False
        try:
            with self.lock:
                old = self.current()
                if old and old.session != session:
                    raise Problem(409, "Помощник занят в другом сеансе владельца.")
                self.clear(session)
                lease = self.lease = Lease(session, self.worker(), min(deadline, self.clock() + 90),
                                           secrets.token_hex(16))
            status = lease.worker.ask(dict(folder=folder, credential=credential, kind=kind), 10)
            del credential
            if status != "available":
                code, message = {
                    "unauthenticated": (401, "Yandex Cloud отклонил токен."),
                    "no_list_access": (403, "Нет доступа к списку моделей. Право генерации не проверено."),
                    "missing_model": (422, "YandexGPT Pro 5.1 отсутствует в списке моделей."),
                    "limited": (429, "Yandex Cloud ограничил запрос списка моделей."),
                }.get(status, (503, "Не удалось получить список моделей Yandex Cloud."))
                raise Problem(code, message)
            if not active():
                raise Problem(403, "Сеанс завершён.")
            with self.lock:
                if self.current() is not lease:
                    raise Problem(403, "Проверка отменена или истекла.")
                lease.ticket = secrets.token_hex(16)
                lease.checked = time.time_ns() // 1_000_000
                keep = True
                return dict(ok=True, check_id=lease.ticket, status=status, model=MODEL,
                            checked_at=lease.checked)
        finally:
            with self.lock:
                if lease is not None and self.lease is lease and not keep:
                    self.clear(session)
            self.slot.release()

    def propose(self, session, scope, reserve):
        if not self.slot.acquire(False):
            return None, "busy"
        try:
            with self.lock:
                lease = self.current()
                if (not lease or lease.session != session or not lease.connected
                        or lease.scope != scope):
                    return None, "unavailable"
            receipt = reserve()
            if receipt is None:
                return None, "unavailable"
            with self.lock:
                if self.current() is not lease:
                    return receipt, "unavailable"
            answer = lease.worker.ask(receipt["card"], 22)
            with self.lock:
                outcome = model.verify_explanation(receipt["card"], answer)
                if self.lease is lease and outcome != "verified" and outcome not in model.CONTENT_ERRORS:
                    self.clear(session)
            return receipt, answer
        finally:
            self.slot.release()
