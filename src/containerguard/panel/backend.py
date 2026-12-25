"""Модель панели. Параметры браузера не задают команды ОС, адреса и пути."""
from pathlib import Path
import os
import re
import sqlite3
import subprocess
import threading
import time
from zoneinfo import ZoneInfo
from importlib.metadata import version

from containerguard.cli.main import request
from .events import read_events, RULES
from .supervisor import lifecycle


class Problem(Exception):
    def __init__(self, status, message):
        self.status, self.message = status, message


def timezone():
    try:
        zone = str(Path("/etc/localtime").resolve().relative_to("/usr/share/zoneinfo"))
        ZoneInfo(zone)
        return zone
    except (ValueError, KeyError, OSError):
        return "UTC"


def technical_logs(events):
    by_id = {e["id"]: e for e in events if e["out"] == "err"}
    if not by_id:
        return
    try:
        lines = subprocess.run(["/usr/bin/journalctl", "--no-pager", "-q", "-n", "200", "-o",
                                "cat", "-u", "cg10-plugin.service", "--grep=^incomplete "],
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=1).stdout
    except (OSError, subprocess.TimeoutExpired):
        return
    for line in lines.decode("utf8", "replace").splitlines():
        match = re.fullmatch(r"incomplete ([0-9a-f]{32}) (ValueError|KeyError|TypeError|"
                             r"JSONDecodeError|LookupError|OperationalError|PermissionError)", line)
        if match and match[1] in by_id:
            by_id[match[1]]["log"] = line


class Backend:
    def __init__(self, db=".state/guard.sqlite3", control=request, lifecycle=lifecycle):
        self.db = db
        self.control = control
        self.lifecycle = lifecycle
        self.lock = threading.Lock()
        self.timezone = timezone()

    def state(self, uid, role):
        if role not in ("admin", "reviewer", "operator"):
            raise PermissionError
        state = dict(role=role, timezone=self.timezone, release=version("containerguard"),
                     pid=None, started=None, mode=None, version=None, enabled=None,
                     authz=None, monitor=None, sqlite=None, docker=None, service="fault",
                     events=[], since=None, logs=[], gaps=[])
        try:
            result = self.lifecycle("status")
            state.update(service=result["service"], started=result.get("started"))
        except (OSError, ValueError, KeyError):
            pass
        try:
            if state["service"] not in ("stop", "off", "start"):
                status = self.control({"command": "status"})["data"]
                rules = self.control({"command": "rules"})["data"]
                if rules["version"] != status["version"]:
                    raise ValueError
                state.update(service="on", pid=status["pid"], authz=status["authz"],
                             monitor=status["monitor"], sqlite=status["sqlite"],
                             docker=status["authz"] or status["monitor"],
                             mode=rules["mode"], version=rules["version"],
                             enabled={r["id"]: r["enabled"] for r in rules["rules"]})
        except (OSError, KeyError, ValueError):
            state["service"] = "fault"
        try:
            state.update(read_events(self.db, uid, role))
            technical_logs(state["events"])
        except (OSError, sqlite3.Error, ValueError, TypeError):
            state["sqlite"] = False
        state["now"] = time.time_ns() // 1_000_000
        return state

    def action(self, uid, role, data):
        if role != "admin" or uid != os.getuid():
            raise Problem(403, "Действие доступно только администратору.")
        if not self.lock.acquire(False):
            raise Problem(409, "Предыдущая операция ещё выполняется.")
        try:
            action = data.get("action")
            if action == "set-rules":
                flags = data.get("enabled")
                if (data.keys() - {"action", "version", "enabled", "confirm"}
                        or not isinstance(data.get("version"), str)
                        or not isinstance(flags, dict) or flags.keys() != RULES.keys()
                        or any(type(v) is not bool for v in flags.values())
                        or type(data.get("confirm", False)) is not bool):
                    raise Problem(400, "Нужны версия и состояния всех восьми правил.")
                reply = self.control({"command": action, "version": data["version"],
                                      "enabled": flags, "confirm": data.get("confirm", False)})
                if not reply["ok"]:
                    status, msg = {
                        "forbidden": (403, "Недостаточно прав."),
                        "invalid": (400, "Проверьте набор правил."),
                        "confirmation": (400, "Подтвердите отключение."),
                        "conflict": (409, "Политика уже изменена. Откройте правила заново."),
                    }.get(reply.get("code"), (503, "Не удалось применить правила."))
                    raise Problem(status, msg)
            elif action in ("start", "stop", "restart"):
                if data.keys() - {"action", "confirm"} or (action != "start" and data.get("confirm") is not True):
                    raise Problem(400, "Необходимо подтверждение действия.")
                try:
                    self.lifecycle(action)
                except ValueError:
                    raise Problem(409, "Действие отклонено. Проверьте состояние службы, задачи Docker и политику.")
                if action != "stop":
                    for _ in range(15):
                        try:
                            status = self.control({"command": "status"})["data"]
                            if status["authz"] and status["monitor"] and status["sqlite"]:
                                break
                        except (KeyError, OSError, ValueError):
                            pass
                        time.sleep(.2)
                    else:
                        raise Problem(503, "Готовность службы не подтверждена. Обновите состояние.")
            else:
                raise Problem(400, "Неизвестная операция.")
        except (OSError, ValueError, KeyError):
            raise Problem(503, "Связь со службой потеряна. Проверьте её состояние.")
        finally:
            self.lock.release()
