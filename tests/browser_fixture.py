"""Контур Playwright. Только временные файлы, локальный HTTP и отдельный guard.sock.

Запускать в окружении установленного пакета. Обвязка читает единственную строку
stdout в память, передаёт её в CG10_TEST_CODES и закрывает stdin после проверки.
Коды одноразовые. Не перенаправлять вывод в файл или терминал.
"""
import base64
from contextlib import redirect_stderr
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
from unittest.mock import patch
import uuid

from containerguard.authz.plugin import Plugin
from containerguard.cli.control import Control, start
from containerguard.cli.main import request
from containerguard.panel.auth import Sessions
from containerguard.panel.backend import Backend
from containerguard.panel.main import make_server
from containerguard.policies.controller import Controller
from containerguard.storage.journal import Journal

SEC = 10**9
UID = os.getuid()
REVIEWER = UID + 1


class Lab:
    """Диспетчер в памяти. Зависимости от сокетов Docker и systemd нет."""

    def __init__(self, base):
        self.started = (time.time_ns() - 7200 * SEC) // 10**6
        self.restarts = 0
        self.sock = str(base / "control.sock")
        self.policy = base / "policy.yaml"
        self.policy.write_bytes((Path(__file__).resolve().parents[1] / "configs/policy.yaml").read_bytes())
        self.db = Journal(base / "test.sqlite3")
        self.plugin = Plugin(self.db)
        self.plugin.monitor = SimpleNamespace(connected=True)
        self.plugin.connected = lambda: True
        self.reload()
        self.api = Control(self.plugin.controller, self.plugin)
        self.seed()

    def reload(self):
        self.plugin.controller = Controller(self.policy, self.db, {UID: "admin", REVIEWER: "reviewer"})

    def control(self, cmd):
        if self.started is None:
            raise OSError
        return request(cmd, self.sock)

    def lifecycle(self, action):
        if action == "status":
            return {"service": "off" if self.started is None else "on", "started": self.started}
        if action not in ("start", "stop", "restart") or (action == "start") != (self.started is None):
            raise ValueError
        if action == "restart":
            self.restarts += 1
            if self.restarts == 2:
                raise TimeoutError
        time.sleep(0.35)
        if action == "stop":
            self.started = None
        else:
            self.reload()
            self.api.ctl = self.plugin.controller
            self.started = time.time_ns() // 10**6
        return self.lifecycle("status")

    def seed(self):
        # Отдельные времена попыток и готовые к сверке показатели за 5 минут.
        now = time.time_ns()
        profile = self.api.ctl.profile
        for _ in range(5):
            self.api.ctl.reload(UID)
        with self.db.transaction() as con:
            con.execute("UPDATE admin_events SET ts=? WHERE operation='startup'", (now-7200*SEC,))
            con.execute("CREATE TABLE stream_gaps(id INTEGER PRIMARY KEY, since INTEGER, resumed INTEGER)")
            con.execute("INSERT INTO stream_gaps(since,resumed) VALUES (?,?)", (now-660*SEC, now-540*SEC))
            con.executemany("""INSERT INTO checks(id,ts,source,op,version,mode,effective,action,subject)
                VALUES(?,?,'docker','create',?,'enforce','enforce','allow',?)""",
                [(uuid.uuid4().hex, now-(1500+i)*SEC, profile.version, UID) for i in range(100)])

        def verify(seconds_ago, host, user="10001", response=None):
            def encode(data):
                return base64.b64encode(json.dumps(data).encode()).decode()

            payload = dict(User=user, HostConfig={"CapDrop": ["ALL"],
                           "SecurityOpt": ["no-new-privileges"], **host})
            req = dict(RequestMethod="POST", RequestUri="/containers/create", RequestBody=encode(payload))
            ts = now - seconds_ago*SEC
            with patch("time.time_ns", return_value=ts):
                self.plugin(False, req)
                if response:
                    self.plugin(True, dict(req, ResponseStatusCode=response, ResponseBody=encode({"Id": "a"*64})))
            if response == 201:
                with self.db.transaction() as con:
                    con.executemany("INSERT INTO runtime_events VALUES('docker','cg10',?,?,?,?)", [
                        ("a"*64, ts+SEC, "start", None), ("a"*64, ts+2*SEC, "die", 0)])

        verify(420, {"Privileged": True})
        verify(90, {"Binds": ["/tmp/probe:/work"]})
        verify(75, {}, response=201)
        verify(60, {}, response=409)
        with redirect_stderr(io.StringIO()) as log:
            verify(45, {"Mounts": "invalid"})
        self.log = log.getvalue().encode()
        with patch("time.time_ns", return_value=now-30*SEC):
            self.api.execute(UID, dict(command="snapshot", source="podman", id="b"*64, facts={"uid": 10001}))
        verify(15, {"Binds": ["/tmp/probe:/work"]}, "0")
        self.anchor = self.db.list_checks(limit=1)[0]["id"]

    def logs(self, args, **kwargs):
        if not args or args[0] != "/usr/bin/journalctl":
            raise ValueError
        return subprocess.CompletedProcess(args, 0, stdout=self.log)


def main():
    if sys.stdout.isatty():
        raise SystemExit("Для запуска нужна обвязка с каналом stdout в памяти")
    os.umask(0o077)
    with tempfile.TemporaryDirectory(prefix="cg-ui-") as directory:
        base = Path(directory)
        roles = base / "roles.json"
        roles.write_text(json.dumps({str(REVIEWER): "reviewer"}))
        sessions = Sessions(path=roles)
        lab = Lab(base)
        backend = Backend(lab.db.path, control=lab.control, lifecycle=lab.lifecycle)
        with patch("containerguard.panel.backend.subprocess.run", side_effect=lab.logs), \
                start(lab.api, lab.sock) as commands, make_server(backend, sessions, port=18765) as http:
            assert http.server_address[:2] == ("127.0.0.1", 18765)
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            try:
                print(json.dumps({"admin": sessions.issue(UID), "reviewer": sessions.issue(REVIEWER),
                                  "anchor": lab.anchor}), flush=True)
                sys.stdin.read()
            finally:
                http.shutdown()
                commands.shutdown()
                thread.join()


if __name__ == "__main__":
    main()
