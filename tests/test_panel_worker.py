"""Настоящий отдельный процесс плагина с перенесёнными в tmp Unix-сокетами."""
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile

import pytest

from containerguard.cli.main import request
from containerguard.panel import supervisor
from containerguard.panel.backend import Backend
from containerguard.panel.main import make_server
from containerguard.panel.auth import Sessions

# Сокеты и права файла guard.sock проверяются во временном каталоге процесса.
CHILD = """
import os, socket, runpy
from functools import partial

class Local(socket.socket):
    def bind(self, path):
        assert self.family == socket.AF_UNIX
        return super().bind(os.path.basename(path))
    def connect(self, path):
        assert self.family == socket.AF_UNIX
        return super().connect(os.path.basename(path))

socket.socket = Local
from containerguard.cli import control
control.start = partial(control.start, path="guard.sock")
runpy.run_module("containerguard.authz.plugin", run_name="__main__")
"""


@pytest.mark.simulation
def test_actual_worker_restart_stop_and_recovery(monkeypatch):
    policy = Path("configs/policy.yaml").read_bytes()
    with tempfile.TemporaryDirectory() as folder:
        monkeypatch.chdir(folder)
        Path(".state").mkdir()
        Path(".state/policy.yaml").write_bytes(policy)
        monkeypatch.setattr(supervisor, "PATHS", tuple(Path(p).name for p in supervisor.PATHS))
        popen = subprocess.Popen

        def spawn(cmd, **kwargs):
            assert cmd == [sys.executable, "-u", "-m", "containerguard.authz.plugin"]
            return popen([sys.executable, "-I", "-u", "-c", CHILD], **kwargs)

        monkeypatch.setattr(subprocess, "Popen", spawn)
        monkeypatch.setattr(supervisor, "idle", lambda: True)
        monkeypatch.setattr(supervisor, "request", lambda cmd: request(cmd, "guard.sock"))
        worker = supervisor.Worker()
        backend = Backend(".state/guard.sqlite3", supervisor.request, worker.execute)
        uid = os.getuid()
        with make_server(backend, Sessions(), port=0) as panel:
            try:
                worker.execute("start")
                assert stat.S_IMODE(Path("guard.sock").stat().st_mode) == 0o600
                original = backend.state(uid, "admin")
                assert original["service"] == "on" and all(original["enabled"].values())
                worker.execute("restart")
                after = backend.state(uid, "admin")
                assert original["pid"] != after["pid"] and after["version"] == original["version"]
                backend.action(uid, "admin", {"action": "stop", "confirm": True})
                assert panel.socket.fileno() >= 0 and not Path("guard.sock").exists()
                assert backend.state(uid, "admin")["service"] == "off"
                worker.execute("start")
                assert backend.state(uid, "admin")["pid"] != after["pid"]
                assert all(backend.state(uid, "admin")["enabled"].values())
            finally:
                if worker.child and worker.child.poll() is None:
                    worker.child.terminate()
                    worker.child.wait(5)
