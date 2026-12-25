"""Управление только дочерним процессом AuthZ. Без sudo и вызовов systemctl."""
import json
import os
from pathlib import Path
import socketserver
import sqlite3
import subprocess
import sys
import threading
import time

from containerguard.authz.server import decode
from containerguard.cli.main import request
from containerguard.monitoring.docker import Docker
from containerguard.policies.yaml_config import load
from .auth import peer

ADDRESS = "/run/cg10-control/service.sock"
PATHS = ("/run/cg10-plugin/cg10.sock", "/run/cg10-control/client.sock",
         "/run/cg10-control/guard.sock")


def lifecycle(action):
    reply = request({"command": action}, ADDRESS)
    if not reply["ok"]:
        raise ValueError
    return reply["data"]


def idle():
    client = Docker("docker", timeout=1.5)
    try:
        client.request("GET", "/info")
        response = client.getresponse()
        if response.status != 200:
            return False
        info = json.loads(response.read(2**20))
        return (info.get("DockerRootDir") == "/var/lib/cg10-engine/data"
                and info.get("Plugins", {}).get("Authorization") == ["cg10"]
                and info.get("ContainersRunning") == info.get("ContainersPaused") == 0)
    finally:
        client.close()


def cleanup():
    for path in PATHS:
        if Path(path).is_socket():
            os.unlink(path)


def gap():
    # Только отметка перерыва, без синтетических решений Docker.
    con = sqlite3.connect("file:.state/guard.sqlite3?mode=rw", uri=True, timeout=1)
    try:
        with con:
            con.execute("""INSERT INTO stream_gaps(since)
                        SELECT ? WHERE NOT EXISTS(SELECT 1 FROM stream_gaps WHERE resumed IS NULL)""",
                        (time.time_ns(),))
    finally:
        con.close()


class Worker:
    def __init__(self):
        self.child = None
        self.lock = threading.Lock()
        self.started = None
        self.phase = "off"

    def status(self):
        if self.phase == "on" and self.child.poll() is not None:
            self.phase = "fault"
        return {"service": self.phase, "started": self.started if self.phase == "on" else None}

    def start(self):
        self.phase = "start"
        try:
            cleanup()
            self.child = subprocess.Popen([sys.executable, "-u", "-m", "containerguard.authz.plugin"],
                                          stdin=subprocess.DEVNULL)
            self.started = time.time_ns() // 1_000_000
            for _ in range(50):
                if self.child.poll() is not None:
                    break
                if all(Path(path).is_socket() for path in PATHS):
                    self.phase = "on"
                    return
                time.sleep(.08)
            raise OSError
        except Exception:
            self.phase = "fault"
            if self.child and self.child.poll() is None:
                self.child.terminate()
                self.child.wait(timeout=1)
            raise

    def execute(self, action):
        if action == "status":
            return self.status()
        if action not in ("start", "stop", "restart") or not self.lock.acquire(False):
            raise ValueError
        try:
            state = self.status()["service"]
            if action == "start" and state in ("off", "fault"):
                self.start()
            elif action in ("stop", "restart") and state == "on":
                # Перед разрывом канала убедиться, что нет задач и конфигурация
                # на диске соответствует принятой политике.
                if (load(".state/policy.yaml").version != request({"command": "rules"})["data"]["version"]
                        or not idle()):
                    raise ValueError
                gap()
                self.phase = "stop"
                self.child.terminate()
                try:
                    self.child.wait(timeout=1.5)
                except subprocess.TimeoutExpired:
                    self.phase = "on"
                    raise
                cleanup()
                self.phase = "off"
                if action == "restart":
                    self.start()
            else:
                raise ValueError
            return self.status()
        finally:
            self.lock.release()


class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        self.connection.settimeout(2)
        try:
            if peer(self.connection) != os.getuid():
                raise PermissionError
            cmd = decode(self.rfile.readline(128))
            result = self.server.worker.execute(cmd["command"])
            reply = {"ok": True, "data": result}
        except Exception:
            reply = {"ok": False}
        self.wfile.write(json.dumps(reply).encode() + b"\n")


def main():
    os.umask(0o077)
    with socketserver.ThreadingUnixStreamServer(ADDRESS, Handler) as server:
        server.daemon_threads = True
        server.worker = Worker()
        server.worker.execute("start")
        server.serve_forever()


if __name__ == "__main__":
    main()
