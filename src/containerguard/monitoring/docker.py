"""Read-only Docker observation. Never submit start, restart or create."""
import http.client
import json
import re
import socket
import sys
import threading
import time
from urllib.parse import urlencode

from containerguard.adapters.docker import features
from containerguard.authz.gateway import ENGINE


class Docker(http.client.HTTPConnection):
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(ENGINE)


def inspect(ref, resolve=False):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,254}" if resolve else r"[a-f0-9]{64}", ref):
        raise ValueError("full ID required")
    client = Docker("docker", timeout=1.5)
    try:
        client.request("GET", f"/containers/{ref}/json")
        response = client.getresponse()
        if response.status != 200:
            raise LookupError("snapshot unavailable")
        obj = json.loads(response.read(2**21))
        if not re.fullmatch("[a-f0-9]{64}", obj["Id"]) or (not resolve and obj["Id"] != ref):
            raise LookupError("different ID")
        host = obj["HostConfig"]
        facts = features({"User": obj["Config"].get("User", ""), "HostConfig": host})
        if any(m["Type"] == "bind" for m in obj.get("Mounts", [])):
            facts["bind"] = True
        return (obj["Id"], facts) if resolve else facts
    finally:
        client.close()


class Monitor:
    def __init__(self, journal):
        self.journal = journal
        with journal.transaction() as con:
            con.execute("""CREATE TABLE IF NOT EXISTS observed (
                object_id TEXT PRIMARY KEY, ts INTEGER NOT NULL, facts TEXT, gap TEXT
            )""")
            con.execute("""CREATE TABLE IF NOT EXISTS stream_gaps (
                id INTEGER PRIMARY KEY, since INTEGER, resumed INTEGER
            )""")
            self.since = con.execute(
                "SELECT MAX(ts) FROM runtime_events WHERE source='docker' AND scope='cg10'"
            ).fetchone()[0] or time.time_ns()
        self.connected = False

    def event(self, data):
        op = data.get("Action")
        if data.get("Type") != "container" or op not in ("create", "start", "die", "destroy", "restart"):
            return
        actor = data["Actor"]
        ref = actor["ID"]
        ts = int(data["timeNano"])
        if not re.fullmatch("[a-f0-9]{64}", ref) or ts <= 0:
            raise ValueError("invalid event")
        code = actor.get("Attributes", {}).get("exitCode") if op == "die" else None
        code = int(code) if code is not None else None
        with self.journal.transaction() as con:
            cur = con.execute("INSERT OR IGNORE INTO runtime_events VALUES(?,?,?,?,?,?)",
                              ("docker", "cg10", ref, ts, op, code))
            self.since = max(self.since, ts)
            if not cur.rowcount or op in ("die", "restart"):
                return
        facts, gap = None, "destroyed"
        if op != "destroy":
            try:
                facts = json.dumps(inspect(ref))
                gap = None
            except Exception:
                gap = "snapshot unavailable"
        with self.journal.transaction() as con:
            con.execute("""INSERT INTO observed VALUES(?,?,?,?)
                ON CONFLICT(object_id) DO UPDATE SET ts=excluded.ts,
                facts=excluded.facts, gap=excluded.gap WHERE excluded.ts>=observed.ts""",
                        (ref, ts, facts, gap))

    def mark(self, connected):
        with self.journal.transaction() as con:
            if connected:
                con.execute("UPDATE stream_gaps SET resumed=? WHERE resumed IS NULL", (time.time_ns(),))
            else:
                con.execute("""INSERT INTO stream_gaps(since)
                    SELECT ? WHERE NOT EXISTS(SELECT 1 FROM stream_gaps WHERE resumed IS NULL)""",
                            (self.since,))
        self.connected = connected

    def watch(self):
        while True:
            client = Docker("docker", timeout=5)
            try:
                query = urlencode({"since": max(0, self.since // 10**9 - 1),
                                   "filters": json.dumps({"type": ["container"]})})
                client.request("GET", "/events?" + query)
                stream = client.getresponse()
                if stream.status != 200:
                    raise ConnectionError
                if client.sock:
                    client.sock.settimeout(None)
                self.mark(True)
                while True:
                    line = stream.readline(2**20)
                    if not line:
                        raise ConnectionError
                    self.event(json.loads(line))
            except Exception as exc:
                self.connected = False
                try:
                    self.mark(False)
                except Exception:
                    print("monitor unavailable", type(exc).__name__, file=sys.stderr, flush=True)
                time.sleep(1)
            finally:
                client.close()

    def start(self):
        threading.Thread(target=self.watch, daemon=True).start()
