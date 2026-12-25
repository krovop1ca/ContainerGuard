"""Run with systemd DynamicUser, using only the guard command socket."""
import json
import os
import socket
import sys

role = sys.argv[1]
root = sys.argv[2]
assert os.geteuid() != 0
for path in (root + "/.state/guard.sqlite3", root + "/.state/policy.yaml",
             "/run/cg10-control/client.sock", "/run/cg10-engine/docker.sock",
             "/run/docker.sock", "/run/cg10-plugin/cg10.sock"):
    assert not os.access(path, os.R_OK | os.W_OK)
    assert not os.access(path, os.W_OK)
    assert not os.access(path, os.R_OK)


def guard(command, **params):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(4)
        sock.connect("/run/cg10-control/guard.sock")
        sock.sendall(json.dumps({"command": command, **params}).encode() + b"\n")
        return json.loads(sock.makefile("rb").readline(2**21))


assert not guard("reload", role="admin")["ok"]
logs = guard("logs")
event = guard("explain", id=sys.argv[3])
missing = guard("explain", id="0"*32)
if role == "cg10reader":
    assert logs["ok"] and logs["data"]
    original = guard("logs", id=sys.argv[3])
    row, = original["data"]
    assert row["id"] == sys.argv[3] and not {"subject","correlation","Env"}.intersection(row)
    assert not guard("snapshot", source="podman", id="a"*64, facts={})["ok"]
    assert not guard("run")["ok"]
    assert not guard("write")["ok"]
    assert original == guard("logs", id=sys.argv[3])
    print("P05 identical", row["id"])
elif role == "cg10operator":
    assert logs == {"ok": True, "data": []}
    assert event == missing
else:
    assert guard("logs", id=sys.argv[3]) == guard("logs", id="0"*32)
    assert not logs["ok"] and not event["ok"]
    assert event == missing
print(role, "OK: protected files and Engine inaccessible, reload denied, scope verified")
