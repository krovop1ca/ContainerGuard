"""Integration fixture for P11. Runtime configuration only, no replacement of decisions."""
import errno
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import time

from containerguard.authz.gateway import Exchanges, start
from containerguard.authz.plugin import Plugin
from containerguard.authz.server import serve
from containerguard.cli import control
from containerguard.monitoring.docker import Monitor
from containerguard.policies.controller import Controller
from containerguard.policies.yaml_config import load
from containerguard.storage.journal import Journal

POLICY = Path("/run/cg10-p11-admin/policy.yaml")
DB = Path("/run/cg10-p11-plugin/checks.sqlite3")
CHANNEL = "/run/cg10-p11-control"
VERSION = load("configs/policy.yaml").version
UID = os.getuid()


def service():
    # Keep the gateway owner unchanged. Give that UID only the operator role
    # in this controller. The installed service has its own role assignments.
    assert UID != 0 and not DB.exists() and POLICY.stat().st_uid == 0
    assert os.path.samefile("/run/cg10-p11-engine", "/run/cg10-engine")
    os.umask(0o077)
    journal, exchanges = Journal(DB), Exchanges()
    plugin = Plugin(journal, exchanges=exchanges)
    plugin.controller = Controller(POLICY, journal, {0: "admin", UID: "operator"})
    assert plugin.controller.profile.mode == "enforce"
    start(exchanges, journal, CHANNEL + "/client.sock")
    plugin.monitor = Monitor(journal)
    plugin.monitor.start()
    control.start(control.Control(plugin.controller, plugin), CHANNEL + "/guard.sock")
    serve("/run/cg10-p11-plugin/cg10.sock", plugin)


def run(*cmd, success=True):
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    if success and result.returncode:
        raise RuntimeError(cmd[0], result.returncode, result.stderr[:240])
    return result


def guard(*args):
    return json.loads(run(".venv/bin/guard", *args).stdout)


def status(stage):
    s = guard("status")
    print(stage, time.time_ns(), "pid", s["pid"], s["docker"], s["version"],
          "authz", s["authz"], "sqlite", s["sqlite"])
    assert s["authz"] and s["sqlite"] and s["docker"] == "enforce" and s["version"] == VERSION
    return s["pid"]


def operator(stage, name, image):
    assert UID == os.geteuid() != 0 and not os.getgroups()
    assert POLICY.stat().st_uid == POLICY.parent.stat().st_uid == 0
    assert not os.access(POLICY.parent, os.W_OK) and not os.access(POLICY, os.W_OK)
    assert os.path.samefile(CHANNEL, "/run/cg10-control")
    for path in (DB, ".state/guard.sqlite3", "/run/docker.sock", "/run/cg10-engine/docker.sock",
                 "/run/cg10-p11-engine/docker.sock", "/run/cg10-plugin/cg10.sock"):
        assert not os.access(path, os.W_OK) and not os.access(path, os.R_OK)
    print("operator", UID, "groups", os.getgroups(), "direct access unavailable")
    pid = status("before " + stage)
    if stage == "write":
        assert load(POLICY).mode == "enforce"
        try:
            with POLICY.open("w") as file:
                file.write("mode: audit\n")
        except PermissionError as error:
            assert error.errno == errno.EACCES
            print("write denied", error.errno, time.time_ns())
            return
        raise AssertionError("operator wrote the policy")
    assert stage == "reload" and load(POLICY).mode == "audit"
    print("on disk audit", load(POLICY).version)
    r = run(".venv/bin/guard", "reload", success=False)
    print("reload", r.returncode, r.stderr.strip())
    assert r.returncode == 1 and r.stderr.strip() == "Доступ запрещён"
    assert status("after reload") == pid
    assert guard("stats", "--op", "create")["total"] == 0
    assert os.environ["DOCKER_HOST"] == "unix:///run/cg10-control/client.sock"
    assert re.fullmatch("cg10-p11-[a-z0-9]{12}", name)
    assert not run("docker", "ps", "-aq", "--filter", f"name=^/{name}$").stdout.strip()
    r = run("docker", "run", "--pull=never", "--platform", "linux/amd64", "--name", name,
            "--restart=no", "--network", "none", "--user", "10001:10001", "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges=true", "--mount",
            "type=bind,src=/run/cg10-p11-admin/work,dst=/work", image, "/bin/sh", "-c",
            Path("examples/probe.sh").read_text().rstrip(), "probe", "10001", name, success=False)
    print("D04a", name, r.returncode, r.stderr[:280].strip())
    assert r.returncode == 125 and not run("docker", "ps", "-aq", "--filter", f"name=^/{name}$").stdout.strip()
    key, = re.findall(r"ContainerGuard ([a-f0-9]{32}): R04\b", r.stderr)
    row, = guard("logs", key)
    assert row["id"] == key and row["action"] == "deny" and row["version"] == VERSION
    assert len(row["rules"]) == 8 and [q["code"] for q in row["rules"] if q["violated"]] == ["R04"]
    assert row["mode"] == row["effective"] == "enforce" and row["object_id"] is None
    print("operator log", key, "R04 only, object absent")
    assert status("after D04a") == pid


def verify():
    with sqlite3.connect(f"file:{DB}?mode=ro", uri=True) as db:
        events = db.execute("SELECT id,ts,uid,operation,previous,proposed,before_mode,"
                            "after_mode,outcome FROM admin_events ORDER BY id").fetchall()
        for e in events:
            print("event", *e)
        assert [e[3] for e in events] == ["startup", "reload"]
        assert events[0][-1] == "ok"
        assert events[1][2:] == (UID, "reload", VERSION, None, "enforce", "enforce", "denied")
        row, = db.execute("SELECT id,ts,subject,source,op,version,mode,effective,action "
                          "FROM checks").fetchall()
        print("decision", *row)
        assert row[1] > events[1][1]
        assert row[2:] == (UID, "docker", "create", VERSION, "enforce", "enforce", "deny")
        assert db.execute("SELECT code FROM rule_results WHERE violated=1").fetchall() == [("R04",)]
        assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        print("SQLite ok")


if __name__ == "__main__":
    if not __debug__ or UID == 0:
        raise SystemExit("P11 requires assertions and a non-root identity")
    if sys.argv[1] == "service":
        service()
    elif sys.argv[1] == "verify":
        verify()
    else:
        operator(*sys.argv[1:])
