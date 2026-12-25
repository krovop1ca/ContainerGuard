import json
import time
from types import SimpleNamespace

import pytest

from containerguard.adapters.snapshot import project
from containerguard.cli.control import Control
from containerguard.core.rules import FIELDS
from containerguard.policies.profile import Profile
from containerguard.storage import snapshots
from containerguard.storage.journal import Journal

pytestmark = pytest.mark.simulation


def sample(key):
    return dict(Name="same", Id=key*64, Config=dict(User="10001:10001", Env=["MARKER"]),
                Mounts=[dict(Type="tmpfs")],
                HostConfig=dict(Privileged=False, NetworkMode="none", PidMode="private",
                                SecurityOpt=["no-new-privileges", "seccomp=default"],
                                CapAdd=[], CapDrop=["ALL"]))


@pytest.fixture
def lab(tmp_path):
    db = Journal(tmp_path / "test.db")
    ctl = SimpleNamespace(record=lambda *_: None, roles={1:"admin", 2:"operator", 3:"reviewer"}, journal=db, profile=Profile())
    plugin = SimpleNamespace(connected=lambda: True, monitor=SimpleNamespace(connected=True))
    return Control(ctl, plugin)


def submit(api, source, obj):
    key = snapshots.save(api.journal, api.ctl.profile, source, obj["Id"], project(obj))
    row, = api.execute(1, dict(command="logs", id=key))
    assert row["source"] == source and row["effective"] == "audit"
    assert row["mode"] == api.ctl.profile.mode and row["status"] is None
    assert row["op"] == "snapshot" and row["ref"] == obj["Id"]
    assert row["version"] == api.ctl.profile.version and len(row["rules"]) == 8
    return row


BAD = [("Privileged", True), ("NetworkMode", "host"), ("PidMode", "host"),
       ("Mounts", [dict(Type="bind")]), ("User", "0"),
       ("SecurityOpt", ["no-new-privileges=false", "seccomp=default"]),
       ("CapAdd", ["NET_RAW"]), ("SecurityOpt", ["no-new-privileges", "seccomp=unconfined"])]


@pytest.mark.parametrize("source", ["podman", "containerd"])
def test_x05_x06(lab, source):
    for i, (name, value) in enumerate(BAD):
        for expected in [1, 0, None]:
            obj = sample("a")
            parent = (obj if i == 3 else obj["Config"] if i == 4 else obj["HostConfig"])
            if expected is None:
                del parent[name]
            elif expected:
                parent[name] = value
            row = submit(lab, source, obj)
            rule = row["rules"][i]
            assert rule["code"] == f"R{i+1:02d}"
            assert rule["violated"] == expected
            assert bool(rule["gap"]) == (expected is None)
            assert bool(rule["reason"]) == bool(expected)
            assert row["action"] == ("warn" if expected else "observed")
            print("MATRIX", source, row["id"], rule["code"], expected, rule["violated"],
                  rule["field"], rule["gap"] or rule["reason"] or "OK", sep="|")
    counts = lab.journal.stats()
    assert counts["total"] == 24 and counts["warnings"] == counts["violations"] == 8
    assert counts["blocked"] == counts["allowed"] == 0
    assert counts["hits"] == {f"R{i:02d}": 1 for i in range(1, 9)}
    assert lab.journal.stats(op="create")["total"] == 0


def example(source):
    obj = sample("b")
    obj["Mounts"] = [dict(Type="bind")]
    if source == "podman":
        obj["Config"]["User"] = "worker"
    else:
        obj["HostConfig"]["SecurityOpt"] = ["no-new-privileges"]
    return obj


@pytest.mark.parametrize("source,unknown", [("podman", 4), ("containerd", 7)])
def test_m05_and_agent_inputs(lab, source, unknown):
    row = submit(lab, source, example(source))
    assert row["rules"][unknown]["gap"] and row["rules"][3]["violated"]
    assert lab.journal.stats()["hits"] == {"R04": 1}
    print("SAMPLE", source, row["id"], "R04", row["rules"][unknown]["code"])


@pytest.mark.parametrize("mixed", [False, True])
def test_x03_x07(lab, mixed):
    lab.ctl.profile = Profile("test", "audit")
    start = time.time_ns()
    rows = []
    for i, source in enumerate(snapshots.CLIENT):
        obj = sample("abc"[i])
        if not mixed or source == "podman":
            obj["Mounts"] = [dict(Type="bind")]
        elif source == "containerd":
            obj["HostConfig"]["SecurityOpt"] = ["no-new-privileges"]
        rows.append(submit(lab, source, obj))
    interval = dict(since=start, until=time.time_ns())
    logs = lab.execute(1, dict(command="logs", **interval))
    assert rows == list(reversed(logs))
    with lab.journal.transaction() as con:
        assert set(con.execute("SELECT id,source,scope,ref,ts FROM checks")) == {
            (r["id"], r["source"], r["scope"], r["ref"], r["ts"]) for r in rows}
    assert len({r["ref"] for r in rows}) == 3
    assert sum(bool(r["gap"]) for row in rows for r in row["rules"]) == int(mixed)
    stats = lab.execute(1, dict(command="stats", **interval))
    assert stats["total"] == 3 and stats["blocked"] == stats["allowed"] == 0
    assert stats["warnings"] == (1 if mixed else 3)
    assert stats["hits"] == {"R04": stats["warnings"]}
    print("X07" if mixed else "X03", start, interval["until"], stats["warnings"],
          [(r["source"], r["id"], r["action"]) for r in rows])


def test_x04(lab):
    cmd = dict(command="snapshot", source="podman", id="a"*64, unavailable=True)
    for uid in (2, 3):
        with pytest.raises(PermissionError):
            lab.execute(uid, cmd)
    lab.execute(1, cmd)
    obj = sample("a")
    lab.execute(1, dict(command="snapshot", source="containerd", id=obj["Id"], facts=project(obj)))
    status = lab.execute(1, dict(command="status"))
    assert status["podman"]["last"] == "inspect unavailable"
    assert status["authz"] and status["docker"] == "enforce"
    assert status["containerd"]["last"] == "ok" and status["containerd"]["mode"] == "audit"
    read = dict(command="inspect", source="containerd", id=obj["Id"])
    assert "MARKER" not in json.dumps(lab.execute(3, read))
    with pytest.raises(PermissionError):
        lab.execute(2, read)
    assert not lab.execute(2, dict(command="logs"))
    with pytest.raises(ValueError):
        lab.execute(1, dict(cmd, source="docker"))
    with pytest.raises(ValueError):
        lab.execute(1, dict(cmd, unavailable=False, facts={"uid": True}))
    assert lab.journal.stats()["total"] == 1
