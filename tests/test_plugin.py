import base64
import json
import sqlite3

import pytest

from containerguard.authz.plugin import Plugin
from containerguard.storage.journal import Journal

pytestmark = pytest.mark.simulation


def encoded(data):
    return base64.b64encode(json.dumps(data).encode()).decode()


def create(host=None):
    return dict(RequestMethod="POST", RequestUri="/v1.56/containers/create?name=x",
                RequestBody=encoded({"User":"10001", "HostConfig": {
                    "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"], **(host or {})}, "Env": ["TEST_MARKER"]}))


@pytest.fixture
def plugin(tmp_path):
    return Plugin(Journal(tmp_path / "test.sqlite3"))


def test_block_and_no_secrets(plugin):
    reply = plugin(False, create({"Binds": ["/tmp/probe:/work"]}))
    assert not reply["Allow"] and "R04" in reply["Msg"]
    with plugin.journal.transaction() as con:
        key, action = con.execute("SELECT id,action FROM checks").fetchone()
        assert key in reply["Msg"] and action == "deny"
        assert "TEST_MARKER" not in "".join(con.iterdump())


def test_first_start(plugin):
    ref = "a" * 64
    event = create()
    assert plugin(False, event)["Allow"]
    assert plugin(True, dict(event, ResponseStatusCode=201, ResponseBody=encoded({"Id": ref})))["Allow"]
    start = dict(RequestMethod="POST", RequestUri=f"/containers/{ref}/start")
    assert plugin(False, start)["Allow"]
    assert plugin(True, dict(start, ResponseStatusCode=204))["Allow"]
    assert plugin(False, dict(start, RequestUri="/containers/x/start"))["Err"]
    with plugin.journal.transaction() as con:
        assert con.execute("SELECT action FROM checks ORDER BY ts").fetchall() == [
            ("allow",), ("allow",), ("error",)]
        assert con.execute("SELECT status FROM engine_results ORDER BY ts").fetchall() == [(201,), (204,)]


def test_bad_input_and_journal(plugin, monkeypatch):
    assert plugin(False, dict(create(), RequestBody=""))["Err"]
    assert plugin(False, {"RequestMethod": "GET", "RequestUri": "/info"})["Allow"]

    def fail(*args):
        raise sqlite3.OperationalError

    monkeypatch.setattr(plugin.journal, "record", fail)
    reply = plugin(False, create())
    assert reply["Err"] and not reply["Allow"] and "R04" not in reply["Msg"]


@pytest.mark.parametrize("host,user,codes", [
    ({"Privileged": True}, "10001", ["R01"]),
    ({"NetworkMode": "host"}, "10001", ["R02"]),
    ({"PidMode": "host"}, "10001", ["R03"]),
    ({"Binds": ["/tmp/probe:/work"]}, "0", ["R04", "R05"]),
    ({"Binds": ["/tmp/probe:/work"]}, "10001", ["R04"]),
    ({}, "0", ["R05"]), ({}, "", ["R05"]), ({}, "nobody", ["R05"]),
    ({"SecurityOpt": []}, "10001", ["R06"]),
    ({"CapDrop": None}, "10001", ["R07"]),
    ({"CapAdd": ["CHOWN"]}, "10001", ["R07"]),
    ({"SecurityOpt": ["no-new-privileges", "seccomp=unconfined"]}, "10001", ["R08"]),
    ({}, "10002", []),
])
def test_one_decision_with_all_reasons(plugin, host, user, codes):
    event = create(host)
    data = json.loads(base64.b64decode(event["RequestBody"]))
    data["User"] = user
    event["RequestBody"] = encoded(data)
    reply = plugin(False, event)
    assert reply["Allow"] == (not codes)
    assert all(code in reply["Msg"] for code in codes)
    with plugin.journal.transaction() as con:
        assert con.execute("SELECT COUNT(*) FROM checks").fetchone()[0] == 1
        assert con.execute("SELECT COUNT(*) FROM rule_results").fetchone()[0] == 8
        assert [row[0] for row in con.execute(
            "SELECT code FROM rule_results WHERE violated ORDER BY code")] == codes


def test_audit_and_technical_failures(plugin, monkeypatch):
    from containerguard.policies.profile import Profile

    plugin.profile = Profile("v2", "audit")
    assert plugin.profile.effective("podman") == "audit"
    assert Profile().effective("containerd") == "audit"
    event = create({"Binds": ["/tmp/probe:/work"]})
    assert plugin(False, event)["Allow"]
    assert plugin(False, dict(event, RequestBody=""))["Err"]
    plugin.profile = Profile("v3")
    assert not plugin(False, event)["Allow"]
    with plugin.journal.transaction() as con:
        assert con.execute("SELECT version,mode,action FROM checks ORDER BY ts").fetchall() == [
            ("v2", "audit", "warn"), ("v2", "audit", "error"), ("v3", "enforce", "deny")]
        assert con.execute("SELECT COUNT(*) FROM rule_results WHERE violated").fetchone()[0] == 2

    plugin.profile = Profile("v4", "audit")
    monkeypatch.setattr(plugin.journal, "record", lambda *args: 1 / 0)
    assert plugin(False, event)["Err"]


def test_profile_bound_on_entry(plugin, monkeypatch):
    from containerguard.policies.profile import Profile
    from containerguard.authz import plugin as module

    old = module.features

    def change_midway(data):
        plugin.profile = Profile("new", "audit", (10002,))
        return old(data)

    monkeypatch.setattr(module, "features", change_midway)
    assert plugin(False, create())["Allow"]
    assert plugin(False, create())["Allow"]
    with plugin.journal.transaction() as con:
        assert con.execute("SELECT mode,action FROM checks ORDER BY ts").fetchall() == [
            ("enforce", "allow"), ("audit", "warn")]


def test_j02_j03_j04(plugin):
    assert plugin.journal.stats()["total"] == 0
    assert plugin.journal.list_checks(violations=True) == []
    for _ in range(7):
        assert plugin(False, create())["Allow"]
    assert not plugin(False, create({"Privileged": True}))["Allow"]
    event = create({"Binds": ["/tmp/probe:/work"]})
    assert not plugin(False, event)["Allow"]
    data = json.loads(base64.b64decode(event["RequestBody"]))
    data["User"] = "0"
    assert not plugin(False, dict(event, RequestBody=encoded(data)))["Allow"]
    stats = plugin.journal.stats(op="create")
    assert [stats[k] for k in ("total", "allowed", "blocked", "warnings", "violations")] == [10, 7, 3, 0, 4]
    assert stats["hits"] == {"R01": 1, "R04": 2, "R05": 1}
    selected = plugin.journal.list_checks(violations=True)
    assert len(selected) == 3
    assert plugin.journal.list_checks(subject=999, key=selected[0]["id"]) == []
    assert plugin.journal.stats(op="create") == stats
    assert plugin.journal.stats(until=selected[-1]["ts"])["total"] == 7


@pytest.mark.parametrize("body", ["", "!!!", "ew=="])
def test_a08(plugin, body):
    invalid = plugin(False, dict(create(), RequestBody=body))
    assert invalid["Err"] and not invalid["Allow"]
    assert plugin(False, create())["Allow"]
    good, bad = plugin.journal.list_checks()
    assert bad["id"] in invalid["Err"] and bad["mode"] == "enforce"
    assert bad["rules"] == [] and bad["action"] == "error"
    stats = plugin.journal.stats()
    assert stats["errors"] == stats["allowed"] == 1
    assert stats["blocked"] == stats["violations"] == 0
    print("A08", bad["id"], good["id"])
