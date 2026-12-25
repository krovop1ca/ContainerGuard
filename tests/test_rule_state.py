"""Isolated policy, actual Controller, AuthZ callbacks, journal and local command socket."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import stat

import pytest

from containerguard.authz.plugin import Plugin
from containerguard.cli import main
from containerguard.cli.control import Control, start
from containerguard.policies.controller import Controller
from containerguard.policies.profile import RULE_IDS
from containerguard.policies.publication import ConfirmationRequired, VersionConflict
from containerguard.policies.yaml_config import load, parse, render
from containerguard.storage.journal import Journal

pytestmark = pytest.mark.simulation
ALL = dict.fromkeys(RULE_IDS, True)
LEGACY = """mode: enforce
rules:
  - id: R01
  - id: R02
  - id: R03
  - id: R04
  - id: R05
    allowed_uids: [10001, 10002]
  - id: R06
  - id: R07
  - id: R08
"""


@pytest.fixture
def api(tmp_path):
    uid = os.getuid()
    path = tmp_path / "policy.yaml"
    path.write_text(LEGACY)
    path.chmod(0o600)
    db = Journal(tmp_path / "journal")
    plugin = Plugin(db)
    ctl = Controller(path, db, {uid: "admin", uid + 1: "operator", uid + 2: "reviewer"})
    plugin.controller = ctl
    return Control(ctl, plugin)


def change(api, **flags):
    return dict(command="set-rules", version=api.ctl.profile.version,
                enabled=dict(api.ctl.profile.enabled, **flags), confirm=True)


def event(host, user="10001"):
    data = {"User": user, "HostConfig": {
        "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges"], **host}}
    return dict(RequestMethod="POST", RequestUri="/containers/create",
                RequestBody=base64.b64encode(json.dumps(data).encode()).decode())


def test_legacy_and_full_yaml():
    profile = parse(LEGACY)
    assert profile.enabled == ALL
    assert load("configs/policy.yaml") == profile
    expected = json.dumps(["r01-r08-v1", "enforce", [10001, 10002]]).encode()
    assert profile.version == hashlib.sha256(expected).hexdigest()[:24]
    assert parse(render(profile, ALL)) == profile
    assert parse(render(profile, dict(ALL, R04=False))).version != profile.version
    with pytest.raises(ValueError):
        parse(render(profile, ALL).replace("enabled: true", "enabled: 0"))
    with pytest.raises(ValueError):
        parse(render(profile, ALL).replace("enabled: true", "enabled: true\n    enabled: false"))


@pytest.mark.parametrize("code,host,user", [
    ("R01", {"Privileged": True}, "10001"),
    ("R02", {"NetworkMode": "host"}, "10001"),
    ("R03", {"PidMode": "host"}, "10001"),
    ("R04", {"Binds": ["/tmp/probe:/work"]}, "10001"),
    ("R05", {}, "0"),
    ("R06", {"SecurityOpt": []}, "10001"),
    ("R07", {"CapDrop": []}, "10001"),
    ("R08", {"SecurityOpt": ["no-new-privileges", "seccomp=unconfined"]}, "10001"),
])
def test_toggle_persists_and_only_affects_new_decisions(api, code, host, user):
    uid = os.getuid()
    request = event(host, user)
    first = api.ctl.profile
    assert code in api.plugin(False, request)["Msg"]
    before, = api.journal.list_checks()
    saved = api.execute(uid, change(api, **{code: False}))
    assert saved == api.execute(uid, {"command": "rules"})
    assert saved["version"] != first.version
    assert [r["id"] for r in saved["rules"] if not r["enabled"]] == [code]
    assert api.ctl.profile == load(api.ctl.path)
    assert api.ctl.profile.mode == first.mode and api.ctl.profile.allowed_uids == first.allowed_uids
    assert Controller(api.ctl.path, api.journal, api.ctl.roles).profile == api.ctl.profile
    assert api.plugin(False, request)["Allow"]
    latest, original = api.journal.list_checks()
    assert original == before and original["enabled"] == ALL
    assert latest["enabled"] == dict(ALL, **{code: False})
    assert latest["version"] == saved["version"] and not any(r["code"] == code for r in latest["rules"])
    assert api.journal.stats()["hits"] == {code: 1}
    api.execute(uid, dict(change(api, **{code: True}), confirm=False))
    assert api.ctl.profile == first
    assert code in api.plugin(False, request)["Msg"]


def test_all_disabled_still_validates_input(api):
    uid = os.getuid()
    api.execute(uid, change(api, **dict.fromkeys(RULE_IDS, False)))
    assert api.plugin(False, event({"Binds": ["/tmp/probe:/work"]}, "0"))["Allow"]
    assert api.plugin(False, event({"Mounts": "invalid"}))["Err"]
    bad, ok = api.journal.list_checks()
    assert bad["action"] == "error" and ok["action"] == "allow"
    assert not any(bad["enabled"].values()) and bad["rules"] == ok["rules"] == []
    assert api.journal.stats()["violations"] == 0


def test_invalid_or_unprivileged_never_publishes(api):
    uid = os.getuid()
    first = api.ctl.profile
    original = api.ctl.path.read_bytes()
    cmd = change(api, R04=False)
    for who in (uid+1, uid+2, uid+3):
        with pytest.raises(PermissionError):
            api.execute(who, dict(cmd, role="admin", uid=uid))
    for extra in (dict(confirm=False), {k: v for k, v in cmd.items() if k != "confirm"}):
        with pytest.raises(ConfirmationRequired):
            api.execute(uid, dict(cmd, **extra) if "confirm" in extra else extra)
    for extra in (dict(mode="audit"), dict(allowed_uids=[0]), dict(confirm=1), dict(version=None),
                  dict(enabled={}), dict(enabled=dict(ALL, R09=False)),
                  dict(enabled=dict(ALL, R01=1)), dict(enabled=dict(ALL, R05="false"))):
        with pytest.raises(ValueError):
            api.execute(uid, dict(cmd, **extra))
    assert api.ctl.profile == first and original == api.ctl.path.read_bytes()
    api.ctl.path.write_text(LEGACY.replace("enforce", "audit"))
    with pytest.raises(VersionConflict):
        api.execute(uid, cmd)
    assert api.ctl.profile == first and load(api.ctl.path).mode == "audit"


def test_concurrent_compare_and_swap(api):
    edits = [change(api, R01=False), change(api, R08=False)]

    def apply(request):
        try:
            return api.execute(os.getuid(), request)["version"]
        except VersionConflict:
            return "conflict"

    with ThreadPoolExecutor(max_workers=2) as pool:
        replies = list(pool.map(apply, edits))
    assert sorted(replies) == sorted(["conflict", api.ctl.profile.version])
    assert api.ctl.profile == load(api.ctl.path) and len(api.ctl.profile.disabled) == 1
    with api.journal.transaction() as con:
        assert con.execute("SELECT outcome FROM admin_events ORDER BY id").fetchall() == [
            ("ok",), ("ok",), ("conflict",)]


def test_sql_failure_restores_yaml_and_profile(api):
    original = api.ctl.path.read_bytes()
    with api.journal.transaction() as con:
        con.execute("""CREATE TRIGGER fail BEFORE INSERT ON admin_events
            WHEN NEW.operation='set-rules' BEGIN SELECT RAISE(ABORT, 'test'); END""")
    with pytest.raises(sqlite3.IntegrityError):
        api.execute(os.getuid(), change(api, R04=False))
    assert api.ctl.path.read_bytes() == original
    assert api.ctl.profile == load(api.ctl.path) and api.ctl.profile.enabled == ALL
    assert Controller(api.ctl.path, api.journal, api.ctl.roles).profile == api.ctl.profile
    with api.journal.transaction() as con:
        assert con.execute("SELECT COUNT(*) FROM policy_rule_state").fetchone() == (1,)


@pytest.mark.parametrize("committed", [True, False])
def test_crash_recovery(api, committed):
    path = api.ctl.path
    rollback = path.with_name(".policy.yaml.rollback")
    if committed:
        api.execute(os.getuid(), change(api, R04=False))
        rollback.write_text(LEGACY)
    else:
        path.rename(rollback)
        path.write_text(render(api.ctl.profile, dict(ALL, R04=False)))
    resumed = Controller(path, api.journal, api.ctl.roles)
    assert resumed.profile.enabled["R04"] == (not committed)
    assert load(path) == resumed.profile and not rollback.exists()


def test_reload_needs_confirmation_and_invalid_disable_cannot_be_restarted(api):
    path = api.ctl.path
    path.write_text(render(api.ctl.profile, dict(ALL, R04=False)))
    with pytest.raises(ConfirmationRequired):
        api.execute(os.getuid(), {"command": "reload"})
    assert api.ctl.profile.enabled == ALL
    with pytest.raises(ConfirmationRequired):
        Controller(path, api.journal, api.ctl.roles)
    api.execute(os.getuid(), {"command": "reload", "confirm": True})
    assert not Controller(path, api.journal, api.ctl.roles).profile.enabled["R04"]


def test_v2_history_is_preserved(tmp_path):
    db = Journal(tmp_path / "v2.sqlite3")
    db.record("a"*32, "create", "r04-v1", "enforce", "allow", None, None, None, [])
    db.record("b"*32, "create", "r01-r08-v1", "enforce", "allow", None, None, None, [])
    with db.transaction() as con:
        con.execute("DROP TABLE policy_rule_state")
        original = con.execute("SELECT * FROM checks").fetchall()
    reopened = Journal(db.path)
    new, old = reopened.list_checks()
    assert new["enabled"] == ALL
    assert [c for c, enabled in old["enabled"].items() if enabled] == ["R04"]
    with reopened.transaction() as con:
        assert con.execute("SELECT * FROM checks").fetchall() == original
        assert con.execute("PRAGMA user_version").fetchone() == (2,)


def test_set_rules_over_guard_socket(api, tmp_path, monkeypatch, capsys):
    address = str(tmp_path / "flags.sock")
    original = main.request
    monkeypatch.setattr(main, "request", lambda cmd: original(cmd, address))
    with start(api, address) as server:
        try:
            cmd = change(api, R04=False)
            assert main.request(dict(cmd, confirm=False))["code"] == "confirmation"
            assert main.request(dict(cmd, enabled={}))["code"] == "invalid"
            applied = main.request(cmd)
            assert applied["ok"] and not applied["data"]["rules"][3]["enabled"]
            assert stat.S_IMODE(api.ctl.path.stat().st_mode) == 0o600
            assert main.request(cmd)["code"] == "conflict"
            assert main.main(["rules"]) == 0
            assert json.loads(capsys.readouterr().out) == applied["data"]
            assert main.main(["reload", "--confirm-disable"]) == 0
        finally:
            server.shutdown()
