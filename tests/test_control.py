import os
from pathlib import Path
import stat

import pytest

from containerguard.cli.control import Control, start
from containerguard.cli.main import request
from containerguard.cli.roles import roles
from containerguard.policies.controller import Controller
from containerguard.storage.journal import Journal

pytestmark = pytest.mark.simulation


def test_roles_and_peer(tmp_path):
    uid = os.getuid()
    policy = tmp_path / "policy.yaml"
    policy.write_bytes(Path("configs/policy.yaml").read_bytes())
    db = Journal(tmp_path / "db")
    ctl = Controller(policy, db, {uid: "admin", 40001: "operator", 40002: "reviewer"})
    api = Control(ctl, None)
    for who in [40001, 40002, 40003]:
        with pytest.raises(PermissionError):
            api.execute(who, {"command": "reload", "role": "admin", "uid": uid})
    for who in [uid, 40001]:
        db.record(f"{who:032x}", "create", "lab", "enforce", "allow", None, None, None, [], who)
    assert len(api.execute(40002, {"command": "logs"})) == 2
    assert len(api.execute(40001, {"command": "logs"})) == 1
    assert api.execute(40001, {"command": "stats"})["total"] == 1
    hidden = api.execute(40001, {"command": "explain", "id": f"{uid:032x}"})
    assert hidden == api.execute(40001, {"command": "explain", "id": "0"*32})
    with pytest.raises(PermissionError):
        api.execute(40003, {"command": "logs", "id": f"{uid:032x}"})
    address = str(tmp_path / "control.sock")
    with start(api, address) as server:
        try:
            assert stat.S_IMODE(os.stat(address).st_mode) == 0o600
            assert request({"command": "stats", "uid": 40001}, address)["data"]["total"] == 2
            assert not request({"command": "unknown"}, address)["ok"]
        finally:
            server.shutdown()


def test_role_file(tmp_path):
    source = tmp_path / "roles"
    source.write_text('{"40001":"operator"}')
    source.chmod(0o600)
    assert roles(source)[40001] == "operator"
    source.write_text('{"40001":"admin"}')
    with pytest.raises(ValueError):
        roles(source)
    source.chmod(0o640)
    with pytest.raises(PermissionError):
        roles(source)


def test_status_readonly(tmp_path):
    from types import SimpleNamespace
    db = Journal(tmp_path / "readonly.sqlite3")
    uid = os.getuid()
    ctl = Controller("configs/policy.yaml", db, {uid: "admin"})
    plugin = SimpleNamespace(connected=lambda: True, monitor=SimpleNamespace(connected=True))
    api = Control(ctl, plugin)
    assert api.execute(uid, {"command": "status"})["sqlite"]
    db.path.chmod(0o400)
    try:
        status = api.execute(uid, {"command": "status"})
        assert not status["sqlite"] and status["docker"] == "enforce"
    finally:
        db.path.chmod(0o600)
