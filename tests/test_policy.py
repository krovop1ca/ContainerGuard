import os
from pathlib import Path
import sqlite3

import pytest

from containerguard.policies.controller import Controller
from containerguard.policies.yaml_config import parse
from containerguard.storage.journal import Journal

GOOD = Path("configs/policy.yaml").read_text()
pytestmark = pytest.mark.unit


@pytest.mark.parametrize("bad", [
    "mode: audit\nrules: [", GOOD.replace("R01", "R02"), GOOD.replace("R01", "R09"),
    GOOD.replace("  - id: R01\n", ""), GOOD.replace("enforce", "other"),
    GOOD + "mode: audit\n", GOOD + "extra: 1", GOOD.replace("10001", "0"),
    GOOD.replace("10001", "true"), GOOD.replace("10001", "'10001'"),
    GOOD.replace("10001", "10002"), GOOD.replace("10001", "*x"),
])
def test_invalid(bad):
    with pytest.raises(Exception):
        parse(bad)


def test_load_reload(tmp_path, monkeypatch):
    file = tmp_path / "policy.yaml"
    file.write_text(GOOD.partition("\n")[2])
    journal = Journal(tmp_path / "db")
    uid = os.getuid()
    ctl = Controller(file, journal, {uid: "admin", uid+1: "operator", uid+2: "reviewer"})
    initial = ctl.profile
    assert initial.mode == "enforce"
    file.write_text("invalid: [")
    with pytest.raises(ValueError):
        ctl.reload(uid)
    file.write_text(GOOD.replace("enforce", "audit"))
    for other in (uid+1, uid+2, uid+3):
        with pytest.raises(PermissionError):
            ctl.reload(other)
    assert ctl.profile == initial
    ctl.reload(uid)
    assert ctl.profile.mode == "audit"
    assert ctl.profile.version != initial.version
    with journal.transaction() as con:
        assert [x[0] for x in con.execute("SELECT outcome FROM admin_events ORDER BY id")] == [
            "ok", "invalid", "denied", "denied", "denied", "ok"]
    file.write_text(GOOD)

    def fail(*args):
        raise sqlite3.OperationalError

    monkeypatch.setattr(ctl, "record", fail)
    with pytest.raises(sqlite3.OperationalError):
        ctl.reload(uid)
    assert ctl.profile.mode == "audit"
