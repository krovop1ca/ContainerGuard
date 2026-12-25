import pytest

from containerguard.monitoring import docker
from containerguard.storage.journal import Journal


@pytest.mark.simulation
def test_m03_m06(tmp_path, monkeypatch):
    journal = Journal(tmp_path / "events.db")
    monitor = docker.Monitor(journal)

    def fake_inspect(ref):
        if ref.startswith("a"):
            raise LookupError
        return {"uid": 10001}

    monkeypatch.setattr(docker, "inspect", fake_inspect)
    def feed(op, obj, ts):
        monitor.event({"Type": "container", "Action": op, "timeNano": ts,
                       "Actor": {"ID": obj * 64}})
    feed("create", "a", 1)
    feed("start", "a", 2)
    monitor.mark(False)
    monitor.mark(True)
    feed("start", "a", 2)
    feed("create", "b", 3)
    feed("start", "b", 4)
    feed("restart", "b", 5)
    assert journal.stats()["observed_starts"] == 2
    assert journal.stats()["total"] == 0
    with journal.transaction() as con:
        assert con.execute("SELECT COUNT(*) FROM stream_gaps WHERE resumed IS NOT NULL").fetchone()[0] == 1
        assert con.execute("SELECT gap FROM observed ORDER BY ts").fetchall() == [
            ("snapshot unavailable",), (None,)]
        assert con.execute("SELECT COUNT(*) FROM runtime_events").fetchone()[0] == 5
    from types import SimpleNamespace
    from containerguard.cli.control import Control
    from containerguard.policies.profile import Profile
    ctl = SimpleNamespace(roles={1:"admin"}, journal=journal, profile=Profile())
    for letter in "ab":
        journal.record(letter*32, "create", "lab", "enforce", "allow", None, None, letter, [])
        journal.complete(letter, 201, letter*64, '{}')
        state = Control(ctl, None).execute(1, dict(command="inspect", id=letter*64))
        rules = state["snapshot_rules"]
        missing = [r["code"] for r in rules if r["violated"] is None and r["reason"]]
        assert len(rules) == 8
        assert len(missing) == (8 if letter == "a" else 7)
        assert [e["action"] for e in state["events"]][:2] == ["create", "start"]
        print("M03", letter, missing)
