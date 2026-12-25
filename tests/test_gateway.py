import base64

import pytest

from containerguard.authz.gateway import Exchanges
from containerguard.authz.plugin import Plugin
from containerguard.storage.journal import Journal

pytestmark = pytest.mark.simulation


def test_binding_and_once_only(tmp_path):
    bindings = Exchanges()
    journal = Journal(tmp_path / "test.sqlite3")
    plugin = Plugin(journal, exchanges=bindings)
    uri = "/v1.56/containers/create?name=cg10-test"
    body = b'{"User":"10001","HostConfig":{"CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"]}}'
    event = dict(RequestMethod="POST", RequestUri=uri, RequestBody=base64.b64encode(body).decode())
    assert plugin(False, event)["Err"]
    with bindings.open(10001, "POST", uri, body) as (tag, current):
        event["RequestHeaders"] = {"X-Containerguard-Request": tag}
        assert plugin(False, dict(event, RequestUri=uri+"2"))["Err"]
        assert plugin(False, dict(event, RequestBody=""))["Err"]
        assert plugin(False, event)["Allow"]
        assert plugin(False, event)["Err"]
        assert plugin(True, event)["Allow"]
        journal.confirm(current["key"], 409)
        journal.confirm(current["key"], 409)
    assert plugin(False, event)["Err"]
    assert journal.stats(subject=10001)["conflicts"] == 1
    assert journal.stats(subject=10001)["allowed"] == 1
    assert not journal.list_checks(subject=10002)
    assert journal.list_checks(subject=10001)[0]["evidence"] == "gateway"


@pytest.mark.parametrize("snapshot", [None, {"bind": True}])
def test_l06_missing_or_stale(tmp_path, snapshot):
    bindings = Exchanges()
    journal = Journal(tmp_path / "test.sqlite3")
    plugin = Plugin(journal, exchanges=bindings)
    ref = "a" * 64
    if snapshot is not None:
        journal.record("b"*32, "create", "lab", "enforce", "allow", None, None, "pending", [])
        journal.complete("pending", 201, ref, '{"bind":false}')
    uri = f"/containers/{ref}/start"
    with bindings.open(10001, "POST", uri, b"", snapshot) as (tag, current):
        event = dict(RequestMethod="POST", RequestUri=uri,
                     RequestHeaders={"X-Containerguard-Request": tag})
        err = plugin(False, event)["Err"]
        row, = journal.list_checks(op="start")
        assert row["id"] in err and row["mode"] == plugin.profile.mode == "enforce"
        assert row["error"] == "incomplete" and row["rules"] == []
        print("L06", row["id"], row["mode"], row["error"])
    counts = journal.stats()
    assert counts["errors"] == 1 and counts["blocked"] == counts["violations"] == 0
