import pytest

from containerguard.adapters.docker import features, operation, payload
from containerguard.core.rules import evaluate

pytestmark = pytest.mark.unit


@pytest.mark.parametrize(("host", "bad"), [
    ({"Binds": ["/tmp/probe:/work"]}, True),
    ({"Binds": ["data:/data", "/tmp/probe:/work:ro"]}, True),
    ({"Binds": ["data:/work:rw", "/cache"]}, False),
    ({"Mounts": [{"Type": "bind", "ReadOnly": True}]}, True),
    ({"Mounts": [{"Type": "volume"}, {"Type": "tmpfs"}]}, False),
    ({"Tmpfs": {"/work": "rw"}, "Binds": None}, False),
    ({}, False),
])
def test_mounts(host, bad):
    findings = evaluate(features(safe(host)))
    assert {f.code for f in findings if f.violated} == ({"R04"} if bad else set())


@pytest.mark.parametrize("event", [
    {}, {"RequestBody": ""}, {"RequestBody": "!"}, {"RequestBody": "e30="}
])
def test_unreadable(event):
    with pytest.raises((KeyError, ValueError)):
        features(payload(event))


@pytest.mark.parametrize("host", [
    None, {"Binds": {}}, {"Binds": [None]}, {"Binds": ["data::"]},
    {"Mounts": [None]}, {"Mounts": [{}]}, {"Tmpfs": []},
])
def test_bad_structure(host):
    with pytest.raises(ValueError):
        features(safe(host))


@pytest.mark.parametrize("key", ["RequestUri", "RequestURI"])
def test_routes(key):
    assert operation({"RequestMethod": "POST", key: "/v1.56/containers/create?name=x"}) == ("create", None)
    assert operation({"RequestMethod": "POST", key: "/containers/123/start"}) == ("start", "123")
    assert operation({"RequestMethod": "GET", key: "/containers/json"}) == (None, None)


@pytest.mark.parametrize(("key", "value", "code"), [
    ("Privileged", True, "R01"),
    ("NetworkMode", "host", "R02"),
    ("PidMode", "host", "R03"),
])
def test_namespace(key, value, code):
    results = evaluate(features(safe({key: value})))
    assert [r.code for r in results if r.violated] == [code]


def safe(host):
    if not isinstance(host, dict):
        return {"HostConfig": host}
    return {"User": "10001:10001", "HostConfig": {
        "CapDrop": ["ALL"], "SecurityOpt": ["no-new-privileges=true"], **host}}


@pytest.mark.parametrize("user", ["", "root", "0:0", "00", "10003", "user:10001", "１０００１"])
def test_r05(user):
    data = safe({})
    data["User"] = user
    assert [r.code for r in evaluate(features(data)) if r.violated] == ["R05"]


@pytest.mark.parametrize("opts,allowed", [
    ([], False), (["no-new-privileges=false"], False), (["no-new-privileges"], True),
    (["no-new-privileges:true"], True), (["no-new-privileges=true"], True),
    (["no-new-privileges", "no-new-privileges=false"], False),
])
def test_r06(opts, allowed):
    facts = features(safe({"SecurityOpt": opts}))
    assert facts["nnp"] == allowed
    assert [r.code for r in evaluate(facts) if r.violated] == ([] if allowed else ["R06"])


@pytest.mark.parametrize("host,expected", [
    ({"CapDrop": []}, ["R07"]),
    ({"CapDrop": ["all"]}, []),
    ({"CapAdd": ["CHOWN"]}, ["R07"]),
    ({"SecurityOpt": ["no-new-privileges", "seccomp=unconfined"]}, ["R08"]),
    ({"SecurityOpt": ["no-new-privileges", "seccomp:unconfined"]}, ["R08"]),
    ({"SecurityOpt": ["no-new-privileges", "seccomp=custom"]}, []),
])
def test_r07_r08(host, expected):
    results = evaluate(features(safe(host)))
    assert [r.code for r in results if r.violated] == expected
    assert len({r.code for r in results}) == 8


def test_m05_snapshot_without_original_user_or_seccomp():
    from containerguard.core.rules import audit_snapshot

    facts = features(safe({}))
    facts["uid"] = None
    del facts["unconfined"]
    rows = audit_snapshot(facts, {"uid": "Имя в снимке не подтверждает числовой UID"})
    assert [r.code for r in rows if r.violated is None and r.reason] == ["R05", "R08"]
    assert sum(r.violated is False for r in rows) == 6
