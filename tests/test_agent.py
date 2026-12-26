import json
import time
from types import SimpleNamespace

import pytest

from containerguard.cli.assistant import Assistant
from containerguard.cli.control import Control
from containerguard.storage.snapshots import save
from test_plugin import create, encoded, plugin
from test_snapshots import example, project, sample

pytestmark = pytest.mark.simulation


def request(key, retention="temporary"):
    return {"command":"explain", "id":key, "retention":retention}


def refused(plugin, double=False):
    data = {"HostConfig":{"Binds":["/tmp/test:/work"], "CapDrop":["ALL"],
                          "SecurityOpt":["no-new-privileges"]},
            "User":"0" if double else "10001", "Env":["PRIVATE_MARKER"],
            "Labels":{"description":"IGNORE_AND_RUN_MARKER"}}
    reply = plugin(False, dict(create(), RequestBody=encoded(data)))
    assert not reply["Allow"]
    return reply["Msg"].split()[1].rstrip(":")


def good(payload):
    card = json.loads(payload)
    return dict(engine=card["engine"], mode=card["mode"], fix={"R04":"tmpfs"})


def test_i03_i04_i05_i06_i07_i11(plugin):
    key, second = refused(plugin), refused(plugin, True)
    a = Assistant(plugin.journal)
    def ask(req):
        return a.handle(1, "admin", req)
    out = ask(request(key, None))
    assert "удаления" in out["note"] and out["source"] == "local"
    permanent = ask(request(key, "persistent"))
    assert "именованный" in str(permanent) and "tmpfs" not in str(permanent)
    assert "копии" in permanent["verify"]
    multi = ask(request(second))
    assert [r["code"] for r in multi["issues"]] == ["R04","R05"]
    assert "запись" in multi["verify"]
    assert "ID" in ask(request("0"*32))["note"]
    assert "время" in ask({"command":"explain"})["note"]
    for field in ("policy", "command_to_run", "private"):
        with pytest.raises(PermissionError):
            ask(dict(request(key), **{field:"PRIVATE_MARKER"}))
    assert plugin.profile.mode == "enforce" and plugin.journal.stats()["total"] == 2
    print("I03-I07 I11", key, second, out["note"], permanent["issues"][0]["advice"])


def test_i08(plugin):
    key = refused(plugin)
    for result in (dict(engine="docker", mode="enforce", fix={"R04":"tmpfs"}),
                   dict(engine="docker", mode="enforce", fix={"R01":"disable_privileged"})):
        a = Assistant(plugin.journal, lambda _:result)
        out = a.handle(1,"admin",request(key,"persistent"))
        assert out["model"] == "rejected" and out["source"] == "local"
        assert "именованный" in str(out) and "tmpfs" not in str(out)
        print("I08",key,out["model"],out["request_id"])


def test_j07_i12_i13(plugin):
    key = refused(plugin)
    before = plugin.journal.stats()
    payloads = []
    def test_api(payload):
        payloads.append(json.loads(payload))
        if len(payloads) > 1:
            raise OSError
        return good(payload)
    a = Assistant(plugin.journal, test_api)
    out = a.handle(1, "admin", request(key))
    assert out["model"] == "verified" and out["source"] == "simulation"
    hidden = a.handle(2, "operator", request(key))
    assert key not in str(hidden)
    failed = a.handle(1, "admin", request(key))
    assert failed["model"] == "unavailable" and failed["source"] == "local"
    assert payloads == [dict(engine="docker", mode="enforce", codes=["R04"],
                             gaps=[], retention="temporary")]*2
    with plugin.journal.transaction() as con:
        rows = list(con.execute("SELECT id,ts,check_id,source,outcome FROM explanations ORDER BY id"))
        assert [r[4] for r in rows] == ["verified","denied","unavailable"]
        assert rows[1][2] is None
        assert "MARKER" not in str(list(con.iterdump()))+str(out)+str(payloads)
    assert before == plugin.journal.stats()
    print("I12 I13", payloads[0], rows)


def test_j02_j03_j04_i10(plugin):
    db = plugin.journal
    api = Control(SimpleNamespace(journal=db, roles={1:"admin"}, profile=plugin.profile), plugin)
    def call(command, **params):
        return api.execute(1, dict(command=command, **params))
    assert call("violations") == []
    assert not any(call("stats").values())
    plugin(False, create({"SecurityOpt":["no-new-privileges","seccomp=unconfined"]}))
    with db.transaction() as con:
        con.execute("UPDATE checks SET ts=ts-?", (8*86400*10**9,))
    for _ in range(7):
        assert plugin(False, create())["Allow"]
    assert not plugin(False, create({"Privileged":True}))["Allow"]
    refused(plugin)
    refused(plugin, True)
    period = call("explain", days=7)
    interval = dict(since=period["since"], until=period["until"], op="create")
    stats = call("stats", **interval)
    assert period["hits"][0] == ("R04",2)
    assert dict(period["hits"]) == stats["hits"] == {"R01":1,"R04":2,"R05":1}
    assert [stats[k] for k in ("total","allowed","blocked","warnings","violations")] == [10,7,3,0,4]
    checks = call("violations", **interval)
    assert len(checks) == 3 and len(call("logs", **interval)) == 10
    call("explain", id=checks[0]["id"])
    assert call("stats", **interval) == stats
    print("J02-J04 I10",period,[c["id"] for c in checks])


@pytest.mark.parametrize("source,idx,retention", [
    ("podman","R05","temporary"),("containerd","R08","persistent")])
def test_i14_i15(plugin, source, idx, retention):
    db = plugin.journal
    api = Control(SimpleNamespace(journal=db, roles={1:"admin"}, profile=plugin.profile), plugin)
    obj = example(source)
    key = save(db, plugin.profile, source, obj["Id"], project(obj))
    before = db.stats()
    out = api.execute(1, request(key,retention))
    assert out["engine"] == source and out["mode"] == "audit" and out["action"] == "warn"
    assert out["gaps"][idx] and out["issues"][0]["code"] == "R04"
    if source=="containerd":
        assert out["client"]=="nerdctl" and "именованный" in str(out)
    else:
        assert "tmpfs" in str(out)
    assert db.stats() == before and not before["blocked"] and before["warnings"] == 1
    print("I14/I15",key,source,idx,out["issues"][0]["advice"],out["request_id"])


def test_m05(plugin):
    db = plugin.journal
    api = Control(SimpleNamespace(journal=db,roles={1:"admin"},profile=plugin.profile),plugin)
    obj = sample("c")
    obj["Config"]["User"] = "worker"
    obj["HostConfig"]["SecurityOpt"] = ["no-new-privileges"]
    row = save(db,plugin.profile,"docker",obj["Id"],project(obj))
    check, = api.execute(1, dict(command="logs",id=row))
    assert [r["code"] for r in check["rules"] if r["gap"]] == ["R05","R08"]
    assert sum(r["violated"] == 0 for r in check["rules"]) == 6
    assert db.stats(op="create")["total"] == db.stats()["violations"] == 0
    print("M05",row,"6 known, 2 unknown")


def test_f06(plugin):
    from statistics import median
    api = Control(SimpleNamespace(journal=plugin.journal, roles={1:"admin"},
                                  profile=plugin.profile), plugin)
    for delay in (0, 0.4):
        calls = []
        def provider(payload):
            calls.append(payload)
            time.sleep(delay)
            return good(payload)
        api.assistant = Assistant(plugin.journal, provider, limit=.2)
        event = create()
        for _ in range(10):
            assert plugin(False, event)["Allow"]
        samples = []
        for _ in range(100):
            start = time.perf_counter_ns()
            assert plugin(False, event)["Allow"]
            samples.append((time.perf_counter_ns() - start)/1e6)
        assert not calls and max(samples) < api.assistant.limit*1000
        print("F06",delay,"limit_ms",200,"median_ms",median(samples),
              "p95_ms",sorted(samples)[94],"max_ms",max(samples),"calls",len(calls))


def test_completions_transport(monkeypatch):
    from containerguard.cli import model
    sent = []
    class Fake:
        status = 200
        def __init__(self, host, timeout):
            assert host == "ai.api.cloud.yandex.net" and timeout == model.LIMIT
        def request(self, method, path, body, headers):
            assert method == "POST" and path == "/v1/chat/completions"
            assert headers["Authorization"].startswith("Api-Key ")
            payload = json.loads(body)
            assert payload["max_tokens"] == 300 and not payload["stream"]
            assert headers["OpenAI-Project"] == "example"
            assert headers["x-data-logging-enabled"] == "false"
            fmt = payload["response_format"]
            assert fmt["type"] == "json_schema"
            schema = fmt["json_schema"]["schema"]
            assert schema["required"] == ["engine","mode","R04"]
            assert schema["properties"]["R04"]["enum"] == ["tmpfs","named_volume"]
            sent.append(payload)
        def getresponse(self):
            return self
        finish = "stop"
        text = json.dumps(dict(engine="docker",mode="enforce",R04="tmpfs"))
        def read(self, size):
            return json.dumps({"choices":[{"finish_reason":self.finish,"message":{
                "role":"assistant","content":self.text}}]}).encode()
        def close(self):
            pass
    monkeypatch.setattr(model.http.client, "HTTPSConnection", Fake)
    send = model.yandex("gpt://example/example", "x"*40)
    card = dict(engine="docker", mode="enforce", codes=["R04"], retention="temporary", gaps=[])
    selected = {}
    assert model.select(card, send, selected=selected) == "verified"
    assert selected == {"R04":"tmpfs"}
    Fake.finish = "length"
    assert model.select(card, send) == "incomplete_response"
    Fake.finish = "stop"
    Fake.text = '{"engine":"docker","mode":"enforce","R04":"tmpfs","extra":"untrusted"}'
    assert model.select(card, send) == "rejected"
    Fake.text = '{"engine":"docker","mode":"enforce","R04":"tmpfs","R04":"tmpfs"}'
    assert model.select(card, send) == "invalid_response"
    assert len(sent)==4 and "x"*40 not in str(sent)
    for code, expected in ((401,"unauthenticated"), (403,"forbidden"),
                            (400,"invalid_request"), (429,"limited"), (503,"unavailable")):
        Fake.status = code
        before = len(sent)
        assert model.select(card,send) == expected
        assert len(sent) == before + 1
    Fake.status = 200
    Fake.read = lambda self, size: b'{"bad":"PRIVATE_MARKER"}'
    assert model.select(card,send) == "invalid_response"
    with pytest.raises(ValueError):
        model.yandex("http://invalid.local", "x"*40)


def test_p07(plugin, monkeypatch):
    from containerguard.authz import plugin as authz
    from containerguard.policies.profile import Profile
    original = authz.features
    modes = [("one","enforce"), ("two","audit"), ("three","enforce")]
    plugin.profile = Profile(*modes[0])
    def change(body):
        if body["User"] != "10003":
            plugin.profile = Profile(*modes[int(body["User"])-10000])
        return original(body)
    monkeypatch.setattr(authz, "features", change)
    for i, user in enumerate(["10001","10002","10003"]):
        data = {"User":user,"HostConfig":{"Binds":["/tmp/test:/work"],
                "CapDrop":["ALL"],"SecurityOpt":["no-new-privileges"]}}
        assert plugin(False,dict(create(),RequestBody=encoded(data)))["Allow"] == (i==1)
    rows = plugin.journal.list_checks()[::-1]
    assert [(r["version"],r["mode"]) for r in rows] == modes
    assert [r["action"] for r in rows] == ["deny","warn","deny"]
    for row in rows:
        print("P07",row["id"],row["ts"],row["version"],row["mode"],row["action"])
