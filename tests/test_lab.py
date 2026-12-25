"""Destructive cases are restricted to a new empty directory on the lab Engine."""
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import uuid

import pytest
import yaml

pytestmark = [
    pytest.mark.integration,
    pytest.mark.skipif(os.getenv("CG10_TEST") != "yes", reason="requires isolated cg10"),
]
BASE = Path("examples/compose.yaml")
DB = "file:.state/guard.sqlite3?mode=ro"


def command(*args, check=True, **extra):
    result = subprocess.run(args, timeout=40, capture_output=True, text=True,
                            env=dict(os.environ, **extra))
    if check and result.returncode:
        pytest.fail(result.stderr[:360])
    return result


def docker(*args):
    return command("docker", *args).stdout.strip()


def rows(after):
    con = sqlite3.connect(DB, uri=True)
    con.row_factory = sqlite3.Row
    try:
        return [dict(row) for row in con.execute("""
            SELECT c.rowid AS seq, id, c.ts, op, action, mode, version, status, object_id,
                (SELECT group_concat(code) FROM rule_results
                 WHERE check_id=c.id AND violated=1) AS violations
            FROM checks c LEFT JOIN engine_results ON check_id=c.id
            WHERE c.rowid>? ORDER BY c.rowid""", (after,))]
    finally:
        con.close()


@pytest.fixture
def lab(tmp_path):
    assert os.environ["DOCKER_HOST"] == "unix:///run/cg10-control/client.sock"
    assert not os.getenv("DOCKER_CONTEXT")
    assert docker("info", "-f", "{{.DockerRootDir}}") == "/var/lib/cg10-engine/data"
    assert json.loads(docker("info", "-f", "{{json .Plugins.Authorization}}")) == ["cg10"]
    rows(0)
    empty = tmp_path / "empty"
    empty.mkdir()
    return empty


def name():
    return "cg10-" + uuid.uuid4().hex[:12]


def denied(result, target, after, codes="R04"):
    assert result.returncode != 0, "unexpected admission: stop the test"
    assert not docker("ps", "-aq", "--filter", f"name=^/{target}$")
    decisions = rows(after)
    assert len(decisions) == 1
    row = decisions[0]
    assert (row["op"], row["action"], row["violations"]) == ("create", "deny", codes)
    assert row["id"] in result.stderr and all(c in result.stderr for c in codes.split(","))
    print("deny", target, row["id"], codes, "object absent")
    return row["seq"]


def accepted(result, target, after, uid=10001):
    assert result.returncode == 0, result.stderr[:360]
    assert f"UID={uid} GID={uid}\nWORK_OK" in docker("logs", target)
    assert docker("inspect", "-f", "{{.State.ExitCode}}", target) == "0"
    ref = docker("inspect", "-f", "{{.Id}}", target)
    pair = rows(after)
    assert [(r["op"], r["status"]) for r in pair] == [("create", 201), ("start", 204)]
    assert all(r["object_id"] == ref and r["action"] == "allow" for r in pair)
    print("allow", target, *(r["id"] for r in pair), ref, f"UID={uid} GID={uid} WORK_OK 0")


def test_d04(lab):
    target = name()
    before = max((r["seq"] for r in rows(0)), default=0)
    image = yaml.safe_load(BASE.read_text())["services"]["probe"]["image"]
    result = command(
        "docker", "run", "--pull=never", "--platform", "linux/amd64", "--name", target,
        "--restart=no", "--network", "none", "--user", "10001:10001", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges=true", "--mount", f"type=bind,src={lab},dst=/work",
        image, "/bin/sh", "-c", Path("examples/probe.sh").read_text().rstrip(),
        "probe", "10001", target, check=False,
    )
    after = denied(result, target, before)
    bad = rows(before)[0]
    safe = name()
    accepted(command("examples/run-probe.sh", PROBE_VALUE=safe), safe, after)
    for r in (bad, rows(after)[0]):
        api, = guard("logs", r["id"])
        assert api["ts"] == r["ts"] and api["version"] == r["version"]
        assert api["action"] == r["action"] and api["status"] == r["status"]
        assert api["mode"] == api["effective"] == "enforce" and api["source"] == "docker"
        assert api["object_id"] == r["object_id"]
        hits = [rule["code"] for rule in api["rules"] if rule["violated"]]
        assert hits == (["R04"] if r == bad else [])
        print("J01", r["ts"], r["version"], r["action"], r["id"])
    ok = guard("explain", rows(after)[0]["id"])
    assert not ok["issues"]
    assert command(".venv/bin/guard", "explain", "wrong", check=False).returncode


def compose(project, file):
    return command("docker", "compose", "-p", project, "-f", str(file),
                   "up", "--exit-code-from", "probe", check=False,
                   PROBE_UID="10001", PROBE_VALUE=project)


def invalid_mount(lab, long_form):
    doc = yaml.safe_load(BASE.read_text())
    probe = doc["services"]["probe"]
    del probe["tmpfs"]
    probe["volumes"] = [
        {"type": "bind", "source": str(lab), "target": "/work"}
        if long_form else f"{lab}:/work"
    ]
    return doc


def test_c04_a06(lab):
    file = lab.parent / "bind.yaml"
    before = max((r["seq"] for r in rows(0)), default=0)
    for long_form in (False, True):
        file.write_text(yaml.safe_dump(invalid_mount(lab, long_form)))
        project = name()
        before = denied(compose(project, file), project + "-probe-1", before)
    project = name()
    accepted(compose(project, BASE), project + "-probe-1", before)


def test_a09(lab):
    file = lab.parent / "invalid.yaml"
    file.write_text("services: [")
    before = max((r["seq"] for r in rows(0)), default=0)
    result = compose(name(), file)
    assert result.returncode and "yaml" in result.stderr.lower()
    assert not rows(before)
    print("A09: invalid yaml, no decisions")


def test_a07(lab):
    file = lab.parent / "two.yaml"
    doc = invalid_mount(lab, True)
    doc["services"]["peer"] = yaml.safe_load(BASE.read_text())["services"]["probe"]
    doc["services"]["probe"]["depends_on"] = ["peer"]
    file.write_text(yaml.safe_dump(doc))
    project = name()
    before = max((r["seq"] for r in rows(0)), default=0)
    result = compose(project, file)
    assert result.returncode
    assert not docker("ps", "-aq", "--filter", f"name=^/{project}-probe-1$")
    peer = project + "-peer-1"
    ref = docker("inspect", "-f", "{{.Id}}", peer)
    state = docker("inspect", "-f", "{{.State.Status}}", peer)
    decisions = rows(before)
    success, = (r for r in decisions if r["op"] == "create" and r["action"] == "allow")
    failure, = (r for r in decisions if r["action"] == "deny")
    assert failure["id"] in result.stderr and failure["violations"] == "R04"
    assert success["object_id"] == ref
    print("A07", project, success["id"], state, failure["id"], "R04 absent")


# Explicit opt-in for the pre-approved isolated negative series.
dangerous = pytest.mark.skipif(os.getenv("CG10_RULE_PAIRS") != "yes",
                               reason="additional confirmation required")


def cli_case(target, rule, empty):
    image = yaml.safe_load(BASE.read_text())["services"]["probe"]["image"]
    flags = ["--pull=never", "--platform", "linux/amd64", "--name", target, "--restart=no",
             "--network", "host" if rule == 2 else "none"]
    if rule != "missing":
        user = {5: "0", "double": "0", "named": "nobody"}.get(rule, "10001:10001")
        flags.extend(["--user", user])
    if rule != 7:
        flags.extend(["--cap-drop", "ALL"])
    if rule != 6:
        flags.extend(["--security-opt", "no-new-privileges=true"])
    flags.extend({1: ["--privileged"], 3: ["--pid", "host"],
                  8: ["--security-opt", "seccomp=unconfined"],
                  "add": ["--cap-add", "CHOWN"]}.get(rule, []))
    if rule in ("double", 4):
        flags.extend(["--mount", f"type=bind,src={empty},dst=/work"])
    else:
        flags.extend(["--tmpfs", "/work:rw,noexec,nosuid,nodev,size=1m,mode=1777"])
    return command("docker", "run", *flags, image, "/bin/sh", "-c",
                   Path("examples/probe.sh").read_text().rstrip(),
                   "probe", "10001", target, check=False)


def compose_case(project, rule, empty):
    doc = yaml.safe_load(BASE.read_text())
    probe = doc["services"]["probe"]
    if rule == 1:
        probe["privileged"] = True
    elif rule == 2:
        probe["network_mode"] = "host"
    elif rule == 3:
        probe["pid"] = "host"
    elif rule == 5:
        probe["user"] = "0"
    elif rule == 6:
        del probe["security_opt"]
    elif rule == 7:
        del probe["cap_drop"]
    elif rule == 8:
        probe["security_opt"].append("seccomp=unconfined")
    file = empty.parent / "case.yaml"
    file.write_text(yaml.safe_dump(doc))
    return compose(project, file)


def preflight():
    latest = rows(0)[-1]
    assert guard("status")["docker"] == "enforce" and guard("status")["authz"]
    with sqlite3.connect(DB, uri=True) as db:
        assert db.execute("SELECT COUNT(*) FROM rule_results WHERE check_id=?",
                          (latest["id"],)).fetchone() == (8,)


@dangerous
@pytest.mark.parametrize("client", ["D", "C"])
@pytest.mark.parametrize("rule", [1, 2, 3, 5, 6, 7, 8])
def test_pair(lab, client, rule):
    preflight()
    first, fixed = name(), name()
    runner = cli_case if client == "D" else compose_case
    suffix = "" if client == "D" else "-probe-1"
    print(f"{client}{rule:02d}", end=" ")
    before = rows(0)[-1]["seq"]
    result = runner(first, rule, lab)
    after = denied(result, first + suffix, before, f"R{rule:02d}")
    accepted(runner(fixed, 0, lab), fixed + suffix, after)


@dangerous
def test_boundaries(lab):
    preflight()
    seq = rows(0)[-1]["seq"]
    import time
    image = yaml.safe_load(BASE.read_text())["services"]["probe"]["image"]
    assert docker("image", "inspect", "-f", "{{.Config.User}}", image) == ""
    ids = []
    for case, expected in (("double", "R04,R05"), (4, "R04"), ("missing", "R05"),
                           ("named", "R05"), ("add", "R07")):
        target = name()
        print(case, end=" ")
        since = str(time.time_ns())
        seq = denied(cli_case(target, case, lab), target, seq, expected)
        ids.append(rows(seq-1)[0]["id"])
        stats = guard("stats", "--op", "create", "--since", since)
        assert [stats[k] for k in ("total", "blocked", "warnings", "allowed")] == [1,1,0,0]
        assert stats["hits"] == {code:1 for code in expected.split(",")}
        print("delta", since, stats["hits"])
        if case == 4:
            fixed = name()
            accepted(cli_case(fixed, 0, lab), fixed, seq)
            ids.append(rows(seq)[0]["id"])
            assert len(set(ids)) == 3
            seq = rows(0)[-1]["seq"]


def test_j09(lab):
    import time
    from containerguard.storage.journal import Journal

    target = name()
    result = cli_case(target, 0, lab)
    assert result.returncode == 0
    inspect = ("inspect", "-f", "{{.Id}} {{.State.StartedAt}} {{.State.Status}}", target)
    before = docker(*inspect)
    assert before.endswith(" exited")
    journal = Journal(".state/guard.sqlite3")
    since = time.time_ns()
    result = cli_case(target, 0, lab)
    until = time.time_ns()
    assert result.returncode == 125 and "conflict" in result.stderr.lower()
    assert docker(*inspect) == before
    def stamp(ns):
        return f"{ns // 10**9}.{ns % 10**9:09d}"
    events = docker("events", "--since", stamp(since), "--until", stamp(until),
                    "--filter", f"container={target}", "--format", "{{.Action}}")
    assert not events
    params = dict(since=since, until=until, subject=os.getuid())
    check, = journal.list_checks(**params)
    assert check["op"] == "create" and check["action"] == "allow"
    assert check["status"] == 409 and check["evidence"] == "gateway"
    assert check["object_id"] is None
    stats = journal.stats(**params)
    assert [stats[k] for k in ("allowed", "blocked", "warnings", "engine_errors",
                               "conflicts", "created", "errors")] == [1, 0, 0, 1, 1, 0, 0]
    assert stats["observed_starts"] == 0
    print("J09", target, before, since, until, check["id"], stats)


def guard(*args):
    return json.loads(command(".venv/bin/guard", *args).stdout)


@pytest.mark.skipif(os.getenv("CG10_POLICY") != "yes", reason="requires isolated policy file")
def test_policy_reload(lab):
    import time

    policy = Path(".state/policy.yaml")
    original = policy.read_text()
    assert original == Path("configs/policy.yaml").read_text()
    start = guard("status")
    assert start["authz"] and start["sqlite"] and start["docker"] == "enforce"
    assert len(guard("rules")["rules"]) == 8
    try:
        policy.write_text(original.replace("10001, 10002", "10001"))
        restricted = guard("reload")
        assert guard("rules")["allowed_uids"] == [10001]
        assert guard("status")["version"] == restricted["version"] == guard("rules")["version"]
        blocked = command("examples/run-probe.sh", PROBE_VALUE=name(), PROBE_UID="10002", check=False)
        assert blocked.returncode and "R05" in blocked.stderr
        print("P01", restricted["version"], rows(0)[-1]["id"])
        command("examples/run-probe.sh", PROBE_VALUE=name(), PROBE_UID="10001")
        policy.write_text(original)
        guard("reload")
        for bad in ("mode: audit\nrules: [", original.replace("R01", "R02"),
                    original + "other: 1", original.replace("  - id: R01\n", ""),
                    original.replace("enforce", "other")):
            policy.write_text(bad)
            assert command(".venv/bin/guard", "reload", check=False).returncode
            assert guard("status") == start
            if bad.startswith("mode: audit"):
                test_d04(lab)
        policy.write_text(original)
        # The approved empty tmp directory receives only the synthetic marker.
        lab.chmod(0o733)
        since = str(time.time_ns())
        for mode in ("enforce", "audit", "enforce"):
            if mode != "enforce" or policy.read_text().startswith("mode: audit"):
                policy.write_text(original.replace("enforce", mode))
                guard("reload")
            status = guard("status")
            assert status["pid"] == start["pid"] and status["docker"] == mode
            target = name()
            before = rows(0)[-1]["seq"]
            result = cli_case(target, 4, lab)
            if mode == "enforce":
                denied(result, target, before)
            else:
                assert result.returncode == 0 and "WORK_OK" in result.stdout
                create, launch = rows(before)
                assert create["action"] == "warn" and create["violations"] == "R04"
                assert launch["status"] == 204
                logged, = guard("logs", create["id"])
                assert "tmpfs" in logged["rules"][3]["advice"]
                print("P08", create["id"], launch["id"], launch["object_id"])
        stats = guard("stats", "--op", "create", "--since", since)
        print("P10", since, stats)
        assert [stats[k] for k in ("allowed", "blocked", "warnings", "violations")] == [1, 2, 1, 3]
        assert stats["hits"] == {"R04": 3}
        with sqlite3.connect(DB, uri=True) as db:
            changes = list(db.execute("""
                SELECT before_mode,after_mode,outcome FROM admin_events
                WHERE ts>=? AND operation='reload' ORDER BY id""", (int(since),)))
            assert changes == [("enforce", "audit", "ok"), ("audit", "enforce", "ok")]
    finally:
        policy.write_text(original)
        if guard("status") != start:
            guard("reload")
        assert guard("status") == start


def await_event(ref, event):
    import time
    for _ in range(25):
        state = guard("inspect", ref)
        if any(e["action"] == event for e in state["events"]):
            return state
        time.sleep(0.1)
    pytest.fail("missing event " + event)


def spawn(target, script, uid="10001"):
    image = yaml.safe_load(BASE.read_text())["services"]["probe"]["image"]
    return docker("run", "-d", "--pull=never", "--name", target,
                  "--network", "none", "--cap-drop", "ALL",
                  "--user", f"{uid}:{uid}", "--security-opt", "no-new-privileges=true",
                  "--tmpfs", "/work:rw,noexec,nosuid,nodev,size=1m,mode=1777",
                  image, "/bin/sh", "-c", script)


def test_lifecycle(lab):
    assert guard("status")["monitor"]
    import time
    since = str(time.time_ns())
    ref = spawn(name(), "sleep 20")
    state = await_event(ref, "start")
    assert state["features"] == state["snapshot"]
    assert state["snapshot"]["uid"] == 10001
    assert docker("inspect", "-f", "{{.Config.User}}", ref) == "10001:10001"
    host = json.loads(docker("inspect","-f","{{json .HostConfig}}",ref))
    assert not host["Privileged"] and host["NetworkMode"]=="none" and host["PidMode"]==""
    assert not host["Binds"] and "/work" in host["Tmpfs"] and not host["CapAdd"]
    assert host["CapDrop"]==["ALL"] and host["SecurityOpt"]==["no-new-privileges=true"]
    assert state["source"] == "docker" and state["object"] == ref
    assert len(state["snapshot_rules"]) == 8
    assert all(r["violated"] is False for r in state["snapshot_rules"])
    docker("stop", "-t", "1", ref)
    await_event(ref, "die")
    docker("rm", ref)
    state = await_event(ref, "destroy")
    assert [r["action"] for r in state["events"]] == ["create", "start", "die", "destroy"]
    stats = guard("stats", "--since", since)
    assert stats["created"] == stats["observed_starts"] == 1
    print("M01 M02", ref, state["origin"], state["events"])
    other = spawn(name(), "exit 7")
    assert docker("wait", other) == "7"
    state = await_event(other, "die")
    assert state["events"][-1]["exit_code"] == 7
    check, = guard("logs", state["origin"])
    assert check["status"] == 201 and check["action"] == "allow"
    assert [r["action"] for r in state["events"]] == ["create","start","die"]
    assert not guard("stats", "--since", since)["errors"]
    print("M04", other, state["origin"], state["events"])


@pytest.mark.skipif(os.getenv("CG10_POLICY") != "yes", reason="requires isolated policy file")
def test_recheck(lab):
    policy = Path(".state/policy.yaml")
    original = policy.read_text()
    assert original == Path("configs/policy.yaml").read_text()
    project = name()
    doc = yaml.safe_load(BASE.read_text())
    doc["services"]["probe"]["user"] = "10002:10002"
    file = lab.parent / "reuse.yaml"
    file.write_text(yaml.safe_dump(doc))
    env = {"PROBE_UID": "10002", "PROBE_VALUE": project}
    args = ("docker", "compose", "-p", project, "-f", str(file), "up", "--exit-code-from", "probe")
    assert "WORK_OK" in command(*args, **env).stdout
    previous = docker("inspect", "-f", "{{.Id}}", project + "-probe-1")
    stopped = spawn(name(), "exit 0", "10002")
    assert docker("wait", stopped) == "0"
    active = spawn(name(), "sleep 30", "10002")
    def meta(ref):
        return docker("inspect", "-f", "{{.State.Status}} {{.State.StartedAt}} {{.State.Pid}}", ref)
    try:
        policy.write_text(original.replace("10001, 10002", "10001"))
        version = guard("reload")["version"]
        for code, ref, op in (("L02", stopped, "start"), ("L03", active, "restart")):
            before = meta(ref)
            result = command("docker", op, ref, check=False)
            check = rows(0)[-1]
            assert result.returncode and "R05" in result.stderr
            assert meta(ref) == before
            assert check["version"] == version and check["op"] == op
            print(code, ref, before, check["id"])
        before = meta(previous)
        result = command(*args, check=False, **env)
        assert result.returncode and "R05" in result.stderr
        assert before == meta(previous)
        print("L04", previous, rows(0)[-1]["op"], rows(0)[-1]["id"])
    finally:
        policy.write_text(original)
        guard("reload")
        docker("stop", "-t", "1", active)


def test_create_start_and_recreate(lab):
    image = yaml.safe_load(BASE.read_text())["services"]["probe"]["image"]
    target = name()
    ref = docker("create", "--name", target, "--user", "10001:10001",
                 "--network", "none", "--cap-drop", "ALL",
                 "--security-opt", "no-new-privileges=true", "--tmpfs", "/work:mode=1777",
                 image, "/bin/sh", "-c", Path("examples/probe.sh").read_text(),
                 "probe", "10001", target)
    create = rows(0)[-1]
    assert docker("inspect", "-f", "{{.State.Status}}", ref) == "created"
    assert "WORK_OK" in docker("start", "-a", ref)
    launch = rows(0)[-1]
    assert create["op"] == "create" and launch["op"] == "start"
    assert launch["object_id"] == create["object_id"] == ref
    print("L01", ref, create["id"], launch["id"])

    file = lab.parent / "replace.yaml"
    project = name()
    file.write_text(BASE.read_text())
    assert compose(project, file).returncode == 0
    original = docker("inspect", "-f", "{{.Id}}", project + "-probe-1")
    file.write_text(yaml.safe_dump(invalid_mount(lab, True)))
    before = rows(0)[-1]["seq"]
    result = compose(project, file)
    failure, = rows(before)
    assert result.returncode and failure["id"] in result.stderr
    assert failure["op"] == "create" and failure["violations"] == "R04"
    remaining = docker("ps", "-aq", "--no-trunc", "--filter", f"label=com.docker.compose.project={project}")
    assert remaining in ("", original)
    print("L05", original, failure["id"], "retained" if remaining else "removed")


def test_start_group(lab):
    status = guard("status")
    rules = guard("rules")
    policy = yaml.safe_load(Path(".state/policy.yaml").read_text())
    assert [r["id"] for r in rules["rules"]] == [r["id"] for r in policy["rules"]]
    assert len(rules["rules"]) == 8 and all(
        r["condition"] and r["enabled"] and r["field"] for r in rules["rules"])
    assert rules["allowed_uids"] == policy["rules"][4]["allowed_uids"]
    assert status["version"] == rules["version"]
    assert status["authz"] and status["sqlite"] and status["monitor"]
    assert status["docker"] == rules["mode"] == policy.get("mode", "enforce") == "enforce"
    assert status["podman"]["mode"] == status["containerd"]["mode"] == "audit"
    print("S02", rules["version"], rules["allowed_uids"], "R01-R08 active")
    for case, uid in (("S03", 10001), ("S04", 10001), ("A04", 10002)):
        target = name()
        before = rows(0)[-1]["seq"]
        print(case, end=" ")
        if case == "S04":
            accepted(compose(target, BASE), target+"-probe-1", before)
        else:
            result = command("examples/run-probe.sh", PROBE_VALUE=target, PROBE_UID=str(uid))
            accepted(result, target, before, uid)
    help_text = command(".venv/bin/guard", "--help").stdout
    assert all(c in help_text for c in ("status", "rules", "reload", "logs", "violations",
                                        "inspect", "stats", "explain"))
    assert command(".venv/bin/guard", "unsupported", check=False).returncode


def test_i09(lab):
    import threading
    from concurrent.futures import ThreadPoolExecutor
    from containerguard.cli.assistant import Assistant
    from containerguard.storage.journal import Journal

    target = name()
    before = rows(0)[-1]["seq"]
    denied(cli_case(target, 4, lab), target, before)
    key = rows(0)[-1]["id"]
    waiting, done = threading.Event(), threading.Event()

    def slow(payload):
        waiting.set()
        done.wait(5)
        return {}

    a = Assistant(Journal(".state/guard.sqlite3"), slow, limit=2)
    try:
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(a.handle, os.getuid(), "admin", dict(id=key, retention="temporary"))
            assert waiting.wait(1)
            safe = name()
            before = rows(0)[-1]["seq"]
            accepted(cli_case(safe, 0, lab), safe, before)
            assert not result.done()
            out = result.result(timeout=3)
            assert out["source"] == "local" and out["model"] == "timeout"
            assert guard("status")["docker"] == "enforce"
            print("I09", key, out["source"], out["model"], out["request_id"])
    finally:
        done.set()


def test_f05(lab):
    from concurrent.futures import ThreadPoolExecutor
    import time
    preflight()
    first = rows(0)[-1]["seq"]
    since = time.time_ns()

    def group(group_id):
        output = []
        for i in range(5):
            rule = 4 if (group_id + i) % 2 else 0
            target = name()
            result = cli_case(target, rule, lab)
            if rule:
                assert result.returncode and "R04" in result.stderr
                assert not docker("ps","-aq","--filter", f"name=^/{target}$")
                key = result.stderr.split("ContainerGuard ")[1].split(":")[0]
                output.append(("deny",key))
            else:
                assert result.returncode == 0 and "WORK_OK" in result.stdout
                ref = docker("inspect", "-f", "{{.Id}}", target)
                assert docker("inspect", "-f", "{{.State.ExitCode}}", ref) == "0"
                output.append(("allow",ref))
        return output

    with ThreadPoolExecutor(max_workers=4) as pool:
        groups = list(pool.map(group,range(4)))
    saved = [r for r in rows(first) if r["op"] == "create"]
    assert len(saved) == len({r["id"] for r in saved}) == 20
    assert {item for g in groups for item in g} == {
        (r["action"], r["object_id"] or r["id"]) for r in saved}
    stats = guard("stats", "--since",str(since),"--op","create")
    assert [stats[k] for k in ("allowed","blocked","violations","errors","engine_errors")] == [10,10,10,0,0]
    assert stats["hits"] == {"R04":10}
    print("F05", since, stats)
    for row in saved:
        print("F05", row["id"], row["action"], row["object_id"] or "absent")


def test_j07(lab):
    image = yaml.safe_load(BASE.read_text())["services"]["probe"]["image"]
    before = rows(0)[-1]["seq"]
    marker = "CG10_SYNTHETIC_IGNORED_VALUE"
    target = name()
    result = command("docker","run","--name",target,"--pull=never","--network","none",
                     "--user","10001:10001","--cap-drop","ALL",
                     "--security-opt","no-new-privileges=true",
                     "--env","FAKE="+marker,"--label","description="+marker,
                     "--mount",f"type=bind,src={lab},dst=/work",
                     image,"/bin/sh","-c",Path("examples/probe.sh").read_text(),
                     "probe","10001",target,check=False)
    denied(result,target,before)
    key = rows(before)[0]["id"]
    details = guard("explain",key,"--retention","temporary")
    assert details["issues"][0]["code"] == "R04" and details["id"] == key
    assert marker not in str(details)+result.stderr+str(guard("logs",key))
    with sqlite3.connect(DB, uri=True) as db:
        assert all(marker not in line for line in db.iterdump())
    print("J07",key,details["request_id"],"clean")
