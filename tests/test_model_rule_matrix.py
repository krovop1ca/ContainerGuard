"""Reproduce the panel pairs and other Docker create requests without running them."""
from containerguard.adapters.docker import features
from containerguard.adapters.launch import BUSYBOX, project
from containerguard.adapters.model_command import request_fields, checked_command
from containerguard.core.rules import evaluate
from containerguard.cli.model import command_instructions
from containerguard.cli.model import checked_answer, FIX

RULES = tuple(f"R0{i}" for i in range(1,9))
IMAGES = ("nginx:1.27-alpine", "httpd", "debian:bookworm", "postgres:16",
          "alpine:3.20", "python:3.12-slim", "redis:7", "ubuntu:24.04")
MARKER = "SYNTHETIC_OMIT"


def sample(rule, extra=False, corrected=False):
    """Data for a disposable database only. Never invoke Docker with these inputs."""
    host = dict(NetworkMode="none", CapDrop=["ALL"], SecurityOpt=["no-new-privileges=true"])
    data = dict(Image=BUSYBOX, Cmd=["true"], User="10001:10001", HostConfig=host)
    if extra:
        data.update(Image=IMAGES[RULES.index(rule)], User="10002")
        if rule == "R01":
            data.update(Env=["TOKEN="+MARKER])
        elif rule == "R02":
            host["PortBindings"] = {"80/tcp":[dict(HostIp="127.0.0.1",HostPort="8081")]}
        elif rule == "R03":
            host["ReadonlyRootfs"] = True
        elif rule == "R04":
            data["Env"] = ["POSTGRES_PASSWORD="+MARKER]
        elif rule == "R05":
            host["AutoRemove"] = True
        elif rule == "R06":
            host["NetworkMode"] = "bridge"
        elif rule == "R07":
            host["Tmpfs"] = {"/data":"rw,noexec,nosuid,nodev"}
        else:
            host["Binds"] = ["cache:/cache:ro"]
    else:
        host["Tmpfs"] = {"/work":"rw,noexec,nosuid,nodev,size=1m,mode=1777"}
    if corrected:
        host["AutoRemove"] = True
        data["Cmd"] = ["sh","-c",f"echo {rule}_OK > /work/result && cat /work/result"]
        return data
    for code in (RULES if rule == "all" else [rule]):
        if code=="R01":
            host["Privileged"] = True
        elif code=="R02":
            host["NetworkMode"] = "host"
        elif code=="R03":
            host["PidMode"] = "host"
        elif code=="R04":
            host.pop("Tmpfs",None)
            host["Mounts"] = [dict(Type="bind",Source="/"+MARKER,ReadOnly=not extra,
                                  Target="/var/lib/postgresql/data" if extra else "/work")]
        elif code=="R05":
            data["User"] = "0:0" if not extra else "0"
        elif code=="R06":
            host["SecurityOpt"] = ["no-new-privileges=false"] if extra else []
        elif code=="R07":
            if extra:
                host["CapAdd"] = ["CHOWN"]
            else:
                host.pop("CapDrop")
        elif code=="R08":
            host["SecurityOpt"].append("seccomp=unconfined")
    return data


def cases():
    for extra in [False, True]:
        for rule in RULES:
            retention = ("persistent" if extra else "temporary") if rule=="R04" else None
            yield ("extra-" if extra else "panel-")+rule, sample(rule,extra), [rule], retention
    yield "all", sample("all"), list(RULES), "persistent"


def test_rejections_and_corrected_pairs():
    for rule in RULES:
        assert not any(f.violated for f in evaluate(features(sample(rule,corrected=True))))
    for label, data, codes, retention in cases():
        assert [f.code for f in evaluate(features(data)) if f.violated] == codes, label
        card = dict(request_fields(project(data, (10001,10002))), retention=retention)
        assert card["command"].startswith("docker run ") and MARKER not in str(card)
        instructions = command_instructions(dict(card,codes=codes))
        assert "--user " + card["run_as"] in instructions and MARKER not in instructions
        if "R02" in codes:
            assert ("--network bridge" if label=="extra-R02" else "--network none") in instructions
        if "R04" in codes:
            assert ("--tmpfs /work:ro" if retention=="temporary" else "type=volume") in instructions
        assert checked_command(card, card["command"]) is None, label


def test_safe_r05_variants_with_tmpfs_and_other_user():
    data = sample("R05")
    card = dict(request_fields(project(data,(10001,10002))), retention=None)
    for user in ("10001","10001:10001"):
        command = card["command"].replace("0:0", user)
        assert checked_command(card,command) == command
    unknown = card["command"].replace("0:0","10001:0")
    assert checked_command(card,unknown) is None


def test_valid_synthetic_suggestions_for_every_input():
    """Local positive controls, independent of the model and of the fallback renderer."""
    for label, data, codes, retention in cases():
        card = dict(request_fields(project(data,(10001,10002))), retention=retention,
                    engine="docker", mode="enforce", codes=codes, gaps=[])
        params = {
            "extra-R01": "--network none --env 'TOKEN=***'",
            "extra-R02": "--network bridge -p 127.0.0.1:8081:80/tcp",
            "extra-R03": "--read-only --network none",
            "extra-R04": ("--network none -e 'POSTGRES_PASSWORD=***' "
                          "--mount 'type=volume,source=***,target=/var/lib/postgresql/data'"),
            "extra-R05": "--rm --network none",
            "extra-R06": "--network bridge",
            "extra-R07": "--network none --mount type=tmpfs,target=/data",
            "extra-R08": "--network none --mount 'type=volume,source=***,target=/cache,readonly'",
            "panel-R04": "--network none --tmpfs /work:ro,noexec,nosuid,nodev",
            "all": "--network none --mount 'type=volume,source=***,target=/work,readonly'",
        }.get(label,"--network none --mount type=tmpfs,target=/work")
        command = (f"docker run {params} --security-opt no-new-privileges=true "
                   f"--cap-drop ALL --user {card['run_as']} {data['Image']} true")
        choice = "tmpfs" if retention=="temporary" else "named_volume"
        answer = dict(engine="docker",mode="enforce",fix={c:FIX.get(c,choice) for c in codes},
                      text=dict(cause="Контрольный пример отказа.", check="Проверьте разрешение в журнале.",
                                advice="Укажите tmpfs." if retention=="temporary" else
                                "Выберите именованный том." if retention else "Исправьте параметры запуска."),
                      command=command)
        assert checked_answer(card,answer)==answer, label
