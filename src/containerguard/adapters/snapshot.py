"""Map one trusted inspect response. Never forward commands, labels or paths."""
import json
import re
import sys

from containerguard.adapters.docker import short_mount
from containerguard.core.rules import FIELDS

CLIENT = {"podman": "podman", "containerd": "nerdctl", "docker": "docker"}
GAPS = dict(zip(FIELDS, (
    "Нет явного Privileged", "Неизвестен NetworkMode", "Неизвестен PidMode",
    "Не подтверждён состав Mounts", "Нет числового Config.User",
    "Нет явного no-new-privileges", "Исходный CapDrop ALL или CapAdd не подтверждён",
    "Режим seccomp не подтверждён",
), strict=True))


def strings(value):
    return type(value) is list and all(isinstance(s, str) for s in value)


def project(obj):
    h = obj["HostConfig"]
    f = {}
    if type(h.get("Privileged")) is bool:
        f["privileged"] = h["Privileged"]
    for field, attr in (("network_host", "NetworkMode"), ("pid_host", "PidMode")):
        val = h.get(attr)
        if isinstance(val, str) and val in ("host", "private", "none", "bridge", "default"):
            f[field] = val == "host"
    mounts = obj.get("Mounts")
    kinds = [m.get("Type") for m in mounts] if type(mounts) is list else []
    binds = h.get("Binds") or []
    if strings(binds):
        kinds.extend(short_mount(x) for x in binds)
        if "bind" in kinds:
            f["bind"] = True
        elif type(mounts) is list and all(t in ("volume", "tmpfs") for t in kinds):
            f["bind"] = False
    user = obj.get("Config", {}).get("User")
    if isinstance(user, str) and re.fullmatch(r"[0-9]{1,10}(:[^:]+)?", user):
        f["uid"] = int(user.split(":")[0])
    opts = h.get("SecurityOpt")
    if strings(opts):
        values = [o.replace(":", "=", 1) for o in opts]
        if "no-new-privileges=false" in values:
            f["nnp"] = False
        elif {"no-new-privileges", "no-new-privileges=true"}.intersection(values):
            f["nnp"] = True
        if "seccomp=unconfined" in values:
            f["unconfined"] = True
        elif "seccomp=default" in values or "seccomp=builtin" in values:
            f["unconfined"] = False
    add, drop = h.get("CapAdd"), h.get("CapDrop")
    if strings(add) and add:
        f["excess_caps"] = True
    elif add == [] and strings(drop) and "ALL" in drop:
        f["excess_caps"] = False
    return f


def validate(facts):
    if type(facts) is not dict or set(facts) - set(FIELDS):
        raise ValueError
    for field, value in facts.items():
        if field == "uid":
            if type(value) is not int or not 0 <= value < 2**32:
                raise ValueError
        elif type(value) is not bool:
            raise ValueError


def main():
    from containerguard.cli.main import request
    source, ref = sys.argv[1:]
    if source not in ("podman", "containerd") or not re.fullmatch("[a-f0-9]{64}", ref):
        return 2
    data = {"command": "snapshot", "source": source, "id": ref}
    try:
        raw = sys.stdin.buffer.read(2**21 + 1)
        if len(raw) > 2**21:
            raise ValueError
        obj, = json.loads(raw)
        if obj["Id"] != ref:
            raise ValueError
        facts = project(obj)
        validate(facts)
        data["facts"] = facts
    except (ValueError, KeyError, TypeError, AttributeError):
        data["unavailable"] = True
    reply = request(data)
    if not reply["ok"] or "unavailable" in data:
        print("Снимок недоступен", file=sys.stderr)
        return 1
    print(json.dumps(reply["data"], ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
