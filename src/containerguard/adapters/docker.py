"""Translate a complete Linux create request into safe policy inputs."""
import base64
import re
from urllib.parse import unquote

from containerguard.authz.server import decode


def operation(event):
    method = event["RequestMethod"]
    uri = event.get("RequestUri", event.get("RequestURI"))
    if not isinstance(uri, str) or not isinstance(method, str):
        raise ValueError("invalid envelope")
    if method != "POST":
        return None, None
    path = unquote(uri.split("?", 1)[0], errors="strict")
    path = re.sub(r"^/v[0-9]+\.[0-9]+/", "/", path)
    if not path.startswith("/") or "//" in path or "/../" in path or "/./" in path:
        raise ValueError("ambiguous path")
    path = path.rstrip("/")
    if path == "/containers/create":
        return "create", None
    match = re.fullmatch(r"/containers/([^/]+)/(start|restart)", path)
    if match:
        return match[2], match[1]
    return None, None


def payload(event, field="RequestBody"):
    return decode(base64.b64decode(event[field], validate=True))


def items(host, key):
    value = host.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("list required")
    return value


def short_mount(spec):
    if not isinstance(spec, str):
        raise ValueError("invalid bind syntax")
    parts = spec.split(":")
    if not 1 <= len(parts) <= 3 or not all(parts):
        raise ValueError("invalid bind syntax")
    if len(parts) == 1 and spec.startswith("/"):
        return "volume"
    if len(parts) < 2 or not parts[1].startswith("/"):
        raise ValueError("invalid bind destination")
    if parts[0].startswith("/"):
        return "bind"
    if re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*", parts[0]):
        return "volume"
    raise ValueError("ambiguous source")


def features(data):
    host = data["HostConfig"]
    if not isinstance(host, dict):
        raise ValueError("invalid host config")
    kinds = [short_mount(spec) for spec in items(host, "Binds")]
    for mount in items(host, "Mounts"):
        if not isinstance(mount, dict) or mount.get("Type") not in ("bind", "tmpfs", "volume"):
            raise ValueError("unknown mount type")
        kinds.append(mount["Type"])
    tmpfs = host.get("Tmpfs")
    if tmpfs is not None and not isinstance(tmpfs, dict):
        raise ValueError("invalid tmpfs")
    privileged = host.get("Privileged", False)
    network = host.get("NetworkMode", "")
    pid = host.get("PidMode", "")
    if type(privileged) is not bool or not isinstance(network, str) or not isinstance(pid, str):
        raise ValueError("invalid namespace or privileged")
    user = data.get("User", "")
    if not isinstance(user, str):
        raise ValueError("invalid user")
    raw_uid = user.partition(":")[0]
    uid = int(raw_uid) if re.fullmatch(r"[0-9]{1,10}", raw_uid) else None
    opts = items(host, "SecurityOpt")
    if not all(isinstance(value, str) for value in opts):
        raise ValueError("invalid security option")
    normalized = [value.replace(":", "=", 1) for value in opts]
    nnp = [value for value in normalized if value.partition("=")[0] == "no-new-privileges"]
    enabled = bool(nnp) and all(v in ("no-new-privileges", "no-new-privileges=true") for v in nnp)
    add, drop = items(host, "CapAdd"), items(host, "CapDrop")
    if not all(isinstance(cap, str) for cap in add + drop):
        raise ValueError("invalid capability")
    caps = bool(add) or not any(cap.upper() == "ALL" for cap in drop)
    unconfined = "seccomp=unconfined" in normalized
    return {"excess_caps": caps, "unconfined": unconfined,
            "uid": uid, "nnp": enabled, "bind": "bind" in kinds, "privileged": privileged,
            "network_host": network == "host", "pid_host": pid == "host"}
