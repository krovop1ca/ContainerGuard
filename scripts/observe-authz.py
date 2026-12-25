"""Protocol experiment 04. Only for approved safe probes on the isolated daemon."""
import base64
import json
import re
import time
from pathlib import Path

from containerguard.authz.server import decode, serve

TRACE = Path(".state/trace.jsonl")


def observe(response, event):
    method = event["RequestMethod"]
    uri = (event.get("RequestURI") or event["RequestUri"]).partition("?")[0]
    route = re.sub(r"^/v[0-9]+\.[0-9]+", "", uri)
    action = route.rsplit("/", 1)[-1]
    result = {
        "keys": sorted(event) if not TRACE.exists() else [],
        "time": time.time_ns(),
        "response": response,
        "user": bool(event.get("User")),
        "authn": bool(event.get("UserAuthNMethod")),
        "code": event.get("ResponseStatusCode"),
        "op": "other",
    }
    if method == "POST" and route == "/containers/create":
        result["op"] = "create"
        data = decode(base64.b64decode(event.get("RequestBody") or "", validate=True))
        host = data["HostConfig"]
        keys = ("Binds", "Mounts", "SecurityOpt", "Tmpfs", "Privileged",
                "NetworkMode", "PidMode", "CapAdd", "CapDrop")
        result["fields"] = [k for k in keys if k in host]
        result["uid_set"] = bool(data.get("User"))
        if host.get("Privileged") or host.get("Binds") or host.get("Mounts"):
            return {"Allow": False, "Msg": "Unsupported lab input"}
        if response and event.get("ResponseBody"):
            reply = decode(base64.b64decode(event["ResponseBody"], validate=True))
            if re.fullmatch("[0-9a-f]{64}", reply.get("Id", "")):
                result["id"] = reply["Id"]
    elif method == "POST" and action in ("start", "restart"):
        result["op"] = action
        result["body"] = bool(event.get("RequestBody"))
        ref = route.split("/")[-2]
        if re.fullmatch("[0-9a-f]{64}", ref):
            result["id"] = ref
    elif route == "/_ping":
        result["op"] = "ping"
    with TRACE.open("a") as out:
        out.write(json.dumps(result) + "\n")
    return {"Allow": True}


if __name__ == "__main__":
    serve("/run/cg10-plugin/cg10.sock", observe)
