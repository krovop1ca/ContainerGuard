"""A small, data-only subset of docker run. No shell, Docker or registry calls."""
import re
import shlex

from containerguard.core.rules import evaluate
from .docker import features
from .launch import ENV_NAMES, MASK, TARGETS, image_name, render

# Leave room for the text and receipt in the control socket's 4096-byte message.
MAX_COMMAND = 1800
ALIASES = {"-e": "--env", "-u": "--user", "-p": "--publish", "--net": "--network"}
FLAGS = {"--privileged", "--read-only", "--rm"}
VALUES = {"--user", "--network", "--pid", "--cap-add", "--cap-drop", "--entrypoint",
          "--pull", "--env", "--security-opt", "--mount", "--tmpfs", "--publish"}
MULTIPLE = {"--env", "--mount", "--tmpfs", "--publish", "--security-opt"}
UID = r"[1-9][0-9]{0,9}"


def parse(command):
    """Reject other programs, operators, overrides and unrecognised switches."""
    if (not isinstance(command, str) or not 1 <= len(command) <= MAX_COMMAND or
            not re.fullmatch(r"""[a-zA-Z0-9_ ./=:@*,'"+-]+""", command)):
        raise ValueError
    tokens = shlex.split(command)
    if tokens[:2] != ["docker", "run"]:
        raise ValueError
    options = {}
    i = 2
    while i < len(tokens) and tokens[i].startswith("-"):
        key, sep, value = tokens[i].partition("=")
        key = ALIASES.get(key, key)
        i += 1
        if key in FLAGS and not sep:
            value = True
        elif key in VALUES:
            if not sep:
                if i == len(tokens):
                    raise ValueError
                value = tokens[i]
                i += 1
            if not value or value.startswith("-"):
                raise ValueError
        else:
            raise ValueError
        if key in MULTIPLE:
            options.setdefault(key, []).append(value)
        elif key in options:
            raise ValueError
        else:
            options[key] = value
    tail = tokens[i:]
    if (not tail or image_name(tail[0]) != tail[0] or
            tail[1:] not in ([], ["true"], [MASK])):
        raise ValueError
    return tokens, options, tail


def valid_request(command, run_as):
    """Revalidate the closed vocabulary in the transport, even for an old journal."""
    if not isinstance(run_as, str) or not re.fullmatch(f"{UID}(:{UID})?", run_as):
        return False
    try:
        tokens, opts, _ = parse(command)
    except ValueError:
        return False
    if (command != shlex.join(tokens) or "--tmpfs" in opts or "--pull" in opts
            or opts.get("--network") not in (None, "none", "host", "bridge", MASK)
            or opts.get("--pid") not in (None, "host")
            or opts.get("--cap-add") not in (None, MASK)
            or opts.get("--cap-drop") not in (None, "ALL")
            or opts.get("--entrypoint") not in (None, MASK)
            or not re.fullmatch(r"(?:[0-9]{1,10}|\*{3})(?::[0-9]{1,10}|:\*{3})?", opts.get("--user", MASK))):
        return False
    for opt in opts.get("--security-opt", []):
        if opt not in ("no-new-privileges=true", "no-new-privileges=false", "seccomp=unconfined"):
            return False
    for env in opts.get("--env", []):
        name, _, value = env.partition("=")
        if name not in ENV_NAMES | {MASK} or value != MASK:
            return False
    for mount in opts.get("--mount", []):
        kind, _, target = mount.removesuffix(",readonly").partition(",target=")
        if kind not in ("type=bind,source=***", "type=volume,source=***", "type=tmpfs") or target not in TARGETS | {MASK}:
            return False
    for port in opts.get("--publish", []):
        m = re.fullmatch(r"(?:(?:0\.0\.0\.0|127\.0\.0\.1|\*{3}):)?([1-9]\d{0,4}):([1-9]\d{0,4})/(tcp|udp)", port)
        if not m or max(int(m[1]), int(m[2])) > 65535:
            return False
    return True


def request_fields(shape):
    if shape:
        command = render(shape, None, corrected=False, for_model=True)
        if valid_request(command, shape["user"]):
            return {"command": command, "run_as": shape["user"]}
    return {}


def reviewable_command(card, command):
    """Display-only suggestion. Never pass arbitrary shell syntax or unmasked text."""
    if not valid_request(card.get("command"), card.get("run_as")):
        return None
    try:
        tokens, opts, tail = parse(command)
    except ValueError:
        return None
    # Apply the same vocabulary as on the outbound boundary. A result can be
    # safe to read while violating a rule. No new paths or env values are allowed.
    for spec in opts.pop("--tmpfs", []):
        target, _, flags = spec.partition(":")
        if target not in TARGETS | {MASK} or flags not in (
                "", "ro", "rw", "ro,noexec,nosuid,nodev", "rw,noexec,nosuid,nodev"):
            return None
    if opts.pop("--pull", "never") != "never":
        return None
    if opts.get("--user") in ("run_as", "root"):
        opts["--user"] = MASK
    normalized = ["docker", "run"]
    for key, value in opts.items():
        if key in FLAGS:
            normalized.append(key)
        else:
            for item in value if isinstance(value, list) else [value]:
                normalized.extend((key, item))
    safe = shlex.join(tokens)
    if len(safe) <= MAX_COMMAND and valid_request(shlex.join(normalized + tail), card["run_as"]):
        return safe
    return None


def storage(opts, retention, *, preserve=False):
    """Keep existing tmpfs mounts or accept the explicit hardened --tmpfs form."""
    mounts, tmpfs = [], []
    for spec in opts.get("--mount", []):
        if spec.startswith("type=bind,"):
            if retention == "persistent":
                spec = spec.replace("type=bind,", "type=volume,", 1)
            elif retention != "temporary":
                raise ValueError
        if spec.startswith("type=volume,") or (preserve and spec.startswith("type=tmpfs,")):
            mounts.append(spec)
        else:
            path = spec.partition(",target=")[2].partition(",")[0]
            access = "ro" if spec.endswith(",readonly") else "rw"
            tmpfs.append(f"{path}:{access},noexec,nosuid,nodev")
    return mounts, tmpfs


def checked_command(card, command):
    """Preserve the model's argv order, re-quote tokens and check all eight rules."""
    if not valid_request(card.get("command"), card.get("run_as")):
        return None
    try:
        _, before, tail = parse(card["command"])
        tokens, after, actual_tail = parse(command)
        variants = [storage(before, card["retention"], preserve=keep) for keep in (True, False)]
    except ValueError:
        return None
    # These options are application data. A model may not invent or replace them.
    if actual_tail != tail or any(before.get(k) != after.get(k) for k in
                                  ("--env", "--entrypoint", "--rm", "--read-only")):
        return None
    ports = ["127.0.0.1:" + p.split(":", 1)[-1] if p.count(":") == 2
             else "127.0.0.1:" + p for p in before.get("--publish", [])]
    network = before.get("--network")
    if network == "host":
        network = "bridge" if ports else "none"
    allowed_user = card["run_as"]
    users = {allowed_user}
    if ":" not in allowed_user:
        users.add(f"{allowed_user}:{allowed_user}")
    mounts, tmpfs = after.get("--mount", []), after.get("--tmpfs", [])
    if (after.get("--network") != network or after.get("--user") not in users
            or after.get("--pull", "never") != "never" or after.get("--publish", []) != ports
            or (mounts, tmpfs) not in variants
            or "--pid" in after or after.get("--security-opt") not in (
                ["no-new-privileges=true"], ["no-new-privileges"])):
        return None
    # Evaluate the parsed suggestion through the same adapter and rules as Docker AuthZ.
    host = dict(Privileged="--privileged" in after, NetworkMode=after.get("--network", ""),
                PidMode=after.get("--pid", ""), SecurityOpt=after["--security-opt"],
                CapDrop=[after.get("--cap-drop", "")],
                CapAdd=[after["--cap-add"]] if "--cap-add" in after else [],
                Mounts=[{"Type": m.partition(",")[0].removeprefix("type=")} for m in mounts])
    facts = features({"User": after["--user"], "HostConfig": host})
    approved_uid = int(card["run_as"].partition(":")[0])
    if any(item.violated for item in evaluate(facts, (approved_uid,))):
        return None
    safe = shlex.join(tokens)
    return safe if len(safe) <= MAX_COMMAND else None
