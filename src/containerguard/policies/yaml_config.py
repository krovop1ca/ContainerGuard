"""One complete policy per regular file. Reject aliases, unknown fields and duplicate keys."""
import hashlib
import json
import os
import stat
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field

from .profile import Profile, RULE_IDS


class Loader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ValueError("aliases")
        return super().compose_node(parent, index)

    def construct_mapping(self, node, deep=False):
        result = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node)
            if type(key) is not str or key in result:
                raise ValueError("invalid or duplicate key")
            result[key] = self.construct_object(value_node, deep=True)
        return result


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Simple(Strict):
    id: Literal["R01", "R02", "R03", "R04", "R06", "R07", "R08"]
    enabled: bool = True


class User(Strict):
    id: Literal["R05"]
    enabled: bool = True
    allowed_uids: list[Annotated[int, Field(gt=0, le=2147483647)]] = Field(min_length=1)


class Policy(Strict):
    mode: Literal["enforce", "audit"] = "enforce"
    rules: list[Simple | User] = Field(min_length=8, max_length=8)


def parse(text):
    spec = Policy.model_validate(yaml.load(text, Loader=Loader))
    if len({r.id for r in spec.rules}) != 8:
        raise ValueError("repeated rule")
    uids = next(r.allowed_uids for r in spec.rules if isinstance(r, User))
    if len(set(uids)) != len(uids):
        raise ValueError("duplicate UID")
    disabled = frozenset(r.id for r in spec.rules if not r.enabled)
    # Keep the identity of pre-panel policies, regardless of YAML field order.
    content = ["r01-r08-v1", spec.mode, sorted(uids)]
    if disabled:
        content.append(sorted(disabled))
    key = json.dumps(content).encode()
    return Profile(hashlib.sha256(key).hexdigest()[:24], spec.mode, tuple(sorted(uids)), disabled)


def render(profile, enabled):
    """Only rule flags are editable. Take the rest from the active profile."""
    if (type(enabled) is not dict or set(enabled) != set(RULE_IDS)
            or any(type(value) is not bool for value in enabled.values())):
        raise ValueError("expected eight rule flags")
    lines = ["mode: " + profile.mode, "rules:"]
    for code in RULE_IDS:
        lines.extend(["  - id: " + code, "    enabled: " + str(enabled[code]).lower()])
        if code == "R05":
            lines.append("    allowed_uids: " + json.dumps(profile.allowed_uids))
    return "\n".join(lines) + "\n"


def load(path, *, owned=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o022:
            raise PermissionError("unsafe policy")
        if owned and info.st_uid != os.getuid():
            raise PermissionError("not policy owner")
        data = stream.read(65537)
        if len(data) > 65536:
            raise ValueError("too large")
        return parse(data.decode("utf-8"))
