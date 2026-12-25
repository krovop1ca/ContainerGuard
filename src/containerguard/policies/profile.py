"""An immutable policy snapshot, shared across every rule of one decision."""
from dataclasses import dataclass

RULE_IDS = tuple(f"R{i:02d}" for i in range(1, 9))


@dataclass(frozen=True)
class Profile:
    version: str = "r01-r08-v1"
    mode: str = "enforce"
    allowed_uids: tuple[int, ...] = (10001, 10002)
    disabled: frozenset[str] = frozenset()

    def __post_init__(self):
        if self.mode not in ("audit", "enforce") or not self.version:
            raise ValueError("invalid mode or version")
        if type(self.disabled) is not frozenset or self.disabled.difference(RULE_IDS):
            raise ValueError("invalid rules")
        if type(self.allowed_uids) is not tuple or not self.allowed_uids or any(
            type(uid) is not int or not 1 <= uid <= 2147483647 for uid in self.allowed_uids
        ):
            raise ValueError("invalid UID")

    @property
    def enabled(self):
        return {code: code not in self.disabled for code in RULE_IDS}

    def active(self, findings):
        # Validation and parsing always run, even with no active policy rules.
        return tuple(r for r in findings if r.code not in self.disabled)

    def effective(self, source):
        if source not in ("docker", "podman", "containerd"):
            raise ValueError("invalid source")
        return self.mode if source == "docker" else "audit"

    def action(self, violations):
        if not violations:
            return "allow"
        return "warn" if self.mode == "audit" else "deny"
