"""Policy checks independent of HTTP and storage."""
from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    code: str
    field: str
    violated: bool | None
    reason: str


def evaluate(facts, allowed_uids=(10001, 10002)):
    if type(facts["bind"]) is not bool:
        raise ValueError("incomplete R04")
    return (
        Finding("R01", "HostConfig.Privileged", facts["privileged"], "Привилегированный режим"),
        Finding("R02", "HostConfig.NetworkMode", facts["network_host"], "Сеть хоста"),
        Finding("R03", "HostConfig.PidMode", facts["pid_host"], "Пространство PID хоста"),
        Finding("R04", "HostConfig.Binds/Mounts", facts["bind"],
                "Прямое подключение каталога узла (bind)"),
        Finding("R05", "User", facts["uid"] not in allowed_uids,
                "Требуется явный разрешённый числовой UID"),
        Finding("R06", "HostConfig.SecurityOpt", not facts["nnp"],
                "Требуется no-new-privileges"),
        Finding("R07", "HostConfig.CapDrop/CapAdd", facts["excess_caps"],
                "Требуется сброс ALL без добавления прав"),
        Finding("R08", "HostConfig.SecurityOpt", facts["unconfined"],
                "Явное отключение seccomp"),
    )


FIELDS = (
    "privileged", "network_host", "pid_host", "bind", "uid", "nnp",
    "excess_caps", "unconfined",
)


def audit_snapshot(facts, gaps, allowed_uids=(10001, 10002)):
    """Source adapters explicitly label missing or ambiguous observations."""
    partial = {field: facts.get(field, False) for field in FIELDS}
    missing = {field for field in FIELDS if field not in facts or field in gaps}
    for field in missing:
        partial[field] = False
    return tuple(
        Finding(r.code, r.field, None, gaps.get(field, "Нет поля " + r.field))
        if field in missing else r
        for field, r in zip(FIELDS, evaluate(partial, allowed_uids), strict=True)
    )
