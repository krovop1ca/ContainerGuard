"""Only explicit Unix principals may query the control API. No Engine grants."""
import os
import stat

from containerguard.authz.server import decode


def roles(path):
    assignments = {os.getuid(): "admin"}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    except FileNotFoundError:
        return assignments
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0, os.getuid()) or info.st_mode & 0o077:
            raise PermissionError
        data = decode(file.read(4097))
        if info.st_size > 4096:
            raise ValueError("role configuration too large")
    for key, role in data.items():
        uid = int(key)
        if not 0 < uid < 2**31 or str(uid) != key or uid in assignments:
            raise ValueError("invalid principal")
        if role not in ("operator", "reviewer"):
            raise ValueError("unknown role")
        assignments[uid] = role
    return assignments
