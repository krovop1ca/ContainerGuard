"""Publish a validated YAML on the same filesystem as its rollback copy."""
import os
from pathlib import Path
import tempfile

from .yaml_config import load


class VersionConflict(ValueError):
    pass


class ConfirmationRequired(ValueError):
    pass


def _sync(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _backup(path):
    return path.with_name("." + path.name + ".rollback")


def recover(path, last_version):
    """A crash between rename and SQLite commit must not enable an uncommitted policy."""
    path = Path(path)
    backup = _backup(path)
    if not os.path.lexists(backup):
        return
    previous = load(backup, owned=True)
    current = load(path, owned=True)
    if current.version == last_version:
        backup.unlink()
    elif previous.version == last_version:
        os.replace(backup, path)
    else:
        raise VersionConflict("unexpected policy during recovery")
    _sync(path.parent)


def publish(path, current, data, record):
    """Caller holds the controller lock. Keep the old inode until SQLite commits."""
    path = Path(path)
    backup = _backup(path)
    fd, temp = tempfile.mkstemp(prefix=".cg-policy-", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        new = load(temp, owned=True)
        if load(path, owned=True) != current:
            raise VersionConflict
        os.link(path, backup, follow_symlinks=False)
        renamed = False
        try:
            _sync(path.parent)
            os.replace(temp, path)
            renamed = True
            _sync(path.parent)
            record(new)
        except BaseException:
            if renamed:
                os.replace(backup, path)
            else:
                backup.unlink()
            _sync(path.parent)
            raise
        # A leftover hard link after commit is safe. Recovery checks the DB.
        try:
            backup.unlink()
            _sync(path.parent)
        except OSError:
            pass
        return new
    finally:
        Path(temp).unlink(missing_ok=True)
