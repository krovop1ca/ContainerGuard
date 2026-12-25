"""Only the server may apply a profile. Log the outcome before publication."""
import os
import json
import threading
import time

from .publication import ConfirmationRequired, VersionConflict, publish, recover
from .yaml_config import load, render


class Controller:
    def __init__(self, path, journal, roles):
        self.path = path
        self.journal = journal
        self.roles = dict(roles)
        self.lock = threading.RLock()
        self._profile = None
        self.reload(os.getuid(), initial=True)

    @property
    def profile(self):
        with self.lock:
            return self._profile

    def record(self, uid, operation, status, proposed=None):
        with self.lock, self.journal.transaction() as con:
            old = self._profile
            now = time.time_ns()
            if proposed is not None:
                con.execute("INSERT OR IGNORE INTO policy_versions VALUES(?,?,?,?)",
                            (proposed.version, proposed.mode,
                             json.dumps(proposed.allowed_uids), now))
                self.journal.save_flags(con, proposed.version, proposed.enabled)
            con.execute("""INSERT INTO admin_events
                (ts,uid,operation,previous,proposed,before_mode,after_mode,outcome)
                VALUES (?,?,?,?,?,?,?,?)""",
                (now, uid, operation, old.version if old else None,
                 proposed.version if proposed else None, old.mode if old else None,
                 proposed.mode if proposed else (old.mode if old else None), status))

    def _last_version(self):
        with self.journal.transaction() as con:
            row = con.execute("""SELECT proposed FROM admin_events
                WHERE outcome='ok' AND proposed IS NOT NULL AND operation IN
                    ('startup','reload','set-rules') ORDER BY id DESC LIMIT 1""").fetchone()
        return row[0] if row else None

    def reload(self, uid, initial=False, confirm=False):
        if not initial and self.roles.get(uid) != "admin":
            self.record(uid, "reload", "denied")
            raise PermissionError
        action = "startup" if initial else "reload"
        with self.lock:
            try:
                if initial:
                    last = self._last_version()
                    recover(self.path, last)
                new = load(self.path)
            except Exception:
                self.record(uid, action, "invalid")
                raise ValueError("Ошибка YAML или прав файла. Политика отклонена.") from None
            if initial:
                # Restart cannot approve a previously rejected disabling edit.
                needs_confirmation = new.disabled and last != new.version
            else:
                needs_confirmation = new.disabled - self._profile.disabled and confirm is not True
            if needs_confirmation:
                self.record(uid, action, "confirmation")
                raise ConfirmationRequired("Нужно подтвердить отключение правил")
            self.record(uid, action, "ok", new)
            self._profile = new
            return {"version": new.version, "mode": new.mode}

    def set_rules(self, uid, request):
        """One compare-and-swap. Neither UID, mode nor allowed UIDs come from the panel."""
        action = "set-rules"
        if self.roles.get(uid) != "admin":
            self.record(uid, action, "denied")
            raise PermissionError
        with self.lock:
            current = self._profile
            enabled = request.get("enabled")
            confirm = request.get("confirm", False)
            version = request.get("version")
            try:
                if (set(request) - {"command", "version", "enabled", "confirm"}
                        or type(confirm) is not bool or not isinstance(version, str)):
                    raise ValueError
                data = render(current, enabled)
                if version != current.version:
                    raise VersionConflict
                if not confirm and any(on and not enabled[k] for k, on in current.enabled.items()):
                    raise ConfirmationRequired
                if current.enabled == enabled:
                    if load(self.path) != current:
                        raise VersionConflict
                    return current
                self._profile = publish(self.path, current, data,
                                        lambda p: self.record(uid, action, "ok", p))
            except VersionConflict:
                self.record(uid, action, "conflict")
                raise
            except ConfirmationRequired:
                self.record(uid, action, "confirmation")
                raise
            except ValueError:
                self.record(uid, action, "invalid")
                raise
            return self._profile
