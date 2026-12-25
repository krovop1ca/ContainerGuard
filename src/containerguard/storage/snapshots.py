"""Persist audit-only assessments separately from Engine outcomes."""
import json
import os
import re
import time
import uuid

from containerguard.adapters.snapshot import CLIENT, GAPS, validate
from containerguard.core.rules import audit_snapshot

SCOPE = {"docker": "cg10", "podman": f"rootless:{os.getuid()}", "containerd": "cg10-audit"}


def setup(db):
    with db.transaction() as con:
        con.executescript("""
            CREATE TABLE IF NOT EXISTS samples (
                check_id TEXT PRIMARY KEY REFERENCES checks(id), facts TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS adapter_state (
                source TEXT PRIMARY KEY, ts INTEGER NOT NULL, state TEXT NOT NULL
            );
        """)


def health(db):
    with db.transaction() as con:
        rows = {src: (ts, state) for src, ts, state in con.execute("SELECT * FROM adapter_state")}
    return {s: dict(mode="audit", client=CLIENT[s], scope=SCOPE[s],
                    ts=rows.get(s, (None,))[0],
                    last=rows.get(s, (None, "no sample"))[1])
            for s in ("podman", "containerd")}


def save(db, profile, source, ref, facts):
    if not re.fullmatch("[a-f0-9]{64}", ref):
        raise ValueError
    ts = time.time_ns()
    key = uuid.uuid4().hex
    with db.transaction() as con:
        con.execute("INSERT OR REPLACE INTO adapter_state VALUES(?,?,?)",
                    (source, ts, "inspect unavailable" if facts is None else "ok"))
        if facts is None:
            return None
        validate(facts)
        gaps = {f: reason for f, reason in GAPS.items() if f not in facts}
        results = profile.active(audit_snapshot(facts, gaps, profile.allowed_uids))
        action = "warn" if any(r.violated for r in results) else "observed"
        db.save_flags(con, profile.version, profile.enabled)
        con.execute("""INSERT INTO checks
            (id,ts,source,scope,op,version,mode,effective,action,ref)
            VALUES(?,?,?,?,'snapshot',?,?,'audit',?,?)""",
            (key, ts, source, SCOPE[source], profile.version, profile.mode, action, ref))
        con.execute("INSERT INTO samples VALUES(?,?)", (key, json.dumps(facts)))
        for r in results:
            field = {"R04": "Mounts/HostConfig.Binds", "R05": "Config.User"}.get(r.code, r.field)
            con.execute("INSERT INTO rule_results VALUES(?,?,?,?,?)",
                        (key, r.code, field, int(bool(r.violated)), r.reason if r.violated else ""))
            if r.violated is None:
                con.execute("INSERT INTO gaps VALUES(?,?,?)", (key, r.code, r.reason))
    return key


def inspect(db, source, ref):
    with db.transaction() as con:
        sample = con.execute("""SELECT id,facts FROM checks JOIN samples ON check_id=id
            WHERE source=? AND scope=? AND ref=? ORDER BY ts DESC LIMIT 1""",
            (source, SCOPE[source], ref)).fetchone()
    if not sample:
        raise PermissionError
    row, = db.list_checks(key=sample[0])
    return dict(row, client=CLIENT[source], object=ref, snapshot=json.loads(sample[1]),
                basis="inspect")
