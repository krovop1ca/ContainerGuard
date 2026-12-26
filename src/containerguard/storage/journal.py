"""One host, one SQLite journal. No raw requests or container names."""
import json
import sqlite3
import time
from contextlib import contextmanager

from containerguard.policies.profile import RULE_IDS
from .migration import MIGRATE_2, VERIFIED_EXPLANATION_ANSWERS

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    id TEXT PRIMARY KEY, ts INTEGER NOT NULL, source TEXT NOT NULL, op TEXT NOT NULL,
    version TEXT NOT NULL, mode TEXT NOT NULL, effective TEXT NOT NULL,
    action TEXT NOT NULL, error TEXT, ref TEXT, correlation TEXT
);
CREATE INDEX IF NOT EXISTS pending ON checks(correlation);
CREATE TABLE IF NOT EXISTS rule_results (
    check_id TEXT REFERENCES checks(id), code TEXT, field TEXT NOT NULL,
    violated INTEGER NOT NULL, reason TEXT NOT NULL, PRIMARY KEY(check_id,code)
);
CREATE TABLE IF NOT EXISTS engine_results (
    check_id TEXT PRIMARY KEY REFERENCES checks(id), ts INTEGER NOT NULL,
    status INTEGER, object_id TEXT
);
CREATE TABLE IF NOT EXISTS objects (
    id TEXT PRIMARY KEY, facts TEXT NOT NULL, origin TEXT NOT NULL REFERENCES checks(id)
);
"""


class Journal:
    def __init__(self, path):
        self.path = path
        with self.transaction() as con:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if version not in (0, 1, 2):
                raise ValueError("unsupported schema")
            if version < 2:
                con.executescript("BEGIN IMMEDIATE;" + SCHEMA + MIGRATE_2)
            # Additive extension. The pre-panel v2 reader can still open this DB.
            con.execute("""CREATE TABLE IF NOT EXISTS policy_rule_state (
                version TEXT PRIMARY KEY, enabled TEXT NOT NULL
            )""")
            con.execute(VERIFIED_EXPLANATION_ANSWERS)
            con.execute("""CREATE TABLE IF NOT EXISTS launch_previews (
                check_id TEXT PRIMARY KEY REFERENCES checks(id), shape TEXT NOT NULL
            )""")
            columns = {r[1] for r in con.execute("PRAGMA table_info(verified_explanation_answers)")}
            if "model_text" not in columns:
                con.execute("ALTER TABLE verified_explanation_answers ADD COLUMN model_text TEXT")
            if "model_command" not in columns:
                con.execute("ALTER TABLE verified_explanation_answers ADD COLUMN model_command TEXT")
            if "command_review" not in columns:
                con.execute("ALTER TABLE verified_explanation_answers ADD COLUMN command_review TEXT")
            con.execute("""CREATE INDEX IF NOT EXISTS explanations_verified_yandex
                ON explanations(check_id,id DESC)
                WHERE source='yandex' AND outcome='verified'""")

    @staticmethod
    def save_flags(con, version, enabled):
        con.execute("INSERT OR IGNORE INTO policy_rule_state(version,enabled) VALUES (?,?)",
                    (version, json.dumps(enabled)))

    @contextmanager
    def transaction(self):
        con = sqlite3.connect(self.path, timeout=1.5)
        try:
            con.execute("PRAGMA foreign_keys=ON")
            with con:
                yield con
        finally:
            con.close()

    def record(self, key, op, version, mode, action, error, ref, correlation, results,
               subject=None, enabled=None, preview=None):
        with self.transaction() as con:
            if enabled is not None:
                self.save_flags(con, version, enabled)
            con.execute("INSERT INTO checks(id,ts,source,op,version,mode,effective,action,error,ref,correlation,subject) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                        (key, time.time_ns(), "docker", op, version, mode, mode,
                         action, error, ref, correlation, subject))
            con.executemany("INSERT INTO rule_results VALUES(?,?,?,?,?)", [
                (key, r.code, r.field, r.violated, r.reason if r.violated else "")
                for r in results
            ])
            if preview is not None:
                con.execute("INSERT INTO launch_previews VALUES (?,?)",
                            (key, json.dumps(preview, separators=(",", ":"))))

    def launch_preview(self, key):
        with self.transaction() as con:
            row = con.execute("SELECT shape FROM launch_previews WHERE check_id=?", (key,)).fetchone()
        return json.loads(row[0]) if row else None

    def lookup(self, ref):
        with self.transaction() as con:
            row = con.execute("SELECT facts FROM objects WHERE id=?", (ref,)).fetchone()
            if row is None:
                raise ValueError("unconfirmed object")
            return row[0]

    def complete(self, correlation, status, ref, facts):
        with self.transaction() as con:
            con.execute("BEGIN IMMEDIATE")
            rows = con.execute(
                "SELECT id FROM checks WHERE correlation=?", (correlation,)
            ).fetchall()
            con.execute("UPDATE checks SET correlation=NULL WHERE correlation=?", (correlation,))
            if len(rows) != 1:
                return False
            key = rows[0][0]
            con.execute("INSERT INTO engine_results(check_id,ts,status,object_id) VALUES(?,?,?,?)",
                        (key, time.time_ns(), status, ref))
            if facts is not None:
                con.execute("INSERT INTO objects VALUES(?,?,?)", (ref, facts, key))
            return True

    def list_checks(self, *, since=0, until=2**63 - 1, subject=None, op=None,
                    key=None, violations=False, limit=100):
        with self.transaction() as con:
            con.row_factory = sqlite3.Row
            found = con.execute("""
                SELECT c.id,c.ts,c.op,c.source,c.scope,c.version,c.mode,c.effective,
                       c.action,c.error,c.ref,e.status,e.object_id,e.evidence,p.enabled
                FROM checks c LEFT JOIN engine_results e ON c.id=e.check_id
                LEFT JOIN policy_rule_state p ON p.version=c.version
                WHERE c.ts>=? AND c.ts<? AND (? IS NULL OR c.subject=?)
                    AND (? IS NULL OR c.op=?) AND (? IS NULL OR c.id=?)
                    AND (?=0 OR c.action IN ('deny','warn'))
                ORDER BY c.ts DESC,c.rowid DESC LIMIT ?""",
                (since, until, subject, subject, op, op, key, key, violations, limit))
            result = []
            for row in found:
                rules = con.execute("""
                    SELECT r.code,r.field,CASE WHEN g.reason IS NULL THEN r.violated END AS violated,r.reason,g.reason AS gap
                    FROM rule_results r LEFT JOIN gaps g USING(check_id,code)
                    WHERE r.check_id=? ORDER BY r.code""", (row["id"],))
                enabled = json.loads(row["enabled"]) if row["enabled"] else {
                    code: row["version"] != "r04-v1" or code == "R04" for code in RULE_IDS}
                result.append(dict(row, enabled=enabled, rules=[dict(r) for r in rules]))
            return result

    def stats(self, *, since=0, until=2**63 - 1, subject=None, op=None):
        params = (since, until, subject, subject, op, op)
        subset = """
            WITH selected AS (
                SELECT * FROM checks WHERE ts>=? AND ts<?
                  AND (? IS NULL OR subject=?) AND (? IS NULL OR op=?)
            ) """
        with self.transaction() as con:
            con.row_factory = sqlite3.Row
            con.execute("BEGIN")
            row = con.execute(subset + """
                SELECT COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE action IN ('allow','warn') AND op!='snapshot') AS allowed,
                    COUNT(*) FILTER (WHERE action='deny') AS blocked,
                    COUNT(*) FILTER (WHERE action='warn') AS warnings,
                    COUNT(*) FILTER (WHERE action='error') AS errors,
                    COUNT(*) FILTER (WHERE status>=400) AS engine_errors,
                    COUNT(*) FILTER (WHERE op='create' AND status=201) AS created,
                    COUNT(*) FILTER (WHERE status=409) AS conflicts
                FROM selected LEFT JOIN engine_results ON check_id=id""", params).fetchone()
            hits = dict(con.execute(subset + """
                SELECT code,COUNT(*) FROM rule_results JOIN selected ON id=check_id
                WHERE violated=1 GROUP BY code ORDER BY code""", params))
            launches = con.execute("""
                SELECT COUNT(*) FROM runtime_events r
                WHERE r.ts>=? AND r.ts<? AND r.action='start'
                AND (? IS NULL OR EXISTS(
                    SELECT 1 FROM objects o JOIN checks c ON c.id=o.origin
                    WHERE o.id=r.object_id AND c.subject=? AND c.source=r.source AND c.scope=r.scope))
                """, (since, until, subject, subject)).fetchone()[0]
            return dict(row, hits=hits, violations=sum(hits.values()), observed_starts=launches)

    def confirm(self, key, status):
        """Only responses to allowed operations count as Engine results."""
        if not 200 <= status <= 599:
            return
        with self.transaction() as con:
            con.execute("""
                INSERT INTO engine_results(check_id,ts,status,evidence)
                SELECT id,?,?,'gateway' FROM checks
                WHERE id=? AND action IN ('allow','warn')
                ON CONFLICT(check_id) DO UPDATE SET
                    status=excluded.status, evidence='gateway'
                WHERE engine_results.status IS NULL OR engine_results.status=excluded.status
            """, (time.time_ns(), status, key))

    def inspect(self, ref, subject=None, **_):
        with self.transaction() as con:
            row = con.execute("""
                SELECT origin,facts FROM objects o JOIN checks c ON c.id=o.origin
                WHERE o.id=? AND (? IS NULL OR c.subject=?)""", (ref, subject, subject)).fetchone()
        if row is None:
            raise PermissionError
        with self.transaction() as con:
            events = con.execute("""
                SELECT ts,action,exit_code FROM runtime_events WHERE object_id=?
                AND source='docker' AND scope='cg10' ORDER BY ts""", (ref,)).fetchall()
            sample = None
            if con.execute("SELECT 1 FROM sqlite_master WHERE name='observed'").fetchone():
                sample = con.execute("SELECT facts,gap FROM observed WHERE object_id=?", (ref,)).fetchone()
        return {"source": "docker", "object": ref, "origin": row[0],
                "basis": "create", "features": json.loads(row[1]),
                "events": [dict(ts=t, action=a, exit_code=e) for t,a,e in events],
                "snapshot": json.loads(sample[0]) if sample and sample[0] else None,
                "gap": sample[1] if sample else "no observation"}
