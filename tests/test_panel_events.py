"""Проверка чтения реальной схемы журнала с изолированными данными."""
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from containerguard.core.rules import Finding
from containerguard.panel.events import MS, read_events
from containerguard.storage.journal import Journal


START = 1_798_000_000_000 * MS
REF = "f" * 64


class EventTests(unittest.TestCase):
    def setUp(self):
        with tempfile.NamedTemporaryFile(suffix=" #1.sqlite3", delete=False) as f:
            self.path = Path(f.name)
        self.addCleanup(self.path.unlink, missing_ok=True)
        self.db = Journal(self.path)

    def record(self, i, action="allow", op="create", uid=1, codes=(), version="r01-r08-v1"):
        key = f"{i:02x}" * 16
        results = [Finding(code, "field", True, "HIDDEN") for code in codes]
        with patch("time.time_ns", return_value=START + i * MS):
            self.db.record(key, op, version, "audit" if action == "warn" else "enforce",
                           action, "incomplete" if action == "error" else None,
                           REF if op != "create" else None, key, results, uid)
        return key

    def complete(self, key, i, status):
        with patch("time.time_ns", return_value=START + i * MS):
            self.assertTrue(self.db.complete(key, status, REF, "{}" if status == 201 else None))

    def runtime(self, i, action, code=None, scope="cg10"):
        with self.db.transaction() as con:
            con.execute("INSERT INTO runtime_events VALUES (?,?,?,?,?,?)",
                        ("docker", scope, REF, START + i * MS, action, code))

    def test_denial_plus_audit_and_engine_failure(self):
        self.record(1, "deny", codes=("R05", "R04"), version="old")
        allowed = self.record(2)
        self.db.confirm(allowed, 409)
        self.record(3, "warn", codes=("R04",), version="new")
        with self.db.transaction() as con:
            con.execute("CREATE TABLE IF NOT EXISTS policy_rule_state(version TEXT PRIMARY KEY, enabled TEXT)")
            flags = {f"R0{i}": i != 5 for i in range(1, 9)}
            con.execute("INSERT INTO policy_rule_state VALUES('new',?)", (json.dumps(flags),))
        latest, failure, denied = read_events(self.path, 1, "admin")["events"]
        self.assertEqual((denied["out"], denied["rs"], denied["version"]), ("deny", [4, 5], "old"))
        self.assertEqual(denied["enabled"], list(range(1, 9)))
        self.assertEqual((failure["out"], failure["status"], failure["started"]), ("allow", 409, None))
        self.assertEqual((latest["mode"], latest["out"], latest["rs"]), ("audit", "warn", [4]))
        self.assertNotIn(5, latest["enabled"])
        self.assertEqual(self.db.stats()["violations"], sum(len(e["rs"]) for e in (latest, failure, denied)))

    def test_http_success_does_not_confirm_start(self):
        self.complete(self.record(1), 2, 201)
        self.complete(self.record(3, op="start"), 5, 204)
        self.runtime(4, "start", scope="other")
        for event in read_events(self.path, 1, "admin")["events"]:
            self.assertIsNone(event["started"])
        self.runtime(4, "start")
        self.runtime(6, "die", 0)
        self.record(7, "deny", op="restart", codes=("R05",))
        self.complete(self.record(8, op="start"), 9, 204)
        self.runtime(10, "start")
        self.runtime(11, "die", 7)
        unconfirmed, denied, start, create = read_events(self.path, 1, "operator")["events"]
        for event in (unconfirmed, denied):
            self.assertIsNone(event["started"])
            self.assertIsNone(event["exitCode"])
        for event in (start, create):
            self.assertEqual((event["started"], event["exitCode"]), (START // MS + 4, 0))
            self.assertEqual(event["name"], REF[:12])

    def test_ai_button_distinguishes_eligible_used_and_unsupported(self):
        key = self.record(1, "deny", codes=("R05", "R04"))
        self.record(2, "deny", op="start", codes=("R07",))
        def states():
            return [e["ai"] for e in read_events(self.path, 1, "admin")["events"]]
        self.assertEqual(states(), ["unsupported", "eligible"])
        with self.db.transaction() as con:
            con.execute("INSERT INTO explanations VALUES(1,1,1,?,'local','yandex_pending_temporary')", (key,))
        self.assertEqual(states(), ["unsupported", "attempted"])
        with self.db.transaction() as con:
            con.execute("UPDATE explanations SET source='yandex',outcome='verified' WHERE id=1")
        self.assertEqual(states(), ["unsupported", "saved"])
        self.assertEqual(read_events(self.path, 2, "operator")["events"], [])

    def test_roles_and_log_redaction(self):
        self.complete(self.record(1, uid=2), 2, 201)
        self.complete(self.record(3, op="start"), 5, 204)
        self.runtime(4, "start")
        hidden = self.record(6, "error", uid=None)
        self.record(7, "error", uid=2)
        self.record(8, "deny", codes=("R04",), version="r04-v1")
        own = self.record(9, "error")
        with self.db.transaction() as con:
            con.execute("""INSERT INTO admin_events(ts,uid,operation,outcome)
                           VALUES(?,2,'startup','ok'),(?,2,'HIDDEN','invalid')""", (START, START))
        data = read_events(self.path, 1, "operator")
        self.assertEqual(data["since"], START // MS)
        self.assertEqual(len(data["events"]), 3)
        self.assertEqual(len(data["logs"]), 1)
        self.assertIn(own[:8], data["logs"][0]["msg"])
        self.assertIsNone(data["events"][2]["started"])  # чужой объект
        self.assertEqual(data["events"][1]["enabled"], [4])
        self.assertNotIn(hidden, json.dumps(data))
        all_data = read_events(self.path, 3, "reviewer")
        self.assertEqual(len(all_data["events"]), 6)
        self.assertEqual(len(all_data["logs"]), 4)
        self.assertNotIn("HIDDEN", json.dumps(all_data))
        self.assertNotIn(REF, json.dumps(all_data))
        for role, uid in (("operator", None), ("operator", True), ("guest", 1)):
            with self.assertRaises(PermissionError):
                read_events(self.path, uid, role)

    def test_snapshot_and_stream_gaps(self):
        key = self.record(1, "observed", op="snapshot", uid=None, codes=("R05",))
        with self.db.transaction() as con:
            con.execute("UPDATE checks SET source='podman',effective='audit' WHERE id=?", (key,))
            con.execute("INSERT INTO gaps VALUES(?, 'R05', 'HIDDEN')", (key,))
            con.execute("CREATE TABLE stream_gaps(id INTEGER PRIMARY KEY,since INTEGER,resumed INTEGER)")
            con.execute("INSERT INTO stream_gaps(since,resumed) VALUES(?,?),(?,?),(?,NULL)",
                        (START + 1, START + MS, START + 1, START + MS + 1, START + 10 * MS))
        data = read_events(self.path, 1, "admin")
        self.assertEqual(data["gaps"], [{"from": START // MS, "to": START // MS + 2},
                                        {"from": START // MS + 10, "to": None}])
        snap, = data["events"]
        self.assertEqual((snap["mode"], snap["out"], snap["rs"], snap["gaps"]),
                         ("audit", "observed", [], [5]))
        self.assertNotIn("HIDDEN", json.dumps(data))

    def test_existing_database_without_flags(self):
        self.record(1, version="r04-v1")
        self.record(2)
        with self.db.transaction() as con:
            con.execute("DROP TABLE IF EXISTS policy_rule_state")
        before = self.path.read_bytes()
        full, legacy = read_events(self.path, 1, "reviewer")["events"]
        self.assertEqual(full["enabled"], list(range(1, 9)))
        self.assertEqual(legacy["enabled"], [4])
        self.assertEqual(before, self.path.read_bytes())

    def test_read_only_and_history_limit(self):
        absent = self.path.with_suffix(".missing")
        with self.assertRaises(sqlite3.OperationalError):
            read_events(absent, 1, "admin")
        self.assertFalse(absent.exists())
        self.assertIsNone(read_events(self.path, 1, "admin")["since"])
        for i in (1, 2, 3):
            self.record(i)
        before = self.path.read_bytes()
        with patch("containerguard.panel.events.LIMIT", 2):
            result = read_events(self.path, 1, "admin")
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(result["since"], START // MS + 2)
        self.assertEqual([e["ts"] for e in result["events"]], [START // MS + 3, START // MS + 2])
