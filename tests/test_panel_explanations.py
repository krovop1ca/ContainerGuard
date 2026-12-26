"""Проверка цепочки HTTP-адаптер - помощник, без Docker и внешних запросов."""
from contextlib import contextmanager
import json
import sqlite3
import unittest
from unittest.mock import patch

from containerguard.cli.panel_assistant import PanelAssistant
from containerguard.panel.explanations import Explanations, Problem
from containerguard.storage.migration import VERIFIED_EXPLANATION_ANSWERS

KEY = "a" * 32
OWNER = 1001


def narrative(fix):
    return dict(cause="Тестовый разбор. Доступ к каталогу узла создаёт риск чтения его файлов.",
                advice=("Замените прямое подключение на временное хранилище tmpfs."
                        if fix == "tmpfs" else "Для сохранения файлов используйте именованный том."),
                check="Повторите запуск и проверьте чтение файла.")


class Journal:
    def __init__(self):
        self.db = sqlite3.connect(":memory:")
        self.db.execute("CREATE TABLE explanations(id INTEGER PRIMARY KEY,ts,uid,check_id,source,outcome)")
        self.db.execute(VERIFIED_EXPLANATION_ANSWERS)
        self.row = dict(id=KEY, action="deny", source="docker", effective="enforce",
                        op="create", ref="PRIVATE", error=None, scope="cg10",
                        rules=[dict(code="R04", reason="Bind", violated=True, gap=None)])

    @contextmanager
    def transaction(self):
        with self.db:
            yield self.db

    def list_checks(self, *, subject, key):
        return [self.row] if subject in (None, 42) and key == self.row["id"] else []

    def launch_preview(self, key):
        return None


@patch("os.getuid", return_value=OWNER, create=True)
class TestExplanations(unittest.TestCase):
    def setUp(self):
        self.journal = Journal()
        self.addCleanup(self.journal.db.close)
        self.roles = {OWNER: "admin", 42: "operator", 43: "operator", 44: "reviewer"}
        self.bot = PanelAssistant(self.journal, mode="simulation")
        self.api = Explanations(self.control)
        self.data = {"id": KEY, "stage": "local"}

    def control(self, request):
        try:
            return dict(ok=True, data=self.bot.serve(OWNER, self.roles, request))
        except PermissionError:
            return dict(ok=False, code="forbidden")

    def ask(self, uid=OWNER, session="test", settings=None, **params):
        return self.api.handle(uid, self.roles[uid], session, {**self.data, **params}, settings)

    def problem(self, status, **params):
        with self.assertRaises(Problem) as ex:
            self.ask(**params)
        self.assertEqual(status, ex.exception.status)

    def test_scoped_read_and_validation(self, _):
        for field in ("credential", "viewer", "command", "role", "model_uri", "source", "text"):
            self.problem(400, **{field: "PRIVATE"})
        for bad in (dict(id=""), dict(stage="other"), dict(retention=None),
                    dict(retention="forever"), dict(confirmation_id="unused")):
            self.problem(400, **bad)
        self.problem(404, uid=43)
        self.problem(404, uid=42, id="f" * 32)
        for viewer in (42, 44):
            answer = self.ask(viewer, retention="temporary")
            self.assertNotIn("confirmation_id", answer)
            self.problem(403, uid=viewer, stage="proposal", confirmation_id="a" * 32)
        self.assertNotIn("PRIVATE", json.dumps(answer))
        with self.assertRaises(PermissionError):
            self.bot.serve(42, self.roles, dict(self.data, viewer=OWNER, command="panel-explain"))
        self.assertEqual(self.journal.db.execute(
            "SELECT count(*) FROM explanations WHERE check_id IS NULL").fetchone()[0], 3)

    def test_retention_and_one_time_consent(self, _):
        result = self.ask()
        self.assertTrue(result["needs_retention"])
        self.assertNotIn("confirmation_id", result)
        self.assertTrue(result["issues"][0]["risk"])
        for duration, fix in (("persistent", "named_volume"), ("temporary", "tmpfs")):
            result = self.ask(retention=duration)
            self.assertEqual(result["source"], "local")
            proposal = dict(stage="proposal", retention=duration,
                            confirmation_id=result["confirmation_id"])
            answer = self.ask(**proposal)
            self.assertEqual(answer["source"], "simulation")
            self.assertEqual(answer["selected"], {"R04": fix})
            self.problem(403, **proposal)
        for changes in (dict(session="other"), dict(id="b"*32), dict(retention="persistent")):
            p = dict(stage="proposal", retention="temporary",
                     confirmation_id=self.ask(retention="temporary")["confirmation_id"])
            self.problem(403, **{**p, **changes})

    def test_local_only(self, _):
        self.journal.row["rules"].append(dict(code="R07", reason="Cap", violated=True, gap=None))
        self.journal.row["rules"].append(dict(code="R08", reason="", violated=None, gap="unknown"))
        self.journal.row.update(effective="audit", source="podman", op="snapshot", action="observed")
        answer = self.ask(retention="temporary")
        self.assertEqual([x["code"] for x in answer["issues"]], ["R04", "R07"])
        self.assertEqual(answer["gaps"], ["R08"])
        self.assertNotIn("confirmation_id", answer)
        self.journal.row.update(error="incomplete", action="error")
        self.assertEqual(self.ask()["issues"], [])
        self.journal.row.update(error=None, action="allow", rules=[])
        self.assertNotIn("confirmation_id", self.ask())

    def test_transport(self, _):
        self.bot.mode = "off"
        self.assertNotIn("confirmation_id", self.ask(retention="temporary"))
        self.bot.mode = "simulation"
        for raw, status in [({}, "rejected"), ("timeout", "timeout"),
                            ("unauthenticated", "unauthenticated"), ("forbidden", "forbidden"),
                            ("limited", "limited"), ("invalid_response", "invalid_response")]:
            with patch("containerguard.cli.panel_assistant.simulate", return_value=raw) as fake:
                ticket = self.ask(retention="temporary")["confirmation_id"]
                fake.assert_not_called()
                reply = self.ask(stage="proposal", retention="temporary", confirmation_id=ticket)
                self.assertEqual(reply["source"], "local")
                self.assertEqual(reply["model"], status)
                self.assertNotIn("selected", reply)
                self.assertEqual(json.loads(fake.call_args.args[0]), dict(
                    engine="docker", mode="enforce", codes=["R04"], gaps=[], retention="temporary"))
        self.bot.mode = "live"
        self.bot.approved = KEY
        with patch("containerguard.cli.panel_assistant.exchange") as send:
            send.return_value = dict(engine="docker", mode="enforce", fix={"R04": "tmpfs"})
            ticket = self.ask(retention="temporary")["confirmation_id"]
            send.assert_not_called()
            result = self.ask(stage="proposal", retention="temporary", confirmation_id=ticket)
            self.assertEqual(result["source"], "yandex")
            self.assertEqual(send.call_count, 1)
            self.assertNotIn("confirmation_id", self.ask(retention="temporary"))

    def test_expiry_and_transport_allowlist(self, _):
        from containerguard.cli.proposal import authorize
        with patch("containerguard.panel.explanations.time.monotonic", return_value=10):
            ticket = self.ask(retention="temporary")["confirmation_id"]
        with patch("containerguard.panel.explanations.time.monotonic", return_value=101):
            self.problem(403, stage="proposal", retention="temporary", confirmation_id=ticket)
        card = dict(engine="docker", mode="enforce", codes=["R04"], gaps=[], retention="persistent")
        self.assertEqual(json.loads(authorize(dict(id=KEY, card=card), KEY)), card)
        for changes in (dict(mode="audit"), dict(codes=["R01"]), dict(text="PRIVATE"),
                        dict(gaps=["R08"]), dict(retention=None)):
            with self.assertRaises(PermissionError):
                authorize(dict(id=KEY, card=dict(card, **changes)), KEY)

    def test_paid_request_shapes_without_network(self, _):
        """Отдельный ID для каждого срока. Полная сборка HTTPS без выхода в сеть."""
        import http.client
        from containerguard.cli import model
        from containerguard.cli.proposal import authorize

        def relay(event_id, payload):
            allowed = authorize(dict(id=event_id, card=json.loads(payload)), expected_id)
            return model.yandex("gpt://example/yandexgpt-5.1", "x" * 40)(allowed)

        for duration, fix, event_id in (("temporary", "tmpfs", KEY),
                                        ("persistent", "named_volume", "b" * 32)):
            with self.subTest(retention=duration), patch.object(http.client, "HTTPSConnection") as https, \
                    patch("containerguard.cli.panel_assistant.exchange", side_effect=relay) as exchange:
                self.journal.row.update(id=event_id)
                self.bot.mode = "live"
                self.bot.approved = expected_id = event_id
                conn = https.return_value
                response = conn.getresponse.return_value
                response.status = 200
                content = json.dumps(dict(engine="docker", mode="enforce", R04=fix))
                response.read.return_value = json.dumps({"choices": [{"finish_reason": "stop",
                    "message": {"role": "assistant", "content": content}}]}).encode()
                self.assertTrue(self.ask(id=event_id)["needs_retention"])
                local = self.ask(id=event_id, retention=duration)
                https.assert_not_called()
                params = dict(id=event_id, stage="proposal", retention=duration,
                              confirmation_id=local["confirmation_id"])
                answer = self.ask(**params)
                self.assertEqual((answer["source"], answer["model"]), ("yandex", "verified"))
                self.assertEqual(answer["selected"], {"R04": fix})
                self.problem(403, **params)
                exchange.assert_called_once()
                https.assert_called_once_with("ai.api.cloud.yandex.net", timeout=model.LIMIT)
                conn.request.assert_called_once()
                method, endpoint, body, headers = conn.request.call_args.args
                self.assertEqual((method, endpoint), ("POST", "/v1/chat/completions"))
                self.assertEqual(headers["x-data-logging-enabled"], "false")
                obj = json.loads(body)
                self.assertEqual(obj["max_tokens"], 300)
                self.assertEqual(obj["model"], "gpt://example/yandexgpt-5.1")
                for private in (event_id, "PRIVATE", "x" * 40, "confirmation_id", "client.sock"):
                    self.assertNotIn(private, body)
                self.assertEqual(json.loads(exchange.call_args.args[1]), dict(
                    engine="docker", mode="enforce", codes=["R04"], gaps=[], retention=duration))

    def test_paid_timeout_cannot_retry_or_reassign(self, _):
        """Даже при неопределённом исходе не выдавать вторую попытку."""
        self.bot.mode = "live"
        self.bot.approved = KEY
        with patch("containerguard.cli.panel_assistant.exchange", side_effect=TimeoutError) as send:
            first = self.ask(retention="temporary")
            self.problem(403, stage="proposal", retention="persistent",
                         confirmation_id=first["confirmation_id"])
            send.assert_not_called()
            local = self.ask(retention="persistent")
            params = dict(stage="proposal", retention="persistent", confirmation_id=local["confirmation_id"])
            result = self.ask(**params)
            self.assertEqual((result["source"], result["model"]), ("local", "timeout"))
            self.assertIn("именованный том", result["issues"][0]["advice"])
            self.assertNotIn("selected", result)
            self.problem(403, **params)
            self.assertNotIn("confirmation_id", self.ask(retention="temporary"))
            self.assertNotIn("confirmation_id", self.ask(retention="persistent"))
            send.assert_called_once()
            self.assertEqual(self.journal.db.execute(
                "SELECT COUNT(*) FROM explanations WHERE outcome='timeout'").fetchone()[0], 1)

    def test_settings_generations_and_persistent_reservation(self, _):
        from containerguard.panel.ai_settings import Settings
        from unittest.mock import Mock

        worker = Mock()
        settings = Settings(lambda: worker)
        self.addCleanup(settings.clear)
        worker.ask.return_value = "available"
        check = settings.handle(OWNER, "admin", "test",
                                dict(action="check", credential="A" * 40, credential_kind="api_key",
                                     service_account_id="test-account", folder_id="test-folder"),
                                settings.clock() + 100, lambda: True)
        settings.handle(OWNER, "admin", "test", dict(action="connect", check_id=check["check_id"]),
                        settings.clock() + 100, lambda: True)
        refused = "f"*32
        self.journal.row.update(id=refused)
        worker.ask.return_value = "rejected_text"
        ticket = self.ask(settings=settings, id=refused, retention="temporary")["confirmation_id"]
        failure = self.ask(settings=settings, id=refused, retention="temporary",
                           stage="proposal", confirmation_id=ticket)
        self.assertEqual(failure["model"], "rejected_text")
        self.assertTrue(settings.state("test")["connected"])
        previous = self.ask(settings=settings, id=refused, retention="temporary")
        self.assertEqual(previous["previous_failure"]["reason"],"rejected_text")
        self.assertNotIn("confirmation_id",previous)
        self.assertNotIn("saved_yandex",previous)
        self.assertEqual(2, worker.ask.call_count)
        for event, retention, fix in ((KEY, "temporary", "tmpfs"),
                                      ("b" * 32, "persistent", "named_volume"),
                                      ("c" * 32, "temporary", "tmpfs"),
                                      ("d" * 32, "persistent", "named_volume")):
            self.journal.row.update(id=event)
            worker.ask.return_value = dict(engine="docker", mode="enforce", fix={"R04": fix},
                                           text=narrative(fix))
            candidate = self.ask(settings=settings, id=event, retention=retention)
            reply = self.ask(settings=settings, id=event, retention=retention, stage="proposal",
                             confirmation_id=candidate["confirmation_id"])
            self.assertEqual(reply["source"], "yandex")
            self.assertEqual(reply["selected"], {"R04": fix})
            saved = reply["saved_yandex"]
            self.assertEqual(saved["retention"], retention)
            self.assertEqual(saved["selected"], {"R04": fix})
            self.assertEqual(saved["source"], "yandex")
            self.assertEqual(saved["text"], narrative(fix))
            self.assertIsInstance(saved["timestamp"], int)
            self.assertEqual(set(worker.ask.call_args.args[0]),
                             {"engine", "mode", "codes", "gaps", "retention"})
            # A fresh handler still sees the recorded attempt, even under another retention.
            self.bot = PanelAssistant(self.journal)
            reserve = self.control(dict(command="panel-explain", viewer=OWNER, id=event,
                                        stage="reserve", retention="persistent"))
            self.assertIsNone(reserve["data"])
            self.api = Explanations(self.control)
            reopened = self.ask(session="new-session", id=event)
            self.assertEqual(reopened["saved_yandex"], saved)
            self.assertFalse(reopened["needs_retention"])
            self.assertEqual(reopened["retention"], retention)
            self.assertNotIn("confirmation_id", reopened)
            local = self.ask(session="new-session", id=event, retention=(
                "persistent" if retention == "temporary" else "temporary"))
            self.assertEqual(local["saved_yandex"], saved)
            self.assertEqual(local["source"], "local")
            self.assertNotEqual(local["issues"], reopened["issues"])
        self.assertTrue(settings.state("test")["connected"])
        self.assertNotIn("remaining", settings.state("test"))
        worker.close.assert_not_called()
        settings.clear("test")
        self.assertFalse(settings.state("test")["connected"])
        worker.close.assert_called_once()
        self.assertEqual(6, worker.ask.call_count)
        self.assertEqual(4, self.journal.db.execute(
            "SELECT count(*) FROM explanations WHERE source='yandex' AND outcome='verified'").fetchone()[0])

    def test_all_rules_and_joint_denial(self, _):
        from containerguard.cli import model
        for i, codes in enumerate([[c] for c in model.CONTEXT] + [list(model.CONTEXT)]):
            event = f"{i+1:032x}"
            self.journal.row.update(id=event, rules=[
                dict(code=c, reason="PRIVATE", violated=True, gap=None) for c in codes])
            base = dict(command="panel-explain", viewer=OWNER, id=event)
            if "R04" in codes:
                self.assertEqual(self.control(dict(base, stage="candidate"))["data"]["unavailable_reason"],
                                 "retention")
                base["retention"] = "temporary"
            self.assertEqual(self.control(dict(base, stage="candidate"))["data"]["provider"], "live")
            reserved = self.control(dict(base, stage="reserve"))["data"]
            self.assertEqual(reserved["card"], dict(engine="docker", mode="enforce", codes=codes,
                                                     gaps=[], retention=base.get("retention")))
            text = narrative("tmpfs") if "R04" in codes else dict(
                cause="Настройки снижают изоляцию процесса.", advice="Ограничьте доступ контейнера.",
                check="Проверьте работу приложения.")
            answer = dict(engine="docker", mode="enforce", fix={c:model.FIX.get(c,"tmpfs") for c in codes},
                          text=text)
            done = self.control(dict(base, stage="settle", receipt=reserved["receipt"], answer=answer))["data"]
            self.assertEqual(done["saved_yandex"]["text"], text)
            self.assertEqual(self.ask(id=event)["saved_yandex"], done["saved_yandex"])
            self.assertIsNone(self.control(dict(base, stage="reserve"))["data"])

    def test_scope_and_pending_are_enforced_on_server(self, _):
        base = dict(command="panel-explain", viewer=OWNER, id=KEY, retention="temporary")
        for change in (dict(source="podman"), dict(scope="other"), dict(action="allow"),
                       dict(effective="audit"), dict(op="start"), dict(error="incomplete")):
            with patch.dict(self.journal.row, change):
                self.assertEqual(self.control(dict(base, stage="candidate"))["data"]["unavailable_reason"],
                                 "unsupported")
                self.assertFalse(self.control(dict(base, stage="reserve"))["ok"])
        self.assertIsNotNone(self.control(dict(base, stage="reserve"))["data"])
        self.assertEqual(self.control(dict(base, stage="candidate"))["data"]["unavailable_reason"],
                         "attempted")
        self.assertIsNone(self.control(dict(base, stage="reserve"))["data"])

    def test_upgrade_preserves_choice_without_inventing_text(self, _):
        import tempfile
        from pathlib import Path
        from containerguard.storage.journal import Journal as SQLite
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)/"journal.db"
            db = SQLite(path)
            db.record(KEY, "create", "v1", "enforce", "deny", None, None, None, [], subject=42)
            with db.transaction() as con:
                con.execute("DROP TABLE verified_explanation_answers")
                con.execute("CREATE TABLE verified_explanation_answers(explanation_id INTEGER PRIMARY KEY,"
                            "verified_at INTEGER, retention TEXT, selected TEXT)")
                con.execute("INSERT INTO explanations VALUES(1,1000000,42,?,'yandex','verified')", (KEY,))
                con.execute("INSERT INTO verified_explanation_answers VALUES(1,2000000,'temporary',?)",
                            (json.dumps({"R04": "tmpfs"}),))
            for _ in range(2):
                self.assertEqual(PanelAssistant(SQLite(path)).saved_yandex(KEY), dict(
                    source="yandex", request_id=1, timestamp=2, retention="temporary",selected={"R04":"tmpfs"}))

    def test_existing_database_with_metadata_only(self, _):
        import tempfile
        from pathlib import Path
        from containerguard.core.rules import FIELDS, evaluate
        from containerguard.storage.journal import Journal as SQLite

        with tempfile.TemporaryDirectory() as folder:
            path = str(Path(folder) / "old.db")
            db = SQLite(path)
            facts = dict.fromkeys(FIELDS, False)
            facts.update(uid=10001, nnp=True, bind=True)
            db.record(KEY, "create", "v1", "enforce", "deny", None, None, None,
                      evaluate(facts), subject=42)
            stamp = 1798237862000000000
            with db.transaction() as con:
                # Simulate the installed 75b7cdb database before the additive extension.
                con.execute("DROP TABLE IF EXISTS verified_explanation_answers")
                con.executemany("INSERT INTO explanations VALUES(?,?,?,?,?,?)", [
                    (45, stamp, OWNER, KEY, "yandex", "verified"),
                    (46, stamp + 1000000000, OWNER, KEY, "local", "local"),
                ])
            self.bot = PanelAssistant(SQLite(path), mode="live")
            self.bot.approved = KEY
            historic = {"source": "yandex", "request_id": 45, "timestamp": stamp // 1000000}
            for uid in (OWNER, 42, 44):
                initial = self.ask(uid=uid, session="new")
                self.assertEqual(initial["saved_yandex"], historic)
                self.assertEqual(initial["source"], "local")
                self.assertTrue(initial["needs_retention"])
                with_choice = self.ask(uid=uid, session="new", retention="temporary")
                self.assertEqual(with_choice["saved_yandex"], historic)
                self.assertNotIn("confirmation_id", with_choice)
                self.assertIn("tmpfs", with_choice["issues"][0]["advice"])
            self.problem(404, uid=43, session="new")
            with self.bot.db.transaction() as con:
                self.assertEqual(con.execute("PRAGMA user_version").fetchone(), (2,))
                self.assertEqual(con.execute(
                    "SELECT ts,source,outcome FROM explanations WHERE id=45"
                ).fetchone(), (stamp, "yandex", "verified"))

    def test_verified_answer_and_settlement_are_atomic(self, _):
        reserve = dict(command="panel-explain", viewer=OWNER, id=KEY,
                       stage="reserve", retention="persistent")
        receipt = self.control(reserve)["data"]["receipt"]
        settle = dict(reserve, stage="settle", receipt=receipt,
                      answer=dict(engine="docker", mode="enforce", fix={"R04": "named_volume"},
                                  text=narrative("named_volume")))
        with self.journal.transaction() as con:
            con.execute("""CREATE TRIGGER reject_storage BEFORE INSERT ON verified_explanation_answers
                           BEGIN SELECT RAISE(ABORT, 'storage failure'); END""")
        with self.assertRaises(sqlite3.IntegrityError):
            self.control(settle)
        with self.journal.transaction() as con:
            self.assertEqual(con.execute(
                "SELECT source,outcome FROM explanations WHERE id=?", (receipt,)
            ).fetchone(), ("local", "yandex_pending_persistent"))
        self.assertNotIn("saved_yandex", self.ask())
        self.assertIsNone(self.control(reserve)["data"])

    def test_http_and_sqlite(self, _):
        """Настоящие HTTP, сессия и схема. Вызов сокета заменён на Control.execute."""
        import http.client
        import tempfile
        import threading
        from pathlib import Path
        from types import SimpleNamespace
        from containerguard.cli.control import Control
        from containerguard.core.rules import FIELDS, evaluate
        from containerguard.panel.auth import Sessions
        from containerguard.panel.backend import Backend
        from containerguard.panel.main import make_server
        from containerguard.storage.journal import Journal as SQLite

        with tempfile.TemporaryDirectory() as folder, patch(
                "containerguard.panel.auth.roles", return_value=self.roles):
            db = SQLite(str(Path(folder) / "checks.db"))
            facts = dict.fromkeys(FIELDS, False)
            facts.update(uid=10001, nnp=True, bind=True)
            db.record(KEY, "create", "v1", "enforce", "deny", None, None, None,
                      evaluate(facts), subject=42)
            ctl = Control(SimpleNamespace(journal=db, roles=self.roles), None)
            ctl.panel_assistant.mode = "simulation"
            cli = ctl.execute(OWNER, {"command": "explain", "id": KEY, "retention": "temporary"})
            backend = Backend(control=lambda req: dict(ok=True, data=ctl.execute(OWNER, req)))
            sessions = Sessions()
            with make_server(backend, sessions, 0) as server:
                thread = threading.Thread(target=server.serve_forever, daemon=True)
                thread.start()
                try:
                    host, port = server.server_address
                    origin = f"http://{host}:{port}"

                    def call(status, body, session="", source=origin):
                        conn = http.client.HTTPConnection(host, port, timeout=3)
                        try:
                            conn.request("POST", "/api/explain", json.dumps(body), {
                                "Cookie": "cg10=" + session, "X-CG-Panel": "1", "Origin": source,
                                "Content-Type": "application/json"})
                            res = conn.getresponse()
                            data = json.loads(res.read())
                            self.assertEqual(res.status, status, data)
                            return data
                        finally:
                            conn.close()

                    token = sessions.redeem(sessions.issue(OWNER))
                    other = sessions.redeem(sessions.issue(43))
                    call(401, self.data)
                    call(403, self.data, token, "null")
                    call(400, dict(self.data, viewer=42), token)
                    call(404, self.data, other)
                    self.assertTrue(call(200, self.data, token)["needs_retention"])
                    query = dict(self.data, retention="temporary")
                    answer = call(200, query, token)
                    self.assertEqual(cli["issues"], answer["issues"])
                    proposal = dict(query, stage="proposal", confirmation_id=answer["confirmation_id"])
                    self.assertEqual(call(200, proposal, token)["selected"], {"R04": "tmpfs"})
                    call(403, proposal, token)
                    with db.transaction() as con:
                        self.assertEqual(con.execute("SELECT COUNT(*) FROM checks").fetchone()[0], 1)
                        self.assertEqual(con.execute("SELECT COUNT(*) FROM explanations "
                                                     "WHERE outcome='verified'").fetchone()[0], 1)
                    reserve = dict(command="panel-explain", viewer=OWNER, id=KEY,
                                   stage="reserve", retention="persistent")
                    with patch("containerguard.cli.panel_assistant.time.time_ns", return_value=10**9):
                        receipt = ctl.execute(OWNER, reserve)["receipt"]
                    with patch("containerguard.cli.panel_assistant.time.time_ns", return_value=2*10**9):
                        done = ctl.execute(OWNER, dict(
                            reserve, stage="settle", receipt=receipt,
                            answer=dict(engine="docker", mode="enforce", fix={"R04": "named_volume"},
                                        text=narrative("named_volume"))))
                    # Reopen the file and rebuild the control process with the model off.
                    reopened_db = SQLite(db.path)
                    ctl = Control(SimpleNamespace(journal=reopened_db, roles=self.roles), None)
                    new_session = sessions.redeem(sessions.issue(OWNER))
                    cached = call(200, self.data, new_session)
                    self.assertEqual(cached["saved_yandex"], done["saved_yandex"])
                    self.assertEqual(cached["saved_yandex"]["timestamp"], 2000)
                    self.assertEqual(cached["saved_yandex"]["selected"], {"R04": "named_volume"})
                    self.assertEqual(cached["saved_yandex"]["text"], narrative("named_volume"))
                    self.assertFalse(cached["needs_retention"])
                    self.assertNotIn("confirmation_id", cached)
                    with reopened_db.transaction() as con:
                        self.assertEqual(con.execute("SELECT ts FROM explanations WHERE id=?",
                                                     (receipt,)).fetchone(), (10**9,))
                        self.assertEqual(con.execute("SELECT COUNT(*) FROM checks").fetchone(), (1,))
                finally:
                    server.shutdown()
                    thread.join(3)
