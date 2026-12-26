import http.client
import io
import json
import sys
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from containerguard.cli import model
from containerguard.panel.ai_settings import Settings
from containerguard.panel import ai_worker
from containerguard.panel.auth import Sessions
from containerguard.panel.main import make_server

OWNER, OTHER, OPERATOR, REVIEWER = 1001, 1002, 1003, 1004
VALUES = dict(action="check", credential_kind="api_key", credential="DUMMY" * 8,
              service_account_id="test-account", folder_id="test-folder")


class Worker:
    def __init__(self):
        self.status = "available"
        self.calls = []
        self.closed = False

    def ask(self, fields, _):
        self.calls.append(fields)
        return self.status

    def close(self):
        self.closed = True


class TestSettings(unittest.TestCase):
    def setUp(self):
        self.clock = 10
        self.sessions = Sessions(clock=lambda: self.clock)
        roles = {OWNER: "admin", OTHER: "admin", OPERATOR: "operator", REVIEWER: "reviewer"}
        self.sessions.role = roles.__getitem__
        self.worker = Worker()
        self.settings = Settings(lambda: self.worker, lambda: self.clock)
        self.addCleanup(self.settings.clear)
        uid = patch("os.getuid", create=True, return_value=OWNER)
        uid.start()
        self.addCleanup(uid.stop)
        self.server = make_server(SimpleNamespace(state=lambda uid, role: {"role": role}),
                                  self.sessions, 0, self.settings)
        self.thread = threading.Thread(target=self.server.serve_forever)
        self.thread.start()
        self.addCleanup(self.shutdown)
        self.cookie = {uid: self.sessions.redeem(self.sessions.issue(uid)) for uid in roles}

    def shutdown(self):
        self.server.shutdown()
        self.thread.join()
        self.server.server_close()

    def call(self, body=None, *, who=OWNER, headers=None, path=None):
        port = self.server.server_port
        hdr = {"Cookie": "cg10=" + self.cookie.get(who, ""), "Content-Type": "application/json",
               "Origin": f"http://127.0.0.1:{port}", "X-CG-Panel": "1"}
        hdr.update(headers or {})
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=4)
        try:
            conn.request("GET" if body is None else "POST",
                         path or ("/api/state" if body is None else "/api/ai-settings"),
                         None if body is None else json.dumps(body), hdr)
            response = conn.getresponse()
            payload = response.read().decode()
            for value in (VALUES["credential"], VALUES["folder_id"], VALUES["service_account_id"]):
                self.assertNotIn(value, payload)
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return response.status, json.loads(payload)
        finally:
            conn.close()

    def test_owner_origin_and_proxy(self):
        self.assertIn("aiSettings", self.call()[1])
        for uid in (OPERATOR, REVIEWER, OTHER):
            self.assertNotIn("aiSettings", self.call(who=uid)[1])
            self.assertEqual(403, self.call(VALUES, who=uid)[0])
        self.assertEqual(401, self.call(VALUES, who=None)[0])
        for headers in ({"Origin": "http://example.test"}, {"Host": "example.test"},
                        {"X-CG-Panel": "0"}, {"X-Forwarded-For": "127.0.0.1"},
                        {"Forwarded": "for=127.0.0.1"}, {"Via": "proxy"}):
            self.assertEqual(403, self.call(VALUES, headers=headers)[0])
        self.assertNotIn("aiSettings", self.call(headers={"Via": "proxy"})[1])
        for field in ("folder_id", "credential", "service_account_id", "credential_kind"):
            self.assertEqual(400, self.call(dict(VALUES, **{field: ""}))[0])
        self.assertEqual(self.worker.calls, [])

    def test_check_connect_disconnect_and_replay(self):
        status, check = self.call(VALUES)
        self.assertEqual(status, 200)
        self.assertEqual(check["status"], "available")
        self.assertFalse(self.call()[1]["aiSettings"]["connected"])
        self.assertEqual(1, len(self.worker.calls))
        self.assertNotIn("service_account_id", self.worker.calls[0])
        connect = {"action": "connect", "check_id": check["check_id"]}
        other = self.sessions.redeem(self.sessions.issue(OWNER))
        original = self.cookie[OWNER]
        self.cookie[OWNER] = other
        self.assertEqual(self.call(connect)[0], 403)
        self.cookie[OWNER] = original
        self.assertTrue(self.call(connect)[1]["connected"])
        self.assertEqual(self.call(connect)[0], 403)
        self.assertTrue(self.call()[1]["aiSettings"]["connected"])
        self.assertFalse(self.call({"action": "disconnect"})[1]["connected"])
        self.assertTrue(self.worker.closed)
        self.assertEqual(1, len(self.worker.calls))

    def test_logout_and_expiry(self):
        check = self.call(VALUES)[1]
        self.clock += 91
        self.assertEqual(self.call({"action": "connect", "check_id": check["check_id"]})[0], 403)
        self.assertTrue(self.worker.closed)
        self.worker = Worker()
        check = self.call(VALUES)[1]
        self.assertEqual(self.call({"action": "connect", "check_id": check["check_id"]})[0], 200)
        self.assertEqual(self.call({}, path="/api/logout")[0], 200)
        self.assertEqual(self.call()[0], 401)
        self.assertTrue(self.worker.closed)

    def test_list_failure_never_connects(self):
        for result, code in (("unauthenticated", 401), ("no_list_access", 403),
                             ("limited", 429), ("timeout", 503), ("missing_model", 422)):
            self.worker = Worker()
            self.worker.status = result
            status, reply = self.call(VALUES)
            self.assertEqual(status, code)
            self.assertNotIn("check_id", reply)
            self.assertFalse(self.call()[1]["aiSettings"]["connected"])
            self.assertTrue(self.worker.closed)

    def test_text_validation_and_transport(self):
        card = dict(engine="docker",mode="enforce",codes=["R04","R05"],gaps=[],retention="persistent")
        text = dict(cause="Прямой доступ к файлам хоста и неверный UID.",
                    advice="Выберите именованный том и разрешённый числовой UID.",
                    check="Проверьте сохранность файла после пересоздания.")
        expected = dict(engine="docker", mode="enforce", fix=dict(R04="named_volume", R05="numeric_uid"),
                        text=text)
        with patch.object(http.client, "HTTPSConnection") as https:
            send = model.yandex("gpt://test-folder/yandexgpt-5.1", VALUES["credential"], explain=True)
            for change in (dict(codes=[]), dict(codes=["R01","R01"]), dict(codes=["R09"]),
                           dict(retention=None), dict(codes=["R05"]), dict(gaps=["R06"]),
                           dict(unknown=True), dict(mode="audit"), dict(engine="podman")):
                with self.assertRaises(ValueError):
                    send(json.dumps(dict(card, **change)))
            https.assert_not_called()
            conn = https.return_value
            response = conn.getresponse.return_value
            response.status = 200
            content = json.dumps(dict(engine="docker", mode="enforce", **expected["fix"], **text))
            response.read.return_value = json.dumps({"choices":[dict(finish_reason="stop",
                message=dict(role="assistant",content=content))]}).encode()
            self.assertEqual(send(json.dumps(card)), expected)
            payload = json.loads(conn.request.call_args.args[2])
            self.assertNotIn(VALUES["credential"], json.dumps(payload))
            self.assertEqual(payload["max_tokens"], 300)
            self.assertEqual(set(payload["response_format"]["json_schema"]["schema"]["required"]),
                             {"engine","mode","R04","R05","cause","advice","check"})
            single = dict(card, codes=["R01"], retention=None)
            send(json.dumps(single))
            prompt = json.loads(conn.request.call_args.args[2])["messages"][0]["content"]
            self.assertIn("не создан и не запускался", prompt)
            self.assertIn("privileged", prompt)
            self.assertNotIn("R04", prompt)
            self.assertNotIn("tmpfs", prompt)
        self.assertEqual(model.verify_explanation(card, expected), "verified")
        for bad in ("", "Расширьте права по R01.", "Используйте tmpfs для файлов.",
                    "Запустите docker run --privileged.", "<script>подмена</script>",
                    "Выполните sudo reboot.", "Отключите защиту.", "Откройте example.com",
                    "См. " + VALUES["credential"], "Я"*301, None):
            value = dict(expected, text=dict(text, check=bad))
            self.assertEqual(model.verify_explanation(card, value), "rejected_text")
        for change in (dict(text=dict(text,extra=True)), dict(fix=dict(R04="tmpfs",R05="numeric_uid")),
                       dict(fix=dict(R04="named_volume")),dict(private=True)):
            self.assertEqual(model.verify_explanation(card,dict(expected,**change)),
                             "rejected_text" if "text" in change else "rejected_fix")

    def test_r07_explanation_has_only_two_flags_and_docker_options_in_prose(self):
        card = dict(engine="docker", mode="enforce", codes=["R07"], gaps=[], retention=None,
                    capabilities=dict(drop_all=False, add=False))
        text = dict(cause="В запросе нет --cap-drop ALL. Процесс получит лишние права.",
                    advice="Добавьте --cap-drop ALL перед образом.",
                    check="Проверьте, что в журнале нет блокировки R07.")
        expected = dict(engine="docker",mode="enforce",fix={"R07":"drop_all"},text=text)
        with patch.object(http.client, "HTTPSConnection") as https:
            send = model.yandex("gpt://test-folder/yandexgpt-5.1", VALUES["credential"], explain=True)
            for flags in (None, {}, {"drop_all":0,"add":False}, {"drop_all":True,"add":False},
                          {"drop_all":False,"add":False,"cmd":"PRIVATE"}):
                with self.assertRaises(ValueError):
                    send(json.dumps(dict(card, capabilities=flags)))
            with self.assertRaises(ValueError):
                send(json.dumps(dict(card, codes=["R01"])))
            https.assert_not_called()
            conn = https.return_value
            response = conn.getresponse.return_value
            response.status = 200
            content = json.dumps(dict(engine="docker",mode="enforce",R07="drop_all",**text))
            response.read.return_value = json.dumps({"choices":[dict(finish_reason="stop",
                message=dict(role="assistant",content=content))]}).encode()
            self.assertEqual(send(json.dumps(card)), expected)
            payload = json.loads(conn.request.call_args.args[2])
            prompt = payload["messages"][0]["content"]
            self.assertIn("нет --cap-drop ALL", prompt)
            self.assertNotIn("--cap-add", prompt)
            self.assertNotIn(VALUES["credential"], prompt)
            self.assertEqual(json.loads(prompt.rsplit("Данные ",1)[1]), card)
            self.assertEqual(model.verify_explanation(card, expected), "verified")
        for good in ("Добавьте --cap-drop=ALL.", "Укажите `--cap-drop ALL`.",
                     "Уберите --cap-add, оставьте --cap-drop ALL."):
            self.assertTrue(model.valid_text(dict(text, advice=good), ["R07"], None))
        for bad in ("Введите docker run --cap-drop ALL.", "Используйте --cap-drop-private.",
                    "Добавьте --privileged.", "Добавьте --user 0.", "Запустите --cap-drop ALL && echo."):
            self.assertFalse(model.valid_text(dict(text, advice=bad), ["R07"], None))

    def test_rule_specific_flags_are_prose_only(self):
        examples = {"R01":"Уберите --privileged.", "R02":"Уберите --network host.",
                    "R03":"Уберите --pid host.", "R04":"Используйте --tmpfs для временных файлов.",
                    "R05":"Задайте --user с разрешённым UID.",
                    "R06":"Включите --security-opt no-new-privileges=true.",
                    "R07":"Добавьте --cap-drop ALL.", "R08":"Уберите --security-opt seccomp=unconfined."}
        text = dict(cause="Параметр запроса нарушает изоляцию.",check="Сверьте решение в журнале.")
        for rule, advice in examples.items():
            with self.subTest(rule=rule):
                self.assertTrue(model.valid_text(dict(text, advice=advice),[rule],
                                                "temporary" if rule == "R04" else None))
        for advice in ("Включите --security-opt seccomp=unconfined.", "Отключите защиту.",
                       "Введите docker container run --security-opt no-new-privileges=true."):
            self.assertFalse(model.valid_text(dict(text,advice=advice), ["R08"], None))

    def test_worker_accepts_more_than_two_and_rejects_unverified_output(self):
        initial = dict(folder="test-folder", credential=VALUES["credential"], kind="api_key")
        card = dict(engine="docker", mode="enforce", codes=["R04"], gaps=[], retention="persistent")
        with patch.object(ai_worker, "protect_memory"), patch.object(model, "list_models",
                return_value="available"), patch.object(model, "yandex") as yandex:
            for answer, calls, outcome in (
                (dict(engine="docker", mode="enforce", fix={"R04": "named_volume"},
                      text=dict(cause="Прямой доступ к узлу создаёт риск для файлов.",
                                advice="Используйте именованный том для сохранения файлов.",
                                check="Прочитайте данные при повторном запуске.")), 12, None),
                (dict(engine="docker", mode="enforce", fix={"R04": "named_volume"}), 12, "rejected_text"),
                (dict(private=VALUES["credential"]), 12, "rejected_text"),
                ("unauthenticated", 1, "unauthenticated"),
            ):
                lines = "\n".join(map(json.dumps, [initial] + [card] * 12)) + "\n"
                output = io.StringIO()
                yandex.return_value.reset_mock()
                yandex.return_value.return_value = answer
                with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(lines.encode()))), \
                        patch.object(sys, "stdout", output):
                    ai_worker.main()
                self.assertIn('"available"', output.getvalue())
                self.assertNotIn(VALUES["credential"], output.getvalue())
                self.assertEqual(yandex.return_value.call_count, calls)
                if outcome:
                    self.assertIn(outcome, output.getvalue())


def test_list_transport():
    with patch.object(http.client, "HTTPSConnection") as https:
        conn = https.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = b'{"data":[{"id":"gpt://test-folder/yandexgpt-5.1@revision"}]}'
        assert model.list_models("test-folder", VALUES["credential"], "api_key") == "available"
        https.assert_called_once_with(model.HOST, timeout=8)
        args, kwargs = conn.request.call_args
        assert args == ("GET", "/v1/models")
        assert kwargs["headers"]["x-project"] == "test-folder"
        assert kwargs["headers"]["Authorization"].startswith("Api-Key ")
