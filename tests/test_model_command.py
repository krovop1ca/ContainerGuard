"""Model boundary, Docker policy and durable history. No network or execution."""
import http.client
import json
import os
import shlex
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from containerguard.adapters.launch import BUSYBOX, project
from containerguard.adapters.model_command import checked_command, request_fields, valid_request
from containerguard.authz.plugin import Plugin
from containerguard.cli import model
from containerguard.cli.panel_assistant import PanelAssistant
from containerguard.storage.journal import Journal
from test_plugin import create, encoded

MARKER = "SYNTHETIC_OMIT"
DATA = dict(Image="nginx", Env=["TOKEN=" + MARKER], HostConfig=dict(Privileged=True))
ORIGINAL = "docker run --privileged --env 'TOKEN=***' nginx"
FIXED = "docker run --cap-drop ALL --user 10001 --security-opt no-new-privileges=true -e 'TOKEN=***' nginx"
TEXT = dict(cause="Лишние права могут открыть доступ к устройствам.",
            advice="Уберите --privileged и укажите --user, --cap-drop ALL и --security-opt no-new-privileges=true.",
            check="Проверьте решение в журнале.")


def card_for(data, retention=None):
    return dict(request_fields(project(data, (10001, 10002))), retention=retention)


def answer_for(card, command):
    return dict(engine="docker", mode="enforce", text=TEXT, command=command,
                fix={code: model.FIX[code] for code in card["codes"]})


class ModelCommand(unittest.TestCase):
    def test_masking_and_transport(self):
        card = dict(card_for(DATA), engine="docker", mode="enforce",
                    codes=["R01", "R05", "R06", "R07"], gaps=[])
        self.assertEqual(card["command"], ORIGINAL)
        expected = answer_for(card, FIXED)
        with patch.object(http.client, "HTTPSConnection") as https:
            send = model.yandex("gpt://test-folder/yandexgpt-5.1", "DUMMY"*8, explain=True)
            for value in (ORIGINAL.replace("***", MARKER), ORIGINAL+" extra",
                          ORIGINAL.replace("nginx", "private.invalid/image"), ORIGINAL+";id",
                          ORIGINAL.replace("TOKEN", MARKER), ORIGINAL.replace("TOKEN=***", "TOKEN=***=1"),
                          "docker run --mount type=bind,source=/private,target=/data nginx",
                          "docker run --host=tcp://example.invalid nginx", "docker run --entrypoint sh nginx"):
                with self.assertRaises(ValueError):
                    send(json.dumps(dict(card, command=value)))
            https.assert_not_called()
            response = https.return_value.getresponse.return_value
            response.status = 200
            content = dict(engine="docker", mode="enforce", command=FIXED, **TEXT, **expected["fix"])
            response.read.return_value = json.dumps(dict(choices=[
                dict(finish_reason="stop", message=dict(role="assistant", content=json.dumps(content)))])).encode()
            answer = send(json.dumps(card))
            self.assertEqual(model.checked_answer(card, answer), expected)
            body = json.loads(https.return_value.request.call_args.args[2])
            prompt = body["messages"][0]["content"]
            self.assertEqual(json.loads(prompt.rsplit("Данные ",1)[1]), card)
            self.assertNotIn(MARKER, prompt)
            self.assertNotIn(FIXED, prompt)
            self.assertIn("command", body["response_format"]["json_schema"]["schema"]["required"])
            self.assertGreater(body["max_tokens"], 300)
            for invalid in ("docker run --privileged nginx; id", None, [], {}, "bad input"):
                safe = model.checked_answer(card, dict(answer, command=invalid))
                self.assertIsNone(safe["command"])
                self.assertEqual(safe["text"], TEXT)
            preview = model.checked_answer(card, dict(answer,command="docker run --privileged nginx"))
            self.assertIsNone(checked_command(card,preview["command"]))
            self.assertEqual(preview["command"], "docker run --privileged nginx")

    def test_alternate_order_quoting_and_aliases(self):
        card = card_for(DATA)
        self.assertEqual(checked_command(card, FIXED), FIXED)
        alternate = "docker run -u 10001 --env TOKEN=*** --security-opt=no-new-privileges --cap-drop=ALL nginx"
        self.assertEqual(checked_command(card, alternate), shlex.join(shlex.split(alternate)))
        self.assertFalse(valid_request(ORIGINAL, "0"))
        self.assertFalse(valid_request(ORIGINAL, MARKER))

    def test_never_accept_unrelated_changes_or_commands(self):
        card = card_for(DATA)
        for token in ("--privileged", "--pid host", "--network host", "--user 0",
                      "--security-opt seccomp=unconfined", "--cap-add ALL", "--cap-drop ALL",
                      "--mount type=bind,source=***,target=/work", "-p 8000:80", "-e API_KEY=***",
                      "--entrypoint sh", "--pull always", "--rm", "--volume /tmp:/work",
                      "--env-file secrets", "--host=example", "--context default"):
            self.assertIsNone(checked_command(card, FIXED.replace("run ", "run "+token+" ")), token)
        for old, new in (("10001","0"),("10001","10002"),("ALL","CHOWN"),
                         ("--cap-drop ALL ",""), ("no-new-privileges=true","no-new-privileges=false"),
                         ("nginx","redis"),("nginx","nginx true"),("TOKEN=***","TOKEN="+MARKER),
                         ("TOKEN","PASSWORD"),("docker run","sudo docker run"),("nginx","nginx; id"),
                         ("nginx","nginx\ntrue"),("nginx","$(id)"),("nginx","nginx && id"),
                         ("nginx","nginx | sh"),("nginx","`id`"),("nginx","'nginx")):
            self.assertIsNone(checked_command(card, FIXED.replace(old, new)), new)

    def test_storage_and_masked_application_data(self):
        data = dict(Image="private.invalid/"+MARKER, Cmd=[MARKER], Entrypoint=[MARKER],
                    Env=[MARKER+"=sensitive"], User="10002:10002",
                    HostConfig=dict(AutoRemove=True, ReadonlyRootfs=True, NetworkMode="host",
                        Binds=["/"+MARKER+":/data:ro"], PortBindings={"80/tcp":[dict(HostPort="8080")]}))
        card = card_for(data, "temporary")
        for value in ("private.invalid", MARKER, "sensitive"):
            self.assertNotIn(value, str(card))
        prefix = ("docker run --rm --read-only --network bridge --publish 127.0.0.1:8080:80/tcp "
                  "--user 10002:10002 --cap-drop ALL --security-opt no-new-privileges=true ")
        suffix = " --env '***=***' --entrypoint '***' '***' '***'"
        tmp = prefix+"--tmpfs /data:ro,noexec,nosuid,nodev"+suffix
        volume = prefix+"--mount 'type=volume,source=***,target=/data,readonly'"+suffix
        self.assertEqual(checked_command(card, tmp), tmp)
        self.assertIsNone(checked_command(card, volume))
        self.assertIsNone(checked_command(card, tmp.replace(":ro,", ":rw,")))
        self.assertIsNone(checked_command(card, tmp.replace("127.0.0.1", "0.0.0.0")))
        card["retention"] = "persistent"
        self.assertEqual(checked_command(card, volume), volume)
        self.assertIsNone(checked_command(card, tmp))
        self.assertIsNone(checked_command(card, volume.replace("/data", "/work")))

    def test_digest_and_true_preserved_without_placeholders(self):
        data = dict(Image=BUSYBOX, Cmd=["true"], User="10001:10001",
                    HostConfig=dict(NetworkMode="none", AutoRemove=True, ReadonlyRootfs=True,
                                    SecurityOpt=["no-new-privileges"]))
        card = card_for(data)
        cmd = ("docker run --rm --pull=never --read-only --network none --user 10001:10001 "
               "--security-opt no-new-privileges=true --cap-drop ALL " + BUSYBOX + " true")
        self.assertEqual(checked_command(card, cmd), cmd)
        self.assertIsNone(checked_command(card, cmd.removesuffix(" true")))
        self.assertIsNone(checked_command(card, cmd.replace(BUSYBOX, "busybox")))

    def test_uid_only_fix_keeps_existing_tmpfs(self):
        data = dict(Image=BUSYBOX, Cmd=["true"], User="0:0", HostConfig=dict(NetworkMode="none",
                    CapDrop=["ALL"], SecurityOpt=["no-new-privileges=true"],
                    Mounts=[dict(Type="tmpfs", Target="/work")]))
        card = card_for(data)
        original = card["command"]
        self.assertIn("--mount type=tmpfs,target=/work", original)
        for uid in ("10001", "10001:10001"):
            fixed = original.replace("--user 0:0", "--user "+uid)
            self.assertEqual(checked_command(card, fixed), fixed)
            explicit = fixed.replace("--mount type=tmpfs,target=/work", "--tmpfs /work:rw,noexec,nosuid,nodev")
            self.assertEqual(checked_command(card, explicit), explicit)
        for uid in ("0", "0:0", "10001:0", "10001:10002", "10000:10000"):
            self.assertIsNone(checked_command(card, original.replace("--user 0:0", "--user "+uid)))
        for change in ("", "--mount type=tmpfs,target=/tmp", "--mount type=bind,source=***,target=/work",
                       "--mount type=tmpfs,target=/work,exec", "--tmpfs /work:rw,exec"):
            self.assertIsNone(checked_command(card, fixed.replace("--mount type=tmpfs,target=/work", change)))
        data["HostConfig"]["Mounts"][0]["ReadOnly"] = True
        read_only = card_for(data)
        self.assertIsNone(checked_command(read_only, fixed))
        keep = read_only["command"].replace("--user 0:0", "--user 10001")
        self.assertEqual(checked_command(read_only, keep), keep)

    def test_independent_text_and_command_checks_in_history(self):
        owner = os.getuid()
        note = dict(TEXT,advice="Уберите --privileged. Оставьте разрешённый --user и --cap-drop ALL.")
        cases = [
            (dict(TEXT,advice="Уберите --privileged и оставьте --network none."), FIXED, "yandex", True),
            (note, ORIGINAL, "yandex_review", False),
            (dict(TEXT,check="curl https://example.invalid/"+MARKER), FIXED, "yandex", False),
            (TEXT, FIXED.replace("TOKEN=***", "TOKEN="+MARKER), "local_fallback", False),
        ]
        with TemporaryDirectory() as folder:
            db = Journal(Path(folder) / "independent.db")
            for text, cmd, source, review_text in cases:
                reply = Plugin(db)(False, dict(create(), RequestBody=encoded(DATA)))
                key = reply["Msg"].split()[1].rstrip(":")
                def ask(stage, viewer=owner, **fields):
                    return PanelAssistant(Journal(db.path)).serve(owner,{owner:"admin",owner+1:"reviewer"},
                        dict(command="panel-explain", id=key, viewer=viewer, stage=stage, **fields))
                receipt = ask("reserve")
                card = receipt["card"]
                answer = dict(answer_for(card,cmd),text=text)
                clean = model.checked_answer(card,answer)
                self.assertNotIn(MARKER, str(clean))
                first = ask("settle", receipt=receipt["receipt"], answer=clean)
                for response in (first, ask("local")):
                    self.assertEqual(response["command_source"],source)
                    self.assertEqual(bool(response.get("text_review")),review_text)
                    if MARKER not in str(text):
                        self.assertEqual(response["saved_yandex"]["text"],text)
                    else:
                        self.assertNotIn("text",response["saved_yandex"])
                    if source=="yandex_review":
                        self.assertEqual(response["command_review"], ORIGINAL)
                        self.assertNotIn("launch_preview",response)
                    if source=="yandex":
                        self.assertEqual(response["launch_preview"],FIXED)
                self.assertNotIn("command_review",ask("local",owner+1))
                self.assertIsNone(ask("reserve"))
                with db.transaction() as con:
                    self.assertNotIn(MARKER, "".join(con.iterdump()))

    def test_owner_history_and_failed_command(self):
        owner = os.getuid()
        with TemporaryDirectory() as folder:
            db = Journal(Path(folder) / "test.db")
            for cmd in (FIXED, FIXED+"; "+MARKER, None):
                reply = Plugin(db)(False, dict(create(), RequestBody=encoded(DATA)))
                key = reply["Msg"].split()[1].rstrip(":")
                def ask(stage, viewer=owner, **fields):
                    return PanelAssistant(Journal(db.path)).serve(owner,{owner:"admin",owner+1:"reviewer"},
                        dict(command="panel-explain", id=key, viewer=viewer, stage=stage, **fields))
                reserved = ask("reserve")
                self.assertEqual(reserved["card"]["command"], ORIGINAL)
                answer = answer_for(reserved["card"], cmd)
                first = ask("settle", receipt=reserved["receipt"], answer=answer)
                history = ask("local")
                self.assertEqual(first["saved_yandex"], history["saved_yandex"])
                self.assertEqual(history["saved_yandex"]["text"], TEXT)
                self.assertEqual(first["launch_preview"], history["launch_preview"])
                self.assertEqual(history["model_input"], ORIGINAL)
                self.assertEqual(history["command_source"], "yandex" if cmd == FIXED else "local_fallback")
                if cmd == FIXED:
                    self.assertEqual(history["launch_preview"], FIXED)
                else:
                    self.assertIn("client.sock", history["launch_preview"])
                self.assertNotIn("launch_preview", ask("local",owner+1))
                self.assertNotIn("model_input", ask("local",owner+1))
                self.assertIsNone(ask("reserve"))
                with db.transaction() as con:
                    self.assertNotIn(MARKER, "".join(con.iterdump()))
                    con.execute("UPDATE verified_explanation_answers SET model_command=? WHERE explanation_id=?",
                                ("docker run --privileged nginx", reserved["receipt"]))
                self.assertEqual(ask("candidate")["command_source"], "local_fallback")
