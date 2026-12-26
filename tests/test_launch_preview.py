"""Передача восстановленных параметров. Секреты заменяются до SQLite."""
import json
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from containerguard.adapters.launch import project, render
from containerguard.adapters.model_command import checked_command
from containerguard.authz.plugin import Plugin
from containerguard.cli.panel_assistant import PanelAssistant
from containerguard.storage.journal import Journal
from test_plugin import create, encoded


class TestLaunch(unittest.TestCase):
    def test_denial_end_to_end_and_model_boundary(self):
        uid = os.getuid()
        marker = "SYNTHETIC_SECRET_MARKER"
        with TemporaryDirectory() as folder:
            db = Journal(Path(folder) / "test.db")
            data = dict(Image="nginx:1.27-alpine", Env=["TOKEN="+marker, marker+"=xxx"],
                        User="0:0", Labels={"Private":marker}, Cmd=["sh","-c", marker],
                        HostConfig=dict(Privileged=True, NetworkMode="host", PidMode="host",
                            Binds=["/"+marker+":/data:ro"], CapAdd=["SYS_ADMIN"],
                            SecurityOpt=["seccomp=unconfined"],
                            PortBindings={"80/tcp":[dict(HostIp="0.0.0.0",HostPort="8080")]}))
            event = dict(create(), RequestBody=encoded(data))
            reply = Plugin(db)(False, event)
            self.assertFalse(reply["Allow"])
            self.assertNotIn(marker, str(reply))
            with db.transaction() as con:
                key, = con.execute("SELECT id FROM checks WHERE action='deny'").fetchone()
                self.assertNotIn(marker, "".join(con.iterdump()))
            bot = PanelAssistant(Journal(db.path))
            def ask(stage, who=uid, **params):
                return bot.serve(uid,{uid:"admin",uid+1:"reviewer"},dict(command="panel-explain",
                    viewer=who,stage=stage,id=key,**params))
            self.assertNotIn("launch_preview", ask("local"))
            self.assertNotIn("original_preview", ask("local",uid+1,retention="temporary"))
            result = ask("candidate", retention="temporary")
            original = result["original_preview"]
            command = result["launch_preview"]
            self.assertIn("TOKEN=***", original)
            self.assertIn("--privileged", original)
            self.assertIn("type=bind", original)
            self.assertIn("seccomp=unconfined", original)
            self.assertNotIn(marker, json.dumps(result))
            for token in ("nginx:1.27-alpine","--user 10001","--cap-drop ALL","TOKEN=***",
                          "--tmpfs /data","--security-opt no-new-privileges=true","127.0.0.1:8080:80/tcp"):
                self.assertIn(token, command)
            for token in ("--privileged","--network host","--pid host","--cap-add","unconfined","type=bind"):
                self.assertNotIn(token, command)
            persistent = ask("candidate", retention="persistent")["launch_preview"]
            self.assertIn("--tmpfs /data:ro,", command)
            self.assertIn("type=volume,source=***,target=/data,readonly", persistent)
            self.assertNotIn("tmpfs", persistent)
            reservation = ask("reserve",retention="temporary")
            self.assertEqual(set(reservation), {"receipt","card"})
            card = reservation["card"]
            fixed = ("docker run --network bridge --cap-drop ALL --user 10001 "
                     "--security-opt no-new-privileges=true --publish 127.0.0.1:8080:80/tcp "
                     "--env 'TOKEN=***' --env '***=***' --tmpfs /data:ro,noexec,nosuid,nodev "
                     "nginx:1.27-alpine '***'")
            self.assertEqual(checked_command(card, fixed), fixed)
            command = card.pop("command")
            self.assertTrue(command.startswith("docker run "))
            for value in ("nginx:1.27-alpine", "--privileged", "TOKEN=***", "source=***", "--cap-add"):
                self.assertIn(value, command)
            for value in (marker, "SYS_ADMIN", "sh -c", "client.sock", key):
                self.assertNotIn(value, command)
            self.assertEqual(card,dict(engine="docker",mode="enforce",run_as="10001",
                codes=[f"R0{i}" for i in range(1,9)],gaps=[],retention="temporary",
                capabilities=dict(drop_all=False,add=True)))

    def test_r07_variants_and_recovery_of_previous_rejection(self):
        uid = os.getuid()
        with TemporaryDirectory() as folder:
            db = Journal(Path(folder) / "test.db")
            plugin = Plugin(db)
            bot = PanelAssistant(db)
            for drop,add in [(False,False),(False,True),(True,True)]:
                reply = plugin(False, create(dict(CapDrop=["ALL"] if drop else [],
                                                   CapAdd=["CHOWN"] if add else [])))
                self.assertFalse(reply["Allow"])
                key = reply["Msg"].split()[1].rstrip(":")
                def ask(stage, **params):
                    return bot.serve(uid,{uid:"admin"},dict(command="panel-explain",
                        viewer=uid,stage=stage,id=key,**params))
                candidate = ask("candidate")
                issue, = candidate["issues"]
                self.assertEqual(issue["code"],"R07")
                self.assertEqual("--cap-add" in issue["advice"],add)
                self.assertEqual("Добавьте --cap-drop ALL" in issue["advice"], not drop)
                self.assertEqual("--cap-drop ALL" in candidate["original_preview"],drop)
                self.assertEqual("--cap-add" in candidate["original_preview"],add)
                self.assertIn("--cap-drop ALL", candidate["launch_preview"])
                self.assertNotIn("--cap-add", candidate["launch_preview"])
                reservation = ask("reserve")
                masked = reservation["card"].pop("command")
                self.assertEqual("--cap-drop ALL" in masked, drop)
                self.assertEqual("--cap-add" in masked, add)
                self.assertNotIn("CHOWN", masked)
                self.assertEqual(reservation["card"],dict(engine="docker",mode="enforce",run_as="10001",
                    codes=["R07"],gaps=[],retention=None,capabilities=dict(drop_all=drop,add=add)))
                ask("settle",receipt=reservation["receipt"],answer="rejected")
                old = ask("local")
                self.assertEqual(old["previous_failure"],dict(request_id=reservation["receipt"],reason="rejected"))
                self.assertNotIn("saved_yandex", old)
                self.assertEqual(old["launch_preview"],candidate["launch_preview"])
                self.assertIsNone(ask("reserve"))

    def test_known_image_and_masking(self):
        data = dict(Image="nginx",HostConfig=dict(Privileged=True),User="10002:10002")
        shape = project(data, (10001,10002))
        self.assertIn("--user 10002:10002", render(shape,None,corrected=True))
        self.assertTrue(render(shape,None,corrected=True).endswith(" nginx"))
        for field in ("Image","Entrypoint","Cmd","Env","Labels","User","WorkingDir"):
            marker="SYNTHETIC_SECRET_MARKER"
            changes={field: [marker] if field in ("Cmd","Env","Entrypoint") else marker}
            shape = project(dict(data,**changes),(10001,))
            self.assertNotIn(marker, json.dumps(shape))
            self.assertNotIn(marker, render(shape,None,corrected=True))

    def test_explicit_security_flags_and_readonly_storage(self):
        data = dict(Image="redis", HostConfig=dict(SecurityOpt=["no-new-privileges:false"],
                    Tmpfs={"/tmp": "ro,noexec"}, Mounts=[dict(Type="volume", Target="/data", ReadOnly=True)]))
        shape = project(data, (10001,))
        self.assertIn("no-new-privileges=false", render(shape, None, corrected=False))
        cmd = render(shape, None, corrected=True)
        self.assertNotIn("no-new-privileges=false", cmd)
        self.assertIn("no-new-privileges=true", cmd)
        self.assertIn("--tmpfs /tmp:ro,", cmd)
        self.assertIn("target=/data,readonly", cmd)

    def test_allowed_and_technical_failures_do_not_capture(self):
        with TemporaryDirectory() as folder:
            db = Journal(Path(folder) / "journal.db")
            plugin = Plugin(db)
            self.assertTrue(plugin(False, create())["Allow"])
            self.assertTrue(plugin(False, dict(create(),RequestBody=""))["Err"])
            with db.transaction() as con:
                self.assertEqual(con.execute("SELECT COUNT(*) FROM launch_previews").fetchone(),(0,))
