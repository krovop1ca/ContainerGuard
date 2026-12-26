"""Контекст владельца. Тесты не вызывают Docker и не меняют реальный профиль."""
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("docker_context", ROOT / "deploy/docker_context.py")
ctx = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ctx)


class ContextTests(unittest.TestCase):
    def setUp(self):
        self.current = "prior"
        self.endpoints = {"prior": "unix:///other.sock"}
        self.changes = []
        self.bad_default = False
        self.bad_target = False
        fake = patch.object(ctx, "docker", self.docker)
        fake.start()
        self.addCleanup(fake.stop)

    def docker(self, *args):
        if args[:2] == ("context", "ls"):
            return "\n".join(self.endpoints)
        if args[:2] == ("context", "inspect"):
            return self.endpoints[args[2]]
        if args == ("context", "show"):
            return self.current
        if args[0] == "context":
            action, name = args[1:3]
            self.changes.append((action, name))
            if action == "create":
                self.assertNotIn(name, self.endpoints)
                self.assertEqual(args[-2:], ("--docker", "host=" + ctx.HOST))
                self.endpoints[name] = ctx.HOST
            elif action == "use":
                self.assertIn(name, self.endpoints)
                self.current = name
            elif action == "rm":
                self.assertNotEqual(name, self.current)
                del self.endpoints[name]
            else:
                self.fail(args)
            return ""
        if args[0] == "--host=" + ctx.HOST:
            return ctx.EXPECTED
        if args[:2] == ("--context", ctx.NAME):
            return "wrong engine" if self.bad_target else ctx.EXPECTED
        self.assertEqual(args, ("info", "--format", ctx.INFO))
        self.assertEqual(self.current, ctx.NAME)
        return "missing AuthZ" if self.bad_default else ctx.EXPECTED

    def test_create_and_repeat(self):
        ctx.configure(False)
        self.assertFalse(self.changes)
        ctx.configure(True)
        ctx.configure(True)
        self.assertEqual(self.changes, [("create", ctx.NAME), ("use", ctx.NAME)])
        self.assertEqual(self.current,ctx.NAME)
        self.assertEqual(self.endpoints["prior"], "unix:///other.sock")

    def test_existing_endpoint_is_reused_and_foreign_is_preserved(self):
        self.endpoints[ctx.NAME] = "unix:///foreign.sock"
        for activate in (False, True):
            with self.assertRaises(ctx.ContextError):
                ctx.configure(activate)
        self.assertFalse(self.changes)
        self.endpoints[ctx.NAME] = ctx.HOST
        ctx.configure(True)
        self.assertEqual(self.changes, [("use", ctx.NAME)])

    def test_verification_failure_restores_previous_selection(self):
        self.bad_default = True
        for existing in (False, True):
            if existing:
                self.endpoints[ctx.NAME] = ctx.HOST
            with self.assertRaises(ctx.ContextError):
                ctx.configure(True)
            self.assertEqual(self.current, "prior")
            self.assertEqual(ctx.NAME in self.endpoints, existing)

    def test_failed_probe_does_not_switch(self):
        self.bad_target = True
        with self.assertRaises(ctx.ContextError):
            ctx.configure(True)
        self.assertEqual(self.changes, [("create",ctx.NAME),("rm",ctx.NAME)])
        self.assertEqual(self.current,"prior")

    def test_cli_profile_is_separate_from_private_installer_checks(self):
        lab = Path.cwd() / ".state/docker-client"
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, DOCKER_HOST="foreign",
                DOCKER_CONTEXT="foreign", DOCKER_CONFIG=str(lab)), patch.object(Path, "home",return_value=Path(tmp)):
            ctx.main("activate", str(lab))
            self.assertEqual(Path(os.environ["DOCKER_CONFIG"]), Path(tmp) / ".docker")
            self.assertNotIn("DOCKER_CONTEXT", os.environ)
            self.assertNotIn("DOCKER_HOST", os.environ)
            custom = Path(tmp) / "custom"
            ctx.main("activate", str(custom))
            self.assertEqual(Path(os.environ["DOCKER_CONFIG"]), custom)

    def test_broken_profile_is_left_untouched(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(os,"getuid",return_value=Path(tmp).stat().st_uid,
                                                               create=True):
            profile = Path(tmp) / "config.json"
            profile.write_bytes(b"{")
            with self.assertRaises(ValueError):
                ctx.main("activate", tmp)
            self.assertEqual(profile.read_bytes(),b"{")
            self.assertFalse(self.changes)
