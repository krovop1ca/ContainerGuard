"""Прогон ветвей установщика без systemd, прав root, загрузок и настоящих служб."""
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
BASH = r"C:\Program Files\Git\bin\bash.exe" if os.name == "nt" else "/bin/bash"
STUBS = r"""
source deploy/install.sh
if [[ $OSTYPE == msys* ]]; then cd "$(cygpath -u "$FIXTURE")"; else cd "$FIXTURE"; fi
base=$PWD
stage=$base/.state/release-abc-12345678
sha=abc
unitdir=$base/etc
engine=$base/engine
uid=1000
check_host() { :; }
check_private_state() { echo preflight; }
check_absent() { :; }
sync_environment() { :; }
prepare_initial() {
    mkdir -p "$stage/configs" "$unitdir"
    printf 'source\n' > "$stage/configs/policy.yaml"
    for u in "${units[@]}"; do echo "$u" > "$stage/$u"; done
    echo prepared
}
verify_initial() { printf 'verify\n'; [[ $SCENARIO != fail ]]; }
systemctl() {
    [[ $1 == show ]] || exit 98
    case "$SCENARIO:$2" in
        existing:*|partial:cg10-engine.service|pair:cg10-engine.service|pair:cg10-plugin.service)
            echo loaded ;;
        *) echo not-found; return 4 ;;
    esac
}
function exec { echo "dispatch $*"; exit 0; }
function install { cp -- "${@: -2:1}" "${@: -1}"; }
sudo() {
    [[ $1 == -v ]] && return 0
    [[ $1 == -n ]] || exit 96
    shift
    case $1 in
        systemctl) echo "simulate ${*:2}" ;;
        mkdir) mkdir -p "$engine" ;;
        install) shift; install "$@" ;;
        mv) mv -- "${@: -2:1}" "${@: -1}" ;;
        test|cmp) "$@" ;;
        *) exit 95 ;;
    esac
}
"""


class InstallTests(unittest.TestCase):
    def simulate(self, scenario, action, success=True):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name)
        (path / ".state").mkdir()
        config = path / ".state/policy.yaml"
        config.write_bytes(b"existing")
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "-c", STUBS + '\nrun_install "$@"\n', "dry", action],
            env=dict(os.environ, SCENARIO=scenario, FIXTURE=temp.name, BASH_ENV=""), cwd=ROOT,
            text=True, encoding="utf-8", errors="replace", timeout=10, capture_output=True)
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        self.assertEqual(config.read_bytes(), b"existing")
        return path, result.stdout

    def test_check_without_installation(self):
        path, out = self.simulate("fresh", "check")
        self.assertIn("prepared", out)
        self.assertNotIn("simulate", out)
        self.assertFalse((path / "engine").exists())
        self.assertEqual(list((path / ".state").iterdir()), [path / ".state/policy.yaml"])

    def test_repeat_and_upgrade(self):
        for scenario, action in (("existing", "install"), ("pair", "check"), ("existing", "rollback")):
            _, out = self.simulate(scenario, action)
            self.assertEqual(out.strip(), f"dispatch bash deploy/upgrade.sh {action}")

    def test_preflight_failure(self):
        for scenario, action in (("partial", "install"), ("fresh", "rollback"), ("fresh", "bad")):
            _, out = self.simulate(scenario, action, success=False)
            self.assertEqual(out, "")

    def test_first_activation(self):
        path, out = self.simulate("fresh", "install")
        self.assertIn("simulate start cg10-engine.service cg10-panel.service", out)
        self.assertIn("verify", out)
        self.assertEqual(len(list((path / "etc").glob("cg10-*.service"))), 3)
        self.assertNotIn("docker.service", out)

    def test_failed_activation_undoes_only_our_units(self):
        path, out = self.simulate("fail", "install", success=False)
        self.assertIn("verify", out)
        self.assertEqual(len(list((path / "engine").glob("disabled-*-cg10-*.service"))), 3)
        self.assertEqual(list((path / "etc").iterdir()), [])
        self.assertEqual(out.count("simulate stop cg10-"), 3)
        self.assertNotIn("docker.service", out)
