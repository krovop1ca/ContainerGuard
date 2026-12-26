"""Прогон ветвей установщика без systemd, прав root, загрузок и настоящих служб."""
import os
from pathlib import Path
import shutil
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
docker_context() {
    echo "context $1"
    [[ $SCENARIO != "fail-$1" ]]
}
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

NSS_STUBS = r"""
source deploy/install.sh
uid=1000
id() {
    case "$1" in
        -un) printf '%s\n' owner ;;
        -g) printf '%s\n' "$PRIMARY_GID" ;;
        -gn) printf '%s\n' "$GROUP_NAME" ;;
        *) return 98 ;;
    esac
}
getent() {
    case "$*" in
        'passwd 1000') printf '%s\n' "$OWNER_BY_UID" ;;
        'passwd owner') printf '%s\n' "$OWNER_BY_NAME" ;;
        'passwd') printf '%s\n' "$PASSWD_LIST" ;;
        "group $PRIMARY_GID") printf '%s\n' "$GROUP_BY_GID" ;;
        "group $GROUP_NAME") printf '%s\n' "$GROUP_BY_NAME" ;;
        'group') printf '%s\n' "$GROUP_LIST" ;;
        *) return 98 ;;
    esac
    [[ $* != "$FAILED_LOOKUP" ]]
}
check_private_group
"""

SYSTEMCTL_STUBS = r"""
source deploy/install.sh
mock_systemctl() {
    local reader=$1
    shift
    printf '%s: %s\n' "$reader" "$*" >&2
    if [[ $reader == direct && $BUS != direct || $BUS == unavailable ]]; then return 1; fi
    case "$*" in
        'show -p Version --value') echo 247 ;;
        'show cg10-plugin.service -p LoadState --value')
            printf '%s\n' "$UNIT_STATE"
            return "$UNIT_STATUS" ;;
        'show cg10-plugin.service -p DropInPaths --value') return 0 ;;
        'is-active --quiet cg10-engine.service'|'is-enabled --quiet cg10-panel.service')
            return 0 ;;
        *) return 98 ;;
    esac
}
systemctl() { mock_systemctl direct "$@"; }
sudo() {
    [[ $1 == -n && $2 == systemctl ]] || return 98
    shift 2
    mock_systemctl sudo "$@"
}
select_systemctl_reader
"""

READ_UNITS = """
unit_state cg10-plugin.service
systemctl_read show cg10-plugin.service DropInPaths
systemctl_read is-active cg10-engine.service
systemctl_read is-enabled cg10-panel.service
"""

OWNER = "owner:x:1000:2000::/home/owner:/bin/sh"
ROOT_PASSWD = "root:x:0:0::/root:/bin/sh"
ROOT_GROUP = "root:x:0:"
LOCAL_GROUP = "owner:x:2000:"
OS_LOGIN_GROUP = "owner:x:1000:owner"


class SystemctlReadTests(unittest.TestCase):
    def run_reader(self, bus, commands=READ_UNITS, state="not-found", status=0, **extra):
        return subprocess.run(
            [BASH, "--noprofile", "--norc", "-c", SYSTEMCTL_STUBS + commands],
            env=dict(os.environ, BUS=bus, UNIT_STATE=state, UNIT_STATUS=str(status), BASH_ENV="", **extra),
            cwd=ROOT, timeout=10, capture_output=True, text=True, encoding="utf-8", errors="replace",
        )

    def test_direct_and_sudo_reader(self):
        for bus, reader in (("direct", "direct"), ("fallback", "sudo")):
            with self.subTest(bus=bus):
                result = self.run_reader(bus)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), "not-found")
                reads = [
                    f"{reader}: show cg10-plugin.service -p LoadState --value",
                    f"{reader}: show cg10-plugin.service -p DropInPaths --value",
                    f"{reader}: is-active --quiet cg10-engine.service",
                    f"{reader}: is-enabled --quiet cg10-panel.service",
                ]
                if bus == "fallback":
                    reads.insert(0, "sudo: show -p Version --value")
                self.assertEqual(result.stderr.splitlines(), reads)

    def test_failure_on_both_paths_stops_before_reading_units(self):
        result = self.run_reader("unavailable")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stdout, "")
        self.assertIn("через sudo -n", result.stderr)
        self.assertNotIn("LoadState", result.stderr)

    def test_failed_or_empty_unit_read_is_never_reported_as_missing(self):
        for result in (self.run_reader("fallback", status=1),
                       self.run_reader("direct", state="")):
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "")
            self.assertIn("Не удалось прочитать LoadState", result.stderr)

    def test_fallback_rejects_other_commands_units_and_properties(self):
        for command in ("start cg10-plugin.service", "show docker.service LoadState",
                        "show cg10-plugin.service Environment", "is-active cg10-engine.service --host=other"):
            with self.subTest(command=command):
                result = self.run_reader("fallback", "systemctl_read " + command)
                self.assertEqual(result.returncode, 2)
                self.assertEqual(result.stderr.splitlines(), ["sudo: show -p Version --value"])

    def test_render_verifies_unit_files_without_sudo(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp).resolve()
            stage = base / ".state/release-test"
            (stage / "deploy").mkdir(parents=True)
            for template in (ROOT / "deploy").glob("cg10-*.service.in"):
                shutil.copyfile(template, stage / "deploy" / template.name)
            result = self.run_reader("fallback", r"""
repo=$PWD
if [[ $OSTYPE == msys* ]]; then cd "$(cygpath -u "$FIXTURE")"; else cd "$FIXTURE"; fi
stage="$PWD/.state/release-test"
id() {
    case "$1" in
        -u|-g) echo 1000 ;;
        -gn) echo owner ;;
        *) return 98 ;;
    esac
}
systemd-analyze() {
    [[ $# -eq 4 && $1 == verify && -f $2 && -f $3 && -f $4 ]]
    echo verified
}
source "$repo/deploy/render.sh" "$stage"
""", FIXTURE=str(base))
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), "verified")
            self.assertEqual(result.stderr.splitlines(), ["sudo: show -p Version --value"])


class PrivateGroupTests(unittest.TestCase):
    def check_group(self, expected, **overrides):
        fixture = {
            "OWNER_BY_UID": OWNER,
            "OWNER_BY_NAME": OWNER,
            "PASSWD_LIST": f"{ROOT_PASSWD}\n{OWNER}",
            "PRIMARY_GID": "2000",
            "GROUP_NAME": "owner",
            "GROUP_BY_GID": LOCAL_GROUP,
            "GROUP_BY_NAME": LOCAL_GROUP,
            "GROUP_LIST": f"{ROOT_GROUP}\n{LOCAL_GROUP}",
            "FAILED_LOOKUP": "",
        }
        fixture.update(overrides)
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "-c", NSS_STUBS],
            env=dict(os.environ, BASH_ENV="", **fixture), cwd=ROOT, timeout=10,
            capture_output=True, text=True, encoding="utf-8", errors="replace",
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)

    def test_local_private_group(self):
        self.check_group(0)
        # A local primary group can have its own name.
        group = "lab:x:2000:"
        self.check_group(0, GROUP_NAME="lab", GROUP_BY_GID=group,
                         GROUP_BY_NAME=group, GROUP_LIST=f"{ROOT_GROUP}\n{group}")

    def test_os_login_with_keyed_records_only(self):
        os_login_owner = OWNER.replace(":2000:", ":1000:")
        identity = {"PRIMARY_GID": "1000", "OWNER_BY_UID": os_login_owner, "OWNER_BY_NAME": os_login_owner}
        for groups in (ROOT_GROUP, f"{ROOT_GROUP}\n{OS_LOGIN_GROUP}"):
            with self.subTest(groups=groups):
                self.check_group(0, PASSWD_LIST=ROOT_PASSWD, GROUP_LIST=groups,
                                 GROUP_BY_GID=OS_LOGIN_GROUP, GROUP_BY_NAME=OS_LOGIN_GROUP, **identity)
        self.check_group(1, PASSWD_LIST=ROOT_PASSWD, GROUP_LIST=ROOT_GROUP,
                         GROUP_BY_GID="owner:x:2000:owner", GROUP_BY_NAME="owner:x:2000:owner")
        for name, row in (("owner", "owner:x:1000:"), ("lab", "lab:x:1000:owner")):
            with self.subTest(row=row):
                self.check_group(1, PASSWD_LIST=ROOT_PASSWD, GROUP_LIST=ROOT_GROUP,
                                 GROUP_NAME=name, GROUP_BY_GID=row, GROUP_BY_NAME=row, **identity)

    def test_reject_other_members_and_aliases(self):
        for row in ("owner:x:2000:visitor", "owner:x:2000:owner,visitor", "owner:x:2000:owner,owner"):
            with self.subTest(row=row):
                self.check_group(1, GROUP_BY_GID=row, GROUP_BY_NAME=row, GROUP_LIST=f"{ROOT_GROUP}\n{row}")
        for record in ("visitor:x:1001:2000::/home/visitor:/bin/sh",
                       "visitor:x:1000:2001::/home/visitor:/bin/sh",
                       "owner:x:1001:2001::/home/owner:/bin/sh", OWNER):
            with self.subTest(record=record):
                self.check_group(1, PASSWD_LIST=f"{ROOT_PASSWD}\n{OWNER}\n{record}")
        self.check_group(1, GROUP_LIST=f"{ROOT_GROUP}\n{LOCAL_GROUP}\nother:x:2000:visitor")
        os_login_owner = OWNER.replace(":2000:", ":1000:")
        self.check_group(1, PASSWD_LIST=f"{ROOT_PASSWD}\nvisitor:x:1001:1000::/home/visitor:/bin/sh",
                         PRIMARY_GID="1000", OWNER_BY_UID=os_login_owner,
                         OWNER_BY_NAME=os_login_owner, GROUP_LIST=ROOT_GROUP,
                         GROUP_BY_GID=OS_LOGIN_GROUP, GROUP_BY_NAME=OS_LOGIN_GROUP)

    def test_reject_incomplete_or_conflicting_records(self):
        for query in ("passwd 1000", "passwd owner", "passwd", "group 2000", "group owner", "group"):
            with self.subTest(query=query):
                self.check_group(1, FAILED_LOOKUP=query)
        self.check_group(1, OWNER_BY_UID="")
        self.check_group(1, OWNER_BY_NAME=OWNER.replace(":1000:", ":1001:"))
        wrong_primary_gid = OWNER.replace(":2000:", ":2001:")
        self.check_group(1, OWNER_BY_UID=wrong_primary_gid, OWNER_BY_NAME=wrong_primary_gid)
        self.check_group(1, GROUP_BY_GID="owner:x:2001:", GROUP_BY_NAME="owner:x:2001:")
        self.check_group(1, GROUP_BY_NAME="owner:x:2001:")
        self.check_group(1, GROUP_BY_GID="owner:x:2000")
        self.check_group(1, GROUP_LIST="")
        self.check_group(1, PASSWD_LIST="")
        self.check_group(1, PASSWD_LIST=ROOT_PASSWD)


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
        self.assertNotIn("context ", out)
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
        self.assertLess(out.index("context preflight"), out.index("prepared"))
        self.assertLess(out.index("verify"), out.index("context activate"))
        self.assertEqual(len(list((path / "etc").glob("cg10-*.service"))), 3)
        self.assertNotIn("docker.service", out)

    def test_failed_activation_undoes_only_our_units(self):
        path, out = self.simulate("fail", "install", success=False)
        self.assertNotIn("context activate", out)
        self.assertIn("verify", out)
        self.assertEqual(len(list((path / "engine").glob("disabled-*-cg10-*.service"))), 3)
        self.assertEqual(list((path / "etc").iterdir()), [])
        self.assertEqual(out.count("simulate stop cg10-"), 3)
        self.assertNotIn("docker.service", out)

    def test_context_failure_stops_install(self):
        _, out = self.simulate("fail-preflight", "install", success=False)
        self.assertNotIn("simulate", out)
        path, out = self.simulate("fail-activate", "install", success=False)
        self.assertIn("context activate", out)
        self.assertEqual(list((path / "etc").iterdir()), [])
        self.assertEqual(out.count("simulate stop cg10-"), 3)

    def test_installer_preserves_profile_path_before_lab_environment(self):
        body = r"""
source deploy/install.sh
python3() {
    [[ $1 == -I && $2 == deploy/docker_context.py && $3 == activate ]] || return 1
    [[ $4 == "/custom profile" && $# == 4 ]] || return 1
    echo owner-profile
}
export DOCKER_CONFIG=/work/.state/docker-client DOCKER_HOST=unix:///run/cg10-control/client.sock
docker_context activate
"""
        result = subprocess.run(
            [BASH, "--noprofile", "--norc", "-c", body],
            env=dict(os.environ, DOCKER_CONFIG="/custom profile", BASH_ENV=""), cwd=ROOT,
            text=True, encoding="utf-8", errors="replace", timeout=10, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "owner-profile")
