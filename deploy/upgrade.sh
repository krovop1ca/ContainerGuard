#!/bin/bash
# Только уже установленная учебная пара. Данные и журнал не понижаются.
set -euo pipefail
source deploy/install.sh
action=$1
[[ $action =~ ^(check|install|rollback)$ ]]
check_host
[[ -z $(git status --porcelain) && ! -L .state && $(stat -c %u:%a .state) == "$uid:700" ]]
[[ ! -L .state/deploy.lock && ! -L .state/bin/uv && $(sha256sum < .state/bin/uv) == "$uv_hash  -" ]]
exec 9>.state/deploy.lock
flock -n 9
sha=$(git rev-parse HEAD)
for f in .state/policy.yaml .state/guard.sqlite3; do
    [[ -f $f && ! -L $f && $(stat -c %u:%a "$f") == "$uid:600" ]]
done
[[ ! -e .state/.policy.yaml.rollback ]]
has_panel=no
if [[ -f $unitdir/cg10-panel.service ]]; then has_panel=yes; fi
for u in "${units[@]}"; do
    file="$unitdir/$u"
    drop_ins=$(systemctl_read show "$u" DropInPaths)
    [[ ! -L $file && -z $drop_ins ]]
    if [[ $u == cg10-panel.service && $has_panel == no ]]; then
        [[ ! -e $file && $(unit_state "$u") == not-found ]]
        continue
    fi
    [[ $(systemctl_read show "$u" FragmentPath) == "$file" ]]
    [[ $(stat -c %u:%a "$file") == 0:644 ]]
    grep -Eq '^# ContainerGuard managed (lab|panel) v1$' "$file"
    systemctl_read is-enabled "$u"
    systemctl_read is-active "$u"
done
[[ $(systemctl_read show cg10-plugin.service WorkingDirectory) == "$base" ]]
[[ $(systemctl_read show cg10-plugin.service User) == "$uid" ]]
[[ $(systemctl_read show cg10-engine.service Description) == 'ContainerGuard lab Docker' ]]
source scripts/lab-client.sh
idle() {
    timeout 6 docker info -f '{{.DockerRootDir}} {{json .Plugins.Authorization}} {{.ContainersRunning}} {{.ContainersPaused}}' |
        grep -Fxq '/var/lib/cg10-engine/data ["cg10"] 0 0' ||
        fail_install 'Учебный Docker занят или не подтверждены его параметры.'
}

active() {
    .venv/bin/python -I - <<'PY'
from containerguard.cli.main import request
from containerguard.policies.yaml_config import load
p = load(".state/policy.yaml")
s = request({"command":"status"})["data"]
rules = request({"command":"rules"})["data"]
assert s["authz"] and s["monitor"] and s["sqlite"]
assert p.version == s["version"] == rules["version"]
assert {r["id"]:r["enabled"] for r in rules["rules"]} == p.enabled
print(p.mode, p.version, sum(p.enabled.values()))
PY
}
validate_release() {
    local exe
    exe=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$1/cg10-plugin.service")
    [[ $exe == "$base"/.state/release-*/.venv/bin/python && -x $exe ]]
    "$exe" -I -c 'from containerguard.policies.yaml_config import load; import sys; load(sys.argv[1])' "$2"
    if [[ -f $1/cg10-panel.service ]]; then
        exe=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$1/cg10-panel.service")
        [[ $exe == "$base"/.state/release-*/.venv/bin/guard-panel && -x $exe ]]
    fi
}
idle
validate_release "$unitdir" .state/policy.yaml
previous=$(active)
echo "before $previous"
if [[ $action == install ]]; then docker_context preflight; fi
if [[ $action == rollback ]]; then
    [[ -f .state/panel-previous && ! -L .state/panel-previous ]] ||
        fail_install 'Нет предыдущего выпуска для отката.'
    stage=$(cat .state/panel-previous)
    [[ $stage == "$base"/.state/panel-backup-* && -d $stage && ! -L $stage &&
       $(dirname "$stage") == "$base/.state" && $(stat -c %u:%a "$stage") == "$uid:700" ]]
    (cd "$stage" && sha256sum --quiet -c SHA256SUMS)
    validate_release "$stage" "$stage/policy.yaml"
    cmp -s "$stage/cg10-engine.service" "$unitdir/cg10-engine.service"
    expected=$(cat "$stage/profile")
else
    stage=$(mktemp -d "$base/.state/release-$sha-XXXXXXXX")
    discard_check() {
        [[ $stage == "$base/.state/release-$sha-"???????? && ! -L $stage &&
           $(realpath "$stage") == "$stage" && $(stat -c %u:%a "$stage") == "$uid:700" ]]
        rm -rf -- "$stage"
    }
    trap discard_check EXIT
    git archive "$sha" | tar -xf - -C "$stage"
    sync_environment "$stage"
    (cd "$stage" && .venv/bin/python -I -m pytest -m 'not integration' -q --tb=short)
    bash deploy/render.sh "$stage"
    cmp -s "$stage/cg10-engine.service" "$unitdir/cg10-engine.service" ||
        fail_install 'Изменился юнит учебного движка. Замена отменена.'
    validate_release "$stage" .state/policy.yaml
    "$stage/.venv/bin/python" -I - "$has_panel" <<'PY'
import os, socket, sys
from containerguard.panel.main import FILES, STATIC, HOST, PORT
from containerguard.panel.events import read_events
from containerguard.cli.roles import roles
assert all((STATIC / name).is_file() for name, _ in FILES.values())
assert roles(".state/roles.json")[os.getuid()] == "admin"
print("journal", len(read_events(".state/guard.sqlite3", os.getuid(), "admin")["events"]))
if sys.argv[1] == "no":
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((HOST, PORT))
PY
    expected=$previous
    if [[ $action == check ]]; then echo "preflight passed $sha"; exit 0; fi
    sync_environment "$base"
    # Правки инструкции и тестов сами по себе не требуют остановки.
    same_release() {
        local running file
        running=$(sed -n 's|^ExecStart=\(.*\)/.venv/bin/python .*|\1|p' "$unitdir/cg10-plugin.service")
        [[ $running == "$base"/.state/release-* && -d $running && ! -L $running ]] || return 1
        for file in pyproject.toml uv.lock deploy/ready.py; do
            cmp -s "$running/$file" "$stage/$file" || return 1
        done
        for file in cg10-plugin.service cg10-panel.service; do
            sed "s|$stage/|$running/|g" "$stage/$file" | cmp -s - "$unitdir/$file" || return 1
        done
        diff -qr --exclude=__pycache__ -- "$running/src" "$stage/src" >/dev/null
    }
    if [[ $has_panel == yes ]] && same_release; then
        .venv/bin/guard-panel check
        docker_context activate
        echo 'already installed'
        exit 0
    fi
fi
if [[ -t 0 ]]; then sudo -v; else sudo -S -p '' -v; fi
sudo -n test -f /var/lib/cg10-engine/.cg10
sudo -n cmp /run/cg10-engine/daemon.json - <<< '{}'
backup=$(mktemp -d "$base/.state/panel-backup-$sha-XXXXXXXX")
echo "backup $backup"
cp -p .state/policy.yaml "$backup/"
printf '%s\n' "$previous" > "$backup/profile"
for u in "${units[@]}"; do
    if [[ -f $unitdir/$u ]]; then cp "$unitdir/$u" "$backup/"; fi
done
.venv/bin/python -I - "$backup" <<'PY'
import sqlite3, sys
with sqlite3.connect("file:.state/guard.sqlite3?mode=ro", uri=True) as db, \
        sqlite3.connect(sys.argv[1]+"/guard.sqlite3") as dest:
    db.backup(dest)
    assert dest.execute("PRAGMA integrity_check").fetchone()==("ok",)
    print("verified backup rows", dest.execute("SELECT COUNT(*) FROM checks").fetchone()[0])
PY
(cd "$backup" && sha256sum *.service policy.yaml guard.sqlite3 profile > SHA256SUMS && sha256sum --quiet -c SHA256SUMS)
validate_release "$backup" "$backup/policy.yaml"
systemd-analyze verify "$backup"/*.service

stop_managed() {
    if [[ -f $unitdir/cg10-panel.service ]]; then sudo -n systemctl stop cg10-panel.service; fi
    sudo -n systemctl stop cg10-engine.service
    sudo -n systemctl stop cg10-plugin.service
}
activate_release() {
    local release=$1
    sudo -n install -m 644 -o root -g root "$release/cg10-plugin.service" "$unitdir/"
    if [[ -f $release/cg10-panel.service ]]; then
        sudo -n install -m 644 -o root -g root "$release/cg10-panel.service" "$unitdir/"
    elif [[ -f $unitdir/cg10-panel.service ]]; then
        sudo -n systemctl disable cg10-panel.service
        sudo -n mv -T "$unitdir/cg10-panel.service" "$engine/disabled-$(basename "$backup")-panel"
    fi
    sudo -n systemctl daemon-reload
    sudo -n systemctl start cg10-engine.service
    if [[ -f $release/cg10-panel.service ]]; then
        sudo -n systemctl enable --now cg10-panel.service
    fi
}
verify_release() {
    local release=$1 profile=$2
    for attempt in {1..30}; do
        if [[ $(active 2>/dev/null) == "$profile" ]] && lab_ready 2>/dev/null; then
            if [[ ! -f $release/cg10-panel.service ]] || .venv/bin/guard-panel check 2>/dev/null; then
                echo "ready $profile"
                return 0
            fi
        fi
        sleep .3
    done
    return 1
}
restore() {
    trap - EXIT INT TERM HUP
    echo "restoring verified backup $backup" >&2
    sudo -n systemctl daemon-reload
    stop_managed
    cp -p "$backup/policy.yaml" .state/policy.yaml
    activate_release "$backup"
    verify_release "$backup" "$previous"
    echo "rollback verified"
    exit 1
}
[[ $(active) == "$previous" ]]
cmp -s "$backup/policy.yaml" .state/policy.yaml
idle
date -Ins
trap restore EXIT
trap 'exit 1' INT TERM HUP
stop_managed
if [[ $action == rollback ]]; then cp -p "$stage/policy.yaml" .state/policy.yaml; fi
activate_release "$stage"
verify_release "$stage" "$expected"
if [[ $action == install ]]; then docker_context activate; fi
printf '%s\n' "$backup" > "$backup/previous.tmp"
mv -T "$backup/previous.tmp" .state/panel-previous
trap - EXIT INT TERM HUP
date -Ins
echo "verified $action $stage"
