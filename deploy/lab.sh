#!/bin/bash
# Dedicated lab only. No edits to the stock Docker service or its configuration.
set -euo pipefail
umask 077
action=${1:-check}
case "$action" in check|install|test-rollback|remove) ;; *) exit 2 ;; esac
base=$(pwd -P)
[[ $PWD == "$base" && $base =~ ^/[a-zA-Z0-9_./-]+$ && $(id -u) != 0 ]]
[[ -d .state && ! -L .state && $(stat -c %u:%a .state) == "$(id -u):700" ]]
[[ -z $(git status --porcelain) && ! -e .state/roles.json ]]
gid=$(id -g)
group=$(id -gn)
[[ $group =~ ^[a-z_][a-z0-9_-]*$ ]]
[[ -z $(getent group "$gid" | cut -d: -f4) ]]
[[ $(getent passwd | awk -F: -v g="$gid" '$4==g{n++} END{print n}') == 1 ]]
exec 9>.state/deploy.lock
flock -n 9
sha=$(git rev-parse HEAD)
unitdir=/etc/systemd/system
units=(cg10-plugin.service cg10-engine.service)
previous=transient
if [[ -f $unitdir/cg10-plugin.service ]]; then previous=installed; fi
for u in "${units[@]}"; do
    f="$unitdir/$u"
    [[ ! -L $f && ! -e $f.d && ! -e /run/systemd/system/$u.d ]]
    if [[ $previous == installed ]]; then
        [[ $(head -1 "$f") == '# ContainerGuard managed lab v1' ]]
        [[ $(stat -c %u:%a "$f") == 0:644 ]]
        systemctl is-enabled --quiet "$u"
    else
        [[ ! -e "$f" && $(systemctl show "$u" -p Transient --value) == yes ]]
    fi
    systemctl is-active --quiet "$u"
done
source scripts/lab-client.sh
lab_ready
[[ -z $(docker ps -q) && $(docker info -f '{{json .Plugins.Authorization}}') == '["cg10"]' ]]
[[ $(systemctl show cg10-plugin -p WorkingDirectory --value) == "$base" ]]
[[ $(systemctl show cg10-engine -p Description --value) == "ContainerGuard lab Docker" ]]
for f in .state/policy.yaml .state/guard.sqlite3; do
    [[ -f "$f" && ! -L $f && $(stat -c %u:%a "$f") == "$(id -u):600" ]]
done
export UV_PYTHON_INSTALL_DIR="$PWD/.state/python" UV_PYTHON_BIN_DIR="$PWD/.state/bin"
export UV_CACHE_DIR="$PWD/.state/uv-cache" UV_NO_PROGRESS=1 UV_SYSTEM_CERTS=true
stage=$(mktemp -d "$base/.state/release-$sha-XXXXXXXX")
echo "stage $stage"
git archive "$sha" | tar -xf - -C "$stage"
.state/bin/uv sync --locked --offline --project "$stage" --python 3.12.16 --quiet
"$stage/.venv/bin/python" - <<'PY'
from containerguard.cli.main import request
from containerguard.policies.yaml_config import load
p = load(".state/policy.yaml")
s = request({"command":"status"})["data"]
assert s["authz"] and s["sqlite"] and p.version == s["version"]
print("Before", s["docker"], p.version)
PY
for u in "${units[@]}"; do
    sed -e "s|@UID@|$(id -u)|g;s|@GID@|$gid|g;s|@GROUP@|$group|g" \
        -e "s|@RELEASE@|$stage|g;s|@BASE@|$base|g" "deploy/$u.in" > "$stage/$u"
done
systemd-analyze verify "$stage/cg10-plugin.service" "$stage/cg10-engine.service"
if [[ $action == check ]]; then echo "preflight passed"; exit 0; fi
if [[ $action != install && $previous != installed ]]; then exit 2; fi
backup=$(mktemp -d "$base/.state/backup-$sha-XXXXXXXX")
echo "backup $backup"
cp -p .state/policy.yaml "$backup/"
if [[ $previous == installed ]]; then
    for u in "${units[@]}"; do cp "$unitdir/$u" "$backup/$u"; done
fi
printf '%s\n' "$previous" > "$backup/previous"
sudo -S test -f /var/lib/cg10-engine/.cg10
sudo -n cmp /run/cg10-engine/daemon.json - <<< '{}'
printf '{}\n' > "$backup/daemon.json"
docker info -f '{{.DockerRootDir}} {{json .Plugins.Authorization}}' > "$backup/docker.txt"
engine() { source scripts/lab-engine.sh "$@"; }
plugin() { source scripts/lab-plugin.sh "$@"; }
stop_units() {
    sudo -n systemctl stop cg10-engine.service
    sudo -n systemctl stop cg10-plugin.service
}
clear_units() {
    for u in "${units[@]}"; do
        if systemctl is-failed --quiet "$u"; then sudo -n systemctl reset-failed "$u"; fi
    done
    sudo -n systemctl disable "${units[@]}"
    for u in "${units[@]}"; do
        if [[ -f $unitdir/$u ]]; then
            [[ $(head -1 "$unitdir/$u") == '# ContainerGuard managed lab v1' ]] || return 1
            sudo -n mv -- "$unitdir/$u" "/var/lib/cg10-engine/disabled-$u-$(basename "$backup")"
        fi
    done
    sudo -n systemctl daemon-reload
    for u in "${units[@]}"; do
        for k in {1..30}; do
            if [[ $(systemctl show "$u" -p LoadState --value) == not-found ]]; then break; fi
            sleep .2
        done
        [[ $(systemctl show "$u" -p LoadState --value) == not-found ]]
    done
}
activate() {
    for u in "${units[@]}"; do
        sudo -n install -o root -g root -m 0644 "$1/$u" "$unitdir/$u"
    done
    sudo -n systemctl daemon-reload
    sudo -n systemctl enable "${units[@]}"
    sudo -n systemctl start cg10-engine.service
}
verify() {
    for k in {1..50}; do
        if lab_ready 2>/dev/null; then break; fi
        sleep .3
    done
    lab_ready
    [[ $(docker info -f '{{json .Plugins.Authorization}}') == '["cg10"]' ]]
    .venv/bin/python - <<'PY'
import time
from containerguard.cli.main import request
from containerguard.policies.yaml_config import load
for _ in range(30):
    s = request({"command":"status"})["data"]
    if s["monitor"]:
        break
    time.sleep(.2)
assert s["monitor"] and s["authz"] and s["sqlite"]
assert s["version"] == load(".state/policy.yaml").version
print("After", s["docker"], s["version"], "pid", s["pid"])
PY
}
rollback() {
    trap - EXIT
    echo "restoring $previous from $backup" >&2
    for u in cg10-engine.service cg10-plugin.service; do
        sudo -n systemctl stop "$u" || true
    done
    if [[ -f $backup/complete ]]; then
        mv .state/guard.sqlite3 "$backup/interrupted.sqlite3"
        cp -p "$backup/guard.sqlite3" .state/guard.sqlite3
        cp -p "$backup/policy.yaml" .state/policy.yaml
    fi
    if [[ $previous == installed ]]; then
        activate "$backup"
    else
        if [[ -f $unitdir/cg10-plugin.service ]]; then clear_units; fi
        plugin enforce
        sleep 1
        engine authz
    fi
    verify
    echo "rollback verified"
}
trap rollback EXIT
stop_units
python3 - "$backup" <<'PY'
import sqlite3, sys
with sqlite3.connect("file:.state/guard.sqlite3?mode=ro", uri=True) as db, \
        sqlite3.connect(sys.argv[1]+"/guard.sqlite3") as dest:
    db.backup(dest)
    assert dest.execute("PRAGMA integrity_check").fetchone()==("ok",)
    print("backup rows", dest.execute("SELECT COUNT(*) FROM checks").fetchone()[0])
PY
touch "$backup/complete"
if [[ $action == remove ]]; then
    clear_units
    plugin enforce
    engine baseline
    export DOCKER_HOST=unix:///run/cg10-engine/docker.sock
    for k in {1..50}; do
        if lab_ready 2>/dev/null; then break; fi
        sleep .3
    done
    lab_ready
    [[ $(docker info -f '{{json .Plugins.Authorization}}') == null ]]
    .venv/bin/python - <<'PY'
from containerguard.cli.main import request
s=request({"command":"status"})["data"]
assert s["docker"]=="enforce" and not s["authz"] and s["sqlite"]
print("S07 baseline", s["docker"], "authz",s["authz"])
PY
    engine stop
    plugin stop
    trap - EXIT
    echo "removed, isolated daemon stopped, data retained"
    exit 0
fi
activate "$stage"
verify
if [[ $action == test-rollback ]]; then
    echo "injected post-install failure"
    exit 41
fi
trap - EXIT
echo "installed $sha"
