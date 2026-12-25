#!/bin/bash
# Single-host integration test. Only the private gateway owner may run the exercise.
set -euo pipefail
trap 'echo "P11 failed at line $LINENO" >&2' ERR
umask 077
uid=$(id -u)
gid=$(id -g)
[[ $uid != 0 && $PWD == /home/*/Documents/ContainerGuard && $PWD == "$(pwd -P)" ]]
[[ $(getent group "$gid" | cut -d: -f4) == "" ]]
[[ $(getent passwd | awk -F: -v g="$gid" '$4==g{n++} END{print n}') == 1 ]]
[[ -d .state && ! -L .state && $(stat -c %u:%a .state) == "$uid:700" ]]
cmp .state/policy.yaml configs/policy.yaml
source scripts/lab-client.sh
lab_ready
[[ -z $(docker ps -q) && $(docker info -f '{{json .Plugins.Authorization}}') == '["cg10"]' ]]
im=$(awk '/^    image:/ {print $2}' examples/compose.yaml)
[[ $im =~ ^docker.io/library/busybox:1\.36\.1@sha256:[0-9a-f]{64}$ ]]
imgid=$(docker image inspect "$im" -f '{{.Id}}')
main_pid=$(systemctl show -p MainPID --value cg10-plugin)
base=/run/cg10-p11
admin=$base-admin
plugin=$base-plugin
control=$base-control
engine=$base-engine
for path in "$admin" "$plugin" "$control" "$engine"; do
    [[ ! -e $path && ! -L $path ]]
done
for unit in cg10-p11-{admin,plugin,engine}; do
    [[ $(systemctl show "$unit" -p LoadState --value) == not-found ]]
done
name="cg10-p11-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
sandbox=$(mktemp -d .state/p11-XXXXXXXX)
sed 's/^mode: enforce$/mode: audit/' configs/policy.yaml > "$sandbox/audit.yaml"
echo "P11 $name main_pid=$main_pid"
units=()
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if (( ${#units[@]} )) && [[ -d $admin ]]; then
        sudo -n install -m 0644 configs/policy.yaml "$admin/policy.yaml" || rc=1
        cmp configs/policy.yaml "$admin/policy.yaml" || rc=1
    fi
    for unit in "${units[@]}"; do
        if systemctl is-active --quiet "$unit"; then
            sudo -n systemctl stop "$unit" || rc=1
        fi
    done
    for path in "$admin" "$plugin" "$control" "$engine"; do
        [[ ! -e $path ]] || rc=1
    done
    cmp .state/policy.yaml configs/policy.yaml || rc=1
    [[ $(systemctl show -p MainPID --value cg10-plugin) == "$main_pid" ]] || rc=1
    source scripts/lab-client.sh
    lab_ready || rc=1
    echo "cleanup rc=$rc main_pid=$main_pid"
    exit "$rc"
}
trap cleanup EXIT
sudo -S -p '' -v
sudo -n systemd-run --collect --unit=cg10-p11-admin \
    -p 'RuntimeDirectory=cg10-p11-admin cg10-p11-engine' -p RuntimeDirectoryMode=0711 \
    /usr/bin/sleep 300
units=(cg10-p11-admin)
for n in {1..30}; do [[ -d $engine && -d $admin ]] && break; sleep .1; done
[[ $(stat -c %u:%a "$admin") == 0:711 && $(stat -c %u:%a "$engine") == 0:711 ]]
sudo -n install -m 0644 configs/policy.yaml "$admin/policy.yaml"
sudo -n install -d -m 0700 -o 10001 -g 10001 "$admin/work"
contents=$(sudo -n ls -A "$admin/work")
[[ -z $contents ]]
stat -c '%u %g %a %n' "$admin" "$admin/policy.yaml" "$admin/work"
printf '{}\n' | sudo -n tee "$admin/daemon.json" >/dev/null
sudo -n systemd-run --collect --unit=cg10-p11-plugin --uid="$uid" --gid="$gid" \
    -p NoNewPrivileges=yes -p 'RuntimeDirectory=cg10-p11-plugin cg10-p11-control' \
    -p RuntimeDirectoryMode=0700 -p RuntimeMaxSec=200 -p PartOf=cg10-p11-admin.service \
    -p "BindPaths=$engine:/run/cg10-engine" --working-directory="$PWD" \
    "$PWD/.venv/bin/python" -u scripts/p11.py service
units=(cg10-p11-plugin cg10-p11-admin)
for n in {1..60}; do [[ -S $plugin/cg10.sock ]] && break; sleep .1; done
[[ -S $plugin/cg10.sock && -S $control/client.sock ]]
sudo -n systemd-run --collect --unit=cg10-p11-engine -p Delegate=yes \
    -p KillMode=mixed -p TimeoutStopSec=30 -p RuntimeMaxSec=160 \
    -p PartOf=cg10-p11-admin.service -p 'TemporaryFileSystem=/run/docker /run/containerd' \
    -p "BindReadOnlyPaths=$plugin:/run/docker/plugins" \
    /usr/bin/dockerd --config-file="$admin/daemon.json" \
    --host="unix://$engine/docker.sock" --group="$(id -gn)" \
    --pidfile="$engine/docker.pid" --data-root="$engine/data" --exec-root="$engine/exec" \
    --containerd-namespace=cg10p11 --containerd-plugins-namespace=cg10p11-plugins \
    --bridge=none --iptables=false --ip6tables=false --ip-masq=false \
    --ip-forward=false --userland-proxy=false --authorization-plugin=cg10
units=(cg10-p11-engine cg10-p11-plugin cg10-p11-admin)
private() { docker --host "unix://$control/client.sock" "$@"; }
for n in {1..60}; do private info >/dev/null 2>&1 && break; sleep .2; done
[[ $(private info -f '{{.DockerRootDir}}') == "$engine/data" ]]
[[ $(private info -f '{{json .Plugins.Authorization}}') == '["cg10"]' ]]
echo "private Engine ready"
# Import the pinned image administratively. The client gateway caps bodies at 2 MiB.
docker image save "$im" | docker --host "unix://$engine/docker.sock" image load
if ! private image inspect "$im" >/dev/null 2>&1; then
    private pull --platform=linux/amd64 "$im"
fi
[[ $(private image inspect "$im" -f '{{.Id}}') == "$imgid" ]]
echo "image $imgid"
operator() {
    sudo -n systemd-run --quiet --wait --collect --pipe --working-directory="$PWD" \
        --unit="$name-$1" -p NoNewPrivileges=yes -p RuntimeMaxSec=50 \
        -p "BindReadOnlyPaths=$control:/run/cg10-control" \
        -p "InaccessiblePaths=/run/docker.sock /run/cg10-engine $engine /run/cg10-plugin $plugin $PWD/.state/guard.sqlite3" \
        -p 'RestrictAddressFamilies=AF_UNIX' -p PrivateTmp=yes -p PrivateNetwork=yes \
        --setenv=DOCKER_HOST=unix:///run/cg10-control/client.sock \
        --setenv=DOCKER_CONFIG="$PWD/$sandbox" --setenv=HOME="$PWD/$sandbox" \
        /usr/bin/setpriv --reuid "$uid" --regid "$gid" --clear-groups --no-new-privs \
        "$PWD/.venv/bin/python" -u scripts/p11.py "$1" "$name" "$im"
}
test_pid=$(systemctl show -p MainPID --value cg10-p11-plugin)
[[ $test_pid != 0 ]]
operator write
cmp "$admin/policy.yaml" configs/policy.yaml
echo "original Enforce unchanged"
sudo -n install -m 0644 "$sandbox/audit.yaml" "$admin/policy.yaml"
cmp "$admin/policy.yaml" "$sandbox/audit.yaml"
echo "admin staged Audit, no reload"
operator reload
cmp "$admin/policy.yaml" "$sandbox/audit.yaml"
matches=$(private ps -aq --filter "name=^/$name$")
contents=$(sudo -n ls -A "$admin/work")
[[ -z $contents && -z $matches ]]
[[ $(systemctl show -p MainPID --value cg10-p11-plugin) == "$test_pid" ]]
echo "test_pid=$test_pid containers=0 work_entries=0"
.venv/bin/python scripts/p11.py verify
sudo -n install -m 0644 configs/policy.yaml "$admin/policy.yaml"
cmp "$admin/policy.yaml" configs/policy.yaml
echo "P11 and D04a verified, Enforce file restored"
