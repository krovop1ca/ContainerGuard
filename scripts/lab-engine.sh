#!/bin/bash
# Запускать обычным пользователем из корня проекта. Только для выделенного стенда.
set -euo pipefail
unit=cg10-engine.service
runtime=/run/cg10-engine
state=/var/lib/cg10-engine
[[ "$(id -u)" != 0 ]]
case "${1:-}" in
  stop)
    [[ "$(systemctl show "$unit" -p Transient --value)" == yes ]]
    [[ "$(systemctl show "$unit" -p Description --value)" == "ContainerGuard lab Docker" ]]
    sudo -S systemctl stop "$unit"; return 0 2>/dev/null || exit 0 ;;
  baseline) auth=() ;;
  authz)
    [[ -S /run/cg10-plugin/cg10.sock ]]
    auth=(--authorization-plugin=cg10) ;;
  *) echo 'Usage: scripts/lab-engine.sh baseline|authz|stop' >&2; exit 2 ;;
esac
[[ "$(systemctl show "$unit" -p LoadState --value)" == not-found ]]
[[ ! -e "$runtime" && ! -L "$runtime" ]]
[[ ! -L "$state" && ( ! -e "$state" || $(stat -c %u:%a "$state") == 0:700 ) ]]
mounts=(-p TemporaryFileSystem=/run/docker -p TemporaryFileSystem=/run/containerd)
if [[ "$1" == authz ]]; then
    mounts+=(-p BindReadOnlyPaths=/run/cg10-plugin:/run/docker/plugins)
fi
sudo -S systemd-run --unit="$unit" --collect --description="ContainerGuard lab Docker" \
    -p Delegate=yes -p KillMode=mixed -p TimeoutStopSec=45s \
    -p RuntimeDirectory=cg10-engine -p StateDirectory=cg10-engine \
    -p StateDirectoryMode=0700 "${mounts[@]}" \
    /bin/sh -eu -c 'cd /var/lib/cg10-engine
        test -f .cg10 || test -z "$(ls -A)"
        touch .cg10
        printf "{}\\n" > /run/cg10-engine/daemon.json
        exec /usr/bin/dockerd "$@"' cg10 \
    --config-file="$runtime/daemon.json" --host="unix://$runtime/docker.sock" \
    --pidfile="$runtime/dockerd.pid" --data-root="$state/data" --exec-root="$runtime/exec" \
    --containerd-namespace=cg10 --containerd-plugins-namespace=cg10-plugins \
    --bridge=none --iptables=false --ip6tables=false --ip-masq=false \
    --ip-forward=false --userland-proxy=false "${auth[@]}"
