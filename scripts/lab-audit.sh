#!/bin/bash
# Known objects only. Neither external client gets access to the guard database.
set -euo pipefail
[[ $(id -u) -ne 0 && $2 =~ ^[0-9a-f]{64}$ ]]
ref=$2
case "$1" in
podman)
set -eu
umask 077
export XDG_RUNTIME_DIR=/run/user/$(id -u)
p() { podman --root "$PWD/.state/podman" --runroot "$XDG_RUNTIME_DIR/cg10-podman" --storage-driver=vfs "$@"; }
p inspect --type container "$ref" | .venv/bin/python -m containerguard.adapters.snapshot podman "$ref"
;;
containerd)
set -euo pipefail
export PATH="$PWD/.state/bin:$PATH"
echo 'd169bc9996c7419ecc5e7d933d5e2e76f954e7674ad45e7ff547bcc8508c01d8  .state/bin/nerdctl' | sha256sum -c
pid=$(systemctl show -p MainPID --value cg10-engine.service)
[[ $pid -gt 1 && $(cat "/proc/$pid/comm") == dockerd ]]
[[ $(systemctl show -p Description --value cg10-engine.service) == 'ContainerGuard lab Docker' ]]
n() { sudo -S /usr/bin/nsenter --mount="/proc/$pid/ns/mnt" -- "$PWD/.state/bin/nerdctl" --address /run/cg10-engine/exec/containerd/containerd.sock --namespace cg10-audit --data-root /var/lib/cg10-engine/nerdctl "$@"; }
n inspect --type container "$ref" | .venv/bin/python -m containerguard.adapters.snapshot containerd "$ref"
;;
*) exit 2 ;;
esac
.venv/bin/guard inspect "$ref" --source "$1"
