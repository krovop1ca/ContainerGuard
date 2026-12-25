#!/bin/bash
# Prerequisites: private lab owner, systemd, Docker+Compose, verified uv 0.14.0.
set -euo pipefail
umask 077
[[ $(id -u) != 0 && -z $(git status --porcelain) && ! -L .state ]]
[[ $(uname -sm) == 'Linux x86_64' && -d /run/systemd/system ]]
docker compose version
command -v dockerd curl systemd-analyze git >/dev/null
mkdir -p -m 700 .state
[[ $(stat -c %u:%a .state) == "$(id -u):700" && ! -L .state/bin ]]
mkdir -p -m 700 .state/bin
if [[ ! -x .state/bin/uv ]]; then
    install -m 700 "$(command -v uv)" .state/bin/uv
fi
echo 'e930174cfb1365088be3adfe0c11fc34bf7416696210a38d696fc028c9b0d001  .state/bin/uv' | sha256sum -c
export UV_PYTHON_INSTALL_DIR="$PWD/.state/python" UV_PYTHON_BIN_DIR="$PWD/.state/bin"
export UV_CACHE_DIR="$PWD/.state/uv-cache" UV_NO_PROGRESS=1 UV_SYSTEM_CERTS=true
.state/bin/uv sync --locked --python 3.12.16
if [[ ! -e .state/policy.yaml && ! -L .state/policy.yaml ]]; then
    install -m 600 configs/policy.yaml .state/policy.yaml
fi
.venv/bin/pytest -m "not integration" -q -x
source scripts/lab-client.sh
if [[ $(systemctl show cg10-engine -p LoadState --value) == not-found ]]; then
    [[ $(systemctl show cg10-plugin -p LoadState --value) == not-found ]]
    [[ ! -e /run/cg10-engine && ! -e /run/cg10-plugin && ! -e /run/cg10-control ]]
    source scripts/lab-plugin.sh enforce
    source scripts/lab-engine.sh authz
fi
for k in {1..50}; do
    if lab_ready 2>/dev/null; then break; fi
    sleep .3
done
lab_ready
[[ $(docker info -f '{{json .Plugins.Authorization}}') == '["cg10"]' ]]
img=$(awk '/^    image:/ {print $2}' examples/compose.yaml)
if ! docker image inspect "$img" -f '{{.Id}}' >/dev/null 2>&1; then
    docker pull --platform linux/amd64 "$img"
fi
.venv/bin/guard status
