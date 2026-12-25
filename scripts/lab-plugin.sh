#!/bin/bash
# Только для испытаний на изолированной ВМ. Запуск из корня проекта.
set -euo pipefail
unit=cg10-plugin.service
case "${1:-}" in
  stop)
    [[ "$(systemctl show "$unit" -p Transient --value)" == yes ]]
    [[ "$(systemctl show "$unit" -p Description --value)" == "ContainerGuard lab plugin" ]]
    sudo -S systemctl stop "$unit" ;;
  observe|enforce)
    command=(scripts/observe-authz.py)
    if [[ "$1" == enforce ]]; then command=(-m containerguard.authz.plugin); fi
    [[ ! -e /run/cg10-control && ! -L /run/cg10-control && ! -e /run/cg10-plugin && ! -L /run/cg10-plugin ]]
    sudo -S systemd-run --collect --unit="$unit" --description="ContainerGuard lab plugin" \
      --uid="$(id -u)" --gid="$(id -g)" -p NoNewPrivileges=yes \
      -p 'RuntimeDirectory=cg10-plugin cg10-control' -p RuntimeDirectoryMode=0700 \
      --working-directory="$PWD" "$PWD/.venv/bin/python" -u "${command[@]}"
    for attempt in {1..30}; do
        if [[ -S /run/cg10-plugin/cg10.sock ]]; then break; fi
        sleep 0.1
    done
    [[ -S /run/cg10-plugin/cg10.sock ]] ;;
  *) echo 'Usage: scripts/lab-plugin.sh observe|enforce|stop' >&2; exit 2 ;;
esac
