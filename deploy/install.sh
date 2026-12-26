#!/bin/bash
# Из корня проверенного клона. Новая установка или передача уже работающей пары upgrade.sh.
set -euo pipefail
umask 077

units=(cg10-plugin.service cg10-engine.service cg10-panel.service)
# Сохраняем путь до подключения scripts/lab-client.sh, без содержимого профиля.
owner_docker_config=${DOCKER_CONFIG:-"$HOME/.docker"}
owner_docker_override=${DOCKER_CONTEXT:+yes}${DOCKER_HOST:+yes}
docker_context() {
    python3 -I deploy/docker_context.py "$1" "$owner_docker_config" || return 1
    if [[ $1 == activate && -n $owner_docker_override ]]; then
        printf '%s\n' 'В терминале задан DOCKER_HOST или DOCKER_CONTEXT. Для проверки откройте новый терминал без этих переменных.' >&2
    fi
}

systemctl_reader=(systemctl)
unitdir=/etc/systemd/system
engine=/var/lib/cg10-engine
uv_hash=e930174cfb1365088be3adfe0c11fc34bf7416696210a38d696fc028c9b0d001

fail_install() { printf 'ContainerGuard: %s\n' "$*" >&2; exit 1; }

select_systemctl_reader() {
    local version
    if version=$(systemctl show -p Version --value 2>/dev/null) && [[ -n $version ]]; then
        systemctl_reader=(systemctl)
    elif version=$(sudo -n systemctl show -p Version --value) && [[ -n $version ]]; then
        systemctl_reader=(sudo -n systemctl)
    else
        fail_install 'Не удалось прочитать состояние системного менеджера напрямую или через sudo -n.'
    fi
}

systemctl_read() {
    [[ $# -ge 2 && $# -le 3 ]] || return 2
    local action=$1 unit=$2 property=${3:-}
    [[ $unit =~ ^cg10-(plugin|engine|panel)\.service$ ]] || return 2
    case "$action" in
        show)
            [[ $property =~ ^(LoadState|DropInPaths|FragmentPath|WorkingDirectory|User|Description)$ ]] || return 2
            "${systemctl_reader[@]}" show "$unit" -p "$property" --value ;;
        is-active|is-enabled)
            [[ $# -eq 2 ]] || return 2
            "${systemctl_reader[@]}" "$action" --quiet "$unit" ;;
        *) return 2 ;;
    esac
}

unit_state() {
    local state status=0
    state=$(systemctl_read show "$1" LoadState) || status=$?
    if [[ ! $state =~ ^[a-z-]+$ || ( $status != 0 && ! ( $status == 4 && $state == not-found ) ) ]]; then
        fail_install "Не удалось прочитать LoadState службы $1."
    fi
    printf '%s\n' "$state"
}

check_host() {
    local dep
    [[ $(uname -sm) == 'Linux x86_64' && -f /etc/debian_version && -d /run/systemd/system ]] ||
        fail_install 'Нужна Debian x86-64 с systemd.'
    for dep in git systemctl systemd-analyze sudo flock curl docker dockerd tar sha256sum timeout python3; do
        command -v "$dep" >/dev/null || fail_install "Отсутствует $dep."
    done
    base=$(pwd -P)
    uid=$(id -u)
    [[ $uid != 0 && $PWD == "$base" && $base =~ ^/[a-zA-Z0-9_./-]+$ &&
       $(git rev-parse --show-toplevel) == "$base" && $(stat -c %u .) == "$uid" ]] ||
        fail_install 'Запустите от владельца клона в корне репозитория без пробелов в пути.'
    select_systemctl_reader
}

check_absent() {
    local u path
    for u in "${units[@]}"; do
        [[ $(unit_state "$u") == not-found ]] || fail_install "Уже существует $u."
        for path in "$unitdir/$u" "$unitdir/$u.d" "/run/systemd/system/$u.d" \
                    "$unitdir/multi-user.target.wants/$u"; do
            [[ ! -e $path && ! -L $path ]] || fail_install "Занят путь $path."
        done
    done
    for path in /run/cg10-{plugin,control,engine,panel}; do
        [[ ! -e $path && ! -L $path ]] || fail_install "Занят путь $path."
    done
}

check_private_group() {
    local name gid group owner owner_by_name group_record group_by_name members
    local field='[^:[:cntrl:]]*' allow_keyed_only=0
    name=$(id -un) && gid=$(id -g) && group=$(id -gn) || return 1
    [[ $uid =~ ^[1-9][0-9]*$ && $gid =~ ^[1-9][0-9]*$ &&
       $name =~ ^[a-zA-Z0-9_][a-zA-Z0-9_.-]*[$]?$ && ! $name =~ ^[0-9]+$ &&
       $group =~ ^[a-z_][a-z0-9_-]*$ ]] || return 1

    owner=$(getent passwd "$uid") && owner_by_name=$(getent passwd "$name") || return 1
    [[ $owner == "$owner_by_name" &&
       $owner =~ ^"$name":$field:"$uid":"$gid":$field:$field:$field$ ]] || return 1
    group_record=$(getent group "$gid") && group_by_name=$(getent group "$group") || return 1
    [[ $group_record == "$group_by_name" &&
       $group_record =~ ^"$group":$field:"$gid":$field$ ]] || return 1

    members=${group_record##*:}
    [[ -z $members || ( $group == "$name" && $members == "$name" ) ]] || return 1
    # OS Login can omit the owner and private group from enumeration.
    if [[ $uid == "$gid" && $members == "$name" ]]; then allow_keyed_only=1; fi

    getent passwd | awk -F: -v name="$name" -v uid="$uid" -v gid="$gid" -v keyed="$allow_keyed_only" '
        NF != 7 || !$1 || $3 !~ /^[0-9]+$/ || $4 !~ /^[0-9]+$/ { invalid = 1; next }
        $1 == name || $3 == uid || $4 == gid {
            if ($1 != name || $3 != uid || $4 != gid) invalid = 1
            matches++
        }
        END { exit (invalid || !NR || matches > 1 || (!matches && !keyed)) }
    ' || return 1
    getent group | awk -F: -v group="$group" -v gid="$gid" -v members="$members" -v keyed="$allow_keyed_only" '
        NF != 4 || !$1 || $3 !~ /^[0-9]+$/ { invalid = 1; next }
        $1 == group || $3 == gid {
            if ($1 != group || $3 != gid || $4 != members) invalid = 1
            matches++
        }
        END { exit (invalid || !NR || matches > 1 || (!matches && !keyed)) }
    '
}

check_private_state() {
    local file changes options flag
    [[ -x /usr/bin/dockerd && -x /usr/bin/curl ]] || fail_install 'Проверьте пути dockerd и curl.'
    options=$(/usr/bin/dockerd --help)
    for flag in authorization-plugin containerd-namespace containerd-plugins-namespace ip6tables; do
        [[ $options == *"--$flag"* ]] || fail_install "Установленный dockerd не поддерживает --$flag."
    done
    changes=$(git status --porcelain)
    [[ -z $changes ]] || fail_install 'До установки нужна чистая рабочая копия.'
    check_private_group ||
        fail_install 'Нужна отдельная основная группа без других участников.'
    [[ ! -L .state ]] || fail_install 'Вместо .state обнаружена ссылка.'
    mkdir -p -m 700 .state
    [[ $(stat -c %u:%a .state) == "$uid:700" && ! -L .state/deploy.lock ]] ||
        fail_install 'У .state должны быть права 0700 и владелец клона.'
    exec 9>.state/deploy.lock
    flock -n 9 || fail_install 'Уже идёт установка.'
    check_absent
    for file in .state/{policy.yaml,guard.sqlite3,roles.json}; do
        [[ ! -L $file && ( ! -e $file || ( -f $file && $(stat -c %u:%a "$file") == "$uid:600" ) ) ]] ||
            fail_install "Проверьте владельца и права 0600 для $file."
    done
    for file in .venv .state/{bin,python,uv-cache,docker-client,bin/uv}; do
        [[ ! -L $file ]] || fail_install "Обнаружена ссылка $file."
    done
    [[ ! -L $engine && ( ! -e $engine || $(stat -c %u:%a "$engine") == 0:700 ) ]] ||
        fail_install "Проверьте каталог $engine."
    [[ ! -e .state/guard.sqlite3 || -d $engine ]] ||
        fail_install 'Обнаружен отдельный журнал без каталога учебного Docker.'
    source scripts/lab-client.sh
    docker compose version
}

sync_environment() {
    local options=()
    if [[ ${UV_OFFLINE:-0} == 1 ]]; then options+=(--offline); fi
    env -i HOME="$HOME" PATH=/usr/local/bin:/usr/bin:/bin \
        UV_PYTHON_INSTALL_DIR="$base/.state/python" UV_PYTHON_BIN_DIR="$base/.state/bin" \
        UV_CACHE_DIR="$base/.state/uv-cache" UV_NO_PROGRESS=1 UV_SYSTEM_CERTS=true \
        "$base/.state/bin/uv" sync --no-config --locked --project "$1" --python 3.12.16 "${options[@]}"
}

prepare_initial() {
    local uv policy
    mkdir -p -m 700 .state/bin
    if [[ ! -f .state/bin/uv ]]; then
        uv=$(type -P uv) || fail_install 'Установите проверенный uv 0.14.0 для Linux x86-64 в PATH.'
        [[ $(sha256sum < "$uv") == "$uv_hash  -" ]] || fail_install 'Контрольная сумма uv не совпала.'
        install -m 700 "$uv" .state/bin/uv
    fi
    [[ $(sha256sum < .state/bin/uv) == "$uv_hash  -" ]] || fail_install 'Контрольная сумма uv не совпала.'
    sha=$(git rev-parse --verify HEAD)
    stage=$(mktemp -d "$base/.state/release-$sha-XXXXXXXX")
    git archive "$sha" | tar -xf - -C "$stage"
    sync_environment "$stage"
    (cd "$stage" && .venv/bin/python -I -m pytest -m 'not integration' -q -x)
    policy=$stage/configs/policy.yaml
    if [[ -f .state/policy.yaml ]]; then policy=.state/policy.yaml; fi
    "$stage/.venv/bin/python" -I - "$policy" <<'PY'
import socket
import sys
from containerguard.cli.roles import roles
from containerguard.panel.main import FILES, HOST, PORT, STATIC
from containerguard.policies.yaml_config import load
roles(".state/roles.json")
p = load(sys.argv[1])
if p.mode != "enforce" or p.disabled:
    raise SystemExit("Первая установка требует Enforce и всех восьми правил.")
if not all((STATIC / name).is_file() for name, _ in FILES.values()):
    raise SystemExit("Не все файлы панели присутствуют в выпуске.")
with socket.socket() as sock:
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind((HOST, PORT))
PY
    bash deploy/render.sh "$stage"
    printf 'Проверен выпуск %s. Системные службы пока без изменений.\n' "$sha"
}

verify_initial() {
    local u attempt
    for u in "${units[@]}"; do
        systemctl_read is-enabled "$u"
        systemctl_read is-active "$u"
    done
    for attempt in {1..12}; do
        if timeout 6 "$stage/.venv/bin/guard-panel" check >/dev/null 2>&1 &&
           timeout 4 docker info --format '{{.DockerRootDir}} {{json .Plugins.Authorization}}' |
               grep -Fxq '/var/lib/cg10-engine/data ["cg10"]'; then
            "$stage/.venv/bin/python" -I - <<'PY'
from containerguard.cli.main import request
from containerguard.policies.yaml_config import load
active = request({"command": "rules"})["data"]
expected = load(".state/policy.yaml")
flags = {r["id"]: r["enabled"] for r in active["rules"]}
if (active["mode"] != "enforce" or active["version"] != expected.version
        or flags != expected.enabled or not all(flags.values())):
    raise SystemExit("Загруженная политика отличается от начальной.")
PY
            return 0
        fi
        sleep .3
    done
    fail_install 'Не подтверждены готовность панели, службы и учебного Docker с AuthZ.'
}

undo_initial() {
    local u failed=0
    trap - EXIT
    set +e
    printf 'Ошибка первой установки. Возврат служб к исходному состоянию.\n' >&2
    for u in cg10-panel.service cg10-engine.service cg10-plugin.service; do
        [[ -f $unitdir/$u ]] || continue
        if ! cmp -s "$stage/$u" "$unitdir/$u"; then failed=1; continue; fi
        if ((started)); then sudo -n systemctl stop "$u" || { failed=1; continue; }; fi
        if ((enabled)); then sudo -n systemctl disable "$u" || failed=1; fi
        sudo -n mv -T -- "$unitdir/$u" "$engine/disabled-${stage##*/}-$u" || failed=1
    done
    sudo -n systemctl daemon-reload || failed=1
    if ((failed)); then
        printf 'Требуется проверка оставшихся cg10-служб. Выпуск %s\n' "$stage" >&2
    else
        printf 'Новые юниты убраны. Содержимое .state и %s сохранено.\n' "$engine" >&2
    fi
    exit 1
}

install_initial() {
    local u
    sync_environment "$base"
    printf '%s %s\n' "$uid" "$base" > "$stage/owner"
    sudo -v
    check_absent
    if [[ ! -e $engine ]]; then
        sudo -n mkdir -m 700 "$engine"
        sudo -n install -m 600 -o root -g root "$stage/owner" "$engine/.cg10"
    else
        sudo -n test ! -L "$engine/.cg10"
        sudo -n cmp -s "$stage/owner" "$engine/.cg10" ||
            fail_install 'Каталог учебного Docker не соответствует этой установке.'
    fi
    if [[ ! -e .state/policy.yaml ]]; then
        install -m 600 "$stage/configs/policy.yaml" .state/policy.yaml
    fi
    started=0
    enabled=0
    trap undo_initial EXIT
    trap 'exit 1' HUP INT TERM
    for u in "${units[@]}"; do
        sudo -n install -m 644 -o root -g root "$stage/$u" "$unitdir/$u"
    done
    sudo -n systemctl daemon-reload
    enabled=1
    sudo -n systemctl enable "${units[@]}"
    started=1
    sudo -n systemctl start cg10-engine.service cg10-panel.service
    verify_initial
    docker_context activate
    trap - EXIT HUP INT TERM
    printf 'Установлен выпуск %s. Службы cg10 проверены.\n' "$sha"
}

run_install() {
    local action=${1:-check} plugin docker_unit panel
    [[ $# -le 1 && $action =~ ^(check|install|rollback)$ ]] ||
        fail_install 'Использование: bash deploy/install.sh [check|install|rollback]'
    check_host
    plugin=$(unit_state cg10-plugin.service)
    docker_unit=$(unit_state cg10-engine.service)
    panel=$(unit_state cg10-panel.service)
    if [[ $plugin == loaded && $docker_unit == loaded && ( $panel == loaded || $panel == not-found ) ]]; then
        exec bash deploy/upgrade.sh "$action"
    fi
    [[ $plugin == not-found && $docker_unit == not-found && $panel == not-found ]] ||
        fail_install 'Неполная установка или конфликт имён служб. Автоматическая замена отменена.'
    [[ $action != rollback ]] || fail_install 'Предыдущего установленного выпуска нет.'
    check_private_state
    if [[ $action == install ]]; then docker_context preflight; fi
    prepare_initial
    if [[ $action == install ]]; then
        install_initial
    else
        # У check нет установленных юнитов, использующих временный выпуск.
        [[ -n $sha && $stage == "$base/.state/release-$sha-"???????? && ! -L $stage ]]
        rm -rf -- "$stage"
    fi
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then run_install "$@"; fi
