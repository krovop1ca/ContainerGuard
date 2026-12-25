#!/bin/bash
# Temporary command-only access. No Engine or Docker gateway permissions.
set -euo pipefail
umask 077
lab_engine() { source scripts/lab-engine.sh "$@"; }
lab_plugin() { source scripts/lab-plugin.sh "$@"; }
dir=/run/cg10-control
sock=$dir/guard.sock
roles=(cg10operator cg10reader cg10noaccess)
units=()
uids=()
[[ ! -e .state/roles.json && ! -L .state/roles.json ]]
cmp .state/policy.yaml configs/policy.yaml
for role in "${roles[@]}"; do
    ! getent passwd "$role" >/dev/null || exit 1
done
cleanup() {
    set +e
    if [[ -S "$sock" ]]; then
        for uid in "${uids[@]}"; do
            setfacl -x "u:$uid" "$sock" "$dir" 2>/dev/null
        done
        chmod 600 "$sock"
        chmod 700 "$dir"
    fi
    if [[ -e .state/roles.json ]]; then
        mv -n .state/roles.json ".state/roles-$$.used"
    fi
    install -m 600 configs/policy.yaml .state/policy.yaml
    if (( ${#units[@]} )); then sudo -n systemctl stop "${units[@]}"; fi
}
trap cleanup EXIT
for role in "${roles[@]}"; do
    unit="cg10-test-$role-$$.service"
    sudo -S systemd-run --collect --unit="$unit" -p DynamicUser=yes -p "User=$role" \
        -p NoNewPrivileges=yes /usr/bin/sleep 120
    units+=("$unit")
    for step in {1..20}; do
        if id -u "$role" >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    uid=$(id -u "$role")
    [[ "$uid" -ge 61184 && "$uid" -le 65519 ]]
    uids+=("$uid")
done
printf '{"%s":"operator","%s":"reviewer"}\n' "${uids[0]}" "${uids[1]}" > .state/roles.json
lab_engine stop
lab_plugin stop
lab_plugin enforce
lab_engine authz
source scripts/lab-client.sh
for a in {1..30}; do if lab_ready 2>/dev/null; then break; fi; sleep .4; done
lab_ready
.venv/bin/guard status
known=$(.venv/bin/guard violations --op create | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
sed -i 's/mode: enforce/mode: audit/' .state/policy.yaml
for role in "${roles[@]}"; do
    uid=$(id -u "$role")
    setfacl -m "u:$uid:--x" "$dir"
    setfacl -m "u:$uid:rw-" "$sock"
    sudo -n systemd-run --quiet --wait --pipe --collect -p "User=$role" \
        -p NoNewPrivileges=yes /usr/bin/python3 - "$role" "$PWD" "$known" < scripts/test-role.py
done
.venv/bin/guard status
CG10_TEST=yes .venv/bin/pytest -x -q -s tests/test_lab.py -k test_d04
