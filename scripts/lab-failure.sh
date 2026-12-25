#!/bin/bash
# Run only from a new copy below .state. Never modify the main journal.
set -euo pipefail
umask 077
[[ $(id -u) != 0 && $PWD == */.state/failure-???????? && ! -e .state ]]
main=$(dirname "$(dirname "$PWD")")
[[ -f $main/.state/guard.sqlite3 && -x .venv/bin/guard ]]
mkdir .state
source scripts/lab-client.sh
lab_ready
[[ -z $(docker ps -q) && $(docker info -f '{{json .Plugins.Authorization}}') == '["cg10"]' ]]
engine() { source scripts/lab-engine.sh "$@"; }
plugin() { source scripts/lab-plugin.sh "$@"; }
wait_engine() {
    for step in {1..40}; do
        if lab_ready 2>/dev/null; then break; fi
        sleep .3
    done
    lab_ready
}
check_mode() {
    .venv/bin/guard status | python3 -c '
import sys,json
s=json.load(sys.stdin)
assert s["docker"]==sys.argv[1] and s["authz"] and s["sqlite"]==(sys.argv[2]=="yes")
print("status",s["version"],s["docker"],s["authz"],s["sqlite"])' "$1" "$2"
}
up() {
    plugin enforce
    engine authz
    wait_engine
    check_mode "$1" yes
}
down() {
    engine stop
    plugin stop
}
restore() {
    set +e
    if [[ -f .state/guard.sqlite3 ]]; then chmod 600 .state/guard.sqlite3; fi
    if systemctl is-active --quiet cg10-engine; then engine stop; fi
    if systemctl is-active --quiet cg10-plugin; then plugin stop; fi
    cd "$main" || exit 1
    up enforce || echo "restore failed, check cg10 units" >&2
}
down
trap restore EXIT
printf 'mode: invalid\n' > .state/policy.yaml
stamp=$(date +%s)
if plugin enforce; then exit 1; fi
[[ ! -S /run/cg10-control/client.sock && ! -S /run/cg10-plugin/cg10.sock ]]
sudo -n journalctl -u cg10-plugin --since "@$stamp" -g 'Политика отклонена' -o cat --no-pager -n 1
python3 - <<'PY'
import sqlite3
c=sqlite3.connect(".state/guard.sqlite3")
assert not c.execute("SELECT * FROM policy_versions").fetchall()
assert c.execute("SELECT operation,outcome FROM admin_events").fetchall()==[("startup","invalid")]
c.close()
PY
echo "F02 invalid, no active policy"
mv .state/guard.sqlite3 .state/f02.sqlite3
install -m 600 configs/policy.yaml .state/policy.yaml
up enforce
pair() { CG10_TEST=yes .venv/bin/pytest -xqs tests/test_lab.py -k test_d04; }
pair
key=$(.venv/bin/guard violations --op create | python3 -c 'import json,sys; print(json.load(sys.stdin)[0]["id"])')
.venv/bin/guard logs "$key" > .state/before
count() {
    .venv/bin/guard stats --op create | python3 -c 'import json,sys
s=json.load(sys.stdin)
print(s["total"],s["blocked"],s["violations"],s["warnings"])'
}
before=$(count)
image=$(awk '/^    image:/ {print $2}' examples/compose.yaml)
attempt() {
    if timeout 35 docker -H "$1" create --name "$2" --network none --user 10001:10001 --cap-drop ALL \
            --security-opt no-new-privileges=true --pull never --restart=no \
            --tmpfs /work:rw,noexec,nosuid,nodev,size=1m,mode=1777 "$image" \
            /bin/sh -c "$(cat examples/probe.sh)" probe 10001 "$2" 2>.state/error; then
        echo "Unexpected create. Inspect $2." >&2
        exit 1
    fi
    head -c 360 .state/error
    echo
    grep -qiE "$3" .state/error
}
absent() { [[ -z $(docker ps -aq --filter "name=^/$1$") ]]; }
name="cg10-f01-$$"
plugin stop
.venv/bin/python - "$name" "$image" <<'POST'
import json
import sys
from containerguard.monitoring.docker import Docker
client= Docker("docker", timeout=55)
try:
    body = {"Image":sys.argv[2], "Cmd":["/bin/sh","-c",open("examples/probe.sh").read(),"probe","10001",sys.argv[1]], "User":"10001:10001",
            "HostConfig":{"NetworkMode":"none","RestartPolicy":{"Name":"no"},
                          "Tmpfs":{"/work":"rw,noexec,nosuid,nodev,size=1m,mode=1777"}, "CapDrop":["ALL"],
                          "SecurityOpt":["no-new-privileges=true"]}}
    client.request("POST", "/containers/create?name="+sys.argv[1],
                   json.dumps(body), {"Content-Type":"application/json"})
    res=client.getresponse()
    message=json.loads(res.read(4096)).get("message","")
    print("POST create",res.status,message[:200])
    assert res.status >= 400 and "cg10" in message and "AuthZReq" in message
finally:
    client.close()
POST
engine stop
up enforce
absent "$name"
[[ $(count) == "$before" ]]
echo "F01 absent $before"
name="cg10-f03-$$"
stamp=$(date +%s)
chmod 400 .state/guard.sqlite3
check_mode enforce no
attempt "$DOCKER_HOST" "$name" 'technical failure'
absent "$name"
sudo -n journalctl -u cg10-plugin --since "@$stamp" -g 'journal failure' -o cat --no-pager -n 1
chmod 600 .state/guard.sqlite3
[[ $(count) == "$before" ]]
echo "F03 absent $before"
down
up enforce
.venv/bin/guard logs "$key" | cmp .state/before -
echo "F04 old $key"
pair
sed -i 's/mode: enforce/mode: audit/' .state/policy.yaml
.venv/bin/guard reload
down
up audit
.venv/bin/guard logs "$key" | cmp .state/before -
echo "J06 identical $key"
install -m 600 configs/policy.yaml .state/policy.yaml
.venv/bin/guard reload
check_mode enforce yes
trap - EXIT
down
cd "$main"
up enforce
echo "main restored"
