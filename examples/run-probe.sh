#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
source scripts/lab-client.sh
lab_ready
uid=${PROBE_UID:-10001}
[[ "$uid" == 10001 || "$uid" == 10002 ]]
: "${PROBE_VALUE:?Set a unique test value}"
[[ "$PROBE_VALUE" =~ ^cg10-[a-z0-9-]+$ ]]
image=$(awk '/^    image:/ {print $2}' examples/compose.yaml)
exec docker run --pull=never --platform linux/amd64 --name "$PROBE_VALUE" \
    --restart=no --network none --user "$uid:$uid" --cap-drop ALL \
    --security-opt no-new-privileges=true \
    --tmpfs /work:rw,noexec,nosuid,nodev,size=1m,mode=1777 \
    "$image" /bin/sh -c "$(cat examples/probe.sh)" probe "$uid" "$PROBE_VALUE"
