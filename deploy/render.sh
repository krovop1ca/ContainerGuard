#!/bin/bash
set -euo pipefail
stage=$1
base=$(pwd -P)
group=$(id -gn)
[[ $stage == "$base"/.state/release-* && $stage =~ ^/[a-zA-Z0-9_./-]+$ ]]
[[ $group =~ ^[a-z_][a-z0-9_-]*$ && $base =~ ^/[a-zA-Z0-9_./-]+$ ]]
for unit in cg10-plugin cg10-engine cg10-panel; do
    sed -e "s|@UID@|$(id -u)|g;s|@GID@|$(id -g)|g;s|@GROUP@|$group|g" \
        -e "s|@RELEASE@|$stage|g;s|@BASE@|$base|g" \
        "$stage/deploy/$unit.service.in" > "$stage/$unit.service"
done
systemd-analyze verify "$stage"/cg10-{plugin,engine,panel}.service
