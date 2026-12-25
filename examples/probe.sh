set -eu
test "$(id -u)" = "$1"
test "$(id -g)" = "$1"
test -n "$2"
printf '%s' "$2" > /work/value
test "$(cat /work/value)" = "$2"
printf 'UID=%s GID=%s\nWORK_OK\n' "$(id -u)" "$(id -g)"
