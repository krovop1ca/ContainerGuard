# Load only in test scripts. Ignore a user's current Docker context.
unset DOCKER_CONTEXT DOCKER_API_VERSION DOCKER_TLS_VERIFY DOCKER_CERT_PATH
export DOCKER_HOST=unix:///run/cg10-control/client.sock
export DOCKER_CONFIG="$PWD/.state/docker-client"
mkdir -p -m 700 "$DOCKER_CONFIG"
lab_ready() {
    test "$(docker info --format '{{.DockerRootDir}}')" = /var/lib/cg10-engine/data
}
