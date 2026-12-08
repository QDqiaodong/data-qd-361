#!/bin/sh
set -eu
cd "$(dirname "$0")"
run_dir=$(mktemp -d)
project="qd361-$(basename "$run_dir" | tr '[:upper:].' '[:lower:]-')"
compose() { docker compose --project-name "$project" "$@"; }
cleanup() {
    status=$?
    trap - EXIT
    compose down --remove-orphans --volumes || status=1
    containers=$(docker ps -aq --filter "label=com.docker.compose.project=$project") || status=1
    networks=$(docker network ls -q --filter "label=com.docker.compose.project=$project") || status=1
    volumes=$(docker volume ls -q --filter "label=com.docker.compose.project=$project") || status=1
    rmdir "$run_dir" || status=1
    if [ -n "$containers$networks$volumes" ]; then
        printf '%s\n' 'The dedicated Compose project still owns resources' >&2
        status=1
    fi
    printf 'project=%s containers=%s networks=%s volumes=%s exit=%s\n' "$project" "${containers:-0}" "${networks:-0}" "${volumes:-0}" "$status"
    exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
image=${CHECKPOINT_IMAGE:-solo-lite-verifier:20261126-v3}
docker image inspect --format '{{.Id}} {{.Os}}/{{.Architecture}}' "$image"
compose up -d source target gateway
compose run --rm --no-deps -T check
compose restart source target gateway
status=0
compose run --rm --no-deps -T --entrypoint python3 check -B demo.py --reopened gateway:8080 source:8080 target:8080 || status=$?
printf 'restart_demo_exit=%s\n' "$status"
exit "$status"
