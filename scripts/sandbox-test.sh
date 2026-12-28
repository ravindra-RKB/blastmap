#!/bin/sh
# Builds the image and tests the npm sandbox with Docker.
set -eu
cd "$(dirname "$0")/.."
image=${BLASTMAP_SANDBOX_IMAGE:-blastmap:local}
[ "${1:-}" = "--no-build" ] || docker build -q -t "$image" .
docker pull -q alpine:3.23 >/dev/null
BLASTMAP_SANDBOX_IMAGE=$image go test -count=1 -tags sandbox -run Sandbox -v ./internal/npmdiff
