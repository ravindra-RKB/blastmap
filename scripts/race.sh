#!/usr/bin/env bash
# Run all tests with the race detector inside a Linux container. Useful on
# Windows, where the detector needs a C compiler.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
root="$(pwd -W 2>/dev/null || pwd)"
docker run --rm --label blastmap=test --add-host host.docker.internal:host-gateway --memory 5g --cpus 8 \
  -v "$root:/src:ro" -v blastmap-gomod:/go/pkg/mod -v blastmap-gocache:/root/.cache/go-build -w /src \
  -e BLASTMAP_TEST_DATABASE_URL="${BLASTMAP_RACE_DATABASE_URL:-postgres://postgres:test@host.docker.internal:55432/postgres}" \
  golang:1.27.5 go test -race -count=1 "${@:-./...}"
