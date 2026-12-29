#!/bin/sh
# Generates internal/store/db from the SQL files.
set -eu
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
root="$(pwd -W 2>/dev/null || pwd)"
docker run --rm -v "$root:/src" -w /src \
	sqlc/sqlc:1.32.0@sha256:49581261b60f244c19f4f60396036fa3f488b6c859ef3a1c07015fe4f1b08ca0 generate
