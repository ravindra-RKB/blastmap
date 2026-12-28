#!/bin/sh
# Builds the web UI and then the binary that holds it.
set -eu
cd "$(dirname "$0")/.."
(
	cd web
	[ -d node_modules ] || npm ci --ignore-scripts --no-audit
	npm run --silent build
)
version=${VERSION:-dev}
go build -trimpath -ldflags "-s -w -X blastmap/internal/cli.Version=$version" -o bin/ ./cmd/blastmap
