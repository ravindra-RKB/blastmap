# Progress

A new session should read this file first, then DESIGN.md and DECISIONS.md.

## Status

| Phase | State |
|---|---|
| Research and design | done |
| 1 CLI | done, tested on public repos (EVALUATION.md) |
| 2 Org graph | done, tested against the fake GitHub only |
| 3 Web UI | done, tested against the fake GitHub only |
| 4 Fix PRs | done, tested against the fake GitHub only |
| 5 npm diff | done, tested with real public packages and made-up hostile archives |
| 6 Review queue | done, tested against the fake GitHub only |
| Docs, CI, release files | done; CI and release were checked locally, never on GitHub |
| Final review and clean rerun | in progress |

## How to work on it

- Test database: `docker compose --profile test up -d testdb`, then set
  `BLASTMAP_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres`. Tests that need it fail without it.
- `go test ./...`, `golangci-lint run ./...`, `./scripts/race.sh`, `./scripts/build.sh`
- Web: `cd web && npm ci && npx tsc --noEmit && npx vitest run && npx oxlint --deny-warnings src e2e`
- Browser tests: `cd web && CHANNEL=msedge npx playwright test` (they start everything they need except the test database)
- npm sandbox: `sh scripts/sandbox-test.sh` (needs Docker, builds `blastmap:local`)
- Generated code: `sqlc generate` (version in sqlc.yaml's CI step), golden files: `go test ./internal/cli -update`

## Next step

Documentation, CI and release files, then the final review.

## Known gaps

- Nothing in phases 2, 3, 4 and the web part of 6 was tested with the real GitHub. MORNING.md will list it.
- Broken action files below test or fixture folders appear as "not analyzed".
- After a repo rename, finding ids change, so ignores made in the web UI have to be made again.
