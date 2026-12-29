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
| 6 Review queue | done; the CLI read five real pull requests, everything else was tested against the fake GitHub |
| Docs, CI, release files | done; CI and release were checked locally, never on GitHub |
| Final review and clean rerun | done: 16 of 16 checks passed in a fresh clone of commit `41b0ead`; only docs changed after it |

## How to work on it

- The owner reads Hinglish, short and simple. Code, docs and commits are in English, without attribution lines.
- Ask before pushing, publishing or creating anything on GitHub.
- Run the lint and the race check alone. Together with other tests they used up 16 GB of memory and blocked the computer.
- Test database: `docker compose --profile test up -d testdb`, then set
  `BLASTMAP_TEST_DATABASE_URL=postgres://postgres:test@127.0.0.1:55432/postgres`. Tests that need it fail without it.
- The tests of `internal/fix` need `git` in the PATH.
- `go test ./...`, `golangci-lint run ./...`, `./scripts/race.sh` (in a container), `sh scripts/build.sh`
- Web: `cd web && npm ci && npx tsc --noEmit && npx vitest run && npx oxlint --deny-warnings src e2e`
- Browser tests: `cd web && CHANNEL=msedge npx playwright test` (they start everything they need except the test database)
- npm sandbox: `sh scripts/sandbox-test.sh` (needs Docker, builds `blastmap:local`)
- Fuzzing: `sh scripts/fuzz.sh 20s`
- Generated code: `sh scripts/generate.sh` (sqlc in a container), golden files: `go test ./internal/cli -update`

## Next step

Test with the real GitHub: test organization and apps from the owner, then login, sync, webhooks, fix pull requests, review
queue and errors. After that a security check, a private repo, CI on GitHub, and v0.1.0. The owner has to agree before each repo,
push, publication and tunnel.

Checked before this, on 29 December 2026: all Go tests, web tests and 9 of 9 browser tests pass. One test had failed because the clock
of the Docker machine was set back by about three seconds: new jobs then looked as if they were due later. Fixed in `jobs.sql`.

## Tested with the real GitHub

On 29 December 2026, with a test organization, eight private test repositories and two apps:

| Flow | Result |
|---|---|
| Login, cancelled login, logout, login again | works; no session after a cancel, 401 after the logout |
| Sync of private, empty and archived repositories | commit, state, secret names and environments equal GitHub in all 8 |
| Pagination | 8 repositories in pages of 3, and 505 tags of `golang/go` in pages of 100, none missing or twice |
| Findings | the planted problems were found, nothing in the clean repository |
| Fix pull request | right branch, one changed line, the commit SHAs equal the tags; the second run returned the same pull request |
| Fix with an app that may only read | GitHub answers 422, the page says which permissions to check, nothing was written |
| Review queue | three pull requests: added risk, less risk, waiting for a check |
| Anonymous rate limit | `scan` says when the limit resets, exit without a crash |

Found by it: problems in an archived repository were shown as high. They are notes now (D-043).

Not yet tested with it: webhooks, a person without access to a repository, an expired token, an uninstalled app. These work with the
fake GitHub in the tests.

## Known gaps

- Broken action files below test or fixture folders appear as "not analyzed".
- After a repo rename, finding ids change, so ignores made in the web UI have to be made again.
- Fix pull requests work for organizations. For a personal account the page says that the app is not installed.
- What a step writes to its outputs, computed matrix values, branch protection, rulesets and cloud roles are not modelled.
- The format of the key for actions in a subfolder in `actions.lock` was not verified with a real lockfile.
- There is no limit on requests per user. A list of who may see what can be up to 5 minutes old.
- The npm diff does not know when a version was published.
- The review queue does not say when a pull request has no check results at all.
