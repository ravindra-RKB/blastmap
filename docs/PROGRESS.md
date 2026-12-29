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

Finish the security check (gitleaks over the new commits, permissions, race check, fuzzing, npm sandbox, browser tests). Then a private
repo, CI on GitHub, v0.1.0, and the README with real screenshots. The owner has to agree before each repo, push and publication. Git for
Windows on the owner's computer has to be repaired before the push. The webhook of the test app is switched off.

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
| Webhooks through a temporary tunnel | push, ping, check and installation events arrive and start the right job; a wrong, broken or missing signature gives 401; a push that GitHub delivered again was dropped as already received |
| `pull_request` event | too large for the slow free tunnel (GitHub gave up after 10 seconds). The stored delivery with GitHub's own signature was handed to the local server instead: accepted once, dropped the second time |
| App suspended and activated again | the organization disappears at once and is back within 15 seconds, no crash |
| Expired login token | renewed without the person noticing; a token that GitHub no longer accepts leads to the login page |
| Anonymous rate limit | `scan` says when the limit resets, exit without a crash |

Found by it: problems in an archived repository were shown as high. They are notes now (D-043).
After the app was activated again, people saw "no access" for up to five minutes, and the list still showed a suspended organization.
The rate limit message did not say that a token helps. Both are fixed. The fake GitHub now sends `iss` and `error_uri` like the real one.

Not yet tested with it: a person without access to a repository (needs a second account) and an uninstalled app. Both work with the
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
