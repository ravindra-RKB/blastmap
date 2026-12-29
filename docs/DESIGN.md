# BlastMap design

Status: accepted without a review (see [DECISIONS.md](DECISIONS.md), D-001). Written 2026-12-29 before any code, and
updated the same day where the build taught us something better. Background: [RESEARCH.md](RESEARCH.md).

## 1. The question we answer

> If this action, dependency or account is compromised, what can the attacker reach?

Every design choice below serves that question. Lint rules only exist to find *entry points*. The graph
turns an entry point into a path, and every hop of the path carries evidence.

**Not goals:** a full Actions linter (use zizmor), runtime blocking (use Harden-Runner), malware
detection by reputation (use Socket), SSO and cloud IAM modelling (use BloodHound).

## 2. Architecture

```mermaid
flowchart TB
  subgraph inputs[Hostile input]
    LF[Local folder]
    GH[GitHub REST API]
    WH[Webhooks]
    NPM[npm registry]
  end
  subgraph core[Shared core, no I/O]
    P[workflow, lockfile and manifest parsers]
    A[analyze: facts to graph]
    G[(graph snapshot)]
    R[rules: Rego]
    PS[path search]
    S[risk score + ignores]
    P --> A --> G --> R --> S
    G --> PS --> S
  end
  LF --> P
  GH --> P
  subgraph cli[blastmap scan / reach / fix / review / diff]
    OUT[text, JSON, SARIF]
  end
  S --> OUT
  subgraph server[blastmap serve]
    API[HTTP API + embedded web UI]
    HOOK[webhook receiver]
  end
  subgraph worker[blastmap worker]
    SY[org and pull request sync] --> P
  end
  WH --> HOOK --> DB[(PostgreSQL: graph, jobs, findings)]
  DB --> worker
  worker --> DB
  API --> DB
  API -->|child process| SB[Rego sandbox]
  API -->|approved diff| FX[fix PRs] --> GH
  NPM --> DK[Docker container: no network, read-only] --> OUT
```

One Go binary has all commands. The **core packages do no I/O**: they take bytes and return facts. That
makes them easy to fuzz, and the CLI and the server cannot drift apart because they run the same code.

| Package | Job |
|---|---|
| `internal/workflow` | Parse workflow and action YAML into typed structs with line numbers. Expression scanner. |
| `internal/lockfile` | Parse `.github/workflows/actions.lock`. |
| `internal/manifest` | Read `package.json`, `package-lock.json`, `pyproject.toml`. |
| `internal/source` | Load files from a folder or from GitHub, with size and count limits. |
| `internal/graph` | Node and edge types, attack semantics, in-memory path search. |
| `internal/analyze` | Turn parsed files into a graph. |
| `internal/rules` | Embedded Rego rules, custom rules, sandbox. |
| `internal/ignore` | `.blastmap.yml`. |
| `internal/report` | Text, JSON, SARIF. |
| `internal/ghapi` | GitHub client: pagination, rate limits, retries, App auth. |
| `internal/store` | PostgreSQL through sqlc, migrations, graph queries. |
| `internal/jobs`, `internal/orgsync`, `internal/webhook` | Queue, sync, webhook handling. |
| `internal/server`, `internal/auth` | HTTP API, sessions, access checks. |
| `internal/finding` | Combine rules, paths and scores into findings. |
| `internal/playground` | Run user rules in a limited child process. |
| `internal/fix`, `internal/npmdiff`, `internal/pulls` | Phases 4, 5 and 6. |
| `internal/fakegithub` | Fake GitHub for tests and demos. Never linked into the `blastmap` binary. |

## 3. Graph schema

### Nodes

`org`, `user`, `team`, `repo`, `workflow`, `job`, `action`, `secret`, `environment`, `package`,
`package_version`, plus one addition:

- **`external`**: "anyone with a GitHub account". Pull request and issue attacks start from someone who
  is not in the org, so without this node those paths have no beginning.

A node has a stable `key`, for example `repo:acme/api`, `job:acme/api/.github/workflows/release.yml#publish`,
`action:some/action@v3`, `secret:repo:acme/api/NPM_TOKEN`, `package:npm/@acme/sdk`.
The ref is part of the action key because `@v3` and `@main` fail in different ways.

### Edges

`member_of`, `can_write`, `can_admin`, `uses_action`, `runs_job`, `reads_secret`, `has_permission`,
`deploys_to`, `publishes`, `depends_on`, plus two additions:

- **`contains`**: org has repo, repo has workflow, environment has secret. Without it, `can_write -> repo`
  is a dead end and an account compromise can never reach a job.
- **`injects_into`**: `external -> job`, created only when a workflow lets outside input run as code.

Every edge stores:

| Field | Meaning |
|---|---|
| `evidence` | List of `{file, line, commit}` or `{api: "GET /orgs/acme/teams"}` |
| `confidence` | `confirmed` or `inferred` |
| `reason` | One sentence. Required when `inferred`. |
| `grants` | What an attacker gets on the other end: `control`, `write`, `read`, `affected` or `none` |
| `first_seen`, `last_seen` | Set by the store |

`grants: none` keeps a true fact that is not an attack step, such as an action pinned to a SHA or a
read-only token. The UI can show it, and path search ignores it.

### Confirmed or inferred

*Confirmed* means the file or API response says it directly. *Inferred* means we concluded it.

| Fact | Confidence | Why |
|---|---|---|
| Job uses `x/y@v3` | confirmed | It is in the YAML |
| Another step in the job references `secrets.NPM_TOKEN` | confirmed | GitHub sends every secret a job references to the runner, and any step can read the runner's memory |
| `NPM_TOKEN` can publish `@acme/sdk` | **inferred** | GitHub shows the name of a secret, never its scope. We guess from the publish step |
| Token has `contents: write` because of a `permissions:` block | confirmed | |
| Token scope when there is no `permissions:` block | not created | It depends on a repo setting. Reported as "not analyzed" unless the API or a flag tells us |
| `pull_request_target` path | **inferred** | A default policy may block the event, see RESEARCH.md |

A path is `confirmed` only if every hop is.

## 4. Attack semantics

An edge describes a relationship, and an attack does not always follow it forwards. `job -uses_action-> action`
is attacked **backwards**: whoever controls the action controls the job. Also, what you can do next depends
on what you already have. Changing a repo's code with a job token does not let you edit its workflows,
because `GITHUB_TOKEN` never has the `workflows` permission, but a person with write access can.

So search runs over `(node, access level)` states, with this one table. It lives in Go and is passed to
SQL as parameters, so both engines share it.

| You have | Edge | Direction | You get |
|---|---|---|---|
| control of user, team | `member_of` (team only), `can_write`, `can_admin` | forward | `grants` |
| control of org | `contains` repo, secret | forward | `grants` |
| control of repo | `contains` workflow, secret, environment, action | forward | `grants` |
| **write** to repo (job token) | `contains` action | forward | `grants` |
| control of environment | `contains` secret | forward | `grants` |
| control of workflow | `runs_job` | forward | `grants` |
| control of action or reusable workflow | `uses_action` | **backward** | `grants` |
| control of job | `reads_secret`, `has_permission`, `deploys_to`, `publishes` | forward | `grants` |
| read of secret | `publishes` | forward | `grants` |
| control of package or package version | `depends_on` | **backward** | `grants` (`control` for a job that installs it, `affected` for a repo) |
| external | `injects_into` | forward | `grants` |

`affected` has no outgoing rows, so it always ends a path.

When a remote composite action calls another action, the inner one gets its own edge from the job. Pinning
the outer action does not protect the job from an inner action that is not pinned.

### Path search

Listing every simple path is exponential. We do not need all of them, only the shortest path to each
reachable node.

- **SQL:** a recursive CTE collects the distinct `(node, level)` states that can be reached, and then the edges between
  them. Go finds the shortest paths in that small result.
- **Cycle protection:** `UNION` drops a state that was seen before, so a cycle ends by itself, and each state is visited
  once. PostgreSQL's `CYCLE` clause would carry a path array per row and bring the exponential cost back.
- **Limits:** paths of 12 steps by default and 20 at most, a 3 second `statement_timeout`, at most 200,000 states and
  100,000 edges. When a limit is hit, the result says so.
- **CLI:** the same search as a breadth-first walk in memory. A test runs both engines on random graphs and
  requires equal answers. A second test checks that `X in who-can-reach(Y)` exactly when `Y in reach(X)`.

## 5. Rule format

**Go extracts facts, Rego decides.** Rules see the graph snapshot and nothing else, so the same rule runs in
the CLI, the worker and the playground.

```rego
# METADATA
# title: Third-party action not pinned to a full commit SHA
# custom:
#   id: unpinned-action
#   severity: medium
package blastmap.rules.unpinned_action

import rego.v1

finding contains f if {
    some e in input.edges
    e.kind == "uses_action"
    e.props.third_party
    not e.props.pinned
    f := {
        "edge": e.id,        # the first hop of the attack; evidence and confidence come from it
        "message": sprintf("%s is not pinned to a commit", [e.props.uses]),
    }
}
```

- Input: `{"schema": 1, "nodes": [...], "edges": [...]}`. Job nodes carry their steps, triggers and guards.
- Output: a set named `finding`. Each item names an `edge` or a `node`, a `message`, and optionally `evidence`,
  `confidence`, `reason`, `targets` and `note`. Unknown fields are an error, so a typo fails loudly.
- Custom rules: `blastmap scan --rules ./my-rules`, or the playground.

| Id | Rule | Confidence |
|---|---|---|
| `unpinned-action` (a) | Third-party action with a mutable ref, not covered by `actions.lock` | confirmed |
| `excessive-permissions` (b) | Write scope that no known step needs. Silent when any step is unknown | inferred |
| `untrusted-checkout` (c) | `pull_request_target`, `workflow_run` or `issue_comment` that checks out PR code and runs it | inferred |
| `script-injection` (d) | Untrusted context inside `run:` or an inline script | depends on trigger |
| `secret-exposed-to-unpinned-action` (e) | A secret in the same job as an unpinned third-party action | confirmed |

"Third party" means the owner is not the scanned repo's owner and not `actions` or `github`.

## 6. Risk score

`score = ease x sensitivity x 4 x confidence`, from 0 to 100, always printed with its reasons. This is the short version,
[RULES.md](RULES.md) has the exact tables.

| Ease of entry | | Sensitivity of target | | Confidence | |
|---|---|---|---|---|---|
| Any GitHub user | 5 | Publish a package, admin an org | 5 | confirmed | 1.0 |
| Mutable action, dependency | 3 | Secret, write code, deploy | 4 | inferred | 0.8 |
| Specific account | 2 | OIDC token, other strong scopes | 3 | | |
| | | Comments, labels, statuses | 2 | | |
| | | Runner only | 1 | | |

Critical from 70, high from 45, medium from 20, low below that. No machine learning and no hidden weights.

**Ignoring a finding** needs a reason and an expiry date, in `.blastmap.yml` or in the UI. An expired ignore
stops working and is reported.

## 7. Server (phases 2 and 3)

- **Tenancy:** every graph table has `org_id`, and foreign keys are `(org_id, id)`, so an edge cannot join
  two orgs even if the code has a bug.
- **Sync:** one job per org lists repos and queues one job per repo. A sync has a generation number.
  Nodes and edges not seen in a finished generation are marked deleted, so a failed sync never deletes data.
- **Webhooks:** verify `X-Hub-Signature-256`, insert the delivery id (a duplicate is dropped), queue a job,
  return 202. The job **fetches current state** instead of trusting the payload, so order does not matter.
- **Renames:** repos are matched by numeric GitHub id. **Deletes** are soft, so "last seen" still works.
- **Queue:** one table with `FOR UPDATE SKIP LOCKED`, leases, retries with backoff, and a dead state.
- **Access:** GitHub login, then the user's own token lists their installations and repos. That list is cached
  for 5 minutes and passed into every graph query. When the wanted org is not in it, GitHub is asked again after 10 seconds,
  because the app may just have been installed. One SQL function, `may_see`, decides for every edge, so hidden repos are
  filtered in the database and not in the UI. Findings are computed on what is left.

### Fix pull requests (phase 4)

`internal/fix` edits only the bytes that change and keeps comments and layout. The page shows the diff and its hash. An
approval sends the hash back. The server computes the change again, stops when the hash differs, asks GitHub whether the
person may push, makes a token for this one repo, creates a new branch, and opens the pull request. There is no code that
updates or deletes a branch.

### npm diff (phase 5)

The CLI downloads two archives, checks them against the checksum of the registry, and pipes each into a container that has
no network, no root and no writable disk. The program in it reads the archive as a stream and prints facts as JSON. The
comparison of the facts runs outside, because it only sees JSON of a known shape and limited size.

### Review queue (phase 6)

For each open pull request the worker reads the changed workflow, action and manifest files, builds the graph of the repo
with and without them, and stores the difference as a patch beside the graph. The server applies the patch in memory for
the current viewer, runs the rules on both graphs and compares the findings. The risk is the worst added finding. "Waiting
for" comes from reviews, checks, conflicts and the base branch.

## 8. GitHub permissions

**App 1, "BlastMap" (read-only):**

| Permission | Why |
|---|---|
| Metadata: read | Mandatory. Repo list and collaborators |
| Contents: read | Workflow files, `actions.lock`, `package.json` |
| Members: read (org) | Teams and members |
| Actions: read | List environments |
| Environments: read | Names of environment secrets |
| Secrets: read | Names of repo secrets, and of org secrets that a repo can use. GitHub never returns values |
| Pull requests: read | Review queue (phase 6) |
| Checks: read, Commit statuses: read | "Waiting for CI" (phase 6) |

The first draft also had organization secrets: read. It is not needed, because each repo lists the org secrets it can use.

Not requested: `administration`. It would tell us the default token permission and the
`pull_request_target` policy, but reading the policy needs *write*. We mark those facts as inferred.

**App 2, "BlastMap Fixer" (optional):** contents, pull requests and workflows: write. GitHub App permissions
belong to the app and not to a feature, so one app could not make write access optional. An org that never
installs App 2 can never be written to by BlastMap.

## 9. Threat model of BlastMap itself

Short version. [THREAT_MODEL.md](THREAT_MODEL.md) has attackers, tests and what remains.

| Threat | Defence |
|---|---|
| Hostile YAML: alias bombs, deep nesting, huge files | Size, depth, alias and node budgets. Fuzz tests |
| Hostile names that forge terminal output | Control characters are stripped in text output |
| Path traversal in a scanned folder | `os.Root`, symlinks are not followed |
| Forged or replayed webhook | HMAC check in constant time, then a unique delivery id |
| One org reads another | Checks on every route, `org_id` in every query, composite foreign keys, cross-tenant tests |
| Database leak exposes tokens | AES-256-GCM, key from the environment, row id bound as associated data |
| Tokens in logs | A `Secret` type whose `String`, `LogValue` and `MarshalJSON` print `[redacted]` |
| User-written Rego | Child process with an empty environment, builtin allowlist (no network, no env), time and memory limits |
| Malicious npm tarball | Container with no network, read-only root, no capabilities. Files are read as a stream and never written |
| Stolen session, CSRF | `HttpOnly`, `Secure`, `SameSite=Lax` cookie, session id stored as a hash, Origin check on writes |
| BlastMap opens a harmful PR | Approval bound to the exact diff hash, never the default branch, separate app |
| Our own CI is attacked | SHA-pinned actions, minimal permissions, BlastMap scans itself |

## 10. Risks

1. **False alarms.** The biggest product risk. Mitigation: test on 20+ real repos, check by hand, publish the rate.
2. **The gap is thin.** See RESEARCH.md.
3. **`actions.lock` is new** and its tool is pre-1.0. We accept `v0.0.x` and report any other version as not analyzed.
4. **Rule b guesses.** It stays silent when a step is unknown, so it misses cases on purpose.
5. **The fake GitHub can differ from the real one.** Most tests run against it. Differences that the test organization showed were
   corrected in both places.

## 11. Open questions

| Question | Default until answered |
|---|---|
| Should branch protection reduce `can_write -> workflow`? It needs `administration: read` | No. The edge is `inferred` |
| Should OIDC trust to AWS, GCP or Azure become nodes? | Not in the first version. Reported as "not analyzed" |
| Licence | Answered by the owner: Apache-2.0 (D-041) |
| Module path and GitHub owner | Module is named `blastmap` until a remote exists |
