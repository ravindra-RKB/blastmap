# BlastMap

**If this action, dependency or account is compromised, what can the attacker reach?**

BlastMap reads the GitHub Actions workflows of a repo or a whole organization, builds a graph, and shows the path an
attacker would take, with a file and line for every step. Then it can prepare the pull request that breaks the path.

```text
$ blastmap scan testdata/repos/vulnerable-release testdata/repos/consumer

HIGH 48  secret-exposed-to-unpinned-action  local/vulnerable-release .github/workflows/release.yml:12  [inferred]
  some/action@v3 runs in a job that receives NPM_TOKEN

    some/action@v3
      -> runs in release.yml / publish  .github/workflows/release.yml:12
      -> receives NPM_TOKEN  .github/workflows/release.yml:16
      -> publishes (npm publish) @acme/sdk  .github/workflows/release.yml:14  inferred
         because the step that runs "npm publish" uses NPM_TOKEN; GitHub does not show what the token can do
      -> is a dependency of local/consumer  local/consumer package.json:5
      -> has its dependencies installed (npm install) by ci.yml / test  local/consumer .github/workflows/ci.yml:11
      -> receives AWS_DEPLOY_KEY  local/consumer .github/workflows/ci.yml:15
```

Every step says **confirmed** (a file or an API response states it) or **inferred** (a conclusion, with the reason). What
could not be analyzed is listed too, instead of being skipped silently.

## Try it

One repo, no server and no account. Download the program from the
[releases](https://github.com/ravindra-RKB/blastmap/releases) ([check the signature](docs/RELEASE.md#how-users-check-a-download)),
or build it with [Go](https://go.dev/dl/) 1.27:

```powershell
go build -o bin/ ./cmd/blastmap
```

```powershell
.\bin\blastmap.exe scan .
```

```powershell
.\bin\blastmap.exe scan cli/cli
```

The web UI with a made-up organization. You need Docker. Then open <http://localhost:8080>, click "Sign in with GitHub" and
pick `dev-amir`. This talks to a fake GitHub on your computer, not to github.com.

```powershell
docker compose --profile demo up --build -d
```

![An attack path with its proof and the reasons for its score](docs/images/path.jpg)

What can this one action reach? Dashed lines are inferred, so BlastMap is less sure about them:

![Everything that a compromised softprops/action-gh-release@v2 can reach](docs/images/explore.jpg)

Which open pull request adds risk, and who does it wait for?

![The review queue, with the riskiest pull request opened](docs/images/reviews.jpg)

*The pictures show a test organization on GitHub with planted problems. `softprops/action-gh-release` is only an example of an
action that is not pinned, nothing is known to be wrong with it. The tags of `tj-actions/changed-files` really were changed by an
attacker in March 2025 (CVE-2025-30066).*

## What it does

| Command | |
|---|---|
| `blastmap scan <folder or owner/repo>...` | Findings with attack paths. Text, JSON or SARIF. Paths can cross several repos |
| `blastmap reach <node>` | What can this action, package, secret or person reach? |
| `blastmap who-can-reach <node>` | Whose compromise leads to this secret, package or repo? |
| `blastmap fix <folder or owner/repo>` | Shows a diff that pins actions and lowers unused permissions. `--write` edits local files |
| `blastmap diff npm <package> <old> <new>` | What does a new version add: install scripts, network, processes, hidden code, maintainers? |
| `blastmap review <owner/repo>` | Ranks open pull requests by the risk they add, and shows who each one waits for |
| `blastmap serve`, `blastmap worker` | Web UI and sync for an organization, through a read-only GitHub App |

## Is this new?

Mostly not. For linting workflows [zizmor](https://docs.zizmor.sh/) has more rules, for identities in an organization
[BloodHound](https://bloodhound.specterops.io/) goes deeper, and [Socket](https://socket.dev/) knows far more about packages.
BlastMap's own part is the path that connects them: from one action or account, through secrets and publishing, to the repos
that install the package, with proof for each step. [RESEARCH.md](docs/RESEARCH.md) has the comparison, and
[EVALUATION.md](docs/EVALUATION.md) says how often it was wrong on public repos.

## How it is built

```mermaid
flowchart LR
  F[Folder or GitHub API] --> P[Parsers]
  P --> G[(Graph with evidence)]
  G --> S[Path search]
  G --> R[Rego rules]
  S --> O[Findings, score, reasons]
  R --> O
  O --> C[CLI: text, JSON, SARIF]
  O --> W[Web UI]
  O --> X[Fix pull request]
  H[Webhooks] --> J[(PostgreSQL: graph, jobs)] --> P
```

One Go binary, PostgreSQL for the server, React for the UI. The CLI and the server use the same parsers, rules and scores.

## Documents

[Demo in two minutes](docs/DEMO.md) · [Setup](docs/SETUP.md) · [GitHub Apps and permissions](docs/GITHUB_APP.md) · [Rules and score](docs/RULES.md) ·
[Design](docs/DESIGN.md) · [Threat model](docs/THREAT_MODEL.md) · [Evaluation](docs/EVALUATION.md) ·
[Hard decisions explained](docs/HARD_DECISIONS.md) · [All decisions](docs/DECISIONS.md) · [Release](docs/RELEASE.md)

## What was tested, and what was not

| | |
|---|---|
| Command line | 74 public repos. On 25 repos that were not used for tuning, 5 of 98 different problems were reported wrongly ([EVALUATION.md](docs/EVALUATION.md)) |
| Server, both GitHub Apps, webhooks, fix pull requests, review page | With the real GitHub, in a test organization with 8 private repos, and in the automated tests with a fake GitHub |
| Only with the fake GitHub | An uninstalled app, a person who may not see a repo, and organizations with many repos |

[PROGRESS.md](docs/PROGRESS.md) lists every flow with its result.

## Limitations

- A path says what **could** happen, not that something did. `inferred` steps can be wrong, and a repo without findings is not
  proven to be safe.
- BlastMap reads settings and files. It does not see branch protection, rulesets, cloud roles behind OIDC, or values that a
  step computes at run time.
- Only npm packages connect repos. Other ecosystems are not read.
- Fix pull requests work for organizations, not for personal accounts.
- When GitHub takes access away from a person, BlastMap can show the old data for up to 5 minutes.
- There is no limit on requests per user. Put a rate limit in the reverse proxy.
- `diff npm` looks for known patterns. It was tested with hostile archives made for the tests, not with real malware.

## Licence

[Apache License 2.0](LICENSE). The libraries inside the binary have their own licences, see
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
