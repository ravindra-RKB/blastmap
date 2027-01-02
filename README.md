<div align="center">

<img src="docs/images/logo.svg" width="128" alt="BlastMap logo: one compromised node, and the paths that lead away from it">

# BlastMap

### One hacked GitHub Action. How far can the attacker get?

[![CI](https://github.com/ravindra-RKB/blastmap/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/ravindra-RKB/blastmap/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/ravindra-RKB/blastmap)](https://github.com/ravindra-RKB/blastmap/releases)
[![Licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](LICENSE)

</div>

BlastMap reads the GitHub Actions workflows of a repo or a whole organization. It shows the **path an attacker would take**,
from one compromised action to your secrets, your packages and your production, with a file and a line for every step.
Then it prepares the pull request that breaks the path.

![BlastMap finds an unpinned action, shows everything it can reach, opens the fix and checks again](docs/images/demo.gif)

*36 seconds from the running app, with the waiting times cut. The organization `acme` is made up and comes from a fake GitHub, so you can
[run the same demo](#the-web-app-with-a-demo-organization) on your computer.*

## The problem

Many projects run code from strangers when they build and publish:

```yaml
- uses: cool-actions/publish-helper@v3   # who can change what "v3" means?
```

The owner of that action can move the tag `v3` to other code at any time, and so can anybody who takes over the account. This
really happened: in March 2025 an attacker changed the tags of `tj-actions/changed-files` (CVE-2025-30066).

A linter tells you that the action is not pinned. BlastMap tells you **what happens next**:

```mermaid
flowchart TB
  A["Action: publish-helper@v3"] -->|runs in| B["Job: release.yml"]
  B -->|receives| C["Secret: NPM_TOKEN"]
  C -.->|publishes| D["Package: @acme/sdk"]
  D -->|is installed by| E["Repo: acme/web"]
  E -->|deploys to| F["production"]
  style A fill:#b83c0e,color:#fff,stroke:#b83c0e
  style F fill:#9b1239,color:#fff,stroke:#9b1239
```

Solid arrows are **confirmed**: a file or an API response states them. Dashed arrows are **inferred**: a conclusion, with the
reason next to it. What could not be analyzed is listed too, instead of being skipped silently.

## What you can do with it

| | |
|---|---|
| **See the path** | Every finding shows its steps, its proof and why it got its score |
| **Measure the damage** | Ask what one action, package or person can reach, or who can reach one secret |
| **Fix it** | BlastMap shows the exact change first, and opens a pull request only after you approve it |
| **Review what matters** | Open pull requests are ranked by the risk that they add |
| **Keep it private** | The main GitHub App can only read, and people see only the repos that GitHub lets them see |

## Try it

### One repo, in one minute

Download the program for your system from the [latest release](https://github.com/ravindra-RKB/blastmap/releases/latest)
and unpack it. You need no account and no server. Then scan a folder or a public repo:

```powershell
.\blastmap.exe scan cli/cli
```

This takes about 10 seconds. `cli/cli` had no findings when this was written, so try one of your own repos next. On Linux
and macOS it is `./blastmap scan cli/cli`. The checksums are signed, and
[RELEASE.md](docs/RELEASE.md#how-users-check-a-download) shows how to check a download. You can also build it with
[Go](https://go.dev/dl/) 1.27: `go build -o bin/ ./cmd/blastmap`

This is a real result for the two example repos in [testdata](testdata/repos):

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

### On every pull request

Save this as `.github/workflows/blastmap.yml`. It also works for pull requests from forks:

```yaml
name: BlastMap
on: pull_request
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false
          fetch-depth: 2 # for the ignore file of the base branch
      - uses: ravindra-RKB/blastmap@39ce9976e77aceb1b5508ce09c101adebe3a4f49
        with:
          fail-on: high # or critical, medium, low, note, never
```

The action gets no secret and no write access, and it never runs code of the pull request. It checks the SHA-256 of the
program before it starts it. `.blastmap.yml` is read from the base branch, so a pull request cannot accept its own findings.

The summary page of the job shows a table of the findings, which needs `jq` (GitHub's own runners have it). The output
`sarif` is the path of a SARIF file, which a later step can upload. A pull request can also change the workflow itself, so
review changes in `.github`.

The action counts every finding in the repo, not only those that the pull request adds. If your repo has old findings, start
with `fail-on: never`: the check then shows them and does not fail. Fix them, or accept them in `.blastmap.yml`, and then
choose a level.

### The web app, with a demo organization

You need Docker. The first build takes a few minutes.

```powershell
docker compose --profile demo up --build -d
```

Then open <http://localhost:8080>, click "Sign in with GitHub" and pick `dev-amir`. This talks to a fake GitHub on your
computer, not to github.com. [DEMO.md](docs/DEMO.md) is a tour of two minutes, and [SETUP.md](docs/SETUP.md) connects your own
organization.

## A closer look

These pictures show a test organization on the real GitHub, with planted problems.

**The path, its proof and the reasons for its score**

![An attack path with its proof and the reasons for its score](docs/images/path.jpg)

**Everything that one action can reach**

![Everything that a compromised softprops/action-gh-release@v2 can reach](docs/images/explore.jpg)

**Which open pull request adds risk, and who does it wait for?**

![The review queue, with the riskiest pull request opened](docs/images/reviews.jpg)

*`softprops/action-gh-release` is only an example of an action that is not pinned, nothing is known to be wrong with it.*

## Commands

| Command | |
|---|---|
| `blastmap scan <folder or owner/repo>...` | Findings with attack paths. Text, JSON or SARIF. Paths can cross several repos |
| `blastmap reach <node>` | What can this action, package, secret or person reach? |
| `blastmap who-can-reach <node>` | Whose compromise leads to this secret, package or repo? |
| `blastmap fix <folder or owner/repo>` | Shows a diff that pins actions and lowers unused permissions. `--write` edits local files |
| `blastmap diff npm <package> <old> <new>` | What does a new version add: install scripts, network, processes, hidden code, maintainers? |
| `blastmap review <owner/repo>` | Ranks open pull requests by the risk they add, and shows who each one waits for |
| `blastmap serve`, `blastmap worker` | Web UI and sync for an organization, through a read-only GitHub App |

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

## Is this new?

Mostly not. For linting workflows [zizmor](https://docs.zizmor.sh/) has more rules, for identities in an organization
[BloodHound](https://bloodhound.specterops.io/) goes deeper, and [Socket](https://socket.dev/) knows far more about packages.
BlastMap's own part is the path that connects them: from one action or account, through secrets and publishing, to the repos
that install the package, with proof for each step. [RESEARCH.md](docs/RESEARCH.md) has the comparison, and
[EVALUATION.md](docs/EVALUATION.md) says how often it was wrong on public repos.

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

## Documents

[Demo in two minutes](docs/DEMO.md) · [Setup](docs/SETUP.md) · [GitHub Apps and permissions](docs/GITHUB_APP.md) · [Rules and score](docs/RULES.md) ·
[Design](docs/DESIGN.md) · [Threat model](docs/THREAT_MODEL.md) · [Evaluation](docs/EVALUATION.md) ·
[Hard decisions explained](docs/HARD_DECISIONS.md) · [All decisions](docs/DECISIONS.md) · [Release](docs/RELEASE.md)

## Licence

[Apache License 2.0](LICENSE). The libraries inside the binary have their own licences, see
[THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt).
