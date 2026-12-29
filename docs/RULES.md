# Rules

Go code reads the files and builds the graph. The rules are small [Rego](https://www.openpolicyagent.org/docs/policy-language)
files in [internal/rules/builtin](../internal/rules/builtin) that look at the graph only. `blastmap rules` lists them.

Every result is a **finding** with a score or a **note**. A note is a pattern that looks dangerous but is stopped by
something BlastMap understood, for example a condition that excludes forks. Everything in an archived repository is a note
too, as long as BlastMap knows the repository from an organization sync. Notes never fail a build.

## unpinned-action

A third-party action, container image or reusable workflow is named by a tag or branch. Whoever can move that tag runs
code in your job.

```yaml
- uses: some/action@v3                                             # finding
- uses: some/action@8f4b7f84864484a7bf31766abe9204da3cbe65b3 # v3  # fine
- uses: actions/checkout@v7                                        # fine, GitHub's own
- uses: ./.github/actions/build                                    # fine, own code
```

- "Third party" means: not GitHub (`actions/*`, `github/*`) and not the owner of the scanned repo.
- A workflow that is covered by `.github/workflows/actions.lock` counts as pinned, because the runner then uses the
  locked commit. Reusable workflows are not covered by the lockfile.
- Actions that a pinned action calls by tag are reported too. Pinning the outer action does not help against them. An
  unpinned action that calls another part of its own repo is reported once.
- The generators of [SLSA](https://github.com/slsa-framework/slsa-github-generator) refuse to be called by commit. They are
  shown as a note, and `blastmap fix` leaves them alone.
- `blastmap fix` can write the pins.

## secret-exposed-to-unpinned-action

The same, in a job that also receives a secret. All steps of a job share one machine, so the action can read the secret
even if it is not passed to it. This finding covers the `unpinned-action` finding for the same line.

## excessive-permissions

The `permissions` block grants a write scope that no step needs.

```yaml
permissions:
  contents: write        # finding, if the job only runs tests
```

This is always **inferred**: it compares the block with a table of what well-known actions and commands need. When one
step of a job is unknown, the rule stays silent. It misses cases on purpose instead of raising false alarms. A missing
`permissions` block is reported as "not analyzed", because the default is a repo setting that BlastMap cannot read.

## untrusted-checkout

The workflow starts on an event that any GitHub user can cause and that has secrets (`pull_request_target`,
`workflow_run`, `issue_comment`), checks out the code of a pull request, and then runs something from it.

```yaml
on: pull_request_target
steps:
  - uses: actions/checkout@v7
    with:
      ref: ${{ github.event.pull_request.head.sha }}
      allow-unsafe-pr-checkout: true
  - run: npm install     # finding: install scripts of the pull request run here
```

- `actions/checkout` from v7 refuses this without `allow-unsafe-pr-checkout`, so it is only a note then.
- When the repo or ref to check out is computed at run time, BlastMap cannot decide and says so under "not analyzed".
- Paths that need `pull_request_target` are inferred. Since 2026-12-02 public repos block that event unless a policy
  allows it, and reading the policy would need write access to the repo's administration.
- Conditions that only let members, one account or branches of the same repo through turn the finding into a note.
  "A maintainer has to add a label" lowers the score.

## script-injection

Text that an outside user writes is pasted into a script before the shell starts.

```yaml
- run: echo "${{ github.event.issue.title }}"     # finding
- run: echo "$TITLE"                              # fine
  env:
    TITLE: ${{ github.event.issue.title }}
```

It follows values through `env`, inputs of composite actions and reusable workflows, and job outputs. It does not know
what a step writes to its outputs, or a matrix that is computed at run time.

## Score

`score = ease x sensitivity x 4 x confidence`. Every finding prints the parts and why they have that value.

| Ease of entry | |
|---|---|
| any GitHub user can start it | 5 |
| the upstream project or its tag has to be taken over | 3 |
| an official Docker image, a label or a merge by a maintainer, one specific account | 2 |
| only useful to somebody who already runs code in the job | 1 |

| Sensitivity of the target | |
|---|---|
| publish a package, administer the org, change code and workflows | 5 |
| read a secret, write code with the job token, deploy, change a shared action | 4 |
| `id-token`, `actions`, `deployments`, `pages`, `attestations` | 3 |
| other write scopes, such as comments and labels | 2 |
| the runner itself | 1 |

Confidence is 1.0 when every step is confirmed, and 0.8 when one is inferred. Critical starts at 70, high at 45,
medium at 20.

## Ignoring a finding

`.blastmap.yml` in the root of the repo. A reason and an expiry date are required, one year at most. An expired rule stops
working and is reported.

```yaml
ignore:
  - rule: unpinned-action
    entry: "codecov/*"        # also possible: file, or id for one exact finding
    reason: We review every release of it
    expires: 2027-06-30
```

In the web UI, people who can push to the repo can ignore a finding there.

## Your own rules

`blastmap scan . --rules ./my-rules`, or try one in the web playground.

```rego
# METADATA
# title: Self-made example
# custom:
#   id: npm-publish-from-ci
package blastmap.rules.mine

finding contains {"edge": e.id, "message": "publishes a package"} if {
	some e in input.edges
	e.kind == "publishes"
}
```

`input` is `{"schema": 1, "nodes": [...], "edges": [...]}`; `blastmap scan . --format json --graph` prints it. A finding
names an `edge` or a `node` and a `message`, and optionally `evidence`, `confidence`, `reason`, `targets`, `scopes` and
`note`. Other fields are an error, so a typo does not pass silently. Functions for network, environment, time and
files are not available.
