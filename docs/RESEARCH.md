# Research: what already exists

Checked on 2026-12-29 by reading each project's own docs or README. Star counts are from the
GitHub API on the same day.

## Short answer

**Most of the individual pieces already exist, and some exist in better form than we will ship.**
What we did not find in one tool is the combination in the last section. That gap is real but narrow,
so BlastMap should compete on the *path*, not on the number of rules.

## Tools

| Tool | What it does today | Overlap with BlastMap |
|---|---|---|
| [zizmor](https://docs.zizmor.sh/audits/) (7.4k stars, MIT) | Static analysis for GitHub Actions. About 40 audits, including `unpinned-uses`, `dangerous-checkout`, `template-injection`, `excessive-permissions`, `secrets-inherit`, `known-vulnerable-actions`, `impostor-commit`. SARIF output, auto-fix for several audits. | **All five Phase 1 rules exist here**, most of them in more mature form. No graph and no cross-repo path. |
| [BloodHound + OpenHound GitHub collector](https://bloodhound.specterops.io/opengraph/extensions/github/overview) (Community and Enterprise) | Full org graph: users, teams, roles, branches, protections, workflows, jobs, steps, secrets, environments, runners, OIDC to cloud. Has edges such as `GH_CanPwnRequest` and `GH_CanReadSecret`. | **Largest overlap with Phase 2.** Much deeper on identity than we will be. But an action is only a *property* of a step (`action_slug`, `is_pinned`), not a node, so "what if this action is compromised?" is not a path query. The published schema has no package or publish node. It needs a BloodHound server. |
| [StepSecurity](https://docs.stepsecurity.io/actions) (commercial; [secure-repo](https://github.com/step-security/secure-repo) is AGPL) | Runtime agent (Harden-Runner), inventory of actions in use, maintained replacement actions, policies, PRs that pin actions and reduce permissions. | Overlaps Phase 4 almost completely, and does runtime blocking that we cannot do. |
| [Socket](https://socket.dev/blog/introducing-github-actions-scanning-support) (commercial) | Malware and behaviour analysis of npm, PyPI and others, and of actions including transitive ones. PR comments. | Overlaps Phase 5 almost completely, with far more data than we have. |
| [OpenSSF Scorecard](https://github.com/ossf/scorecard) (6k stars) | 20 health checks per repo, including `Dangerous-Workflow`, `Pinned-Dependencies`, `Token-Permissions`. | Overlaps rules a to d. Gives a score, not a path. |
| [poutine](https://github.com/boostsecurityio/poutine) (550 stars) | CI scanner for GitHub, GitLab, Azure DevOps and Tekton. Org scan, SARIF, **custom Rego rules**. | Same rule language as ours. No path or graph output. |
| [Gato-X](https://github.com/AdnaneKhan/Gato-X) (600 stars) | Offensive scanner. Cross-repo reusable workflow analysis, reachability, `if` simulation, gate checks. | Strong on rules c and d. Deliberately accepts more false positives. |
| [Raven](https://github.com/CycodeLabs/raven) (750 stars) | Downloads workflows at scale into Neo4j and runs queries. | Workflow graph, but no org identity, secret reach or fix flow. |
| [Plumber](https://github.com/getplumber/plumber) (870 stars) | CI/CD scanner with a score. Understands `actions.lock` and reads the `pull_request_target` policy when it has admin rights. | Overlaps the rules. |
| [ActionScope](https://github.com/r12habh/ActionScope) (2 stars) | **Closest in spirit.** Prints "mutable action -> AWS role -> reachable IAM" for one repo, says what it could not analyze, has confidence and expiring suppressions. | Same idea with a different sink: AWS IAM instead of packages, repos and people. No org graph or UI. |
| [actionlint](https://github.com/rhysd/actionlint) (4.5k stars) | Workflow syntax and type checks, basic script injection check. | Rule d only. |

## Platform changes in late 2026 that affect our rules

These are recent enough that a design from memory would be wrong.

1. **Workflow lockfiles are generally available**
   ([changelog, 2026-10-28](https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/),
   [docs](https://docs.github.com/en/actions/concepts/security/workflow-dependency-lockfiles)).
   If a workflow is listed in `.github/workflows/actions.lock`, the runner uses the locked commit even
   though the YAML says `@v3`. A rule that only looks at the YAML would report a **false alarm**.
   Reusable workflow calls are *not* covered by the lockfile and still need a SHA.
2. **`pull_request_target` is blocked by default in public repos since 2026-12-02**
   ([changelog, 2026-11-02](https://github.blog/changelog/2026-11-02-pull_request_target-blocked-by-default-december-2/)).
   A repo can allow it with a policy. Reading that policy needs the `administration: write` permission,
   so we will not ask for it. Paths that start from this trigger are therefore `inferred`.
3. **`actions/checkout` v7 refuses fork PR code** in `pull_request_target` and `workflow_run`, unless
   `allow-unsafe-pr-checkout: true` is set
   ([source](https://github.com/actions/checkout/blob/main/src/unsafe-pr-checkout-helper.ts)).
   It does not protect `issue_comment`, `git fetch` or `gh pr checkout`.
4. **`$/path` self-repository references** now sit next to `./path` for local actions and workflows.

## So, is our idea still different?

Honest view, piece by piece:

- **Workflow rules: not different.** Use zizmor if you only want a linter. Our rules exist to feed the graph.
- **Org identity graph: not new.** BloodHound is deeper.
- **Pinning PRs: not new.** StepSecurity and `gh actions-lock` do this.
- **Package diff: not new.** Socket is ahead.
- **Different: the question.** An action, a package or an account is a first-class *starting point*, and
  the answer is one path that crosses CI, secrets, publishing and downstream repos, for example
  `action@v3 -> job -> NPM_TOKEN -> npm package -> every repo that installs it in CI`.
- **Different: evidence and honesty.** Every hop has a file, line and commit, or the API call it came
  from, and says `confirmed` or `inferred`. The tool also lists what it could not analyze.
- **Different: it starts as one binary with no server,** and the fix is tied to a path ("this PR breaks
  these 3 paths") rather than to a lint finding.

**Risk to accept:** BloodHound could add action and package nodes in one release. ActionScope could add
npm as a sink. The moat is thin. That is fine for a portfolio or open-source project, but it should not
be pitched as a new category.
