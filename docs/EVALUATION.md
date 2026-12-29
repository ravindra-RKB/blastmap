# How often is BlastMap wrong?

Tested on 2026-12-29 with real public repos. Only public files were read, through the anonymous GitHub API and `git fetch`.
Nothing was run and nobody was contacted. This page has no list of who has which weakness.

## Result

On 25 repos that were **not** used for tuning, BlastMap reported 387 findings. **14 of them (3.6 %) were wrong.**

Three quarters of all findings repeat the same few actions in many jobs, so counting them one by one looks better than it is.
Counted as different problems (one repo, one rule, one action), **5 of 98 (5.1 %) were wrong.**

| Wrong because | Findings | Different problems |
|---|---|---|
| Reported one upstream project twice: an unpinned action that calls another part of its own repo | 7 | 1 |
| Advice cannot be followed: the SLSA generators refuse to be called by commit | 4 | 3 |
| Wrong package name at the end of the path: a repo that publishes several packages, one manifest was found | 3 | 1 |

The three causes were fixed afterwards, with tests (`TestLessonsFromPublicRepos`). The numbers above are from **before** these
fixes. The rate after them is not known, because it would need new repos again.

## The three rounds

| Round | Repos | Workflows | Findings | Wrong | Use |
|---|---|---|---|---|---|
| 1 | 23 | 504 | 7 | 5 | Tuning |
| 2 | 26 | 619 | 93, with notes | 31 (33 %) | First honest number, then tuning |
| 3 | 25 | 396 | 387, and 3 notes | 14 (3.6 %) | Final number |

Round 2 is what the rules were worth before real repos had corrected them. 26 of the 31 were in one repo and came from one
wrong idea, that a container image of the same company is "third party". After the fixes, a new run over the second sample had 0 wrong findings out of 62. That
number means little, because the fixes were made for exactly these repos.

The number of findings differs so much because of the repos. Many large projects pin every action, and four repos of round 3
have 90 % of its findings.

**Round 3:** angular/angular, helm/helm, argoproj/argo-cd, etcd-io/etcd, containerd/containerd, apache/superset, netdata/netdata,
tauri-apps/tauri, bevyengine/bevy, tokio-rs/tokio, jestjs/jest, prettier/prettier, elastic/elasticsearch, curl/curl, ohmyzsh/ohmyzsh,
moby/moby, istio/istio (has no workflows), pola-rs/polars, nushell/nushell, BurntSushi/ripgrep, sharkdp/bat,
remix-run/react-router, oven-sh/bun, jellyfin/jellyfin, keycloak/keycloak. The list was written down before the first scan.

## How it was checked

1. A separate script read the original files at the same commit with plain text search, not with BlastMap's parser. For each
   finding it checked that the line names this action, that the reference can move, that the owner is somebody else, and that the
   job mentions the secret. For each path it checked every further line, such as `contents: write` or `environment:`.
2. Everything the script could not confirm was read by hand: 11 findings about actions inside other actions, 4 about
   permissions, all packages, and all notes.
3. **Wrong** means: a statement is not true, the path is not possible, the same problem is reported twice, or the advice does
   not work.

Limits of this check:

- The tool's author did it. A second person should repeat a part of it.
- "Correct" does not mean "worth your time". 247 of the 387 findings have the severity "low". In 243 of them an action could
  change, but no secret and no write access was seen in its job. `--min-severity medium` hides them.
- Repos with many stars are run by careful people. Other repos may look different.

## What does it miss?

The workflow and action files under `.github` of the same repos were given to [zizmor](https://docs.zizmor.sh/) 1.33.1, offline.
It could read 23 of the 24 repos that have workflows, and stopped at a syntax it does not know in one.

- **Unpinned actions:** zizmor reported 795. BlastMap had 397 of them. The other 398 are actions of GitHub itself (394) or of the
  same owner (4), which BlastMap leaves out on purpose.
- **Dangerous triggers:** zizmor reported 35 workflows because of their trigger alone. BlastMap asks if code of a stranger runs. In
  the files with a checkout, one case was found that BlastMap had **skipped without a word**: the repo to check out was
  computed at run time. That workflow checks the team membership first, so it is no finding, but BlastMap has to say when it
  cannot decide. It does now.
- **Script injection:** zizmor reported 434, 108 of them as "medium" or "high". The expressions of these 108 were listed and read:
  names of branches and tags in the main repo, the name of a label, who pushed, inputs, and values of a matrix. None of them is
  text that an outside user writes directly. BlastMap follows inputs back to their caller, but not a matrix or a step output
  that is computed at run time, so a detour through one of those would be missed.

This compares only what both tools look for. A problem that both miss is not counted anywhere.

Known blind spots: outside text that travels through a step output or a computed matrix, pull request code that is fetched by a
script file instead of a visible command, `curl | sh`, what happens inside reusable workflows of other owners, and private
action repos that the token cannot read.

## npm diff

`blastmap diff npm` was tried on four pairs of versions of real packages: chalk 5.6.0 and 5.6.2, axios 1.22.0 and 1.23.0,
esbuild 0.27.0 and 0.28.2, express 4.21.2 and 5.1.0. It reported nothing above "medium", and nothing that was obviously wrong. That is too little for a rate. Its detection was tested with made-up
packages only. No real malware was downloaded.

## Review queue

`blastmap review cli/cli --limit 5` read five open pull requests of a real repo without a token, in 17 seconds and 35 API calls.
Draft, merge conflicts, a failed check and the requested reviewers were compared with GitHub's own answers, and all of them were
right. None of the five changed a workflow or a package file (checked for four of them, then the free API limit was used up), so this says **nothing about
the ranking by risk**. That part was tested with made-up pull requests only.

For one pull request GitHub had no check results at all. BlastMap named only the missing review and did not say that nothing had
been checked yet.
