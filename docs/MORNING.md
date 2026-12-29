# Good morning

All six phases are built and work, but **only the command line has met the real GitHub**. The server, the fix pull requests
and the review page were tested with a fake GitHub that is part of this repo.

Nothing was pushed, published, signed or sent. No account, app, issue or pull request was created.

## 1. What works, and how to see it

Run these in the project folder, in PowerShell. Docker Desktop has to be running for the web UI and the npm diff.

**The command line, 1 minute.** Two test repos, one attack path that crosses both:

```powershell
go build -o bin/ ./cmd/blastmap
```

```powershell
.\bin\blastmap.exe scan testdata/repos/vulnerable-release testdata/repos/consumer
```

The exit code is 1 when there are findings. That is meant for CI.

A public repo, without a token:

```powershell
.\bin\blastmap.exe scan cli/cli
```

**The web UI, with a made-up organization.** The first build takes a few minutes.

```powershell
docker compose --profile demo up --build -d
```

1. Open <http://localhost:8080>, click "Sign in with GitHub" and pick `dev-amir`. This is the fake GitHub.
2. **Findings**: open the first one. It shows the path, the proof for each step and the reasons for the score.
3. **Explore**: search for `NPM_TOKEN`, and switch between "what can it reach" and "who can reach it".
4. **Fixes**: choose `acme/sdk`, look at the diff, approve it. The fake GitHub then has a new pull request.
5. **Reviews**: open pull requests, the riskiest first, and who each one waits for.
6. **Playground**: change a rule and run it.
7. Sign out, and sign in as `intern-kit`. This person sees less, because GitHub shows them less.
8. <http://localhost:9180/_demo> has buttons that send webhooks, for example a push that adds a risk.

```powershell
docker compose --profile demo down --volumes
```

**What a new npm version adds.** The package is opened in a container without network and is never run. The first command
builds the image for that:

```powershell
docker build -t blastmap:local .
```

```powershell
.\bin\blastmap.exe diff npm express 4.21.2 5.1.0
```

## 2. What does not work, or only partly

- **Never tried with the real GitHub:** sign-in, both GitHub Apps, sync of an organization, webhooks, fix pull requests, the
  Reviews page. The fake follows GitHub's documentation, and refuses calls that the app has no permission for. Expect small
  surprises anyway.
- **Never run on GitHub:** the CI workflows and the release workflow. They were checked with actionlint and BlastMap, and
  their commands were run on this computer.
- **No signed release.** You asked for that. The config builds all six archives locally. Signing was not tried. The
  file with the licences of the libraries inside the binary is still missing, see [RELEASE.md](RELEASE.md).
- **`scripts/demo-org.sh`** was tried only against a stand-in for `gh` and local folders.
- **Fix pull requests** work only for organizations. For a personal account the page says that the app is not installed.
- **BlastMap cannot see** branch protection, rulesets, cloud roles behind OIDC, and what a step computes at run time. It says so
  where it matters.
- **The review queue** does not say when a pull request has no check results at all.
- **The npm diff** finds known patterns. It was not tested with real malware, only with packages made for the tests.
- After a repo is renamed, findings that were ignored in the web UI have to be ignored again.

[PROGRESS.md](PROGRESS.md) has the complete list. No task ended up blocked, so there is no BLOCKED.md.

## 3. What was tested, and with which data

| What | Data | Result |
|---|---|---|
| Command line: `scan` | 74 real public repos, read-only | Works. Error rate below |
| `review` | 5 real pull requests of `cli/cli` | Who waits for whom was right. None added risk, so the ranking itself is tested with made-up ones only |
| `diff npm` | 4 real pairs of versions, and made-up hostile archives | Nothing obviously wrong. The container stops archive bombs, symlinks and path traversal |
| Organization sync, webhooks, web UI, fixes, review page | **Fake GitHub** and a real PostgreSQL | All tests pass, also in a real browser (9 of 9) |
| One organization cannot read another | Fake GitHub, two unrelated organizations, every API route | Passes |
| Everything together | A fresh clone in another folder | 16 of 16 checks pass: build, tests, lint, race check, vulnerability check, fuzzing, sandbox, browser tests and more |

**How often it is wrong:** on 25 public repos that were not used for tuning, 14 of 387 findings were wrong (3.6 %). Most
findings repeat the same few actions, so the more honest number counts different problems: 5 of 98 (5 %). An earlier round
on other repos was much worse, about one third. The causes were fixed after each round. I checked this myself, so please
look at some findings too. [EVALUATION.md](EVALUATION.md) has the method and its limits.

## 4. The five most important decisions

1. **The idea stays, but it is narrower than hoped.** Rules, organization graphs, pin pull requests and package diffs all exist
   already. New is the path that connects them, with proof for each step. So the path is the center of everything, and the
   README says honestly who does the rest better. ([RESEARCH.md](RESEARCH.md))
2. **The search runs over "node and level of access", not over nodes.** Otherwise it reports paths that cannot happen, such as
   a token that can only read and still publishes. (D-003)
3. **One function in the database decides who sees what**, for findings, the graph, the playground and pull requests. A
   forgotten check in one page can then not show one organization to another. (D-012, D-028)
4. **Two GitHub Apps.** The main one can only read. Only who wants fix pull requests installs the second one. This is a setup
   step more for you. (D-005)
5. **An npm package is opened only inside a container.** Without Docker, `diff npm` refuses instead of taking a risk. (D-022)

Nine decisions are marked **[owner]** in [DECISIONS.md](DECISIONS.md). They are easy to change now and hard later.
[HARD_DECISIONS.md](HARD_DECISIONS.md) explains the big ones for an interview.

## 5. What you need to do, in this order

1. **Repair Git.** `git` does not start in your PowerShell: `C:\Program Files\Git\cmd\git.exe` is missing. Install
   [Git for Windows](https://git-scm.com/download/win) again. I did not change it.
   Drive `C:` is also almost full (about 7 GB free). A part of that is from my Docker builds. `docker builder prune` removes
   the build cache, also that of your other projects, so I did not run it. The next build is slower afterwards.
2. **Try the demo** above, and read [DECISIONS.md](DECISIONS.md), at least the entries with **[owner]**.
3. **Make a test organization** on GitHub. Do not start with a real one. `scripts/demo-org.sh` can fill it with unsafe
   example repos. It needs the [GitHub CLI](https://cli.github.com/) and Git Bash. It turns Actions off in them first.
4. **Create the first GitHub App**, step by step in [GITHUB_APP.md](GITHUB_APP.md): nine read-only permissions. Turn the webhook
   off for the first local test. Install it on the test organization.
5. **Fill in the settings.** Copy the example, put the `.pem` file next to it, and enter the values yourself:

   ```powershell
   Copy-Item .env.example .env
   ```

6. **Start it** and sign in at <http://localhost:8080>:

   ```powershell
   docker compose up -d db
   ```

   ```powershell
   npm --prefix web ci --ignore-scripts
   ```

   ```powershell
   npm --prefix web run build
   ```

   ```powershell
   go build -o bin/ ./cmd/blastmap
   ```

   ```powershell
   .\bin\blastmap.exe serve --with-worker --env-file .env
   ```

7. **Compare** the Coverage page with the settings on GitHub. It names everything that could not be read. Then sign in as a
   second person with less access, and check that private repos stay hidden.
8. **Webhooks** need an address that GitHub can reach, see [SETUP.md](SETUP.md).
9. **Second app** "BlastMap Fixer", only if you want fix pull requests. Try it on a repo that nobody needs.
10. **Publish the code:** create the GitHub repo, push, and watch the first CI run. Then follow [RELEASE.md](RELEASE.md).
