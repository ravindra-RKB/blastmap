# Decisions

Newest last. Each entry says what was chosen, why, and what it costs. Entries marked **[owner]** were
not discussed with the owner of the project first and are worth a second look.

### D-001 Build all phases without a review in between **[owner]**
DESIGN.md was written before the code, but nobody reviewed it before the phases were built. It saved time and may cost some later.

### D-002 Two extra edge kinds and one extra node kind **[owner]**
`contains`, `injects_into` and `external` were not in the brief. Without them, account paths stop at the repo
and pull request attacks have no starting point. See DESIGN.md section 3.

### D-003 Search over (node, access level), not over nodes
"Can change a repo's code" and "can change a repo's workflows" are different powers. A plain node search would
claim that a job token can edit workflows, which GitHub does not allow. Cost: one more concept to learn.

### D-004 Treat `actions.lock` as pinning
GitHub runs the locked commit, so reporting a locked `@v3` would be a false alarm.

### D-005 Two GitHub Apps **[owner]**
Permissions belong to an app, not to a feature. A second, optional app is the only way to keep the main one
read-only. Cost: one more setup step for people who want fix PRs.

### D-006 Own job queue instead of River
River is good, but we need about 250 lines: claim, lease, retry, dedupe, dead state. Owning them keeps one
migration history and one data access style. Revisit if we need cron, priorities or a job UI.

### D-007 Own thin GitHub client instead of go-github
We call about 25 endpoints and need tight control over rate limits, retries and response size limits.

### D-008 No attribution lines in commits
The brief asks for this explicitly.

### D-009 Module path is `blastmap` **[owner]**
There is no remote yet, and a guessed GitHub path would be wrong. Change it once the repo exists.

### D-010 Private image and container namespaces count as own code
An action or image from the same owner on GitHub, ghcr.io or Docker Hub is not "third party". On Docker Hub this
assumes that the same name belongs to the same people, which nobody guarantees. The alternative produced 26 false
alarms in one repo.

### D-011 Official Docker images are a harder entry point (ease 2)
Taking over `redis` or `alpine` on Docker Hub is much harder than a small action repo. Findings stay, with a lower score.

### D-012 The database decides who sees what
All graph reads go through one SQL function, `visible_edges`. Go code cannot forget the check, because the queries
have no other way to the data. Cost: more work for PostgreSQL per query. See the threat model.

### D-013 Findings are computed per viewer
Rules run on the part of the graph that the viewer may see. Hiding fields of a shared result would leak through
messages and scores. People with the same access share a cached result.

### D-014 User rules run in a child process
OPA can limit time but not memory, and one bad rule would take the server down. The child has an empty environment,
an allowlist of built-in functions, a time limit and a memory limit.

### D-015 Path search in linear SQL, paths in Go
The recursive query only collects reachable (node, level) states, so cycles end by themselves. Carrying paths in SQL
grows exponentially on dense graphs. Go then finds shortest paths on the small result.

### D-016 Cytoscape.js for the graph
It has layouts, hit testing and styling for some hundred nodes on canvas in one dependency. React Flow draws every node
as HTML and has no layout of its own; D3 would mean writing all of that; Sigma needs WebGL and pays off above some
thousand nodes, which nobody can read anyway.

### D-017 A plain text area as rule editor
CodeMirror needs inline styles, which the Content Security Policy forbids. Strict CSP wins over syntax colors.

### D-018 A fix is approved by its hash **[owner]**
The server keeps no proposals. It computes the change again when a person approves, and continues only if every byte is
the same. A moved tag or a new commit therefore needs a new look. Cost: the same GitHub requests twice.

### D-019 Fixes can only create branches
The GitHub client has no call that updates or deletes a branch. "Never push to the default branch" holds because the
code for it does not exist, not because of an `if`.

### D-020 Pull request texts do not mention attack paths **[owner]**
The repo may be public. The text lists the changed lines only. Whoever wants the reason finds it in BlastMap, after login.

### D-021 Unused permissions become `read`, not nothing
`contents: write` becomes `contents: read`. Removing it completely can break a private checkout. `id-token` has no read
level and becomes `none`.

## Phase 5: npm diff

### D-022 The archive is opened only inside a container, without a fallback **[owner]**
`blastmap diff npm` needs Docker. Reading the archive in the CLI process would work without it, and Go is memory safe,
but the brief asks for isolation and a silent fallback would be a promise that does not hold. Without Docker the command
stops and says so. The container has no network, no writable file system, no capabilities, no root, and limits for
memory, processes and time.

### D-023 Nothing is unpacked to disk
Entries are read as a stream and thrown away after the check. Path traversal and symlinks therefore have nothing to
write to. They are still reported, because an honest package has no reason to contain them.

### D-024 A small JavaScript token scanner instead of a full parser
A parser stops at the first syntax it does not know, and that is a way to hide code. The scanner works on tokens, joins
split strings such as `'child_' + 'process'`, and treats ambiguous text as code. It cannot follow variables between
functions, so "nothing suspicious" is never reported as "safe".

### D-025 Findings compare two versions
A build tool that always started processes is not news. Only new behaviour counts, and it weighs more when it runs
during installation.

### D-026 What the registry data can and cannot tell
Only the documents of the two versions are read, not the full package document, which can be 100 MB. They have no
publish time, so BlastMap does not warn about versions that are only minutes old. Email addresses of maintainers are
never read or shown.

## Phase 6: review queue

### D-027 A pull request never enters the graph
Its change is stored next to the graph as a patch and applied in memory. On a public repo anybody can open a pull
request, and a stranger must not be able to alter what BlastMap says about an org.

### D-028 One SQL function decides about access, also for pull requests
`may_see` holds the rule once. Stored edges and edges of a pull request both go through it, so the two cannot drift apart.

### D-029 The risk of a pull request is its worst added finding, not a sum **[owner]**
Ten small problems must not hide one large one, and people can check a maximum by looking at one line. A new version of
the same unpinned action is compared with the old one and is not a new risk.

### D-030 A pull request cannot excuse itself
Ignore rules come from the default branch. A finding that was accepted and then gets worse counts again.

### D-031 One approval counts as enough
How many approvals a repo needs is in its branch protection, which needs the `administration` permission. That is too
much access for one number. The page says that BlastMap cannot see it.

### D-032 "Not sure" ranks above "no new risk"
A pull request with a workflow that cannot be parsed must not look harmless.

### D-033 Releases are signed without a key, and start as a draft **[owner]**
Cosign gets a short-lived certificate from the identity of the GitHub workflow, so there is no private key to protect or lose.
The price: the name of the repo and the workflow end up in a public log for ever. The release stays a draft until you publish it.
Nothing was released or signed yet.

### D-034 Repos of the demo org start with Actions turned off
Some of the demo workflows are unsafe on purpose. The setup script turns Actions off before it pushes them.

### D-035 A workflow that has to be called by tag is a note
The SLSA generators refuse to be called by commit. Reporting them as a problem would ask for a broken build. They are
a short list in the code, not a general exception.

### D-036 The login moves to the configured address first
A session cookie belongs to one host name. Somebody who opens `127.0.0.1` while `localhost` is configured would never get
signed in, so the login redirects once.

### D-037 An outage keeps the old graph
When GitHub does not answer while a repo is read, the job fails and runs again later. Writing what was read so far would
make facts disappear and new ones appear a day later. The CLI continues instead and lists what is missing, because it has
nothing to lose.

### D-038 Public documents name no weaknesses of other projects
EVALUATION.md lists the scanned repos and the numbers, but not who has which finding. Nothing was found that would need a
private report: among the findings that were read by hand, none was a way in that an outside user could use today.

### D-039 One clock for jobs
Job times are computed by the database, never by a worker. On the development computer the clock of the database container was
2 to 4 seconds off and kept changing, so a job that was due "now" was sometimes not found. For the same reason a sync retires every edge
that it did not write itself, instead of every edge that is "older".

### D-040 Two token renewals at a time
A refresh token of GitHub works once, so a renewal holds a lock on the session in the database while it asks GitHub. That keeps a
database connection busy, and at most two of them per process may do so. The alternative, no lock, signed people out when two
requests renewed at the same moment.

### D-041 The licence is Apache-2.0
Chosen by the owner. It lets anybody use and change the code, and it includes a patent grant, which MIT does not. The libraries inside
the binary and the web UI use MIT, BSD or Apache-2.0, which all fit.

### D-042 The licences of the libraries are collected by a program
`scripts/notices` asks Go and npm what is inside a release and copies the licence texts. It also reads the comments of the source files,
because some libraries contain code of others and say so only there. For the web UI that does not work: cytoscape and
cytoscape-dagre contain eight other projects that a person had to look up. Their texts are in `scripts/notices/embedded`, tied to the
version that was looked at, so an update of these two stops the program until somebody has looked again. The program also stops at a
licence it does not know, such as the GPL.

### D-043 Findings in archived repositories are notes
An archived repository is read-only: nobody can push, open an issue or a pull request, and GitHub says that its scheduled workflows stop.
The first run on a real organization showed such a workflow as "high", which sends people to the wrong place first. It stays visible as
a note, because an owner can unarchive the repository at any time. Not tested: events that need no write access, such as `watch` and
`fork`. Actions that other repositories use from an archived repository are not affected, because their risk is in the repository that
uses them.
