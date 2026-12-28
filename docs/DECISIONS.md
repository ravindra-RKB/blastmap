# Decisions

Newest last. Each entry says what was chosen, why, and what it costs. Entries marked **[owner]** were made
while the owner was asleep and are worth a second look.

### D-001 Build all phases without waiting for approval **[owner]**
The overnight instructions override "stop and wait". DESIGN.md was written before code as asked, but nobody reviewed it.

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
