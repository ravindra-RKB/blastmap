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
