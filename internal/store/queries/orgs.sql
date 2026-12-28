-- name: UpsertOrg :one
INSERT INTO orgs (github_id, login, is_user, installation_id, suspended)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (github_id) DO UPDATE SET
    login = excluded.login, is_user = excluded.is_user, installation_id = excluded.installation_id, suspended = excluded.suspended
RETURNING *;

-- name: OrgByID :one
SELECT * FROM orgs WHERE id = $1;

-- name: OrgByInstallation :one
SELECT * FROM orgs WHERE installation_id = @installation_id::bigint;

-- name: OrgsByInstallation :many
SELECT * FROM orgs WHERE installation_id = ANY (@ids::bigint[]) AND NOT suspended ORDER BY lower(login);

-- name: InstalledOrgs :many
SELECT * FROM orgs WHERE installation_id IS NOT NULL ORDER BY id;

-- name: ForgetInstallation :exec
-- Installations that GitHub no longer lists. Their data stays hidden, because
-- people reach an org only through its installation.
UPDATE orgs SET installation_id = NULL WHERE installation_id IS NOT NULL AND NOT installation_id = ANY (@keep::bigint[]);

-- name: OrgSynced :exec
UPDATE orgs SET synced_at = now(), gaps = @gaps WHERE id = @id;

-- name: DueOrgs :many
SELECT * FROM orgs
WHERE installation_id IS NOT NULL AND NOT suspended AND (synced_at IS NULL OR synced_at < @before)
ORDER BY id;

-- name: UpsertRepo :one
-- Repos are matched by GitHub's numeric id, so a rename keeps its row.
INSERT INTO repos (org_id, github_id, name, default_branch, private, archived)
VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (org_id, github_id) DO UPDATE SET
    name = excluded.name, default_branch = excluded.default_branch, private = excluded.private, archived = excluded.archived, deleted_at = NULL
RETURNING *;

-- name: RepoByID :one
SELECT * FROM repos WHERE org_id = @org_id AND id = @id;

-- name: RepoByGithubID :one
SELECT * FROM repos WHERE org_id = @org_id AND github_id = @github_id;

-- name: LiveRepos :many
SELECT * FROM repos WHERE org_id = $1 AND deleted_at IS NULL ORDER BY lower(name);

-- name: VisibleRepos :many
SELECT * FROM repos WHERE org_id = @org_id AND deleted_at IS NULL AND id = ANY (@read_ids::bigint[]) ORDER BY lower(name);

-- name: RetireRepo :exec
UPDATE repos SET deleted_at = @seen WHERE org_id = @org_id AND id = @id AND deleted_at IS NULL;

-- name: RepoSynced :exec
UPDATE repos SET commit_sha = @commit_sha, stats = @stats, gaps = @gaps, ignore_file = @ignore_file, synced_at = now() WHERE org_id = @org_id AND id = @id;

-- name: OrgByLogin :one
SELECT * FROM orgs WHERE lower(login) = lower(@login) ORDER BY installation_id IS NULL, id DESC LIMIT 1;
