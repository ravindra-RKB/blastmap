-- name: InsertSession :exec
INSERT INTO sessions (id_hash, github_id, login, access_token, refresh_token, token_expires_at, expires_at)
VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: SessionByHash :one
SELECT * FROM sessions WHERE id_hash = $1 AND expires_at > now();

-- name: SessionForUpdate :one
SELECT * FROM sessions WHERE id_hash = $1 AND expires_at > now() FOR UPDATE;

-- name: UpdateSessionTokens :exec
UPDATE sessions SET access_token = $2, refresh_token = $3, token_expires_at = $4 WHERE id_hash = $1;

-- name: DeleteSession :exec
DELETE FROM sessions WHERE id_hash = $1;

-- name: PurgeSessions :execrows
DELETE FROM sessions WHERE expires_at < now();

-- name: VisibleIgnores :many
SELECT i.*, r.name AS repo FROM ignores i JOIN repos r ON r.id = i.repo_id
WHERE i.org_id = @org_id AND i.repo_id = ANY (@read_ids::bigint[]) ORDER BY i.id;

-- name: UpsertIgnore :one
INSERT INTO ignores (org_id, repo_id, finding_id, reason, expires, created_by) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (org_id, repo_id, finding_id) DO UPDATE SET
    reason = excluded.reason, expires = excluded.expires, created_by = excluded.created_by, created_at = now()
RETURNING *;

-- name: DeleteIgnore :execrows
DELETE FROM ignores WHERE org_id = @org_id AND id = @id AND repo_id = ANY (@write_ids::bigint[]);

-- name: SearchNodes :many
-- Only nodes at the end of a visible edge, and visible repos.
WITH e AS NOT MATERIALIZED (
    SELECT * FROM visible_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner)
)
SELECT n.key, n.kind, n.name, n.repo FROM nodes n
WHERE n.org_id = @org_id AND n.deleted_at IS NULL
  AND (@kind::text = '' OR n.kind = @kind)
  AND strpos(lower(n.name || ' ' || n.key), lower(@search::text)) > 0
  AND (n.kind = 'repo' AND n.repo_id = ANY (@read_ids::bigint[])
       OR EXISTS (SELECT 1 FROM e WHERE e.src_id = n.id)
       OR EXISTS (SELECT 1 FROM e WHERE e.dst_id = n.id))
ORDER BY lower(n.name) <> lower(@search), length(n.name), n.key
LIMIT @max_rows;
