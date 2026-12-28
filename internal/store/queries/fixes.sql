-- name: InsertFixPull :exec
INSERT INTO fix_pulls (org_id, repo_id, number, base_sha, change_hash, edits, approved_by)
VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT (org_id, repo_id, number) DO NOTHING;

-- name: VisibleFixPulls :many
SELECT f.*, r.name AS repo FROM fix_pulls f JOIN repos r ON r.id = f.repo_id
WHERE f.org_id = @org_id AND r.deleted_at IS NULL AND f.repo_id = ANY (@read_ids::bigint[]) ORDER BY f.id DESC LIMIT 100;
