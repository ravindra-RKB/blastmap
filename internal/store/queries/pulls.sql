-- name: UpsertPull :exec
INSERT INTO pulls (org_id, repo_id, number, head_sha, head_ref, base_ref, base_sha, settled, info, nodes, edges, gone)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
ON CONFLICT (org_id, repo_id, number) DO UPDATE SET
    head_sha = excluded.head_sha, head_ref = excluded.head_ref, base_ref = excluded.base_ref, base_sha = excluded.base_sha,
    settled = excluded.settled, info = excluded.info, nodes = excluded.nodes, edges = excluded.edges, gone = excluded.gone, synced_at = now();

-- name: DeletePull :exec
DELETE FROM pulls WHERE org_id = @org_id AND repo_id = @repo_id AND number = @number;

-- name: KeepPulls :exec
DELETE FROM pulls WHERE org_id = @org_id AND repo_id = @repo_id AND number <> ALL (@numbers::integer[]);

-- name: PullState :many
SELECT number, head_sha, head_ref, base_ref, base_sha, settled, (info ->> 'updated_at')::timestamptz AS updated_at,
       (jsonb_array_length(info -> 'checks' -> 'running') > 0)::boolean AS running
FROM pulls WHERE org_id = @org_id AND repo_id = @repo_id ORDER BY number;

-- name: PullsByHead :many
-- Events about checks name a commit. For forks they do not name the pull request.
SELECT p.number FROM pulls p JOIN repos r ON r.id = p.repo_id
WHERE p.org_id = @org_id AND r.github_id = @github_id AND p.head_sha = @head_sha ORDER BY p.number;

-- name: SetPullsNote :exec
UPDATE repos SET pulls_note = @pulls_note WHERE org_id = @org_id AND id = @id;

-- name: VisiblePulls :many
-- edges are missing here on purpose: only visible_pull_edges may hand them out.
SELECT p.id, r.name AS repo, p.info, p.nodes, p.gone, p.synced_at
FROM pulls p JOIN repos r ON r.id = p.repo_id
WHERE p.org_id = @org_id AND r.deleted_at IS NULL AND p.repo_id = ANY (@read_ids::bigint[])
ORDER BY p.id LIMIT @max_rows;

-- name: VisiblePullEdges :many
SELECT v.pull_id::bigint AS pull_id, v.edge::jsonb AS edge
FROM visible_pull_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner) v
LIMIT @max_rows;
