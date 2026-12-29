-- name: UpsertNodes :many
-- Rows come as one JSON array, so one statement writes a whole repository.
INSERT INTO nodes (org_id, key, kind, name, repo_id, repo, props, first_seen, last_seen)
SELECT @org_id, u ->> 'key', u ->> 'kind', u ->> 'name', (u ->> 'repo_id')::bigint, coalesce(u ->> 'repo', ''),
       coalesce(u -> 'props', '{}'), @seen, @seen
FROM jsonb_array_elements(@nodes::jsonb) AS u
ORDER BY u ->> 'key'
ON CONFLICT (org_id, key) DO UPDATE SET
    name       = excluded.name,
    repo_id    = coalesce(excluded.repo_id, nodes.repo_id),
    repo       = CASE WHEN excluded.repo <> '' THEN excluded.repo ELSE nodes.repo END,
    -- A node of one repo is written only by that repo's sync, so old props can
    -- go. Repo nodes and shared nodes, such as actions, have several writers.
    props      = CASE WHEN excluded.repo_id IS NOT NULL AND excluded.kind <> 'repo' THEN excluded.props ELSE nodes.props || excluded.props END,
    first_seen = CASE WHEN nodes.deleted_at IS NULL THEN nodes.first_seen ELSE excluded.first_seen END,
    last_seen  = excluded.last_seen,
    deleted_at = NULL
RETURNING id, key;

-- name: UpsertEdges :exec
INSERT INTO edges (org_id, scope, repo_id, audience, key, kind, src_id, dst_id, grants, confidence, reason, evidence, props, first_seen, last_seen)
SELECT @org_id, @scope, sqlc.narg(repo_id), u ->> 'audience', u ->> 'key', u ->> 'kind', (u ->> 'src_id')::bigint, (u ->> 'dst_id')::bigint,
       u ->> 'grants', u ->> 'confidence', coalesce(u ->> 'reason', ''), u -> 'evidence', coalesce(u -> 'props', '{}'), @seen, @seen
FROM jsonb_array_elements(@edges::jsonb) AS u
ON CONFLICT (org_id, scope, key) DO UPDATE SET
    audience   = excluded.audience,
    repo_id    = excluded.repo_id,
    grants     = excluded.grants,
    confidence = excluded.confidence,
    reason     = excluded.reason,
    evidence   = excluded.evidence,
    props      = excluded.props,
    first_seen = CASE WHEN edges.deleted_at IS NULL THEN edges.first_seen ELSE excluded.first_seen END,
    last_seen  = excluded.last_seen,
    deleted_at = NULL;

-- name: RetireEdges :execrows
-- Edges of a scope that the latest sync did not see again. An older sync may
-- have run on a computer whose clock is ahead, so "earlier" would miss some.
UPDATE edges SET deleted_at = @seen
WHERE org_id = @org_id AND scope = @scope AND deleted_at IS NULL AND last_seen <> @seen;

-- name: RetireNodes :execrows
-- Everything except orgs and repos exists only as long as an edge mentions it.
UPDATE nodes n SET deleted_at = @seen
WHERE n.org_id = @org_id AND n.deleted_at IS NULL
  AND n.kind NOT IN ('org', 'repo')
  AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.src_id = n.id AND e.deleted_at IS NULL)
  AND NOT EXISTS (SELECT 1 FROM edges e WHERE e.dst_id = n.id AND e.deleted_at IS NULL);

-- name: RetireRepoNode :exec
UPDATE nodes SET deleted_at = @seen
WHERE org_id = @org_id AND repo_id = @repo_id AND kind = 'repo' AND deleted_at IS NULL AND key <> @keep_key;

-- name: LinkActions :exec
-- An action or reusable workflow that lives in a repo of the same org: whoever
-- can write that repo controls every job that uses it. This is the SQL twin of
-- Graph.Link.
INSERT INTO edges (org_id, scope, repo_id, audience, key, kind, src_id, dst_id, grants, confidence, reason, evidence, first_seen, last_seen)
SELECT a.org_id, 'link', r.repo_id, 'read', 'contains|' || r.key || '|' || a.key || '|', 'contains', r.id, a.id, 'control', 'confirmed',
       'the action''s code lives in this repository', use.evidence, @seen, @seen
FROM nodes a
JOIN nodes r ON r.org_id = a.org_id AND r.key = 'repo:' || (a.props ->> 'repo') AND r.deleted_at IS NULL
CROSS JOIN LATERAL (
    SELECT jsonb_build_array(e.evidence -> 0) AS evidence FROM edges e
    WHERE e.dst_id = a.id AND e.kind = 'uses_action' AND e.deleted_at IS NULL AND jsonb_array_length(e.evidence) > 0
    ORDER BY e.id LIMIT 1
) use
WHERE a.org_id = @org_id AND a.kind IN ('action', 'workflow') AND a.deleted_at IS NULL
ON CONFLICT (org_id, scope, key) DO UPDATE SET
    evidence   = excluded.evidence,
    first_seen = CASE WHEN edges.deleted_at IS NULL THEN edges.first_seen ELSE excluded.first_seen END,
    last_seen  = excluded.last_seen,
    deleted_at = NULL;

-- name: BumpVersion :one
UPDATE orgs SET version = version + 1 WHERE id = $1 RETURNING version;

-- name: LockOrg :one
-- Writes to one org's graph run one at a time.
SELECT id FROM orgs WHERE id = $1 FOR UPDATE;

-- name: VisibleEdges :many
SELECT e.key, e.kind, s.key AS src, d.key AS dst, e.grants, e.confidence, e.reason, e.evidence, e.props, e.first_seen, e.last_seen
FROM visible_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner) e
JOIN nodes s ON s.id = e.src_id
JOIN nodes d ON d.id = e.dst_id
WHERE @all_nodes::boolean OR (s.key = ANY (@keys::text[]) AND d.key = ANY (@keys::text[]))
ORDER BY e.key
LIMIT @max_rows;

-- name: NodeKind :one
-- Says nothing about access. Callers must not reveal the answer.
SELECT kind FROM nodes WHERE org_id = @org_id AND key = @key AND deleted_at IS NULL;

-- name: NodesByKey :many
SELECT * FROM nodes WHERE org_id = @org_id AND deleted_at IS NULL AND key = ANY (@keys::text[]) ORDER BY key;

-- name: VisibleRepoNodes :many
SELECT * FROM nodes WHERE org_id = @org_id AND deleted_at IS NULL AND kind = 'repo' AND repo_id = ANY (@read_ids::bigint[]) ORDER BY key;
