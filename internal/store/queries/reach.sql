-- The attack table (graph.Transitions) arrives as a JSON parameter, so Go and
-- SQL cannot disagree about it.
--
-- walk holds distinct (node, level, depth) rows. UNION drops repeated rows and
-- the depth limit ends cycles, so there are at most nodes x levels x depth
-- rows. A CYCLE clause would keep one row per path, which is exponential.

-- name: Reach :many
WITH RECURSIVE t AS (
    SELECT r ->> 'at' AS at_kind, r ->> 'from' AS at_level, r ->> 'edge' AS edge, (r ->> 'dir')::int AS dir, r ->> 'to' AS to_kind
    FROM jsonb_array_elements(@transitions::jsonb) AS r
), e AS NOT MATERIALIZED (
    SELECT * FROM visible_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner)
), walk (node_id, kind, level, depth) AS (
    SELECT n.id, n.kind, @start_level::text, 0
    FROM nodes n
    WHERE n.org_id = @org_id AND n.key = @start_key AND n.deleted_at IS NULL
      -- A node is as visible as its edges. Only a repo can stand alone.
      AND (n.kind = 'repo' AND n.repo_id = ANY (@read_ids::bigint[])
           OR EXISTS (SELECT 1 FROM e WHERE e.src_id = n.id)
           OR EXISTS (SELECT 1 FROM e WHERE e.dst_id = n.id))
    UNION
    SELECT nx.id, nx.kind, h.grants, w.depth + 1
    FROM walk w
    CROSS JOIN LATERAL (
        SELECT e.dst_id AS next_id, e.kind AS edge, 1 AS dir, e.grants FROM e WHERE e.src_id = w.node_id
        UNION ALL
        SELECT e.src_id, e.kind, -1, e.grants FROM e WHERE e.dst_id = w.node_id
    ) h
    JOIN nodes nx ON nx.id = h.next_id
    JOIN t ON t.at_kind = w.kind AND t.at_level = w.level AND t.edge = h.edge AND t.dir = h.dir AND t.to_kind = nx.kind
    WHERE w.depth < @max_depth::int AND h.grants <> 'none'
)
SELECT n.key, w.level, min(w.depth)::int AS depth
FROM (SELECT * FROM walk LIMIT @max_rows::int) w
JOIN nodes n ON n.id = w.node_id
GROUP BY n.key, w.level
ORDER BY depth, n.key, w.level;

-- name: WhoCanReach :many
WITH RECURSIVE t AS (
    SELECT r ->> 'at' AS at_kind, r ->> 'from' AS at_level, r ->> 'edge' AS edge, (r ->> 'dir')::int AS dir, r ->> 'to' AS to_kind
    FROM jsonb_array_elements(@transitions::jsonb) AS r
), e AS NOT MATERIALIZED (
    SELECT * FROM visible_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner)
), walk (node_id, kind, level, depth) AS (
    SELECT n.id, n.kind, l.level, 0
    FROM nodes n CROSS JOIN unnest(@levels::text[]) AS l (level)
    WHERE n.org_id = @org_id AND n.key = @target_key AND n.deleted_at IS NULL
      -- A node is as visible as its edges. Only a repo can stand alone.
      AND (n.kind = 'repo' AND n.repo_id = ANY (@read_ids::bigint[])
           OR EXISTS (SELECT 1 FROM e WHERE e.src_id = n.id)
           OR EXISTS (SELECT 1 FROM e WHERE e.dst_id = n.id))
    UNION
    SELECT pv.id, pv.kind, t.at_level, w.depth + 1
    FROM walk w
    CROSS JOIN LATERAL (
        SELECT e.src_id AS prev_id, e.kind AS edge, 1 AS dir FROM e WHERE e.dst_id = w.node_id AND e.grants = w.level
        UNION ALL
        SELECT e.dst_id, e.kind, -1 FROM e WHERE e.src_id = w.node_id AND e.grants = w.level
    ) h
    JOIN nodes pv ON pv.id = h.prev_id
    JOIN t ON t.at_kind = pv.kind AND t.edge = h.edge AND t.dir = h.dir AND t.to_kind = w.kind
    WHERE w.depth < @max_depth::int
)
SELECT n.key, n.kind, n.name, w.level, min(w.depth)::int AS depth
FROM (SELECT * FROM walk LIMIT @max_rows::int) w
JOIN nodes n ON n.id = w.node_id
WHERE w.level = CASE WHEN n.kind = 'secret' THEN 'read' ELSE 'control' END
  AND n.key <> @target_key
GROUP BY n.key, n.kind, n.name, w.level
ORDER BY depth, n.key;
