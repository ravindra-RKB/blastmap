-- The attack table (graph.Transitions) arrives as a JSON parameter, so Go and
-- SQL cannot disagree about it.
--
-- walk holds distinct (node, level) rows. UNION drops rows it has seen before,
-- so a cycle ends by itself and every state is expanded once. A CYCLE clause
-- would keep one row per path, which is exponential, and a depth column would
-- repeat every state once per depth. The caller computes distances and applies
-- the depth limit on the part of the graph that this returns.
--
-- OFFSET 0 makes PostgreSQL look up the edges of the one start node. Without it,
-- it may read all edges of the org into a hash table first.

-- name: Reach :many
WITH RECURSIVE t AS (
    SELECT r ->> 'at' AS at_kind, r ->> 'from' AS at_level, r ->> 'edge' AS edge, (r ->> 'dir')::int AS dir, r ->> 'to' AS to_kind
    FROM jsonb_array_elements(@transitions::jsonb) AS r
), e AS NOT MATERIALIZED (
    SELECT * FROM visible_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner)
), walk (node_id, kind, level) AS (
    SELECT n.id, n.kind, @start_level::text
    FROM nodes n
    WHERE n.org_id = @org_id AND n.key = @start_key AND n.deleted_at IS NULL
      -- A node is as visible as its edges. Only a repo can stand alone.
      AND (n.kind = 'repo' AND n.repo_id = ANY (@read_ids::bigint[])
           OR EXISTS (SELECT 1 FROM e WHERE e.src_id = n.id OFFSET 0)
           OR EXISTS (SELECT 1 FROM e WHERE e.dst_id = n.id OFFSET 0))
    UNION
    SELECT nx.id, nx.kind, h.grants
    FROM walk w
    CROSS JOIN LATERAL (
        SELECT e.dst_id AS next_id, e.kind AS edge, 1 AS dir, e.grants FROM e WHERE e.src_id = w.node_id
        UNION ALL
        SELECT e.src_id, e.kind, -1, e.grants FROM e WHERE e.dst_id = w.node_id
    ) h
    JOIN nodes nx ON nx.id = h.next_id
    JOIN t ON t.at_kind = w.kind AND t.at_level = w.level AND t.edge = h.edge AND t.dir = h.dir AND t.to_kind = nx.kind
    WHERE h.grants <> 'none'
)
SELECT DISTINCT n.key
FROM (SELECT * FROM walk LIMIT @max_rows::int) w
JOIN nodes n ON n.id = w.node_id;

-- name: WhoCanReach :many
WITH RECURSIVE t AS (
    SELECT r ->> 'at' AS at_kind, r ->> 'from' AS at_level, r ->> 'edge' AS edge, (r ->> 'dir')::int AS dir, r ->> 'to' AS to_kind
    FROM jsonb_array_elements(@transitions::jsonb) AS r
), e AS NOT MATERIALIZED (
    SELECT * FROM visible_edges(@org_id, @read_ids::bigint[], @write_ids::bigint[], @is_member, @is_owner)
), walk (node_id, kind, level) AS (
    SELECT n.id, n.kind, l.level
    FROM nodes n CROSS JOIN unnest(@levels::text[]) AS l (level)
    WHERE n.org_id = @org_id AND n.key = @target_key AND n.deleted_at IS NULL
      -- A node is as visible as its edges. Only a repo can stand alone.
      AND (n.kind = 'repo' AND n.repo_id = ANY (@read_ids::bigint[])
           OR EXISTS (SELECT 1 FROM e WHERE e.src_id = n.id OFFSET 0)
           OR EXISTS (SELECT 1 FROM e WHERE e.dst_id = n.id OFFSET 0))
    UNION
    SELECT pv.id, pv.kind, t.at_level
    FROM walk w
    CROSS JOIN LATERAL (
        SELECT e.src_id AS prev_id, e.kind AS edge, 1 AS dir FROM e WHERE e.dst_id = w.node_id AND e.grants = w.level
        UNION ALL
        SELECT e.dst_id, e.kind, -1 FROM e WHERE e.src_id = w.node_id AND e.grants = w.level
    ) h
    JOIN nodes pv ON pv.id = h.prev_id
    JOIN t ON t.at_kind = pv.kind AND t.edge = h.edge AND t.dir = h.dir AND t.to_kind = w.kind
)
SELECT DISTINCT n.key
FROM (SELECT * FROM walk LIMIT @max_rows::int) w
JOIN nodes n ON n.id = w.node_id;
