-- +goose Up

-- Open pull requests. A row is deleted when the pull request is closed.
CREATE TABLE pulls (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id    bigint      NOT NULL REFERENCES orgs ON DELETE CASCADE,
    repo_id   bigint      NOT NULL,
    number    integer     NOT NULL,
    head_sha  text        NOT NULL,
    head_ref  text        NOT NULL,
    base_ref  text        NOT NULL,
    base_sha  text        NOT NULL, -- the commit it was compared with
    settled   boolean     NOT NULL, -- fully read, and it changes nothing in the graph
    info      jsonb       NOT NULL,
    -- What it changes in the graph. It stays out of the graph tables, so a
    -- stranger's pull request can never alter what BlastMap says about the org.
    nodes     jsonb       NOT NULL,
    edges     jsonb       NOT NULL,
    gone      jsonb       NOT NULL,
    synced_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, repo_id, number),
    CHECK (jsonb_typeof(edges) = 'array'),
    FOREIGN KEY (org_id, repo_id) REFERENCES repos (org_id, id) ON DELETE CASCADE
);
CREATE INDEX pulls_head ON pulls (org_id, head_sha);

ALTER TABLE repos ADD COLUMN pulls_note text NOT NULL DEFAULT ''; -- why the queue of a repo is not complete

-- The one rule that decides who may see an edge, for stored edges and for the
-- edges of a pull request.
CREATE FUNCTION may_see(p_repo bigint, p_src bigint, p_dst bigint, p_audience text,
                        p_read bigint[], p_write bigint[], p_member boolean, p_owner boolean)
RETURNS boolean
LANGUAGE sql IMMUTABLE
RETURN (p_repo IS NULL OR p_repo = ANY (p_read))
   AND (p_src IS NULL OR p_src = ANY (p_read))
   AND (p_dst IS NULL OR p_dst = ANY (p_read))
   AND CASE p_audience
         WHEN 'read' THEN true
         WHEN 'write' THEN coalesce(p_repo = ANY (p_write), false)
         WHEN 'member' THEN p_member
         WHEN 'owner' THEN p_owner
         ELSE false
       END;

-- +goose StatementBegin
CREATE OR REPLACE FUNCTION visible_edges(p_org bigint, p_read bigint[], p_write bigint[], p_member boolean, p_owner boolean)
RETURNS SETOF edges
LANGUAGE sql STABLE
AS $$
    SELECT e.*
    FROM edges e
    JOIN nodes s ON s.id = e.src_id
    JOIN nodes d ON d.id = e.dst_id
    WHERE e.org_id = p_org
      AND e.deleted_at IS NULL
      AND may_see(e.repo_id, s.repo_id, d.repo_id, e.audience, p_read, p_write, p_member, p_owner)
$$;
-- +goose StatementEnd

-- Nodes of a pull request carry the name of their repo. A name that belongs to
-- a deleted repo resolves to that repo, so it stays hidden.
-- +goose StatementBegin
CREATE FUNCTION repo_named(p_org bigint, p_name text)
RETURNS bigint
LANGUAGE sql STABLE
AS $$
    SELECT r.id FROM repos r
    WHERE r.org_id = p_org AND lower(r.name) = lower(p_name)
    ORDER BY r.deleted_at IS NOT NULL, r.id DESC LIMIT 1
$$;
-- +goose StatementEnd

-- +goose StatementBegin
CREATE FUNCTION visible_pull_edges(p_org bigint, p_read bigint[], p_write bigint[], p_member boolean, p_owner boolean)
RETURNS TABLE (pull_id bigint, edge jsonb)
LANGUAGE sql STABLE
AS $$
    SELECT p.id, u.v -> 'edge'
    FROM pulls p
    JOIN repos r ON r.id = p.repo_id AND r.deleted_at IS NULL
    CROSS JOIN LATERAL jsonb_array_elements(p.edges) WITH ORDINALITY AS u (v, n)
    WHERE p.org_id = p_org
      AND p.repo_id = ANY (p_read)
      AND may_see(p.repo_id, repo_named(p_org, u.v ->> 'src_repo'), repo_named(p_org, u.v ->> 'dst_repo'),
                  u.v ->> 'audience', p_read, p_write, p_member, p_owner)
    ORDER BY p.id, u.n
$$;
-- +goose StatementEnd

-- +goose Down
DROP FUNCTION visible_pull_edges;
DROP FUNCTION repo_named;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION visible_edges(p_org bigint, p_read bigint[], p_write bigint[], p_member boolean, p_owner boolean)
RETURNS SETOF edges
LANGUAGE sql STABLE
AS $$
    SELECT e.*
    FROM edges e
    JOIN nodes s ON s.id = e.src_id
    JOIN nodes d ON d.id = e.dst_id
    WHERE e.org_id = p_org
      AND e.deleted_at IS NULL
      AND (e.repo_id IS NULL OR e.repo_id = ANY (p_read))
      AND (s.repo_id IS NULL OR s.repo_id = ANY (p_read))
      AND (d.repo_id IS NULL OR d.repo_id = ANY (p_read))
      AND CASE e.audience
            WHEN 'read' THEN true
            WHEN 'write' THEN e.repo_id = ANY (p_write)
            WHEN 'member' THEN p_member
            WHEN 'owner' THEN p_owner
            ELSE false
          END
$$;
-- +goose StatementEnd
DROP FUNCTION may_see;
ALTER TABLE repos DROP COLUMN pulls_note;
DROP TABLE pulls;
