-- +goose Up

-- An org is one GitHub account that installed the app. A personal account
-- works the same way, only without teams and members.
CREATE TABLE orgs (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    github_id       bigint      NOT NULL UNIQUE,
    login           text        NOT NULL,
    is_user         boolean     NOT NULL DEFAULT false,
    installation_id bigint UNIQUE,
    suspended       boolean     NOT NULL DEFAULT false,
    version         bigint      NOT NULL DEFAULT 0, -- goes up on every graph change
    gaps            jsonb       NOT NULL DEFAULT '[]',
    synced_at       timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE repos (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id         bigint      NOT NULL REFERENCES orgs ON DELETE CASCADE,
    github_id      bigint      NOT NULL,
    name           text        NOT NULL, -- owner/name
    default_branch text        NOT NULL DEFAULT '',
    private        boolean     NOT NULL,
    archived       boolean     NOT NULL DEFAULT false,
    commit_sha     text        NOT NULL DEFAULT '',
    stats          jsonb       NOT NULL DEFAULT '{}',
    gaps           jsonb       NOT NULL DEFAULT '[]',
    synced_at      timestamptz,
    deleted_at     timestamptz,
    UNIQUE (org_id, id),
    UNIQUE (org_id, github_id)
);
CREATE INDEX repos_name ON repos (org_id, lower(name)) WHERE deleted_at IS NULL;

CREATE TABLE nodes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id     bigint      NOT NULL REFERENCES orgs ON DELETE CASCADE,
    key        text        NOT NULL,
    kind       text        NOT NULL,
    name       text        NOT NULL,
    repo_id    bigint, -- set when the node belongs to one repo
    repo       text        NOT NULL DEFAULT '',
    props      jsonb       NOT NULL DEFAULT '{}',
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    deleted_at timestamptz,
    UNIQUE (org_id, key),
    UNIQUE (org_id, id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repos (org_id, id) ON DELETE CASCADE
);
CREATE INDEX nodes_repo ON nodes (repo_id);

-- The composite foreign keys make an edge between two orgs impossible, even if
-- the application has a bug.
CREATE TABLE edges (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id     bigint      NOT NULL REFERENCES orgs ON DELETE CASCADE,
    scope      text        NOT NULL, -- which sync owns the edge: 'org', 'link' or 'repo:<id>'
    repo_id    bigint,               -- the repo whose files or settings show the edge
    audience   text        NOT NULL CHECK (audience IN ('read', 'write', 'member', 'owner')),
    key        text        NOT NULL,
    kind       text        NOT NULL,
    src_id     bigint      NOT NULL,
    dst_id     bigint      NOT NULL,
    grants     text        NOT NULL,
    confidence text        NOT NULL CHECK (confidence IN ('confirmed', 'inferred')),
    reason     text        NOT NULL DEFAULT '',
    evidence   jsonb       NOT NULL,
    props      jsonb       NOT NULL DEFAULT '{}',
    first_seen timestamptz NOT NULL,
    last_seen  timestamptz NOT NULL,
    deleted_at timestamptz,
    UNIQUE (org_id, scope, key),
    CHECK (confidence = 'confirmed' OR reason <> ''),
    CHECK (jsonb_typeof(evidence) = 'array'),
    FOREIGN KEY (org_id, repo_id) REFERENCES repos (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, src_id) REFERENCES nodes (org_id, id) ON DELETE CASCADE,
    FOREIGN KEY (org_id, dst_id) REFERENCES nodes (org_id, id) ON DELETE CASCADE
);
CREATE INDEX edges_src ON edges (src_id) WHERE deleted_at IS NULL;
CREATE INDEX edges_dst ON edges (dst_id) WHERE deleted_at IS NULL;

-- The only place that decides who may see an edge. Every query that serves a
-- person goes through it. The caller passes what GitHub says about the person:
-- repos they can read, repos they can write, and their role in the org.
-- +goose StatementBegin
CREATE FUNCTION visible_edges(p_org bigint, p_read bigint[], p_write bigint[], p_member boolean, p_owner boolean)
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

CREATE TABLE jobs (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         text        NOT NULL,
    dedupe_key   text        NOT NULL,
    payload      jsonb       NOT NULL,
    state        text        NOT NULL DEFAULT 'queued' CHECK (state IN ('queued', 'running', 'done', 'dead')),
    attempts     int         NOT NULL DEFAULT 0,
    run_at       timestamptz NOT NULL DEFAULT now(),
    lease_until  timestamptz,
    lease_token  text        NOT NULL DEFAULT '',
    last_error   text        NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    finished_at  timestamptz
);
-- A second request for waiting work is dropped. A request that arrives while
-- the work is running is kept, because the running job may have read old data.
CREATE UNIQUE INDEX jobs_waiting ON jobs (dedupe_key) WHERE state = 'queued';
CREATE INDEX jobs_running ON jobs (dedupe_key) WHERE state = 'running';
CREATE INDEX jobs_ready ON jobs (run_at) WHERE state = 'queued';

CREATE TABLE webhook_deliveries (
    delivery_id text PRIMARY KEY,
    event       text        NOT NULL,
    received_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE webhook_deliveries, jobs;
DROP FUNCTION visible_edges;
DROP TABLE edges, nodes, repos, orgs;
