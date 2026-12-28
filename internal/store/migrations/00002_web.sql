-- +goose Up

-- The content of .blastmap.yml, if the repo has a valid one.
ALTER TABLE repos ADD COLUMN ignore_file text NOT NULL DEFAULT '';

-- The cookie holds a random id. Only its hash is stored, so a copy of the
-- database cannot be used to sign in. Tokens are sealed with AES-256-GCM.
CREATE TABLE sessions (
    id_hash          bytea PRIMARY KEY,
    github_id        bigint      NOT NULL,
    login            text        NOT NULL,
    access_token     bytea       NOT NULL,
    refresh_token    bytea,
    token_expires_at timestamptz,
    created_at       timestamptz NOT NULL DEFAULT now(),
    expires_at       timestamptz NOT NULL
);

-- Findings that people accepted in the web UI, for a limited time.
CREATE TABLE ignores (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id     bigint      NOT NULL REFERENCES orgs ON DELETE CASCADE,
    repo_id    bigint      NOT NULL,
    finding_id text        NOT NULL,
    reason     text        NOT NULL CHECK (length(reason) BETWEEN 5 AND 500),
    expires    date        NOT NULL,
    created_by text        NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, repo_id, finding_id),
    FOREIGN KEY (org_id, repo_id) REFERENCES repos (org_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE ignores, sessions;
ALTER TABLE repos DROP COLUMN ignore_file;
