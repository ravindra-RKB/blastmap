-- +goose Up

-- Pull requests that BlastMap opened, and who approved them.
CREATE TABLE fix_pulls (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    org_id      bigint      NOT NULL REFERENCES orgs ON DELETE CASCADE,
    repo_id     bigint      NOT NULL,
    number      integer     NOT NULL,
    base_sha    text        NOT NULL,
    change_hash text        NOT NULL,
    edits       integer     NOT NULL,
    approved_by text        NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (org_id, repo_id, number),
    FOREIGN KEY (org_id, repo_id) REFERENCES repos (org_id, id) ON DELETE CASCADE
);

-- +goose Down
DROP TABLE fix_pulls;
