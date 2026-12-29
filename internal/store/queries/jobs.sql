-- All times in this table come from the clock of the database. The clock of a
-- worker can be some seconds off. A job without delay is due since a minute, so
-- it is still ready when the clock of the database is set back a little.

-- name: Enqueue :execrows
INSERT INTO jobs (kind, dedupe_key, payload, run_at)
VALUES (@kind, @dedupe_key, @payload, now() + make_interval(secs => CASE WHEN @delay_seconds::float8 > 0 THEN @delay_seconds::float8 ELSE -60 END))
ON CONFLICT (dedupe_key) WHERE state = 'queued' DO NOTHING;

-- name: ClaimJob :one
-- Takes the oldest ready job, or one whose worker died. Work with the same
-- dedupe key never runs twice at the same time.
UPDATE jobs SET state = 'running', attempts = attempts + 1, lease_until = now() + make_interval(secs => @lease_seconds::int), lease_token = gen_random_uuid()::text
WHERE id = (
    SELECT j.id FROM jobs j
    WHERE (j.state = 'queued' AND j.run_at <= now()
           AND NOT EXISTS (SELECT 1 FROM jobs r WHERE r.dedupe_key = j.dedupe_key AND r.state = 'running'))
       OR (j.state = 'running' AND j.lease_until < now())
    ORDER BY j.run_at, j.id
    FOR UPDATE SKIP LOCKED
    LIMIT 1
)
RETURNING *;

-- name: ExtendLease :execrows
UPDATE jobs SET lease_until = now() + make_interval(secs => @lease_seconds::int) WHERE id = @id AND lease_token = @token AND state = 'running';

-- name: FinishJob :execrows
UPDATE jobs SET state = 'done', finished_at = now(), last_error = '' WHERE id = @id AND lease_token = @token AND state = 'running';

-- name: BuryJob :execrows
UPDATE jobs SET state = 'dead', finished_at = now(), last_error = @error WHERE id = @id AND lease_token = @token AND state = 'running';

-- name: RetryJob :execrows
-- When the same work was queued again in the meantime, that job replaces this one.
UPDATE jobs j SET
    state       = CASE WHEN w.waiting THEN 'done' ELSE 'queued' END,
    finished_at = CASE WHEN w.waiting THEN now() END,
    attempts    = j.attempts - @refund::int,
    run_at      = now() + make_interval(secs => CASE WHEN @delay_seconds::float8 > 0 THEN @delay_seconds::float8 ELSE -60 END),
    last_error  = @error
FROM (SELECT EXISTS (SELECT 1 FROM jobs q WHERE q.state = 'queued' AND q.dedupe_key = @dedupe_key) AS waiting) w
WHERE j.id = @id AND j.lease_token = @token AND j.state = 'running';

-- name: JobCounts :many
SELECT kind, state, count(*) AS n FROM jobs GROUP BY kind, state ORDER BY kind, state;

-- name: DeadJobs :many
SELECT * FROM jobs WHERE state = 'dead' ORDER BY id DESC LIMIT 50;

-- name: PurgeJobs :execrows
DELETE FROM jobs WHERE state = 'done' AND finished_at < @before;

-- name: InsertDelivery :execrows
INSERT INTO webhook_deliveries (delivery_id, event) VALUES ($1, $2) ON CONFLICT DO NOTHING;

-- name: PurgeDeliveries :execrows
DELETE FROM webhook_deliveries WHERE received_at < @before;
