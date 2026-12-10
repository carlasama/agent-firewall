-- +goose Up
-- Human approval and budget usage per call (phase 3). The append-only
-- triggers from 00001 still apply; ADD COLUMN is DDL, not an UPDATE.
ALTER TABLE decisions
    ADD COLUMN approval_result     TEXT   NOT NULL DEFAULT ''
        CHECK (approval_result IN ('', 'approved', 'denied', 'timed_out', 'failed')),
    ADD COLUMN approval_by         TEXT   NOT NULL DEFAULT '',
    ADD COLUMN approval_wait_us    BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN budget_calls        BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN budget_cost_micros  BIGINT NOT NULL DEFAULT 0;

CREATE INDEX decisions_approval ON decisions (approval_result, created_at DESC) WHERE approval_result <> '';

-- +goose Down
DROP INDEX decisions_approval;
ALTER TABLE decisions
    DROP COLUMN approval_result,
    DROP COLUMN approval_by,
    DROP COLUMN approval_wait_us,
    DROP COLUMN budget_calls,
    DROP COLUMN budget_cost_micros;
