-- +goose Up
-- Taint tracking (phase 4): which arguments carried content from untrusted
-- tool output, and whether an output was withheld because it could not be
-- recorded.
ALTER TABLE decisions
    ADD COLUMN taint    JSONB,
    ADD COLUMN withheld BOOLEAN NOT NULL DEFAULT false;

CREATE INDEX decisions_tainted ON decisions (created_at DESC) WHERE taint ? 'fields';

-- +goose Down
DROP INDEX decisions_tainted;
ALTER TABLE decisions DROP COLUMN taint, DROP COLUMN withheld;
