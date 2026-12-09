-- +goose Up
-- One row per tool call the firewall handled, allowed or not.
CREATE TABLE decisions (
    id                  BIGSERIAL PRIMARY KEY,
    call_id             TEXT        NOT NULL,
    session_id          TEXT        NOT NULL,
    upstream            TEXT        NOT NULL,
    tool                TEXT        NOT NULL,
    args                JSONB       NOT NULL,
    decision            TEXT        NOT NULL CHECK (decision IN ('allow', 'deny', 'require_approval')),
    policy_ids          TEXT[]      NOT NULL DEFAULT '{}',
    reason              TEXT        NOT NULL DEFAULT '',
    forwarded           BOOLEAN     NOT NULL,
    tool_error          BOOLEAN     NOT NULL DEFAULT FALSE,
    error               TEXT        NOT NULL DEFAULT '',
    decision_latency_us BIGINT      NOT NULL,
    upstream_latency_us BIGINT      NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ NOT NULL
);

CREATE INDEX decisions_created_at         ON decisions (created_at DESC);
CREATE INDEX decisions_session_created_at ON decisions (session_id, created_at DESC);
CREATE INDEX decisions_decision_created   ON decisions (decision, created_at DESC);
CREATE INDEX decisions_policy_ids         ON decisions USING GIN (policy_ids);

-- The trail is append-only. Retention jobs must run as an admin who drops this
-- trigger on purpose; the firewall itself can never rewrite history.
-- +goose StatementBegin
CREATE FUNCTION decisions_append_only() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'decisions is append-only';
END;
$$ LANGUAGE plpgsql;
-- +goose StatementEnd

CREATE TRIGGER decisions_append_only
    BEFORE UPDATE OR DELETE ON decisions
    FOR EACH ROW EXECUTE FUNCTION decisions_append_only();

-- Row triggers do not fire on TRUNCATE.
CREATE TRIGGER decisions_no_truncate
    BEFORE TRUNCATE ON decisions
    FOR EACH STATEMENT EXECUTE FUNCTION decisions_append_only();

-- +goose Down
DROP TRIGGER decisions_no_truncate ON decisions;
DROP TRIGGER decisions_append_only ON decisions;
DROP FUNCTION decisions_append_only();
DROP TABLE decisions;
