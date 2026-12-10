# ADR 0007: Asynchronous audit, with counted loss

- Status: accepted
- Date: 2026-12-09

## Context

Writing to Postgres before answering guarantees no call goes unrecorded, but puts a database round
trip (≈ 1 ms on a local network, much more under load) on the path of every call, and makes the
agent unavailable whenever the database is slow.

## Decision

The audit record is written **after** the call, in the background and in batches (up to 256 records
or 200 ms, via `COPY`).

- The buffer has a fixed size (default 4096). When full, the record is dropped; it never blocks the call.
- If a batch fails, its records are retried one by one, so one bad record does not take the others
  down with it.
- Everything the attacker influences is sanitised before writing (`\u0000`, invalid UTF-8, invalid
  JSON; arguments over 64 KiB become size + SHA-256). Without this, an argument Postgres rejects would
  be a way to act without leaving a trace.
- Every loss is counted (`agent_firewall_audit_dropped_records`) and logged.
- The per-call log line (stderr) remains as a secondary trail.
- The table is append-only: triggers reject `UPDATE`, `DELETE` and `TRUNCATE`.

## Consequences

- **For:** auditing adds neither decision latency nor an availability dependency for the agent.
- **Against:** if the database is down long enough to fill the buffer, calls happen without a
  Postgres record. This is visible (metric, log, `/healthz` returns 503) but not prevented. Anyone
  who needs a strict guarantee can alert on the metric or, as a future change, use a "mandatory
  audit" mode that denies calls when the buffer is full.
- **Against:** a process killed with `kill -9` loses what was in the buffer (up to 200 ms of records).
