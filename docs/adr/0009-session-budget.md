# ADR 0009: Per-session budget in Redis

- Status: accepted
- Date: 2026-12-09

## Context

A prompt-injected or looping agent can make many calls, each one allowed by policy on its own. The
spec asks for a per-session limit on the number of calls and on estimated cost, kept in Redis, and
for fail closed if Redis fails.

## Decision

- **One Redis hash per session** (`agent-firewall:budget:<first 16 bytes of SHA-256(session) in hex>`)
  with two fields, `calls` and `cost` (in millionths of a US dollar, integers, so there is no float drift).
  Hashing bounds the key size and keeps raw session ids out of Redis.
- **Fixed window** (default 24 h) starting at the session's first counted call: the key's TTL is set
  when it is created. A sliding window would be smoother but costs a sorted set per session. For a
  limit on "this task", a fixed window is enough.
- **Two steps per call:**
  1. **Peek** (`HMGET`) before the policy decision. Usage goes into the Cedar context as
     `context.budget` (`calls`, `max_calls`, `cost_micros`, `max_cost_micros`), so policies can tighten
     rules as a session spends (for example, ask for approval after 50 emails).
  2. **Consume** (one Lua script) **after** the policy allows, and after a human approves when
     that is required. The script checks both limits and increments both counters atomically. With
     concurrent calls the count never goes over the limit (tested with 200 goroutines against a
     limit of 50).
- **Only allowed calls count.** A denied call does not spend budget, so a blocked attack cannot be
  used to exhaust the legitimate user's budget.
- **Costs are estimates** set per tool in the config (`tool_costs_usd`, `default_cost_usd`). The
  firewall does not see real spend; documentation must not present them as measured.
- **Fail closed:** a Redis error on Peek or Consume denies the call. Each operation has a 500 ms
  deadline (`ContextTimeoutEnabled` on the client; without it go-redis ignores context deadlines and
  waits out its own 5 s socket timeouts, which made a call wait 20 s for its deny in a test with
  Redis stopped). Client **retries are off**: Consume is not idempotent, and a retry after a read
  timeout could count one call twice.
- `/healthz` returns 503 while Redis is unreachable.

## Consequences

- **Measured cost** (Linux container, Redis 8.12 in another container on the same Docker network, in-memory
  upstream; `docs/benchmarks/2026-12-10-linux-budget.txt`): a full call through the firewall with
  the example policies goes from p50 0.14 ms / p95 0.26 ms to p50 0.51 ms / p95 0.64 ms with the
  budget on. That is about 0.37 ms for the two round trips. Peek and Consume could be merged into one
  round trip; this was not done, because the policy needs the usage before deciding.
- **Against:** the call is counted when it is allowed, before the tool runs, so a call that then
  fails upstream still spends budget.
- **Against:** see ADR 0008: a client that rotates session ids gets a fresh budget.
- Redis persistence matters: without it, a Redis restart resets every budget. The compose file
  turns on append-only persistence.
