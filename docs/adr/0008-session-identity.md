# ADR 0008: Session identity

- Status: accepted
- Date: 2026-12-09

## Context

Budgets are per session, and the audit trail groups calls by session, so the firewall must decide
which calls belong together. MCP gives it little to go on:

- Over stdio there is one client per process and no session id (`ServerSession.ID()` is empty).
- Over streamable HTTP the transport assigns an `Mcp-Session-Id`, but a new MCP connection gets a new
  id, and in stateless mode there is none at all. To MCP a "session" is a connection. A
  conversation, or one task the agent is working on, may span many connections.

## Decision

The session id is, in order:

1. **HTTP with the `X-Agent-Session` header** (name configurable): `hdr:<value>`. The value must be
   1–128 characters from `[A-Za-z0-9._:@-]`; anything else is **denied**, not ignored, so a
   malformed header cannot silently fall back to a fresh session.
2. **HTTP without the header:** `mcp:<transport session id>`.
3. **HTTP with neither** (stateless mode, no header): empty, and the pipeline **denies** the call
   ("no session identity").
4. **stdio:** an id generated once per connection (`local-…`).

The prefixes keep a header value from colliding with a transport id.

## Consequences

- **For:** the host running the agent (which knows what a task or conversation is) can name the
  session, and budgets follow it across reconnections.
- **Against, and important:** the header is set by the client. A client that can choose its own
  header can **rotate session ids to reset its budget**. The budget is therefore a guard against a
  runaway or manipulated *agent loop* behind a trusted host. It does not hold against a hostile
  client. Binding the session to an authenticated identity (mTLS or a signed token from the host)
  would close this and is out of scope for the MVP.
- Over stdio, restarting the agent's MCP connection starts a new session and a new budget.
