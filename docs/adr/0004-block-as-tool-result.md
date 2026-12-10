# ADR 0004: A block is a tool result, not a protocol error

- Status: accepted
- Date: 2026-12-09

## Context

When the firewall blocks a call, it can answer in two ways:

1. a JSON-RPC error (protocol error);
2. a normal `CallToolResult` with `isError: true` and the reason as text.

## Decision

Option 2. The text starts with `Blocked by Agent Firewall:` and includes the reason and the
policies that decided.

## Consequences

- **For:** the model sees the reason and can react: tell the user, try another way. Many clients
  treat a protocol error as a server failure and end the turn or the session.
- **For:** the red team suite tells "blocked by the firewall" apart from "failed for another
  reason" by the prefix.
- **Against:** the reason reaches the model, and therefore a possible attacker who controls the
  conversation content. So the reason describes the rule ("email to an external domain"), never
  internal data. Upstream failures, on the other hand, become a generic error with the `call_id`;
  the details only go to the log.
