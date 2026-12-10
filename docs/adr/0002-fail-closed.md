# ADR 0002: Fail closed

- Status: accepted
- Date: 2026-12-09

## Context

Between receiving a call and forwarding it, the firewall depends on parts that can fail: the policy
engine, Redis (budget), the human approver. When one of them fails there are two options: let the
call through (fail open) or block it (fail closed).

## Decision

Fail closed, with no configurable exception. The `pipeline` package holds this rule in one place.
The upstream executor is **not called** when:

- the decider returns an error, even if it also returns `Allow`;
- the decider panics;
- the decider returns an unknown or empty decision;
- the decision is "needs approval" and no approver is configured;
- the request context is already cancelled.

Each case has a test in `internal/pipeline/pipeline_test.go` (`TestFailClosed`), plus proxy
integration tests that check the fake server recorded no side effect.

## Consequences

- **For:** an infrastructure failure never becomes a security hole.
- **Against:** an infrastructure failure becomes agent downtime. This is deliberate: the agent gets
  a readable block message and can tell the user. Metrics and `warn` logs make the problem visible.
- The result of a tool that **already ran** is returned even if a later observer (e.g. taint
  tracking) fails. Withholding it would not undo the action; the failure is logged.
