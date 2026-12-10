# ADR 0006: How a tool call becomes a Cedar request

- Status: accepted
- Date: 2026-12-09

## Decision

```
principal  Session::"<session id>"
action     Action::"<tool>"              in Action::"class:<class>" for each class in the YAML
resource   Tool::"<upstream>/<tool>"     in Upstream::"<upstream>"
context    { tool, upstream, args }
```

- **Action = tool.** The classes in `firewall.yaml` (`untrusted_source`, `sensitive`) become action
  groups, so a policy can say `action in Action::"class:sensitive"` without listing names.
- **Resource = a tool on an upstream.** Two servers with a same-named tool can be told apart with
  `resource in Upstream::"..."`.
- **Arguments in `context.args`**, converted from JSON: integer → Long, number with up to 4 decimal
  places → decimal, other numbers → String, array → Set, object → Record, `null` → key left out (use
  `has`). Maximum depth 16 and at most 10,000 values, because the arguments come from the model.

Two firewall rules on top of Cedar:

1. **An evaluation error denies.** `cedar.Authorize` skips a policy that errors. A `forbid` that reads
   `context.args.to` as a string and receives a set would silently stop protecting. The firewall
   denies the call and logs the error.
2. **`@approval("required")` on a forbid** asks for human approval instead of denying, provided every
   forbid that matched carries that annotation. A plain forbid together with an approval forbid is a
   deny. Until an approver exists (phase 3), needing approval means deny.

Annotations read: `@id` (stable name in logs, audit and the block message), `@reason` (reason shown to
the agent) and `@approval`.

## Consequences

- **Against:** since errors deny, a badly written policy (no `has` before reading an optional
  argument) blocks legitimate calls. That is the right side to err on, but it shows up as a false
  positive. `TestExamplePolicies` is the model for testing policies before shipping them.
- **Against:** `@reason` goes to the model, and so to whoever controls the conversation content.
  Write reasons that describe the rule, not internal details.
