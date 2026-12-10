# ADR 0010: Human approval (CLI and Slack)

- Status: accepted
- Date: 2026-12-09

## Context

Policies can mark a forbid with `@approval("required")`: the call is neither allowed nor denied
outright, and a human decides. The spec asks for approval by CLI and by Slack with interactive buttons,
and for a timeout that denies.

## Decision

### Broker

An in-memory **broker** implements the pipeline's `Approver`. For each request it registers a
pending entry, tells the notifiers (Slack, if configured), and waits for whichever comes first:

- a human decision (CLI or Slack);
- the timeout (`approval.timeout`, default 2 min, at most 1 h), which **denies**.

The race between a click and the timeout is settled by whoever removes the entry from the pending
map: a human who gets "resolved" back always has their decision applied, never a timeout (tested with
300 iterations at the boundary). Afterwards every notifier is told the outcome, so the Slack message
loses its buttons whichever channel decided.

The decision latency recorded for a call excludes the wait for the human, which is recorded
separately (`approval_wait_us` in the audit trail, `agent_firewall_approval_wait_seconds`).

Requests live in memory: **pending approvals are lost if the firewall restarts**. Each such call is then
denied, because its agent connection breaks with the restart.

### CLI: control API

`agent-firewall approvals | approve <id> | deny <id>` talk to a small HTTP API on
`approval.control.addr` (default `127.0.0.1:9091`):

- `GET /v1/approvals` and `POST /v1/approvals/{id}` with `{"decision": "approve"|"deny", "by": …}`.
- A **bearer token** (at least 32 characters, from an environment variable) is required even on
  localhost. Without it, any process or any SSRF that can reach localhost could approve calls. An
  agent with a `fetch_url` tool is exactly that kind of SSRF vector.
- The decider's name is recorded as `cli:<name>`. It is self-declared: the token grants approval
  rights, and the name is only a label.

### Slack: Web API with a bot token, not an incoming webhook

The spec says "Slack (webhook + interactive buttons)". The implementation **deviates**: messages are
sent with `chat.postMessage` using a bot token, not an incoming webhook.

- Slack's documentation for interactive messages is written around the Web API. Whether button clicks on a
  message posted through an incoming webhook reach the app's interactivity URL was **not verified**.
- `chat.postMessage` returns the message's `ts`, which `chat.update` needs to replace the buttons
  with the outcome. A webhook returns no `ts`.
- Both still need a Slack app, because buttons need an interactivity request URL and a signing
  secret either way.

Clicks arrive at `POST /slack/interactions` on the control server:

- The **signature** is verified (`v0=HMAC-SHA256(signing_secret, "v0:" + timestamp + ":" + body)`,
  compared in constant time), and timestamps more than 5 minutes off are rejected (replay).
- Only Slack user ids in `approval.slack.approvers` can decide. A click from anyone else is ignored
  and they get an ephemeral reply. Channel membership is not enough, because channels grow.
- The decider is recorded as `slack:<user id>`.
- The ephemeral reply goes only to a `response_url` under `https://hooks.slack.com/`.

For Slack to reach the endpoint, the control server has to be reachable from the internet (directly or
through a tunnel). The bearer token still protects the approval API on the same port. Only the Slack route
is protected by the signature instead.

**Tested only against a fake Slack API** (signed requests built in the tests). It has not been run
against a real Slack workspace.

### What the human sees

The request shows the session, tool, policies, reason and arguments. All of that can be controlled by the
attacker, so before display:

- control characters (ANSI escapes, `\r`) and Unicode bidi overrides are replaced, so a terminal
  cannot be repainted and a file name cannot be visually reversed;
- arguments are pretty-printed and truncated;
- in Slack, attacker text goes only into `plain_text` objects, which Slack does not parse for
  mentions, links or formatting. The notification text carries only the call id;
- in the CLI, argument lines are indented behind a `│` gutter, so they cannot pass for the tool's own output.

## Consequences

- **For:** approval works with no external service (CLI), and a timeout or a missing channel denies.
- **Against:** a human approving under time pressure is a weak control in itself. The arguments are
  shown in full precisely so the decision is informed, but this ADR cannot make people read them.
- **Against:** pending requests do not survive a restart and are not shared between replicas. Running
  more than one firewall instance would need the broker state in Redis.
