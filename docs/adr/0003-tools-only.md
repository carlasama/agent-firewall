# ADR 0003: The proxy only exposes tools

- Status: accepted
- Date: 2026-12-09

## Context

MCP has several capabilities besides tools: resources, prompts, completions, sampling, elicitation.
A fully transparent proxy would forward all of them.

## Decision

In the MVP, the firewall re-exposes **tools only**. It does not advertise the other capabilities to
the agent, so there is no path around the decision pipeline.

The tool list is read at start-up. If two upstreams expose tools with the same name, start-up fails;
the per-upstream `prefix` option resolves the clash. Silently letting one tool win over the other
would send calls to the wrong server.

## Consequences

- **For:** a small, auditable surface. Everything the agent can do goes through a single handler.
- **Against:** a client that relies on an upstream's resources or prompts does not work through the
  firewall.
- **Against:** if an upstream changes its tool list at runtime (`notifications/tools/list_changed`),
  the firewall does not follow until restarted.
- An upstream tool with an invalid (non-object) input schema stops start-up with a clear error
  instead of crashing the process.
