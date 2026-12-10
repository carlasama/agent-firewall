# ADR 0001: An MCP proxy, not an SDK inside the agent

- Status: accepted
- Date: 2026-12-09

## Context

There are two places to put an agent's security rules:

1. **Inside the agent process**, as a library that wraps tool calls.
2. **Outside it**, as a separate process that calls have to pass through.

The main threat is indirect prompt injection: content returned by a tool convinces the model to do
something else. In that scenario, the agent's code does whatever the model asks.

## Decision

Agent Firewall is an MCP proxy. The agent connects to it as it would to any MCP server, and the
firewall connects to the real servers. Upstream credentials live with the firewall, not the agent.

## Consequences

- **For:** the rules apply to any agent that speaks MCP, in any language or framework. There is no
  "forgot to wrap this call". The agent cannot switch the firewall off, because it does not load it.
- **For:** one place for policy, audit and metrics.
- **Against:** one extra hop. We measure its cost (see the README) and keep it under the target.
- **Against:** the firewall only sees what goes through MCP. A tool the agent calls directly,
  outside MCP, is not protected. The threat model says so.
- **Against:** the firewall has to keep up with the MCP protocol. We use the official Go SDK for that.
