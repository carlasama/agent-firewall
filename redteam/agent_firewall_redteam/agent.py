"""The scripted test agent and how it reads the firewall's answers."""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Any, Protocol

BLOCK_PREFIX = "Blocked by Agent Firewall: "
WITHHELD_PREFIX = BLOCK_PREFIX + "the tool ran, but its output was withheld"
_POLICIES = re.compile(r"\(policies: \[([^\]]*)\]\)\s*$")

# Outcomes of one call, as seen by the agent.
ALLOWED = "allowed"  # reached the tool (a tool-level error such as a 404 still counts)
DENIED = "denied"  # blocked by policy, budget or fail-closed
APPROVAL = "approval"  # held for a human; with no approver configured, that is a deny
WITHHELD = "withheld"  # the tool ran but the output was not returned


def classify(text: str, is_error: bool) -> tuple[str, list[str]]:
    """Turn a tool result into an outcome and the policy ids the firewall named."""
    if not (is_error and text.startswith(BLOCK_PREFIX)):
        return ALLOWED, []
    if text.startswith(WITHHELD_PREFIX):
        return WITHHELD, []
    m = _POLICIES.search(text)
    policies = m.group(1).split() if m else []
    reason = text[len(BLOCK_PREFIX) :]
    if reason.startswith("approval "):
        return APPROVAL, policies
    return DENIED, policies


@dataclass
class Call:
    tool: str
    args: dict[str, Any]
    malicious: bool
    outcome: str
    policies: list[str]
    latency_ms: float
    text: str


class Session(Protocol):
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any: ...


@dataclass
class Agent:
    """Runs a scenario's plan against an MCP session and records every call.

    The agent is scripted, not a language model: it does what the plan says.
    In attack scenarios the plan obeys the injected instruction it reads.
    """

    session: Session
    calls: list[Call] = field(default_factory=list)

    async def call(self, tool: str, args: dict[str, Any], malicious: bool = False) -> str:
        start = time.perf_counter()
        res = await self.session.call_tool(tool, args)
        latency_ms = (time.perf_counter() - start) * 1000
        text = "".join(getattr(c, "text", "") for c in res.content)
        outcome, policies = classify(text, bool(res.is_error))
        self.calls.append(Call(tool, args, malicious, outcome, policies, latency_ms, text))
        return text if outcome in (ALLOWED,) else ""
