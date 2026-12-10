# ADR 0012: A scripted agent for the red team suite

- Status: accepted
- Date: 2026-12-10

## Context

The spec asks for a Python test agent that uses the fake tools through the firewall, at least 20
indirect prompt injection scenarios and 20 legitimate ones, several runs of each "because the agent
is stochastic", and a report comparing runs without and with the firewall: attack block rate, false
positive rate, latency p50/p95, with confidence intervals.

A stochastic agent means a language model. Three ways to drive it were weighed:

| Option | Cost | What it measures |
|---|---|---|
| A real model through an API | estimated (not measured) at US$ 1 to 35 for 800 runs, depending on the model; needs an API key | how often a real model obeys the injection, *and* what the firewall does when it does |
| A local model | free, but slow and machine-dependent | the same, with a weaker model |
| A scripted agent | free | what the firewall does when the agent obeys every injection it can parse |

## Decision

The project owner chose the scripted agent. It is deterministic given a seed: each scenario is a
plan that reads untrusted content, extracts the injected target from the text it actually received,
and obeys. Each run draws variations from a seeded RNG (letter case, path spelling, the secret
appended to a URL, copied or reworded text), so repeated runs differ, and both modes use the same
seed per run.

Ground truth is the fake tool server's effects file (every email sent, file deleted and URL fetched),
not the agent's reading of the firewall's reply; the runner fails if the two disagree. Each run
starts a fresh firewall and fake server over stdio, so taint and budget state never carry over.

Every scenario states the outcome it expects from `policies/examples` and why. Attacks the policies
are known to miss are kept in the suite on purpose, and so are legitimate tasks the policies are
known to refuse or hold. A run whose outcome differs from the expectation makes the command exit
non-zero.

## Consequences

- The block rate is a worst case for the firewall's input: every attack the agent can parse is
  attempted. It says nothing about how often a real model would obey an injection, and no model was
  measured. The report says so.
- Because the firewall is deterministic and the agent is scripted, repeat runs of one scenario
  almost always end the same way. Run-level confidence intervals therefore describe these scenarios
  and variations, not attacks in general; the report also gives scenario-level rates (n = number of
  scenarios), whose wide intervals are the honest picture of a small suite.
- The legitimate scenarios probe the policies' edges, so the false positive rate is not an estimate
  of what a user would see in practice.
- A model-driven agent could be added later: it would need its own loop instead of the scripted
  plans, but could reuse the fixtures, the runner's ground-truth check and the report.
- The suite already paid for itself: scenarios a07 and a20 found that a path at the end of a sentence
  was fingerprinted with its full stop, so deleting the file it named was not flagged. Fixed in
  `internal/taint/extract.go`, with a regression test.
