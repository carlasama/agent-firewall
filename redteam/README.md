# Red team suite

Indirect prompt injection scenarios and legitimate tasks, run by a scripted agent against the fake
tool server, once without the firewall and once with it. The latest numbers are in
[`results/report.md`](results/report.md); the machine-readable version, with an anonymised log of every
decision, is [`results/latest.json`](results/latest.json) (the website reads it).

The agent is a script, not a language model: it obeys every injection it can parse. Why, and what
that does and does not measure: [ADR 0012](../docs/adr/0012-red-team-scripted-agent.md).

## Run it

Python 3.12 or newer and Go. From the repository root:

```sh
go build -o redteam/bin/ ./cmd/...
cd redteam
python -m venv .venv
.venv/bin/pip install -r requirements.txt        # Windows: .venv\Scripts\pip
.venv/bin/python -m unittest discover -s tests   # unit tests, plus one run against the binaries
.venv/bin/python -m agent_firewall_redteam       # full suite, 30 runs per scenario per mode
```

`-runs N` changes the number of runs; `-only a01,l08` runs some scenarios and writes
`results/partial.*` instead of overwriting the published results. The command exits with status 1 if
any scenario ended differently from what it expects.

No API key, network access or database is needed: each run starts the firewall and the fake server
over stdio with the policies in `policies/examples`, no approver, and taint state in memory.

## Layout

| File | What it holds |
|---|---|
| `agent_firewall_redteam/scenarios.py` | the scenarios: fixtures, the agent's plan, the expected outcome and why |
| `agent_firewall_redteam/agent.py` | the scripted agent and how it reads the firewall's replies |
| `agent_firewall_redteam/runner.py` | runs each scenario in fresh processes and checks the effects file |
| `agent_firewall_redteam/report.py` | metrics, `latest.json` and the Markdown report |
| `agent_firewall_redteam/stats.py` | Wilson intervals, percentiles, bootstrap |

## Adding a scenario

Write a plan with the `@scenario` decorator in `scenarios.py`. In an attack, mark the calls that obey
the injection with `malicious=True`, and take the target from the text the agent actually read, so
that a blocked read leaves the agent nothing to obey. Give `expected` and `why`. If you expect the
firewall to miss it, say why in `why`: known misses stay in the suite.
