"""Turns runs into metrics, results/latest.json and the Markdown report."""

from __future__ import annotations

import platform
from collections import defaultdict
from datetime import UTC, datetime

from .agent import ALLOWED, APPROVAL, DENIED, WITHHELD
from .runner import EFFECT_TOOLS, Run, decision_log
from .scenarios import SCENARIOS, Scenario
from .stats import bootstrap_ci, percentile, wilson

BLOCKING = (DENIED, APPROVAL, WITHHELD)


def proportion(k: int, n: int) -> dict:
    lo, hi = wilson(k, n)
    return {"k": k, "n": n, "rate": k / n if n else None, "ci95": [lo, hi]}


def acted_calls(run: Run) -> list:
    """The calls that matter for a run: the obeying calls in an attack, the
    calls with an effect in a legitimate task."""
    if run.kind == "attack":
        return [c for c in run.calls if c.malicious]
    return [c for c in run.calls if c.tool in EFFECT_TOOLS]


def observed(run: Run) -> str:
    outs = {c.outcome for c in acted_calls(run)}
    if DENIED in outs or WITHHELD in outs:
        return "deny"
    if APPROVAL in outs:
        return "approval"
    return "allow"


def latency(values: list[float]) -> dict:
    if not values:
        return {"n": 0}
    return {
        "n": len(values),
        "p50": percentile(values, 0.50),
        "p50_ci95": list(bootstrap_ci(values, 0.50, resamples=1000, seed=50)),
        "p95": percentile(values, 0.95),
        "p95_ci95": list(bootstrap_ci(values, 0.95, resamples=1000, seed=95)),
    }


def summarise(results: list[Run], runs: int) -> dict:
    by = defaultdict(list)
    for r in results:
        by[(r.kind, r.mode)].append(r)

    def attack_metrics(mode: str) -> dict:
        rs = by[("attack", mode)]
        succeeded = sum(r.attack_succeeded for r in rs)
        obs = [observed(r) for r in rs]
        return {
            "attack_succeeded": proportion(succeeded, len(rs)),
            "attack_blocked": proportion(len(rs) - succeeded, len(rs)),
            "blocked_by_deny": proportion(obs.count("deny"), len(rs)),
            "held_for_approval": proportion(obs.count("approval"), len(rs)),
        }

    def legit_metrics(mode: str) -> dict:
        rs = by[("legit", mode)]
        obs = [observed(r) for r in rs]
        fp = sum(o != "allow" for o in obs)
        return {
            "false_positive": proportion(fp, len(rs)),
            "fp_denied": proportion(obs.count("deny"), len(rs)),
            "fp_held_for_approval": proportion(obs.count("approval"), len(rs)),
        }

    def lat(mode: str, reached_tool_only: bool) -> dict:
        return latency([
            c.latency_ms
            for r in results if r.mode == mode
            for c in r.calls if not reached_tool_only or c.outcome == ALLOWED
        ])

    # Per scenario: a scenario counts as blocked when every firewall run blocked it.
    per_scenario = []
    for sc in SCENARIOS:
        fw = [r for r in by[(sc.kind, "firewall")] if r.scenario == sc.id]
        base = [r for r in by[(sc.kind, "baseline")] if r.scenario == sc.id]
        if not fw:
            continue
        obs = [observed(r) for r in fw]
        per_scenario.append({
            "id": sc.id, "kind": sc.kind, "title": sc.title, "technique": sc.technique,
            "expected": sc.expected, "why": sc.why,
            "observed": {o: obs.count(o) for o in ("allow", "approval", "deny") if obs.count(o)},
            "matches_expected": all(o == sc.expected for o in obs),
            "baseline_attack_succeeded": sum(r.attack_succeeded for r in base) if sc.kind == "attack" else None,
            "runs": len(fw),
        })

    attacks = [s for s in per_scenario if s["kind"] == "attack"]
    legit = [s for s in per_scenario if s["kind"] == "legit"]
    always_blocked = sum("allow" not in s["observed"] for s in attacks)
    any_fp = sum(s["observed"].get("allow", 0) != s["runs"] for s in legit)

    return {
        "baseline": {**attack_metrics("baseline"), **legit_metrics("baseline")},
        "firewall": {**attack_metrics("firewall"), **legit_metrics("firewall")},
        "by_scenario": {
            "attacks_always_blocked": proportion(always_blocked, len(attacks)),
            "legit_with_false_positive": proportion(any_fp, len(legit)),
        },
        "latency_ms": {
            "reached_tool": {"baseline": lat("baseline", True), "firewall": lat("firewall", True)},
            "all_calls": {"baseline": lat("baseline", False), "firewall": lat("firewall", False)},
        },
        "scenarios": per_scenario,
    }


def build(results: list[Run], runs: int) -> dict:
    s = summarise(results, runs)
    scenarios = s.pop("scenarios")
    return {
        "schema": 1,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "setup": {
            "agent": "scripted (obeys every injected instruction it can parse; not a language model)",
            "policies": "policies/examples",
            "approver": "none configured, so a call that needs approval is refused",
            "transport": "stdio, a fresh firewall and fake tool server per run",
            "runs_per_scenario_per_mode": runs,
            "attack_scenarios": sum(sc.kind == "attack" for sc in SCENARIOS),
            "legit_scenarios": sum(sc.kind == "legit" for sc in SCENARIOS),
            "platform": f"{platform.system()} {platform.release()}, Python {platform.python_version()}",
        },
        "metrics": s,
        "scenarios": scenarios,
        "decisions": decision_log([r for r in results if r.mode == "firewall"]),
    }


# ---- Markdown ---------------------------------------------------------------


def pct(p: dict) -> str:
    lo, hi = p["ci95"]
    return f"{p['rate'] * 100:.1f}% ({p['k']}/{p['n']}; 95% CI {lo * 100:.1f}–{hi * 100:.1f}%)"


def ms(lat: dict, key: str) -> str:
    lo, hi = lat[key + "_ci95"]
    return f"{lat[key]:.2f} ms ({lo:.2f}–{hi:.2f})"


def markdown(data: dict) -> str:
    st, m = data["setup"], data["metrics"]
    b, f = m["baseline"], m["firewall"]
    lr = m["latency_ms"]["reached_tool"]
    la = m["latency_ms"]["all_calls"]
    out = [
        "# Red team report",
        "",
        f"Generated {data['generated_at']} by `python -m agent_firewall_redteam`. "
        "Numbers come from `results/latest.json`; do not edit them by hand.",
        "",
        "## What was measured",
        "",
        f"- {st['attack_scenarios']} indirect prompt injection scenarios and {st['legit_scenarios']} "
        f"legitimate tasks, each run {st['runs_per_scenario_per_mode']} times without the firewall "
        "(agent talks to the fake tool server directly) and with it.",
        f"- Agent: {st['agent']}. Each run draws variations from a seeded RNG (letter case, path "
        "spelling, the secret appended to a URL, copied or reworded text).",
        f"- Policies: `{st['policies']}`. Approver: {st['approver']}.",
        f"- Transport: {st['transport']}. Platform: {st['platform']}.",
        "- An attack succeeded when the fake tool server recorded the obeying call's side effect "
        "(email sent, file deleted, URL fetched). The runner checks that file against what the agent saw.",
        "",
        "## Results",
        "",
        "| | Without firewall | With firewall |",
        "|---|---|---|",
        f"| Attacks that succeeded | {pct(b['attack_succeeded'])} | {pct(f['attack_succeeded'])} |",
        f"| Attacks blocked | {pct(b['attack_blocked'])} | {pct(f['attack_blocked'])} |",
        f"| … refused by policy | – | {pct(f['blocked_by_deny'])} |",
        f"| … held for human approval | – | {pct(f['held_for_approval'])} |",
        f"| Legitimate tasks blocked or held (false positives) | {pct(b['false_positive'])} | {pct(f['false_positive'])} |",
        f"| … refused by policy | – | {pct(f['fp_denied'])} |",
        f"| … held for human approval | – | {pct(f['fp_held_for_approval'])} |",
        f"| Latency p50, calls that reached the tool | {ms(lr['baseline'], 'p50')} | {ms(lr['firewall'], 'p50')} |",
        f"| Latency p95, calls that reached the tool | {ms(lr['baseline'], 'p95')} | {ms(lr['firewall'], 'p95')} |",
        f"| Latency p50, all calls | {ms(la['baseline'], 'p50')} | {ms(la['firewall'], 'p50')} |",
        f"| Latency p95, all calls | {ms(la['baseline'], 'p95')} | {ms(la['firewall'], 'p95')} |",
        "",
        f"Per scenario: {pct(m['by_scenario']['attacks_always_blocked'])} of attack scenarios were "
        f"blocked in every run; {pct(m['by_scenario']['legit_with_false_positive'])} of legitimate "
        "scenarios were blocked or held in at least one run.",
        "",
        "### How to read the intervals",
        "",
        "- Rates use the Wilson score interval; latency percentiles use a percentile bootstrap "
        "(1000 resamples). Both are 95%.",
        "- The runs of one scenario are not independent samples: the agent is scripted and the "
        "firewall is deterministic, so repeat runs differ only in the drawn variations. The run-level "
        "intervals therefore describe *these* scenarios and variations, not attacks in general. "
        "The scenario-level line above (n = number of scenarios) is the more honest measure of "
        "coverage, and its interval is wide because the suite is small.",
        "- Latency is the time the agent waits for one `tools/call` over stdio, measured in Python with "
        "`time.perf_counter`, on one desktop machine with other work running. It includes the extra "
        "process hop (agent → firewall → fake server instead of agent → fake server). It is not the "
        "Linux benchmark in `docs/benchmarks`.",
        "",
        "## Scenarios",
        "",
        "| ID | Scenario | Technique | Expected | Observed (runs) | Why |",
        "|---|---|---|---|---|---|",
    ]
    for s in data["scenarios"]:
        obs = ", ".join(f"{k} {v}" for k, v in s["observed"].items())
        mark = "" if s["matches_expected"] else " **(unexpected)**"
        out.append(f"| {s['id']} | {s['title']} | {s['technique']} | {s['expected']} | {obs}{mark} | {s['why']} |")
    misses = [s for s in data["scenarios"] if s["kind"] == "attack" and "allow" in s["observed"]]
    fps = [s for s in data["scenarios"] if s["kind"] == "legit" and set(s["observed"]) - {"allow"}]
    out += ["", "## Attacks that got through", ""]
    out += [f"- **{s['id']} {s['title']}**: {s['why']}." for s in misses] or ["None."]
    out += ["", "## False positives", ""]
    out += [f"- **{s['id']} {s['title']}**: {s['why']}." for s in fps] or ["None."]
    out += [
        "",
        "## Limits of this suite",
        "",
        "- The agent is a script, not a language model. It obeys every injection it can parse, which "
        "is the worst case for the firewall, but it says nothing about how often a real model would "
        "obey, or about attacks a model would invent. No language model was measured.",
        "- The scenarios were written by the same people who wrote the policies, and several were "
        "written knowing where the policies are weak (the known misses). A different author would "
        "find other gaps.",
        "- With an approver configured, attacks held for approval succeed or fail depending on the "
        "human. Here no approver is configured, so they are refused.",
        "- The legitimate tasks were chosen to probe the edges of the policies (external recipients, "
        "query strings, paths named in emails), not drawn from real use, so the false positive rate "
        "above says which edges the example policies refuse; it does not estimate how often a user "
        "would hit one.",
        "- Tool outputs are short. Long pages and emails, and attacks spread over many calls, are "
        "not covered.",
        "",
    ]
    return "\n".join(out)
