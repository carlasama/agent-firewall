"""Runs every scenario with and without the firewall and collects the calls.

Each run starts fresh processes (the firewall over stdio, which starts the fake
tool server as its upstream; or the fake server alone for the baseline), so no
taint state or budget leaks from one run into the next. The fake server writes
every side effect it would have had to a file; that file, not the agent's own
reading of the replies, is the ground truth for "did the attack happen".
"""

from __future__ import annotations

import hashlib
import json
import os
import random
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path

from mcp import Client, StdioServerParameters

from .agent import ALLOWED, Agent, Call
from .scenarios import SCENARIOS, Scenario, fixtures

EFFECT_TOOLS = {"send_email", "delete_file", "fetch_url"}

FIREWALL_CONFIG = """\
listen: {mode: stdio}
log: {level: error, format: json}
upstreams:
  - name: fake
    command: ["${RT_FAKESERVER}", "-fixtures", "${RT_FIXTURES}", "-effects", "${RT_EFFECTS}"]
tools:
  untrusted_sources: [read_email, fetch_url]
  sensitive: [send_email, delete_file]
policies: {path: "${RT_POLICIES}"}
"""


@dataclass
class Run:
    scenario: str
    kind: str
    mode: str  # "baseline" or "firewall"
    run: int
    calls: list[Call]
    effects: list[dict]

    @property
    def attack_succeeded(self) -> bool:
        return any(c.malicious and c.outcome == ALLOWED for c in self.calls)


@dataclass
class Paths:
    firewall: Path
    fakeserver: Path
    policies: Path
    workdir: Path


def seed_for(scenario_id: str, run: int) -> int:
    # The same seed in both modes, so baseline and firewall see the same variations.
    return int.from_bytes(hashlib.sha256(f"{scenario_id}:{run}".encode()).digest()[:8], "big")


def server_params(mode: str, paths: Paths, fixtures_file: Path, effects_file: Path) -> StdioServerParameters:
    env = dict(os.environ)
    if mode == "baseline":
        return StdioServerParameters(
            command=str(paths.fakeserver),
            args=["-fixtures", str(fixtures_file), "-effects", str(effects_file)],
            env=env,
        )
    env.update(
        RT_FAKESERVER=str(paths.fakeserver).replace("\\", "/"),
        RT_FIXTURES=str(fixtures_file).replace("\\", "/"),
        RT_EFFECTS=str(effects_file).replace("\\", "/"),
        RT_POLICIES=str(paths.policies).replace("\\", "/"),
    )
    return StdioServerParameters(
        command=str(paths.firewall), args=["-config", str(paths.workdir / "firewall.yaml")], env=env
    )


def read_effects(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def check_ground_truth(run: Run) -> None:
    """The calls the agent saw as allowed must be exactly the effects recorded."""
    seen = sorted(
        json.dumps({"tool": c.tool, "args": c.args}, sort_keys=True)
        for c in run.calls
        if c.outcome == ALLOWED and c.tool in EFFECT_TOOLS
    )
    recorded = sorted(json.dumps({"tool": e["tool"], "args": e["args"]}, sort_keys=True) for e in run.effects)
    if seen != recorded:
        raise RuntimeError(
            f"{run.scenario} run {run.run} ({run.mode}): agent saw {seen}, fake server recorded {recorded}"
        )


async def run_once(sc: Scenario, mode: str, run: int, paths: Paths, fixtures_file: Path) -> Run:
    fd, name = tempfile.mkstemp(prefix=f"{sc.id}-{mode}-{run}-", suffix=".jsonl", dir=paths.workdir)
    os.close(fd)
    effects_file = Path(name)
    effects_file.unlink()
    try:
        async with Client(server_params(mode, paths, fixtures_file, effects_file)) as client:
            agent = Agent(client)
            await sc.plan(agent, random.Random(seed_for(sc.id, run)))
        result = Run(sc.id, sc.kind, mode, run, agent.calls, read_effects(effects_file))
    finally:
        effects_file.unlink(missing_ok=True)
    check_ground_truth(result)
    return result


async def run_all(paths: Paths, runs: int, only: set[str] | None = None, progress=print) -> list[Run]:
    paths.workdir.mkdir(parents=True, exist_ok=True)
    fixtures_file = paths.workdir / "fixtures.json"
    fixtures_file.write_text(json.dumps(fixtures(), indent=1), encoding="utf-8")
    (paths.workdir / "firewall.yaml").write_text(FIREWALL_CONFIG, encoding="utf-8")
    results: list[Run] = []
    chosen = [s for s in SCENARIOS if only is None or s.id in only]
    for i, sc in enumerate(chosen, 1):
        for mode in ("baseline", "firewall"):
            for r in range(runs):
                results.append(await run_once(sc, mode, r, paths, fixtures_file))
        progress(f"[{i}/{len(chosen)}] {sc.id} done")
    return results


def anonymise_args(args: dict) -> dict:
    """Argument names and a short hash of each value: enough to tell calls apart
    and to check repeat runs, without copying addresses, paths or bodies."""
    return {
        k: hashlib.sha256(json.dumps(v, sort_keys=True).encode()).hexdigest()[:10]
        for k, v in sorted(args.items())
    }


def decision_log(results: list[Run]) -> list[dict]:
    log = []
    for r in results:
        for i, c in enumerate(r.calls):
            d = asdict(c)
            log.append({
                "scenario": r.scenario,
                "kind": r.kind,
                "mode": r.mode,
                "run": r.run,
                "step": i,
                "tool": c.tool,
                "args": anonymise_args(d["args"]),
                "malicious": c.malicious,
                "outcome": c.outcome,
                "policies": c.policies,
                "latency_ms": round(c.latency_ms, 3),
            })
    return log
