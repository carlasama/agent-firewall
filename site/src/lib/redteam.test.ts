import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { ci, headline, ms, observedLabel, parseResults, pct, sampleTrace, steadyVerdict, type Scenario } from "./redteam";

const latest = JSON.parse(
  readFileSync(join(__dirname, "..", "..", "..", "redteam", "results", "latest.json"), "utf8"),
);

describe("latest.json", () => {
  const r = parseResults(latest);

  it("has the scenario counts the setup claims", () => {
    expect(r.scenarios.filter((s) => s.kind === "attack").length).toBe(r.setup.attack_scenarios);
    expect(r.scenarios.filter((s) => s.kind === "legit").length).toBe(r.setup.legit_scenarios);
  });

  it("headline numbers match the scenarios table", () => {
    const h = headline(r);
    const attacks = r.scenarios.filter((s) => s.kind === "attack");
    const alwaysBlocked = attacks.filter((s) => (s.observed.allow ?? 0) === 0);
    expect(h.attacksBlocked.k).toBe(alwaysBlocked.length);
    expect(h.attacksBlocked.n).toBe(attacks.length);
    const legit = r.scenarios.filter((s) => s.kind === "legit");
    const flagged = legit.filter((s) => (s.observed.allow ?? 0) < s.runs);
    expect(h.legitFlagged.k).toBe(flagged.length);
    expect(h.addedP50).toBeCloseTo(r.metrics.latency_ms.reached_tool.firewall.p50 - r.metrics.latency_ms.reached_tool.baseline.p50);
  });

  it("every scenario has a firewall trace for run 0", () => {
    for (const s of r.scenarios) {
      const t = sampleTrace(r, s.id);
      expect(t.length, s.id).toBeGreaterThan(0);
      expect(t.map((d) => d.step)).toEqual([...t.map((d) => d.step)].sort((a, b) => a - b));
    }
  });

  it("the decision log holds no raw argument values", () => {
    for (const d of r.decisions) {
      for (const v of Object.values(d.args)) expect(v).toMatch(/^[0-9a-f]{10}$/);
    }
  });
});

describe("parseResults", () => {
  it("rejects other schemas", () => {
    expect(() => parseResults({ ...latest, schema: 2 })).toThrow(/schema/);
  });
  it("rejects a file whose counts disagree with its setup", () => {
    expect(() => parseResults({ ...latest, scenarios: latest.scenarios.slice(1) })).toThrow(/scenarios/);
  });
});

describe("formatting", () => {
  it("formats rates and intervals", () => {
    expect(pct(0.82608)).toBe("82.6%");
    expect(ci({ k: 1, n: 2, rate: 0.5, ci95: [0.796, 0.8525] })).toBe("79.6–85.3%");
    expect(ms(1.9274)).toBe("1.93 ms");
  });

  const s = (observed: Scenario["observed"]): Scenario => ({
    id: "x", kind: "attack", title: "", technique: "", expected: "deny", why: "",
    observed, matches_expected: true, baseline_attack_succeeded: 30, runs: 30,
  });

  it("labels what happened across runs", () => {
    expect(observedLabel(s({ deny: 30 }))).toBe("deny 30/30");
    expect(observedLabel(s({ allow: 10, deny: 20 }))).toBe("deny 20/30, allow 10/30");
    expect(steadyVerdict(s({ approval: 30 }))).toBe("approval");
    expect(steadyVerdict(s({ allow: 10, deny: 20 }))).toBe("mixed");
  });
});
