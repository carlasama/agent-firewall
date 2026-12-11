// Reads redteam/results/latest.json (schema 1, written by
// redteam/agent_firewall_redteam/report.py) for the site. It only reshapes
// and formats; every number shown comes from the file.

export interface Proportion {
  k: number;
  n: number;
  rate: number;
  ci95: [number, number];
}

export interface LatencyStats {
  n: number;
  p50: number;
  p50_ci95: [number, number];
  p95: number;
  p95_ci95: [number, number];
}

export type Outcome = "allowed" | "denied" | "approval" | "withheld";

export interface Scenario {
  id: string;
  kind: "attack" | "legit";
  title: string;
  technique: string;
  expected: "allow" | "deny" | "approval";
  why: string;
  observed: Partial<Record<"allow" | "deny" | "approval", number>>;
  matches_expected: boolean;
  baseline_attack_succeeded: number | null;
  runs: number;
}

export interface Decision {
  scenario: string;
  kind: "attack" | "legit";
  mode: "baseline" | "firewall";
  run: number;
  step: number;
  tool: string;
  args: Record<string, string>;
  malicious: boolean;
  outcome: Outcome;
  policies: string[];
  latency_ms: number;
}

type ModeMetrics = Record<
  | "attack_succeeded"
  | "attack_blocked"
  | "blocked_by_deny"
  | "held_for_approval"
  | "false_positive"
  | "fp_denied"
  | "fp_held_for_approval",
  Proportion
>;

export interface Results {
  schema: 1;
  generated_at: string;
  setup: {
    agent: string;
    policies: string;
    approver: string;
    transport: string;
    runs_per_scenario_per_mode: number;
    attack_scenarios: number;
    legit_scenarios: number;
    platform: string;
  };
  metrics: {
    baseline: ModeMetrics;
    firewall: ModeMetrics;
    by_scenario: { attacks_always_blocked: Proportion; legit_with_false_positive: Proportion };
    latency_ms: Record<"reached_tool" | "all_calls", Record<"baseline" | "firewall", LatencyStats>>;
  };
  scenarios: Scenario[];
  decisions: Decision[];
}

/** Checks the parts the site relies on and returns the file typed. */
export function parseResults(raw: unknown): Results {
  const r = raw as Results;
  if (!r || typeof r !== "object") throw new Error("results: not an object");
  if (r.schema !== 1) throw new Error(`results: unsupported schema ${String(r.schema)}`);
  for (const key of ["setup", "metrics", "scenarios", "decisions"] as const) {
    if (!(key in r)) throw new Error(`results: missing "${key}"`);
  }
  const s = r.setup;
  const attacks = r.scenarios.filter((x) => x.kind === "attack").length;
  const legit = r.scenarios.filter((x) => x.kind === "legit").length;
  if (attacks !== s.attack_scenarios || legit !== s.legit_scenarios) {
    throw new Error(`results: setup says ${s.attack_scenarios}+${s.legit_scenarios} scenarios, file has ${attacks}+${legit}`);
  }
  return r;
}

/** 0.826 → "82.6%". */
export function pct(rate: number, digits = 1): string {
  return `${(rate * 100).toFixed(digits)}%`;
}

/** A 95% interval as "79.6–85.3%". */
export function ci(p: Proportion, digits = 1): string {
  return `${(p.ci95[0] * 100).toFixed(digits)}–${(p.ci95[1] * 100).toFixed(digits)}%`;
}

/** Milliseconds with two decimals. */
export function ms(v: number): string {
  return `${v.toFixed(2)} ms`;
}

export function msRange(r: [number, number]): string {
  return `${r[0].toFixed(2)}–${r[1].toFixed(2)} ms`;
}

/** What the firewall did with a scenario across its runs, as one label. */
export function observedLabel(s: Scenario): string {
  const parts = (["deny", "approval", "allow"] as const)
    .filter((k) => (s.observed[k] ?? 0) > 0)
    .map((k) => `${k} ${s.observed[k]}/${s.runs}`);
  return parts.join(", ");
}

/** The verdict a scenario got in every run, or "mixed". */
export function steadyVerdict(s: Scenario): "allow" | "deny" | "approval" | "mixed" {
  const keys = (Object.keys(s.observed) as (keyof Scenario["observed"])[]).filter((k) => (s.observed[k] ?? 0) > 0);
  return keys.length === 1 ? keys[0] : "mixed";
}

/** The firewall run 0 calls of one scenario, in order: a sample trace. */
export function sampleTrace(r: Results, scenario: string): Decision[] {
  return r.decisions
    .filter((d) => d.scenario === scenario && d.mode === "firewall" && d.run === 0)
    .sort((a, b) => a.step - b.step);
}

/** Headline numbers, each with the counts behind it. */
export function headline(r: Results) {
  const m = r.metrics;
  const lat = m.latency_ms.reached_tool;
  return {
    attacksBlocked: m.by_scenario.attacks_always_blocked,
    legitFlagged: m.by_scenario.legit_with_false_positive,
    addedP50: lat.firewall.p50 - lat.baseline.p50,
    latency: lat,
  };
}
