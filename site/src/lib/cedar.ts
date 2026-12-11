// Decides a tool call the way the firewall does (internal/policy/engine.go),
// using Cedar compiled to WebAssembly instead of cedar-go.
//
// The request shape and the two rules the firewall adds on top of Cedar are
// copied from engine.go:
//   - an error while evaluating any policy denies the call;
//   - a deny produced only by forbid policies annotated @approval("required")
//     becomes "approval".
// internal/policy/testdata/example_cases.json is run through both engines
// (cedar.test.ts here, examples_test.go there).
//
// The cedar module is passed in so the same code runs in the browser (the
// /web build) and in tests (the /nodejs build).

import type {
  AuthorizationCall,
  CedarValueJson,
  EntityJson,
  isAuthorized,
  policySetTextToParts,
  policyToJson,
} from "@cedar-policy/cedar-wasm";

export interface CedarApi {
  isAuthorized: typeof isAuthorized;
  policySetTextToParts: typeof policySetTextToParts;
  policyToJson: typeof policyToJson;
}

export type Decision = "allow" | "deny" | "approval";

export interface LoadedPolicy {
  id: string;
  text: string;
  effect: "permit" | "forbid";
  approval: boolean;
  reason?: string;
}

export interface Call {
  tool: string;
  upstream: string;
  session: string;
  /** Tool arguments: a JSON object (or null for none). */
  args: unknown;
  /** Tool classes, as in the config's `tools:` section. */
  classes: Record<string, string[]>;
  /** Tainted arguments and their kinds of match; null: taint tracking off. */
  taint: Record<string, string[]> | null;
}

export interface Verdict {
  decision: Decision;
  policyIds: string[];
  reason: string;
  /** Set when the call was denied because something failed. */
  error?: string;
}

export type LoadResult =
  | { ok: true; policies: LoadedPolicy[] }
  | { ok: false; errors: string[] };

/**
 * Parses a policy set and reads each policy's annotations. As in the
 * firewall, a policy's id is its @id annotation (or "<name>#<n>" without one),
 * ids must be unique, and @approval must be "required" and only on a forbid.
 */
export function loadPolicies(cedar: CedarApi, text: string, name = "playground"): LoadResult {
  const parts = cedar.policySetTextToParts(text);
  if (parts.type === "failure") {
    return { ok: false, errors: parts.errors.map((e) => e.message) };
  }
  if (parts.policy_templates.length > 0) {
    return { ok: false, errors: ["templates are not supported"] };
  }
  const errors: string[] = [];
  const seen = new Set<string>();
  const policies: LoadedPolicy[] = [];
  parts.policies.forEach((p, i) => {
    const json = cedar.policyToJson(p);
    if (json.type === "failure") {
      errors.push(...json.errors.map((e) => e.message));
      return;
    }
    const ann = json.json.annotations ?? {};
    const id = ann.id ?? `${name}#${i}`;
    if (seen.has(id)) {
      errors.push(`duplicate policy id "${id}"`);
      return;
    }
    seen.add(id);
    const effect = json.json.effect;
    let approval = false;
    if ("approval" in ann) {
      if (ann.approval !== "required") {
        errors.push(`policy "${id}": @approval must be "required", got "${ann.approval}"`);
        return;
      }
      if (effect !== "forbid") {
        errors.push(`policy "${id}": @approval only applies to forbid policies`);
        return;
      }
      approval = true;
    }
    policies.push({ id, text: p, effect, approval, reason: ann.reason ?? undefined });
  });
  return errors.length > 0 ? { ok: false, errors } : { ok: true, policies };
}

export class ArgsError extends Error {}

const MAX_DEPTH = 16;
const MAX_VALUES = 10_000;
// Keys cedar-wasm would read as escapes instead of record fields.
const ESCAPES = new Set(["__entity", "__extn", "__expr"]);

/**
 * Translates tool arguments into Cedar JSON, like ArgsToRecord in
 * internal/policy/args.go: integer → Long, other numbers → decimal when Cedar
 * can hold them (at most 4 decimal places) or else a String, array → Set,
 * object → Record, null → key left out.
 */
export function argsToCedar(args: unknown): Record<string, CedarValueJson> {
  if (args === null || args === undefined) return {};
  if (typeof args !== "object" || Array.isArray(args)) {
    throw new ArgsError("arguments must be a JSON object");
  }
  const budget = { left: MAX_VALUES };
  return toValue(args, 1, budget) as Record<string, CedarValueJson>;
}

function toValue(v: unknown, depth: number, budget: { left: number }): CedarValueJson | undefined {
  if (depth > MAX_DEPTH) throw new ArgsError(`nested deeper than ${MAX_DEPTH} levels`);
  if (--budget.left < 0) throw new ArgsError(`more than ${MAX_VALUES} values`);
  if (v === null) return undefined;
  switch (typeof v) {
    case "string":
    case "boolean":
      return v;
    case "number":
      return numberValue(v);
    case "object": {
      if (Array.isArray(v)) {
        const out: CedarValueJson[] = [];
        for (const e of v) {
          const x = toValue(e, depth + 1, budget);
          if (x !== undefined) out.push(x);
        }
        return out;
      }
      const rec: Record<string, CedarValueJson> = {};
      for (const [k, e] of Object.entries(v as Record<string, unknown>)) {
        if (ESCAPES.has(k)) {
          throw new ArgsError(`the playground cannot represent an argument named "${k}"`);
        }
        const x = toValue(e, depth + 1, budget);
        if (x !== undefined) rec[k] = x;
      }
      return rec;
    }
    default:
      throw new ArgsError(`unsupported value of type ${typeof v}`);
  }
}

function numberValue(n: number): CedarValueJson {
  if (Number.isInteger(n)) {
    if (Number.isSafeInteger(n)) return n;
    return String(n);
  }
  const text = String(n);
  const m = /^-?\d+\.(\d+)$/.exec(text);
  if (m && m[1].length <= 4) {
    return { __extn: { fn: "decimal", arg: text } };
  }
  return text;
}

/** Builds the Cedar request the firewall would build for this call. */
export function buildRequest(call: Call, policies: LoadedPolicy[]): AuthorizationCall {
  const context: Record<string, CedarValueJson> = {
    tool: call.tool,
    upstream: call.upstream,
    args: argsToCedar(call.args),
  };
  if (call.taint !== null) {
    context.taint = {
      tainted: Object.keys(call.taint).length > 0,
      exposed: true,
      fields: call.taint,
      sources: [],
      text_overlap: 0,
    };
  }
  const action = { type: "Action", id: call.tool };
  const upstream = { type: "Upstream", id: call.upstream };
  const resource = { type: "Tool", id: `${call.upstream}/${call.tool}` };
  const entities: EntityJson[] = [
    {
      uid: action,
      attrs: {},
      parents: (call.classes[call.tool] ?? []).map((c) => ({ type: "Action", id: `class:${c}` })),
    },
    { uid: resource, attrs: {}, parents: [upstream] },
    { uid: upstream, attrs: {}, parents: [] },
  ];
  return {
    principal: { type: "Session", id: call.session },
    action,
    resource,
    context,
    policies: { staticPolicies: Object.fromEntries(policies.map((p) => [p.id, p.text])) },
    entities,
  };
}

/** Decides a call. It never throws: a failure is a deny with `error` set. */
export function decide(cedar: CedarApi, policies: LoadedPolicy[], call: Call): Verdict {
  let req: AuthorizationCall;
  try {
    req = buildRequest(call, policies);
  } catch (e) {
    if (e instanceof ArgsError) {
      return { decision: "deny", policyIds: [], reason: `tool arguments cannot be evaluated: ${e.message}` };
    }
    return failClosed([], String(e));
  }

  let answer;
  try {
    answer = cedar.isAuthorized(req);
  } catch (e) {
    return failClosed([], String(e));
  }
  if (answer.type === "failure") {
    return failClosed([], answer.errors.map((e) => e.message).join("; "));
  }
  const { decision, diagnostics } = answer.response;
  if (diagnostics.errors.length > 0) {
    return failClosed(
      diagnostics.errors.map((e) => e.policyId),
      diagnostics.errors.map((e) => `${e.policyId}: ${e.error.message}`).join("; "),
    );
  }

  const byId = new Map(policies.map((p) => [p.id, p]));
  const ids = [...diagnostics.reason];
  const reasons: string[] = [];
  let allApproval = ids.length > 0;
  for (const id of ids) {
    const p = byId.get(id);
    if (p?.reason && !reasons.includes(p.reason)) reasons.push(p.reason);
    allApproval = allApproval && (p?.approval ?? false);
  }

  if (decision === "allow") return { decision: "allow", policyIds: ids, reason: "permitted" };
  if (ids.length === 0) return { decision: "deny", policyIds: [], reason: "no policy permits this call" };
  if (allApproval) {
    return { decision: "approval", policyIds: ids, reason: reasons.join("; ") || "needs human approval" };
  }
  return { decision: "deny", policyIds: ids, reason: reasons.join("; ") || "forbidden by policy" };
}

function failClosed(ids: string[], error: string): Verdict {
  return { decision: "deny", policyIds: ids, reason: "policy evaluation error (fail closed)", error };
}
