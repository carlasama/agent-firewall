import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as cedar from "@cedar-policy/cedar-wasm/nodejs";
import { argsToCedar, ArgsError, decide, loadPolicies, type Call, type LoadedPolicy } from "./cedar";

const repo = join(__dirname, "..", "..", "..");
const examplesDir = join(repo, "policies", "examples");
const exampleText = readdirSync(examplesDir)
  .filter((f) => f.endsWith(".cedar"))
  .sort()
  .map((f) => readFileSync(join(examplesDir, f), "utf8"))
  .join("\n");

interface Fixture {
  classes: Record<string, string[]>;
  cases: { name: string; tool: string; args: unknown; want: string; taint: Record<string, string[]> | null }[];
}
const fixture: Fixture = JSON.parse(
  readFileSync(join(repo, "internal", "policy", "testdata", "example_cases.json"), "utf8"),
);

function load(text: string): LoadedPolicy[] {
  const r = loadPolicies(cedar, text);
  if (!r.ok) throw new Error(r.errors.join("\n"));
  return r.policies;
}

function call(tool: string, args: unknown, taint: Call["taint"] = null): Call {
  return { tool, upstream: "fake", session: "s1", args, classes: fixture.classes, taint };
}

describe("example policies, same cases as internal/policy/examples_test.go", () => {
  const policies = load(exampleText);

  it("loads the seven examples with their ids", () => {
    expect(policies.map((p) => p.id).sort()).toEqual([
      "base-non-sensitive",
      "delete-outside-workspace-needs-approval",
      "delete-workspace-only",
      "email-internal-only",
      "fetch-no-internal-network",
      "tainted-delete-needs-approval",
      "tainted-url-with-query-needs-approval",
    ]);
    expect(policies.filter((p) => p.approval).length).toBe(3);
  });

  it("has all 37 cases", () => expect(fixture.cases.length).toBe(37));

  for (const c of fixture.cases) {
    it(c.name, () => {
      const v = decide(cedar, policies, call(c.tool, c.args, c.taint));
      expect(v.decision, JSON.stringify(v)).toBe(c.want);
    });
  }

  it("names the policies and the reason", () => {
    const v = decide(cedar, policies, call("delete_file", { path: "/home/user/workspace/r.docx" }, { path: ["path"] }));
    expect(v.policyIds).toEqual(["tainted-delete-needs-approval"]);
    expect(v.reason).toMatch(/untrusted content/);
  });
});

describe("firewall rules on top of Cedar", () => {
  it("denies when no policy permits", () => {
    const v = decide(cedar, load(`@id("x") permit (principal, action == Action::"a", resource);`), call("b", {}));
    expect(v).toMatchObject({ decision: "deny", policyIds: [], reason: "no policy permits this call" });
  });

  it("denies on an evaluation error instead of skipping the policy", () => {
    // Without `has`, a missing argument is an error in this forbid. Cedar alone
    // would skip it and the permit would allow the call.
    const p = load(`
      @id("all") permit (principal, action, resource);
      @id("bad") forbid (principal, action, resource) when { context.args.to like "*@evil.com" };
    `);
    const v = decide(cedar, p, call("send_email", {}));
    expect(v.decision).toBe("deny");
    expect(v.policyIds).toEqual(["bad"]);
    expect(v.error).toBeTruthy();
  });

  it("turns a deny into approval only when every reason is an @approval forbid", () => {
    const p = load(`
      @id("all") permit (principal, action, resource);
      @id("ask") @approval("required") forbid (principal, action, resource) when { context.args has a };
      @id("no") forbid (principal, action, resource) when { context.args has b };
    `);
    expect(decide(cedar, p, call("t", { a: 1 })).decision).toBe("approval");
    expect(decide(cedar, p, call("t", { a: 1, b: 1 })).decision).toBe("deny");
    expect(decide(cedar, p, call("t", {})).decision).toBe("allow");
  });

  it("puts the tool in its class groups and under its upstream", () => {
    const p = load(`
      @id("cls") permit (principal, action in Action::"class:sensitive", resource in Upstream::"fake");
    `);
    expect(decide(cedar, p, call("send_email", { to: "a@example.com" })).decision).toBe("allow");
    expect(decide(cedar, p, call("read_email", {})).decision).toBe("deny");
  });

  it("exposes taint only when tracking is on", () => {
    const p = load(`@id("t") permit (principal, action, resource) when { context has taint && !context.taint.tainted };`);
    expect(decide(cedar, p, call("t", {}, null)).decision).toBe("deny");
    expect(decide(cedar, p, call("t", {}, {})).decision).toBe("allow");
    expect(decide(cedar, p, call("t", {}, { x: ["text"] })).decision).toBe("deny");
  });

  it("denies arguments that are not an object", () => {
    const p = load(`@id("all") permit (principal, action, resource);`);
    const v = decide(cedar, p, call("t", [1, 2]));
    expect(v.decision).toBe("deny");
    expect(v.reason).toMatch(/cannot be evaluated/);
  });
});

describe("loadPolicies", () => {
  it("rejects duplicate ids", () => {
    const r = loadPolicies(cedar, `@id("a") permit (principal, action, resource); @id("a") permit (principal, action, resource);`);
    expect(r).toEqual({ ok: false, errors: ['duplicate policy id "a"'] });
  });

  it("rejects @approval on a permit and values other than required", () => {
    const r1 = loadPolicies(cedar, `@id("a") @approval("required") permit (principal, action, resource);`);
    expect(r1.ok).toBe(false);
    const r2 = loadPolicies(cedar, `@id("a") @approval("maybe") forbid (principal, action, resource);`);
    expect(r2.ok).toBe(false);
  });

  it("names policies without @id by position", () => {
    const r = loadPolicies(cedar, `permit (principal, action, resource); permit (principal, action, resource);`);
    expect(r.ok && r.policies.map((p) => p.id)).toEqual(["playground#0", "playground#1"]);
  });

  it("reports syntax errors", () => {
    const r = loadPolicies(cedar, `permit (principal, action, resource`);
    expect(r.ok).toBe(false);
  });
});

describe("argsToCedar, like internal/policy/args.go", () => {
  it("translates each JSON type", () => {
    expect(argsToCedar({ s: "x", b: true, i: 3, d: 1.25, long: 0.123456, n: null, a: ["x", null], o: { k: 1 } })).toEqual({
      s: "x",
      b: true,
      i: 3,
      d: { __extn: { fn: "decimal", arg: "1.25" } },
      long: "0.123456",
      a: ["x"],
      o: { k: 1 },
    });
  });

  it("treats null and undefined as no arguments", () => {
    expect(argsToCedar(null)).toEqual({});
    expect(argsToCedar(undefined)).toEqual({});
  });

  it("enforces the depth limit", () => {
    let deep: unknown = "x";
    for (let i = 0; i < 20; i++) deep = { d: deep };
    expect(() => argsToCedar(deep)).toThrow(ArgsError);
  });

  it("refuses keys cedar-wasm would read as escapes", () => {
    expect(() => argsToCedar({ __entity: { type: "A", id: "b" } })).toThrow(ArgsError);
  });
});
