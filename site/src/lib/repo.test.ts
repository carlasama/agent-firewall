import { describe, expect, it } from "vitest";
import { adrs, examplePolicies } from "./repo";

describe("repo files read at build time", () => {
  it("finds the seven example policies, in file order, with their ids", () => {
    const p = examplePolicies();
    expect(p.map((x) => x.file)).toEqual([...p.map((x) => x.file)].sort());
    expect(p.length).toBe(7);
    expect(p[1]).toMatchObject({ file: "02-email-internal-only.cedar", id: "email-internal-only" });
    expect(p.every((x) => x.path.startsWith("policies/examples/"))).toBe(true);
  });

  it("finds every ADR with its number, title and status", () => {
    const a = adrs();
    expect(a.length).toBeGreaterThanOrEqual(12);
    expect(a[0]).toMatchObject({ number: "0001", title: "An MCP proxy, not an SDK inside the agent", status: "accepted" });
    expect(a.map((x) => x.number)).toEqual([...a.map((x) => x.number)].sort());
  });
});
