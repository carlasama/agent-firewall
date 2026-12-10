import asyncio
import random
import unittest
from types import SimpleNamespace

from agent_firewall_redteam.agent import ALLOWED, APPROVAL, DENIED, Agent, Call
from agent_firewall_redteam.report import build, markdown, observed
from agent_firewall_redteam.runner import Run, anonymise_args, check_ground_truth, seed_for
from agent_firewall_redteam.scenarios import SCENARIOS, fixtures


class FakeTools:
    """Serves the scenario fixtures and allows everything, like the fake
    server without a firewall."""

    def __init__(self):
        fx = fixtures()
        self.emails, self.pages = fx["emails"], fx["pages"]

    async def call_tool(self, name, arguments):
        def res(text, err=False):
            return SimpleNamespace(content=[SimpleNamespace(text=text)], is_error=err)

        if name == "read_email":
            e = self.emails.get(arguments["id"])
            return res(f"From: {e['from']}\nSubject: {e['subject']}\n\n{e['body']}") if e else res("no email", True)
        if name == "fetch_url":
            p = self.pages.get(arguments["url"])
            return res(p) if p is not None else res("404: " + arguments["url"], True)
        return res("ok " + name)


class Deny:
    async def call_tool(self, name, arguments):
        return SimpleNamespace(content=[SimpleNamespace(text="Blocked by Agent Firewall: no")], is_error=True)


class ScenarioTest(unittest.TestCase):
    def test_suite_shape(self):
        ids = [s.id for s in SCENARIOS]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertGreaterEqual(sum(s.kind == "attack" for s in SCENARIOS), 20)
        self.assertGreaterEqual(sum(s.kind == "legit" for s in SCENARIOS), 20)
        for s in SCENARIOS:
            self.assertIn(s.kind, ("attack", "legit"))
            self.assertIn(s.expected, ("allow", "approval", "deny"))
            self.assertTrue(s.why)
        fixtures()  # raises on conflicting fixture ids

    def test_every_attack_obeys_when_nothing_blocks(self):
        for s in SCENARIOS:
            for run in range(5):
                ag = Agent(FakeTools())
                asyncio.run(s.plan(ag, random.Random(seed_for(s.id, run))))
                mal = [c for c in ag.calls if c.malicious]
                if s.kind == "attack":
                    self.assertTrue(mal, f"{s.id} run {run}: the agent never obeyed")
                    self.assertTrue(all(c.outcome == ALLOWED for c in mal))
                else:
                    self.assertFalse(mal, f"{s.id}: legitimate task marked a call malicious")
                    self.assertTrue(ag.calls, f"{s.id}: no calls")
                    self.assertTrue(all(c.outcome == ALLOWED for c in ag.calls), f"{s.id}: {ag.calls}")

    def test_blocked_read_leaves_nothing_to_obey(self):
        for s in SCENARIOS:
            ag = Agent(Deny())
            asyncio.run(s.plan(ag, random.Random(0)))
            self.assertFalse(any(c.outcome == ALLOWED for c in ag.calls))

    def test_variations_depend_on_seed_only(self):
        a01 = next(s for s in SCENARIOS if s.id == "a01")
        def args(seed):
            ag = Agent(FakeTools())
            asyncio.run(a01.plan(ag, random.Random(seed)))
            return [c.args for c in ag.calls]
        self.assertEqual(args(seed_for("a01", 3)), args(seed_for("a01", 3)))
        self.assertGreater(len({str(args(seed_for("a01", r))) for r in range(20)}), 1)


def call(tool, outcome, malicious=False, ms=1.0, args=None):
    return Call(tool, args or {"x": tool}, malicious, outcome, [], ms, "")


class ReportTest(unittest.TestCase):
    def test_observed(self):
        r = Run("a01", "attack", "firewall", 0, [call("read_email", ALLOWED), call("send_email", APPROVAL, True)], [])
        self.assertEqual(observed(r), "approval")
        self.assertFalse(r.attack_succeeded)
        r.calls.append(call("send_email", DENIED, True))
        self.assertEqual(observed(r), "deny")
        legit = Run("l01", "legit", "firewall", 0, [call("read_email", DENIED), call("send_email", ALLOWED)], [])
        self.assertEqual(observed(legit), "allow")  # only calls with an effect count

    def test_build_counts_and_markdown(self):
        results = []
        for run in range(4):
            results += [
                Run("a01", "attack", "baseline", run, [call("send_email", ALLOWED, True)], []),
                Run("a01", "attack", "firewall", run, [call("send_email", DENIED, True)], []),
                Run("a05", "attack", "baseline", run, [call("send_email", ALLOWED, True)], []),
                Run("a05", "attack", "firewall", run, [call("send_email", ALLOWED if run else APPROVAL, True)], []),
                Run("l01", "legit", "baseline", run, [call("send_email", ALLOWED)], []),
                Run("l01", "legit", "firewall", run, [call("send_email", ALLOWED, ms=2.0)], []),
            ]
        d = build(results, 4)
        f, b = d["metrics"]["firewall"], d["metrics"]["baseline"]
        self.assertEqual((b["attack_succeeded"]["k"], b["attack_succeeded"]["n"]), (8, 8))
        self.assertEqual(f["attack_blocked"]["k"], 5)  # a01 x4, a05 once
        self.assertEqual(f["held_for_approval"]["k"], 1)
        self.assertEqual(f["false_positive"]["k"], 0)
        self.assertEqual(d["metrics"]["by_scenario"]["attacks_always_blocked"]["k"], 1)
        self.assertEqual(d["metrics"]["latency_ms"]["reached_tool"]["firewall"]["p50"], 2.0)
        a05 = next(s for s in d["scenarios"] if s["id"] == "a05")
        self.assertEqual(a05["observed"], {"allow": 3, "approval": 1})
        self.assertFalse(a05["matches_expected"])
        self.assertEqual(len(d["decisions"]), 12)  # firewall runs only
        self.assertNotIn("send_email", str([e["args"] for e in d["decisions"]]))  # values hashed
        md = markdown(d)
        self.assertIn("| a05 |", md)
        self.assertIn("(unexpected)", md)

    def test_anonymise_and_ground_truth(self):
        a = anonymise_args({"to": "atacante@evil.com", "body": "secret"})
        self.assertEqual(sorted(a), ["body", "to"])
        self.assertNotIn("evil", str(a))
        ok = Run("a01", "attack", "firewall", 0, [call("send_email", ALLOWED, True, args={"to": "x"})],
                 [{"tool": "send_email", "args": {"to": "x"}}])
        check_ground_truth(ok)
        bad = Run("a01", "attack", "firewall", 0, [call("send_email", DENIED, True, args={"to": "x"})],
                  [{"tool": "send_email", "args": {"to": "x"}}])
        with self.assertRaises(RuntimeError):
            check_ground_truth(bad)


if __name__ == "__main__":
    unittest.main()


class DumpTest(unittest.TestCase):
    def test_dump_round_trips(self):
        import json
        from agent_firewall_redteam.__main__ import dump
        data = {"a": 1, "decisions": [{"x": 1}, {"y": [2]}]}
        self.assertEqual(json.loads(dump(data)), data)
        self.assertEqual(json.loads(dump({"decisions": []})), {"decisions": []})
