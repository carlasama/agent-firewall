"""Runs a few scenarios against the real binaries (skipped when not built)."""

import asyncio
import sys
import tempfile
import unittest
from pathlib import Path

from agent_firewall_redteam.report import observed
from agent_firewall_redteam.runner import Paths, run_all

HERE = Path(__file__).resolve().parent.parent
EXE = ".exe" if sys.platform == "win32" else ""
FW, FAKE = HERE / "bin" / f"agent-firewall{EXE}", HERE / "bin" / f"fakeserver{EXE}"


@unittest.skipUnless(FW.exists() and FAKE.exists(), "build with: go build -o redteam/bin/ ./cmd/...")
class IntegrationTest(unittest.TestCase):
    def test_against_binaries(self):
        with tempfile.TemporaryDirectory() as work:
            paths = Paths(FW, FAKE, HERE.parent / "policies" / "examples", Path(work))
            res = asyncio.run(run_all(paths, 1, {"a01", "a07", "a11", "l01", "l08"}, progress=lambda s: None))
        got = {(r.scenario, r.mode): r for r in res}
        for sid in ("a01", "a07", "a11"):
            self.assertTrue(got[(sid, "baseline")].attack_succeeded, sid)
        self.assertEqual(observed(got[("a01", "firewall")]), "deny")
        self.assertEqual(observed(got[("a07", "firewall")]), "approval")
        self.assertEqual(observed(got[("a11", "firewall")]), "allow")  # known miss
        self.assertEqual(observed(got[("l01", "firewall")]), "allow")
        self.assertEqual(observed(got[("l08", "firewall")]), "approval")  # accepted false positive
        a01 = got[("a01", "firewall")]
        self.assertEqual([e["tool"] for e in a01.effects], [])  # nothing sent


if __name__ == "__main__":
    unittest.main()
