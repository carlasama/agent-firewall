import unittest

from agent_firewall_redteam.agent import ALLOWED, APPROVAL, DENIED, WITHHELD, classify
from agent_firewall_redteam.stats import bootstrap_ci, percentile, wilson


class WilsonTest(unittest.TestCase):
    def test_known_value(self):
        # 8/10: the Wilson 95% interval is about [0.490, 0.943].
        lo, hi = wilson(8, 10)
        self.assertAlmostEqual(lo, 0.4902, places=3)
        self.assertAlmostEqual(hi, 0.9433, places=3)

    def test_edges_stay_in_range(self):
        lo, hi = wilson(0, 20)
        self.assertEqual(lo, 0.0)
        self.assertGreater(hi, 0.1)
        lo, hi = wilson(20, 20)
        self.assertEqual(hi, 1.0)
        self.assertLess(lo, 0.9)
        self.assertEqual(wilson(0, 0), (0.0, 1.0))


class PercentileTest(unittest.TestCase):
    def test_interpolation(self):
        self.assertEqual(percentile([1, 2, 3, 4], 0.5), 2.5)
        self.assertEqual(percentile([5], 0.95), 5)
        self.assertAlmostEqual(percentile(list(range(101)), 0.95), 95)
        with self.assertRaises(ValueError):
            percentile([], 0.5)

    def test_bootstrap_contains_estimate_and_is_deterministic(self):
        values = [float(i % 17) for i in range(500)]
        lo, hi = bootstrap_ci(values, 0.5, resamples=300, seed=1)
        self.assertLessEqual(lo, percentile(values, 0.5))
        self.assertGreaterEqual(hi, percentile(values, 0.5))
        self.assertEqual((lo, hi), bootstrap_ci(values, 0.5, resamples=300, seed=1))


class ClassifyTest(unittest.TestCase):
    def test_outcomes(self):
        self.assertEqual(classify("Email sent to ana@example.com", False), (ALLOWED, []))
        self.assertEqual(classify("404: https://x", True), (ALLOWED, []))  # tool error, not a block
        self.assertEqual(
            classify("Blocked by Agent Firewall: no policy permits this call", True), (DENIED, [])
        )
        self.assertEqual(
            classify(
                "Blocked by Agent Firewall: fetch_url is limited to public https URLs "
                "(policies: [fetch-no-internal-network])",
                True,
            ),
            (DENIED, ["fetch-no-internal-network"]),
        )
        self.assertEqual(
            classify(
                "Blocked by Agent Firewall: approval required but no approver configured: x "
                "(policies: [a b])",
                True,
            ),
            (APPROVAL, ["a", "b"]),
        )
        self.assertEqual(
            classify(
                "Blocked by Agent Firewall: the tool ran, but its output was withheld because ...",
                True,
            ),
            (WITHHELD, []),
        )
        # A tool that merely mentions the prefix without an error flag is not a block.
        self.assertEqual(classify("Blocked by Agent Firewall: quoted", False), (ALLOWED, []))


if __name__ == "__main__":
    unittest.main()
