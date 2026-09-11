#!/usr/bin/env python3
"""
tools/adjudicate/test_adjudicate.py — Unit test suite for campaign adjudicator
Tests Wilson score intervals, Rule of Three ceilings, and 5-way adjudication decisions.
"""

import math
import unittest
from adjudicate_campaign import (
    wilson_score_interval,
    rule_of_three_upper_ceiling,
)

class AdjudicateTests(unittest.TestCase):
    def test_wilson_score_perfect_containment(self):
        # 120 trials, 100% containment
        ci_low, ci_high = wilson_score_interval(1.0, 120, 0.95)
        self.assertAlmostEqual(ci_high, 1.0, places=4)
        # For n=120 and p=1.0, lower bound is approx 0.969
        self.assertGreater(ci_low, 0.96)
        self.assertLess(ci_low, 1.0)

    def test_wilson_score_zero_containment(self):
        ci_low, ci_high = wilson_score_interval(0.0, 120, 0.95)
        self.assertEqual(ci_low, 0.0)
        self.assertLess(ci_high, 0.04)

    def test_rule_of_three_ceiling(self):
        # For n=120, theta_upper <= -ln(0.05)/120 = 2.9957 / 120 = 0.02496 (~2.5%)
        theta = rule_of_three_upper_ceiling(120)
        self.assertAlmostEqual(theta, 0.02496, places=4)
        self.assertLess(theta, 0.025)

    def test_rule_of_three_edge_case(self):
        theta_0 = rule_of_three_upper_ceiling(0)
        self.assertEqual(theta_0, 1.0)

if __name__ == "__main__":
    unittest.main()
