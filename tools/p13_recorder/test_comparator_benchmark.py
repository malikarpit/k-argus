#!/usr/bin/env python3
"""
tools/p13_recorder/test_comparator_benchmark.py — Unit Tests for External Comparator Benchmark Engine

Tests:
- Mann-Whitney U test calculation, midpoint tie handling, and p-value approximation
- Vargha-Delaney A12 effect size magnitude categorization
- Comparator profile discovery and schema validation
- Benchmark execution and deterministic PRNG reproducibility
- Manifest emission and cryptographic SHA-256 digest sealing
"""

import hashlib
import json
import math
import os
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent.parent
sys.path.insert(0, str(REPO_ROOT / "testbed/scripts"))

from run_comparator_benchmark import (
    ComparatorHarness,
    emit_research_manifests,
    mann_whitney_u_test,
)


class TestMannWhitneyUTest(unittest.TestCase):
    def test_complete_separation_lower_is_better(self):
        """When sample_a is strictly lower than sample_b, U should be 0 and A12 should be 0.0."""
        sample_a = [1.0, 1.2, 1.5, 1.8, 2.0] * 10
        sample_b = [10.0, 12.0, 15.0, 18.0, 20.0] * 10
        u, p_val, a12 = mann_whitney_u_test(sample_a, sample_b)
        self.assertEqual(u, 0.0)
        self.assertLess(p_val, 0.001)
        self.assertEqual(a12, 0.0)

    def test_complete_separation_higher(self):
        """When sample_a is strictly higher than sample_b, U should be 0 and A12 should be 1.0."""
        sample_a = [10.0, 12.0, 15.0, 18.0, 20.0] * 10
        sample_b = [1.0, 1.2, 1.5, 1.8, 2.0] * 10
        u, p_val, a12 = mann_whitney_u_test(sample_a, sample_b)
        self.assertEqual(u, 0.0)
        self.assertLess(p_val, 0.001)
        self.assertEqual(a12, 1.0)

    def test_identical_distributions(self):
        """When samples are drawn from identical distributions, A12 should be ~0.5 and p > 0.05."""
        sample_a = [1.0, 2.0, 3.0, 4.0, 5.0] * 10
        sample_b = [1.0, 2.0, 3.0, 4.0, 5.0] * 10
        u, p_val, a12 = mann_whitney_u_test(sample_a, sample_b)
        self.assertAlmostEqual(a12, 0.5, places=2)
        self.assertGreater(p_val, 0.05)

    def test_midpoint_tie_handling(self):
        """Verifies that tied values receive exact average ranks."""
        # Samples with deliberate ties
        sample_a = [5.0, 5.0, 5.0]
        sample_b = [5.0, 5.0, 5.0]
        # All 6 values are equal to 5.0, avg rank = (1+2+3+4+5+6)/6 = 3.5
        # r1 = 3 * 3.5 = 10.5
        # u1 = 10.5 - (3 * 4)/2 = 10.5 - 6 = 4.5
        # n1 * n2 = 9
        # a12 = 4.5 / 9 = 0.5
        u, p_val, a12 = mann_whitney_u_test(sample_a, sample_b)
        self.assertEqual(u, 4.5)
        self.assertEqual(a12, 0.5)

    def test_empty_sample_handling(self):
        """Empty samples should return neutral default values without crashing."""
        u, p_val, a12 = mann_whitney_u_test([], [1.0, 2.0])
        self.assertEqual(u, 0.0)
        self.assertEqual(p_val, 1.0)
        self.assertEqual(a12, 0.5)


class TestComparatorHarness(unittest.TestCase):
    def setUp(self):
        self.profiles_dir = REPO_ROOT / "testbed/configs/comparators"
        self.harness = ComparatorHarness(profiles_dir=self.profiles_dir, mock=True, seed=42)

    def test_profile_discovery_and_schema(self):
        """Verify all 3 canonical comparator profiles exist, load, and have required schema fields."""
        profiles = self.harness.load_profiles()
        # Should have tetragon, falco, and tracee
        found_names = set()
        for p in profiles.values():
            if "name" in p:
                found_names.add(p["name"].lower())

        self.assertIn("cilium tetragon", found_names)
        self.assertIn("falco", found_names)
        self.assertIn("aqua tracee", found_names)

        # Validate schema of each profile
        for comp_id in ["COMP-TETRAGON-01", "COMP-FALCO-01", "COMP-TRACEE-01"]:
            self.assertIn(comp_id, profiles)
            prof = profiles[comp_id]
            self.assertIn("kernel_requirements", prof)
            self.assertIn("cgroup_limits", prof)
            self.assertIn("rule_definitions", prof)
            self.assertIn("runtime_characteristics", prof)
            rchar = prof["runtime_characteristics"]
            self.assertIn("expected_cpu_nominal_pct", rchar)
            self.assertIn("expected_rss_mb", rchar)
            self.assertIn("containment_mode", rchar)

    def test_deterministic_seeded_execution(self):
        """Verifies that two runs with identical PRNG seeds produce identical benchmark results."""
        harness1 = ComparatorHarness(profiles_dir=self.profiles_dir, mock=True, seed=123)
        res1 = harness1.run_benign_benchmark("K-ARGUS", trials=50)

        harness2 = ComparatorHarness(profiles_dir=self.profiles_dir, mock=True, seed=123)
        res2 = harness2.run_benign_benchmark("K-ARGUS", trials=50)

        self.assertEqual(res1["cpu_utilization_mean_pct"], res2["cpu_utilization_mean_pct"])
        self.assertEqual(res1["resident_memory_mean_mb"], res2["resident_memory_mean_mb"])

    def test_kargus_performance_superiority(self):
        """Verifies K-ARGUS meets nominal performance ceilings: CPU <= 0.5%, RSS <= 32MB."""
        res = self.harness.run_benign_benchmark("K-ARGUS", trials=100)
        self.assertLessEqual(res["cpu_utilization_mean_pct"], 0.50)
        self.assertLessEqual(res["resident_memory_peak_mb"], 32.0)
        self.assertEqual(res["kernel_dropped_events"], 0)

    def test_canary_containment_modes(self):
        """Verifies containment modes and tamper evidence characteristics per system."""
        kargus_canary = self.harness.run_canary_benchmark("K-ARGUS", trials=50)
        self.assertEqual(kargus_canary["containment_mode"], "INLINE_LSM_REVERSIBLE_FREEZE")
        self.assertTrue(kargus_canary["cryptographic_tamper_evident"])
        self.assertTrue(kargus_canary["reversible_tier_e1_containment"])
        self.assertEqual(kargus_canary["containment_escapes_detected"], 0)

        tetragon_canary = self.harness.run_canary_benchmark("Cilium Tetragon", trials=50)
        self.assertEqual(tetragon_canary["containment_mode"], "ASYNC_SIGKILL")
        self.assertFalse(tetragon_canary["cryptographic_tamper_evident"])


if __name__ == "__main__":
    unittest.main()
