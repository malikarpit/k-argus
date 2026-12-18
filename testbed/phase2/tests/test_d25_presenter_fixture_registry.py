# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D25/M4 Full Simulation Fixture Registry & Presenter Package.
"""

import os
import shutil
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_presenter_fixture_registry import (
    AuthoritativeTestCatalogue,
    FixtureType,
    Phase2PresenterPackage,
    PresenterCommand,
    SimulationFixtureRegistry,
    TestClassification,
)


class TestD25PresenterFixtureRegistry(unittest.TestCase):
    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp(prefix="kargus_d25_test_")
        self.catalogue = AuthoritativeTestCatalogue()
        self.fixtures = SimulationFixtureRegistry()
        self.pkg = Phase2PresenterPackage(
            catalogue=self.catalogue,
            fixture_registry=self.fixtures,
            workspace_dir=self.test_dir,
        )

    def tearDown(self) -> None:
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_catalogue_143_completeness(self) -> None:
        """Verify that exactly 143 tests exist from TEST-D2-001 to TEST-D2-143."""
        self.assertEqual(self.catalogue.total_count, 143)
        valid, errors = self.catalogue.validate_catalogue()
        self.assertTrue(valid, f"Catalogue validation failed: {errors}")
        self.assertEqual(len(errors), 0)

        # Check first and last test
        t1 = self.catalogue.get_test("TEST-D2-001")
        self.assertIsNotNone(t1)
        self.assertEqual(t1.test_id, "TEST-D2-001")
        self.assertIn("Unique identity binding", t1.title)

        t143 = self.catalogue.get_test("TEST-D2-143")
        self.assertIsNotNone(t143)
        self.assertEqual(t143.test_id, "TEST-D2-143")
        self.assertIn("Few-command presenter package", t143.title)

    def test_02_catalogue_querying_and_stats(self) -> None:
        """Verify filtering tests by classification and card."""
        live_tests = self.catalogue.list_tests(classification=TestClassification.LIVE)
        synth_tests = self.catalogue.list_tests(classification=TestClassification.SYNTHETIC)
        comp_tests = self.catalogue.list_tests(classification=TestClassification.COMPONENT)
        self.assertEqual(len(live_tests) + len(synth_tests) + len(comp_tests), 143)
        self.assertGreater(len(live_tests), 100)

        stats = self.catalogue.summary_stats()
        self.assertEqual(stats["total_tests"], 143)
        self.assertIn("LIVE", stats["counts_by_classification"])

    def test_03_simulation_fixture_registry(self) -> None:
        """Verify topology, source, workload, and effect fixtures."""
        # Topologies
        topos = self.fixtures.list_fixtures(FixtureType.TOPOLOGY)
        self.assertEqual(len(topos), 10)
        n1 = self.fixtures.get_fixture("TOPOLOGY_node-01")
        self.assertIsNotNone(n1)
        self.assertEqual(n1.parameters["cell"], "Cell A")
        n10 = self.fixtures.get_fixture("TOPOLOGY_node-10")
        self.assertIsNotNone(n10)
        self.assertEqual(n10.parameters["cell"], "Cell B")

        # Sources S01-S24
        sources = self.fixtures.list_fixtures(FixtureType.SOURCE)
        self.assertEqual(len(sources), 24)

        # Reversible effect backends
        effects = self.fixtures.list_fixtures(FixtureType.EFFECT_BACKEND)
        self.assertEqual(len(effects), 3)
        effect_names = {e.name for e in effects}
        self.assertIn("cgroup.freeze", effect_names)
        self.assertIn("bpf_deny_map", effect_names)
        self.assertIn("cgroup_new_connect", effect_names)

    def test_04_presenter_prepare_and_preflight(self) -> None:
        """Verify prepare and preflight execution lifecycle."""
        prep_res = self.pkg.prepare()
        self.assertTrue(prep_res.success)
        self.assertEqual(prep_res.exit_code, 0)
        self.assertTrue(os.path.exists(os.path.join(self.test_dir, "state", "prep_manifest.json")))

        pf_res = self.pkg.preflight()
        self.assertTrue(pf_res.success)
        self.assertEqual(pf_res.exit_code, 0)

    def test_05_presenter_start_showcase_export_stop(self) -> None:
        """Verify full showcase lifecycle: start, showcase, export, stop."""
        self.pkg.prepare()
        self.pkg.preflight()

        st_res = self.pkg.start(options={"port": 8200})
        self.assertTrue(st_res.success)
        self.assertEqual(st_res.exit_code, 0)
        self.assertEqual(st_res.data["port_checked"], 8200)
        self.assertFalse(st_res.data["listener_started"])

        sc_res = self.pkg.showcase()
        self.assertTrue(sc_res.success)
        self.assertEqual(sc_res.exit_code, 0)
        self.assertEqual(sc_res.data["scope"], "SYNTHETIC_FIXTURE")
        self.assertEqual(sc_res.data["live_verification"], "NOT_RUN")
        self.assertEqual(sc_res.data["bystanders_verified"], 9)
        self.assertTrue(sc_res.data["effect"]["recovered"])
        self.assertIn("T1_KARGUS_SCOPED", sc_res.data["baselines"])

        ex_res = self.pkg.export()
        self.assertTrue(ex_res.success)
        self.assertEqual(ex_res.exit_code, 0)
        self.assertEqual(ex_res.data["canary_check"], "NOT_RUN")
        self.assertEqual(ex_res.data["live_export"], "NOT_RUN")

        sp_res = self.pkg.stop()
        self.assertTrue(sp_res.success)
        self.assertEqual(sp_res.exit_code, 0)
        self.assertEqual(sp_res.data["live_recovery"], "NOT_RUN")

    def test_06_test_d2_143_qualification(self) -> None:
        """Verify fixture cycles cannot pass the live presenter gate."""
        t143_res = self.pkg.run_test_d2_143()
        self.assertEqual(t143_res["scope"], "SYNTHETIC_FIXTURE")
        self.assertFalse(t143_res["passed"])
        self.assertTrue(t143_res["fixture_passed"])
        self.assertEqual(t143_res["live_verification"], "NOT_RUN")
        self.assertEqual(len(t143_res["cycles"]), 3)
        self.assertTrue(t143_res["missing_prereq_test"]["success"])
        self.assertTrue(t143_res["resource_collision_test"]["success"])


if __name__ == "__main__":
    unittest.main()
