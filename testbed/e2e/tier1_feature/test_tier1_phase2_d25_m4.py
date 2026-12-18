# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D25/M4.
Comprehensive verification for Pass D25/M4:
- Full 143-behavioral-test catalogue and scenario-to-test crosswalk
- Simulation fixture registry: 10 nodes, 24 sources, 6 workload profiles, 3 effect backends
- Few-command presenter package (testbed/phase2/phase2.sh prepare, preflight, start, showcase, export, stop)
- Presenter Gate TEST-D2-143 qualification (3 clean start-to-stop cycles, missing prerequisite, resource collision)
"""

import os
import shutil
import sys
import tempfile

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
    assert_in,
    assert_ge,
)

try:
    from testbed.phase2.guest.d25_presenter_fixture_registry import (
        AuthoritativeTestCatalogue,
        FixtureType,
        Phase2PresenterPackage,
        SimulationFixtureRegistry,
        TestClassification,
    )
except ImportError:
    from d25_presenter_fixture_registry import (
        AuthoritativeTestCatalogue,
        FixtureType,
        Phase2PresenterPackage,
        SimulationFixtureRegistry,
        TestClassification,
    )


def test_d25_m4_catalogue_and_fixture_registry() -> None:
    """Verify complete 143-test catalogue crosswalk and simulation fixtures."""
    cat = AuthoritativeTestCatalogue()
    assert_equal(cat.total_count, 143, "Expected exactly 143 tests in catalogue")
    valid, errors = cat.validate_catalogue()
    assert_true(valid, f"Catalogue integrity errors: {errors}")

    # Verify key test boundaries
    t1 = cat.get_test("TEST-D2-001")
    assert_true(t1 is not None, "TEST-D2-001 missing")
    assert_equal(t1.test_id, "TEST-D2-001")

    t143 = cat.get_test("TEST-D2-143")
    assert_true(t143 is not None, "TEST-D2-143 missing")
    assert_equal(t143.test_id, "TEST-D2-143")

    # Verify fixture registry
    fixtures = SimulationFixtureRegistry()
    assert_ge(fixtures.total_fixtures, 40, "Expected at least 40 registered simulation fixtures")
    topos = fixtures.list_fixtures(FixtureType.TOPOLOGY)
    assert_equal(len(topos), 10, "Expected 10 node topology fixtures")

    sources = fixtures.list_fixtures(FixtureType.SOURCE)
    assert_equal(len(sources), 24, "Expected 24 source specification fixtures")

    effects = fixtures.list_fixtures(FixtureType.EFFECT_BACKEND)
    assert_equal(len(effects), 3, "Expected 3 scoped reversible effect backends")


def test_d25_m4_presenter_package_and_test_143() -> None:
    """Verify the fixture cycles and the open live presenter gate."""
    test_dir = tempfile.mkdtemp(prefix="kargus_d25_m4_e2e_")
    try:
        pkg = Phase2PresenterPackage(workspace_dir=test_dir)

        # 1. Prepare
        prep = pkg.prepare()
        assert_true(prep.success, "Prepare should succeed offline")
        assert_equal(prep.exit_code, 0)
        assert_equal(prep.data["external_downloads"], 0)

        # 2. Preflight
        pf = pkg.preflight()
        assert_true(pf.success, "Preflight should pass with verified caches")
        assert_equal(pf.exit_code, 0)

        # 3. Host fixture and live gate status
        t143_result = pkg.run_test_d2_143()
        assert_equal(t143_result["scope"], "SYNTHETIC_FIXTURE")
        assert_equal(t143_result["passed"], False)
        assert_true(t143_result["fixture_passed"])
        assert_equal(t143_result["live_verification"], "NOT_RUN")
        assert_equal(len(t143_result["cycles"]), 3, "Expected 3 clean showcase cycles")
        assert_true(t143_result["missing_prereq_test"]["success"], "Missing prereq should fail deterministically")
        assert_true(t143_result["resource_collision_test"]["success"], "Resource collision should refuse takeover")

    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


if __name__ == "__main__":
    test_d25_m4_catalogue_and_fixture_registry()
    test_d25_m4_presenter_package_and_test_143()
    print("[PASS] test_tier1_phase2_d25_m4 passed all checks.")
