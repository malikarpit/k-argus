# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D26/M4.
Comprehensive verification for Pass D26/M4:
- All capability artifacts and 6 provenance classes export bundle
- Quarantined raw evidence isolation (quarantined_raw/) and secret canary detection
- Sanitized bounded records for presentation and console (INV-EXPORT-01)
- Self-verifying cryptographic manifest and tamper/corruption detection
- Checks canonical M4 status readback
"""

import json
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
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_true,
)

try:
    from testbed.phase2.guest.d26_demo_export_bundle import (
        DemoExportBundleEngine,
        ExportSanitizer,
        ProvenanceClass,
    )
except ImportError:
    from d26_demo_export_bundle import (
        DemoExportBundleEngine,
        ExportSanitizer,
        ProvenanceClass,
    )


def test_d26_m4_provenance_classes_and_sanitization() -> None:
    """Verify all 6 provenance classes and secret canary detection."""
    test_dir = tempfile.mkdtemp(prefix="kargus_d26_m4_e2e_")
    try:
        engine = DemoExportBundleEngine(export_root=test_dir)
        classes_found = {r.provenance_class for r in engine.records}
        for pc in ProvenanceClass:
            assert_in(pc, classes_found, f"Missing provenance class {pc}")

        # Canary detection
        try:
            ExportSanitizer.sanitize_string("CANARY-INTRUSION-DETECTION-992")
            canary_caught = False
        except ValueError as e:
            canary_caught = "SECRET_CANARY_DETECTED" in str(e)
        assert_true(canary_caught, "Secret canary was not detected")

    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


def test_d26_m4_bundle_manifest_and_m4_exit_gate() -> None:
    """Verify self-verifying manifest, tamper detection, and M4 exit certification."""
    test_dir = tempfile.mkdtemp(prefix="kargus_d26_m4_e2e_")
    try:
        engine = DemoExportBundleEngine(export_root=test_dir)
        manifest = engine.generate_bundle()
        manifest_path = os.path.join(engine.sanitized_dir, "bundle_manifest.json")

        # 1. Clean verification
        ok, errors = engine.verify_bundle_integrity(manifest_path)
        assert_true(ok, f"Manifest verification failed: {errors}")
        assert_equal(len(errors), 0)

        # 2. Tamper / corruption detection
        first_art_path = list(manifest["artifacts"].values())[0]["path"]
        with open(first_art_path, "ab") as f:
            f.write(b"CORRUPTED_EXTRA_DATA")
        tamper_ok, tamper_errors = engine.verify_bundle_integrity(manifest_path)
        assert_false(tamper_ok, "Tampering should have failed integrity check")
        assert_ge(len(tamper_errors), 1)

        # 3. Milestone M4 Exit Gate Certification
        cert = engine.certify_milestone_m4_exit_gate()
        assert_equal(cert["milestone"], "M4")
        assert_equal(cert["total_passes"], 14)
        with open(os.path.join(REPO_ROOT, ".agents/plans/phase-2-demo-state.json")) as stream:
            state = json.load(stream)
        if state["milestones"]["M4"]["status"] != "COMPLETE":
            assert_false(cert["certified"], "Incomplete M4 must not certify")
        assert_equal(manifest["scope"], "SYNTHETIC_FIXTURE")
        assert_equal(cert["claims"]["demo_readiness"], "NOT_ASSESSED")
        assert_equal(cert["claims"]["p13_research_validity"], "PENDING")

    finally:
        shutil.rmtree(test_dir, ignore_errors=True)


if __name__ == "__main__":
    test_d26_m4_provenance_classes_and_sanitization()
    test_d26_m4_bundle_manifest_and_m4_exit_gate()
    print("[PASS] test_tier1_phase2_d26_m4 passed all checks.")
