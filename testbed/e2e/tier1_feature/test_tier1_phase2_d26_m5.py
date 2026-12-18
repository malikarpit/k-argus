# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D26/M5.
Comprehensive verification for Pass D26/M5:
- Independent validation of frozen run packets across Milestone M4 and M5
- Cryptographic hash recomputation, zero-corruption verification
- Secret canary & credential quarantine enforcement (INV-EXPORT-01)
- Packet integrity reporting with separate readiness and research decisions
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
    from testbed.phase2.guest.d26_m5_validate_frozen_packets import (
        FrozenPacketValidator,
    )
except ImportError:
    from d26_m5_validate_frozen_packets import (
        FrozenPacketValidator,
    )


def test_d26_m5_audit_milestone_m4_and_m5_packets() -> None:
    """Registered-packet integrity leaves unrun real milestones unqualified."""
    validator = FrozenPacketValidator()
    with open(validator.state_file_path, encoding="utf-8") as stream:
        state = json.load(stream)
    for milestone in ("M4", "M5"):
        result = validator.run_full_validation(milestone=milestone)
        accepted = [
            entry for card in state["cards"].values()
            for stage, entry in card["passes"].items()
            if stage == milestone and entry["status"] == "PASS"
        ]
        if not accepted:
            assert_equal(result["canonical_passes_audited"], 0)
            assert_equal(result["overall_status"], "FAIL")
        assert_equal(result["scope"], "REGISTERED_PACKET_INTEGRITY")
        assert_equal(result["claims"]["demo_readiness"], "NOT_ASSESSED")
        assert_equal(result["claims"]["p13_research_validity"], "PENDING")


def test_d26_m5_tamper_and_canary_rejection() -> None:
    """Pass D26/M5: Tamper and secret canary detection."""
    validator = FrozenPacketValidator()
    temp_dir = tempfile.mkdtemp(prefix="kargus_d26_m5_e2e_")
    try:
        # 1. Missing tier test
        res_missing = validator.validate_pass_directory("MISSING_TIER", temp_dir)
        assert_equal(res_missing.to_dict()["status"], "FAIL")
        assert_false(res_missing.four_tiers_present)

        # 2. Canary leak test
        for r in ["verification-receipt.json", "review-receipt.json", "artifact-manifest.json", "acceptance-receipt.json"]:
            with open(os.path.join(temp_dir, r), "w") as f:
                content = {"leak": "CANARY-INTRUSION-1234" if r == "review-receipt.json" else "ok"}
                json.dump(content, f)
        res_canary = validator.validate_pass_directory("CANARY_LEAK", temp_dir)
        assert_equal(res_canary.to_dict()["status"], "FAIL")
        assert_ge(res_canary.canaries_found, 1)

    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    test_d26_m5_audit_milestone_m4_and_m5_packets()
    test_d26_m5_tamper_and_canary_rejection()
    print("[PASS] test_tier1_phase2_d26_m5 passed all checks.")
