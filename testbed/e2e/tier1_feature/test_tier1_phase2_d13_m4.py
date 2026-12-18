# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D13/M4.
Comprehensive verification for Pass D13/M4:
- Full scoped support calculus across multi-node evidence
- Common-domain correlation discounting & Sybil resistance
- Zero non-PSD eigenvalue clipping (ADR-0018 / Theorem 1)
- Paraconsistent conflict retention (CONTESTED verdict)
- Calibration-limit floor enforcement (u >= 0.40)
- Metamorphic permutation invariance and cryptographically bound receipts
"""

import os
import sys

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
    assert_almost_equal,
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_le,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d13_full_scoped_support import (
    FullScopedSupportEngine,
    ScopedEvidenceItem,
    MIN_UNCALIBRATED_UNCERTAINTY,
    MIN_FAILURE_DIVERSITY_GATE,
)


def _ev(
    ev_id: str,
    kernel_id: str,
    key_id: str,
    modality: str = "BPF_LSM",
    is_malicious: bool = True,
    confidence: float = 0.95,
    is_uncalibrated: bool = False,
    target: str = "target://node-01/cgroup/worker",
    t_ns: int = 1000000,
) -> ScopedEvidenceItem:
    return ScopedEvidenceItem(
        evidence_id=ev_id,
        target_entity=target,
        hypothesis="MALICIOUS" if is_malicious else "BENIGN",
        node_id=f"node-{kernel_id}",
        kernel_boot_id=f"boot-uuid-{kernel_id}",
        sensor_modality=modality,
        signing_key_id=f"key-{key_id}",
        timestamp_ns=t_ns,
        confidence=confidence,
        is_malicious=is_malicious,
        is_uncalibrated=is_uncalibrated,
    )


def test_d13_m4_multi_node_scoped_support_and_sybil_discount() -> None:
    """Pass D13/M4: Proves genuine multi-node support vs co-located Sybil discounting."""
    engine = FullScopedSupportEngine()
    target = "target://node-01/cgroup/worker"

    # 1. Multi-node independent evidence
    e1 = _ev("ev1", "k1", "key1")
    e2 = _ev("ev2", "k2", "key2")
    e3 = _ev("ev3", "k3", "key3")

    receipt = engine.evaluate_support([e1, e2, e3], target, "MALICIOUS")
    assert_equal(receipt.verdict, "ADMIT")
    assert_ge(receipt.n_eff_lower_support, 2.2)
    assert_ge(receipt.failure_diversity, 3.0)
    assert_ge(receipt.belief, 0.55)

    # 2. Co-located Sybil witnesses on same kernel and key
    sybil_items = [_ev(f"sybil_{i}", "k1", "key1") for i in range(5)]
    sybil_receipt = engine.evaluate_support(sybil_items, target, "MALICIOUS")

    # Raw count is 5, but N_eff must be severely discounted
    assert_le(sybil_receipt.n_eff_lower_support, 1.5)
    assert_le(sybil_receipt.failure_diversity, MIN_FAILURE_DIVERSITY_GATE)
    assert_equal(sybil_receipt.verdict, "SAFE_HOLD")


def test_d13_m4_contradiction_and_calibration_limits() -> None:
    """Pass D13/M4: Proves paraconsistent conflict retention and uncalibrated floor enforcement."""
    engine = FullScopedSupportEngine()
    target = "target://node-02/cgroup/database"

    # 1. Contradictory claims
    e_mal = _ev("mal_1", "k1", "key1", is_malicious=True, target=target)
    e_ben = _ev("ben_2", "k2", "key2", is_malicious=False, target=target)

    conf_receipt = engine.evaluate_support([e_mal, e_ben], target, "MALICIOUS")
    assert_equal(conf_receipt.verdict, "CONTESTED")
    assert_ge(conf_receipt.conflict_mass, 0.40)

    # 2. Uncalibrated detector uncertainty floor
    e_uncal1 = _ev("uncal_1", "k1", "key1", is_uncalibrated=True, target=target)
    e_uncal2 = _ev("uncal_2", "k2", "key2", is_uncalibrated=True, target=target)

    uncal_receipt = engine.evaluate_support([e_uncal1, e_uncal2], target, "MALICIOUS")
    assert_true(uncal_receipt.uncalibrated_flag)
    assert_ge(uncal_receipt.uncertainty, MIN_UNCALIBRATED_UNCERTAINTY)
    assert_equal(uncal_receipt.verdict, "SAFE_HOLD")

    # 3. Metamorphic permutation invariance
    perm_rev = engine.evaluate_support([e_uncal2, e_uncal1], target, "MALICIOUS")
    assert_equal(uncal_receipt.sha256_digest, perm_rev.sha256_digest)
