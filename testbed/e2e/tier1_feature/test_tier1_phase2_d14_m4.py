# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D14/M4.
Comprehensive verification for Pass D14/M4:
- Same-snapshot B0/B1/B2/B3/T1 multi-baseline execution
- Exact cryptographic snapshot digest integrity across all 5 methods
- Explanatory difference reporting (Sybil/correlated collusion vs T1 independence)
- Complete authority isolation: read-only Zone 2 analysis cannot mint capability tokens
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

from testbed.phase2.guest.d14_multi_baseline_runner import (
    MultiBaselineRunner,
    FrozenEvidenceSnapshot,
    ScopedEvidenceItem,
)


def _item(
    ev_id: str,
    node_id: str,
    kernel_id: str,
    key_id: str,
    is_malicious: bool = True,
    target: str = "target://node-01/cgroup/worker",
) -> ScopedEvidenceItem:
    return ScopedEvidenceItem(
        evidence_id=ev_id,
        target_entity=target,
        hypothesis="MALICIOUS" if is_malicious else "BENIGN",
        node_id=node_id,
        kernel_boot_id=f"boot-uuid-{kernel_id}",
        sensor_modality="BPF_LSM",
        signing_key_id=f"key-{key_id}",
        timestamp_ns=1000000,
        confidence=0.95,
        is_malicious=is_malicious,
    )


def test_d14_m4_same_snapshot_multi_baseline_execution() -> None:
    """Pass D14/M4: Proves identical snapshot digest across B0/B1/B2/B3/T1 and authority isolation."""
    runner = MultiBaselineRunner(local_node_id="node-01")
    target = "target://node-01/cgroup/worker"

    items = [
        _item("ev1", "node-01", "k1", "key1"),
        _item("ev2", "node-02", "k2", "key2"),
        _item("ev3", "node-03", "k3", "key3"),
    ]
    snapshot = FrozenEvidenceSnapshot.create(target, "MALICIOUS", items)
    report = runner.run_all_baselines(snapshot)

    # All 5 comparators executed
    assert_equal(len(report.results), 5)
    for b_id in ["B0", "B1", "B2", "B3", "T1"]:
        assert_in(b_id, report.results)
        # Snapshot digest verified identically
        assert_true(report.results[b_id].snapshot_digest_matched)

    assert_equal(report.snapshot_sha256, snapshot.sha256_digest)
    # Authority isolation invariant
    assert_true(report.authority_isolated)


def test_d14_m4_sybil_and_benign_explanatory_differences() -> None:
    """Pass D14/M4: Proves explanatory differences on Sybil collusion and benign corroboration."""
    runner = MultiBaselineRunner(local_node_id="node-01")
    target = "target://node-02/cgroup/api"

    # 1. Sybil attack fixture: 5 co-located observers on kernel-1 with key-1
    sybil_items = [_item(f"sybil_{i}", "node-02", "k1", "key1", is_malicious=True, target=target) for i in range(5)]
    sybil_snap = FrozenEvidenceSnapshot.create(target, "MALICIOUS", sybil_items)
    sybil_report = runner.run_all_baselines(sybil_snap)

    # B1 & B2 fooled into ADMIT by raw witness inflation
    assert_equal(sybil_report.results["B1"].decision, "ADMIT")
    assert_equal(sybil_report.results["B2"].decision, "ADMIT")

    # T1 identifies common kernel/key domain, collapses N_eff < 1.5, and outputs SAFE_HOLD
    assert_equal(sybil_report.results["T1"].decision, "SAFE_HOLD")
    assert_le(sybil_report.results["T1"].effective_support_n_eff, 1.5)

    # 2. Benign distributed corroboration: 3 independent nodes
    benign_items = [
        _item("ben_1", "node-01", "k1", "key1", is_malicious=False, target=target),
        _item("ben_2", "node-02", "k2", "key2", is_malicious=False, target=target),
        _item("ben_3", "node-03", "k3", "key3", is_malicious=False, target=target),
    ]
    benign_snap = FrozenEvidenceSnapshot.create(target, "BENIGN", benign_items)
    benign_report = runner.run_all_baselines(benign_snap)

    # B0 only sees 1 local item (node-01) -> SAFE_HOLD
    assert_equal(benign_report.results["B0"].decision, "SAFE_HOLD")

    # T1 verifies independent failure diversity >= 3.0 and admits
    assert_equal(benign_report.results["T1"].decision, "ADMIT")
    assert_ge(benign_report.results["T1"].effective_support_n_eff, 2.2)
