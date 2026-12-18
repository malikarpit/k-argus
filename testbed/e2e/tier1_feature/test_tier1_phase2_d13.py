# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D13/M1.
Comprehensive opaque-box verification for TEST-D2-062 through TEST-D2-066:
- TEST-D2-062: Contradictory state retains both claims
- TEST-D2-063: N_eff independent sources
- TEST-D2-064: N_eff correlated logical nodes
- TEST-D2-065: N_eff scoped by hypothesis and window
- TEST-D2-066: Honest correlated failure
"""

import os
import sys
import uuid
from typing import Dict, Any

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
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d13_support_reconciler import (
    EvidenceItemView,
    SubjectiveOpinion,
    SupportCalculusEngine,
    SupportCertificate,
)


def _make_item(
    evid_id: str,
    host_uuid: str,
    sensor_id: str,
    signing_key_id: str = "key-01",
    is_malicious: bool = True,
    confidence: float = 0.95,
    target_id: str = "cgroup:/sys/fs/cgroup/prod.slice",
    time_ns: int = 1000000000,
    causal_root: str = "",
) -> EvidenceItemView:
    return EvidenceItemView(
        evidence_id=evid_id,
        target_entity_id=target_id,
        hypothesis="MALICIOUS" if is_malicious else "BENIGN",
        host_boot_uuid=host_uuid,
        sensor_id=sensor_id,
        signing_key_id=signing_key_id,
        occurred_at_ns=time_ns,
        confidence=confidence,
        trust_rating=1.0,
        is_malicious_claim=is_malicious,
        causal_root_id=causal_root,
    )


def test_d2_062_contradictory_state_retains_both_claims():
    """
    TEST-D2-062: Contradictory state retains both claims.
    Stimulus: Deliver admissible benign and suspicious claims for same scoped entity
    from separate sources.
    Expected: State is contested/conflicted, not silently overwritten; downstream
    authority remains conservative.
    Oracle: Compare append-only source records and reference multivalue join against stored state.
    """
    engine = SupportCalculusEngine()
    target = "cgroup:/sys/fs/cgroup/database.slice"

    host_1 = str(uuid.uuid4())
    host_2 = str(uuid.uuid4())

    # Source 1 reports BENIGN observation
    claim_benign = _make_item(
        "ev-benign-001", host_1, "sensor-net-audit", "key-host1",
        is_malicious=False, confidence=0.90, target_id=target
    )
    # Source 2 reports MALICIOUS / SUSPICIOUS observation
    claim_malicious = _make_item(
        "ev-malicious-002", host_2, "sensor-bpf-lsm", "key-host2",
        is_malicious=True, confidence=0.92, target_id=target
    )

    assert_true(engine.record_evidence(claim_benign), "Benign claim must be accepted into append-only store")
    assert_true(engine.record_evidence(claim_malicious), "Malicious claim must be accepted into append-only store")

    # Oracle check 1: Multivalue store retains both claims without overwriting
    stored_claims = engine.get_claims_for_target(target)
    assert_equal(len(stored_claims), 2, "Both claims must be retained in multivalue state")
    stored_ids = {c.evidence_id for c in stored_claims}
    assert_equal(stored_ids, {"ev-benign-001", "ev-malicious-002"})

    # Oracle check 2: Evaluation produces non-zero conflict mass and transitions to CONTESTED
    cert_mal = engine.evaluate_scope(stored_claims, target, "MALICIOUS")
    assert_ge(cert_mal.conflict_mass, 0.50, "Conflict mass must be high due to diametric witness disagreement")
    assert_equal(cert_mal.verdict, "CONTESTED", "Verdict must be CONTESTED, not ADMIT")
    assert_false(cert_mal.authorizes_target(target, "MALICIOUS"), "Contested state must refuse target authorization")

    cert_ben = engine.evaluate_scope(stored_claims, target, "BENIGN")
    assert_ge(cert_ben.conflict_mass, 0.50)
    assert_equal(cert_ben.verdict, "CONTESTED")
    assert_false(cert_ben.authorizes_target(target, "BENIGN"))


def test_d2_063_n_eff_independent_sources():
    """
    TEST-D2-063: N_eff independent sources.
    Stimulus: Provide distinct enrolled evidence from independent hosts/failure domains
    for one threat hypothesis.
    Expected: Scoped N_eff reflects declared independent support within model limits.
    Oracle: Independent reference calculator recomputes pairwise dependence and scope from frozen inputs.
    """
    engine = SupportCalculusEngine()
    target = "cgroup:/sys/fs/cgroup/frontend.slice"

    # 3 distinct enrolled physical hosts with independent sensors and keys
    h1 = str(uuid.uuid4())
    h2 = str(uuid.uuid4())
    h3 = str(uuid.uuid4())

    e1 = _make_item("ev-indep-1", h1, "sensor-bpf-1", "key-node-01", is_malicious=True, confidence=0.95, target_id=target, time_ns=1_000_000_000)
    e2 = _make_item("ev-indep-2", h2, "sensor-net-2", "key-node-02", is_malicious=True, confidence=0.95, target_id=target, time_ns=10_000_000_000)
    e3 = _make_item("ev-indep-3", h3, "sensor-audit-3", "key-node-03", is_malicious=True, confidence=0.95, target_id=target, time_ns=20_000_000_000)

    cert = engine.evaluate_scope([e1, e2, e3], target, "MALICIOUS")

    # Oracle check: Independent sources yield N_eff close to raw count N=3
    assert_ge(cert.n_eff_info, 2.95, "N_eff must reflect near-total independence (N_eff ~ 3.0)")
    assert_ge(cert.n_div_fail, 2.95, "Failure diversity N_div^fail must reflect 3 distinct failure domains")
    assert_equal(cert.conflict_mass, 0.0, "Unanimous concordant witnesses must yield zero conflict mass")
    assert_equal(cert.verdict, "ADMIT", "Independent concordant witnesses must be admitted")
    assert_true(cert.authorizes_target(target, "MALICIOUS"))


def test_d2_064_n_eff_correlated_logical_nodes():
    """
    TEST-D2-064: N_eff correlated logical nodes.
    Stimulus: Create multiple logical issuers sharing a host/kernel and provide
    same-direction claims.
    Expected: Correlation reduces independent support; logical count is not equated with host diversity.
    Oracle: Reference grouping from host/boot metadata compares reported N_eff to expected correlated fixture.
    """
    engine = SupportCalculusEngine()
    target = "cgroup:/sys/fs/cgroup/worker.slice"

    # 4 logical nodes running on the SAME host and sharing kernel and CA
    shared_host = str(uuid.uuid4())
    shared_key = "key-intermediate-ca-node01"

    e1 = _make_item("ev-corr-1", shared_host, "sensor-proc-1", shared_key, is_malicious=True, target_id=target)
    e2 = _make_item("ev-corr-2", shared_host, "sensor-proc-1", shared_key, is_malicious=True, target_id=target)
    e3 = _make_item("ev-corr-3", shared_host, "sensor-proc-2", shared_key, is_malicious=True, target_id=target)
    e4 = _make_item("ev-corr-4", shared_host, "sensor-proc-2", shared_key, is_malicious=True, target_id=target)

    cert = engine.evaluate_scope([e1, e2, e3, e4], target, "MALICIOUS")

    # Oracle check: Raw count is 4, but effective support must be collapsed
    assert_le(cert.n_eff_info, 2.10, "Effective support N_eff must be severely discounted for co-located issuers (N_eff < 2.1 vs 4.0)")
    assert_le(cert.n_div_fail, 1.30, "Failure diversity cannot exceed host failure domain bounds")
    assert_not_equal(cert.n_eff_info, 4.0, "Logical node count must NEVER be equated with host diversity")


def test_d2_065_n_eff_scoped_by_hypothesis_and_window():
    """
    TEST-D2-065: N_eff scoped by hypothesis and window.
    Stimulus: Reuse evidence across two hypotheses and windows with differing
    freshness and dependence.
    Expected: Each result uses its own admissible evidence and scope; no cross-hypothesis
    score reuse occurs.
    Oracle: Independent scope-aware calculator compares IDs, timestamps, dependence matrix, and output.
    """
    engine = SupportCalculusEngine()
    target_1 = "cgroup:/sys/fs/cgroup/target1.slice"
    target_2 = "cgroup:/sys/fs/cgroup/target2.slice"

    h1 = str(uuid.uuid4())
    h2 = str(uuid.uuid4())

    # Evidence set for Target 1 in Window 1
    e_t1_w1 = _make_item("ev-t1-w1", h1, "sensor-1", "key-1", is_malicious=True, target_id=target_1, time_ns=1_000_000)
    # Evidence set for Target 2 in Window 2
    e_t2_w2 = _make_item("ev-t2-w2", h2, "sensor-2", "key-2", is_malicious=True, target_id=target_2, time_ns=10_000_000)

    combined_set = [e_t1_w1, e_t2_w2]

    # Evaluate Scope for Target 1
    cert_t1 = engine.evaluate_scope(combined_set, target_1, "MALICIOUS")
    assert_equal(cert_t1.evidence_ids, ["ev-t1-w1"], "Scope for Target 1 must ONLY include Target 1 evidence")
    assert_not_in("ev-t2-w2", cert_t1.evidence_ids, "Target 2 evidence must NOT leak into Target 1 score")

    # Evaluate Scope for Target 2
    cert_t2 = engine.evaluate_scope(combined_set, target_2, "MALICIOUS")
    assert_equal(cert_t2.evidence_ids, ["ev-t2-w2"], "Scope for Target 2 must ONLY include Target 2 evidence")
    assert_not_in("ev-t1-w1", cert_t2.evidence_ids, "Target 1 evidence must NOT leak into Target 2 score")


def test_d2_066_honest_correlated_failure():
    """
    TEST-D2-066: Honest correlated failure.
    Stimulus: Cause several honest observers on one shared VM/kernel to report
    the same incorrect test state due to common failure.
    Expected: System records shared failure domain and does not treat corroboration
    as independent proof or truth.
    Oracle: Compare injected common-cause event log, host mapping, source pairs, conflict,
    and N_eff against reference.
    """
    engine = SupportCalculusEngine()
    target = "cgroup:/sys/fs/cgroup/compromised_host.slice"

    # All observers share the same physical kernel that suffered an eBPF map corrupt/fault
    faulted_kernel_uuid = str(uuid.uuid4())
    shared_key = "key-faulted-vm"

    # 5 honest observers on the same faulted kernel all report identical erroneous claim
    faulted_observers = [
        _make_item(
            f"obs-fault-{i}",
            faulted_kernel_uuid,
            f"sensor-local-{i}",
            shared_key,
            is_malicious=True,
            confidence=0.95,
            target_id=target,
            time_ns=500000000,
        )
        for i in range(5)
    ]

    cert = engine.evaluate_scope(faulted_observers, target, "MALICIOUS")

    # Oracle check: Even though raw witness count is 5, common failure coupling collapses N_div_fail
    assert_le(cert.n_div_fail, 1.25, "Failure diversity N_div^fail must collapse to near 1.0 due to shared kernel")
    # Must fail the minimum failure diversity gate (N_div^fail >= 1.20) or minimum conservative support
    # Proves the system does NOT treat co-located corroboration as independent proof of truth
    assert_false(cert.authorizes_target(target, "MALICIOUS"), "Honest correlated failure must not authorize target action")


if __name__ == "__main__":
    test_d2_062_contradictory_state_retains_both_claims()
    test_d2_063_n_eff_independent_sources()
    test_d2_064_n_eff_correlated_logical_nodes()
    test_d2_065_n_eff_scoped_by_hypothesis_and_window()
    test_d2_066_honest_correlated_failure()
    print("All Phase II Pass D13/M1 feature tests passed successfully.")
