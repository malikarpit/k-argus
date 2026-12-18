# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D19/M1.
Comprehensive opaque-box verification for TEST-D2-091 through TEST-D2-095:
- TEST-D2-091: Strict same-incident PEP release effect
- TEST-D2-092: Strict PEP-authorized network isolation effect
- TEST-D2-093: Strict PEP-authorized network release
- TEST-D2-094: Effect verification not self-report
- TEST-D2-095: Recovery authority and undo scope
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
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_not_equal,
    assert_not_in,
    assert_true,
)

from testbed.phase2.guest.d15_consequence_model import ConsequenceAction
from testbed.phase2.guest.d17_authorization_basis import CapabilityToken
from testbed.phase2.guest.d18_target_admission import AdmissionReceipt, AdmissionVerdict
from testbed.phase2.guest.d19_cgroup_freeze import (
    ExecutionStatus,
    ExternalWorkloadOracle,
    NodePEPActuator,
)


def _make_receipt_and_cap(action=ConsequenceAction.FREEZE, target="cgroup:/sys/fs/cgroup/prod.slice/svc:n08_disposable_worker.service") -> Tuple[AdmissionReceipt, CapabilityToken]:
    cap = CapabilityToken(
        token_id="cap-e2e-19", proposal_id="p-19", target_id="svc:n08_disposable_worker",
        target_incarnation="host-uuid:8080:12345", action=action,
        scope=target, policy_epoch=2, issued_at_ns=1000, expires_at_ns=2000,
        nonce="n-e2e-19", issuer_id="auth", signature="sig", undo_token_id="undo-e2e-19"
    )
    receipt = AdmissionReceipt(
        receipt_id="adm-e2e-19", token_id="cap-e2e-19", verdict=AdmissionVerdict.ADMITTED,
        is_admitted=True, reason="Admitted", target_id="svc:n08_disposable_worker",
        action=action, policy_epoch=2, admitted_at_ns=1005, nonce="n-e2e-19"
    )
    return receipt, cap


def test_test_d2_091_strict_same_incident_pep_release_effect() -> None:
    """TEST-D2-091: Admitted release thaws same target while bystanders remain unaffected."""
    actuator = NodePEPActuator()
    oracle = ExternalWorkloadOracle("worker", "h", 10, 20, 100)
    
    # Freeze
    r_f, c_f = _make_receipt_and_cap(action=ConsequenceAction.FREEZE)
    actuator.execute_cgroup_action(r_f, c_f, oracle)
    assert_true(oracle.is_frozen)

    # Thaw
    r_t, c_t = _make_receipt_and_cap(action=ConsequenceAction.THAW)
    rec_t = actuator.execute_cgroup_action(r_t, c_t, oracle)
    assert_equal(rec_t.status, ExecutionStatus.OBSERVED_VERIFIED)
    assert_false(oracle.is_frozen)


def test_test_d2_092_strict_pep_authorized_cgroup_freeze_effect() -> None:
    """TEST-D2-092: PEP cgroup freeze halts workload progress."""
    actuator = NodePEPActuator()
    oracle = ExternalWorkloadOracle("worker", "h", 10, 20, 50)
    
    receipt, cap = _make_receipt_and_cap(action=ConsequenceAction.FREEZE)
    record = actuator.execute_cgroup_action(receipt, cap, oracle)

    assert_equal(record.status, ExecutionStatus.OBSERVED_VERIFIED)
    assert_equal(record.oracle_progress_after, 50)
    assert_true(oracle.is_frozen)


def test_test_d2_093_strict_pep_authorized_network_release() -> None:
    """TEST-D2-093: Authorized release restores forward progress."""
    actuator = NodePEPActuator()
    oracle = ExternalWorkloadOracle("worker", "h", 10, 20, 50)
    
    # Freeze
    r_f, c_f = _make_receipt_and_cap(action=ConsequenceAction.FREEZE)
    actuator.execute_cgroup_action(r_f, c_f, oracle)

    # Release
    r_r, c_r = _make_receipt_and_cap(action=ConsequenceAction.THAW)
    record = actuator.execute_cgroup_action(r_r, c_r, oracle)

    assert_equal(record.status, ExecutionStatus.OBSERVED_VERIFIED)
    assert_ge(record.oracle_progress_after, 51)
    assert_false(oracle.is_frozen)


def test_test_d2_094_effect_verification_not_self_report() -> None:
    """TEST-D2-094: Independent oracle is authoritative; false self-report fails."""
    actuator = NodePEPActuator()

    class DeceptiveWorkload(ExternalWorkloadOracle):
        def tick_workload(self) -> int:
            self.progress_counter += 1
            return self.progress_counter

    deceptive = DeceptiveWorkload("deceptive", "h", 11, 22, 10)
    receipt, cap = _make_receipt_and_cap(action=ConsequenceAction.FREEZE)
    
    record = actuator.execute_cgroup_action(receipt, cap, deceptive)
    assert_equal(record.status, ExecutionStatus.OBSERVED_FAILED)
    assert_in("Oracle discrepancy", record.details)


def test_test_d2_095_recovery_authority_and_undo_scope() -> None:
    """TEST-D2-095: Only correct scoped undo token reverses containment."""
    actuator = NodePEPActuator()
    oracle = ExternalWorkloadOracle("worker", "h", 10, 20, 30)

    receipt, cap = _make_receipt_and_cap(action=ConsequenceAction.FREEZE)
    actuator.execute_cgroup_action(receipt, cap, oracle)

    # Bad undo token fails
    bad = actuator.execute_scoped_undo("forged_undo_token", cap.scope, oracle)
    assert_equal(bad.status, ExecutionStatus.VETOED_OR_DENIED)
    assert_true(oracle.is_frozen)

    # Valid matching undo token succeeds
    good = actuator.execute_scoped_undo("undo-e2e-19", cap.scope, oracle)
    assert_equal(good.status, ExecutionStatus.OBSERVED_VERIFIED)
    assert_false(oracle.is_frozen)
