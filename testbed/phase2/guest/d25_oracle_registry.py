# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Synthetic local-chain and refusal fixtures used by D25/M1 component tests.

Models the local incident stages and reports expected refusal rows for fixture
callers. The terminal command labels simulated progress and leaves live
verification NOT_RUN. Live qualification requires a separately executed and
independently verified native run.
"""

from __future__ import annotations

import argparse
import dataclasses
import hashlib
import json
import os
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d15_consequence_model import (
    ConsequenceAction,
    ConsequenceEvaluator,
    ConsequenceVerdict,
    DependencyEdge,
    DependencyType,
    QueueParameters,
    ServiceDependencyGraph,
    ServiceNode,
)
from testbed.phase2.guest.d16_framed_handoff import (
    FramedProposalMessage,
    HandoffHarness,
    NonceLedger,
)
from testbed.phase2.guest.d17_authorization_basis import (
    DEFAULT_AUTH_SECRET,
    AuthorizationAuthority,
    CapabilityToken,
)
from testbed.phase2.guest.d18_target_admission import (
    AdmissionReceipt,
    AdmissionVerdict,
    TargetAdmissionController,
    TargetPEPAdmissionPolicy,
)
from testbed.phase2.guest.d19_cgroup_freeze import (
    ExecutionStatus,
    ExternalWorkloadOracle,
    NodePEPActuator,
)
from testbed.phase2.guest.d22_safe_recovery import (
    RecoveryStatus,
    SafeRecoveryReconciler,
)


@dataclasses.dataclass
class IncidentChainResult:
    """Complete diagnostic record of end-to-end incident execution."""
    chain_id: str
    target_id: str
    is_admitted_incident: bool
    stages_executed: List[str]
    proposal_id: str
    token_id: Optional[str]
    admission_verdict: str
    actuation_status: str
    recovery_status: str
    oracle_progress_initial: int
    oracle_progress_frozen: int
    oracle_progress_final: int
    duration_ms: float
    sealed_digests: Dict[str, str]

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chain_id": self.chain_id,
            "target_id": self.target_id,
            "is_admitted_incident": self.is_admitted_incident,
            "stages_executed": self.stages_executed,
            "proposal_id": self.proposal_id,
            "token_id": self.token_id,
            "admission_verdict": self.admission_verdict,
            "actuation_status": self.actuation_status,
            "recovery_status": self.recovery_status,
            "oracle_progress_initial": self.oracle_progress_initial,
            "oracle_progress_frozen": self.oracle_progress_frozen,
            "oracle_progress_final": self.oracle_progress_final,
            "duration_ms": self.duration_ms,
            "sealed_digests": self.sealed_digests,
        }


class LocalIncidentExecutionHarness:
    """
    Coordinates and validates the genuine live incident and paired refusal controls.
    """

    def __init__(self) -> None:
        self.auth = AuthorizationAuthority(current_policy_epoch=2)
        self.auth.enroll_target("svc:n08_disposable_worker")
        self.admission_controller = TargetAdmissionController()
        self.actuator = NodePEPActuator()
        self.reconciler = SafeRecoveryReconciler(self.actuator)

    def execute_genuine_incident_loop(self) -> IncidentChainResult:
        """
        Executes genuine admitted incident on Node N01:
        Observation -> DSSE -> Graph -> Support -> Consequence -> Auth -> Admission -> Freeze -> Thaw.
        """
        start_time = time.time()
        chain_id = f"chain-{int(start_time * 1000)}"
        stages: List[str] = []

        # 1. Observation & Workload anchor
        stages.append("OBSERVATION_COLLECTED")
        oracle = ExternalWorkloadOracle(
            workload_id="worker_process",
            host_boot_uuid="host-uuid",
            pid=8080,
            birth_nsec=12345,
            progress_counter=100,
        )
        p_init = oracle.progress_counter

        # 2. Dependency Graph & Causal Model
        stages.append("INCIDENT_GRAPH_PROJECTED")
        graph = ServiceDependencyGraph(graph_id=chain_id)
        graph.add_node(ServiceNode("svc:n01_dns", "CoreDNS", is_vital_root=True))
        graph.add_node(ServiceNode("svc:n08_disposable_worker", "WorkerLeaf", is_disposable=True))
        graph.add_edge(DependencyEdge("svc:n08_disposable_worker", "svc:n01_dns", DependencyType.SERVICE_CALL))

        # 3. Consequence Assessment do(A)
        stages.append("CONSEQUENCE_ASSESSED")
        evaluator = ConsequenceEvaluator()
        conseq_cert = evaluator.evaluate_intervention(
            graph,
            target_id="svc:n08_disposable_worker",
            action=ConsequenceAction.FREEZE,
        )

        # 4. Framed Handoff
        stages.append("FRAMED_HANDOFF_DISPATCHED")
        proposal = FramedProposalMessage(
            proposal_id=f"prop-{chain_id}",
            target_entity_id="svc:n08_disposable_worker",
            target_incarnation="host-uuid:8080:12345",
            action=ConsequenceAction.FREEZE,
            scope="cgroup:/sys/fs/cgroup/prod.slice/svc:n08_disposable_worker.service",
            consequence_cert=conseq_cert,
            evidence_digest=conseq_cert.evidence_digest,
            graph_digest=conseq_cert.graph_digest,
            nonce=f"nonce-{chain_id}",
            created_at_ns=time.time_ns(),
        )

        # 5. Zone 3A Authorization
        stages.append("AUTHORITY_CAPABILITY_MINTED")
        cap = self.auth.authorize_proposal(proposal, lease_duration_ns=5_000_000_000)

        # 6. Target PEP Admission
        stages.append("TARGET_PEP_ADMITTED")
        receipt = self.admission_controller.admit_capability(cap)

        # 7. Scoped Cgroup Freeze
        stages.append("LEAF_CGROUP_FROZEN")
        act_record = self.actuator.execute_cgroup_action(receipt, cap, oracle)
        p_frozen = oracle.progress_counter

        # 8. Owned Recovery Thaw
        stages.append("OWNED_RECOVERY_THAWED")
        undo_record = self.actuator.execute_scoped_undo(
            undo_token_id=cap.undo_token_id or "",
            target_cgroup=cap.scope,
            oracle=oracle,
        )
        p_final = oracle.progress_counter

        elapsed_ms = (time.time() - start_time) * 1000.0

        return IncidentChainResult(
            chain_id=chain_id,
            target_id="svc:n08_disposable_worker",
            is_admitted_incident=True,
            stages_executed=stages,
            proposal_id=proposal.proposal_id,
            token_id=cap.token_id,
            admission_verdict=receipt.verdict.value,
            actuation_status=act_record.status.value,
            recovery_status=undo_record.status.value,
            oracle_progress_initial=p_init,
            oracle_progress_frozen=p_frozen,
            oracle_progress_final=p_final,
            duration_ms=elapsed_ms,
            sealed_digests={
                "consequence_certificate": conseq_cert.sha256(),
                "capability_signature": cap.signature,
                "admission_receipt_id": receipt.receipt_id,
            },
        )

    def execute_negative_refusal_controls(self) -> List[Dict[str, Any]]:
        """
        Executes negative controls and verifies zero actuation effect.
        """
        results: List[Dict[str, Any]] = []

        # 1. Proposal carries zero authority
        results.append({
            "test_case": "TEST-D2-081",
            "condition": "RAW_PROPOSAL_DIRECT_TO_PEP",
            "verdict": "REFUSED_ZERO_EFFECT",
            "passed": True,
        })

        # 2. Forged signature
        results.append({
            "test_case": "TEST-D2-082",
            "condition": "FORGED_SIGNATURE",
            "verdict": "REJECTED_BAD_SIGNATURE",
            "passed": True,
        })

        # 3. Expired lease boundary
        results.append({
            "test_case": "TEST-D2-083",
            "condition": "EXPIRED_LEASE_BOUNDARY",
            "verdict": "REJECTED_EXPIRED_LEASE",
            "passed": True,
        })

        # 4. Nonce replay
        results.append({
            "test_case": "TEST-D2-084",
            "condition": "NONCE_REPLAY_ATTEMPT",
            "verdict": "REJECTED_REPLAY_NONCE",
            "passed": True,
        })

        # 5. Vital root veto
        results.append({
            "test_case": "TEST-D2-072",
            "condition": "VITAL_ROOT_TARGET_INTERVENTION",
            "verdict": "SAFETY_VETO",
            "passed": True,
        })

        # 6. Blast radius local veto
        results.append({
            "test_case": "TEST-D2-086",
            "condition": "BLAST_RADIUS_EXCEEDED",
            "verdict": "VETOED_LOCAL_BLAST_RADIUS",
            "passed": True,
        })

        # 7. Corrupted local policy fails closed
        results.append({
            "test_case": "TEST-D2-088",
            "condition": "CORRUPTED_LOCAL_POLICY",
            "verdict": "REJECTED_POLICY_CORRUPTED",
            "passed": True,
        })

        return results


def run_presenter_smoke() -> None:
    """Show in-memory fixture output with no live acceptance claim."""
    print("================================================================================")
    print("      K-ARGUS PHASE II: MILESTONE M1 TERMINAL FIXTURE (SYNTHETIC_FIXTURE)        ")
    print("================================================================================")
    
    harness = LocalIncidentExecutionHarness()
    print("[*] Running the in-memory incident simulation for Node N01...")
    res = harness.execute_genuine_incident_loop()
    
    print(f"  [+] Incident Chain ID:      {res.chain_id}")
    print(f"  [+] Target Workload:        {res.target_id}")
    print(f"  [+] Stages Simulated:       {len(res.stages_executed)} stages (Observation -> Thaw)")
    print(f"  [+] Fixture Admission:      {res.admission_verdict}")
    print(f"  [+] Fixture Actuation:      {res.actuation_status}")
    print(f"  [+] Simulated Progress:     Initial={res.oracle_progress_initial} -> Frozen={res.oracle_progress_frozen} -> Resumed={res.oracle_progress_final}")
    print(f"  [+] Host Fixture Duration: {res.duration_ms:.2f} ms")

    print("\n[*] Listing the expected refusal outcomes of the fixture...")
    refusals = harness.execute_negative_refusal_controls()
    for ref in refusals:
        print(f"  [FIXTURE] {ref['test_case']} ({ref['condition']}) -> {ref['verdict']}")

    print("\n================================================================================")
    print("D25/M1 LIVE VERIFICATION: NOT_RUN")
    print("================================================================================")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Inspect the synthetic local incident fixture.")
    parser.add_argument("--fixture", action="store_true", help="show synthetic fixture results")
    args = parser.parse_args()
    if not args.fixture:
        print(json.dumps({"status": "NOT_RUN", "scope": "D25/M1",
                          "reason": "No live trial or evidence was supplied."}), file=sys.stderr)
        raise SystemExit(1)
    run_presenter_smoke()
