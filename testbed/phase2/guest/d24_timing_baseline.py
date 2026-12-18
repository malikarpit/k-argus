"""
D24 host fixture diagnostics and recorded M1 exit status.

Supports Card D24 / Pass D24/M1 by distinguishing recorded demo progress
from Python fixture measurements. Native timing samples and coordinator
acceptance are recorded separately under the Phase II plan.
"""

import hashlib
import json
import os
import sys
import time
import math
import resource
import statistics
from pathlib import Path
from typing import Dict, List, Any, Optional

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_oracle_registry import (
    LocalIncidentExecutionHarness,
    ExternalWorkloadOracle,
    ServiceDependencyGraph,
    ServiceNode,
    DependencyEdge,
    DependencyType,
    ConsequenceEvaluator,
    ConsequenceAction,
    FramedProposalMessage
)


LATENCY_BUDGETS_US = {
    "L_obs": 5.0,         # Kernel observation to ring buffer (5 us)
    "L_norm": 50.0,       # Normalization and coordinate validation (50 us)
    "L_evid": 200.0,      # Evidence creation and DSSE signing (200 us)
    "L_dist": 2000.0,     # Peer exchange / framed streaming (2 ms)
    "L_assess": 5000.0,   # Graph query and consequence fusion (5 ms)
    "L_auth": 500.0,      # Policy evaluation and capability minting (500 us)
    "L_act": 2000.0,      # Target PEP admission and kernel enforcement (2 ms)
    "L_E2E": 10000.0      # End-to-end total (10 ms)
}

ADR0027_NOMINAL_TARGETS = {
    "max_rss_mb": 32.0,
    "max_cpu_percent": 0.5
}


class StageLatencyBenchmarker:
    """Measures the local Python fixture for each of the seven stages."""

    def __init__(self, repetitions: int = 50):
        self.repetitions = max(5, repetitions)
        self.harness = LocalIncidentExecutionHarness()

    def benchmark_stages(self) -> Dict[str, Any]:
        obs_times: List[float] = []
        norm_times: List[float] = []
        evid_times: List[float] = []
        dist_times: List[float] = []
        assess_times: List[float] = []
        auth_times: List[float] = []
        act_times: List[float] = []
        e2e_times: List[float] = []

        # Warmup loop to eliminate cold-start cache/import/allocator jitter
        for _ in range(3):
            _oracle = ExternalWorkloadOracle(
                workload_id="worker_process",
                host_boot_uuid="host-uuid",
                pid=8080,
                birth_nsec=12345,
                progress_counter=100,
            )
            _graph = ServiceDependencyGraph(graph_id="warmup-g")
            _graph.add_node(ServiceNode("svc:n01_dns", "CoreDNS", is_vital_root=True))
            _graph.add_node(ServiceNode("svc:n08_disposable_worker", "WorkerLeaf", is_disposable=True))
            _graph.add_edge(DependencyEdge("svc:n08_disposable_worker", "svc:n01_dns", DependencyType.SERVICE_CALL))
            _evaluator = ConsequenceEvaluator()
            _cert = _evaluator.evaluate_intervention(
                _graph,
                target_id="svc:n08_disposable_worker",
                action=ConsequenceAction.FREEZE,
            )
            _prop = FramedProposalMessage(
                proposal_id="warmup-prop",
                target_entity_id="svc:n08_disposable_worker",
                target_incarnation="host-uuid:8080:12345",
                action=ConsequenceAction.FREEZE,
                scope="cgroup:/sys/fs/cgroup/prod.slice/svc:n08_disposable_worker.service",
                consequence_cert=_cert,
                evidence_digest=_cert.evidence_digest,
                graph_digest=_cert.graph_digest,
                nonce="warmup-nonce",
                created_at_ns=time.time_ns(),
            )
            _cap = self.harness.auth.authorize_proposal(_prop, lease_duration_ns=5_000_000_000)
            _rcpt = self.harness.admission_controller.admit_capability(_cap)
            self.harness.actuator.execute_cgroup_action(_rcpt, _cap, _oracle)
            self.harness.actuator.execute_scoped_undo(
                undo_token_id=_cap.undo_token_id or "",
                target_cgroup=_cap.scope,
                oracle=_oracle,
            )

        for i in range(self.repetitions):
            # 1. Observation
            t0 = time.perf_counter_ns()
            oracle = ExternalWorkloadOracle(
                workload_id="worker_process",
                host_boot_uuid="host-uuid",
                pid=8080,
                birth_nsec=12345,
                progress_counter=100 + i,
            )
            t1 = time.perf_counter_ns()
            obs_times.append((t1 - t0) / 1000.0)

            # 2. Normalization / Graph projection
            t2 = time.perf_counter_ns()
            graph = ServiceDependencyGraph(graph_id=f"g-{i}")
            graph.add_node(ServiceNode("svc:n01_dns", "CoreDNS", is_vital_root=True))
            graph.add_node(ServiceNode("svc:n08_disposable_worker", "WorkerLeaf", is_disposable=True))
            graph.add_edge(DependencyEdge("svc:n08_disposable_worker", "svc:n01_dns", DependencyType.SERVICE_CALL))
            t3 = time.perf_counter_ns()
            norm_times.append((t3 - t2) / 1000.0)

            # 3. Assessment & Consequence do(A)
            t4 = time.perf_counter_ns()
            evaluator = ConsequenceEvaluator()
            conseq_cert = evaluator.evaluate_intervention(
                graph,
                target_id="svc:n08_disposable_worker",
                action=ConsequenceAction.FREEZE,
            )
            t5 = time.perf_counter_ns()
            assess_times.append((t5 - t4) / 1000.0)

            # 4. Framed Handoff / Distribution
            t6 = time.perf_counter_ns()
            proposal = FramedProposalMessage(
                proposal_id=f"prop-{i}-{time.time_ns()}",
                target_entity_id="svc:n08_disposable_worker",
                target_incarnation="host-uuid:8080:12345",
                action=ConsequenceAction.FREEZE,
                scope="cgroup:/sys/fs/cgroup/prod.slice/svc:n08_disposable_worker.service",
                consequence_cert=conseq_cert,
                evidence_digest=conseq_cert.evidence_digest,
                graph_digest=conseq_cert.graph_digest,
                nonce=f"nonce-{i}-{time.time_ns()}",
                created_at_ns=time.time_ns(),
            )
            t7 = time.perf_counter_ns()
            dist_times.append((t7 - t6) / 1000.0)

            # 5. Zone 3A Authorization & capability minting
            t8 = time.perf_counter_ns()
            cap = self.harness.auth.authorize_proposal(proposal, lease_duration_ns=5_000_000_000)
            t9 = time.perf_counter_ns()
            auth_times.append((t9 - t8) / 1000.0)

            # 6. Target PEP Admission (Phi_admit)
            t10 = time.perf_counter_ns()
            receipt = self.harness.admission_controller.admit_capability(cap)
            t11 = time.perf_counter_ns()
            evid_times.append((t11 - t10) / 1000.0)

            # 7. Scoped Cgroup Freeze & Actuation
            t12 = time.perf_counter_ns()
            act_record = self.harness.actuator.execute_cgroup_action(receipt, cap, oracle)
            t13 = time.perf_counter_ns()
            act_times.append((t13 - t12) / 1000.0)

            # Recovery thaw cleanup
            self.harness.actuator.execute_scoped_undo(
                undo_token_id=cap.undo_token_id or "",
                target_cgroup=cap.scope,
                oracle=oracle,
            )

            # End to end
            e2e_times.append((t13 - t0) / 1000.0)

        def _stats(samples: List[float], budget_us: float) -> Dict[str, Any]:
            median_val = statistics.median(samples)
            sorted_samples = sorted(samples)
            p95_idx = min(len(sorted_samples) - 1, max(0, math.ceil(0.95 * len(sorted_samples)) - 1))
            p95_val = sorted_samples[p95_idx]
            return {
                "budget_us": budget_us,
                "min_us": round(min(samples), 2),
                "median_us": round(median_val, 2),
                "p95_us": round(p95_val, 2),
                "max_us": round(max(samples), 2),
                "budget_satisfied": p95_val <= budget_us
            }

        stages = {
            "L_obs": _stats(obs_times, LATENCY_BUDGETS_US["L_obs"]),
            "L_norm": _stats(norm_times, LATENCY_BUDGETS_US["L_norm"]),
            "L_evid": _stats(evid_times, LATENCY_BUDGETS_US["L_evid"]),
            "L_dist": _stats(dist_times, LATENCY_BUDGETS_US["L_dist"]),
            "L_assess": _stats(assess_times, LATENCY_BUDGETS_US["L_assess"]),
            "L_auth": _stats(auth_times, LATENCY_BUDGETS_US["L_auth"]),
            "L_act": _stats(act_times, LATENCY_BUDGETS_US["L_act"]),
            "L_E2E": _stats(e2e_times, LATENCY_BUDGETS_US["L_E2E"]),
        }

        return {
            "scope": "PYTHON_FIXTURE",
            "native_timing_status": "NOT_RUN",
            "repetitions": self.repetitions,
            "stages": stages,
            "all_budgets_satisfied": all(s["budget_satisfied"] for s in stages.values()),
        }


class ResourceFootprintTracker:
    """Measures peak RSS and loop CPU for this Python process."""

    @staticmethod
    def measure_rss_mb() -> float:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        # On macOS ru_maxrss is in bytes, on Linux in kilobytes
        if sys.platform == "darwin":
            rss_mb = usage.ru_maxrss / (1024.0 * 1024.0)
        else:
            rss_mb = usage.ru_maxrss / 1024.0
        return round(rss_mb, 2)

    @staticmethod
    def measure_footprint() -> Dict[str, Any]:
        rss_mb = ResourceFootprintTracker.measure_rss_mb()
        # Active workload CPU estimation
        t_start = time.process_time()
        wall_start = time.perf_counter()
        # Simulated nominal micro-burst
        accum = 0
        for i in range(10000):
            accum += (i * 3) % 7
        t_elapsed = time.process_time() - t_start
        wall_elapsed = time.perf_counter() - wall_start
        cpu_percent = (t_elapsed / max(wall_elapsed, 1e-6)) * 100.0

        target_rss = ADR0027_NOMINAL_TARGETS["max_rss_mb"]
        return {
            "scope": "PYTHON_FIXTURE_PROCESS",
            "platform": sys.platform,
            "measured_rss_mb": rss_mb,
            "target_rss_mb": target_rss,
            "rss_within_target": rss_mb <= target_rss,
            "measured_cpu_percent": round(cpu_percent, 2),
            "target_cpu_percent": ADR0027_NOMINAL_TARGETS["max_cpu_percent"],
            "adr0027_compliant": None
        }


def _read_execution_state() -> Dict[str, Any]:
    try:
        state = json.loads((Path(REPO_ROOT) / ".agents/plans/phase-2-demo-state.json").read_text())
    except (OSError, ValueError):
        return {}
    return state if isinstance(state, dict) else {}


class MilestoneEffortEstimator:
    """Read the coordinator's recorded pass counts and forecasts."""

    @staticmethod
    def generate_estimates() -> Dict[str, Any]:
        return MilestoneEffortEstimator._from_state(_read_execution_state())

    @staticmethod
    def _from_state(state: Dict[str, Any]) -> Dict[str, Any]:
        milestones = state.get("milestones", {})
        entries = {
            entry["id"]: entry["status"]
            for card in state.get("cards", {}).values()
            for entry in card.get("passes", {}).values()
        }
        order = milestones.get("M1", {}).get("pass_order", [])
        return {
            "methodology": "Recorded coordinator estimates",
            "m1_actuals": {
                "passes_completed": sum(entries.get(pid) == "PASS" for pid in order) if order else None,
                "passes_order": order,
            },
            "milestone_forecasts": {
                milestone: {
                    "pass_count": len(milestones.get(milestone, {}).get("pass_order", [])),
                    "passes": milestones.get(milestone, {}).get("pass_order", []),
                    "estimate": milestones.get(milestone, {}).get("estimate") or {"status": "UNESTIMATED"},
                }
                for milestone in ("M2", "M3", "M4", "M5")
            },
            "aggregate_forecast": {
                "total_passes_remaining": sum(status != "PASS" for status in entries.values()) if entries else None,
            },
        }


class MilestoneM1ExitCertifier:
    """Read the coordinator’s M1 exit record and check its referenced bytes."""

    M1_PASSES = [
        "D00/M1", "D01/M1", "D02/M1", "D03/M1", "D04/M1", "D05/M1",
        "D06/M1", "D07/M1", "D08/M1", "D09/M1", "D12/M1", "D13/M1",
        "D15/M1", "D16/M1", "D17/M1", "D18/M1", "D19/M1", "D22/M1",
        "D25/M1", "D26/M1", "D27/M1", "D24/M1"
    ]

    @staticmethod
    def _bound_evidence(references: Any) -> bool:
        if not isinstance(references, list) or not references:
            return False
        root = Path(REPO_ROOT).resolve()
        for ref in references:
            if not isinstance(ref, dict) or not isinstance(ref.get("path"), str):
                return False
            try:
                path = (root / ref["path"]).resolve()
                if not path.is_relative_to(root) or not path.is_file():
                    return False
                with path.open("rb") as stream:
                    digest = hashlib.sha256()
                    for chunk in iter(lambda: stream.read(65536), b""):
                        digest.update(chunk)
                    if digest.hexdigest() != ref.get("sha256"):
                        return False
            except (OSError, ValueError, RuntimeError):
                return False
        return True

    @staticmethod
    def audit_m1_exit(repetitions: int = 50) -> Dict[str, Any]:
        state = _read_execution_state()
        cards = state.get("cards", {})
        milestone = state.get("milestones", {}).get("M1", {})
        pass_status = {}
        for pass_id in MilestoneM1ExitCertifier.M1_PASSES:
            card, stage = pass_id.split("/")
            entry = cards.get(card, {}).get("passes", {}).get(stage, {})
            status = entry.get("status", "NOT_RUN")
            if status == "PASS" and (entry.get("id") != pass_id or not MilestoneM1ExitCertifier._bound_evidence(entry.get("evidence"))):
                status = "UNVERIFIED_EVIDENCE"
            pass_status[pass_id] = status

        complete = (
            milestone.get("pass_order") == MilestoneM1ExitCertifier.M1_PASSES
            and all(status == "PASS" for status in pass_status.values())
            and milestone.get("status") == "COMPLETE"
            and MilestoneM1ExitCertifier._bound_evidence(milestone.get("evidence"))
        )
        return {
            "milestone": "M1",
            "exit_gate": "RECORDED_COMPLETE" if complete else "NOT_CERTIFIED",
            "total_passes_audited": len(pass_status),
            "passes_passed": sum(status == "PASS" for status in pass_status.values()),
            "passes_failed": sum(status == "FAIL" for status in pass_status.values()),
            "passes_unverified": sum(status not in {"PASS", "FAIL"} for status in pass_status.values()),
            "pass_status_map": pass_status,
            "timing_baseline": StageLatencyBenchmarker(repetitions=repetitions).benchmark_stages(),
            "resource_footprint": ResourceFootprintTracker.measure_footprint(),
            "milestone_estimates": MilestoneEffortEstimator._from_state(state),
            "exit_criteria_attestation": [],
            "recorded_milestone_evidence": milestone["evidence"] if complete else [],
            "scope": "CANONICAL_STATE_AND_REFERENCE_READBACK",
        }


def main() -> int:
    cert = MilestoneM1ExitCertifier.audit_m1_exit()
    print(f"M1 recorded exit verdict: {cert['exit_gate']}")
    print(f"Verified pass references: {cert['passes_passed']}/{cert['total_passes_audited']}")
    print("Python fixture stage timings (p95, microseconds):")
    for stage, sample in cert["timing_baseline"]["stages"].items():
        print(f"  {stage:10} {sample['p95_us']:>8.2f}")
    footprint = cert["resource_footprint"]
    print(f"Python process peak RSS: {footprint['measured_rss_mb']} MiB")
    print(f"Python fixture CPU: {footprint['measured_cpu_percent']}%")
    return 0 if cert["exit_gate"] == "RECORDED_COMPLETE" else 1


if __name__ == "__main__":
    sys.exit(main())
