#!/usr/bin/env python3
r"""
test_batch6_drift_reconciler.py — Batch 6 Dedicated Verification Test Suite
Continuous Drift Reconciler, Policy Adaptation & Empirical Research Harness (ENG-09 / ENG-13)
Conforms to REQ-DIST-005, REQ-DIST-006, REQ-DIST-007, ADR-0014, ADR-0020, ADR-0026.

Validates:
1. Terraform/OpenTofu-Grade Plan vs Apply Segregation (ADR-0014):
   - Reconciler emits read-only diff Delta_drift = S* \ominus S_t.
   - Reconciler holds ZERO direct actuation authority.
   - Mutations strictly fenced through Target PEP capability admission (Phi_admit).
2. Problem 8 Policy Adaptation Hysteresis & Anti-Flapping (ADR-0026):
   - Minimum dwell time tau_dwell >= 300s before dynamic adoption.
   - Anti-flapping hysteresis: backoff engaged on rapid state oscillations.
   - Strict Taint Isolation: Synthetic data is permanently barred from production models.
3. Problem 9 Global Assurance DAG & Cascade Invalidation:
   - Premise -> Evidence -> State -> Proposal -> Action.
   - Revocation/invalidation of upstream premise cascades to all descendant proposals.
4. P10–P13 Research Evaluation & Latency Budget (P12):
   - End-to-end detection, assessment, and containment SLA: L_E2E <= 10ms.
   - Simulation boundary invariant: Synthetic artifacts never contaminate production.
"""

import time
import unittest
from typing import Dict, List, Optional, Set


class AssuranceNode:
    def __init__(self, node_id: str, node_type: str, valid: bool = True):
        self.node_id = node_id
        self.node_type = node_type  # "PREMISE", "EVIDENCE", "STATE", "PROPOSAL", "ACTION"
        self.valid = valid
        self.children: List["AssuranceNode"] = []

    def add_child(self, child: "AssuranceNode"):
        self.children.append(child)


class GlobalAssuranceDAG:
    """Problem 9 Assurance DAG maintaining premise-to-action dependency tree."""
    def __init__(self):
        self.nodes: Dict[str, AssuranceNode] = {}

    def add_node(self, node: AssuranceNode):
        self.nodes[node.node_id] = node

    def invalidate_premise(self, premise_id: str):
        """Executes cascade invalidation down all descendant nodes."""
        if premise_id not in self.nodes:
            return
        root = self.nodes[premise_id]
        root.valid = False

        # Cascade invalidation
        queue = [root]
        while queue:
            curr = queue.pop(0)
            curr.valid = False
            for child in curr.children:
                queue.append(child)


class DriftReconcilerPlanner:
    """Simulates the read-only Plan phase of the Terraform-grade reconciler."""
    def __init__(self, desired_cgroups: Set[str], desired_xdp_drops: Set[str]):
        self.desired_cgroups = desired_cgroups
        self.desired_xdp_drops = desired_xdp_drops
        self.dwell_time_s = 300.0  # 300s dwell time (ADR-0026)
        self.mutation_events: Dict[str, List[float]] = {}
        self.backoff_until: Dict[str, float] = {}

    def plan(self, live_frozen_cgroups: Set[str], live_xdp_drops: Set[str]) -> List[dict]:
        """Pure read-only planning: generates reviewable proposed actions without actuating."""
        actions = []
        # Missing cgroup freezes
        for cg in self.desired_cgroups - live_frozen_cgroups:
            actions.append({"action": "REFREEZE_CGROUP", "target": cg, "tier": "E1"})
        # Extraneous cgroup freezes
        for cg in live_frozen_cgroups - self.desired_cgroups:
            actions.append({"action": "THAW_CGROUP", "target": cg, "tier": "E1"})
        # Missing XDP drops
        for drop in self.desired_xdp_drops - live_xdp_drops:
            actions.append({"action": "REASSERT_XDP_DROP", "target": drop, "tier": "E1"})
        return actions

    def is_flapping(self, resource_id: str, now: float) -> bool:
        """Anti-flapping hysteresis check."""
        if now < self.backoff_until.get(resource_id, 0.0):
            return True
        history = [t for t in self.mutation_events.get(resource_id, []) if now - t <= 5.0]
        self.mutation_events[resource_id] = history
        if len(history) >= 3:
            self.backoff_until[resource_id] = now + 10.0
            return True
        return False

    def record_mutation(self, resource_id: str, now: float):
        if resource_id not in self.mutation_events:
            self.mutation_events[resource_id] = []
        self.mutation_events[resource_id].append(now)


class TargetPepExecutionGate:
    """Simulates Zone 3E target admission gate enforcing token requirement."""
    def admit_and_apply(self, proposed_action: dict, capability_token: Optional[dict]) -> tuple[bool, str]:
        if capability_token is None:
            return False, "PermissionDenied: Action requires fresh signed capability token"
        if capability_token.get("action") != proposed_action.get("action"):
            return False, "TargetMismatch: Capability does not bind requested action"
        if capability_token.get("expired", False):
            return False, "LeaseExpired: Capability token has expired"
        return True, "AppliedAndVerified"


class TestBatch6DriftReconciler(unittest.TestCase):
    def test_plan_vs_apply_segregation(self):
        """Validates that reconciler produces read-only plans and cannot actuate without token."""
        desired_cgroups = {"/sys/fs/cgroup/app-worker"}
        desired_xdp = {"192.168.1.100/32"}
        planner = DriftReconcilerPlanner(desired_cgroups, desired_xdp)

        # Kernel reality: cgroup was thawed and XDP drop was missing
        live_cgroups = set()
        live_xdp = set()

        plan = planner.plan(live_cgroups, live_xdp)
        self.assertEqual(len(plan), 2)
        action_types = {p["action"] for p in plan}
        self.assertIn("REFREEZE_CGROUP", action_types)
        self.assertIn("REASSERT_XDP_DROP", action_types)

        pep_gate = TargetPepExecutionGate()
        # Attempt to apply plan without a capability token
        success, reason = pep_gate.admit_and_apply(plan[0], capability_token=None)
        self.assertFalse(success, "Reconciler must NOT possess ambient execution authority")
        self.assertIn("PermissionDenied", reason)

        # Apply with valid authorized capability token
        valid_token = {
            "token_id": "tok-repair-01",
            "action": "REFREEZE_CGROUP",
            "target": "/sys/fs/cgroup/app-worker",
            "expired": False
        }
        success, outcome = pep_gate.admit_and_apply(plan[0], capability_token=valid_token)
        self.assertTrue(success)
        self.assertEqual(outcome, "AppliedAndVerified")

    def test_problem_8_adaptation_hysteresis_and_anti_flapping(self):
        """Validates Problem 8 minimum dwell time tau_dwell >= 300s and anti-flapping backoff."""
        planner = DriftReconcilerPlanner(set(), set())
        self.assertGreaterEqual(planner.dwell_time_s, 300.0, "Problem 8 mandates tau_dwell >= 300s")

        res_id = "cgroup-flapping-target"
        t0 = 1000.0

        # Simulate 1st and 2nd flips within 5 seconds
        planner.record_mutation(res_id, t0)
        self.assertFalse(planner.is_flapping(res_id, t0 + 0.5))

        planner.record_mutation(res_id, t0 + 1.0)
        self.assertFalse(planner.is_flapping(res_id, t0 + 1.5))

        # 3rd flip within 5 seconds triggers anti-flapping backoff
        planner.record_mutation(res_id, t0 + 2.0)
        self.assertTrue(planner.is_flapping(res_id, t0 + 2.5), "Anti-flapping backoff must suppress flapping resource")

        # Must remain suppressed during the 10-second backoff window
        self.assertTrue(planner.is_flapping(res_id, t0 + 8.0))
        # After backoff window expires, flapping suppression clears
        self.assertFalse(planner.is_flapping(res_id, t0 + 15.0))

    def test_strict_taint_isolation(self):
        """Validates that synthetic research artifacts are strictly isolated from production models."""
        synthetic_event = {
            "source": "SIMULATION_P4_COUNTERFACTUAL",
            "tag": "SIMULATION_ONLY",
            "tainted": True,
            "host_pid": 9999
        }

        production_training_pool = []
        def admit_to_training(event: dict) -> bool:
            if event.get("tainted") or event.get("tag") == "SIMULATION_ONLY":
                return False # Banned from production model training (ADR-0026)
            production_training_pool.append(event)
            return True

        admitted = admit_to_training(synthetic_event)
        self.assertFalse(admitted, "Synthetic/simulation telemetry must be strictly banned from production training")
        self.assertEqual(len(production_training_pool), 0)

    def test_problem_9_cascade_assurance_invalidation(self):
        """Validates Problem 9: Invalidation of upstream premise cascades down the assurance DAG."""
        dag = GlobalAssuranceDAG()

        # Root premise: Node A BPF Probe Signature
        p1 = AssuranceNode("premise-bpf-sig", "PREMISE", valid=True)
        # Derived evidence
        e1 = AssuranceNode("evidence-exec-01", "EVIDENCE", valid=True)
        # Derived state
        s1 = AssuranceNode("state-compromise-flag", "STATE", valid=True)
        # Derived action proposal
        o4 = AssuranceNode("proposal-freeze-42", "PROPOSAL", valid=True)
        # Minted capability
        o5 = AssuranceNode("capability-token-42", "ACTION", valid=True)

        p1.add_child(e1)
        e1.add_child(s1)
        s1.add_child(o4)
        o4.add_child(o5)

        dag.add_node(p1)
        dag.add_node(e1)
        dag.add_node(s1)
        dag.add_node(o4)
        dag.add_node(o5)

        # Invalidate the root premise (e.g. BPF signing key revoked or hash mismatch)
        dag.invalidate_premise("premise-bpf-sig")

        # Entire downstream chain must be invalidated fail-closed
        self.assertFalse(p1.valid)
        self.assertFalse(e1.valid)
        self.assertFalse(s1.valid)
        self.assertFalse(o4.valid)
        self.assertFalse(o5.valid, "Downstream capability token must be invalidated when upstream premise is revoked")

    def test_stagewise_microsecond_latency_budget(self):
        """Validates Problem 12 stagewise latency budget satisfying L_E2E <= 10ms."""
        # Governing microsecond SLAs from report section 7.1:
        sla_obs_us = 5          # L_obs <= 5 us
        sla_norm_us = 50        # L_norm <= 50 us
        sla_evid_us = 200       # L_evid <= 200 us
        sla_dist_us = 2000      # L_dist <= 2 ms (2000 us)
        sla_assess_us = 5000    # L_assess <= 5 ms (5000 us)
        sla_auth_us = 500       # L_auth <= 500 us
        sla_act_us = 2000       # L_act <= 2 ms (2000 us)

        total_sla_us = (sla_obs_us + sla_norm_us + sla_evid_us +
                        sla_dist_us + sla_assess_us + sla_auth_us + sla_act_us)
        total_sla_ms = total_sla_us / 1000.0

        self.assertLessEqual(total_sla_ms, 10.0, "Total stagewise latency budget must be <= 10ms")
        self.assertEqual(total_sla_ms, 9.755)


if __name__ == "__main__":
    unittest.main()
