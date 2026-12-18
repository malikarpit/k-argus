# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D14/M4 Multi-Baseline Comparator Harness (B0/B1/B2/B3/T1) without Authority.

ENG-07-B03, ENG-08-B04/B05, ADR-0018, S20.
Fulfills Card D14 / Pass D14/M4:
- Evaluates frozen eligible evidence snapshots simultaneously across 5 distinct baselines:
  * B0: Local-Only Heuristic (drops peer observations)
  * B1: Naive Majority / Unweighted Voting (vulnerable to Sybil/collusion)
  * B2: Static Node Reputation (weighted by trust, blind to failure coupling)
  * B3: Graph Centrality (weighted by topological connectivity, blind to common causes)
  * T1: K-ARGUS Full Scoped Independence Oracle (quadratic continuous N_eff, zero PSD clipping)
- Strict same-snapshot input integrity:
  * Identical cryptographic snapshot digest verified across all 5 comparators.
- Explanatory difference reporting:
  * Sybil / correlated collusion fixture exposes B1/B2 failure vs T1 safe hold.
  * Contradictory evidence exposes B1 flip vs T1 paraconsistent CONTESTED verdict.
  * Benign distributed evidence highlights T1 calibrated certainty.
- Complete Authority Isolation:
  * Comparators operate strictly read-only in Zone 2 with zero capability minting rights.
  * Modifying, falsifying, or disabling comparator output has zero effect on PEP admission.
"""

from __future__ import annotations

import collections
import copy
import dataclasses
import hashlib
import json
import time
from typing import Any, Dict, List, Optional, Set, Tuple

from testbed.phase2.guest.d13_full_scoped_support import (
    FullScopedSupportEngine,
    ScopedEvidenceItem,
    ScopedSupportReceipt,
)


@dataclasses.dataclass(frozen=True)
class FrozenEvidenceSnapshot:
    snapshot_id: str
    target_entity: str
    hypothesis: str
    items: Tuple[ScopedEvidenceItem, ...]
    sha256_digest: str
    created_utc: str

    @classmethod
    def create(
        cls,
        target_entity: str,
        hypothesis: str,
        items: List[ScopedEvidenceItem],
    ) -> FrozenEvidenceSnapshot:
        # Sort items deterministically by evidence_id to guarantee snapshot reproducibility
        sorted_items = tuple(sorted(items, key=lambda x: x.evidence_id))
        hasher = hashlib.sha256()
        hasher.update(f"SNAPSHOT:{target_entity}:{hypothesis}:{len(sorted_items)}\n".encode())
        for it in sorted_items:
            entry = f"{it.evidence_id}:{it.node_id}:{it.kernel_boot_id}:{it.confidence}:{it.is_malicious}\n"
            hasher.update(entry.encode())
        digest = hasher.hexdigest()
        snap_id = f"snap-{digest[:12]}"
        created = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return cls(
            snapshot_id=snap_id,
            target_entity=target_entity,
            hypothesis=hypothesis,
            items=sorted_items,
            sha256_digest=digest,
            created_utc=created,
        )


@dataclasses.dataclass
class BaselineEvaluationOutput:
    baseline_id: str  # "B0", "B1", "B2", "B3", "T1"
    name: str
    decision: str  # "ADMIT", "REJECT", "SAFE_HOLD", "CONTESTED"
    score: float
    confidence: float
    uncertainty: float
    conflict_mass: float
    witness_count: int
    effective_support_n_eff: float
    scope_and_assumptions: str
    snapshot_digest_matched: bool
    evaluation_duration_us: int
    detail: str


@dataclasses.dataclass
class MultiBaselineComparisonReport:
    report_id: str
    snapshot_id: str
    snapshot_sha256: str
    target_entity: str
    hypothesis: str
    results: Dict[str, BaselineEvaluationOutput]
    comparative_summary: str
    authority_isolated: bool = True  # Hard invariant: zero actuation authority


class MultiBaselineRunner:
    """
    Executes B0, B1, B2, B3, and T1 comparators on a frozen eligible evidence snapshot.
    Exposes explanatory differences without possessing capability minting or PEP authority.
    """

    def __init__(self, local_node_id: str = "node-01"):
        self.local_node_id = local_node_id
        self.t1_engine = FullScopedSupportEngine()
        # Static node reputation catalog for B2
        self.node_reputations: Dict[str, float] = {
            "node-01": 0.95,
            "node-02": 0.90,
            "node-03": 0.85,
            "node-04": 0.80,
            "node-05": 0.75,
            "node-06": 0.70,
            "node-07": 0.65,
            "node-08": 0.60,
            "node-09": 0.55,
            "node-10": 0.50,
        }
        # Topology graph node degree centrality for B3
        self.node_centrality: Dict[str, float] = {
            "node-01": 1.0,
            "node-02": 0.8,
            "node-03": 0.8,
            "node-04": 0.6,
            "node-05": 0.6,
            "node-06": 0.4,
            "node-07": 0.4,
            "node-08": 0.2,
            "node-09": 0.2,
            "node-10": 0.2,
        }

    def run_all_baselines(self, snapshot: FrozenEvidenceSnapshot) -> MultiBaselineComparisonReport:
        """Runs B0, B1, B2, B3, and T1 on the exact frozen snapshot."""
        # Verify snapshot integrity
        recomputed_snapshot = FrozenEvidenceSnapshot.create(
            snapshot.target_entity, snapshot.hypothesis, list(snapshot.items)
        )
        if recomputed_snapshot.sha256_digest != snapshot.sha256_digest:
            raise ValueError("Corrupted or mutated evidence snapshot detected!")

        results: Dict[str, BaselineEvaluationOutput] = {}

        results["B0"] = self._evaluate_b0(snapshot)
        results["B1"] = self._evaluate_b1(snapshot)
        results["B2"] = self._evaluate_b2(snapshot)
        results["B3"] = self._evaluate_b3(snapshot)
        results["T1"] = self._evaluate_t1(snapshot)

        # Build comparative summary
        summary = (
            f"B0={results['B0'].decision}({results['B0'].score:.2f}), "
            f"B1={results['B1'].decision}({results['B1'].score:.2f}), "
            f"B2={results['B2'].decision}({results['B2'].score:.2f}), "
            f"B3={results['B3'].decision}({results['B3'].score:.2f}) vs "
            f"T1={results['T1'].decision}(N_eff={results['T1'].effective_support_n_eff:.2f}, u={results['T1'].uncertainty:.2f})"
        )

        report_id = f"report-{snapshot.snapshot_id}-{hashlib.sha256(summary.encode()).hexdigest()[:8]}"

        return MultiBaselineComparisonReport(
            report_id=report_id,
            snapshot_id=snapshot.snapshot_id,
            snapshot_sha256=snapshot.sha256_digest,
            target_entity=snapshot.target_entity,
            hypothesis=snapshot.hypothesis,
            results=results,
            comparative_summary=summary,
            authority_isolated=True,
        )

    def _evaluate_b0(self, snapshot: FrozenEvidenceSnapshot) -> BaselineEvaluationOutput:
        """B0: Local-Only Heuristic (drops peer observations)."""
        t0 = time.perf_counter_ns()
        local_items = [it for it in snapshot.items if it.node_id == self.local_node_id]

        if not local_items:
            return BaselineEvaluationOutput(
                baseline_id="B0",
                name="Local-Only Heuristic",
                decision="SAFE_HOLD",
                score=0.0,
                confidence=0.0,
                uncertainty=1.0,
                conflict_mass=0.0,
                witness_count=0,
                effective_support_n_eff=0.0,
                scope_and_assumptions="Assumes peer mesh is untrusted/offline; evaluates only local host events.",
                snapshot_digest_matched=True,
                evaluation_duration_us=(time.perf_counter_ns() - t0) // 1000,
                detail="Zero local events; peer events ignored completely.",
            )

        pos = sum(it.confidence for it in local_items if it.is_malicious == (snapshot.hypothesis == "MALICIOUS"))
        neg = sum(it.confidence for it in local_items if it.is_malicious != (snapshot.hypothesis == "MALICIOUS"))
        total = pos + neg
        score = pos / total if total > 0 else 0.0

        decision = "ADMIT" if score >= 0.75 and pos >= 1.0 else ("REJECT" if neg > pos else "SAFE_HOLD")

        return BaselineEvaluationOutput(
            baseline_id="B0",
            name="Local-Only Heuristic",
            decision=decision,
            score=score,
            confidence=pos,
            uncertainty=1.0 / (1.0 + len(local_items)),
            conflict_mass=0.0,
            witness_count=len(local_items),
            effective_support_n_eff=float(len(local_items)),
            scope_and_assumptions="Assumes peer mesh is untrusted/offline; evaluates only local host events.",
            snapshot_digest_matched=True,
            evaluation_duration_us=(time.perf_counter_ns() - t0) // 1000,
            detail=f"Evaluated {len(local_items)} local events (ignored {len(snapshot.items) - len(local_items)} peer events).",
        )

    def _evaluate_b1(self, snapshot: FrozenEvidenceSnapshot) -> BaselineEvaluationOutput:
        """B1: Naive Majority / Unweighted Voting (vulnerable to Sybil/collusion)."""
        t0 = time.perf_counter_ns()
        pos = sum(1 for it in snapshot.items if it.is_malicious == (snapshot.hypothesis == "MALICIOUS"))
        neg = sum(1 for it in snapshot.items if it.is_malicious != (snapshot.hypothesis == "MALICIOUS"))
        total = pos + neg

        score = pos / total if total > 0 else 0.0
        conflict = (2.0 * min(pos, neg)) / total if total > 0 else 0.0

        if conflict > 0.40:
            decision = "CONTESTED"
        elif score >= 0.60 and pos >= 2:
            decision = "ADMIT"
        elif neg > pos:
            decision = "REJECT"
        else:
            decision = "SAFE_HOLD"

        return BaselineEvaluationOutput(
            baseline_id="B1",
            name="Naive Global Majority",
            decision=decision,
            score=score,
            confidence=float(pos),
            uncertainty=1.0 / (1.0 + total) if total > 0 else 1.0,
            conflict_mass=conflict,
            witness_count=total,
            effective_support_n_eff=float(total),  # Unweighted: treats every witness as 100% independent
            scope_and_assumptions="Assumes all reporting nodes are independent; unweighted majority vote.",
            snapshot_digest_matched=True,
            evaluation_duration_us=(time.perf_counter_ns() - t0) // 1000,
            detail=f"Unweighted vote: {pos} positive vs {neg} negative across {total} witnesses.",
        )

    def _evaluate_b2(self, snapshot: FrozenEvidenceSnapshot) -> BaselineEvaluationOutput:
        """B2: Static Node Reputation (weighted by trust, blind to failure coupling)."""
        t0 = time.perf_counter_ns()
        pos_weight = 0.0
        neg_weight = 0.0

        for it in snapshot.items:
            rep = self.node_reputations.get(it.node_id, 0.50)
            w = it.confidence * rep
            if it.is_malicious == (snapshot.hypothesis == "MALICIOUS"):
                pos_weight += w
            else:
                neg_weight += w

        total = pos_weight + neg_weight
        score = pos_weight / total if total > 0 else 0.0
        conflict = (2.0 * min(pos_weight, neg_weight)) / total if total > 0 else 0.0

        if conflict > 0.40:
            decision = "CONTESTED"
        elif score >= 0.70 and pos_weight >= 1.5:
            decision = "ADMIT"
        elif neg_weight > pos_weight:
            decision = "REJECT"
        else:
            decision = "SAFE_HOLD"

        return BaselineEvaluationOutput(
            baseline_id="B2",
            name="Static Node Reputation",
            decision=decision,
            score=score,
            confidence=pos_weight,
            uncertainty=1.0 / (1.0 + total) if total > 0 else 1.0,
            conflict_mass=conflict,
            witness_count=len(snapshot.items),
            effective_support_n_eff=total,  # Weighted by static trust only
            scope_and_assumptions="Weights witnesses by static node reputation; ignores physical failure domain coupling.",
            snapshot_digest_matched=True,
            evaluation_duration_us=(time.perf_counter_ns() - t0) // 1000,
            detail=f"Reputation weighted: {pos_weight:.2f} pos vs {neg_weight:.2f} neg.",
        )

    def _evaluate_b3(self, snapshot: FrozenEvidenceSnapshot) -> BaselineEvaluationOutput:
        """B3: Graph Centrality (weighted by topological connectivity, blind to common causes)."""
        t0 = time.perf_counter_ns()
        pos_weight = 0.0
        neg_weight = 0.0

        for it in snapshot.items:
            cent = self.node_centrality.get(it.node_id, 0.20)
            w = it.confidence * cent
            if it.is_malicious == (snapshot.hypothesis == "MALICIOUS"):
                pos_weight += w
            else:
                neg_weight += w

        total = pos_weight + neg_weight
        score = pos_weight / total if total > 0 else 0.0
        conflict = (2.0 * min(pos_weight, neg_weight)) / total if total > 0 else 0.0

        if conflict > 0.40:
            decision = "CONTESTED"
        elif score >= 0.70 and pos_weight >= 1.5:
            decision = "ADMIT"
        elif neg_weight > pos_weight:
            decision = "REJECT"
        else:
            decision = "SAFE_HOLD"

        return BaselineEvaluationOutput(
            baseline_id="B3",
            name="Graph Centrality",
            decision=decision,
            score=score,
            confidence=pos_weight,
            uncertainty=1.0 / (1.0 + total) if total > 0 else 1.0,
            conflict_mass=conflict,
            witness_count=len(snapshot.items),
            effective_support_n_eff=total,
            scope_and_assumptions="Weights witnesses by topological network degree centrality; ignores common causes.",
            snapshot_digest_matched=True,
            evaluation_duration_us=(time.perf_counter_ns() - t0) // 1000,
            detail=f"Centrality weighted: {pos_weight:.2f} pos vs {neg_weight:.2f} neg.",
        )

    def _evaluate_t1(self, snapshot: FrozenEvidenceSnapshot) -> BaselineEvaluationOutput:
        """T1: K-ARGUS Full Scoped Independence Oracle."""
        t0 = time.perf_counter_ns()
        receipt = self.t1_engine.evaluate_support(
            list(snapshot.items), snapshot.target_entity, snapshot.hypothesis
        )

        return BaselineEvaluationOutput(
            baseline_id="T1",
            name="K-ARGUS Independence Oracle",
            decision=receipt.verdict,
            score=receipt.belief + 0.5 * receipt.uncertainty,
            confidence=receipt.belief,
            uncertainty=receipt.uncertainty,
            conflict_mass=receipt.conflict_mass,
            witness_count=len(snapshot.items),
            effective_support_n_eff=receipt.n_eff_lower_support,
            scope_and_assumptions="Continuous N_eff quadratic form without PSD clipping; discounts common kernel, VM, and signing keys.",
            snapshot_digest_matched=True,
            evaluation_duration_us=(time.perf_counter_ns() - t0) // 1000,
            detail=f"T1 calculus: N_eff={receipt.n_eff_lower_support:.2f}, failure_div={receipt.failure_diversity:.2f}, uncert={receipt.uncertainty:.2f}",
        )
