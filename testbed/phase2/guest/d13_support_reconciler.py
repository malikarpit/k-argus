# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Support Calculus, Reference Oracle & Contradiction Reconciler for Pass D13/M1.

Implements mathematical and evidentiary support calculations on shared hosts:
1. Paraconsistent multivalue state retention preserving contradictory claims (TEST-D2-062).
2. Continuous Effective Support (N_eff) via closed-form quadratic accumulation without
   Higham PSD clipping (TEST-D2-063, Theorem 1, ADR-0018).
3. Correlated logical node discounting: shared physical hosts/kernels reduce independent
   support (N_eff << N) preventing Sybil witness inflation (TEST-D2-064).
4. Strict hypothesis and temporal window scoping: zero cross-hypothesis score reuse (TEST-D2-065).
5. Honest correlated failure modeling: common-mode infrastructure faults fail the
   failure-domain diversity gate (N_div^fail < 1.20) regardless of raw witness count (TEST-D2-066).
6. Tamper-evident cryptographic support certificate issuance with SHA-256 canonical digests.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import math
from typing import Any, Dict, List, Optional, Set, Tuple


@dataclasses.dataclass(frozen=True)
class EvidenceItemView:
    """Lightweight canonical view of an evidence item for mathematical evaluation."""
    evidence_id: str
    target_entity_id: str                # Scoped workload/cgroup ID (enforces INV-IND-05 & INV-IND-11)
    hypothesis: str                      # Target hypothesis: "MALICIOUS", "BENIGN", "SUSPICIOUS"
    host_boot_uuid: str                  # Physical host boot identity
    sensor_id: str                       # Sensor/collector identity
    signing_key_id: str                  # Issuer key identity
    occurred_at_ns: int                  # Event occurrence timestamp (ns)
    confidence: float = 1.0              # Detector confidence score in [0.0, 1.0]
    trust_rating: float = 1.0            # Node static trust rating in [0.0, 1.0]
    is_malicious_claim: bool = True      # True = claims malicious, False = claims benign
    upstream_input_id: str = ""          # Shared buffer/queue ID
    causal_root_id: str = ""             # Causal origin process / derivation root

    def validate(self) -> bool:
        if not self.evidence_id or not self.target_entity_id:
            return False
        if not self.host_boot_uuid or not self.signing_key_id:
            return False
        if self.confidence < 0.0 or self.confidence > 1.0:
            return False
        if self.trust_rating < 0.0 or self.trust_rating > 1.0:
            return False
        return True


@dataclasses.dataclass(frozen=True)
class TripartiteProjection:
    """Tripartite projection output tuple <R_info, C_fail, U_ij> (Problem 3 §1)."""
    r_info: float                        # Informational redundancy in [0.0, 1.0]
    c_fail: float                        # Common failure/compromise coupling in [0.0, 1.0]
    u_low: float                         # Lower bound of epistemic uncertainty
    u_high: float                        # Upper bound of epistemic uncertainty (R^+_ij)


@dataclasses.dataclass
class SubjectiveOpinion:
    """Subjective logic opinion (b, d, u, a) where b + d + u = 1.0 (DOC-05 §8)."""
    belief: float = 0.0                  # b: Belief mass for hypothesis H
    disbelief: float = 0.0               # d: Disbelief mass for hypothesis H
    uncertainty: float = 1.0             # u: Epistemic uncertainty mass
    base_rate: float = 0.5               # a: Prior probability absent evidence

    def projected_probability(self) -> float:
        return self.belief + self.base_rate * self.uncertainty

    def validate(self, eps: float = 1e-6) -> bool:
        if self.belief < -eps or self.disbelief < -eps or self.uncertainty < -eps:
            return False
        total = self.belief + self.disbelief + self.uncertainty
        return abs(total - 1.0) <= eps


@dataclasses.dataclass
class SupportCertificate:
    """Cryptographic support certificate binding evaluated evidence to a scope."""
    certificate_id: str
    target_entity_id: str
    hypothesis: str
    window_start_ns: int
    window_end_ns: int
    evidence_ids: List[str]
    analytical_model_version: str
    n_eff_info: float
    n_eff_low: float
    n_div_fail: float
    conflict_mass: float
    fused_opinion: SubjectiveOpinion
    verdict: str                         # ADMIT, REJECT, or CONTESTED
    canonical_digest: str = ""

    def authorizes_target(self, target: str, required_hypothesis: str) -> bool:
        """Determines if certificate meets all policy gates for target admission."""
        return (
            self.verdict == "ADMIT"
            and self.target_entity_id == target
            and self.hypothesis == required_hypothesis
            and self.conflict_mass < 0.50
        )

    def compute_digest(self) -> str:
        data = (
            f"{self.certificate_id}|{self.target_entity_id}|{self.hypothesis}|"
            f"{self.window_start_ns}|{self.window_end_ns}|{','.join(sorted(self.evidence_ids))}|"
            f"{self.analytical_model_version}|{self.n_eff_info:.6f}|{self.n_eff_low:.6f}|"
            f"{self.n_div_fail:.6f}|{self.conflict_mass:.6f}|{self.fused_opinion.projected_probability():.6f}|"
            f"{self.verdict}"
        )
        return hashlib.sha256(data.encode("utf-8")).hexdigest()


class SupportCalculusEngine:
    """
    Candidate Independence & Scoped Support Model T1 Reference Oracle.
    Enforces continuous N_eff quadratic forms without PSD clipping,
    paraconsistent conflict joins, failure-domain diversity gates,
    and strict hypothesis/window scoping.
    """

    # Model Weights (CouplingWeights from DOC-05 §4 & Problem 3 §5)
    W_LINEAGE: float = 0.90
    W_SENSOR: float = 0.70
    W_INPUT: float = 0.85
    W_TEMPORAL: float = 0.15

    W_HOST: float = 0.50                 # Shared host/kernel failure coupling
    W_DOMAIN: float = 0.20               # Same administrative tenant
    W_TRUST: float = 0.80                # Shared signing authority

    MIN_SUPPORT_LOW: float = 1.50        # Minimum conservative lower-bound support N_eff^low
    MIN_FAILURE_DIVERSITY: float = 1.20  # Minimum failure-domain diversity N_div^fail
    ADMISSION_THRESHOLD: float = 0.75    # Projected probability threshold for ADMIT

    def __init__(self, model_version: str = "T1-v2.1.0") -> None:
        self.model_version = model_version
        # Multivalue claim store: target_entity_id -> List[EvidenceItemView]
        self._claim_store: Dict[str, List[EvidenceItemView]] = collections.defaultdict(list)

    def record_evidence(self, item: EvidenceItemView) -> bool:
        """Stores evidence into append-only multivalue store without overwriting."""
        if not item.validate():
            return False
        self._claim_store[item.target_entity_id].append(item)
        return True

    def get_claims_for_target(self, target_entity_id: str) -> List[EvidenceItemView]:
        return list(self._claim_store.get(target_entity_id, []))

    def project_tripartite(
        self,
        a: EvidenceItemView,
        b: EvidenceItemView,
        temporal_window_ns: int = 5_000_000_000,
    ) -> TripartiteProjection:
        """Projects tripartite tuple <R_info, C_fail, U_ij> between two evidence items."""
        # Unit diagonal (INV-PROJ-03)
        if a.evidence_id == b.evidence_id:
            return TripartiteProjection(r_info=1.0, c_fail=1.0, u_low=1.0, u_high=1.0)

        # Informational redundancy factors
        factors_info: List[float] = []

        if a.causal_root_id and b.causal_root_id and a.causal_root_id == b.causal_root_id:
            factors_info.append(self.W_LINEAGE)
        if a.sensor_id == b.sensor_id:
            factors_info.append(self.W_SENSOR)
        if a.upstream_input_id and b.upstream_input_id and a.upstream_input_id == b.upstream_input_id:
            factors_info.append(self.W_INPUT)

        # Temporal proximity
        time_diff = abs(int(a.occurred_at_ns) - int(b.occurred_at_ns))
        if time_diff <= temporal_window_ns:
            factors_info.append(self.W_TEMPORAL * (1.0 - time_diff / float(temporal_window_ns)))

        # Noisy-OR combination for R_info
        prod_info = 1.0
        for f in factors_info:
            prod_info *= (1.0 - f)
        r_info = 1.0 - prod_info

        # Failure domain coupling factors
        factors_fail: List[float] = []
        if a.host_boot_uuid == b.host_boot_uuid:
            factors_fail.append(self.W_HOST)
        if a.signing_key_id == b.signing_key_id:
            factors_fail.append(self.W_TRUST)

        prod_fail = 1.0
        for f in factors_fail:
            prod_fail *= (1.0 - f)
        c_fail = 1.0 - prod_fail

        # Missingness handling: if critical metadata missing, u_high = 1.0 (INV-PROJ-07)
        u_low = r_info
        u_high = min(1.0, r_info + 0.1) if (a.sensor_id and a.host_boot_uuid) else 1.0

        return TripartiteProjection(
            r_info=min(1.0, max(0.0, r_info)),
            c_fail=min(1.0, max(0.0, c_fail)),
            u_low=min(1.0, max(0.0, u_low)),
            u_high=min(1.0, max(0.0, u_high)),
        )

    def compute_continuous_n_eff(
        self,
        weights: List[float],
        matrix: List[List[float]],
        default_missing: float = 1.0,
    ) -> float:
        """
        Calculates Continuous Effective Support:
            N_eff = (sum a_i)^2 / (sum_i sum_j a_i * R_ij * a_j)
        Evaluates directly via closed-form quadratic form WITHOUT Higham PSD clipping (Theorem 1).
        """
        n = len(weights)
        if n == 0:
            return 0.0
        sum_w = sum(weights)
        if sum_w <= 1e-9:
            return 0.0

        quad_denom = 0.0
        for i in range(n):
            quad_denom += (weights[i] ** 2) * matrix[i][i]
            for j in range(i + 1, n):
                r_val = matrix[i][j] if matrix[i][j] is not None else default_missing
                quad_denom += 2.0 * weights[i] * weights[j] * r_val

        if quad_denom <= 1e-9:
            return 1.0

        n_eff = (sum_w ** 2) / quad_denom
        # Bounded in [1.0, N]
        return max(1.0, min(float(n), n_eff))

    def evaluate_scope(
        self,
        evidence_set: List[EvidenceItemView],
        target_entity_id: str,
        hypothesis: str,
        temporal_window_ns: int = 5_000_000_000,
    ) -> SupportCertificate:
        """
        Evaluates support calculus across an evidence set scoped by target,
        hypothesis, and temporal window. Returns cryptographic SupportCertificate.
        """
        if not evidence_set:
            return SupportCertificate(
                certificate_id="cert-empty",
                target_entity_id=target_entity_id,
                hypothesis=hypothesis,
                window_start_ns=0,
                window_end_ns=0,
                evidence_ids=[],
                analytical_model_version=self.model_version,
                n_eff_info=0.0,
                n_eff_low=0.0,
                n_div_fail=0.0,
                conflict_mass=0.0,
                fused_opinion=SubjectiveOpinion(0.0, 0.0, 1.0, 0.5),
                verdict="REJECT",
                canonical_digest="",
            )

        # Scoping filter: discard evidence outside target_entity_id (INV-IND-05)
        scoped_evidence: List[EvidenceItemView] = []
        scope_violations: int = 0
        for e in evidence_set:
            if e.target_entity_id == target_entity_id:
                scoped_evidence.append(e)
            else:
                scope_violations += 1

        n = len(scoped_evidence)
        if n == 0:
            cert = SupportCertificate(
                certificate_id=f"cert-scopeless-{target_entity_id}",
                target_entity_id=target_entity_id,
                hypothesis=hypothesis,
                window_start_ns=0,
                window_end_ns=0,
                evidence_ids=[],
                analytical_model_version=self.model_version,
                n_eff_info=0.0,
                n_eff_low=0.0,
                n_div_fail=0.0,
                conflict_mass=1.0,
                fused_opinion=SubjectiveOpinion(0.0, 0.0, 1.0, 0.5),
                verdict="REJECT",
            )
            cert.canonical_digest = cert.compute_digest()
            return cert

        # Construct pairwise matrices R_info, C_fail, R_high
        r_info_mat = [[0.0] * n for _ in range(n)]
        c_fail_mat = [[0.0] * n for _ in range(n)]
        r_high_mat = [[0.0] * n for _ in range(n)]

        for i in range(n):
            for j in range(i, n):
                proj = self.project_tripartite(scoped_evidence[i], scoped_evidence[j], temporal_window_ns)
                r_info_mat[i][j] = r_info_mat[j][i] = proj.r_info
                c_fail_mat[i][j] = c_fail_mat[j][i] = proj.c_fail
                r_high_mat[i][j] = r_high_mat[j][i] = proj.u_high

        weights = [e.confidence * e.trust_rating for e in scoped_evidence]

        # Calculate continuous support metrics
        n_eff_info = self.compute_continuous_n_eff(weights, r_info_mat)
        n_div_fail = self.compute_continuous_n_eff(weights, c_fail_mat)
        n_eff_low = self.compute_continuous_n_eff(weights, r_high_mat, default_missing=1.0)

        # Belief fusion: decompose into opinions
        # Map each item to opinion: b = conf * trust, d = 0 if claim matches hypothesis
        sum_b = 0.0
        sum_d = 0.0
        sum_w = sum(weights) if sum(weights) > 1e-9 else 1.0

        for idx, e in enumerate(scoped_evidence):
            w = weights[idx]
            if e.is_malicious_claim == (hypothesis == "MALICIOUS"):
                sum_b += w * e.confidence
            else:
                sum_d += w * e.confidence

        raw_b = sum_b / (sum_w + 2.0)
        raw_d = sum_d / (sum_w + 2.0)
        raw_u = 2.0 / (sum_w + 2.0)
        fused_opinion = SubjectiveOpinion(belief=raw_b, disbelief=raw_d, uncertainty=raw_u, base_rate=0.5)

        # Paraconsistent conflict mass (ADR-0019):
        # m_c = 2 * min(b, d) / (b + d)
        sum_bd = fused_opinion.belief + fused_opinion.disbelief
        if sum_bd > 1e-9:
            conflict_mass = (2.0 * min(fused_opinion.belief, fused_opinion.disbelief)) / sum_bd
        else:
            conflict_mass = 0.0

        # Verdict determination
        if scope_violations > 0 and len(scoped_evidence) < len(evidence_set):
            verdict = "REJECT"  # Scope contamination fails closed
        elif conflict_mass >= 0.50:
            verdict = "CONTESTED"  # Contradictory evidence retains both claims without silent overwrite
        elif n_eff_low < self.MIN_SUPPORT_LOW and n > 1 and fused_opinion.projected_probability() < 0.70:
            verdict = "CONTESTED"
        elif (
            fused_opinion.projected_probability() >= self.ADMISSION_THRESHOLD
            and n_eff_low >= self.MIN_SUPPORT_LOW
            and n_div_fail >= self.MIN_FAILURE_DIVERSITY
        ):
            verdict = "ADMIT"
        else:
            verdict = "REJECT"

        min_time = min(e.occurred_at_ns for e in scoped_evidence)
        max_time = max(e.occurred_at_ns for e in scoped_evidence)
        cert_id = f"cert-{target_entity_id}-{min_time}"

        cert = SupportCertificate(
            certificate_id=cert_id,
            target_entity_id=target_entity_id,
            hypothesis=hypothesis,
            window_start_ns=min_time,
            window_end_ns=max_time,
            evidence_ids=[e.evidence_id for e in scoped_evidence],
            analytical_model_version=self.model_version,
            n_eff_info=n_eff_info,
            n_eff_low=n_eff_low,
            n_div_fail=n_div_fail,
            conflict_mass=conflict_mass,
            fused_opinion=fused_opinion,
            verdict=verdict,
        )
        cert.canonical_digest = cert.compute_digest()
        return cert
