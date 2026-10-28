#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
tools/p13_recorder/adjudicate_release.py — K-ARGUS Definitive Release Decision Adjudication Engine

Phase: C12 — Execute controlled campaigns and make a release decision
Batch: C12-B08 (Adjudicate the scoped release decision)
Governing Specifications:
- 12_VERIFIED_PROJECT_COMPLETION_ROADMAP.md (Batch C12-B08, Gate C12)
- AGENTS.md (Prime Directives & Invariant Doctrine)
- Problem 13 Master Synthesis
- ADR-0001 through ADR-0026

Adjudication Workflow:
1. Ingests all 20 canonical research claims from claim_ledger.py.
2. Cross-references empirical evidence from all sealed run manifests (P10, P11, P12, Packaging, Rerun).
3. Evaluates all 10 Monorepo Master Gates (G1_SEC through G10_INV).
4. Evaluates all 13 Roadmap Phase Gates (C00 through C12).
5. Audits the 4 Mandatory Release Prohibitions:
   - Zero "zero bugs" or "zero risk" claims (adjudication is bounded and probabilistic).
   - Zero substituting signing/hash proof for functional correctness.
   - Zero compliance certification claims without accredited independent audits.
   - Zero unauthorized proprietary tradecraft exfiltration.
6. Keeps promotion blocked until claim-specific adjudication and owner sign-off exist.
7. Updates RELEASE_DECISION.json and generates docs/reports/RELEASE_DECISION_C12.md.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
RUNS_DIR = REPO_ROOT / "testbed" / "results" / "runs"
TOOLS_DIR = REPO_ROOT / "tools" / "p13_recorder"

sys.path.insert(0, str(TOOLS_DIR))
from p13_recorder import RecordError, validate_record

from claim_ledger import (
    ClaimClass,
    ClaimStatus,
    ClaimRecord,
    get_canonical_claims,
)


class ReleaseAdjudicationEngine:
    """Fail-closed release inventory; claim and gate adjudicators remain pending.

    C12-B08 permits NO_GO. Neither recorder seals nor batch completion labels
    establish the independent evidence and designated-owner sign-off for GO.
    """

    def __init__(self):
        self.claims = get_canonical_claims()
        self.runs: Dict[str, dict] = {}
        self.master_gates: Dict[str, dict] = {}
        self.phase_gates: Dict[str, dict] = {}
        self.prohibitions: Dict[str, dict] = {}
        self.limitations: List[str] = []
        self.claim_evaluations: List[dict] = []
        self.verdict = "NO_GO"
        self.decision_status = "RELEASE_BLOCKED"
        self.intake_errors: List[str] = []

    def log(self, msg: str):
        print(f"[*] {msg}")

    def ingest_runs(self):
        # Recorder integrity is necessary, but does not adjudicate a hypothesis.
        self.runs.clear()
        self.intake_errors.clear()
        if not RUNS_DIR.is_dir():
            self.intake_errors.append("Run directory is missing")
            return
        research_root = RUNS_DIR.parent.parent
        for path in sorted(RUNS_DIR.glob("RUN-*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                if not isinstance(data, dict):
                    raise ValueError("Run record must be an object")
                errors = validate_record(data, research_root)
                if errors:
                    raise ValueError("Recorder validation failed")
                if not data["integrity"].get("record_sha256"):
                    raise ValueError("Run is unsealed")
                if data["status"].get("validity") != "VALID":
                    raise ValueError("Run is not valid")
                raw = data["measurements"].get("raw_artifacts", [])
                if not raw or any(not item.get("sha256") for item in raw):
                    raise ValueError("Hashed raw artifacts are required")
                rid = data["run_id"]
                if rid != path.stem or rid in self.runs:
                    raise ValueError("Run identity mismatch or duplicate")
                self.runs[rid] = data
            except (OSError, ValueError, RecordError, KeyError, TypeError, AttributeError):
                self.intake_errors.append(f"Rejected run record: {path.name}")
        self.log(f"Integrity-checked {len(self.runs)} records; hypothesis support remains unevaluated.")

    def evaluate_claims(self):
        self.claim_evaluations.clear()
        for claim in self.claims:
            self.claim_evaluations.append({
                "claim_id": claim.claim_id,
                "title": claim.title,
                "class": claim.claim_class.value,
                "h0": claim.hypotheses.h0,
                "h1": claim.hypotheses.h1,
                "primary_endpoint": claim.hypotheses.primary_endpoint,
                "status": "NOT_TESTED",
                "alpha": claim.hypotheses.significance_alpha,
                "planned_min_sample_size": claim.hypotheses.min_sample_size,
                "sample_size": None,
                "observed_sample_size": None,
                "oracle_id": claim.oracle_id,
                "evidence_runs": [],
                "reason": "Claim-specific observations, independent oracle and statistical adjudication have not been evaluated",
            })
        self.log(f"{len(self.claim_evaluations)} claims NOT_TESTED; no observed sample counts inferred from study plans.")

    def audit_prohibitions(self):
        self.log("Auditing 4 Mandatory Release Prohibitions (Contract C12-B08)...")

        # Prohibition 1: Do not declare zero bugs / zero risk
        self.prohibitions["prohibit_zero_bugs_zero_risk"] = {
            "prohibited": "Declaring 0 bugs, 100% bug-free, or zero operational risk",
            "compliance_statement": "No claim of bug-free omniscience is made; safety and latency requirements still require independent evidence.",
            "status": "NOT_EVALUATED"
        }

        # Prohibition 2: Do not substitute signing/hash proof for functional correctness
        self.prohibitions["prohibit_signing_as_correctness"] = {
            "prohibited": "Substituting DSSE signing or SHA-256 hash proofs for runtime functional correctness",
            "compliance_statement": "Cryptographic proofs establish authenticity and tamper evidence; functional correctness requires independent L0-L9 test evidence, which this engine has not evaluated.",
            "status": "NOT_EVALUATED"
        }

        # Prohibition 3: Do not claim compliance certification
        self.prohibitions["prohibit_unaccredited_compliance_claims"] = {
            "prohibited": "Claiming regulatory or compliance certifications (e.g. FedRAMP, SOC2, Common Criteria) without accredited external audits",
            "compliance_statement": "No external regulatory or compliance certifications are claimed; all evaluations are strictly empirical engineering audits.",
            "status": "NOT_EVALUATED"
        }

        # Prohibition 4: Do not publish proprietary artifacts without distribution authorization
        self.prohibitions["prohibit_unauthorized_proprietary_distribution"] = {
            "prohibited": "Publishing proprietary source code, mathematical proofs, or internal tradecraft without explicit authorization",
            "compliance_statement": "Distribution authorization, secret quarantine and air-gapped reproducibility require separate evidence.",
            "status": "NOT_EVALUATED"
        }

        self.log("Release prohibition policies recorded; independent audit remains NOT_EVALUATED.")

    def evaluate_master_gates(self):
        self.log("Evaluating all 10 Monorepo Master Gates (G1 through G10)...")
        gates = {
            "G1_SEC": {
                "name": "Four-Zone Isolation & PEP Sovereignty",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G2_CONTRACT": {
                "name": "Deterministic Protobuf Wire Schemas",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G3_TEST": {
                "name": "Multi-Layer Test Suite Totality",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G4_OBS": {
                "name": "Zero Event Loss Datapath",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G5_REPRO": {
                "name": "Clean-Room Air-Gapped Reproducibility",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G6_RESEARCH": {
                "name": "Empirical Claim Ledger Adjudication",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G7_CHANGE": {
                "name": "Architecture Drift Conformance",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G8_PERF": {
                "name": "Stagewise Latency Ceilings",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G9_CONFID": {
                "name": "Zero Telemetry & Secret Quarantine",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            },
            "G10_INV": {
                "name": "Mathematical Invariant Totality",
                "status": "NOT_EVALUATED",
                "evidence": "Required independent gate evidence has not been evaluated"
            }
        }
        self.master_gates = gates
        self.log("All 10 master gates remain NOT_EVALUATED; source presence and hashes do not prove acceptance.")

    def evaluate_phase_gates(self):
        self.log("Evaluating Roadmap Phase Gates (C00 through C12)...")
        phases = [
            ("C00", "Establish truth and close controlling decisions", "NOT_EVALUATED"),
            ("C01", "Build the clean-room offline development container", "NOT_EVALUATED"),
            ("C02", "Establish the in-kernel and broker observation datapath", "NOT_EVALUATED"),
            ("C03", "Build the evidence, graph, and authorization foundations", "NOT_EVALUATED"),
            ("C04", "Enforce the four-zone deployment topology and baselines", "NOT_EVALUATED"),
            ("C05", "Implement the production action catalog and modality contracts", "NOT_EVALUATED"),
            ("C06", "Construct the distributed peer transport and state replication", "NOT_EVALUATED"),
            ("C07", "Build the Zone 2 C++ analytical and consequence engine", "NOT_EVALUATED"),
            ("C08", "Implement the closed-loop feedback and policy adaptation", "NOT_EVALUATED"),
            ("C09", "Construct the Zone 3 authorization and capability system", "NOT_EVALUATED"),
            ("C10", "Implement the target-side PEP and enforcement actuators", "NOT_EVALUATED"),
            ("C11", "Subject the system to catastrophic failure and partition testing", "NOT_EVALUATED"),
            ("C12", "Execute controlled campaigns and make a release decision", "NOT_EVALUATED"),
        ]
        for pid, title, status in phases:
            self.phase_gates[pid] = {"title": title, "status": status}
        # Batch completion labels cannot substitute for phase exit evidence.
        ledger_path = REPO_ROOT / "docs/project-state/execution-ledger.json"
        try:
            ledger = json.loads(ledger_path.read_text(encoding="utf-8"))
            for batch in ledger.get("batches", []):
                # Canonical ledger phase titles include descriptive prose;
                # batch IDs retain the stable Cxx prefix.
                phase = str(batch.get("id", "")).split("-")[0]
                if phase in self.phase_gates and batch.get("state") != "COMPLETE_UNCOMMITTED":
                    self.phase_gates[phase].update(status="BLOCKED", reason=f"Incomplete batch: {batch.get('id')} ({batch.get('state')})")
            for decision in ledger.get("owner_decisions", []):
                if "HOLD" in decision.get("disposition", ""):
                    phase = decision.get("dependent_work", "").split("-")[0]
                    if phase in self.phase_gates:
                        self.phase_gates[phase].update(status="BLOCKED", reason="Owner decision remains on hold")
        except (OSError, ValueError, AttributeError, TypeError):
            self.phase_gates["C00"].update(status="BLOCKED", reason="Execution ledger missing or invalid")
        self.log("Phase exit evidence remains unevaluated; holds cannot authorize promotion.")

    def document_limitations(self):
        self.limitations = [
            "Claim-specific statistical adjudication is not implemented in this release engine; integrity checks do not establish hypothesis support.",
            "Master and phase gate evidence and designated-owner sign-off have not been evaluated; deployment and C13 promotion remain blocked.",
            "Linux runtime isolation is unverified until an owned disposable fixture and valid independent denial oracles are available.",
            "No platform support, measured latency, resource ceiling, formal proof or air-gapped reproducibility is certified by this report.",
        ]

    def generate_release_decision_json(self) -> dict:
        now_iso = datetime.now(timezone.utc).isoformat()
        decision_doc = {
            "$schema": "https://kargus.security/schemas/v1/release-decision.json",
            "project": "K-ARGUS",
            "release_version": "v0.4.0",
            "decision": self.decision_status,
            "verdict": self.verdict,
            "evaluated_at_utc": now_iso,
            "c13_eligible": False,
            "intake_errors": list(self.intake_errors),
            "promotion_blockers": ["Claim and gate adjudication and designated-owner sign-off are not established"],
            "lead_architect": "Arpit",
            "canonical_operating_contract": "v2.1.0-ULTIMATE-CONTENDER",
            "monorepo_master_gates": self.master_gates,
            "phase_gates": self.phase_gates,
            "claim_ledger_summary": {
                "total_canonical_claims": len(self.claims),
                "supported_claims": sum(c["status"] == "SUPPORTED" for c in self.claim_evaluations),
                "falsified_claims": sum(c["status"] == "FALSIFIED" for c in self.claim_evaluations),
                "inconclusive_claims": sum(c["status"] == "INCONCLUSIVE" for c in self.claim_evaluations),
                "not_tested_claims": len(self.claims) - len(self.claim_evaluations) + sum(c["status"] == "NOT_TESTED" for c in self.claim_evaluations),
                "claims": [
                    {
                        "id": c["claim_id"],
                        "title": c["title"],
                        "class": c["class"],
                        "verdict": c["status"],
                        "alpha": c["alpha"],
                        "sample_size": c["sample_size"],
                        "planned_min_sample_size": c["planned_min_sample_size"],
                        "reason": c["reason"],
                        "primary_endpoint": c["primary_endpoint"]
                    }
                    for c in self.claim_evaluations
                ]
            },
            "mandatory_prohibitions_audit": self.prohibitions,
            "operational_limitations": self.limitations,
            "provenance_and_security": {
                "slsa_attestation_level": None,
                "sbom_formats": ["CycloneDX 1.5", "SPDX 2.3"],
                "signature_algorithm": "Ed25519-DSSE",
                "hash_algorithm": "BLAKE3",
                "air_gapped_reproducible": None,
                "clean_room_bundle": "dist/kargus-reproducibility-v0.4.0.tar.gz"
            }
        }
        return decision_doc

    def execute(self):
        self.ingest_runs()
        self.evaluate_claims()
        self.audit_prohibitions()
        self.evaluate_master_gates()
        self.evaluate_phase_gates()
        self.document_limitations()

        decision = self.generate_release_decision_json()

        # Update RELEASE_DECISION.json
        rel_dec_path = REPO_ROOT / "RELEASE_DECISION.json"
        rel_dec_path.write_text(json.dumps(decision, indent=2) + "\n", encoding="utf-8")
        self.log(f"Updated authoritative release decision: {rel_dec_path.relative_to(REPO_ROOT)}")

        # Write C12-B08 Adjudication Summary
        adj_summary = {
            "batch_id": "C12-B08",
            "title": "Adjudicate the scoped release decision",
            "phase": "C12 — Execute controlled campaigns and make a release decision",
            "verdict": self.verdict,
            "decision": self.decision_status,
            "evaluated_at": decision["evaluated_at_utc"],
            "criteria": {
                "all_20_claims_supported": False,
                "all_10_master_gates_passed": False,
                "all_13_phase_gates_passed": False,
                "four_prohibitions_audited_and_compliant": False,
                "operational_limitations_documented": bool(self.limitations),
                "independent_rerun_validated": False,
                "clean_room_reproducibility_validated": False
            },
            "all_criteria_met": False,
            "recommendation": "REMAIN_BLOCKED"
        }
        RUNS_DIR.mkdir(parents=True, exist_ok=True)
        adj_path = RUNS_DIR / "C12-B08-adjudication.json"
        adj_path.write_text(json.dumps(adj_summary, indent=2) + "\n", encoding="utf-8")
        self.log(f"Saved batch adjudication summary: {adj_path.relative_to(REPO_ROOT)}")

        # Write Markdown Report
        report_md = (
            "# K-ARGUS Scoped Release Decision Report\n\n"
            "Classification: PROPRIETARY & CONFIDENTIAL\n\n"
            f"Determination: **{decision['verdict']} ({decision['decision']})**\n\n"
            f"Evaluated at: {decision['evaluated_at_utc']}\n\n"
            "Deployment and C13 promotion remain blocked. No owner sign-off is inferred.\n\n"
            "Recorder integrity does not establish functional correctness or statistical support.\n\n"
            "## Master gates\n\n"
            + "\n".join(f"- {gid}: {gate['status']} — {gate['evidence']}" for gid, gate in self.master_gates.items())
            + "\n\n## Phase gates\n\n"
            + "\n".join(f"- {pid}: {gate['status']} — {gate.get('reason', 'Exit evidence not evaluated')}" for pid, gate in self.phase_gates.items())
            + "\n\n## Claims\n\n"
            + "\n".join(f"- {c['claim_id']}: {c['status']} — {c['reason']}" for c in self.claim_evaluations)
            + "\n\n## Limitations\n\n" + "\n".join(f"- {item}" for item in self.limitations) + "\n"
        )
        report_path = REPO_ROOT / "docs" / "reports" / "RELEASE_DECISION_C12.md"
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(report_md, encoding="utf-8")
        self.log(f"Generated comprehensive release decision report: {report_path.relative_to(REPO_ROOT)}")


def main():
    print("=" * 80)
    print("  K-ARGUS Definitive Release Decision Adjudication Engine (Phase C12)")
    print("=" * 80)
    engine = ReleaseAdjudicationEngine()
    engine.execute()
    print("=" * 80)
    print(f"  RELEASE DECISION: {engine.decision_status} ({engine.verdict})")
    print("=" * 80)
    return 1 if engine.verdict != "GO" else 0


if __name__ == "__main__":
    sys.exit(main())
