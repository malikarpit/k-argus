#!/usr/bin/env python3
"""
tools/p13_recorder/test_claim_ledger.py — Unit Tests for Research Claim Ledger & Negative Matrix
Governed by INV-P13-01 through INV-P13-10, NEG-P13-01 through NEG-P13-10.
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

# Add recorder directory to path
TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent.parent
sys.path.insert(0, str(TOOLS_DIR))
sys.path.insert(0, str(REPO_ROOT / "testbed/scripts"))

from claim_ledger import (
    ClaimClass,
    ClaimLedger,
    ClaimRecord,
    ClaimStatus,
    HypothesisPair,
    HypothesisContradictionError,
    LooseAlphaCeilingError,
    MarketingSuperlativeError,
    MetricDirection,
    NullHypothesisMissingError,
    SampleUnderpoweredError,
    ThreatModelViolationError,
    UnboundAdjudicationError,
    UncontrolledComparatorError,
    get_canonical_claims,
    validate_claim_record,
)

from verify_baselines import (
    BaselineConflationError,
    BaselineIntegrityError,
    generate_manifest,
    validate_baseline_disjointness,
    verify_manifest_integrity,
)


class TestClaimLedgerCanonicalClaims(unittest.TestCase):
    def setUp(self):
        self.ledger = ClaimLedger()

    def test_canonical_claims_count_and_status(self):
        """Verify all 20 canonical research claims are pre-registered in status DRAFT."""
        claims = self.ledger.claims
        self.assertEqual(len(claims), 20, "Must contain exactly 20 canonical research claims.")
        for cid, record in claims.items():
            self.assertEqual(record.status, ClaimStatus.DRAFT, f"Claim {cid} must initialize in DRAFT status.")
            self.assertTrue(record.hypotheses.h0, f"Claim {cid} must have a non-empty null hypothesis.")
            self.assertTrue(record.hypotheses.h1, f"Claim {cid} must have a non-empty alt hypothesis.")
            self.assertGreaterEqual(record.hypotheses.effect_size_floor, 0.3)
            self.assertLessEqual(record.hypotheses.significance_alpha, 0.001)

    def test_pre_registration_hash_determinism_and_mutation_sensitivity(self):
        """Verify that pre-registration hashes are deterministic AND sensitive to parameter mutation."""
        for cid, record in self.ledger.claims.items():
            h1 = record.compute_pre_registration_hash()
            h2 = record.compute_pre_registration_hash()
            self.assertEqual(h1, h2, f"Hash for {cid} must be strictly deterministic.")
            self.assertEqual(len(h1), 64, f"Hash for {cid} must be a 64-character SHA-256 hex string.")

            # Mutation check: mutating H0 MUST alter the pre-registration hash
            mutated_record = ClaimRecord(
                claim_id=record.claim_id,
                title=record.title,
                claim_class=record.claim_class,
                governing_invariants=list(record.governing_invariants),
                hypotheses=HypothesisPair(
                    h0=record.hypotheses.h0 + " [MUTATED]",
                    h1=record.hypotheses.h1,
                    primary_endpoint=record.hypotheses.primary_endpoint,
                    effect_size_floor=record.hypotheses.effect_size_floor,
                    significance_alpha=record.hypotheses.significance_alpha,
                    min_sample_size=record.hypotheses.min_sample_size,
                ),
                oracle_id=record.oracle_id,
                baseline_id=record.baseline_id,
            )
            h_mut = mutated_record.compute_pre_registration_hash()
            self.assertNotEqual(h1, h_mut, f"Pre-registration hash failed to detect mutation in H0 for {cid}!")

    def test_verify_all_passes_cleanly(self):
        """Verify that all canonical claims pass validation without schema errors."""
        results = self.ledger.verify_all()
        for cid, warnings in results.items():
            self.assertEqual(warnings, [], f"Claim {cid} had unexpected warnings: {warnings}")


class TestNegativeMatrix(unittest.TestCase):
    """
    Tests the 10 Negative Scenarios (NEG-P13-01 through NEG-P13-10).
    """

    def test_neg_p13_01_missing_null_hypothesis(self):
        """NEG-P13-01: Missing null hypothesis raises NullHypothesisMissingError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-01",
            title="Test Claim",
            claim_class=ClaimClass.FORMAL,
            governing_invariants=["INV-P13-02"],
            hypotheses=HypothesisPair(
                h0="",  # Empty null hypothesis
                h1="Valid alternative hypothesis.",
                primary_endpoint="Test Endpoint",
                effect_size_floor=0.5,
                significance_alpha=0.001,
                min_sample_size=100,
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
        )
        with self.assertRaises(NullHypothesisMissingError):
            validate_claim_record(claim)

    def test_neg_p13_02_underpowered_sample_size(self):
        """NEG-P13-02: Underpowered sample size (N < 100) raises SampleUnderpoweredError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-02",
            title="Test Claim",
            claim_class=ClaimClass.EMPIRICAL,
            governing_invariants=["INV-P13-07"],
            hypotheses=HypothesisPair(
                h0="Test null hypothesis.",
                h1="Test alternative hypothesis.",
                primary_endpoint="Test Endpoint",
                effect_size_floor=0.5,
                significance_alpha=0.001,
                min_sample_size=40,  # Below N=100
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
        )
        with self.assertRaises(SampleUnderpoweredError):
            validate_claim_record(claim)

    def test_neg_p13_03_loose_alpha_ceiling(self):
        """NEG-P13-03: Loose alpha ceiling (alpha > 0.001) raises LooseAlphaCeilingError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-03",
            title="Test Claim",
            claim_class=ClaimClass.EMPIRICAL,
            governing_invariants=["INV-P13-07"],
            hypotheses=HypothesisPair(
                h0="Test null hypothesis.",
                h1="Test alternative hypothesis.",
                primary_endpoint="Test Endpoint",
                effect_size_floor=0.5,
                significance_alpha=0.05,  # Exceeds 0.001 ceiling
                min_sample_size=100,
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
        )
        with self.assertRaises(LooseAlphaCeilingError):
            validate_claim_record(claim)

    def test_neg_p13_04_marketing_superlative(self):
        """NEG-P13-04: Statement containing banned marketing superlatives raises MarketingSuperlativeError."""
        superlatives = ["100% secure", "unhackable", "bulletproof", "unbreakable", "first ever", "zero-overhead", "SOTA"]
        for phrase in superlatives:
            claim = ClaimRecord(
                claim_id="RC-TEST-04",
                title=f"K-ARGUS is {phrase}",
                claim_class=ClaimClass.ARCHITECTURAL,
                governing_invariants=["INV-P13-05"],
                hypotheses=HypothesisPair(
                    h0="Conventional security fails.",
                    h1=f"Our engine is {phrase}.",
                    primary_endpoint="Security Veracity",
                    effect_size_floor=0.5,
                    significance_alpha=0.001,
                    min_sample_size=100,
                ),
                oracle_id="ORACLE-TEST",
                baseline_id="B4",
            )
            with self.assertRaises(MarketingSuperlativeError, msg=f"Failed to reject phrase: {phrase}"):
                validate_claim_record(claim)

    def test_neg_p13_05_premature_adjudication(self):
        """NEG-P13-05: Marking ADJUDICATED without bound evidence raises UnboundAdjudicationError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-05",
            title="Test Claim",
            claim_class=ClaimClass.ARCHITECTURAL,
            governing_invariants=["INV-P13-04"],
            hypotheses=HypothesisPair(
                h0="Test null hypothesis.",
                h1="Test alternative hypothesis.",
                primary_endpoint="Test Endpoint",
                effect_size_floor=0.5,
                significance_alpha=0.001,
                min_sample_size=100,
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
            status=ClaimStatus.ADJUDICATED,
            evidence_bindings=[],  # No evidence
        )
        with self.assertRaises(UnboundAdjudicationError):
            validate_claim_record(claim)

    def test_neg_p13_08_circular_run_binding_contradiction(self):
        """NEG-P13-08: Binding the same run manifest to opposing mutually exclusive hypotheses raises error."""
        ledger = ClaimLedger()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            manifest_content = {
                "run_id": "RUN-CONTRADICTION-01",
                "environment_hash": "env123",
                "git_commit_sha": "abc1234",
                "raw_artifact_paths": ["/tmp/raw.log"],
            }
            f.write(json.dumps(manifest_content))
            manifest_path = f.name

        try:
            # Bind to RC-04 (Formal, B3)
            ledger.bind_run_to_claim("RC-04", manifest_path)
            # RC-05 is also Formal and B3, but if we attempt to bind to opposing claim with different baseline
            # Bind to RC-06 (Formal, B2)
            with self.assertRaises(HypothesisContradictionError):
                ledger.bind_run_to_claim("RC-06", manifest_path)
        finally:
            os.unlink(manifest_path)

    def test_neg_p13_05b_evidenced_without_evidence_bindings(self):
        """NEG-P13-05: Marking EVIDENCED without bound evidence raises UnboundAdjudicationError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-05B",
            title="Test Claim",
            claim_class=ClaimClass.ARCHITECTURAL,
            governing_invariants=["INV-P13-04"],
            hypotheses=HypothesisPair(
                h0="Test null hypothesis.",
                h1="Test alternative hypothesis.",
                primary_endpoint="Test Endpoint",
                effect_size_floor=0.5,
                significance_alpha=0.001,
                min_sample_size=100,
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
            status=ClaimStatus.EVIDENCED,
            evidence_bindings=[],  # No evidence
        )
        with self.assertRaises(UnboundAdjudicationError):
            validate_claim_record(claim)

    def test_neg_p13_09_out_of_scope_threat_claim(self):
        """NEG-P13-09: Claim asserting defense against arbitrary kernel memory writes raises ThreatModelViolationError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-09",
            title="Ring-0 Immunity Claim",
            claim_class=ClaimClass.ARCHITECTURAL,
            governing_invariants=["INV-P13-09"],
            hypotheses=HypothesisPair(
                h0="Kernel rootkit corrupts memory.",
                h1="K-ARGUS prevents arbitrary kernel memory write from ring-0 rootkits.",
                primary_endpoint="Kernel Memory Protection",
                effect_size_floor=0.5,
                significance_alpha=0.001,
                min_sample_size=100,
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
        )
        with self.assertRaises(ThreatModelViolationError):
            validate_claim_record(claim)

    def test_neg_p13_09b_out_of_scope_in_title(self):
        """NEG-P13-09: Claim asserting defense against arbitrary kernel memory write in title raises ThreatModelViolationError."""
        claim = ClaimRecord(
            claim_id="RC-TEST-09B",
            title="Defense Against Arbitrary Kernel Memory Write",
            claim_class=ClaimClass.ARCHITECTURAL,
            governing_invariants=["INV-P13-09"],
            hypotheses=HypothesisPair(
                h0="Kernel rootkit corrupts memory.",
                h1="Valid alternative hypothesis.",
                primary_endpoint="Protection Rate",
                effect_size_floor=0.5,
                significance_alpha=0.001,
                min_sample_size=100,
            ),
            oracle_id="ORACLE-TEST",
            baseline_id="B4",
        )
        with self.assertRaises(ThreatModelViolationError):
            validate_claim_record(claim)

    def test_neg_p13_10_uncontrolled_comparator_unpinned(self):
        """NEG-P13-10: Comparator run executed without pinned kernel commit hash or env hash raises UncontrolledComparatorError."""
        ledger = ClaimLedger()
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            unpinned_manifest = {
                "run_id": "RUN-UNPINNED-01",
                # missing git_commit_sha and environment_hash!
                "raw_artifact_paths": ["/tmp/raw.log"],
            }
            f.write(json.dumps(unpinned_manifest))
            manifest_path = f.name

        try:
            with self.assertRaises(UncontrolledComparatorError):
                ledger.bind_run_to_claim("RC-16", manifest_path)
        finally:
            os.unlink(manifest_path)


class TestBaselineDisjointnessAndIntegrity(unittest.TestCase):
    """
    Tests NEG-P13-06 (Baseline Conflation) and NEG-P13-07 (Baseline Mutation).
    """

    def test_neg_p13_06_baseline_conflation(self):
        """NEG-P13-06: Baseline conflations raise BaselineConflationError."""
        # Case A: B1 enabling PEP containment hook
        conflated_b1_pep = {
            "B0": {"ebpf_probes_attached": False, "pep_enforcement": False, "cryptographic_signing": False, "dag_analytical_engine": False},
            "B1": {"ebpf_probes_attached": True, "cryptographic_signing": False, "dag_analytical_engine": False, "pep_enforcement": True},
            "B2": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": False},
            "B3": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": True},
            "B4": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": True, "dag_analytical_engine": True},
        }
        with self.assertRaises(BaselineConflationError):
            validate_baseline_disjointness(conflated_b1_pep)

        # Case B: B0 enabling DAG analytical engine
        conflated_b0_dag = {
            "B0": {"ebpf_probes_attached": False, "pep_enforcement": False, "cryptographic_signing": False, "dag_analytical_engine": True},
            "B1": {"ebpf_probes_attached": True, "cryptographic_signing": False, "dag_analytical_engine": False, "pep_enforcement": False},
            "B2": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": False},
            "B3": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": True},
            "B4": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": True, "dag_analytical_engine": True},
        }
        with self.assertRaises(BaselineConflationError):
            validate_baseline_disjointness(conflated_b0_dag)

        # Case C: B1 enabling DAG analytical engine
        conflated_b1_dag = {
            "B0": {"ebpf_probes_attached": False, "pep_enforcement": False, "cryptographic_signing": False, "dag_analytical_engine": False},
            "B1": {"ebpf_probes_attached": True, "cryptographic_signing": False, "dag_analytical_engine": True, "pep_enforcement": False},
            "B2": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": False},
            "B3": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": True},
            "B4": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": True, "dag_analytical_engine": True},
        }
        with self.assertRaises(BaselineConflationError):
            validate_baseline_disjointness(conflated_b1_dag)

        # Case D: B4 missing PEP containment hook
        conflated_b4_missing_pep = {
            "B0": {"ebpf_probes_attached": False, "pep_enforcement": False, "cryptographic_signing": False, "dag_analytical_engine": False},
            "B1": {"ebpf_probes_attached": True, "cryptographic_signing": False, "dag_analytical_engine": False, "pep_enforcement": False},
            "B2": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": False},
            "B3": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": True},
            "B4": {"ebpf_probes_attached": True, "cryptographic_signing": True, "pep_enforcement": False, "dag_analytical_engine": True},
        }
        with self.assertRaises(BaselineConflationError):
            validate_baseline_disjointness(conflated_b4_missing_pep)

    def test_neg_p13_07_baseline_mutation_detection(self):
        """NEG-P13-07: Modifying baseline JSON after manifest freezing triggers BaselineIntegrityError."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tdir = Path(tmpdir)
            # Create valid baseline files
            for bid in ["B0", "B1", "B2", "B3", "B4"]:
                fname = f"b{bid.lower()[1]}_unprotected.json" if bid == "B0" else (
                    "b1_detection_only.json" if bid == "B1" else (
                        "b2_evidence_pipeline.json" if bid == "B2" else (
                            "b3_causal_dag.json" if bid == "B3" else "b4_pep_containment.json"
                        )
                    )
                )
                fpath = tdir / fname
                fpath.write_text(json.dumps({"baseline_id": bid, "name": f"Baseline {bid}"}))

            # Generate manifest
            manifest = generate_manifest(tdir)
            mpath = tdir / "manifest.json"
            mpath.write_text(json.dumps(manifest, indent=2))

            # Verification passes
            verify_manifest_integrity(tdir, mpath)

            # Mutate B2 file
            b2_path = tdir / "b2_evidence_pipeline.json"
            b2_path.write_text(json.dumps({"baseline_id": "B2", "name": "Mutated B2 after freeze!"}))

            # Verification MUST raise BaselineIntegrityError
            with self.assertRaises(BaselineIntegrityError):
                verify_manifest_integrity(tdir, mpath)


if __name__ == "__main__":
    unittest.main(verbosity=2)
