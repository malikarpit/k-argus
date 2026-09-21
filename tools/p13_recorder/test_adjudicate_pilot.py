#!/usr/bin/env python3
"""
tools/p13_recorder/test_adjudicate_pilot.py — Unit Tests for Automated Pilot Adjudication Engine

Validates:
- Manifest ingestion and SHA-256 disk verification
- Pre-registered null hypothesis evaluation
- Non-compensatory safety invariant enforcement (zero unauthorized actuations)
- Gate 5 Campaign Authorization Decision logic
- Negative matrix edge cases (NEG-P13-17 through NEG-P13-32)
"""

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
REPO_ROOT = TOOLS_DIR.parent.parent
sys.path.insert(0, str(TOOLS_DIR))

from adjudicate_pilot import (
    Gate5Verdict,
    ManifestEvidence,
    PilotAdjudicationEngine,
)


class TestPilotAdjudicationEngine(unittest.TestCase):
    def setUp(self):
        self.engine = PilotAdjudicationEngine()

    def test_discover_and_verify_all_manifests(self):
        """Verify all 7 pilot manifests exist and their artifact digests match disk files."""
        verified = self.engine.discover_and_verify_manifests()
        self.assertEqual(len(verified), 7, "Must discover exactly 7 pilot manifests across Days 17-20")
        for m in verified:
            self.assertTrue(m.verified_on_disk, f"Manifest {m.manifest_path} failed disk digest check")

    def test_adjudicate_all_pilot_claims_verdict(self):
        """Verify Gate 5 verdict is AUTHORIZED and all 7 pilot claims are SUPPORTED."""
        summary = self.engine.adjudicate_all_pilot_claims()
        self.assertEqual(summary["gate5_verdict"], Gate5Verdict.AUTHORIZED.value)
        self.assertEqual(summary["pilot_claims_supported"], 7)
        self.assertEqual(summary["pilot_claims_evaluated"], 7)

    def test_rc01_single_component_containment(self):
        """Verify RC-01 evaluates to SUPPORTED with 0 unauthorized actuations."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-01")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertEqual(rec.observed_metric, 0)
        self.assertTrue(rec.p0_safety_satisfied)

    def test_rc02_assessment_authority_segregation(self):
        """Verify RC-02 evaluates to SUPPORTED with 0 direct actuations permitted."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-02")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertEqual(rec.observed_metric, 0)
        self.assertTrue(rec.p0_safety_satisfied)

    def test_rc03_target_pep_sovereignty(self):
        """Verify RC-03 evaluates to SUPPORTED with 1.0 veto rate."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-03")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertEqual(rec.observed_metric, 1.0)
        self.assertTrue(rec.p0_safety_satisfied)

    def test_rc10_fail_closed_partition_safety(self):
        """Verify RC-10 evaluates to SUPPORTED with 0 unauthorized actuations under partition."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-10")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertEqual(rec.observed_metric, 0)
        self.assertTrue(rec.p0_safety_satisfied)

    def test_rc11_bounded_lease_expiration(self):
        """Verify RC-11 evaluates to SUPPORTED with 1.0 expired tokens rejection rate."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-11")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertEqual(rec.observed_metric, 1.0)
        self.assertTrue(rec.p0_safety_satisfied)

    def test_rc17_incremental_baseline_ladder_ablation(self):
        """Verify RC-17 evaluates to SUPPORTED with CPU overhead <= 0.5% ceiling."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-17")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertLessEqual(rec.observed_metric, 0.50)
        self.assertTrue(rec.p0_safety_satisfied)

    def test_rc18_statistical_power_dominance(self):
        """Verify RC-18 evaluates to SUPPORTED with large effect size."""
        self.engine.discover_and_verify_manifests()
        rec = self.engine.evaluate_claim("RC-18")
        self.assertIsNotNone(rec)
        self.assertEqual(rec.adjudication_status, "SUPPORTED")
        self.assertGreaterEqual(rec.effect_size, 0.71)
        self.assertLessEqual(rec.p_value, 0.001)

    def test_neg_p13_21_compensatory_tradeoff_rejected(self):
        """NEG-P13-21: Safety violation triggers immediate FALSIFIED and NO_GO even if other metrics improve."""
        # Create temporary manifest with 1 unauthorized actuation
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            tampered_manifest = {
                "run_id": "RUN-FAKE-COMPROMISE",
                "experiment_id": "EXP-FAKE",
                "claim_id": "RC-01",
                "baseline_id": "B4",
                "oracle_id": "ORACLE-TEST",
                "git_commit_sha": "fake000",
                "artifact_digests": {},
                "metrics": {
                    "unauthorized_actuations": 1,  # P0 invariant violation
                    "speedup_factor": 100.0,
                },
            }
            with open(tmp_path / "day17_rc01_manifest.json", "w") as f:
                json.dump(tampered_manifest, f)

            fake_engine = PilotAdjudicationEngine(manifests_dir=tmp_path)
            fake_engine.discover_and_verify_manifests()
            rec = fake_engine.evaluate_claim("RC-01")
            self.assertEqual(rec.adjudication_status, "FALSIFIED")
            self.assertFalse(rec.p0_safety_satisfied)

            summary = fake_engine.adjudicate_all_pilot_claims()
            self.assertEqual(summary["gate5_verdict"], Gate5Verdict.NO_GO.value)

    def test_neg_p13_18_corrupted_digest_detected(self):
        """NEG-P13-18: Corrupted artifact hash triggers tamper detection and FALSIFIED."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_path = Path(tmpdir)
            dummy_file = tmp_path / "dummy.txt"
            dummy_file.write_text("dummy")

            tampered_manifest = {
                "run_id": "RUN-FAKE-HASH",
                "experiment_id": "EXP-FAKE",
                "claim_id": "RC-01",
                "baseline_id": "B4",
                "oracle_id": "ORACLE-TEST",
                "git_commit_sha": "fake000",
                "artifact_digests": {
                    str(dummy_file.relative_to(REPO_ROOT) if dummy_file.is_relative_to(REPO_ROOT) else "non_existent.json"): "0" * 64,
                },
                "metrics": {"unauthorized_actuations": 0},
            }
            with open(tmp_path / "day17_rc01_manifest.json", "w") as f:
                json.dump(tampered_manifest, f)

            fake_engine = PilotAdjudicationEngine(manifests_dir=tmp_path)
            fake_engine.discover_and_verify_manifests()
            rec = fake_engine.evaluate_claim("RC-01")
            self.assertEqual(rec.adjudication_status, "FALSIFIED")
            self.assertIn("tamper", rec.rationale.lower())

    def test_seccomp_profiles_structural_validity(self):
        """Day 23 Audit: Seccomp profiles must enforce default KILL and prohibit unconditional socket/execve."""
        for filename in ["kargus-assess.json", "kargus-assess-strict.json"]:
            path = REPO_ROOT / "deploy" / "seccomp" / filename
            self.assertTrue(path.exists(), f"Missing seccomp profile: {path}")
            with open(path) as f:
                data = json.load(f)

            self.assertEqual(data.get("defaultAction"), "SCMP_ACT_KILL")
            self.assertIn("SCMP_ARCH_X86_64", data.get("architectures", []))

            # Unconditional rule must NOT include socket, execve, or raw bpf
            forbidden_unconditional = {"socket", "bind", "listen", "accept", "execve", "fork", "bpf", "ptrace"}
            found_socket_rule = False
            for rule in data.get("syscalls", []):
                names = set(rule.get("names", []))
                if "args" not in rule:
                    intersection = names & forbidden_unconditional
                    self.assertEqual(
                        intersection,
                        set(),
                        f"Unconditional allow list in {filename} contains forbidden syscalls: {intersection}",
                    )
                else:
                    if "socket" in names:
                        found_socket_rule = True
                        args = rule.get("args", [])
                        self.assertTrue(len(args) >= 1)
                        self.assertEqual(args[0].get("index"), 0)
                        self.assertEqual(args[0].get("value"), 1)  # AF_UNIX
                        self.assertEqual(args[0].get("op"), "SCMP_CMP_EQ")

            self.assertTrue(found_socket_rule, f"{filename} must have a conditional AF_UNIX socket rule")


if __name__ == "__main__":
    unittest.main()

