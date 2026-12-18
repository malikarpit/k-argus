# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D26/M4 All Capability Artifacts & Provenance Classes Export Bundle.
"""

import json
import os
import shutil
import sys
import tempfile
import unittest
from unittest.mock import patch

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest import d26_demo_export_bundle as bundle
from testbed.phase2.guest.d26_demo_export_bundle import (
    DemoExportBundleEngine,
    ExportSanitizer,
    ProvenanceClass,
)


class TestD26DemoExportBundle(unittest.TestCase):
    def setUp(self) -> None:
        self.test_dir = tempfile.mkdtemp(prefix="kargus_d26_bundle_test_")
        self.engine = DemoExportBundleEngine(export_root=self.test_dir)

    def tearDown(self) -> None:
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def test_01_provenance_classes_coverage(self) -> None:
        """Verify that all 6 required provenance classes are represented in M4 bundle."""
        classes_in_records = {r.provenance_class for r in self.engine.records}
        for pc in ProvenanceClass:
            self.assertIn(pc, classes_in_records, f"Missing provenance class {pc.value}")
        self.assertEqual(len(self.engine.records), 9)

    def test_02_export_sanitizer_and_canary_detection(self) -> None:
        """Verify secret redaction, token hashing, and secret canary catching."""
        # Redaction of private keys
        raw_key = "-----BEGIN " + "RSA " + "PRIVATE KEY-----\nMIIEowIBAAKCAQEA0...\n-----END " + "RSA " + "PRIVATE KEY-----"
        sanitized_key = ExportSanitizer.sanitize_string(raw_key)
        self.assertEqual(sanitized_key, "[REDACTED_PRIVATE_KEY]")

        # Token hashing
        raw_token = "cap_tok_9981827491028471928471"
        hashed = ExportSanitizer.hash_token(raw_token)
        self.assertEqual(len(hashed), 64)
        self.assertNotEqual(raw_token, hashed)

        # Secret canary detection (must raise ValueError)
        canary_payload = "Leaked internal value CANARY-SECRET-NONCE-12345"
        with self.assertRaises(ValueError) as ctx:
            ExportSanitizer.sanitize_string(canary_payload)
        self.assertIn("SECRET_CANARY_DETECTED", str(ctx.exception))

    def test_03_bundle_generation_and_quarantine_isolation(self) -> None:
        """Verify raw evidence quarantine and sanitized output generation."""
        manifest = self.engine.generate_bundle()
        self.assertEqual(manifest["pass_id"], "D26/M4")
        self.assertEqual(manifest["scope"], "SYNTHETIC_FIXTURE")
        self.assertEqual(manifest["claims"]["demo_readiness"], "NOT_ASSESSED")
        self.assertEqual(manifest["claims"]["p13_research_validity"], "PENDING")

        # Quarantined raw dir contains canary, sanitized dir does NOT
        quarantine_files = os.listdir(self.engine.quarantine_dir)
        self.assertGreater(len(quarantine_files), 0)
        sanitized_files = os.listdir(self.engine.sanitized_dir)
        self.assertGreater(len(sanitized_files), 0)

        # Verify integrity using engine
        manifest_path = os.path.join(self.engine.sanitized_dir, "bundle_manifest.json")
        ok, errors = self.engine.verify_bundle_integrity(manifest_path)
        self.assertTrue(ok, f"Integrity check failed: {errors}")
        self.assertEqual(len(errors), 0)

    def test_04_corruption_detection(self) -> None:
        """Verify that deliberate byte corruption in an artifact is caught."""
        manifest = self.engine.generate_bundle()
        manifest_path = os.path.join(self.engine.sanitized_dir, "bundle_manifest.json")

        # Deliberately tamper with one sanitized file
        with open(manifest_path, "r") as f:
            m = json.load(f)
        first_art_name = list(m["artifacts"].keys())[0]
        first_art_path = m["artifacts"][first_art_name]["path"]

        # Append corrupted bytes
        with open(first_art_path, "ab") as af:
            af.write(b"TAMPERED_BYTES")

        ok, errors = self.engine.verify_bundle_integrity(manifest_path)
        self.assertFalse(ok)
        self.assertGreater(len(errors), 0)
        self.assertTrue(any("mismatch" in e for e in errors))

    def test_05_milestone_m4_exit_gate_certification(self) -> None:
        """Verify Milestone M4 exit gate evaluation."""
        state_dir = os.path.join(self.test_dir, ".agents", "plans")
        os.makedirs(state_dir)
        state_path = os.path.join(state_dir, "phase-2-demo-state.json")
        state = {
            "milestones": {"M4": {"status": "COMPLETE", "evidence": ["local-test-fixture"]}},
            "cards": {
                pid.split("/")[0]: {"passes": {"M4": {"status": "PASS"}}}
                for pid in self.engine.M4_PASSES
            },
        }
        with patch.object(bundle, "REPO_ROOT", self.test_dir):
            for status, expected in [("NOT_RUN", False), ("PASS", True)]:
                state["cards"]["D26"]["passes"]["M4"]["status"] = status
                with open(state_path, "w", encoding="utf-8") as stream:
                    json.dump(state, stream)
                cert = self.engine.certify_milestone_m4_exit_gate()
                self.assertEqual(cert["milestone"], "M4")
                self.assertEqual(cert["total_passes"], 14)
                self.assertEqual(cert["certified"], expected)
                self.assertEqual(cert["claims"]["demo_readiness"], "NOT_ASSESSED")


if __name__ == "__main__":
    unittest.main()
