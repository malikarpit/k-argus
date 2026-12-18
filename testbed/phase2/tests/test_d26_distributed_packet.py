# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Joined Distributed Run Packet Exporter (Pass D26/M2).
"""

import os
import json
import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_two_kernel_procedures import (
    TwoKernelFaultProcedureRegistry,
)
from testbed.phase2.guest.d26_distributed_packet import (
    DistributedRunPacketExporter,
    SecretLeakageError,
)


class TestD26DistributedPacket(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp(prefix="kargus_d26_test_")
        self.exporter = DistributedRunPacketExporter(export_root=self.tmp_dir)
        self.proc_runner = TwoKernelFaultProcedureRegistry()
        self.proc_results = self.proc_runner.run_all_procedures()

    def tearDown(self) -> None:
        self.proc_runner.cleanup()
        shutil.rmtree(self.tmp_dir, ignore_errors=True)

    def test_export_and_validate_packet(self) -> None:
        """Exports full M2 distributed run packet and validates cryptographic integrity."""
        raw_receipt = b"KMR2\x01\x00\x00\x00" + b"\x00" * 80
        raw_spool = b"KGSP\x01\x00\x00\x00" + b"\x00" * 24

        manifest = self.exporter.export_m2_distributed_packet(
            procedure_results=self.proc_results,
            quarantined_raw_artifacts={
                "receipt_kmr2.bin": raw_receipt,
                "spool_kgsp.bin": raw_spool,
            },
        )

        self.assertEqual(manifest["milestone"], "M2_GENUINE_TWO_KERNEL_DISTRIBUTION")
        self.assertEqual(manifest["demo_ready"], "NOT_ASSESSED")
        self.assertEqual(manifest["evidence_class"], "SYNTHETIC_MODEL_FIXTURE")
        self.assertEqual(manifest["p13_research_validity"], "PENDING")
        self.assertGreaterEqual(len(manifest["packet_files"]), 8)

        # Independent validation
        valid, errors = self.exporter.validate_packet_integrity()
        self.assertTrue(valid, f"Manifest validation failed with errors: {errors}")
        self.assertEqual(len(errors), 0)

    def test_fixture_cannot_claim_demo_ready(self) -> None:
        self.exporter.export_m2_distributed_packet(self.proc_results)
        path = Path(self.tmp_dir) / "manifest.json"
        manifest = json.loads(path.read_text())
        manifest["demo_ready"] = "READY"
        path.write_text(json.dumps(manifest))
        valid, errors = self.exporter.validate_packet_integrity()
        self.assertFalse(valid)
        self.assertTrue(any("demo_ready" in error for error in errors))

    def test_rehashed_fixture_provenance_cannot_claim_demo_ready(self) -> None:
        self.exporter.export_m2_distributed_packet(self.proc_results)
        path = Path(self.tmp_dir) / "provenance_and_claims.json"
        claims = json.loads(path.read_text())
        claims["demo_ready"] = "READY"
        path.write_text(json.dumps(claims))
        manifest_path = Path(self.tmp_dir) / "manifest.json"
        manifest = json.loads(manifest_path.read_text())
        aggregate = hashlib.sha256()
        for entry in manifest["packet_files"]:
            raw = (Path(self.tmp_dir) / entry["file"]).read_bytes()
            entry["bytes"] = len(raw)
            entry["sha256"] = hashlib.sha256(raw).hexdigest()
            aggregate.update(entry["file"].encode())
            aggregate.update(entry["sha256"].encode())
        manifest["aggregate_sha256"] = aggregate.hexdigest()
        manifest_path.write_text(json.dumps(manifest))
        valid, errors = self.exporter.validate_packet_integrity()
        self.assertFalse(valid)
        self.assertTrue(any("demo_ready" in error for error in errors))

    def test_corruption_detection(self) -> None:
        """Injects byte corruption into exported file and asserts detection."""
        self.exporter.export_m2_distributed_packet(
            procedure_results=self.proc_results,
        )
        detected = self.exporter.test_corruption_detection()
        self.assertTrue(detected, "Corruption detection failed to catch modified file")

    def test_secret_canary_rejection(self) -> None:
        """Exporting an unredacted secret canary with fail_on_canary=True raises SecretLeakageError."""
        secret_sample = "Encountered: canary_secret_test_canary_12345 in logs"
        self.assertTrue(self.exporter.scan_for_secrets(secret_sample))

        bad_results = list(self.proc_results)
        # Inject secret canary into error_detail of first result
        bad_p = bad_results[0]
        bad_p.error_detail = "canary_secret_exfiltration_attempt_12345"

        with self.assertRaises(SecretLeakageError):
            self.exporter.export_m2_distributed_packet(
                procedure_results=bad_results,
                fail_on_canary=True,
            )

    def test_quarantined_raw_evidence_isolation(self) -> None:
        """Confirms raw evidence is quarantined and presentation files are sanitized."""
        raw_bytes = b"BINARY_EVIDENCE_STREAM\x00\xff\xee"
        self.exporter.export_m2_distributed_packet(
            procedure_results=self.proc_results,
            quarantined_raw_artifacts={"evidence.bin": raw_bytes},
        )

        # Check raw file is in quarantined_raw directory
        quarantined_file = Path(self.tmp_dir) / "quarantined_raw" / "evidence.bin"
        self.assertTrue(quarantined_file.exists())
        self.assertEqual(quarantined_file.read_bytes(), raw_bytes)

        # Check manifest classifications
        manifest = self.exporter.export_m2_distributed_packet(
            procedure_results=self.proc_results,
            quarantined_raw_artifacts={"evidence.bin": raw_bytes},
        )
        classifications = {e["file"]: e["classification"] for e in manifest["packet_files"]}
        self.assertEqual(classifications["quarantined_raw/evidence.bin"], "QUARANTINED_RAW_EVIDENCE")
        self.assertEqual(classifications["joined_topology.json"], "SANITIZED_PRESENTATION_RECORD")


if __name__ == "__main__":
    unittest.main()
