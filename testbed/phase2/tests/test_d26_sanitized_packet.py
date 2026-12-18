# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Sanitized Live-Chain & Refusal Run Packet Exporter (Pass D26/M1).
"""

import os
import sys
import tempfile
import unittest

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d25_oracle_registry import (
    IncidentChainResult,
    LocalIncidentExecutionHarness,
)
from testbed.phase2.guest.d26_sanitized_packet import (
    RunPacketExporter,
    Sanitizer,
    SecretLeakageError,
)


class TestD26SanitizedPacket(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.mkdtemp()
        self.exporter = RunPacketExporter(export_root=self.tmp_dir)
        self.harness = LocalIncidentExecutionHarness()

    def test_sanitizer_redacts_canary_secrets(self) -> None:
        """Sanitizer catches and redacts secret canaries."""
        text_with_secret = "Here is my canary_secret_super_secret_12345 in plain text"
        self.assertTrue(Sanitizer.scan_for_secrets(text_with_secret))
        
        clean = Sanitizer.sanitize_string(text_with_secret)
        self.assertFalse(Sanitizer.scan_for_secrets(clean))
        self.assertIn("[REDACTED_SECRET]", clean)

    def test_export_and_validate_packet(self) -> None:
        """Exports run packet and verifies manifest integrity without errors."""
        admitted = self.harness.execute_genuine_incident_loop()
        refusals = self.harness.execute_negative_refusal_controls()

        manifest = self.exporter.export_m1_run_packet(admitted, refusals)
        self.assertEqual(len(manifest["packet_files"]), 3)

        valid, errors = self.exporter.validate_packet_integrity()
        self.assertTrue(valid, f"Validation failed with: {errors}")
        self.assertEqual(len(errors), 0)

    def test_tamper_detection(self) -> None:
        """Tampering with an exported file causes integrity validation to fail."""
        admitted = self.harness.execute_genuine_incident_loop()
        refusals = self.harness.execute_negative_refusal_controls()
        self.exporter.export_m1_run_packet(admitted, refusals)

        # Tamper with provenance.json
        prov_path = os.path.join(self.exporter.export_root, "provenance.json")
        with open(prov_path, "a") as f:
            f.write("\n// tampered malicious comment")

        valid, errors = self.exporter.validate_packet_integrity()
        self.assertFalse(valid)
        self.assertTrue(any("mismatch" in e.lower() for e in errors))


if __name__ == "__main__":
    unittest.main()
