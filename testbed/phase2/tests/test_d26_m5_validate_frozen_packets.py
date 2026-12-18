# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D26/M5 Independent Validation of Frozen Run Packets.
"""

import hashlib
import json
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from testbed.phase2.guest.d26_m5_validate_frozen_packets import (
    FrozenPacketValidator,
)


class TestD26M5ValidateFrozenPackets(unittest.TestCase):
    def setUp(self) -> None:
        self.validator = FrozenPacketValidator()

    def test_01_validate_milestone_m4_packets(self) -> None:
        """Check packet discovery, hash comparison and absence of a readiness claim."""
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            artifact = root / "workload.txt"
            artifact.write_bytes(b"fixture workload evidence")
            for name in ("verification-receipt.json", "review-receipt.json", "acceptance-receipt.json"):
                (root / name).write_text('{"scope":"SYNTHETIC_FIXTURE"}')
            (root / "artifact-manifest.json").write_text(json.dumps({"files": [{
                "path": str(artifact), "bytes": artifact.stat().st_size,
                "sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            }]}))
            state = root / "state.json"
            state.write_text(json.dumps({"cards": {"D26": {"passes": {"M4": {
                "id": "D26/M4", "status": "PASS", "evidence": [str(root / "artifact-manifest.json")],
            }}}}}))
            validator = FrozenPacketValidator(state_file_path=str(state))
            result = validator.run_full_validation("M4")
            self.assertEqual(result["canonical_passes_audited"], 1)
            self.assertEqual(result["total_artifacts_recomputed"], 1)
            self.assertEqual(result["overall_status"], "REGISTERED_PACKETS_VALID")
            self.assertEqual(result["claims"]["demo_readiness"], "NOT_ASSESSED")
            artifact.write_bytes(b"different fixture evidence")
            result = validator.run_full_validation("M4")
            self.assertEqual(result["overall_status"], "FAIL")
            self.assertGreater(result["corrupted_artifacts"], 0)

    def test_02_empty_manifest_is_refused(self) -> None:
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            for name in ("verification-receipt.json", "review-receipt.json", "acceptance-receipt.json"):
                (root / name).write_text('{}')
            (root / "artifact-manifest.json").write_text('{"artifacts":[]}')
            result = self.validator.validate_pass_directory("D25/M5", folder)
            self.assertTrue(result.four_tiers_present)
            self.assertEqual(result.to_dict()["status"], "FAIL")
            self.assertIn("Missing nonempty artifact inventory", " ".join(result.errors))

    def test_03_tamper_and_corruption_detection(self) -> None:
        """Verify that any missing receipt or corrupted artifact hash fails audit."""
        temp_dir = tempfile.mkdtemp(prefix="kargus_d26_test_tamper_")
        try:
            # Create a mock pass with missing acceptance receipt
            with open(os.path.join(temp_dir, "verification-receipt.json"), "w") as f:
                json.dump({"test": 1}, f)
            with open(os.path.join(temp_dir, "review-receipt.json"), "w") as f:
                json.dump({"test": 1}, f)
            with open(os.path.join(temp_dir, "artifact-manifest.json"), "w") as f:
                json.dump({"artifacts": []}, f)

            res = self.validator.validate_pass_directory("MOCK-PASS", temp_dir)
            self.assertFalse(res.four_tiers_present)
            self.assertEqual(res.to_dict()["status"], "FAIL")
            self.assertTrue(any("Missing receipt tiers" in e for e in res.errors))

        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_04_secret_canary_leak_detection(self) -> None:
        """Verify that any leaked canary token in a receipt triggers security failure."""
        temp_dir = tempfile.mkdtemp(prefix="kargus_d26_test_canary_")
        try:
            for r in ["verification-receipt.json", "review-receipt.json", "artifact-manifest.json", "acceptance-receipt.json"]:
                with open(os.path.join(temp_dir, r), "w") as f:
                    content = {"valid": True}
                    if r == "acceptance-receipt.json":
                        content["leak"] = "CANARY-LEAKED-SECRET-4481"
                    json.dump(content, f)

            res = self.validator.validate_pass_directory("CANARY-TEST", temp_dir)
            self.assertEqual(res.canaries_found, 1)
            self.assertEqual(res.to_dict()["status"], "FAIL")
            self.assertTrue(any("Secret canary leaked" in e for e in res.errors))

        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
