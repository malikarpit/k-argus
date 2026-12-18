# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Unit tests for Pass D08/M3 All-Node Evidence, Identity, and Replay Boundary Verifier."""

import json
import unittest

from testbed.phase2.guest.d08_all_node_evidence_boundary import (
    AllNodeEvidenceBoundaryHarness,
    MAX_FRAME_BYTES,
)


class TestD08AllNodeEvidenceBoundary(unittest.TestCase):
    def setUp(self):
        self.harness = AllNodeEvidenceBoundaryHarness()

    def test_all_10_nodes_positive_admission(self):
        """All 10 nodes successfully sign and cross-admit evidence envelopes."""
        for node in self.harness.SUPPORTED_NODES:
            frame = self.harness.sign_envelope(
                node_id=node,
                payload_dict={"event": "PROCESS_EXEC", "pid": 1234, "node": node},
                target_node="node-01",
                seq=1,
            )
            dec = self.harness.verify_and_admit(frame, receiving_node="node-01")
            self.assertTrue(dec.admitted)
            self.assertEqual(dec.status, "PASS_ADMITTED")
            self.assertEqual(dec.node_id, node)
            self.assertTrue(dec.witness_counted)

    def test_adversarial_rejections_and_zero_authority_recovery(self):
        """Tests complete 11-condition rejection matrix and subsequent positive recovery."""
        # 1. Zero-length wire frame
        dec1 = self.harness.verify_and_admit(b"")
        self.assertFalse(dec1.admitted)
        self.assertEqual(dec1.status, "FAIL_MALFORMED")

        # 2. Oversized wire frame (>64KB)
        oversized = b"X" * (MAX_FRAME_BYTES + 10)
        dec2 = self.harness.verify_and_admit(oversized)
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_OVERSIZED")

        # 3. Unknown version
        valid_frame = self.harness.sign_envelope(
            node_id="node-02",
            payload_dict={"data": "test_version"},
            seq=10,
        )
        parsed = json.loads(valid_frame.decode("utf-8"))
        parsed["version"] = 99
        dec3 = self.harness.verify_and_admit(json.dumps(parsed).encode("utf-8"))
        self.assertFalse(dec3.admitted)
        self.assertEqual(dec3.status, "FAIL_UNKNOWN_VERSION")

        # 4. Wrong key / Unknown key
        parsed = json.loads(valid_frame.decode("utf-8"))
        parsed["key_id"] = "ed25519-node-99-v1"
        dec4 = self.harness.verify_and_admit(json.dumps(parsed).encode("utf-8"))
        self.assertFalse(dec4.admitted)
        self.assertEqual(dec4.status, "FAIL_WRONG_KEY")

        # 5. Revoked key
        self.harness.revoke_node_key("node-03")
        revoked_frame = self.harness.sign_envelope(
            node_id="node-03",
            payload_dict={"data": "revoked_node"},
            seq=20,
        )
        dec5 = self.harness.verify_and_admit(revoked_frame)
        self.assertFalse(dec5.admitted)
        self.assertEqual(dec5.status, "FAIL_REVOKED_KEY")

        # 6. Tampered payload
        tampered = json.loads(valid_frame.decode("utf-8"))
        tampered["payload_b64"] = tampered["payload_b64"][:-4] + "AAAA"
        dec6 = self.harness.verify_and_admit(json.dumps(tampered).encode("utf-8"))
        self.assertFalse(dec6.admitted)
        self.assertEqual(dec6.status, "FAIL_TAMPER")

        # 7. Replay attack
        replay_frame = self.harness.sign_envelope(
            node_id="node-04",
            payload_dict={"data": "replay_payload"},
            seq=30,
            nonce="nonce-unique-123",
        )
        dec7_first = self.harness.verify_and_admit(replay_frame)
        self.assertTrue(dec7_first.admitted)
        dec7_second = self.harness.verify_and_admit(replay_frame)
        self.assertFalse(dec7_second.admitted)
        self.assertEqual(dec7_second.status, "FAIL_REPLAY")

        # 8. Equivocation check (same seq, different payload)
        equiv_frame1 = self.harness.sign_envelope(
            node_id="node-05",
            payload_dict={"claim": "A"},
            seq=40,
        )
        dec8_1 = self.harness.verify_and_admit(equiv_frame1)
        self.assertTrue(dec8_1.admitted)

        equiv_frame2 = self.harness.sign_envelope(
            node_id="node-05",
            payload_dict={"claim": "B"},  # Conflicting payload under same seq
            seq=40,
        )
        dec8_2 = self.harness.verify_and_admit(equiv_frame2)
        self.assertFalse(dec8_2.admitted)
        self.assertEqual(dec8_2.status, "FAIL_EQUIVOCATION")

        # 9. Credential spoofing (node-06 claiming node-07's key)
        spoofed = json.loads(valid_frame.decode("utf-8"))
        spoofed["source_node"] = "node-06"
        spoofed["key_id"] = "ed25519-node-07-v1"
        dec9 = self.harness.verify_and_admit(json.dumps(spoofed).encode("utf-8"))
        self.assertFalse(dec9.admitted)
        self.assertEqual(dec9.status, "FAIL_CREDENTIAL_SPOOFING")

        # 10. Old incarnation check
        old_inc = json.loads(valid_frame.decode("utf-8"))
        old_inc["incarnation"] = 0  # < current incarnation 1
        dec10 = self.harness.verify_and_admit(json.dumps(old_inc).encode("utf-8"))
        self.assertFalse(dec10.admitted)
        self.assertEqual(dec10.status, "FAIL_OLD_INCARNATION")

        # 11. ZERO AUTHORITY RECOVERY:
        # After all rejections above, an uncorrupted valid positive frame from node-08 succeeds immediately
        clean_frame = self.harness.sign_envelope(
            node_id="node-08",
            payload_dict={"event": "CLEAN_RECOVERY", "status": "NOMINAL"},
            seq=100,
        )
        dec_clean = self.harness.verify_and_admit(clean_frame)
        self.assertTrue(dec_clean.admitted)
        self.assertEqual(dec_clean.status, "PASS_ADMITTED")
        self.assertEqual(dec_clean.node_id, "node-08")


if __name__ == "__main__":
    unittest.main()
