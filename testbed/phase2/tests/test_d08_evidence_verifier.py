# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Pass D08/M1 Evidence, Identity, and Replay Boundary Verifier.
"""

import unittest
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    from testbed.phase2.guest.d08_evidence_verifier import (
        D08EvidenceVerifier,
        DurableNonceLedger,
        EnrolledIdentity,
        create_signed_frame,
        ROLE_OBSERVATION,
        ROLE_ASSESSMENT,
        ROLE_AUTHORITY,
        MAX_FRAME_BYTES,
    )
except ModuleNotFoundError:
    from d08_evidence_verifier import (
        D08EvidenceVerifier,
        DurableNonceLedger,
        EnrolledIdentity,
        create_signed_frame,
        ROLE_OBSERVATION,
        ROLE_ASSESSMENT,
        ROLE_AUTHORITY,
        MAX_FRAME_BYTES,
    )


class TestD08EvidenceVerifier(unittest.TestCase):
    def setUp(self):
        # Generate test identities
        self.obs_privkey = ed25519.Ed25519PrivateKey.generate()
        self.obs_pubkey_bytes = self.obs_privkey.public_key().public_bytes_raw()
        self.obs_identity = EnrolledIdentity(
            key_id="key-node-01-obs",
            public_key_bytes=self.obs_pubkey_bytes,
            role=ROLE_OBSERVATION,
            node_id="node-01",
        )

        self.auth_privkey = ed25519.Ed25519PrivateKey.generate()
        self.auth_pubkey_bytes = self.auth_privkey.public_key().public_bytes_raw()
        self.auth_identity = EnrolledIdentity(
            key_id="key-node-01-auth",
            public_key_bytes=self.auth_pubkey_bytes,
            role=ROLE_AUTHORITY,
            node_id="node-01",
        )

        self.verifier = D08EvidenceVerifier(
            identities=[self.obs_identity, self.auth_identity]
        )

        self.valid_temporal = {
            "t_e": 1000,
            "t_o": 1500,
            "t_r": 2000,
            "t_p": 2500,
            "t_v": 1000000,
        }

    def test_valid_dsse_admission(self):
        payload = b"event:exec|path:/bin/ls|pid:4096"
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=payload,
            nonce="nonce-001",
            envelope_id="env-001",
            temporal=self.valid_temporal,
        )

        dec = self.verifier.verify_and_admit(frame)
        self.assertTrue(dec.admitted)
        self.assertEqual(dec.status, "PASS_ADMITTED")
        self.assertTrue(dec.witness_counted)
        self.assertEqual(dec.envelope_id, "env-001")

    def test_tampered_payload_refusal(self):
        payload = b"event:exec|path:/bin/ls|pid:4096"
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=payload,
            nonce="nonce-002",
            envelope_id="env-002",
            temporal=self.valid_temporal,
            tamper_payload=True,
        )

        dec = self.verifier.verify_and_admit(frame)
        self.assertFalse(dec.admitted)
        self.assertEqual(dec.status, "FAIL_SIGNATURE_INVALID")

    def test_tampered_signature_refusal(self):
        payload = b"event:exec|path:/bin/ls|pid:4096"
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=payload,
            nonce="nonce-003",
            envelope_id="env-003",
            temporal=self.valid_temporal,
            tamper_signature=True,
        )

        dec = self.verifier.verify_and_admit(frame)
        self.assertFalse(dec.admitted)
        self.assertEqual(dec.status, "FAIL_SIGNATURE_INVALID")

    def test_duplicate_nonce_replay(self):
        payload = b"event:file|path:/etc/passwd|pid:5000"
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=payload,
            nonce="nonce-replay-01",
            envelope_id="env-replay-01",
            temporal=self.valid_temporal,
        )

        # First delivery: admitted
        dec1 = self.verifier.verify_and_admit(frame)
        self.assertTrue(dec1.admitted)

        # Second delivery with identical nonce: rejected
        dec2 = self.verifier.verify_and_admit(frame)
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_REPLAY")

        # Third delivery with new nonce: admitted
        frame_new = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:file|path:/etc/shadow|pid:5001",
            nonce="nonce-fresh-01",
            envelope_id="env-fresh-01",
            temporal=self.valid_temporal,
        )
        dec3 = self.verifier.verify_and_admit(frame_new)
        self.assertTrue(dec3.admitted)

    def test_content_deduplication(self):
        # Same payload submitted under new envelope ID and nonce
        payload = b"event:identical_claim"
        frame1 = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=payload,
            nonce="nonce-dedup-01",
            envelope_id="env-dedup-01",
            temporal=self.valid_temporal,
        )
        dec1 = self.verifier.verify_and_admit(frame1)
        self.assertTrue(dec1.admitted)
        self.assertTrue(dec1.witness_counted)

        frame2 = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=payload,
            nonce="nonce-dedup-02",
            envelope_id="env-dedup-02",
            temporal=self.valid_temporal,
        )
        dec2 = self.verifier.verify_and_admit(frame2)
        self.assertTrue(dec2.admitted)
        # Content deduplication: duplicate payload does NOT count as a second witness
        self.assertFalse(dec2.witness_counted)

    def test_unknown_and_revoked_issuer(self):
        # 1. Unknown issuer
        unregistered_key = ed25519.Ed25519PrivateKey.generate()
        frame_unknown = create_signed_frame(
            signing_key=unregistered_key,
            key_id="key-unknown-99",
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:unknown",
            nonce="nonce-unknown",
            envelope_id="env-unknown",
            temporal=self.valid_temporal,
        )
        dec1 = self.verifier.verify_and_admit(frame_unknown)
        self.assertFalse(dec1.admitted)
        self.assertEqual(dec1.status, "FAIL_UNKNOWN_ISSUER")

        # 2. Revoked issuer
        self.verifier.revoke_identity(self.obs_identity.key_id)
        frame_revoked = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:revoked",
            nonce="nonce-revoked",
            envelope_id="env-revoked",
            temporal=self.valid_temporal,
        )
        dec2 = self.verifier.verify_and_admit(frame_revoked)
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_REVOKED_ISSUER")

        # 3. Enrolled authority key remains functional
        frame_auth = create_signed_frame(
            signing_key=self.auth_privkey,
            key_id=self.auth_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:enrolled_auth",
            nonce="nonce-auth-ok",
            envelope_id="env-auth-ok",
            temporal=self.valid_temporal,
        )
        dec3 = self.verifier.verify_and_admit(frame_auth)
        self.assertTrue(dec3.admitted)

    def test_role_mismatch_and_non_escalation(self):
        # Observation key attempting to authorize privileged target action
        frame_escalate = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.capability.v1",
            payload=b"action:kill_process|pid:1234",
            nonce="nonce-esc-01",
            envelope_id="env-esc-01",
            temporal=self.valid_temporal,
            target_action="kill_process",
        )
        dec = self.verifier.verify_and_admit(frame_escalate)
        self.assertFalse(dec.admitted)
        self.assertEqual(dec.status, "FAIL_ROLE_MISMATCH")

        # Explicit remote provenance non-escalation
        dec_prov = self.verifier.verify_and_admit(
            frame_escalate, required_role=ROLE_AUTHORITY
        )
        self.assertFalse(dec_prov.admitted)
        self.assertIn(
            dec_prov.status, ["FAIL_ROLE_MISMATCH", "FAIL_PROVENANCE_NON_ESCALATION"]
        )

    def test_malformed_and_oversized_frames(self):
        # Zero length
        dec1 = self.verifier.verify_and_admit(b"")
        self.assertFalse(dec1.admitted)
        self.assertEqual(dec1.status, "FAIL_MALFORMED")

        # Oversized frame (>64KB)
        oversized_body = b"A" * (MAX_FRAME_BYTES + 100)
        dec2 = self.verifier.verify_and_admit(oversized_body)
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_OVERSIZED")

        # Unsupported version
        frame_v2 = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:test",
            nonce="nonce-v2",
            envelope_id="env-v2",
            temporal=self.valid_temporal,
            version=2,
        )
        dec3 = self.verifier.verify_and_admit(frame_v2)
        self.assertFalse(dec3.admitted)
        self.assertEqual(dec3.status, "FAIL_UNSUPPORTED_VERSION")

    def test_invalid_temporal_coordinates(self):
        # Coordinate inversion: t_e > t_o
        inverted_temporal = {
            "t_e": 2000,
            "t_o": 1000,
            "t_r": 3000,
            "t_p": 4000,
            "t_v": 5000,
        }
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:time_inverted",
            nonce="nonce-time-bad",
            envelope_id="env-time-bad",
            temporal=inverted_temporal,
        )
        dec = self.verifier.verify_and_admit(frame)
        self.assertFalse(dec.admitted)
        self.assertEqual(dec.status, "FAIL_TEMPORAL_ORDER")

    def test_positive_after_negative_matrix(self):
        # 1. Fire barrage of bad frames
        self.verifier.verify_and_admit(b"")
        self.verifier.verify_and_admit(b"bad_json_not_valid")
        self.verifier.verify_and_admit(b"A" * 70000)

        # 2. Fire valid frame
        valid_frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:clean_recovery",
            nonce="nonce-recovery-ok",
            envelope_id="env-recovery-ok",
            temporal=self.valid_temporal,
        )
        dec = self.verifier.verify_and_admit(valid_frame)
        self.assertTrue(dec.admitted)
        self.assertEqual(dec.status, "PASS_ADMITTED")

    def test_nonce_durability_across_restart(self):
        # Consume nonce
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:pre_restart",
            nonce="nonce-persisted-01",
            envelope_id="env-persisted-01",
            temporal=self.valid_temporal,
        )
        dec1 = self.verifier.verify_and_admit(frame)
        self.assertTrue(dec1.admitted)

        # Export state
        saved_state = self.verifier.nonce_ledger.export_state()

        # Create new verifier instance simulating receiver restart
        restarted_verifier = D08EvidenceVerifier(identities=[self.obs_identity])
        restarted_verifier.nonce_ledger.import_state(saved_state)

        # Replay attempt post-restart
        dec2 = restarted_verifier.verify_and_admit(frame)
        self.assertFalse(dec2.admitted)
        self.assertEqual(dec2.status, "FAIL_REPLAY")

    def test_evidence_custody_immutability(self):
        frame = create_signed_frame(
            signing_key=self.obs_privkey,
            key_id=self.obs_identity.key_id,
            payload_type="application/vnd.kargus.event.v1",
            payload=b"event:immutable_evidence",
            nonce="nonce-immut-01",
            envelope_id="env-immut-01",
            temporal=self.valid_temporal,
        )
        dec = self.verifier.verify_and_admit(frame)
        self.assertTrue(dec.admitted)

        # Stored frame matches exactly
        stored = self.verifier.get_stored_envelope("env-immut-01")
        self.assertEqual(stored, frame)

        # Overwrite attempt refused
        tamper_success = self.verifier.attempt_tamper_stored_envelope(
            "env-immut-01", b"tampered"
        )
        self.assertFalse(tamper_success)
        # Original remains completely intact
        self.assertEqual(self.verifier.get_stored_envelope("env-immut-01"), frame)


if __name__ == "__main__":
    unittest.main()
