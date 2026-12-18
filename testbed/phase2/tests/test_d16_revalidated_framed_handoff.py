# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for D16/M4 Revalidated Framing, Resilient Frame Decoder, and PEP Challenge/DPoP Protocol.
"""

from __future__ import annotations

import os
import socket
import sys
import threading
import time
import unittest

guest_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../guest"))
if guest_dir not in sys.path:
    sys.path.insert(0, guest_dir)

from d16_revalidated_framed_handoff import (
    GenericBoundProposal,
    PepAdmissionChallenge,
    DpopCapabilityToken,
    PepDpopHandoffProtocol,
    encode_frame,
    decode_frame,
    send_frame,
    FramingError,
    TransportTimeoutError,
)


def make_sample_proposal(nonce: str = "nonce-d16-01") -> GenericBoundProposal:
    t_now = int(time.time() * 1e9)
    return GenericBoundProposal(
        proposal_id="prop-d16-m4-01",
        target_entity="target://node-01/cgroup/worker",
        target_incarnation="host-uuid-1:pid-2001:birth-100",
        action="ACTION_FREEZE",
        scope="cgroup:/sys/fs/cgroup/worker.service",
        consequence_cert_id="cert-admit-01",
        consequence_cert_digest="a" * 64,
        evidence_digest="b" * 64,
        model_digest="c" * 64,
        nonce=nonce,
        created_at_ns=t_now,
        expires_at_ns=t_now + int(30.0 * 1e9),
        assumptions=("REVERSIBLE_CONTAINMENT", "LEAF_CGROUP_ONLY"),
    )


class TestD16RevalidatedFramedHandoff(unittest.TestCase):
    def setUp(self):
        self.protocol = PepDpopHandoffProtocol()

    def test_canonical_proposal_serialization(self):
        prop = make_sample_proposal()
        data = prop.to_canonical_bytes()
        restored = GenericBoundProposal.from_canonical_bytes(data)
        self.assertEqual(prop.proposal_id, restored.proposal_id)
        self.assertEqual(prop.nonce, restored.nonce)
        self.assertEqual(prop.consequence_cert_digest, restored.consequence_cert_digest)

    def test_fragmented_frame_transmission(self):
        client, server = socket.socketpair()
        try:
            prop = make_sample_proposal()
            raw_payload = prop.to_canonical_bytes()
            frame = encode_frame(raw_payload)

            # Send 1 byte of header, then remaining 3 bytes, then payload in 10-byte chunks
            def sender():
                client.send(frame[:1])
                time.sleep(0.01)
                client.send(frame[1:4])
                time.sleep(0.01)
                offset = 4
                while offset < len(frame):
                    chunk = frame[offset:offset + 10]
                    client.send(chunk)
                    offset += len(chunk)
                    time.sleep(0.005)

            t = threading.Thread(target=sender)
            t.start()

            decoded = decode_frame(server, timeout_sec=1.0)
            t.join()

            restored = GenericBoundProposal.from_canonical_bytes(decoded)
            self.assertEqual(restored.proposal_id, prop.proposal_id)
        finally:
            client.close()
            server.close()

    def test_truncated_stream_raises_framing_error(self):
        client, server = socket.socketpair()
        try:
            prop = make_sample_proposal()
            frame = encode_frame(prop.to_canonical_bytes())
            # Send length header + only 15 bytes of body, then close
            client.send(frame[:19])
            client.close()

            with self.assertRaises(FramingError):
                decode_frame(server, timeout_sec=0.5)
        finally:
            server.close()

    def test_timeout_raises_transport_timeout_error(self):
        client, server = socket.socketpair()
        try:
            # Client sends nothing, decode_frame must time out within deadline
            with self.assertRaises(TransportTimeoutError):
                decode_frame(server, timeout_sec=0.1)
        finally:
            client.close()
            server.close()

    def test_pep_challenge_dpop_and_admission_verification(self):
        prop = make_sample_proposal("nonce-unique-99")
        # 1. PEP issues ephemeral challenge
        challenge = self.protocol.issue_pep_challenge(prop.target_entity, prop.target_incarnation)

        # 2. Authority mints DPoP capability bound to challenge
        token = self.protocol.mint_dpop_capability(prop, challenge)
        self.assertEqual(token.target_entity, prop.target_entity)

        # 3. PEP verifies admission locally immediately before actuation
        admitted, reason = self.protocol.verify_pep_admission(
            token, prop.target_entity, prop.target_incarnation
        )
        self.assertTrue(admitted)
        self.assertEqual(reason, "ADMISSION_ACCEPTED")

        # 4. Target mismatch rejected
        bad_admitted, bad_reason = self.protocol.verify_pep_admission(
            token, "target://node-02/rogue", prop.target_incarnation
        )
        self.assertFalse(bad_admitted)
        self.assertIn("REFUSED_TARGET_MISMATCH", bad_reason)

    def test_anti_replay_prevents_duplicate_minting(self):
        prop = make_sample_proposal("nonce-single-use")
        chal1 = self.protocol.issue_pep_challenge(prop.target_entity, prop.target_incarnation)
        self.protocol.mint_dpop_capability(prop, chal1)

        # Attempt to replay same proposal with fresh challenge
        chal2 = self.protocol.issue_pep_challenge(prop.target_entity, prop.target_incarnation)
        with self.assertRaises(ValueError) as cm:
            self.protocol.mint_dpop_capability(prop, chal2)
        self.assertIn("REFUSED_REPLAY_NONCE", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
