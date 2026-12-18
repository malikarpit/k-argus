# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Unit tests for Certificate Binding & Bounded Framed Handoff (Pass D16/M1).
"""

import socket
import unittest
from testbed.phase2.guest.d15_consequence_model import (
    ConsequenceAction,
    ConsequenceCertificate,
    ConsequenceVerdict,
)
from testbed.phase2.guest.d16_framed_handoff import (
    FramedProposalMessage,
    FramingError,
    HandoffHarness,
    NonceLedger,
    TransportTimeoutError,
    decode_frame,
    encode_frame,
    read_exact,
    send_frame,
)


def _make_sample_certificate(verdict=ConsequenceVerdict.ADMIT, action=ConsequenceAction.FREEZE) -> ConsequenceCertificate:
    return ConsequenceCertificate(
        certificate_id="cert-sample-01",
        target_entity_id="svc:worker",
        action=action,
        verdict=verdict,
        reason="Intervention within safe parameters",
        blast_radius_nodes=["svc:worker", "svc:orders"],
        vital_services_protected=["svc:dns", "svc:auth"],
        modeled_queue_load=120.0,
        modeled_retry_amplification=1.1,
        is_heuristic=False,
        uncertainty_flags=[],
        graph_digest="a" * 64,
        evidence_digest="b" * 64,
        created_at_ns=1000000000,
        expires_at_ns=1030000000,
    )


class TestD16FramedHandoff(unittest.TestCase):
    def test_canonical_roundtrip(self) -> None:
        """Proposal message serializes to canonical JSON and deserializes identically."""
        cert = _make_sample_certificate()
        proposal = FramedProposalMessage(
            proposal_id="prop-01",
            target_entity_id="svc:worker",
            target_incarnation="host-uuid:1001:12345",
            action=ConsequenceAction.FREEZE,
            scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service",
            consequence_cert=cert,
            evidence_digest="b" * 64,
            graph_digest="a" * 64,
            nonce="nonce-unique-01",
            created_at_ns=1000000000,
            timeout_ms=500,
            assumptions=["steady_state"],
        )

        b = proposal.to_canonical_bytes()
        restored = FramedProposalMessage.from_canonical_bytes(b)

        self.assertEqual(restored.proposal_id, proposal.proposal_id)
        self.assertEqual(restored.target_entity_id, proposal.target_entity_id)
        self.assertEqual(restored.nonce, proposal.nonce)
        self.assertEqual(restored.consequence_cert.certificate_id, cert.certificate_id)

    def test_socket_framed_transmission(self) -> None:
        """Transmits framed message across socketpair and decodes successfully."""
        client_sock, server_sock = socket.socketpair()
        try:
            cert = _make_sample_certificate()
            proposal = FramedProposalMessage(
                proposal_id="prop-02",
                target_entity_id="svc:worker",
                target_incarnation="host-uuid:1002:12345",
                action=ConsequenceAction.FREEZE,
                scope="cgroup:/sys/fs/cgroup/prod.slice/worker.service",
                consequence_cert=cert,
                evidence_digest="b" * 64,
                graph_digest="a" * 64,
                nonce="nonce-unique-02",
                created_at_ns=1000000000,
            )

            send_frame(client_sock, proposal.to_canonical_bytes())
            payload = decode_frame(server_sock)
            restored = FramedProposalMessage.from_canonical_bytes(payload)

            self.assertEqual(restored.proposal_id, "prop-02")
        finally:
            client_sock.close()
            server_sock.close()

    def test_fragmented_delivery(self) -> None:
        """Decoder correctly reassembles byte stream delivered in small chunks."""
        client_sock, server_sock = socket.socketpair()
        try:
            raw_payload = b"hello_kargus_zone3_handoff"
            encoded = encode_frame(raw_payload)

            # Send in 2-byte fragments
            for i in range(0, len(encoded), 2):
                client_sock.send(encoded[i:i+2])

            decoded = decode_frame(server_sock)
            self.assertEqual(decoded, raw_payload)
        finally:
            client_sock.close()
            server_sock.close()

    def test_truncated_stream_fails_closed(self) -> None:
        """Premature EOF causes FramingError without partial execution."""
        client_sock, server_sock = socket.socketpair()
        try:
            raw_payload = b"incomplete_payload"
            encoded = encode_frame(raw_payload)
            # Send header + half body, then close
            client_sock.send(encoded[:6])
            client_sock.close()

            with self.assertRaises(FramingError):
                decode_frame(server_sock)
        finally:
            server_sock.close()

    def test_nonce_replay_prevention(self) -> None:
        """NonceLedger consumes once and refuses replay attempts."""
        ledger = NonceLedger()
        self.assertTrue(ledger.try_consume("nonce-101"))
        self.assertFalse(ledger.try_consume("nonce-101"))
        self.assertTrue(ledger.is_consumed("nonce-101"))

    def test_harness_test_cases(self) -> None:
        """HandoffHarness verifies TEST-D2-076 through TEST-D2-080 behavior."""
        # TEST-D2-076: Unknown target
        unknown_cert = ConsequenceCertificate(
            certificate_id="c1", target_entity_id="unknown", action=ConsequenceAction.FREEZE,
            verdict=ConsequenceVerdict.UNKNOWN, reason="unobserved", blast_radius_nodes=[],
            vital_services_protected=[], modeled_queue_load=0, modeled_retry_amplification=1,
            is_heuristic=True, uncertainty_flags=["UNKNOWN_TARGET"], graph_digest="",
            evidence_digest="", created_at_ns=0, expires_at_ns=0
        )
        self.assertTrue(HandoffHarness.validate_unknown_dependency_envelope(unknown_cert))

        # TEST-D2-077: Conflicting evidence shield
        allowed, msg = HandoffHarness.validate_conflicting_evidence_safety_shield(0.45, ConsequenceAction.TERMINATE)
        self.assertFalse(allowed)
        self.assertIn("Safety Shield", msg)

        # TEST-D2-078: Reversible action eligibility
        admit_cert = _make_sample_certificate(verdict=ConsequenceVerdict.ADMIT, action=ConsequenceAction.FREEZE)
        self.assertTrue(HandoffHarness.validate_reversible_eligibility(admit_cert))

        # TEST-D2-079: Predicted vs measured
        diff = HandoffHarness.record_predicted_vs_measured_effect(admit_cert, {"measured_queue_load": 125.0, "affected_nodes": ["svc:worker"]})
        self.assertTrue(diff["forecast_preserved"])
        self.assertEqual(diff["predicted_queue_load"], 120.0)

        # TEST-D2-080: Incomplete topology flags
        incomplete, flags = HandoffHarness.validate_consequence_uncertainty_incomplete_topology(True, True)
        self.assertTrue(incomplete)
        self.assertIn("STALE_OBSERVATIONS_DETECTED", flags)
        self.assertIn("TOPOLOGY_EDGE_OMITTED", flags)


if __name__ == "__main__":
    unittest.main()
