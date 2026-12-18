# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D16/M4.
Comprehensive verification for Pass D16/M4:
- Revalidated certificate and proposal binding after generic model integration
- Resilient 4-byte length-delimited framing across chunked/fragmented streams
- Detection and fail-closed termination of truncated frames and connection timeouts
- PEP challenge / DPoP cryptographic handoff contract
- Anti-replay prevention against duplicate minting on ambiguous retries
"""

import os
import socket
import sys
import threading
import time

# Ensure repository root and modules are in sys.path
E2E_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
TESTBED_DIR = os.path.dirname(E2E_DIR)
REPO_ROOT = os.path.dirname(TESTBED_DIR)
if TESTBED_DIR not in sys.path:
    sys.path.insert(0, TESTBED_DIR)
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if os.path.join(REPO_ROOT, "testbed/phase2/guest") not in sys.path:
    sys.path.insert(0, os.path.join(REPO_ROOT, "testbed/phase2/guest"))

from e2e.common.assertions import (
    assert_almost_equal,
    assert_equal,
    assert_false,
    assert_ge,
    assert_in,
    assert_le,
    assert_not_equal,
    assert_true,
)

from testbed.phase2.guest.d16_revalidated_framed_handoff import (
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


def _proposal(nonce: str = "nonce-e2e-d16") -> GenericBoundProposal:
    t_now = int(time.time() * 1e9)
    return GenericBoundProposal(
        proposal_id="prop-e2e-d16-m4",
        target_entity="target://node-02/cgroup/worker",
        target_incarnation="host-uuid-2:pid-3001:birth-200",
        action="ACTION_FREEZE",
        scope="cgroup:/sys/fs/cgroup/worker.service",
        consequence_cert_id="cert-m4-admit-02",
        consequence_cert_digest="f" * 64,
        evidence_digest="e" * 64,
        model_digest="m" * 64,
        nonce=nonce,
        created_at_ns=t_now,
        expires_at_ns=t_now + int(30.0 * 1e9),
        assumptions=("LEAF_CGROUP_ONLY",),
    )


def test_d16_m4_revalidated_framing_and_chunked_handoff() -> None:
    """Pass D16/M4: Proves length-delimited framing across chunked stream and fail-closed truncation."""
    client, server = socket.socketpair()
    try:
        prop = _proposal("nonce-chunked-01")
        frame = encode_frame(prop.to_canonical_bytes())

        # Send chunked in small 12-byte fragments
        def chunk_sender():
            offset = 0
            while offset < len(frame):
                chunk = frame[offset:offset + 12]
                client.send(chunk)
                offset += len(chunk)
                time.sleep(0.005)

        t = threading.Thread(target=chunk_sender)
        t.start()

        decoded = decode_frame(server, timeout_sec=2.0)
        t.join()

        restored = GenericBoundProposal.from_canonical_bytes(decoded)
        assert_equal(restored.proposal_id, prop.proposal_id)
        assert_equal(restored.nonce, "nonce-chunked-01")

        # Truncation fail-closed test
        client2, server2 = socket.socketpair()
        try:
            client2.send(frame[:25])  # Incomplete payload
            client2.close()

            truncated_failed = False
            try:
                decode_frame(server2, timeout_sec=0.5)
            except FramingError:
                truncated_failed = True
            assert_true(truncated_failed)
        finally:
            server2.close()
    finally:
        client.close()
        server.close()


def test_d16_m4_pep_challenge_dpop_and_anti_replay() -> None:
    """Pass D16/M4: Proves PEP challenge/DPoP contract and refusal of duplicate minting."""
    protocol = PepDpopHandoffProtocol()
    prop = _proposal("nonce-dpop-unique-42")

    # 1. Ephemeral PEP challenge issued
    challenge = protocol.issue_pep_challenge(prop.target_entity, prop.target_incarnation)
    assert_true(challenge.challenge_nonce.startswith("pep-chal-"))

    # 2. Authority mints DPoP capability
    token = protocol.mint_dpop_capability(prop, challenge)
    assert_equal(token.target_entity, prop.target_entity)
    assert_true(len(token.issuer_signature) == 64)

    # 3. Target PEP independent verification
    admitted, reason = protocol.verify_pep_admission(token, prop.target_entity, prop.target_incarnation)
    assert_true(admitted)
    assert_equal(reason, "ADMISSION_ACCEPTED")

    # 4. Anti-replay prevention
    chal_replay = protocol.issue_pep_challenge(prop.target_entity, prop.target_incarnation)
    replay_refused = False
    try:
        protocol.mint_dpop_capability(prop, chal_replay)
    except ValueError as e:
        if "REFUSED_REPLAY_NONCE" in str(e):
            replay_refused = True
    assert_true(replay_refused)
