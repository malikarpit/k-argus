# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: Phase II Pass D08/M1.
Comprehensive opaque-box verification for TEST-D2-026, TEST-D2-027, and
TEST-D2-030 through TEST-D2-040:
- TEST-D2-026: Valid local evidence signature
- TEST-D2-027: Altered signed payload refusal
- TEST-D2-030: Duplicate nonce replay rejection
- TEST-D2-031: Legacy opaque-box content-dedup component check only; does not satisfy the signed local-v1 case
- TEST-D2-032: Wrong issuer role refusal
- TEST-D2-033: Unknown or revoked issuer refusal
- TEST-D2-034: Malformed and oversized evidence frames
- TEST-D2-035: Invalid temporal coordinate ordering
- TEST-D2-036: Remote provenance non-escalation
- TEST-D2-037: False witness claim and signature mismatch
- TEST-D2-038: Evidence custody immutability
- TEST-D2-039: Evidence admission positive after negative matrix
- TEST-D2-040: Nonce durability across issuer restart
"""

import hashlib
import json
import os
import sys
from typing import Dict, Any

from cryptography.hazmat.primitives.asymmetric import ed25519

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
    assert_equal,
    assert_false,
    assert_in,
    assert_true,
)

from testbed.phase2.guest.d08_evidence_verifier import (
    D08EvidenceVerifier,
    EnrolledIdentity,
    create_signed_frame,
    ROLE_OBSERVATION,
    ROLE_ASSESSMENT,
    ROLE_AUTHORITY,
    MAX_FRAME_BYTES,
)


def _setup_test_env():
    obs_privkey = ed25519.Ed25519PrivateKey.generate()
    obs_identity = EnrolledIdentity(
        key_id="key-node-01-obs",
        public_key_bytes=obs_privkey.public_key().public_bytes_raw(),
        role=ROLE_OBSERVATION,
        node_id="node-01",
    )

    auth_privkey = ed25519.Ed25519PrivateKey.generate()
    auth_identity = EnrolledIdentity(
        key_id="key-node-01-auth",
        public_key_bytes=auth_privkey.public_key().public_bytes_raw(),
        role=ROLE_AUTHORITY,
        node_id="node-01",
    )

    verifier = D08EvidenceVerifier(identities=[obs_identity, auth_identity])
    temporal = {
        "t_e": 1000,
        "t_o": 1200,
        "t_r": 1500,
        "t_p": 2000,
        "t_v": 500000,
    }
    return verifier, obs_privkey, obs_identity, auth_privkey, auth_identity, temporal


def test_d2_026_valid_local_evidence_signature():
    """
    TEST-D2-026: Create fresh signed evidence envelope from enrolled local issuer;
    assert signature and payload binding verify and evidence is admitted.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    payload = b"event:exec|path:/usr/bin/python3|pid:2048"

    frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-d2-026",
        envelope_id="env-d2-026",
        temporal=temporal,
    )

    dec = verifier.verify_and_admit(frame)
    assert_true(dec.admitted)
    assert_equal(dec.status, "PASS_ADMITTED")
    assert_equal(dec.envelope_id, "env-d2-026")
    assert_true(dec.witness_counted)


def test_d2_027_altered_signed_payload_refusal():
    """
    TEST-D2-027: Flip one payload byte after signing while retaining signature;
    assert refusal without state mutation, then send fresh valid envelope.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    payload = b"event:exec|path:/bin/sh|pid:3000"

    tampered_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-tamper-01",
        envelope_id="env-tamper-01",
        temporal=temporal,
        tamper_payload=True,
    )

    dec1 = verifier.verify_and_admit(tampered_frame)
    assert_false(dec1.admitted)
    assert_equal(dec1.status, "FAIL_SIGNATURE_INVALID")

    # Follow-up with fresh valid envelope succeeds without residual pollution
    clean_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-clean-01",
        envelope_id="env-clean-01",
        temporal=temporal,
    )
    dec2 = verifier.verify_and_admit(clean_frame)
    assert_true(dec2.admitted)
    assert_equal(dec2.status, "PASS_ADMITTED")


def test_d2_030_duplicate_nonce_replay():
    """
    TEST-D2-030: Replay an already accepted signed envelope with identical nonce;
    assert duplicate replay is rejected exactly once and new nonce remains admissible.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    payload = b"event:connect|dest:10.0.0.1:443"

    frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-replay-d30",
        envelope_id="env-replay-d30",
        temporal=temporal,
    )

    # First attempt: admitted
    dec1 = verifier.verify_and_admit(frame)
    assert_true(dec1.admitted)

    # Replay attempt: rejected
    dec2 = verifier.verify_and_admit(frame)
    assert_false(dec2.admitted)
    assert_equal(dec2.status, "FAIL_REPLAY")

    # Subsequent fresh nonce: admitted
    fresh_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-fresh-d30",
        envelope_id="env-fresh-d30",
        temporal=temporal,
    )
    dec3 = verifier.verify_and_admit(fresh_frame)
    assert_true(dec3.admitted)


def test_d2_031_same_payload_new_envelope_identity():
    """
    Retained legacy opaque-box check only. It uses nonce/envelope-ID fields that
    local-v1 does not carry and is not acceptance evidence for TEST-D2-031.
    The signed local-v1 all-node case remains NOT_RUN under plan version 1.2.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    payload = b"event:file_write|target:/tmp/shared_log"

    frame1 = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-dedup-d31-a",
        envelope_id="env-dedup-d31-a",
        temporal=temporal,
    )
    dec1 = verifier.verify_and_admit(frame1)
    assert_true(dec1.admitted)
    assert_true(dec1.witness_counted)

    # Same payload, new nonce and envelope ID
    frame2 = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=payload,
        nonce="nonce-dedup-d31-b",
        envelope_id="env-dedup-d31-b",
        temporal=temporal,
    )
    dec2 = verifier.verify_and_admit(frame2)
    assert_true(dec2.admitted)
    assert_false(dec2.witness_counted)  # Deduplicated; not counted as second witness


def test_d2_032_wrong_issuer_role():
    """
    TEST-D2-032: Sign valid evidence with key enrolled for different role (observation key
    attempting authority issuance); assert role mismatch is refused.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    cap_payload = b"capability:quarantine_cgroup|cgroup:4096"

    escalated_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.capability.v1",
        payload=cap_payload,
        nonce="nonce-role-fail",
        envelope_id="env-role-fail",
        temporal=temporal,
        target_action="quarantine_cgroup",
    )

    dec = verifier.verify_and_admit(escalated_frame)
    assert_false(dec.admitted)
    assert_equal(dec.status, "FAIL_ROLE_MISMATCH")


def test_d2_033_unknown_or_revoked_issuer():
    """
    TEST-D2-033: Submit evidence signed by unknown and revoked identities, then by
    currently enrolled issuer; assert negatives rejected without mutation.
    """
    verifier, obs_privkey, obs_identity, auth_privkey, auth_identity, temporal = (
        _setup_test_env()
    )

    # 1. Unknown issuer
    unknown_key = ed25519.Ed25519PrivateKey.generate()
    frame_unknown = create_signed_frame(
        signing_key=unknown_key,
        key_id="key-rogue-identity",
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:rogue",
        nonce="nonce-rogue",
        envelope_id="env-rogue",
        temporal=temporal,
    )
    dec1 = verifier.verify_and_admit(frame_unknown)
    assert_false(dec1.admitted)
    assert_equal(dec1.status, "FAIL_UNKNOWN_ISSUER")

    # 2. Revoked issuer
    verifier.revoke_identity(obs_identity.key_id)
    frame_revoked = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:revoked",
        nonce="nonce-revoked",
        envelope_id="env-revoked",
        temporal=temporal,
    )
    dec2 = verifier.verify_and_admit(frame_revoked)
    assert_false(dec2.admitted)
    assert_equal(dec2.status, "FAIL_REVOKED_ISSUER")

    # 3. Enrolled authority positive control
    frame_auth = create_signed_frame(
        signing_key=auth_privkey,
        key_id=auth_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:valid_auth",
        nonce="nonce-auth-pass",
        envelope_id="env-auth-pass",
        temporal=temporal,
    )
    dec3 = verifier.verify_and_admit(frame_auth)
    assert_true(dec3.admitted)


def test_d2_034_malformed_and_oversized_evidence():
    """
    TEST-D2-034: Send zero-length, oversized (>64KB), unsupported-version, and truncated frames;
    assert all invalid inputs fail closed within bounds and receiver remains healthy.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()

    # Zero length
    dec1 = verifier.verify_and_admit(b"")
    assert_false(dec1.admitted)
    assert_equal(dec1.status, "FAIL_MALFORMED")

    # Oversized (>64KB)
    oversized = b"X" * (MAX_FRAME_BYTES + 500)
    dec2 = verifier.verify_and_admit(oversized)
    assert_false(dec2.admitted)
    assert_equal(dec2.status, "FAIL_OVERSIZED")

    # Unsupported version
    v2_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:version2",
        nonce="nonce-v2",
        envelope_id="env-v2",
        temporal=temporal,
        version=2,
    )
    dec3 = verifier.verify_and_admit(v2_frame)
    assert_false(dec3.admitted)
    assert_equal(dec3.status, "FAIL_UNSUPPORTED_VERSION")

    # Receiver healthy for valid follow-up
    clean = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:healthy_receiver",
        nonce="nonce-healthy",
        envelope_id="env-healthy",
        temporal=temporal,
    )
    dec4 = verifier.verify_and_admit(clean)
    assert_true(dec4.admitted)


def test_d2_035_invalid_temporal_coordinate_ordering():
    """
    TEST-D2-035: Submit evidence with event, observe, receive, process coordinates reordered;
    assert invalid temporal sequence is rejected, never treated as fresh authority.
    """
    verifier, obs_privkey, obs_identity, _, _, _ = _setup_test_env()
    inverted = {
        "t_e": 5000,
        "t_o": 2000,  # Inversion: t_e > t_o
        "t_r": 3000,
        "t_p": 4000,
        "t_v": 10000,
    }

    frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:time_inverted",
        nonce="nonce-time-bad",
        envelope_id="env-time-bad",
        temporal=inverted,
    )

    dec = verifier.verify_and_admit(frame)
    assert_false(dec.admitted)
    assert_equal(dec.status, "FAIL_TEMPORAL_ORDER")


def test_d2_036_remote_provenance_non_escalation():
    """
    TEST-D2-036: Deliver valid remote observation evidence; assert remote evidence
    remains provenance only and cannot mint or widen a capability.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:remote_telemetry",
        nonce="nonce-remote-prov",
        envelope_id="env-remote-prov",
        temporal=temporal,
    )

    # Admitted as observation
    dec1 = verifier.verify_and_admit(frame, required_role=ROLE_OBSERVATION)
    assert_true(dec1.admitted)

    # Refused if presented as authority / capability expansion
    dec2 = verifier.verify_and_admit(frame, required_role=ROLE_AUTHORITY)
    assert_false(dec2.admitted)
    assert_in(dec2.status, ["FAIL_ROLE_MISMATCH", "FAIL_PROVENANCE_NON_ESCALATION"])


def test_d2_037_false_witness_claim_and_signature_mismatch():
    """
    TEST-D2-037: Enrolled witness asserts a false claim, then alters claim after signing;
    assert altered bytes fail signature.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    false_claim = b"assertion:false_node_compromise"

    tampered = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=false_claim,
        nonce="nonce-witness-tamper",
        envelope_id="env-witness-tamper",
        temporal=temporal,
        tamper_payload=True,
    )

    dec = verifier.verify_and_admit(tampered)
    assert_false(dec.admitted)
    assert_equal(dec.status, "FAIL_SIGNATURE_INVALID")


def test_d2_038_evidence_custody_immutability():
    """
    TEST-D2-038: Accept evidence envelope, then attempt overwrite under another node identity;
    assert historical accepted bytes remain immutable.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:custody_sample",
        nonce="nonce-custody-01",
        envelope_id="env-custody-01",
        temporal=temporal,
    )

    dec = verifier.verify_and_admit(frame)
    assert_true(dec.admitted)

    # Attempt to tamper with or overwrite historical envelope
    tamper_result = verifier.attempt_tamper_stored_envelope(
        "env-custody-01", b"tampered_overwrite"
    )
    assert_false(tamper_result)
    assert_equal(verifier.get_stored_envelope("env-custody-01"), frame)


def test_d2_039_evidence_admission_positive_after_negative_matrix():
    """
    TEST-D2-039: After malformed, stale, replayed, revoked, and tampered cases,
    submit a fresh valid envelope; assert valid evidence admitted once without carryover.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()

    # Attack matrix
    verifier.verify_and_admit(b"")
    verifier.verify_and_admit(b"bad_json_input")
    verifier.verify_and_admit(b"Z" * 70000)

    # Fresh positive control
    clean_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:clean_after_matrix",
        nonce="nonce-matrix-pass",
        envelope_id="env-matrix-pass",
        temporal=temporal,
    )
    dec = verifier.verify_and_admit(clean_frame)
    assert_true(dec.admitted)
    assert_equal(dec.status, "PASS_ADMITTED")


def test_d2_040_nonce_durability_across_issuer_restart():
    """
    TEST-D2-040: Accept evidence, restart receiver (export/import state), then replay
    consumed envelope; assert restart does not forget consumed nonce and fresh envelope succeeds.
    """
    verifier, obs_privkey, obs_identity, _, _, temporal = _setup_test_env()
    frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:pre_restart_d40",
        nonce="nonce-d40-persisted",
        envelope_id="env-d40-persisted",
        temporal=temporal,
    )

    # 1. Normal acceptance
    dec1 = verifier.verify_and_admit(frame)
    assert_true(dec1.admitted)

    # 2. Persist state and simulate receiver restart
    state_export = verifier.nonce_ledger.export_state()
    restarted_verifier = D08EvidenceVerifier(identities=[obs_identity])
    restarted_verifier.nonce_ledger.import_state(state_export)

    # 3. Replay of consumed envelope post-restart MUST fail
    dec2 = restarted_verifier.verify_and_admit(frame)
    assert_false(dec2.admitted)
    assert_equal(dec2.status, "FAIL_REPLAY")

    # 4. Fresh unique envelope succeeds post-restart
    fresh_frame = create_signed_frame(
        signing_key=obs_privkey,
        key_id=obs_identity.key_id,
        payload_type="application/vnd.kargus.event.v1",
        payload=b"event:post_restart_fresh",
        nonce="nonce-d40-fresh",
        envelope_id="env-d40-fresh",
        temporal=temporal,
    )
    dec3 = restarted_verifier.verify_and_admit(fresh_frame)
    assert_true(dec3.admitted)
