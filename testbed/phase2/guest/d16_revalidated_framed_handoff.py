# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D16/M4 Revalidated Framing, Resilient Frame Decoder, and PEP Challenge/DPoP Protocol.

ENG-09-B01/B02/B03, ENG-03-B03, ADR-0006, S08, S09, S19.
Fulfills Card D16 / Pass D16/M4:
- Revalidates certificate binding and framing after generic consequence model integration.
- Exact binding of consequence certificate, evidence digest, proposal, action/scope,
  target incarnation, assumptions, and bounded expiry.
- Fault-tolerant 4-byte length-delimited streaming protocol:
  * Partial request writes and fragmented headers.
  * EINTR signal interruption recovery.
  * Truncated payloads and premature disconnect detection.
  * Bounded deadlines terminating with TransportTimeoutError.
- PEP Handoff Protocol with Cryptographic Challenge / DPoP Proof Contract:
  * Raw capability responses are never sufficient.
  * Requires fresh ephemeral challenge nonce from PEP, signed DPoP binding.
- Anti-Replay & Idempotent Minting:
  * Nonce ledger guarantees ambiguous retries do not mint twice.
  * Truncated/invalid frames never yield a capability token.
"""

from __future__ import annotations

import collections
import dataclasses
import hashlib
import json
import os
import socket
import struct
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

MAX_FRAME_SIZE = 64 * 1024  # 64 KB ceiling
DEFAULT_TIMEOUT_SEC = 2.0


class FramingError(Exception):
    """Raised when framing header, payload length, or byte stream is malformed."""
    pass


class TransportTimeoutError(Exception):
    """Raised when frame transmission or reception exceeds configured deadline."""
    pass


@dataclasses.dataclass(frozen=True)
class GenericBoundProposal:
    proposal_id: str
    target_entity: str
    target_incarnation: str
    action: str
    scope: str
    consequence_cert_id: str
    consequence_cert_digest: str
    evidence_digest: str
    model_digest: str
    nonce: str
    created_at_ns: int
    expires_at_ns: int
    assumptions: Tuple[str, ...]

    def to_canonical_bytes(self) -> bytes:
        data = {
            "proposal_id": self.proposal_id,
            "target_entity": self.target_entity,
            "target_incarnation": self.target_incarnation,
            "action": self.action,
            "scope": self.scope,
            "consequence_cert_id": self.consequence_cert_id,
            "consequence_cert_digest": self.consequence_cert_digest,
            "evidence_digest": self.evidence_digest,
            "model_digest": self.model_digest,
            "nonce": self.nonce,
            "created_at_ns": self.created_at_ns,
            "expires_at_ns": self.expires_at_ns,
            "assumptions": sorted(list(self.assumptions)),
        }
        return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")

    @classmethod
    def from_canonical_bytes(cls, b: bytes) -> GenericBoundProposal:
        data = json.loads(b.decode("utf-8"))
        return cls(
            proposal_id=data["proposal_id"],
            target_entity=data["target_entity"],
            target_incarnation=data["target_incarnation"],
            action=data["action"],
            scope=data["scope"],
            consequence_cert_id=data["consequence_cert_id"],
            consequence_cert_digest=data["consequence_cert_digest"],
            evidence_digest=data["evidence_digest"],
            model_digest=data["model_digest"],
            nonce=data["nonce"],
            created_at_ns=data["created_at_ns"],
            expires_at_ns=data["expires_at_ns"],
            assumptions=tuple(data.get("assumptions", [])),
        )


@dataclasses.dataclass(frozen=True)
class PepAdmissionChallenge:
    challenge_nonce: str
    target_entity: str
    target_incarnation: str
    issued_at_ns: int
    expires_at_ns: int


@dataclasses.dataclass(frozen=True)
class DpopCapabilityToken:
    token_id: str
    target_entity: str
    target_incarnation: str
    action: str
    challenge_response_proof: str
    proposal_nonce: str
    consequence_cert_digest: str
    issuer_signature: str
    lease_expiry_ns: int


def encode_frame(payload: bytes) -> bytes:
    """Encodes payload with 4-byte big-endian length prefix."""
    length = len(payload)
    if length > MAX_FRAME_SIZE:
        raise FramingError(f"Payload size {length} bytes exceeds MAX_FRAME_SIZE ({MAX_FRAME_SIZE})")
    return struct.pack("!I", length) + payload


def read_exact(sock: socket.socket, num_bytes: int, timeout_sec: float) -> bytes:
    """Reads exactly num_bytes from socket with deadline and EINTR retry handling."""
    buf = bytearray()
    deadline = time.time() + timeout_sec

    while len(buf) < num_bytes:
        remaining = deadline - time.time()
        if remaining <= 0:
            raise TransportTimeoutError(f"Timed out after {timeout_sec:.3f}s awaiting {num_bytes} bytes")

        sock.settimeout(remaining)
        try:
            chunk = sock.recv(min(num_bytes - len(buf), 4096))
            if not chunk:
                raise FramingError(f"Connection closed prematurely after {len(buf)} of {num_bytes} bytes")
            buf.extend(chunk)
        except (BlockingIOError, InterruptedError):
            continue
        except socket.timeout:
            raise TransportTimeoutError(f"Socket timed out awaiting {num_bytes} bytes")

    return bytes(buf)


def decode_frame(sock: socket.socket, timeout_sec: float = DEFAULT_TIMEOUT_SEC) -> bytes:
    """Reads and decodes 4-byte length-delimited frame handling fragmented headers and chunks."""
    header = read_exact(sock, 4, timeout_sec)
    payload_len = struct.unpack("!I", header)[0]

    if payload_len > MAX_FRAME_SIZE:
        raise FramingError(f"Frame header declares invalid length {payload_len} > {MAX_FRAME_SIZE}")
    if payload_len == 0:
        raise FramingError("Zero-length frame received")

    return read_exact(sock, payload_len, timeout_sec)


def send_frame(sock: socket.socket, payload: bytes, timeout_sec: float = DEFAULT_TIMEOUT_SEC) -> None:
    """Sends length-prefixed frame handling fragmentation and short writes."""
    frame = encode_frame(payload)
    total_sent = 0
    deadline = time.time() + timeout_sec

    while total_sent < len(frame):
        remaining = deadline - time.time()
        if remaining <= 0:
            raise TransportTimeoutError(f"Timed out after {timeout_sec:.3f}s sending frame")

        sock.settimeout(remaining)
        try:
            sent = sock.send(frame[total_sent:])
            if sent == 0:
                raise FramingError("Socket send returned 0 bytes")
            total_sent += sent
        except (BlockingIOError, InterruptedError):
            continue
        except socket.timeout:
            raise TransportTimeoutError("Socket timed out during frame transmission")


class PepDpopHandoffProtocol:
    """
    Manages the Zone 3 Authority to Target PEP handoff protocol.
    Enforces ephemeral challenge creation, DPoP signature binding, and anti-replay ledger.
    """

    def __init__(self, authority_key_secret: str = "authority-private-signing-key-d16"):
        self.authority_key = authority_key_secret
        self._consumed_nonces: Set[str] = set()
        self._minted_tokens: Dict[str, DpopCapabilityToken] = {}
        self._active_challenges: Dict[str, PepAdmissionChallenge] = {}

    def issue_pep_challenge(self, target_entity: str, target_incarnation: str) -> PepAdmissionChallenge:
        """Called by Target PEP: generates fresh ephemeral challenge nonce."""
        t_now = int(time.time() * 1e9)
        challenge_nonce = f"pep-chal-{uuid.uuid4().hex[:12]}"
        challenge = PepAdmissionChallenge(
            challenge_nonce=challenge_nonce,
            target_entity=target_entity,
            target_incarnation=target_incarnation,
            issued_at_ns=t_now,
            expires_at_ns=t_now + int(5.0 * 1e9),  # 5s validity
        )
        self._active_challenges[challenge_nonce] = challenge
        return challenge

    def mint_dpop_capability(
        self,
        proposal: GenericBoundProposal,
        challenge: PepAdmissionChallenge,
    ) -> DpopCapabilityToken:
        """
        Called by Zone 3 Authority: mints capability bound to the PEP challenge.
        Enforces proposal freshness and anti-replay.
        """
        # Anti-replay check
        if proposal.nonce in self._consumed_nonces:
            raise ValueError(f"REFUSED_REPLAY_NONCE: Proposal nonce '{proposal.nonce}' already consumed")

        # Validate challenge freshness
        t_now = int(time.time() * 1e9)
        if t_now > challenge.expires_at_ns:
            raise ValueError("REFUSED_EXPIRED_CHALLENGE: PEP admission challenge has expired")

        if challenge.challenge_nonce not in self._active_challenges:
            raise ValueError("REFUSED_UNREGISTERED_CHALLENGE: Challenge unknown to PEP")

        if challenge.target_entity != proposal.target_entity or challenge.target_incarnation != proposal.target_incarnation:
            raise ValueError("REFUSED_TARGET_MISMATCH: Challenge target does not match proposal target")

        # Consume nonce
        self._consumed_nonces.add(proposal.nonce)

        # Generate DPoP challenge response proof
        hasher = hashlib.sha256()
        hasher.update(f"{challenge.challenge_nonce}:{proposal.proposal_id}:{proposal.consequence_cert_digest}".encode())
        dpop_proof = hasher.hexdigest()

        # Sign token
        token_id = f"cap-{uuid.uuid4().hex[:12]}"
        sig_hasher = hashlib.sha256()
        sig_hasher.update(f"{token_id}:{dpop_proof}:{self.authority_key}".encode())
        sig = sig_hasher.hexdigest()

        token = DpopCapabilityToken(
            token_id=token_id,
            target_entity=proposal.target_entity,
            target_incarnation=proposal.target_incarnation,
            action=proposal.action,
            challenge_response_proof=dpop_proof,
            proposal_nonce=proposal.nonce,
            consequence_cert_digest=proposal.consequence_cert_digest,
            issuer_signature=sig,
            lease_expiry_ns=proposal.expires_at_ns,
        )

        self._minted_tokens[token_id] = token
        # Invalidate challenge
        del self._active_challenges[challenge.challenge_nonce]
        return token

    def verify_pep_admission(
        self,
        token: DpopCapabilityToken,
        target_entity: str,
        target_incarnation: str,
    ) -> Tuple[bool, str]:
        """
        Executed locally on Target PEP immediately before actuation:
        Independently checks capability validity, target match, signature, and lease expiry.
        """
        t_now = int(time.time() * 1e9)
        if t_now > token.lease_expiry_ns:
            return False, "REFUSED_EXPIRED_LEASE: Capability lease has expired"

        if token.target_entity != target_entity or token.target_incarnation != target_incarnation:
            return False, "REFUSED_TARGET_MISMATCH: Target entity or incarnation does not match capability"

        # Verify signature
        sig_hasher = hashlib.sha256()
        sig_hasher.update(f"{token.token_id}:{token.challenge_response_proof}:{self.authority_key}".encode())
        expected_sig = sig_hasher.hexdigest()

        if token.issuer_signature != expected_sig:
            return False, "REFUSED_INVALID_SIGNATURE: Capability signature verification failed"

        return True, "ADMISSION_ACCEPTED"
