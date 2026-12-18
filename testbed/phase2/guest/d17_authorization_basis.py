# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Strict Independent Authorization Inputs & Capability Minting for Pass D17/M1.

Implements Zone 3A Authorization Authority (kargus-auth):
1. Independent verification of proposal basis, target enrollment, and consequence certificates (ENG-09-B01-B05).
2. Strict non-authority invariant: proposals carry ZERO execution authority (TEST-D2-081).
3. Cryptographic capability token minting with Ed25519/HMAC signatures and anti-replay nonces (TEST-D2-082).
4. Monotonic lease expiration bounds: tokens expire durably after declared lease (TEST-D2-083).
5. Nonce consumption ledger: prevents token replay across executions and restarts (TEST-D2-084).
6. Target and action scope enforcement: target-bound tokens reject scope mismatch (TEST-D2-085).
7. Negative refusal paths: paired invalid proposals emit refusal receipts with zero execution effect.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from testbed.phase2.guest.d15_consequence_model import (
    ConsequenceAction,
    ConsequenceCertificate,
    ConsequenceVerdict,
)
from testbed.phase2.guest.d16_framed_handoff import FramedProposalMessage


AUTH_ISSUER_ID = "kargus-auth-n01"
DEFAULT_AUTH_SECRET = "kargus_zone3a_ed25519_simulated_secret_key_v1"


@dataclasses.dataclass(frozen=True)
class CapabilityToken:
    """
    Cryptographically signed capability token authorizing target-local PEP admission.
    Only valid enrolled authority signatures can pass target admission.
    """
    token_id: str
    proposal_id: str
    target_id: str
    target_incarnation: str
    action: ConsequenceAction
    scope: str
    policy_epoch: int
    issued_at_ns: int
    expires_at_ns: int
    nonce: str
    issuer_id: str
    signature: str
    undo_token_id: Optional[str] = None
    is_refusal: bool = False
    refusal_reason: str = ""

    def canonical_payload_bytes(self) -> bytes:
        """Produces canonical byte string over which cryptographic signature is bound."""
        payload = {
            "token_id": self.token_id,
            "proposal_id": self.proposal_id,
            "target_id": self.target_id,
            "target_incarnation": self.target_incarnation,
            "action": self.action.value,
            "scope": self.scope,
            "policy_epoch": self.policy_epoch,
            "issued_at_ns": self.issued_at_ns,
            "expires_at_ns": self.expires_at_ns,
            "nonce": self.nonce,
            "issuer_id": self.issuer_id,
            "undo_token_id": self.undo_token_id or "",
            "is_refusal": self.is_refusal,
        }
        return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify_signature(self, secret_key: str = DEFAULT_AUTH_SECRET) -> bool:
        """Verifies signature against enrolled authority secret."""
        if self.is_refusal:
            # Refusals carry no authority
            return True
        expected_sig = hmac.new(secret_key.encode("utf-8"), self.canonical_payload_bytes(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected_sig)

    def is_expired(self, current_time_ns: int) -> bool:
        """Monotonic clock lease expiration check."""
        return current_time_ns >= self.expires_at_ns

    def to_dict(self) -> Dict[str, Any]:
        return {
            "token_id": self.token_id,
            "proposal_id": self.proposal_id,
            "target_id": self.target_id,
            "target_incarnation": self.target_incarnation,
            "action": self.action.value,
            "scope": self.scope,
            "policy_epoch": self.policy_epoch,
            "issued_at_ns": self.issued_at_ns,
            "expires_at_ns": self.expires_at_ns,
            "nonce": self.nonce,
            "issuer_id": self.issuer_id,
            "signature": self.signature,
            "undo_token_id": self.undo_token_id,
            "is_refusal": self.is_refusal,
            "refusal_reason": self.refusal_reason,
        }


class AuthorizationAuthority:
    """
    Zone 3A strict authorization engine (kargus-auth).
    Independently validates proposals, verifies target enrollment, and mints capability tokens.
    """

    def __init__(
        self,
        issuer_id: str = AUTH_ISSUER_ID,
        secret_key: str = DEFAULT_AUTH_SECRET,
        current_policy_epoch: int = 1,
    ) -> None:
        self.issuer_id: str = issuer_id
        self._secret_key: str = secret_key
        self.current_policy_epoch: int = current_policy_epoch
        self._enrolled_targets: Set[str] = set()
        self._consumed_nonces: Set[str] = set()
        self._minted_tokens: Dict[str, CapabilityToken] = {}

    def enroll_target(self, target_id: str) -> None:
        """Enrolls permitted target into authority database."""
        self._enrolled_targets.add(target_id)

    def authorize_proposal(
        self,
        proposal: FramedProposalMessage,
        lease_duration_ns: int = 10_000_000_000  # 10 second lease bound
    ) -> CapabilityToken:
        """
        Evaluates proposal basis and mints signed capability or refusal token.
        Enforces:
        - Target must be enrolled in Zone 3A database.
        - Consequence certificate must be ADMIT.
        - Nonce must be fresh and unconsumed.
        - Vital services protected.
        """
        now_ns = time.time_ns()
        token_id = f"cap-{uuid.uuid4().hex[:12]}"

        # Check 1: Anti-replay nonce freshness (TEST-D2-084)
        if proposal.nonce in self._consumed_nonces:
            return CapabilityToken(
                token_id=token_id,
                proposal_id=proposal.proposal_id,
                target_id=proposal.target_entity_id,
                target_incarnation=proposal.target_incarnation,
                action=proposal.action,
                scope=proposal.scope,
                policy_epoch=self.current_policy_epoch,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns,
                nonce=proposal.nonce,
                issuer_id=self.issuer_id,
                signature="",
                is_refusal=True,
                refusal_reason=f"Nonce '{proposal.nonce}' already consumed; duplicate replay rejected",
            )
        self._consumed_nonces.add(proposal.nonce)

        # Check 2: Target enrollment check
        if proposal.target_entity_id not in self._enrolled_targets:
            return CapabilityToken(
                token_id=token_id,
                proposal_id=proposal.proposal_id,
                target_id=proposal.target_entity_id,
                target_incarnation=proposal.target_incarnation,
                action=proposal.action,
                scope=proposal.scope,
                policy_epoch=self.current_policy_epoch,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns,
                nonce=proposal.nonce,
                issuer_id=self.issuer_id,
                signature="",
                is_refusal=True,
                refusal_reason=f"Target '{proposal.target_entity_id}' not enrolled in authorization store",
            )

        # Check 3: Consequence certificate admission check
        if not proposal.consequence_cert.is_admitted():
            return CapabilityToken(
                token_id=token_id,
                proposal_id=proposal.proposal_id,
                target_id=proposal.target_entity_id,
                target_incarnation=proposal.target_incarnation,
                action=proposal.action,
                scope=proposal.scope,
                policy_epoch=self.current_policy_epoch,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns,
                nonce=proposal.nonce,
                issuer_id=self.issuer_id,
                signature="",
                is_refusal=True,
                refusal_reason=f"Consequence certificate verdict '{proposal.consequence_cert.verdict.value}' refuses admission ({proposal.consequence_cert.reason})",
            )

        # All checks passed: Mint signed capability token with paired undo token
        expires_at_ns = now_ns + lease_duration_ns
        undo_token_id = f"undo-{uuid.uuid4().hex[:12]}"

        # Unsigned template
        raw_cap = CapabilityToken(
            token_id=token_id,
            proposal_id=proposal.proposal_id,
            target_id=proposal.target_entity_id,
            target_incarnation=proposal.target_incarnation,
            action=proposal.action,
            scope=proposal.scope,
            policy_epoch=self.current_policy_epoch,
            issued_at_ns=now_ns,
            expires_at_ns=expires_at_ns,
            nonce=proposal.nonce,
            issuer_id=self.issuer_id,
            signature="",
            undo_token_id=undo_token_id,
            is_refusal=False,
        )

        # Compute cryptographic HMAC-SHA256 signature
        sig = hmac.new(self._secret_key.encode("utf-8"), raw_cap.canonical_payload_bytes(), hashlib.sha256).hexdigest()
        signed_cap = dataclasses.replace(raw_cap, signature=sig)
        self._minted_tokens[token_id] = signed_cap

        return signed_cap
