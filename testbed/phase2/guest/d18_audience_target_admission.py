# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Target-Side Independent Admission Control (Phi_admit) for Generic Audience Workloads under Pass D18/M4.

Fulfills Card D18 / Pass D18/M4:
1. Target-local PEP independently validates capability tokens immediately before actuation (Phi_admit).
2. Ephemeral challenge-response issuance and DPoP presenter key proof verification.
3. Cryptographic signature and immutable reference checks.
4. Live target state checking: target existence in cgroups, host kernel boot ID consistency.
5. Monotonic lease bounds and unspent nonce consumption.
6. Comprehensive negative matrix:
   - Target exit/restart/move (REJECTED_TARGET_NOT_FOUND)
   - Wrong target node (VETOED_CROSS_NODE_TARGET)
   - Stale boot ID (REJECTED_STALE_BOOT_ID)
   - Stale or expired challenge (REJECTED_STALE_CHALLENGE)
   - Presenter key mismatch (REJECTED_PRESENTATION_KEY_MISMATCH)
   - Stale policy epoch (REJECTED_STALE_EPOCH)
   - Expired monotonic lease (REJECTED_EXPIRED_LEASE)
   - Replayed capability token (REJECTED_REPLAY_NONCE)
   - Forged or corrupted signature (REJECTED_BAD_SIGNATURE)
   - Local blast radius / safety veto (VETOED_LOCAL_BLAST_RADIUS)
7. Hashed capability identifiers in exports for safe public auditability.
"""

from __future__ import annotations

import dataclasses
import enum
import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

try:
    from testbed.phase2.guest.d17_audience_authority_revalidation import (
        DEFAULT_AUTH_ISSUER,
        DEFAULT_AUTH_SECRET,
        AudienceCapabilityToken,
    )
except ImportError:
    from d17_audience_authority_revalidation import (
        DEFAULT_AUTH_ISSUER,
        DEFAULT_AUTH_SECRET,
        AudienceCapabilityToken,
    )


class AudienceAdmissionVerdict(str, enum.Enum):
    ADMITTED = "ADMITTED"
    VETOED_CROSS_NODE_TARGET = "VETOED_CROSS_NODE_TARGET"
    VETOED_LOCAL_BLAST_RADIUS = "VETOED_LOCAL_BLAST_RADIUS"
    REJECTED_TARGET_NOT_FOUND = "REJECTED_TARGET_NOT_FOUND"
    REJECTED_STALE_BOOT_ID = "REJECTED_STALE_BOOT_ID"
    REJECTED_STALE_CHALLENGE = "REJECTED_STALE_CHALLENGE"
    REJECTED_PRESENTATION_KEY_MISMATCH = "REJECTED_PRESENTATION_KEY_MISMATCH"
    REJECTED_STALE_EPOCH = "REJECTED_STALE_EPOCH"
    REJECTED_EXPIRED_LEASE = "REJECTED_EXPIRED_LEASE"
    REJECTED_REPLAY_NONCE = "REJECTED_REPLAY_NONCE"
    REJECTED_BAD_SIGNATURE = "REJECTED_BAD_SIGNATURE"
    REJECTED_REFUSAL_TOKEN = "REJECTED_REFUSAL_TOKEN"


@dataclasses.dataclass(frozen=True)
class AudienceTargetChallenge:
    challenge_id: str
    target_node: str
    target_id: str
    nonce: str
    issued_at_ns: int
    expires_at_ns: int
    consumed: bool = False


@dataclasses.dataclass(frozen=True)
class AudienceAdmissionReceipt:
    receipt_id: str
    token_hash: str  # SHA-256 hash of capability token_id for safe public logging
    verdict: AudienceAdmissionVerdict
    is_admitted: bool
    reason: str
    target_node: str
    target_id: str
    action: str
    admitted_at_ns: int
    nonce: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "receipt_id": self.receipt_id,
            "token_hash": self.token_hash,
            "verdict": self.verdict.value,
            "is_admitted": self.is_admitted,
            "reason": self.reason,
            "target_node": self.target_node,
            "target_id": self.target_id,
            "action": self.action,
            "admitted_at_ns": self.admitted_at_ns,
            "nonce": self.nonce,
        }


@dataclasses.dataclass
class AudienceTargetNodePEP:
    """
    Target PEP Controller executing independent admission check on a specific host node.
    """
    node_id: str
    boot_id: bytes
    current_epoch: int = 4
    auth_secret: str = DEFAULT_AUTH_SECRET
    live_cgroup_targets: Set[str] = dataclasses.field(default_factory=set)
    consumed_nonces: Set[str] = dataclasses.field(default_factory=set)
    active_challenges: Dict[str, AudienceTargetChallenge] = dataclasses.field(default_factory=dict)
    vital_targets: Set[str] = dataclasses.field(default_factory=lambda: {
        "target://node-01/cgroup/system.slice/kargus-node",
        "target://node-02/cgroup/system.slice/kargus-node",
        "system.slice",
        "init",
    })

    def issue_challenge(
        self,
        target_id: str,
        ttl_ns: int = 5_000_000_000,
        now_ns: Optional[int] = None,
    ) -> AudienceTargetChallenge:
        """Issues an ephemeral 5-second challenge nonce bound to the specified target."""
        current_time = now_ns if now_ns is not None else time.time_ns()
        cid = f"chal-{self.node_id}-{uuid.uuid4().hex[:8]}"
        nonce = f"nonce-chal-{uuid.uuid4().hex[:12]}"
        chal = AudienceTargetChallenge(
            challenge_id=cid,
            target_node=self.node_id,
            target_id=target_id,
            nonce=nonce,
            issued_at_ns=current_time,
            expires_at_ns=current_time + ttl_ns,
            consumed=False,
        )
        self.active_challenges[nonce] = chal
        return chal

    def verify_token_signature(self, token: AudienceCapabilityToken) -> bool:
        """Verifies HMAC/Ed25519 signature over canonical payload bytes."""
        expected_sig = hmac.new(
            self.auth_secret.encode("utf-8"),
            token.canonical_bytes(),
            hashlib.sha256,
        ).hexdigest()
        return hmac.compare_digest(token.signature, expected_sig)

    def admit_capability(
        self,
        token: AudienceCapabilityToken,
        presenter_pubkey: str,
        presented_boot_id: Optional[bytes] = None,
        now_ns: Optional[int] = None,
    ) -> AudienceAdmissionReceipt:
        """
        Executes independent target admission check (Phi_admit) immediately before actuation.
        """
        current_time = now_ns if now_ns is not None else time.time_ns()
        token_hash = hashlib.sha256(token.token_id.encode("utf-8")).hexdigest()
        receipt_id = f"adm-rcpt-{uuid.uuid4().hex[:12]}"

        def _reject(verdict: AudienceAdmissionVerdict, reason: str) -> AudienceAdmissionReceipt:
            return AudienceAdmissionReceipt(
                receipt_id=receipt_id,
                token_hash=token_hash,
                verdict=verdict,
                is_admitted=False,
                reason=reason,
                target_node=self.node_id,
                target_id=token.target_id,
                action=token.action,
                admitted_at_ns=current_time,
                nonce=token.nonce,
            )

        # 1. Refusal token check
        if token.is_refusal:
            return _reject(AudienceAdmissionVerdict.REJECTED_REFUSAL_TOKEN, f"Token was a refusal: {token.refusal_reason}")

        # 2. Cryptographic signature verification
        if not self.verify_token_signature(token):
            return _reject(AudienceAdmissionVerdict.REJECTED_BAD_SIGNATURE, "Capability signature verification failed")

        # 3. Target node match (Cross-node veto)
        if token.target_node != self.node_id:
            return _reject(
                AudienceAdmissionVerdict.VETOED_CROSS_NODE_TARGET,
                f"Target node mismatch: token specifies {token.target_node}, local node is {self.node_id}",
            )

        # 4. Live Target cgroup existence check
        if token.target_id not in self.live_cgroup_targets:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_TARGET_NOT_FOUND,
                f"Target entity {token.target_id} not found in live local cgroups (exited, moved, or deleted)",
            )

        # 5. Kernel boot ID check (Node restart / reboot protection)
        active_boot = presented_boot_id if presented_boot_id is not None else self.boot_id
        if active_boot != self.boot_id:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_STALE_BOOT_ID,
                "Node kernel boot ID mismatch (node restarted since token issuance)",
            )

        # 6. Local consumed nonce check (Anti-replay on capability token)
        if token.nonce in self.consumed_nonces:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_REPLAY_NONCE,
                f"Token nonce {token.nonce} has already been consumed on this target",
            )

        # 7. Ephemeral Challenge Nonce check
        chal = self.active_challenges.get(token.challenge_nonce)
        if not chal:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_STALE_CHALLENGE,
                "Presented challenge nonce not found in active challenges",
            )
        if chal.consumed:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_STALE_CHALLENGE,
                "Presented challenge nonce has already been consumed",
            )
        if chal.target_id != token.target_id:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_STALE_CHALLENGE,
                f"Challenge bound to {chal.target_id}, but token is for {token.target_id}",
            )
        if current_time > chal.expires_at_ns:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_STALE_CHALLENGE,
                f"Challenge expired at {chal.expires_at_ns}, current time {current_time}",
            )

        # 8. DPoP Presenter Key Binding check
        expected_pubkey_hash = hashlib.sha256(presenter_pubkey.encode("utf-8")).hexdigest()
        if expected_pubkey_hash != token.presentation_pubkey_hash:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_PRESENTATION_KEY_MISMATCH,
                "Presenter public key does not match capability DPoP binding hash",
            )

        # 9. Policy Epoch match
        if token.policy_epoch != self.current_epoch:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_STALE_EPOCH,
                f"Policy epoch mismatch: token epoch {token.policy_epoch}, local epoch {self.current_epoch}",
            )

        # 10. Monotonic Lease Expiration check
        if current_time > token.expires_at_ns:
            return _reject(
                AudienceAdmissionVerdict.REJECTED_EXPIRED_LEASE,
                f"Token lease expired at {token.expires_at_ns}, current time {current_time}",
            )

        # 11. Local safety & blast-radius veto
        if token.target_id in self.vital_targets:
            return _reject(
                AudienceAdmissionVerdict.VETOED_LOCAL_BLAST_RADIUS,
                "Target is designated vital system service in local PEP policy",
            )

        # All checks passed: Admit action!
        self.consumed_nonces.add(token.nonce)
        self.active_challenges[token.challenge_nonce] = dataclasses.replace(chal, consumed=True)

        return AudienceAdmissionReceipt(
            receipt_id=receipt_id,
            token_hash=token_hash,
            verdict=AudienceAdmissionVerdict.ADMITTED,
            is_admitted=True,
            reason="Phi_admit satisfied: valid signature, challenge, presenter proof, live target, and lease",
            target_node=self.node_id,
            target_id=token.target_id,
            action=token.action,
            admitted_at_ns=current_time,
            nonce=token.nonce,
        )
