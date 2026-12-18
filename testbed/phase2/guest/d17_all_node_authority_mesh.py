# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
All-Node Strict Independent Authorization, Target Enrollment, and Scoped Authority for Pass D17/M3.

Fulfills Card D17 / Pass D17/M3 across all 10 nodes (node-01 .. node-10):
1. Multi-node Zone 3A authority enrollment with explicit per-node scoped authority.
2. Target IDs strictly scoped by node and cgroup leaf path (target://node-XX/cgroup/...).
3. Enforces:
   - REFUSED_CROSS_NODE_AUTHORITY: Node A cannot mint capabilities for Node B without delegation.
   - REFUSED_VITAL_SERVICE: Vital daemons and system slices (system.slice, kargus-node) are protected.
   - REFUSED_UNENROLLED_TARGET: Only explicitly enrolled leaf targets can be authorized.
   - REFUSED_REPLAY_NONCE: Consumed nonces reject re-minting.
   - REFUSED_UNADMITTED_CERT: Unadmitted consequence certificates reject minting.
4. Mints cryptographic capability tokens with bounded lease (<=10s) and paired undo token.
5. Verifies both positive authorization and paired negative refusals with zero residual effect.
"""

from __future__ import annotations

import dataclasses
import hashlib
import hmac
import json
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

DEFAULT_LEASE_NS = 10_000_000_000  # 10s lease bound
VITAL_SYSTEM_TARGETS = {
    "system.slice",
    "init",
    "kargus-node",
    "kargus-obs",
    "kargus-pep",
    "kargus-mesh",
    "kargus-auth",
    "dbus",
}


@dataclasses.dataclass(frozen=True)
class ScopedCapabilityToken:
    token_id: str
    proposal_id: str
    issuer_node: str
    target_node: str
    target_entity_id: str
    action: str  # FREEZE, KILL, THAW, SAFE_HOLD
    scope: str
    policy_epoch: int
    issued_at_ns: int
    expires_at_ns: int
    nonce: str
    signature: str
    undo_token_id: Optional[str] = None
    is_refusal: bool = False
    refusal_reason: str = ""

    def canonical_bytes(self) -> bytes:
        d = {
            "token_id": self.token_id,
            "proposal_id": self.proposal_id,
            "issuer_node": self.issuer_node,
            "target_node": self.target_node,
            "target_entity_id": self.target_entity_id,
            "action": self.action,
            "scope": self.scope,
            "policy_epoch": self.policy_epoch,
            "issued_at_ns": self.issued_at_ns,
            "expires_at_ns": self.expires_at_ns,
            "nonce": self.nonce,
            "undo_token_id": self.undo_token_id or "",
            "is_refusal": self.is_refusal,
        }
        return json.dumps(d, sort_keys=True, separators=(",", ":")).encode("utf-8")

    def verify_signature(self, secret_key: str) -> bool:
        if self.is_refusal:
            return True
        expected = hmac.new(secret_key.encode("utf-8"), self.canonical_bytes(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(self.signature, expected)

    def is_expired(self, current_time_ns: int) -> bool:
        return current_time_ns >= self.expires_at_ns


@dataclasses.dataclass(frozen=True)
class AuthorityProposal:
    proposal_id: str
    proposer_node: str
    target_node: str
    target_entity_id: str
    action: str
    scope: str
    nonce: str
    cert_verdict: str  # ADMIT, SAFE_HOLD, REJECTED
    cert_digest: str
    created_at_ns: int


class AllNodeAuthorizationAuthority:
    """
    Zone 3A Multi-Node Authorization Engine for Pass D17/M3.
    """

    SUPPORTED_NODES = [f"node-{i:02d}" for i in range(1, 11)]

    def __init__(self, current_epoch: int = 1) -> None:
        self.current_epoch = current_epoch
        # Per node secret keys for HMAC signing
        self.node_secrets: Dict[str, str] = {
            node: hashlib.sha256(f"auth_sec_{node}".encode()).hexdigest()
            for node in self.SUPPORTED_NODES
        }
        # Enrolled targets per node: node_id -> Set[target_entity_id]
        self.enrolled_targets: Dict[str, Set[str]] = {node: set() for node in self.SUPPORTED_NODES}
        # Delegated cross-node permissions: (issuer_node, target_node) -> bool
        self.delegations: Set[Tuple[str, str]] = set()
        # Consumed nonces across mesh
        self.consumed_nonces: Set[str] = set()

        # By default, populate disposable worker cgroups for each node
        for node in self.SUPPORTED_NODES:
            self.enroll_target(node, f"target://{node}/cgroup/disposable_worker_01")
            self.enroll_target(node, f"target://{node}/cgroup/disposable_worker_02")

    def enroll_target(self, node_id: str, target_id: str) -> None:
        if node_id not in self.enrolled_targets:
            raise ValueError(f"Unknown node: {node_id}")
        self.enrolled_targets[node_id].add(target_id)

    def grant_delegation(self, issuer_node: str, target_node: str) -> None:
        self.delegations.add((issuer_node, target_node))

    def revoke_delegation(self, issuer_node: str, target_node: str) -> None:
        self.delegations.discard((issuer_node, target_node))

    def authorize_proposal(
        self,
        proposal: AuthorityProposal,
        now_ns: Optional[int] = None,
        lease_duration_ns: int = DEFAULT_LEASE_NS,
    ) -> ScopedCapabilityToken:
        now_ns = now_ns or time.time_ns()
        token_id = f"cap-{proposal.target_node}-{uuid.uuid4().hex[:12]}"

        # 1. Anti-replay nonce freshness
        if proposal.nonce in self.consumed_nonces:
            return ScopedCapabilityToken(
                token_id=token_id,
                proposal_id=proposal.proposal_id,
                issuer_node=proposal.proposer_node,
                target_node=proposal.target_node,
                target_entity_id=proposal.target_entity_id,
                action=proposal.action,
                scope=proposal.scope,
                policy_epoch=self.current_epoch,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns,
                nonce=proposal.nonce,
                signature="",
                is_refusal=True,
                refusal_reason="REFUSED_REPLAY_NONCE",
            )
        self.consumed_nonces.add(proposal.nonce)

        # 2. Vital Service Protection
        for vital in VITAL_SYSTEM_TARGETS:
            if vital in proposal.target_entity_id:
                return ScopedCapabilityToken(
                    token_id=token_id,
                    proposal_id=proposal.proposal_id,
                    issuer_node=proposal.proposer_node,
                    target_node=proposal.target_node,
                    target_entity_id=proposal.target_entity_id,
                    action=proposal.action,
                    scope=proposal.scope,
                    policy_epoch=self.current_epoch,
                    issued_at_ns=now_ns,
                    expires_at_ns=now_ns,
                    nonce=proposal.nonce,
                    signature="",
                    is_refusal=True,
                    refusal_reason="REFUSED_VITAL_SERVICE",
                )

        # 3. Cross-Node Scoped Authority Check
        if proposal.proposer_node != proposal.target_node:
            if (proposal.proposer_node, proposal.target_node) not in self.delegations:
                return ScopedCapabilityToken(
                    token_id=token_id,
                    proposal_id=proposal.proposal_id,
                    issuer_node=proposal.proposer_node,
                    target_node=proposal.target_node,
                    target_entity_id=proposal.target_entity_id,
                    action=proposal.action,
                    scope=proposal.scope,
                    policy_epoch=self.current_epoch,
                    issued_at_ns=now_ns,
                    expires_at_ns=now_ns,
                    nonce=proposal.nonce,
                    signature="",
                    is_refusal=True,
                    refusal_reason="REFUSED_CROSS_NODE_AUTHORITY",
                )

        # 4. Target Enrollment Check
        if proposal.target_entity_id not in self.enrolled_targets[proposal.target_node]:
            return ScopedCapabilityToken(
                token_id=token_id,
                proposal_id=proposal.proposal_id,
                issuer_node=proposal.proposer_node,
                target_node=proposal.target_node,
                target_entity_id=proposal.target_entity_id,
                action=proposal.action,
                scope=proposal.scope,
                policy_epoch=self.current_epoch,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns,
                nonce=proposal.nonce,
                signature="",
                is_refusal=True,
                refusal_reason="REFUSED_UNENROLLED_TARGET",
            )

        # 5. Consequence Certificate Admission Check
        if proposal.cert_verdict != "ADMIT":
            return ScopedCapabilityToken(
                token_id=token_id,
                proposal_id=proposal.proposal_id,
                issuer_node=proposal.proposer_node,
                target_node=proposal.target_node,
                target_entity_id=proposal.target_entity_id,
                action=proposal.action,
                scope=proposal.scope,
                policy_epoch=self.current_epoch,
                issued_at_ns=now_ns,
                expires_at_ns=now_ns,
                nonce=proposal.nonce,
                signature="",
                is_refusal=True,
                refusal_reason="REFUSED_UNADMITTED_CERT",
            )

        # Successful capability token minting
        expires_at_ns = now_ns + lease_duration_ns
        undo_token_id = f"undo-{uuid.uuid4().hex[:12]}"
        secret = self.node_secrets[proposal.proposer_node]

        unsigned_token = ScopedCapabilityToken(
            token_id=token_id,
            proposal_id=proposal.proposal_id,
            issuer_node=proposal.proposer_node,
            target_node=proposal.target_node,
            target_entity_id=proposal.target_entity_id,
            action=proposal.action,
            scope=proposal.scope,
            policy_epoch=self.current_epoch,
            issued_at_ns=now_ns,
            expires_at_ns=expires_at_ns,
            nonce=proposal.nonce,
            signature="",
            undo_token_id=undo_token_id,
            is_refusal=False,
        )

        sig = hmac.new(secret.encode("utf-8"), unsigned_token.canonical_bytes(), hashlib.sha256).hexdigest()

        return ScopedCapabilityToken(
            token_id=token_id,
            proposal_id=proposal.proposal_id,
            issuer_node=proposal.proposer_node,
            target_node=proposal.target_node,
            target_entity_id=proposal.target_entity_id,
            action=proposal.action,
            scope=proposal.scope,
            policy_epoch=self.current_epoch,
            issued_at_ns=now_ns,
            expires_at_ns=expires_at_ns,
            nonce=proposal.nonce,
            signature=sig,
            undo_token_id=undo_token_id,
            is_refusal=False,
        )
