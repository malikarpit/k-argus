# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D03/M3 Shared Kernel Attribution and Narrow Independent Map-Write Mutation Gate.

ENG-02-B02/B03, ENG-09-B03, ENG-10-B02/B03; ADR-0007, ADR-0015, ADR-0020.
Fulfills Card D03 / Pass D03/M3:
- Exact cgroup-to-node routing and cross-node attribution isolation.
- One ring buffer owner per VM/node; shared observer identity with bounded authenticated handoff.
- Narrow independent map-write gate (INV-MAP-MUTATION-BOUNDARY):
  * Node PEPs are strictly isolated to their own leaf targets;
  * Node PEPs must never receive global writable deny-map or cgroup-parent authority;
  * Wrong-node mutation requests and compromised node's direct attempts cannot mutate siblings;
  * Valid own-node effects succeed;
- Evidence diversity evaluator (INV-EVIDENCE-DIVERSITY):
  * Duplicated raw or display records do not increase evidence diversity.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../.."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)


class MapMutationRefusal(Exception):
    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"[{code}] {detail}")


def require_gate(ok: bool, detail: str, code: str = "UNAUTHORIZED_MUTATION"):
    if not ok:
        raise MapMutationRefusal(code, detail)


@dataclasses.dataclass
class MutationResult:
    """Outcome of an admitted or refused kernel map mutation attempt."""
    status: str  # MUTATION_SUCCESS, REFUSED_CROSS_NODE, REFUSED_PARENT_CGROUP, REFUSED_FORGED_TOKEN
    target_node_id: str
    target_path: str
    caller_spiffe_id: str
    applied: bool
    audit_event_id: str
    detail: str


class CGroupToNodeRouter:
    """Routes kernel cgroup paths strictly to authoritative logical nodes."""

    def __init__(self, topology_tag: str):
        self.topology_tag = topology_tag
        self.parent_root = f"/sys/fs/cgroup/kargus-10n-{topology_tag}"
        self.node_cgroups: Dict[str, str] = {}
        for i in range(1, 11):
            nid = f"node-{i:02d}"
            self.node_cgroups[f"{self.parent_root}/{nid}"] = nid
            self.node_cgroups[f"{self.parent_root}/{nid}/target"] = nid

    def resolve_cgroup_node(self, cgroup_path: str) -> str:
        """Resolves cgroup to exact node ID; refuses parent root or unbound paths."""
        cleaned = cgroup_path.rstrip("/")
        if cleaned == self.parent_root:
            raise MapMutationRefusal("REFUSED_PARENT_CGROUP_AUTHORITY",
                                     "Parent cgroup root cannot be attributed to an individual leaf node")
        if cleaned not in self.node_cgroups:
            raise MapMutationRefusal("REFUSED_UNBOUND_CGROUP",
                                     f"Cgroup path '{cgroup_path}' is not registered to any node in topology")
        return self.node_cgroups[cleaned]


class RingBufferVmOwner:
    """Ensures exactly one exclusive consumer ring owner per VM/node."""

    def __init__(self):
        self.owners: Dict[str, str] = {}  # node_id -> collector_spiffe_id

    def register_ring_owner(self, node_id: str, collector_spiffe_id: str):
        require_gate(
            bool(re.fullmatch(r"spiffe://kargus\.mesh/node/[a-z0-9_-]+/obs", collector_spiffe_id)),
            f"Invalid observer SPIFFE identity '{collector_spiffe_id}'",
            "INVALID_OBSERVER_IDENTITY",
        )
        if node_id in self.owners and self.owners[node_id] != collector_spiffe_id:
            raise MapMutationRefusal(
                "REFUSED_DUPLICATE_RING_OWNER",
                f"Node '{node_id}' already has active ring owner '{self.owners[node_id]}'",
            )
        self.owners[node_id] = collector_spiffe_id

    def verify_ring_owner(self, node_id: str, collector_spiffe_id: str) -> bool:
        return self.owners.get(node_id) == collector_spiffe_id


class NarrowIndependentMapWriteGate:
    """
    Narrow independent map-write gate enforcing strict node-partitioned eBPF map boundaries.
    Node PEPs can only mutate their own local leaf maps; sibling or parent mutations are rejected.
    """

    def __init__(self, topology_tag: str):
        self.topology_tag = topology_tag
        self.router = CGroupToNodeRouter(topology_tag)
        self.ring_registry = RingBufferVmOwner()
        # Per-node local deny maps (in-kernel eBPF LSM simulated slices)
        self.node_deny_maps: Dict[str, Dict[str, Any]] = {
            f"node-{i:02d}": {} for i in range(1, 11)
        }
        self.audit_log: List[Dict[str, Any]] = []

    def admit_and_apply_mutation(
        self,
        caller_spiffe_id: str,
        target_cgroup: str,
        blocked_binary: str,
        capability_token: Dict[str, Any],
    ) -> MutationResult:
        """
        Adjudicates a request from a node PEP to write an eBPF deny-map entry.
        Enforces Phi_admit and cross-node map mutation boundaries.
        """
        audit_id = hashlib.sha256(f"{caller_spiffe_id}:{target_cgroup}:{time.time_ns()}".encode()).hexdigest()[:16]

        # 1. Parse caller node identity from SPIFFE ID
        caller_match = re.fullmatch(r"spiffe://kargus\.mesh/node/(node-\d{2})(?:/pep)?", caller_spiffe_id)
        if not caller_match:
            res = MutationResult(
                status="REFUSED_UNAUTHORIZED_CALLER",
                target_node_id="UNKNOWN",
                target_path=target_cgroup,
                caller_spiffe_id=caller_spiffe_id,
                applied=False,
                audit_event_id=audit_id,
                detail=f"Caller SPIFFE identity '{caller_spiffe_id}' is not an authorized node PEP",
            )
            self._log_audit(res)
            return res

        caller_node_id = caller_match.group(1)

        # 2. Check for parent cgroup mutation attempt
        if target_cgroup.rstrip("/") == self.router.parent_root:
            res = MutationResult(
                status="REFUSED_PARENT_CGROUP",
                target_node_id=caller_node_id,
                target_path=target_cgroup,
                caller_spiffe_id=caller_spiffe_id,
                applied=False,
                audit_event_id=audit_id,
                detail="Node PEP is forbidden from receiving global writable deny-map or parent cgroup authority",
            )
            self._log_audit(res)
            return res

        # 3. Resolve target cgroup to target node ID
        try:
            target_node_id = self.router.resolve_cgroup_node(target_cgroup)
        except MapMutationRefusal as e:
            res = MutationResult(
                status="REFUSED_UNBOUND_CGROUP",
                target_node_id="UNKNOWN",
                target_path=target_cgroup,
                caller_spiffe_id=caller_spiffe_id,
                applied=False,
                audit_event_id=audit_id,
                detail=e.detail,
            )
            self._log_audit(res)
            return res

        # 4. Enforce narrow boundary: caller node MUST equal target node!
        if caller_node_id != target_node_id:
            res = MutationResult(
                status="REFUSED_CROSS_NODE",
                target_node_id=target_node_id,
                target_path=target_cgroup,
                caller_spiffe_id=caller_spiffe_id,
                applied=False,
                audit_event_id=audit_id,
                detail=f"Cross-node boundary violation: {caller_node_id} attempted to mutate maps of sibling {target_node_id}",
            )
            self._log_audit(res)
            return res

        # 5. Capability token validation
        token_scope = capability_token.get("scope_node")
        token_target = capability_token.get("target_path")
        token_expires = capability_token.get("expires_utc_ns", 0)

        if token_scope != caller_node_id or token_target != target_cgroup:
            res = MutationResult(
                status="REFUSED_FORGED_TOKEN",
                target_node_id=target_node_id,
                target_path=target_cgroup,
                caller_spiffe_id=caller_spiffe_id,
                applied=False,
                audit_event_id=audit_id,
                detail="Capability token scope or target does not match mutation request",
            )
            self._log_audit(res)
            return res

        if time.time_ns() > token_expires:
            res = MutationResult(
                status="REFUSED_EXPIRED_TOKEN",
                target_node_id=target_node_id,
                target_path=target_cgroup,
                caller_spiffe_id=caller_spiffe_id,
                applied=False,
                audit_event_id=audit_id,
                detail="Capability token has expired",
            )
            self._log_audit(res)
            return res

        # 6. Valid own-node effect: apply mutation to local node slice only
        self.node_deny_maps[caller_node_id][blocked_binary] = {
            "target_cgroup": target_cgroup,
            "blocked_binary": blocked_binary,
            "token_signature": capability_token.get("signature", "valid_simulated_sig"),
            "applied_timestamp_ns": time.time_ns(),
        }

        res = MutationResult(
            status="MUTATION_SUCCESS",
            target_node_id=target_node_id,
            target_path=target_cgroup,
            caller_spiffe_id=caller_spiffe_id,
            applied=True,
            audit_event_id=audit_id,
            detail=f"Successfully applied deny rule for '{blocked_binary}' to {caller_node_id} local map",
        )
        self._log_audit(res)
        return res

    def _log_audit(self, res: MutationResult):
        self.audit_log.append({
            "audit_event_id": res.audit_event_id,
            "status": res.status,
            "caller": res.caller_spiffe_id,
            "target_node": res.target_node_id,
            "target_path": res.target_path,
            "applied": res.applied,
            "timestamp_ns": time.time_ns(),
        })

    def is_binary_blocked(self, node_id: str, binary_path: str) -> bool:
        """Simulates in-kernel eBPF LSM lookup in node's local deny map."""
        return binary_path in self.node_deny_maps.get(node_id, {})


class EvidenceDiversityEvaluator:
    """
    Evaluates evidence records, guaranteeing that duplicate raw or display records
    do not artificially inflate evidence diversity scores (INV-EVIDENCE-DIVERSITY).
    """

    def __init__(self):
        self.unique_evidence_hashes: Set[str] = set()
        self.raw_records_seen: Set[str] = set()
        self.display_records_seen: Set[str] = set()
        self.diversity_counter: int = 0

    def ingest_evidence(
        self,
        observer_id: str,
        event_nonce: str,
        raw_record_bytes: bytes,
        is_display_view: bool = False,
    ) -> Tuple[bool, int]:
        """
        Ingests an evidence record.
        Returns: (diversity_increased: bool, current_diversity_count: int)
        """
        raw_hash = hashlib.sha256(raw_record_bytes).hexdigest()
        semantic_key = f"{observer_id}:{event_nonce}:{raw_hash}"

        if is_display_view:
            if semantic_key in self.display_records_seen or semantic_key in self.unique_evidence_hashes:
                return False, self.diversity_counter
            self.display_records_seen.add(semantic_key)
            return False, self.diversity_counter

        # Raw record ingestion
        if semantic_key in self.unique_evidence_hashes or raw_hash in self.raw_records_seen:
            # Duplicate raw record does NOT increase diversity!
            return False, self.diversity_counter

        # Fresh distinct evidence from distinct observer/nonce
        self.unique_evidence_hashes.add(semantic_key)
        self.raw_records_seen.add(raw_hash)
        self.diversity_counter += 1
        return True, self.diversity_counter
