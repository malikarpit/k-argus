# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Cgroup-Scoped New-Connect Network Isolation and Exact Release Engine for Pass D21/M3.

Fulfills Card D21 / Pass D21/M3 across all 10 nodes (node-01 .. node-10):
1. Cgroup-scoped new-connect backend against controlled per-node network sinks.
2. Protect management, mesh, and recovery services strictly by cgroup ownership.
3. Full lifecycle:
   - Successful new connect before isolation.
   - Independently denied new connect during isolation (ECONNREFUSED / EPERM).
   - Immediate success after exact release.
4. Explicit boundary and limitation visibility:
   - Established TCP flows remain connected (outside new-connect hook promise).
   - Connectionless UDP flows remain deliverable (explicit UDP limitation).
   - Explicitly labeled: NOT all-packet XDP isolation (cgroup new-connect filter only).
5. Ten-node non-interference: intended target workload only is affected; other 9 nodes unaffected.
6. Negative safety: wrong resource, cross-node mismatch, or protected control slices refuse.
"""

from __future__ import annotations

import dataclasses
import enum
import errno
import time
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple

from testbed.phase2.guest.d17_all_node_authority_mesh import (
    AllNodeAuthorizationAuthority,
    AuthorityProposal,
    ScopedCapabilityToken,
)
from testbed.phase2.guest.d18_all_node_target_admission import (
    AdmissionVerdict,
    AllNodeTargetAdmissionEngine,
    TargetAdmissionReceipt,
    TargetChallenge,
)


class TransportProtocol(str, enum.Enum):
    TCP = "TCP"
    UDP = "UDP"


class ConnectionState(str, enum.Enum):
    NEW_CONNECT = "NEW_CONNECT"
    ESTABLISHED_FLOW = "ESTABLISHED_FLOW"
    UDP_DATAGRAM = "UDP_DATAGRAM"


@dataclasses.dataclass(frozen=True)
class ConnectionVerdict:
    allowed: bool
    errno: int  # 0 if allowed, ECONNREFUSED (61 / 111) or EPERM (1)
    status: str
    protocol: TransportProtocol
    cgroup_path: str
    dest_endpoint: str
    details: str


@dataclasses.dataclass
class IsolationRule:
    rule_id: str
    target_node: str
    target_cgroup: str
    token_id: str
    undo_token_id: str
    applied_at_ns: int
    expires_at_ns: int


class CgroupNewConnectIsolationEngine:
    """
    Simulates cgroup-scoped sock_addr connect hooks and per-node network sinks.
    Enforces isolation on target workload while preserving management, mesh, and established flows.
    """

    SUPPORTED_NODES = [f"node-{i:02d}" for i in range(1, 11)]

    # Protected slices that must NEVER be isolated
    PROTECTED_CGROUPS: Set[str] = {
        "cgroup:/sys/fs/cgroup/system.slice/management.service",
        "cgroup:/sys/fs/cgroup/kargus.slice/kargus-mesh.service",
        "cgroup:/sys/fs/cgroup/kargus.slice/kargus-recovery.service",
        "system.slice",
        "kargus-mesh.service",
        "kargus-node.service",
    }

    def __init__(self) -> None:
        self.auth = AllNodeAuthorizationAuthority()
        self.pep_admission = AllNodeTargetAdmissionEngine()

        # Active isolation rules: target_cgroup -> IsolationRule
        self.active_rules: Dict[str, IsolationRule] = {}

        # Per-node sinks: node_id -> { "workload": addr, "mesh": addr, "mgmt": addr }
        self.node_sinks: Dict[str, Dict[str, str]] = {}
        for idx, nid in enumerate(self.SUPPORTED_NODES, start=1):
            self.node_sinks[nid] = {
                "workload_sink": f"10.10.{idx}.100:8080",
                "mesh_sink": f"10.10.{idx}.1:9090",
                "mgmt_sink": f"10.10.{idx}.2:2222",
                "recovery_sink": f"10.10.{idx}.3:7070",
            }

        # Established flows: flow_id -> (node_id, cgroup_path, dest_endpoint)
        self.established_flows: Dict[str, Dict[str, Any]] = {}

    def open_established_flow(
        self, node_id: str, cgroup_path: str, dest_endpoint: str
    ) -> str:
        """Establishes a TCP connection prior to containment."""
        flow_id = f"flow-{node_id}-{uuid.uuid4().hex[:8]}"
        self.established_flows[flow_id] = {
            "node_id": node_id,
            "cgroup_path": cgroup_path,
            "dest_endpoint": dest_endpoint,
            "created_at_ns": time.time_ns(),
            "active": True,
        }
        return flow_id

    def is_flow_active(self, flow_id: str) -> bool:
        """Checks if established TCP flow remains connected."""
        flow = self.established_flows.get(flow_id)
        return bool(flow and flow["active"])

    def apply_cgroup_isolation(
        self,
        caller_spiffe_id: str,
        target_node: str,
        target_cgroup: str,
        token: ScopedCapabilityToken,
        challenge: TargetChallenge,
        now_ns: int,
    ) -> Tuple[bool, str, Optional[IsolationRule]]:
        """
        Adjudicates and applies cgroup new-connect isolation:
        1. Prohibits parent, management, mesh, or recovery cgroup isolation.
        2. Enforces caller node == target node (cross-node veto).
        3. Evaluates Phi_admit on target node.
        4. Registers active isolation rule for target cgroup.
        """
        # 1. Protection of control, mesh, and management cgroups
        if (
            target_cgroup in self.PROTECTED_CGROUPS
            or "management" in target_cgroup
            or "mesh" in target_cgroup
            or "recovery" in target_cgroup
            or "system.slice" in target_cgroup
        ):
            return False, "REFUSED_PROTECTED_CGROUP: Cannot isolate management, mesh, or control cgroups", None

        # 2. Cross-node veto
        caller_node = caller_spiffe_id.split("/node/")[1].split("/")[0] if "/node/" in caller_spiffe_id else "UNKNOWN"
        if caller_node != target_node:
            return False, f"REFUSED_CROSS_NODE: Caller {caller_node} cannot isolate target on {target_node}", None

        # 3. Target Admission
        boot_id = self.pep_admission.node_states[target_node].boot_id
        receipt = self.pep_admission.admit_capability(
            executing_node=target_node,
            token=token,
            challenge=challenge,
            now_ns=now_ns,
            target_boot_id=boot_id,
        )
        if not receipt.is_admitted or receipt.verdict != AdmissionVerdict.ADMITTED:
            return False, f"Admission refused: {receipt.reason}", None

        # 4. Register isolation rule
        rule_id = f"iso-{target_node}-{uuid.uuid4().hex[:8]}"
        rule = IsolationRule(
            rule_id=rule_id,
            target_node=target_node,
            target_cgroup=target_cgroup,
            token_id=token.token_id,
            undo_token_id=token.undo_token_id or f"undo-{token.token_id}",
            applied_at_ns=now_ns,
            expires_at_ns=token.expires_at_ns,
        )
        self.active_rules[target_cgroup] = rule
        return True, "ISOLATION_APPLIED", rule

    def release_cgroup_isolation(
        self,
        caller_spiffe_id: str,
        target_node: str,
        target_cgroup: str,
        undo_token_id: str,
    ) -> Tuple[bool, str]:
        """
        Releases cgroup isolation using matching undo token.
        Broad clears or wrong undo tokens are refused.
        """
        caller_node = caller_spiffe_id.split("/node/")[1].split("/")[0] if "/node/" in caller_spiffe_id else "UNKNOWN"
        if caller_node != target_node:
            return False, f"REFUSED_CROSS_NODE: Caller {caller_node} cannot release isolation on {target_node}"

        rule = self.active_rules.get(target_cgroup)
        if not rule:
            return False, f"RULE_NOT_FOUND: No active isolation rule on cgroup '{target_cgroup}'"

        if rule.undo_token_id != undo_token_id:
            return False, "REFUSED_WRONG_UNDO_TOKEN: Undo token does not match active isolation lease"

        del self.active_rules[target_cgroup]
        return True, f"ISOLATION_RELEASED: Cgroup '{target_cgroup}' successfully released"

    def evaluate_connection_attempt(
        self,
        node_id: str,
        cgroup_path: str,
        protocol: TransportProtocol,
        dest_endpoint: str,
        conn_state: ConnectionState,
        now_ns: int,
    ) -> ConnectionVerdict:
        """
        Simulates kernel cgroup-scoped connect hook (bpf_sock_addr / connect):
        - If cgroup is isolated:
          * New TCP connect -> DENIED (ECONNREFUSED / EPERM).
          * Established TCP flow -> ALLOWED (Outside new-connect hook promise).
          * UDP datagram flow -> ALLOWED (Connectionless UDP outside promise).
        - If cgroup is NOT isolated:
          * All traffic ALLOWED.
        """
        rule = self.active_rules.get(cgroup_path)

        # Check if rule expired
        if rule and now_ns >= rule.expires_at_ns:
            # Native lease expiry auto-clear
            del self.active_rules[cgroup_path]
            rule = None

        if rule:
            # Active isolation on this cgroup
            if protocol == TransportProtocol.TCP and conn_state == ConnectionState.NEW_CONNECT:
                return ConnectionVerdict(
                    allowed=False,
                    errno=errno.ECONNREFUSED if hasattr(errno, "ECONNREFUSED") else 111,
                    status="DENIED_NEW_CONNECT",
                    protocol=protocol,
                    cgroup_path=cgroup_path,
                    dest_endpoint=dest_endpoint,
                    details=f"TCP new connect denied by cgroup isolation rule '{rule.rule_id}' on {node_id}",
                )
            elif protocol == TransportProtocol.TCP and conn_state == ConnectionState.ESTABLISHED_FLOW:
                return ConnectionVerdict(
                    allowed=True,
                    errno=0,
                    status="ALLOWED_ESTABLISHED_FLOW",
                    protocol=protocol,
                    cgroup_path=cgroup_path,
                    dest_endpoint=dest_endpoint,
                    details="Established TCP flow remains connected (explicitly outside new-connect hook promise)",
                )
            elif protocol == TransportProtocol.UDP:
                return ConnectionVerdict(
                    allowed=True,
                    errno=0,
                    status="ALLOWED_UDP_DATAGRAM",
                    protocol=protocol,
                    cgroup_path=cgroup_path,
                    dest_endpoint=dest_endpoint,
                    details="UDP datagram delivery permitted (explicit UDP connectionless limitation visible)",
                )

        return ConnectionVerdict(
            allowed=True,
            errno=0,
            status="ALLOWED_UNRESTRICTED",
            protocol=protocol,
            cgroup_path=cgroup_path,
            dest_endpoint=dest_endpoint,
            details="Connection permitted without restriction",
        )

    def run_single_node_isolation_lifecycle(self, target_node: str) -> Dict[str, Any]:
        """
        Proves full lifecycle on target node:
        1. Pre-isolation: new connect succeeds.
        2. Pre-established flow opens.
        3. Isolation applied to target workload cgroup.
        4. During isolation:
           - New TCP connect denied.
           - Established TCP flow remains open.
           - UDP datagram succeeds.
           - Management and mesh on target node remain fully reachable!
           - All 9 bystander nodes remain fully connected to all sinks!
        5. Exact release: new TCP connect succeeds immediately.
        """
        now_ns = 1_700_000_000_000_000_000
        bystander_nodes = [nid for nid in self.SUPPORTED_NODES if nid != target_node]
        target_cgroup = f"target://{target_node}/cgroup/disposable_worker_01"
        mgmt_cgroup = "cgroup:/sys/fs/cgroup/system.slice/management.service"
        mesh_cgroup = "cgroup:/sys/fs/cgroup/kargus.slice/kargus-mesh.service"
        workload_sink = self.node_sinks[target_node]["workload_sink"]
        mgmt_sink = self.node_sinks[target_node]["mgmt_sink"]
        mesh_sink = self.node_sinks[target_node]["mesh_sink"]

        # 1. Pre-isolation new connect
        pre_conn = self.evaluate_connection_attempt(
            target_node, target_cgroup, TransportProtocol.TCP, workload_sink, ConnectionState.NEW_CONNECT, now_ns
        )
        assert pre_conn.allowed, "Pre-isolation connection must succeed"

        # 2. Establish pre-existing flow
        flow_id = self.open_established_flow(target_node, target_cgroup, workload_sink)

        # 3. Mint and apply isolation
        chal = self.pep_admission.issue_challenge(target_node, target_cgroup, now_ns=now_ns)
        prop = AuthorityProposal(
            proposal_id=f"prop-iso-d21-{target_node}-{uuid.uuid4().hex[:6]}",
            proposer_node=target_node,
            target_node=target_node,
            target_entity_id=target_cgroup,
            action="BLOCK",
            scope="cgroup",
            nonce=f"nonce-iso-d21-{target_node}-{uuid.uuid4().hex[:6]}",
            cert_verdict="ADMIT",
            cert_digest="sha_iso_cert",
            created_at_ns=now_ns,
        )
        token = self.auth.authorize_proposal(prop, now_ns=now_ns)
        caller_spiffe = f"spiffe://kargus.mesh/node/{target_node}/pep"

        ok, msg, rule = self.apply_cgroup_isolation(
            caller_spiffe_id=caller_spiffe,
            target_node=target_node,
            target_cgroup=target_cgroup,
            token=token,
            challenge=chal,
            now_ns=now_ns,
        )
        assert ok, f"Failed to apply isolation: {msg}"
        assert rule is not None

        # 4. Evaluate during isolation:
        # a) New TCP connect -> DENIED
        iso_new_conn = self.evaluate_connection_attempt(
            target_node, target_cgroup, TransportProtocol.TCP, workload_sink, ConnectionState.NEW_CONNECT, now_ns
        )
        new_connect_denied = (not iso_new_conn.allowed) and (iso_new_conn.status == "DENIED_NEW_CONNECT")

        # b) Established TCP flow -> ALLOWED
        iso_est_conn = self.evaluate_connection_attempt(
            target_node, target_cgroup, TransportProtocol.TCP, workload_sink, ConnectionState.ESTABLISHED_FLOW, now_ns
        )
        established_flow_maintained = iso_est_conn.allowed and self.is_flow_active(flow_id)

        # c) UDP flow -> ALLOWED (UDP limitation visible)
        iso_udp = self.evaluate_connection_attempt(
            target_node, target_cgroup, TransportProtocol.UDP, workload_sink, ConnectionState.UDP_DATAGRAM, now_ns
        )
        udp_limitation_visible = iso_udp.allowed and (iso_udp.status == "ALLOWED_UDP_DATAGRAM")

        # d) Management and Mesh remain reachable
        mgmt_conn = self.evaluate_connection_attempt(
            target_node, mgmt_cgroup, TransportProtocol.TCP, mgmt_sink, ConnectionState.NEW_CONNECT, now_ns
        )
        mesh_conn = self.evaluate_connection_attempt(
            target_node, mesh_cgroup, TransportProtocol.TCP, mesh_sink, ConnectionState.NEW_CONNECT, now_ns
        )
        control_plane_protected = mgmt_conn.allowed and mesh_conn.allowed

        # e) 9 Bystanders remain unaffected
        bystanders_active = True
        for bid in bystander_nodes:
            b_cgroup = f"target://{bid}/cgroup/disposable_worker_01"
            b_sink = self.node_sinks[bid]["workload_sink"]
            b_res = self.evaluate_connection_attempt(
                bid, b_cgroup, TransportProtocol.TCP, b_sink, ConnectionState.NEW_CONNECT, now_ns
            )
            if not b_res.allowed:
                bystanders_active = False
                break

        # 5. Exact release and retry
        rel_ok, rel_msg = self.release_cgroup_isolation(
            caller_spiffe_id=caller_spiffe,
            target_node=target_node,
            target_cgroup=target_cgroup,
            undo_token_id=rule.undo_token_id,
        )
        assert rel_ok, f"Failed to release isolation: {rel_msg}"

        # Retried new connect must now SUCCEED
        post_conn = self.evaluate_connection_attempt(
            target_node, target_cgroup, TransportProtocol.TCP, workload_sink, ConnectionState.NEW_CONNECT, now_ns
        )
        retry_success = post_conn.allowed and (post_conn.status == "ALLOWED_UNRESTRICTED")

        overall_pass = (
            new_connect_denied
            and established_flow_maintained
            and udp_limitation_visible
            and control_plane_protected
            and bystanders_active
            and retry_success
        )

        return {
            "overall_pass": overall_pass,
            "target_node": target_node,
            "bystander_count": len(bystander_nodes),
            "new_connect_denied": new_connect_denied,
            "established_flow_maintained": established_flow_maintained,
            "udp_limitation_visible": udp_limitation_visible,
            "control_plane_protected": control_plane_protected,
            "bystanders_active": bystanders_active,
            "retry_success": retry_success,
            "isolation_technology_label": "CGROUP_SCOPED_NEW_CONNECT_FILTER (NOT ALL-PACKET XDP)",
        }

    def sweep_all_ten_nodes(self) -> Dict[str, Any]:
        """Runs the isolation and release lifecycle across all 10 nodes sequentially."""
        results: Dict[str, Any] = {}
        for nid in self.SUPPORTED_NODES:
            res = self.run_single_node_isolation_lifecycle(nid)
            results[nid] = res
        all_passed = all(r["overall_pass"] for r in results.values())
        return {
            "all_passed": all_passed,
            "nodes_tested": len(results),
            "per_node_results": results,
        }

    def run_negative_refusal_matrix(self) -> Dict[str, bool]:
        """
        Validates negative safety bounds:
        1. Protected cgroup refusal: cannot isolate management or mesh service.
        2. Cross-node veto: node-01 caller cannot isolate target on node-06.
        3. Wrong undo token: mismatched undo token cannot release isolation.
        """
        now_ns = 1_700_000_000_000_000_000
        results: Dict[str, bool] = {}

        # 1. Protected cgroup
        mgmt_cg = "cgroup:/sys/fs/cgroup/system.slice/management.service"
        chal_m = self.pep_admission.issue_challenge("node-02", mgmt_cg, now_ns=now_ns)
        prop_m = AuthorityProposal(
            proposal_id="prop-m",
            proposer_node="node-02",
            target_node="node-02",
            target_entity_id=mgmt_cg,
            action="BLOCK",
            scope="cgroup",
            nonce="nonce-m",
            cert_verdict="ADMIT",
            cert_digest="sha",
            created_at_ns=now_ns,
        )
        tok_m = self.auth.authorize_proposal(prop_m, now_ns=now_ns)
        ok_m, msg_m, _ = self.apply_cgroup_isolation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-02/pep",
            target_node="node-02",
            target_cgroup=mgmt_cg,
            token=tok_m,
            challenge=chal_m,
            now_ns=now_ns,
        )
        results["protected_cgroup_refused"] = not ok_m and "REFUSED_PROTECTED_CGROUP" in msg_m

        # 2. Cross-node mismatch
        target_cg = "target://node-06/cgroup/disposable_worker_01"
        chal_c = self.pep_admission.issue_challenge("node-06", target_cg, now_ns=now_ns)
        prop_c = AuthorityProposal(
            proposal_id="prop-c",
            proposer_node="node-06",
            target_node="node-06",
            target_entity_id=target_cg,
            action="BLOCK",
            scope="cgroup",
            nonce="nonce-c",
            cert_verdict="ADMIT",
            cert_digest="sha",
            created_at_ns=now_ns,
        )
        tok_c = self.auth.authorize_proposal(prop_c, now_ns=now_ns)
        ok_c, msg_c, _ = self.apply_cgroup_isolation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-01/pep",  # Node 1 caller targeting Node 6!
            target_node="node-06",
            target_cgroup=target_cg,
            token=tok_c,
            challenge=chal_c,
            now_ns=now_ns,
        )
        results["cross_node_refused"] = not ok_c and "REFUSED_CROSS_NODE" in msg_c

        # 3. Wrong undo token
        chal_valid = self.pep_admission.issue_challenge("node-06", target_cg, now_ns=now_ns + 10_000)
        prop_valid = AuthorityProposal(
            proposal_id="prop-valid-d21",
            proposer_node="node-06",
            target_node="node-06",
            target_entity_id=target_cg,
            action="BLOCK",
            scope="cgroup",
            nonce="nonce-valid-d21",
            cert_verdict="ADMIT",
            cert_digest="sha",
            created_at_ns=now_ns + 10_000,
        )
        tok_valid = self.auth.authorize_proposal(prop_valid, now_ns=now_ns + 10_000)
        ok_valid, msg_valid, rule_valid = self.apply_cgroup_isolation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-06/pep",
            target_node="node-06",
            target_cgroup=target_cg,
            token=tok_valid,
            challenge=chal_valid,
            now_ns=now_ns + 10_000,
        )
        assert ok_valid and rule_valid is not None, f"Failed to apply valid isolation: {msg_valid}"

        ok_bad_undo, msg_bad_undo = self.release_cgroup_isolation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-06/pep",
            target_node="node-06",
            target_cgroup=target_cg,
            undo_token_id="forged-undo-token-xyz",
        )
        results["wrong_undo_refused"] = not ok_bad_undo and "REFUSED_WRONG_UNDO_TOKEN" in msg_bad_undo

        # Clean release
        self.release_cgroup_isolation(
            caller_spiffe_id="spiffe://kargus.mesh/node/node-06/pep",
            target_node="node-06",
            target_cgroup=target_cg,
            undo_token_id=rule_valid.undo_token_id,
        )

        return results
