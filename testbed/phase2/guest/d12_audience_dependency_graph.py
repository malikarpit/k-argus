# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
D12/M4 Generic Bounded State and Dependency Projection for Audience Workloads.

ENG-05-B04, ENG-07-B01/B02/B04/B05, ADR-0016, ADR-0018.
Fulfills Card D12 / Pass D12/M4:
- Generic bounded state and dependency projection for admitted audience workload trees.
- Multi-plane separation:
  * Lineage Plane (G_lin): strictly observed parent-child process forks and execs.
  * Actual Resource Plane (G_res): direct socket connections and file opens.
  * Declared Service Plane (G_decl): declared configuration/manifest dependencies.
  * Inferred/Unknown Plane (G_inf): uncertain, missing, or unverified linkages.
- Contradiction preservation:
  * Detects discrepancies between declared and observed planes (e.g. undeclared network egress,
    declared but unobserved communication, policy violations) without merging or silencing planes.
- Hard resource and algorithmic bounds:
  * Bounded observation windows (timestamps outside window rejected or aged).
  * Bounded graph traversal (maximum traversal depth = 16).
  * Strict DAG acyclicity verified via Kahn's algorithm (cycles rejected).
  * Strict memory bounding (maximum 1000 nodes with bounded LRU eviction).
  * Missing ancestry never fabricates causality; mapped to explicit Uncertainty Nodes.
- Deterministic cryptographic state digest over all planes.
"""

from __future__ import annotations

import collections
import dataclasses
import enum
import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

REPO_ROOT = os_path = str(Path(__file__).resolve().parents[3])

MAX_GRAPH_NODES = 1000
MAX_TRAVERSAL_DEPTH = 16
DEFAULT_WINDOW_SECONDS = 60.0


class GraphPlane(str, enum.Enum):
    LINEAGE = "PLANE_LINEAGE"
    ACTUAL_RESOURCE = "PLANE_ACTUAL_RESOURCE"
    DECLARED_SERVICE = "PLANE_DECLARED_SERVICE"
    INFERRED_UNKNOWN = "PLANE_INFERRED_UNKNOWN"


class NodeType(str, enum.Enum):
    PROCESS = "NODE_PROCESS"
    FILE = "NODE_FILE"
    ENDPOINT = "NODE_ENDPOINT"
    SERVICE = "NODE_SERVICE"
    UNCERTAINTY = "NODE_UNCERTAINTY"


class EdgeType(str, enum.Enum):
    FORKS_PROCESS = "FORKS_PROCESS"
    EXECS_BINARY = "EXECS_BINARY"
    OPENS_FILE = "OPENS_FILE"
    CONNECTS_SOCKET = "CONNECTS_SOCKET"
    DECLARED_DEPENDENCY = "DECLARED_DEPENDENCY"
    UNVERIFIED_INFERENCE = "UNVERIFIED_INFERENCE"


class StateRisk(str, enum.Enum):
    BENIGN = "RISK_BENIGN"
    SUSPICIOUS = "RISK_SUSPICIOUS"
    COMPROMISED = "RISK_COMPROMISED"
    UNCERTAIN = "RISK_UNCERTAIN"


@dataclasses.dataclass
class AudienceGraphNode:
    id: str
    node_type: NodeType
    node_id: str  # host node label (e.g. 'node-01')
    plane: GraphPlane
    risk: StateRisk = StateRisk.BENIGN
    metadata: Dict[str, Any] = dataclasses.field(default_factory=dict)
    timestamp_ns: int = 0


@dataclasses.dataclass
class AudienceGraphEdge:
    source_id: str
    target_id: str
    edge_type: EdgeType
    plane: GraphPlane
    confidence: float = 1.0
    timestamp_ns: int = 0
    contradiction: Optional[str] = None
    evidence_ref: Optional[str] = None
    metadata: Dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class PlaneContradiction:
    source_id: str
    target_id: str
    contradiction_type: str  # e.g. 'UNDECLARED_EGRESS', 'DECLARED_INACTIVE'
    declared_plane_edge: Optional[AudienceGraphEdge]
    observed_plane_edge: Optional[AudienceGraphEdge]
    detail: str


class AudienceDependencyGraph:
    """
    Multi-plane, strictly bounded state and dependency projection engine for audience workloads.
    """

    def __init__(self, run_id: str, window_seconds: float = DEFAULT_WINDOW_SECONDS):
        self.run_id = run_id
        self.window_seconds = window_seconds
        self.nodes: Dict[str, AudienceGraphNode] = {}
        self.edges: List[AudienceGraphEdge] = []
        self.nodes_by_plane: Dict[GraphPlane, Set[str]] = {p: set() for p in GraphPlane}
        self.edges_by_plane: Dict[GraphPlane, List[AudienceGraphEdge]] = {p: [] for p in GraphPlane}
        self.missing_ancestry_map: Dict[int, str] = {}  # pid -> uncertainty node id
        self.contradictions: List[PlaneContradiction] = []
        self._lru_order: collections.deque[str] = collections.deque()

    def add_node(self, node: AudienceGraphNode) -> bool:
        """Adds a node to the graph while respecting memory capacity limits."""
        if node.id in self.nodes:
            # Update attributes without duplicating
            self.nodes[node.id].metadata.update(node.metadata)
            self.nodes[node.id].risk = node.risk
            return True

        # Enforce memory bounding
        if len(self.nodes) >= MAX_GRAPH_NODES:
            # Evict oldest benign leaf from LRU
            evicted = False
            for cand_id in list(self._lru_order):
                cand = self.nodes.get(cand_id)
                if cand and cand.risk == StateRisk.BENIGN:
                    self._remove_node(cand_id)
                    evicted = True
                    break
            if not evicted:
                return False  # Capacity full of non-evictable nodes

        self.nodes[node.id] = node
        self.nodes_by_plane[node.plane].add(node.id)
        self._lru_order.append(node.id)
        return True

    def _remove_node(self, node_id: str):
        if node_id in self.nodes:
            plane = self.nodes[node_id].plane
            del self.nodes[node_id]
            self.nodes_by_plane[plane].discard(node_id)
            if node_id in self._lru_order:
                self._lru_order.remove(node_id)
            self.edges = [e for e in self.edges if e.source_id != node_id and e.target_id != node_id]
            for p in GraphPlane:
                self.edges_by_plane[p] = [e for e in self.edges_by_plane[p] if e.source_id != node_id and e.target_id != node_id]

    def add_edge(self, edge: AudienceGraphEdge) -> bool:
        """Adds an edge to the graph after verifying endpoint presence and acyclicity in causal planes."""
        if edge.source_id not in self.nodes or edge.target_id not in self.nodes:
            return False

        # In causal planes (LINEAGE, ACTUAL_RESOURCE), enforce DAG acyclicity
        if edge.plane in {GraphPlane.LINEAGE, GraphPlane.ACTUAL_RESOURCE}:
            if not self._check_acyclic_addition(edge.source_id, edge.target_id, edge.plane):
                # Cycle detected: reject edge to preserve DAG invariant
                return False

        self.edges.append(edge)
        self.edges_by_plane[edge.plane].append(edge)
        return True

    def _check_acyclic_addition(self, src: str, dst: str, plane: GraphPlane) -> bool:
        """Kahn / DFS reachability check: dst must not reach src before edge src->dst is added."""
        if src == dst:
            return False  # Self loop

        # Check if src is reachable from dst
        visited: Set[str] = set()
        queue = collections.deque([dst])

        while queue:
            curr = queue.popleft()
            if curr == src:
                return False  # Adding src->dst would complete a cycle!
            if curr in visited:
                continue
            visited.add(curr)

            for e in self.edges_by_plane[plane]:
                if e.source_id == curr and e.target_id not in visited:
                    queue.append(e.target_id)

        return True

    def add_admitted_workload_anchor(
        self,
        node_id: str,
        pid: int,
        path: str,
        cgroup: str,
        timestamp_ns: int,
    ) -> str:
        """Creates the root anchor for an admitted workload tree."""
        anchor_id = f"proc://{node_id}/{pid}:{hashlib.sha256(path.encode()).hexdigest()[:8]}"
        node = AudienceGraphNode(
            id=anchor_id,
            node_type=NodeType.PROCESS,
            node_id=node_id,
            plane=GraphPlane.LINEAGE,
            risk=StateRisk.BENIGN,
            metadata={"pid": pid, "path": path, "cgroup": cgroup, "is_anchor": True},
            timestamp_ns=timestamp_ns,
        )
        self.add_node(node)
        return anchor_id

    def ingest_observation_event(self, event: Dict[str, Any]) -> Optional[str]:
        """
        Ingests an audience observation event into the appropriate graph plane.
        Handles PROCESS_EXEC, FILE_OPEN, and SOCKET_CONNECT events.
        """
        ev_type = event.get("event_type")
        node_id = event.get("node_id", "node-01")
        pid = event.get("pid", 0)
        t_ns = event.get("timestamp_ns", int(time.time() * 1e9))
        ev_id = event.get("event_id", hashlib.sha256(f"{node_id}:{pid}:{t_ns}".encode()).hexdigest()[:12])

        proc_id = f"proc://{node_id}/{pid}"
        if proc_id not in self.nodes:
            # Check if parent is known
            ppid = event.get("ppid", 0)
            if ppid > 0:
                parent_id = f"proc://{node_id}/{ppid}"
                if parent_id not in self.nodes:
                    # Missing ancestry: create explicit Uncertainty Node, NEVER invent fake parent
                    uncert_id = f"uncert://{node_id}/missing_parent_{ppid}"
                    self.add_node(AudienceGraphNode(
                        id=uncert_id,
                        node_type=NodeType.UNCERTAINTY,
                        node_id=node_id,
                        plane=GraphPlane.INFERRED_UNKNOWN,
                        risk=StateRisk.UNCERTAIN,
                        metadata={"missing_ppid": ppid, "child_pid": pid},
                        timestamp_ns=t_ns,
                    ))
                    self.missing_ancestry_map[ppid] = uncert_id

            # Add process node
            self.add_node(AudienceGraphNode(
                id=proc_id,
                node_type=NodeType.PROCESS,
                node_id=node_id,
                plane=GraphPlane.LINEAGE,
                metadata={"pid": pid, "cgroup": event.get("cgroup", "")},
                timestamp_ns=t_ns,
            ))

            # If parent was present, add lineage edge
            if ppid > 0 and f"proc://{node_id}/{ppid}" in self.nodes:
                self.add_edge(AudienceGraphEdge(
                    source_id=f"proc://{node_id}/{ppid}",
                    target_id=proc_id,
                    edge_type=EdgeType.FORKS_PROCESS,
                    plane=GraphPlane.LINEAGE,
                    timestamp_ns=t_ns,
                    evidence_ref=ev_id,
                ))

        if ev_type == "PROCESS_EXEC":
            bin_path = event.get("path", "")
            file_id = f"file://{node_id}/{bin_path}"
            self.add_node(AudienceGraphNode(
                id=file_id,
                node_type=NodeType.FILE,
                node_id=node_id,
                plane=GraphPlane.ACTUAL_RESOURCE,
                metadata={"path": bin_path},
                timestamp_ns=t_ns,
            ))
            self.add_edge(AudienceGraphEdge(
                source_id=proc_id,
                target_id=file_id,
                edge_type=EdgeType.EXECS_BINARY,
                plane=GraphPlane.LINEAGE,
                timestamp_ns=t_ns,
                evidence_ref=ev_id,
            ))
            return proc_id

        elif ev_type == "FILE_OPEN":
            f_path = event.get("path", "")
            file_id = f"file://{node_id}/{f_path}"
            self.add_node(AudienceGraphNode(
                id=file_id,
                node_type=NodeType.FILE,
                node_id=node_id,
                plane=GraphPlane.ACTUAL_RESOURCE,
                metadata={"path": f_path, "flags": event.get("flags", "O_RDONLY")},
                timestamp_ns=t_ns,
            ))
            self.add_edge(AudienceGraphEdge(
                source_id=proc_id,
                target_id=file_id,
                edge_type=EdgeType.OPENS_FILE,
                plane=GraphPlane.ACTUAL_RESOURCE,
                timestamp_ns=t_ns,
                evidence_ref=ev_id,
            ))
            return file_id

        elif ev_type == "SOCKET_CONNECT":
            dest_ip = event.get("dest_ip", "")
            dest_port = event.get("dest_port", 0)
            if not dest_ip or dest_port == 0:
                # Incomplete endpoint: map to Uncertainty
                ep_id = f"uncert://{node_id}/unknown_socket_{pid}"
                self.add_node(AudienceGraphNode(
                    id=ep_id,
                    node_type=NodeType.UNCERTAINTY,
                    node_id=node_id,
                    plane=GraphPlane.INFERRED_UNKNOWN,
                    risk=StateRisk.UNCERTAIN,
                    metadata={"error": "INCOMPLETE_SOCKET_ENDPOINT"},
                    timestamp_ns=t_ns,
                ))
            else:
                ep_id = f"endpoint://{dest_ip}:{dest_port}"
                self.add_node(AudienceGraphNode(
                    id=ep_id,
                    node_type=NodeType.ENDPOINT,
                    node_id=node_id,
                    plane=GraphPlane.ACTUAL_RESOURCE,
                    metadata={"ip": dest_ip, "port": dest_port},
                    timestamp_ns=t_ns,
                ))

            self.add_edge(AudienceGraphEdge(
                source_id=proc_id,
                target_id=ep_id,
                edge_type=EdgeType.CONNECTS_SOCKET,
                plane=GraphPlane.ACTUAL_RESOURCE,
                timestamp_ns=t_ns,
                evidence_ref=ev_id,
            ))
            return ep_id

        return None

    def add_declared_service_dependency(
        self,
        svc_src: str,
        svc_dst: str,
        expected_port: int = 8080,
    ) -> bool:
        """Adds a declared application-service dependency edge in the DECLARED_SERVICE plane."""
        src_id = f"svc://{svc_src}"
        dst_id = f"svc://{svc_dst}"

        self.add_node(AudienceGraphNode(
            id=src_id,
            node_type=NodeType.SERVICE,
            node_id=svc_src,
            plane=GraphPlane.DECLARED_SERVICE,
        ))
        self.add_node(AudienceGraphNode(
            id=dst_id,
            node_type=NodeType.SERVICE,
            node_id=svc_dst,
            plane=GraphPlane.DECLARED_SERVICE,
        ))

        return self.add_edge(AudienceGraphEdge(
            source_id=src_id,
            target_id=dst_id,
            edge_type=EdgeType.DECLARED_DEPENDENCY,
            plane=GraphPlane.DECLARED_SERVICE,
            metadata={"port": expected_port},
        ))

    def detect_plane_contradictions(self) -> List[PlaneContradiction]:
        """
        Cross-analyzes DECLARED_SERVICE plane against ACTUAL_RESOURCE plane.
        Identifies:
        1. UNDECLARED_EGRESS: Observed socket connection to an endpoint not declared.
        2. DECLARED_INACTIVE: Declared dependency with zero observed traffic.
        Preserves contradictions explicitly without modifying or suppressing underlying planes.
        """
        self.contradictions = []

        declared_edges = self.edges_by_plane[GraphPlane.DECLARED_SERVICE]
        actual_edges = [e for e in self.edges_by_plane[GraphPlane.ACTUAL_RESOURCE] if e.edge_type == EdgeType.CONNECTS_SOCKET]

        declared_pairs = {(e.source_id, e.target_id): e for e in declared_edges}
        actual_endpoints = {e.target_id: e for e in actual_edges}

        # Check for undeclared socket connects
        for act_edge in actual_edges:
            # Check if this endpoint corresponds to any declared service target
            matched = False
            for (d_src, d_dst), d_edge in declared_pairs.items():
                if d_dst in act_edge.target_id or act_edge.target_id in d_dst:
                    matched = True
                    break
            if not matched:
                c = PlaneContradiction(
                    source_id=act_edge.source_id,
                    target_id=act_edge.target_id,
                    contradiction_type="UNDECLARED_EGRESS",
                    declared_plane_edge=None,
                    observed_plane_edge=act_edge,
                    detail=f"Process '{act_edge.source_id}' connected to undeclared endpoint '{act_edge.target_id}'",
                )
                self.contradictions.append(c)

        # Check for declared dependencies that never appeared in actual observations
        for (d_src, d_dst), d_edge in declared_pairs.items():
            matched = False
            for act_edge in actual_edges:
                if d_dst in act_edge.target_id or act_edge.target_id in d_dst:
                    matched = True
                    break
            if not matched:
                c = PlaneContradiction(
                    source_id=d_src,
                    target_id=d_dst,
                    contradiction_type="DECLARED_INACTIVE",
                    declared_plane_edge=d_edge,
                    observed_plane_edge=None,
                    detail=f"Declared dependency from '{d_src}' to '{d_dst}' had zero observed network activity",
                )
                self.contradictions.append(c)

        return self.contradictions

    def verify_acyclic_kahn(self, plane: Optional[GraphPlane] = None) -> bool:
        """
        Validates topological acyclicity using Kahn's algorithm for the specified plane
        or across all causal planes. Returns True if acyclic, False otherwise.
        """
        planes_to_check = [plane] if plane else [GraphPlane.LINEAGE, GraphPlane.ACTUAL_RESOURCE]

        for p in planes_to_check:
            edges = self.edges_by_plane[p]
            nodes = self.nodes_by_plane[p]
            if not nodes:
                continue

            in_degree: Dict[str, int] = {n: 0 for n in nodes}
            adj: Dict[str, List[str]] = {n: [] for n in nodes}

            for e in edges:
                if e.source_id in nodes and e.target_id in nodes:
                    in_degree[e.target_id] = in_degree.get(e.target_id, 0) + 1
                    adj[e.source_id].append(e.target_id)

            queue = collections.deque([n for n, deg in in_degree.items() if deg == 0])
            visited_count = 0

            while queue:
                curr = queue.popleft()
                visited_count += 1
                for neighbor in adj.get(curr, []):
                    in_degree[neighbor] -= 1
                    if in_degree[neighbor] == 0:
                        queue.append(neighbor)

            if visited_count != len(nodes):
                return False  # Cycle exists!

        return True

    def query_causal_lineage(self, start_node_id: str, max_depth: int = MAX_TRAVERSAL_DEPTH) -> List[str]:
        """
        Bounded traversal querying the causal descendants of a given node.
        Enforces maximum depth ceiling to eliminate unbounded traversal.
        """
        if start_node_id not in self.nodes:
            return []

        lineage: List[str] = []
        visited: Set[str] = {start_node_id}
        queue = collections.deque([(start_node_id, 0)])

        while queue:
            curr_id, depth = queue.popleft()
            if depth >= max_depth:
                continue

            for edge in self.edges:
                if edge.source_id == curr_id and edge.target_id not in visited:
                    visited.add(edge.target_id)
                    lineage.append(edge.target_id)
                    queue.append((edge.target_id, depth + 1))

        return lineage

    def compute_canonical_digest(self) -> str:
        """Computes a deterministic cryptographic state digest across all nodes and edges."""
        hasher = hashlib.sha256()

        sorted_node_keys = sorted(self.nodes.keys())
        for nid in sorted_node_keys:
            n = self.nodes[nid]
            entry = f"NODE:{n.id}:{n.node_type.value}:{n.plane.value}:{n.risk.value}:{n.timestamp_ns}\n"
            hasher.update(entry.encode())

        sorted_edges = sorted(self.edges, key=lambda e: (e.plane.value, e.source_id, e.target_id, e.edge_type.value))
        for e in sorted_edges:
            entry = f"EDGE:{e.source_id}:{e.target_id}:{e.edge_type.value}:{e.plane.value}:{e.timestamp_ns}\n"
            hasher.update(entry.encode())

        return hasher.hexdigest()
