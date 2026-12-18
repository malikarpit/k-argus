# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Incident Graph & Minimum Dependency Model for Pass D12/M1.

Implements generic bounded state and dependency projection:
1. Typed graph modalities separating process lineage (G_lin), service dependencies (G_svc),
   and file resource accesses (G_file) from declared application models.
2. Direct socket service dependence from explicit network observations, NEVER inferred from PPID.
3. Process-to-file resource dependence with strict process anchor validation.
4. Acyclic topological verification (Kahn's algorithm) rejecting cycle-producing edges while
   preserving graph state and canonical cryptographic digests.
5. Explicit uncertainty modeling for zero/incomplete socket endpoints without fabricating
   invented destination nodes.
6. Out-of-order ancestry buffering and deterministic provenance-preserving resolution.
7. Bounded graph capacity and memory safety guarantees.
"""

from __future__ import annotations

import collections
import dataclasses
import enum
import hashlib
import json
from typing import Any, Dict, List, Optional, Set, Tuple


class EdgeType(str, enum.Enum):
    """Typed classification of graph edges across architectural views (ADR-0014)."""
    LINEAGE = "Lineage"                         # OS parent-child process spawning (fork/clone/exec, G_lin)
    TRANSITION = "Transition"                   # Same-process temporal state transition
    EVIDENCE_DERIVATION = "EvidenceDerivation"   # Evidence derived from upstream observation
    SERVICE_DEPENDENCE = "ServiceDependence"     # Observed socket/network dependence (G_svc, NEVER from PPID)
    FILE_RESOURCE = "FileResource"               # Observed file open/access (G_file)
    DECLARED_DEPENDENCY = "DeclaredDependency"   # Declared application-level service dependency
    INFLUENCE = "Influence"                     # Corroboration, contradiction, fault propagation
    ASSURANCE = "Assurance"                     # Cryptographic signing and DSSE verification


class NodeType(str, enum.Enum):
    """Entity node classification in causal dependency graph."""
    PROCESS = "PROCESS"
    ENDPOINT = "ENDPOINT"
    FILE = "FILE"
    SERVICE = "SERVICE"
    UNKNOWN = "UNKNOWN"


class StateRisk(str, enum.Enum):
    """Assessed risk state for a graph node."""
    CLEAN = "Clean"
    SUSPICIOUS = "Suspicious"
    COMPROMISED = "Compromised"
    UNASSESSED = "Unassessed"


@dataclasses.dataclass(frozen=True)
class ProcessAnchor:
    """Canonical process identity anchor (5-tuple ADR-0017)."""
    host_boot_uuid: str
    cgroup_uuid: str
    host_pid: int
    birth_nsec: int
    uid: int = 0
    mnt_ns_id: int = 0

    def entity_id(self) -> str:
        """Deterministic entity identifier for graph node indexing."""
        return f"proc:{self.host_boot_uuid}:{self.host_pid}:{self.birth_nsec}"

    def validate(self) -> bool:
        """Enforces non-empty, non-zero canonical process identity fields."""
        if not self.host_boot_uuid or self.host_boot_uuid == "00000000-0000-0000-0000-000000000000":
            return False
        if not self.cgroup_uuid:
            return False
        if self.host_pid <= 0 or self.birth_nsec <= 0:
            return False
        return True


@dataclasses.dataclass
class GraphNode:
    """Node within the causal dependency or behavioral transition graph."""
    node_id: str
    node_type: NodeType
    label: str
    risk_state: StateRisk = StateRisk.CLEAN
    process_anchor: Optional[ProcessAnchor] = None
    traversal_uncertainty: bool = False
    is_critical_service: bool = False
    properties: Dict[str, Any] = dataclasses.field(default_factory=dict)
    birth_ns: int = 0
    exit_ns: int = 0


@dataclasses.dataclass(frozen=True)
class GraphEdge:
    """Directed edge representing causal, resource, or service dependency."""
    source: str
    target: str
    edge_type: EdgeType
    weight: float = 1.0
    evidence_id: Optional[str] = None
    timestamp_ns: int = 0
    properties: Dict[str, Any] = dataclasses.field(default_factory=dict)


class IncidentGraph:
    """
    Causal Incident and Dependency Graph Engine.
    Enforces bounded capacity, DAG acyclicity, explicit uncertainty,
    and separation of lineage from service dependencies.
    """

    MAX_NODE_CAPACITY: int = 10000
    MAX_EDGE_CAPACITY: int = 20000
    MAX_ADJACENCY_PER_NODE: int = 1000

    def __init__(self) -> None:
        self._nodes: Dict[str, GraphNode] = {}
        self._edges: List[GraphEdge] = []
        self._adj: Dict[str, List[str]] = collections.defaultdict(list)
        self._rev_adj: Dict[str, List[str]] = collections.defaultdict(list)
        self._edge_index: Set[Tuple[str, str, EdgeType]] = set()

        # Process ancestry mapping: (host_boot_uuid, host_pid) -> active node_id
        self._pid_to_active_node: Dict[Tuple[str, int], str] = {}

        # Out-of-order pending ancestry buffer:
        # (host_boot_uuid, parent_pid) -> List of (child_node_id, birth_ns, evidence_id)
        self._pending_children: Dict[Tuple[str, int], List[Tuple[str, int, Optional[str]]]] = collections.defaultdict(list)

    @property
    def node_count(self) -> int:
        return len(self._nodes)

    @property
    def edge_count(self) -> int:
        return len(self._edges)

    @property
    def nodes(self) -> Dict[str, GraphNode]:
        return dict(self._nodes)

    @property
    def edges(self) -> List[GraphEdge]:
        return list(self._edges)

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def get_node(self, node_id: str) -> Optional[GraphNode]:
        return self._nodes.get(node_id)

    def add_node(self, node: GraphNode) -> bool:
        """Adds a graph node if capacity allows; idempotent if identical."""
        if node.node_id in self._nodes:
            return True
        if len(self._nodes) >= self.MAX_NODE_CAPACITY:
            return False
        self._nodes[node.node_id] = node
        return True

    def _is_reachable(self, start: str, target: str) -> bool:
        """Returns True if target is reachable from start in the directed graph."""
        if start == target:
            return True
        visited: Set[str] = set()
        queue: collections.deque[str] = collections.deque([start])
        while queue:
            curr = queue.popleft()
            if curr == target:
                return True
            if curr not in visited:
                visited.add(curr)
                for neighbor in self._adj.get(curr, []):
                    if neighbor not in visited:
                        queue.append(neighbor)
        return False

    def add_edge(
        self,
        source: str,
        target: str,
        edge_type: EdgeType,
        weight: float = 1.0,
        evidence_id: Optional[str] = None,
        timestamp_ns: int = 0,
        properties: Optional[Dict[str, Any]] = None,
    ) -> bool:
        """
        Adds a directed edge (source -> target).
        Refuses cycle-creating edges, preserving graph state and acyclicity.
        """
        if len(self._edges) >= self.MAX_EDGE_CAPACITY:
            return False
        if source not in self._nodes or target not in self._nodes:
            return False
        if len(self._adj[source]) >= self.MAX_ADJACENCY_PER_NODE:
            return False

        # Idempotency check
        edge_key = (source, target, edge_type)
        if edge_key in self._edge_index:
            return True

        # Acyclicity check: adding source -> target creates cycle if source is reachable from target
        if self._is_reachable(target, source):
            # Refused: cycle detected! Preserves existing graph state.
            return False

        edge = GraphEdge(
            source=source,
            target=target,
            edge_type=edge_type,
            weight=weight,
            evidence_id=evidence_id,
            timestamp_ns=timestamp_ns,
            properties=properties or {},
        )
        self._edges.append(edge)
        self._adj[source].append(target)
        self._rev_adj[target].append(source)
        self._edge_index.add(edge_key)
        return True

    def record_process_exec(
        self,
        anchor: ProcessAnchor,
        binary_path: str,
        parent_pid: int,
        event_time_ns: int,
        evidence_id: Optional[str] = None,
        is_critical: bool = False,
    ) -> Tuple[bool, str]:
        """
        Records a process execution / fork event.
        Maintains parent-child lineage (G_lin) and handles out-of-order ancestry.
        """
        if not anchor.validate():
            return False, ""

        node_id = anchor.entity_id()
        node = GraphNode(
            node_id=node_id,
            node_type=NodeType.PROCESS,
            label=f"{binary_path}:{anchor.host_pid}",
            process_anchor=anchor,
            is_critical_service=is_critical,
            properties={"binary_path": binary_path, "parent_pid": parent_pid},
            birth_ns=anchor.birth_nsec,
        )

        parent_key = (anchor.host_boot_uuid, parent_pid)
        parent_node_id = self._pid_to_active_node.get(parent_key)

        if parent_node_id and parent_node_id in self._nodes:
            # Parent is already known and active
            node.traversal_uncertainty = False
            if not self.add_node(node):
                return False, ""
            self.add_edge(
                source=parent_node_id,
                target=node_id,
                edge_type=EdgeType.LINEAGE,
                evidence_id=evidence_id,
                timestamp_ns=event_time_ns,
            )
        else:
            # Parent not yet observed or root process (pid=1)
            # If parent_pid > 1, record explicit traversal uncertainty
            node.traversal_uncertainty = (parent_pid > 1)
            if not self.add_node(node):
                return False, ""
            if parent_pid > 1:
                self._pending_children[parent_key].append((node_id, event_time_ns, evidence_id))

        # Register this process as the active node for its (boot_uuid, host_pid)
        self._pid_to_active_node[(anchor.host_boot_uuid, anchor.host_pid)] = node_id

        # Resolve any pending children that arrived before this parent
        my_key = (anchor.host_boot_uuid, anchor.host_pid)
        if my_key in self._pending_children:
            for child_id, child_time, child_evid in self._pending_children[my_key]:
                if child_id in self._nodes:
                    self.add_edge(
                        source=node_id,
                        target=child_id,
                        edge_type=EdgeType.LINEAGE,
                        evidence_id=child_evid,
                        timestamp_ns=child_time,
                    )
                    # Ancestry resolved: clear traversal uncertainty
                    self._nodes[child_id].traversal_uncertainty = False
            del self._pending_children[my_key]

        return True, node_id

    def record_socket_connect(
        self,
        anchor: ProcessAnchor,
        remote_ip: str,
        remote_port: int,
        event_time_ns: int,
        evidence_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Records an observed client socket connection to a remote endpoint.
        Creates typed ServiceDependence edge. NEVER infers dependence from PPID.
        If endpoint is zero or incomplete, records explicit uncertainty without fabricating nodes.
        """
        if not anchor.validate():
            return False, None

        proc_id = anchor.entity_id()
        if proc_id not in self._nodes:
            # Unanchored or unregistered process: fail closed
            return False, None

        # Check for zero, empty, or incomplete socket endpoint
        is_unknown_ip = not remote_ip or remote_ip in {"0.0.0.0", "::", "0"}
        is_unknown_port = remote_port <= 0 or remote_port > 65535

        if is_unknown_ip or is_unknown_port:
            # Unknown endpoint: do NOT fabricate node! Record explicit uncertainty.
            proc_node = self._nodes[proc_id]
            proc_node.traversal_uncertainty = True
            proc_node.properties.setdefault("unresolved_socket_events", []).append({
                "remote_ip": remote_ip,
                "remote_port": remote_port,
                "event_time_ns": event_time_ns,
                "evidence_id": evidence_id,
                "uncertainty_status": "UNKNOWN_ENDPOINT",
            })
            return True, "UNKNOWN"

        # Valid concrete endpoint: materialize endpoint node
        endpoint_id = f"endpoint:{remote_ip}:{remote_port}"
        if endpoint_id not in self._nodes:
            endpoint_node = GraphNode(
                node_id=endpoint_id,
                node_type=NodeType.ENDPOINT,
                label=f"{remote_ip}:{remote_port}",
                properties={"ip": remote_ip, "port": remote_port},
            )
            if not self.add_node(endpoint_node):
                return False, None

        # Add ServiceDependence edge: client process -> service endpoint
        success = self.add_edge(
            source=proc_id,
            target=endpoint_id,
            edge_type=EdgeType.SERVICE_DEPENDENCE,
            evidence_id=evidence_id,
            timestamp_ns=event_time_ns,
        )
        return success, endpoint_id

    def record_file_open(
        self,
        anchor: ProcessAnchor,
        file_path: str,
        flags: int = 0,
        event_time_ns: int = 0,
        evidence_id: Optional[str] = None,
    ) -> Tuple[bool, Optional[str]]:
        """
        Records an observed file open/access by an anchored process.
        Enforces strict process identity matching; invalid anchor fails closed.
        """
        if not anchor.validate():
            return False, None

        proc_id = anchor.entity_id()
        if proc_id not in self._nodes:
            # Process not registered: cannot attach file resource to other processes!
            return False, None

        if not file_path or not file_path.startswith("/"):
            return False, None

        file_id = f"file:{file_path}"
        if file_id not in self._nodes:
            file_node = GraphNode(
                node_id=file_id,
                node_type=NodeType.FILE,
                label=file_path,
                properties={"path": file_path, "flags": flags},
            )
            if not self.add_node(file_node):
                return False, None

        success = self.add_edge(
            source=proc_id,
            target=file_id,
            edge_type=EdgeType.FILE_RESOURCE,
            evidence_id=evidence_id,
            timestamp_ns=event_time_ns,
            properties={"flags": flags},
        )
        return success, file_id

    def add_declared_service_dependency(
        self,
        client_service: str,
        dep_service: str,
        weight: float = 1.0,
    ) -> bool:
        """
        Adds a declared application microservice dependency (G_decl).
        Refuses cycle-forming dependencies.
        """
        for svc in [client_service, dep_service]:
            svc_id = f"service:{svc}"
            if svc_id not in self._nodes:
                self.add_node(GraphNode(
                    node_id=svc_id,
                    node_type=NodeType.SERVICE,
                    label=svc,
                ))

        return self.add_edge(
            source=f"service:{client_service}",
            target=f"service:{dep_service}",
            edge_type=EdgeType.DECLARED_DEPENDENCY,
            weight=weight,
        )

    def has_cycle(self) -> bool:
        """Determines if the directed graph contains any cycle using Kahn's algorithm."""
        in_degrees: Dict[str, int] = {node_id: 0 for node_id in self._nodes}
        for edge in self._edges:
            in_degrees[edge.target] += 1

        queue: collections.deque[str] = collections.deque(
            [node_id for node_id, deg in in_degrees.items() if deg == 0]
        )
        visited_count = 0

        while queue:
            curr = queue.popleft()
            visited_count += 1
            for neighbor in self._adj.get(curr, []):
                in_degrees[neighbor] -= 1
                if in_degrees[neighbor] == 0:
                    queue.append(neighbor)

        return visited_count < len(self._nodes)

    def topological_sort(self) -> Optional[List[str]]:
        """
        Returns topological ordering of node IDs if acyclic, or None if cyclic.
        """
        in_degrees: Dict[str, int] = {node_id: 0 for node_id in self._nodes}
        for edge in self._edges:
            in_degrees[edge.target] += 1

        queue: collections.deque[str] = collections.deque(
            [node_id for node_id, deg in in_degrees.items() if deg == 0]
        )
        result: List[str] = []

        while queue:
            curr = queue.popleft()
            result.append(curr)
            for neighbor in self._adj.get(curr, []):
                in_degrees[neighbor] -= 1
                if in_degrees[neighbor] == 0:
                    queue.append(neighbor)

        if len(result) == len(self._nodes):
            return result
        return None

    def compute_canonical_hash(self) -> str:
        """
        Computes deterministic SHA-256 digest over canonically sorted nodes and edges.
        Guarantees exact graph state comparison before and after operations.
        """
        hasher = hashlib.sha256()

        # Canonically sort nodes by node_id
        sorted_nodes = sorted(self._nodes.values(), key=lambda n: n.node_id)
        for n in sorted_nodes:
            line = (
                f"NODE|{n.node_id}|{n.node_type.value}|{n.label}|{n.risk_state.value}|"
                f"{int(n.traversal_uncertainty)}|{int(n.is_critical_service)}|{n.birth_ns}|{n.exit_ns}\n"
            )
            hasher.update(line.encode("utf-8"))

        # Canonically sort edges by (source, target, edge_type, timestamp_ns)
        sorted_edges = sorted(
            self._edges,
            key=lambda e: (e.source, e.target, e.edge_type.value, e.timestamp_ns),
        )
        for e in sorted_edges:
            line = (
                f"EDGE|{e.source}|{e.target}|{e.edge_type.value}|{e.weight:.4f}|"
                f"{e.evidence_id or ''}|{e.timestamp_ns}\n"
            )
            hasher.update(line.encode("utf-8"))

        return hasher.hexdigest()

    def query_ancestors(self, node_id: str, edge_types: Optional[Set[EdgeType]] = None) -> Set[str]:
        """Returns all transitive upstream ancestors for the specified node."""
        ancestors: Set[str] = set()
        visited: Set[str] = set()
        queue: collections.deque[str] = collections.deque([node_id])

        while queue:
            curr = queue.popleft()
            if curr not in visited:
                visited.add(curr)
                for edge in self._edges:
                    if edge.target == curr:
                        if edge_types is None or edge.edge_type in edge_types:
                            ancestors.add(edge.source)
                            if edge.source not in visited:
                                queue.append(edge.source)
        return ancestors

    def query_descendants(self, node_id: str, edge_types: Optional[Set[EdgeType]] = None) -> Set[str]:
        """Returns all transitive downstream descendants for the specified node."""
        descendants: Set[str] = set()
        visited: Set[str] = set()
        queue: collections.deque[str] = collections.deque([node_id])

        while queue:
            curr = queue.popleft()
            if curr not in visited:
                visited.add(curr)
                for edge in self._edges:
                    if edge.source == curr:
                        if edge_types is None or edge.edge_type in edge_types:
                            descendants.add(edge.target)
                            if edge.target not in visited:
                                queue.append(edge.target)
        return descendants

    def query_consequence_containment(self, compromised_node: str) -> Set[str]:
        """
        Computes blast radius containment set for a compromised node.
        Propagates across Lineage, ServiceDependence, and FileResource edges.
        """
        return self.query_descendants(
            compromised_node,
            edge_types={EdgeType.LINEAGE, EdgeType.SERVICE_DEPENDENCE, EdgeType.FILE_RESOURCE},
        )

    def to_dict(self) -> Dict[str, Any]:
        """Serializes incident graph to standard dictionary format."""
        return {
            "node_count": len(self._nodes),
            "edge_count": len(self._edges),
            "canonical_hash": self.compute_canonical_hash(),
            "nodes": [
                {
                    "node_id": n.node_id,
                    "node_type": n.node_type.value,
                    "label": n.label,
                    "risk_state": n.risk_state.value,
                    "traversal_uncertainty": n.traversal_uncertainty,
                    "is_critical": n.is_critical_service,
                    "birth_ns": n.birth_ns,
                    "properties": n.properties,
                }
                for n in sorted(self._nodes.values(), key=lambda x: x.node_id)
            ],
            "edges": [
                {
                    "source": e.source,
                    "target": e.target,
                    "edge_type": e.edge_type.value,
                    "weight": e.weight,
                    "evidence_id": e.evidence_id,
                    "timestamp_ns": e.timestamp_ns,
                }
                for e in sorted(
                    self._edges,
                    key=lambda x: (x.source, x.target, x.edge_type.value, x.timestamp_ns),
                )
            ],
        }
