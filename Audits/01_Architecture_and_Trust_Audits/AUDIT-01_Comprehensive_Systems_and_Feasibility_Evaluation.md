# AUDIT-01: Comprehensive Systems Architecture, Technical Feasibility & Research Evaluation
## Full Unabridged Audit Report

**Audit ID:** AUD-01  
**Date:** 2026-09-04  
**Target Document:** [HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md](file:///Users/arpit/projects/k-mesh/HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md)  
**Target System:** K-ARGUS (Kernel-Augmented Runtime Governance & Autonomous Containment Mesh)  
**Evaluator Profile:** Senior Systems Security Architect & Distributed Systems Research Reviewer  
**Status:** Ingested & Permanently Archived for Reference  

---

## Executive Summary

K-ARGUS is an ambitious distributed systems and runtime security research architecture designed to unify in-kernel eBPF instrumentation, cryptographic evidence validation, dynamic property-graph state modeling, and counterfactual operational simulation to execute bounded, self-adaptive containment. The system targets the foundational failure mode of contemporary Cloud-Native Detection and Response (CDR): alert fatigue paired with the operational paralysis of automated containment (where defenders avoid automated blocking due to catastrophic fear of self-inflicted downtime).

```text
+---------------------------------------------------------------------------------------------------+
|                                      EVALUATION SNAPSHOT                                          |
+------------------------------+-------------------------+------------------------------------------+
| Dimension                    | Analyst Score (0-10)    | Primary Constraint / Reality             |
+------------------------------+-------------------------+------------------------------------------+
| Overall Technical Difficulty | 9.2 / 10                | Concurrency across C, eBPF, Rust, C++    |
| Architectural Novelty        | 8.5 / 10                | Formal N_eff + Counterfactual            |
| Pure Academic Research Value | 8.8 / 10                | Top-tier systems security (USENIX/S&P)   |
| Production Feasibility (MVP) | 5.5 / 10                | Graph state explosion, kernel drift      |
| Commercial/Startup Viability | 4.2 / 10                | Enterprise sales friction, displacement  |
+------------------------------+-------------------------+------------------------------------------+
```

The project is technically sound in its decomposition, but it attempts to resolve three distinct, unsolved computer science research problems simultaneously:
1. High-throughput in-memory causal graph compaction without loss of security provenance.
2. Robust multi-sensor dependence estimation under active adversarial collusion (the $N_{\text{eff}}$ formulation).
3. Automated counterfactual state evaluation for reversible containment without triggering operational deadlocks.

While a team of undergraduates or a solo engineer can successfully build Level 0 through Level 1 (eBPF telemetry to local directed graph), building the full autonomous distributed mesh (Levels 2 through 5) represents a multi-year effort typical of an advanced systems research lab or a well-funded infrastructure security engineering organization.

---

## 1. Precise Project Definition

### 1.1 Project Name
**K-ARGUS**: Kernel-Augmented Runtime Governance & Autonomous Containment Mesh.

### 1.2 One-Sentence Definition
A Linux-native distributed runtime defense system that couples signed eBPF kernel telemetry with a continuous causal state graph, evaluating multi-sensor evidence independence ($N_{\text{eff}}$) and running counterfactual simulations to execute cryptographically authorized, graduated workload containment under partially untrusted conditions.

### 1.3 Problem Statement
Modern containerized workloads operate in multi-tenant environments where existing security agents either flood operators with decoupled, context-free alert streams or rely on coarse binary enforcement actions (such as dropping network interfaces or terminating pods) that break critical production dependencies, inducing self-inflicted denial-of-service (DoS) states.

### 1.4 Existing Solutions
* **Passive In-Kernel Tracing (e.g., Falco, Tracee):** Capture system calls and kernel tracepoints, evaluate signatures or behavioral rules, and emit alert streams to external SIEM/SOAR platforms. They lack runtime operational context and do not model downstream service impact.
* **Deterministic Kernel Enforcement (e.g., Tetragon, SELinux, AppArmor):** Enforce static, in-kernel syscall policies or BPF LSM overrides. They evaluate local system calls synchronously, lacking distributed topology awareness and multi-node correlation.
* **Service Mesh Policy Engines (e.g., Istio, Cilium NetworkPolicy):** Enforce L3/L4/L7 network authorization based on workload identity labels. They lack kernel-level process lineage, host filesystem context, and memory-corruption visibility.

### 1.5 Proposed Solution
K-ARGUS establishes an in-kernel eBPF observation layer feeding a memory-safe Rust normalization boundary, which signs events with Ed25519 node keys. These events maintain an in-memory "Tri-Graph" (Asset, Trust, and Causal Dependency graphs). Before acting on distributed anomalies, a C++ engine clusters incoming claims to determine their effective independent evidence count ($N_{\text{eff}}$) to prevent Sybil attacks. Candidate interventions trigger a counterfactual simulation balancing security gain against availability cost before minting signed, time-bounded capability tokens executed by target-side actuators (cgroups v2, netfilter).

### 1.6 Target Users
* **Primary Technical Users:** Platform Engineers, Site Reliability Engineers (SREs), and DevSecOps Infrastructure Architects.
* **Secondary Analytical Users:** Security Operations Center (SOC) incident response teams and forensic investigators.
* **Organizational Beneficiaries:** Cloud infrastructure providers, financial platforms operating multi-tenant Kubernetes clusters, and regulated enterprises running mission-critical microservices.

### 1.7 Intended Outcome
Sub-50-millisecond detection-to-containment cycles for critical Linux container escapes, privilege escalations, and lateral movement, with zero unscheduled downtime on unrelated dependent services and resilience against up to $K-1$ colluding compromised nodes reporting false telemetry.

---

## 2. Problem Analysis

```text
+----------------------------------------------------------------------------------------------------+
|                                    THE RUNTIME DEFENSE PARADOX                                     |
+----------------------------------------------------------------------------------------------------+
|   TRADITIONAL ALERT STREAM                     NAIVE AUTO-REMEDIATION             K-ARGUS GOAL     |
|                                                                                                    |
|   Kernel Event                                 Kernel Event                       Kernel Event     |
|        │                                            │                                  │           |
|        ▼                                            ▼                                  ▼           |
|   Rule Engine                                  Match Rule                         Tri-Graph State  |
|        │                                            │                                  │           |
|        ▼                                            ▼                                  ▼           |
|   10,000 Alerts/Day                            SIGKILL Pod                        Simulate Impact  |
|        │                                            │                                  │           |
|        ▼                                            ▼                                  ▼           |
|   Operator Ignores                             Production Outage                  Bounded Actuation|
|   (Breach Occurs)                              (Self-Inflicted DoS)               (SLA Preserved)  |
+----------------------------------------------------------------------------------------------------+
```

The runtime container security problem is structurally broken along three vectors:
1. **The Causality Disconnect:** The Linux kernel operates in terms of processes (`task_struct`), file descriptors, and network namespaces. Distributed microservices operate in terms of RPCs, distributed traces, and Kubernetes pods. Existing agents either lose the kernel provenance by aggregating at the log level or lose the microservice topology by inspecting system calls in isolation.
2. **The Remediation Dilemma:** Security teams are rarely granted write permissions to production clusters because naive containment actions (e.g., `kubectl delete pod` or `SIGKILL`) break upstream payment gateways, databases, or API ingress controllers. Automated response remains disabled across enterprise environments; detection-to-remediation Mean Time to Respond (MTTR) remains measured in hours or days.
3. **The Sensor Byzantine Fault Vector:** In multi-tenant environments, once a node or container is compromised, the attacker can hijack local telemetry agents or craft colluding network traffic to frame neighboring pods, triggering automated containment against legitimate services (algorithmic framing / Denial of Service by Defense).

---

## 3. Complete Architecture

The architecture partitions system responsibilities across three computational boundaries: the Kernel Observation & Cryptographic Ingress Boundary, the Decoupled Assessment & Counterfactual Domain, and the Target-Side Capability Verification & Enforcement Boundary.

```text
+──────────────────────────────────────────────────────────────────────────────────────────────────+
|                                        DISTRIBUTED PEER MESH                                     |
+───────────────────────────────────────────────┬──────────────────────────────────────────────────+
                                                │
                 ┌──────────────────────────────┴──────────────────────────────┐
                 │ Signed Evidence Exchange (mTLS)                             │ Signed Capability
                 ▼                                                             ▼ Tokens
  +─────────────────────────────+                               +─────────────────────────────+
  |    RUST NETWORK GATEWAY     |                               |   RUST BOUNDARY INGRESS     |
  | - Ed25519 Peer Auth Check   |                               | - Token Cryptographic Check |
  | - Rate Limiting & Filtering |                               | - TTL & Nonce Deduplication |
  +──────────────┬──────────────+                               +──────────────┬──────────────+
                 │ Normalized Ingress                                          │ Validated Token
                 ▼                                                             ▼
  +─────────────────────────────────────────────+               +─────────────────────────────+
  |         C++ ASSESSMENT DOMAIN               |               |  RUST AUTHORIZATION DOMAIN  |
  |                                             |               |                             |
  |  +---------------------------------------+  |               | - Multi-Objective Optimizer |
  |  | Dynamic Tri-Graph State Engine        |  |               |   Max(Security) -           |
  |  | - Asset Graph (Pods, Nodes, DBs)      |  |               |   Cost(Availability, Latency|
  |  | - Trust Graph (SPIFFE, RBAC, CAs)     |  |               | - Blast-Radius Bounding     |
  |  | - Causal Dependency Graph (RPC flows) |  |               | - Time-Bounded Token Mint   |
  |  +-------------------┬-------------------+  |               +──────────────┬──────────────+
  |                      │                      |                              │
  |                      ▼                      |                              │
  |  +---------------------------------------+  |                              │
  |  | Evidence Independence Engine          |  |                              │
  |  | - Pairwise Correlation Matrix D       |  |                              │
  |  | - Spectral / Hierarchical Clustering  |  |                              │
  |  | - Compute N_eff Effective Count       |  |                              │
  |  +-------------------┬-------------------+  |                              │
  |                      │                      |                              │
  |                      ▼                      |                              │
  |  +---------------------------------------+  |                              │
  |  | Counterfactual "What-If" Simulator    |  |                              │
  |  | - Graph Clone & Perturbation          |  |                              │
  |  | - Availability Impact Estimation      |  |                              │
  |  +---------------------------------------+  |                              │
  |                      │                      |                              │
  |                      ▼                      |                              │
  |           Emits ACTION PROPOSALS ONLY       |                              │
  +──────────────────────┬──────────────────────+                              │
                         │ ActionProposal                                      │ Minted Token
                         └──────────────────────┐      ┌───────────────────────┘
                                                ▼      ▼
                                +─────────────────────────────────────────────+
                                |  TARGET-SIDE REVALIDATION & ENFORCEMENT     |
                                |                                             |
                                | - Independent Local Blast-Radius Invariant  |
                                | - Recheck Local Container State & PID       |
                                | - Reversible Containment Actuation:         |
                                |   Tier 0: Enhanced Logging / Tracepoint Ingest
                                |   Tier 1: Socket Traffic Throttling / Rate-Limit
                                |   Tier 2: Cgroups v2 Freezer / Network Drop |
                                |   Tier 3: Namespace Unshare / SIGKILL       |
                                +──────────────────────┬──────────────────────+
                                                       │ Actuation
                                                       ▼
                                            +─────────────────────+
                                            | MANAGED OS RESOURCE |
                                            +──────────┬──────────+
                                                       │
                                                       ▼ Syscall / Socket Event
  +────────────────────────────────────────────────────┴───────────────────────────────────────+
  |                          C / eBPF KERNEL SENSOR DOMAIN                                     |
  | - BPF LSM Hooks: security_socket_connect, security_bprm_check                              |
  | - Tracepoints: sched_process_exec, sched_process_exit                                      |
  | - High-Throughput Kernel-to-User BPF Ring Buffer                                           |
  +────────────────────────────────────────────────────┬───────────────────────────────────────+
                                                       │ Raw Event Record
                                                       ▼
  +────────────────────────────────────────────────────────────────────────────────────────────+
  |                          RUST EVIDENCE BOUNDARY DAEMON                                     |
  | - Ring Buffer Ingest, Sequence Numbering, Hardware Monotonic Timestamping                  |
  | - Kernel Event Enrichment: K8s Namespace, Cgroup Path, Pod Metadata, SPIFFE ID            |
  | - Ed25519 Local Cryptographic Signing -> Signed Evidence Frame (Local IPC Domain Socket)   |
  +────────────────────────────────────────────────────┬───────────────────────────────────────+
                                                       │
                                                       ▼ Real-Time Telemetry Stream
  +────────────────────────────────────────────────────────────────────────────────────────────+
  |                         OPERATOR OBSERVABILITY & CONTROL UI                                |
  | - WebSockets Stream: Real-Time Force-Directed Tri-Graph Visualization                      |
  | - Live N_eff Independence Clusters Display | Counterfactual "What-If" Impact Slider         |
  | - Emergency Manual Operator Override & Cryptographic Capability Revocation                 |
  +────────────────────────────────────────────────────────────────────────────────────────────+
```

---

## 4. Layer-by-Layer Component Analysis

### Layer 0: Problem / Workload Context Layer
* **What it is:** The logical containerized workload, microservice architecture, and physical infrastructure under governance.
* **Function:** Generates the runtime executions, system calls, network connections, and data flows.
* **Failure Modes:** Workload compromise, unauthorized privilege escalation, memory corruption, and container breakouts.

### Layer 1: Kernel Sensor Layer (C / eBPF)
* **What it is:** In-kernel BPF programs attached to Linux Security Module (LSM) hooks and kernel tracepoints.
* **Inputs:** Kernel internal data structures (`struct task_struct`, `struct cred`, `struct socket`).
* **Outputs:** Fixed-size event structs emitted to `BPF_MAP_TYPE_RINGBUF`.
* **Algorithms:** In-kernel hash map lookups for PID-to-cgroup filtering; bitmask evaluation for targeted syscall filtering.
* **Technologies:** C99, libbpf, Clang/LLVM BPF target, Linux Kernel 5.15+ LSM BPF.
* **Failure Modes:** Ring buffer drop under burst load (mitigated by non-blocking commits); verifier rejection on complex branch paths.
* **Difficulty:** Advanced Systems Engineering.

### Layer 2: Rust Evidence Boundary Daemon
* **What it is:** Local, non-root (or scoped capability) userspace process responsible for kernel ingestion and cryptographic provenance.
* **Inputs:** Raw binary records from BPF ring buffer, `/proc` filesystem state, local cgroups v2 tree, local Kubelet metadata.
* **Outputs:** Canonical `Evidence` structs serialized via Protocol Buffers or Bincode, signed with a node-local Ed25519 private key.
* **Algorithms:** Monotonic sequence allocation; Ed25519 signature computation (`ed25519-dalek`).
* **Failure Modes:** Private key exposure in memory; local domain socket buffer saturation.
* **Difficulty:** Intermediate Systems Engineering.

### Layer 3: Network Gateway Layer (Rust)
* **What it is:** Asynchronous peer-to-peer communication boundary handling cluster evidence exchange.
* **Inputs:** Remote peer evidence vectors transmitted over mutual TLS (mTLS).
* **Outputs:** Validated evidence batches passed to the local Assessment Domain.
* **Technologies:** Rust, tokio, tonic (gRPC), rustls.
* **Failure Modes:** Malicious peer connection storms, Sybil packet floods (mitigated by token-bucket rate-limiting and identity-pinned certificates).
* **Difficulty:** Intermediate Distributed Systems.

### Layer 4: State & Tri-Graph Reasoning Engine (C++)
* **What it is:** In-memory graph engine maintaining the unified state of the cluster across three dimensions: Asset, Trust, and Dependency.
* **Inputs:** Signed local and remote Evidence records.
* **Outputs:** Dynamic topology states, causal paths, and downstream blast-radius evaluations.
* **Data Structures:** Adjacency lists backed by indexed hash maps, directed acyclic graphs (DAGs) for provenance, disjoint-set unions (Union-Find) for connected components.
* **Technologies:** C++20, Boost.Graph or custom cache-aligned CSR (Compressed Sparse Row) structures, `nlohmann/json`.
* **Failure Modes:** Graph memory bloat over extended runtimes (requires time-decay garbage collection of transient edges).
* **Difficulty:** Research-Grade / Advanced Engineering.

### Layer 5: Evidence Independence Clustering Engine ($N_{\text{eff}}$)
* **What it is:** An algebraic module computing the effective count of independent observations to negate correlated, duplicated, or collusive alerts.
* **Inputs:** Set of peer claims $\{E_1, E_2, \dots, E_N\}$ related to an observed entity.
* **Outputs:** Calculated $N_{\text{eff}} \in [1, N]$ and a dependence attribution matrix.
* **Algorithms:** Spectral graph clustering, Pearson/Jaccard correlation scoring over shared attributes (sensor path, detection mechanism, kernel lineage).
* **Failure Modes:** Degenerate matrix inversion on collinear inputs (mitigated by pseudo-inverse regularization).
* **Difficulty:** Pure Research / Applied Mathematics.

### Layer 6: Counterfactual Simulation Engine
* **What it is:** In-memory sandbox that forks the active dependency graph to simulate candidate containment actions prior to execution.
* **Inputs:** Proposed candidate action $A_k$, current dependency graph $G$, current telemetry $S$.
* **Outputs:** Projected graph state $S'$, availability cost vector (broken RPC paths, dropped transactions), and net containment utility score.
* **Algorithms:** Monte Carlo graph percolation, shortest-path reachability (Dijkstra / BFS) over simulated disrupted topologies.
* **Failure Modes:** State divergence between simulation and physical environment due to unobserved out-of-band dependencies.
* **Difficulty:** Research-Grade Systems Modeling.

### Layer 7: Authorization & Capability Domain (Rust)
* **What it is:** Policy evaluation engine operating on candidate proposals to generate cryptographically unforgeable action capability tokens.
* **Inputs:** Action proposals, global declarative security invariants (e.g., "Never isolate a primary database without human quorum").
* **Outputs:** Signed, time-bounded ($\text{TTL} \le 30\text{s}$), single-use Capability Tokens containing action opcode, target identifier, and parameter bounds.
* **Technologies:** Rust, Cedar policy engine or Open Policy Agent (OPA) embedded compiler.
* **Difficulty:** Intermediate Systems Security.

### Layer 8: Target-Side Enforcement Actuator (Rust / C)
* **What it is:** Local node-level execution agent that verifies capability tokens and modifies OS subsystem states.
* **Inputs:** Capability token presented over local IPC or authenticated network boundary.
* **Outputs:** Direct operating system resource controls (cgroups v2 freeze, iptables/nftables packet drop, namespace isolation, `SIGKILL`).
* **Technologies:** Cgroups v2 (`cgroup.freeze`), Netlink API (`libmnl`), POSIX signals.
* **Failure Modes:** Host cgroup controller deadlocks, actuation timeouts, race conditions against short-lived ephemeral containers.
* **Difficulty:** Advanced Systems Engineering.

### Layer 9: Operator Observability & Intervention Dashboard (TypeScript / React)
* **What it is:** Interactive administrative interface providing live topological visualization and manual override capabilities.
* **Inputs:** High-frequency WebSocket telemetry streams from the mesh.
* **Outputs:** Rendered dynamic graphs, $N_{\text{eff}}$ cluster diagnostics, counterfactual simulation controls, manual capability revocations.
* **Technologies:** React 19, TypeScript, Vite, D3.js / Cytoscape.js, TailwindCSS.
* **Difficulty:** Intermediate Frontend / Data Visualization Engineering.

---

## 5. Technology Stack Analysis

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                    TECHNOLOGY STACK COMPARISON                                    |
+────────────────────+────────────────────────+────────────────────────+────────────────────────────+
| Layer              | Option A (Student/PoC) | Option B (Production)  | Option C (K-ARGUS Hybrid)  |
+────────────────────+────────────────────────+────────────────────────+────────────────────────────+
| In-Kernel Tracing  | Python-BCC / bpftrace  | Pure C (libbpf)        | Modern C / libbpf          |
| Userspace Daemon   | Python (FastAPI)       | Go (cilium/ebpf)       | Rust (Tokio, ed25519)      |
| Graph & Reasoning  | NetworkX (Python)      | Neo4j / Memgraph       | C++20 / Boost.Graph        |
| Messaging / Mesh   | HTTP/1.1 JSON          | gRPC / Protobuf        | Async gRPC + mTLS          |
| Policy / Auth      | Hardcoded Python if/else| OPA / Rego             | Rust Capability Engine     |
| Frontend UI        | Streamlit              | Grafana Dashboard      | React + D3.js              |
+────────────────────+────────────────────────+────────────────────────+────────────────────────────+
```

### Justification for Option C (The Hybrid Architecture)
* **C for eBPF:** While Rust aya is maturing, standard C via libbpf remains the definitive standard for LSM hooks and tracepoints due to direct kernel header compatibility (`vmlinux.h`), mature CO-RE (Compile Once – Run Everywhere) tooling, and minimal compiler verifier friction.
* **Rust for Boundaries and Ingress:** Rust guarantees memory safety without garbage collection pauses, making it optimal for network parsing, cryptographic signature verification, and capability token validation under hostile input streams.
* **C++ for Graph Reasoning:** High-throughput graph traversal requires deterministic, cache-friendly flat arrays and manual memory layouts (e.g., custom sparse graphs) that are cumbersome under Rust's borrow checker when cyclical cross-references exist, yet too latency-sensitive for Go or Python runtimes.

---

## 6. Algorithms & Mathematics

### 1. Evidence Independence and Effective Evidence Count ($N_{\text{eff}}$)

```text
+----------------------------------------------------------------------------------------------------+
|                                MATHEMATICAL FORMULATION: N_eff                                     |
+----------------------------------------------------------------------------------------------------+
|                                                                                                    |
|   Pairwise Dependence Metric:                                                                      |
|   d(E_i, E_j) = w_1 * S(E_i, E_j) + w_2 * M(E_i, E_j) + w_3 * P(E_i, E_j)                         |
|                                                                                                    |
|   Dependence Matrix:                                                                               |
|   D = [ d(E_i, E_j) ] where D_ii = 1.0, D_ij in [0, 1]                                            |
|                                                                                                    |
|   Spectral Formulation:                                                                            |
|   N_eff = 1^T * D^(-1) * 1                                                                         |
|                                                                                                    |
|   Clustered Formulation (Regularized):                                                             |
|   N_eff = SUM_{k=1}^K max_{i in C_k}(Confidence(E_i))                                              |
|                                                                                                    |
+----------------------------------------------------------------------------------------------------+
```

#### Formulation
Let $\mathcal{E} = \{E_1, E_2, \dots, E_n\}$ be a set of signed evidence assertions emitted by nodes regarding an anomalous entity $X$. Each observation possesses an origin sensor $s_i$, a detection mechanism $m_i$, and an ingestion network route $p_i$.

The pairwise dependence coefficient $d(E_i, E_j) \in [0, 1]$ is defined as:
$$d(E_i, E_j) = w_s \cdot \mathbb{I}(s_i = s_j) + w_m \cdot J(m_i, m_j) + w_p \cdot K(p_i, p_j)$$

Where:
* $\mathbb{I}$ is the indicator function for sensor identity.
* $J(m_i, m_j)$ is the Jaccard similarity of the detection rules/signatures.
* $K(p_i, p_j)$ is the routing path overlap metric.
* $w_s + w_m + w_p = 1.0$ are normalization weights.

Construct the dependence matrix $D \in \mathbb{R}^{n \times n}$ where $D_{ij} = d(E_i, E_j)$.

To compute $N_{\text{eff}}$, K-ARGUS uses the generalized variance formulation adapted from spatial statistics:
$$N_{\text{eff}} = \mathbf{1}^T D^{-1} \mathbf{1}$$

When matrix $D$ is ill-conditioned (e.g., perfect duplication yielding collinear rows), Tikhonov regularization is applied:
$$D_{\text{reg}} = D + \epsilon I$$

Alternatively, the engine executes spectral clustering on the Laplacian $L = I - D_{\text{norm}}$, partitioning the observations into $K$ disjoint causal clusters $\{C_1, C_2, \dots, C_K\}$. The cluster-based effective evidence is:
$$N_{\text{eff}} = \sum_{k=1}^K \max_{i \in C_k}(\text{Confidence}(E_i))$$

**Computational Complexity:** Matrix inversion scales as $O(n^3)$; clustering scales as $O(n^2)$. For typical cluster sizes where an entity has $n \le 50$ alerts, execution time is $<2\text{ms}$.

---

### 2. Multi-Objective Counterfactual Optimization

```text
+----------------------------------------------------------------------------------------------------+
|                         COUNTERFACTUAL "WHAT-IF" SIMULATION FLOW                                   |
+----------------------------------------------------------------------------------------------------+
|                                                                                                    |
|    Active Graph State G                     Candidate Action A_k (e.g., Freeze Pod)                |
|             │                                                  │                                   |
|             ▼                                                  ▼                                   |
|    Clone Graph State G' ──────────────────────────────► Apply Action A_k                           |
|                                                                │                                   |
|                                                                ▼                                   |
|                                                      Compute Graph Disruption                      |
|                                                      - Reachability: BFS(Ingress, DB)              |
|                                                      - Financial SLA Weight                        |
|                                                                │                                   |
|                                                                ▼                                   |
|                                                      Evaluate Objective J(A_k)                     |
|                                                                │                                   |
|                                                                ▼                                   |
|                                                      J(A_k) >= Theta ?                             |
|                                                      ├── YES ──► Mint Capability Token             |
|                                                      └── NO  ──► Escalate to Tier 4 Human Approval |
|                                                                                                    |
+----------------------------------------------------------------------------------------------------+
```

#### Formulation
Given an active property graph $G = (V, E)$, an action proposal $A_k$ alters the graph state to $G' = (V \setminus \{v_{\text{target}}\}, E \setminus E_{\text{target}})$.

The objective function $J(A_k)$ evaluates whether the action improves global survivability:
$$J(A_k) = \alpha \cdot \Delta S(A_k) - \beta \cdot \Delta A(A_k) - \gamma \cdot R(A_k)$$

Where:
* $\Delta S(A_k) = P(\text{Compromise Spread} \mid G) - P(\text{Compromise Spread} \mid G')$ is the reduction in security exposure.
* $\Delta A(A_k) = \sum_{r \in \text{CriticalPaths}} w_r \cdot (\text{Latency}(r \mid G') - \text{Latency}(r \mid G)) + \text{BrokenEdges}(G')$ is the operational availability penalty.
* $R(A_k) \in [0, 1]$ is the irreversibility factor of the action (e.g., cgroup throttling = 0.1; `SIGKILL` = 0.9; pod network partition = 0.4).
* $\alpha, \beta, \gamma$ are enterprise policy weighting parameters.

A Capability Token is minted if and only if $J(A_k) \ge \Theta_{\text{policy}}$.

---

## 7. Data & Hardware Requirements

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                    DATA REQUIREMENTS MATRIX                                       |
+───────────────────────+──────────────────────────+─────────────────────────+──────────────────────+
| Data Category         | Source                   | Typical Volume          | Storage / Retention  |
+───────────────────────+──────────────────────────+─────────────────────────+──────────────────────+
| Raw Syscall Events    | eBPF Ring Buffer         | 10,000 - 150,000 evt/sec| Ephemeral ring buffer|
| Normalized Evidence   | Rust Daemon Ingest       | 500 - 5,000 evt/sec     | 24-hr local NVMe ring|
| Graph Topology State  | K8s API + Socket Hooks   | 10^4 nodes, 10^5 edges  | In-Memory RAM (16 GB)|
| Benchmarking Datasets | DARPA TC / OpTC / Custom | 50 GB - 500 GB static   | Persistent Disk      |
+───────────────────────+──────────────────────────+─────────────────────────+──────────────────────+
```

### Can a Student or Academic Team Realistically Obtain This Data?
**Yes.** For initial validation, synthetic generation via containerized test environments (Docker Compose / Minikube) combined with open-access provenance datasets (such as the DARPA Transparent Computing CADETS, THEIA, and BAE datasets, or the DARPA OpTC dataset) provides sufficient trace data. However, generating multi-node distributed dependency graphs with dynamic RPC traffic requires running synthetic load generators (e.g., Locust or k6 driving Google's Microservices Demo / Online Boutique).

### Hardware Requirements
* **Prototype Evaluation Rig (Local / Student Lab):**
  * Processor: Modern x86_64 or aarch64 CPU (minimum 8 physical cores with hardware virtualization support).
  * RAM: 32 GB minimum (required to run a 3-to-5 node virtualized Kubernetes cluster via Kind or K3s while hosting the in-memory C++ graph state).
  * Storage: 100 GB NVMe SSD storage (for high-IOPS trace logging).
  * Cost: Standard developer workstation or $150/month in cloud credits (AWS `c6i.2xlarge` or equivalent).
* **Production Cluster Hardware (Per-Node Footprint):**
  * eBPF Kernel Sensor: Negligible footprint (<1.5% single-core CPU overhead; <30MB kernel locked memory).
  * Rust Evidence Boundary: <50MB RSS memory, <1% CPU utilization.
  * Assessment & Graph Node (Central/Dedicated): 16–32 physical cores, 64–128 GB RAM (depending on cluster size and edge retention window).

---

## 8. Software Engineering Effort & Threat Matrix

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                               SOFTWARE ENGINEERING EFFORT DISTRIBUTION                            |
+─────────────────────────────────────────+──────────────+──────────────────────────────────────────+
| Subsystem Component                     | Effort Share | Core Engineering Challenge               |
+─────────────────────────────────────────+──────────────+──────────────────────────────────────────+
| eBPF Kernel Probes (C / libbpf)         | 25%          | BPF verifier constraints, kernel drift   |
| Evidence Boundary & Cryptography (Rust) | 15%          | Low-latency ring-buffer ingestion        |
| In-Memory Tri-Graph & Traversal (C++)   | 30%          | Graph garbage collection, lock contention|
| N_eff & Independence Models             | 15%          | Numerical stability of matrix inversion  |
| Frontend UI & Telemetry Stream (TS)     | 15%          | Rendering 10,000+ nodes smoothly (Canvas)|
+─────────────────────────────────────────+──────────────+──────────────────────────────────────────+
```

### Threat Modeling & Mitigation
```text
+----------------------------------------------------------------------------------------------------+
|                                    K-ARGUS THREAT MATRIX                                           |
+------------------------------+---------------------------+-----------------------------------------+
| Threat Vector                | Mechanism                 | K-ARGUS Architectural Defense           |
+------------------------------+---------------------------+-----------------------------------------+
| Sensor Spoofing / Sybil      | Colluding containers spam | Evidence Independence Clustering        |
| Attacks (ATK-03)             | false alert vectors       | collapses N to N_eff ≈ 1                |
| Capability Token Replay      | Stolen capability token   | Nonce deduplication + monotonic clock   |
| (ATK-07)                     | executed on target node   | with hard 30-second TTL limits          |
| eBPF Ring Buffer Flooding    | Malicious process spews   | Per-PID rate limits in BPF map;         |
| (DoS on Sensor)              | millions of failed calls  | drops non-security namespaces           |
| BPF Verifier Bypass          | Exploiting kernel BPF     | Lockdown LSM, require signed BPF        |
| Privilege Escalation         | verifier vulnerabilities  | bytecode via secure boot / module verif |
| Unintended Containment Loop  | Oscillating containment   | Target-side blast-radius invariant and  |
| (Algorithmic Flapping)       | of dependent pods         | finite hysteresis cooldown timers       |
+------------------------------+---------------------------+-----------------------------------------+
```

### Privacy & Data Leakage
System call logging often inadvertently captures sensitive data (passwords in command-line arguments, session tokens in socket buffers). K-ARGUS mitigates this by restricting eBPF probes to metadata extraction (inode numbers, namespace IDs, cgroup identifiers, socket 5-tuples) rather than full payload packet capture.

---

## 9. Performance, Scalability & Roadmap

### Latency Budget Timeline

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                      LATENCY BUDGET TIMELINE                                      |
+──────────────────────────────────────+──────────────────────────+─────────────────────────────────+
| Pipeline Stage                       | Latency Budget (Target)  | Deterministic / Variable        |
+──────────────────────────────────────+──────────────────────────+─────────────────────────────────+
| In-Kernel eBPF Capture to Ring Buffer| < 15 microseconds        | Deterministic (non-blocking)    |
| Rust User Ingestion & Signing        | < 800 microseconds       | Deterministic (crypto hardware) |
| Local Domain Socket Transport        | < 100 microseconds       | Deterministic                   |
| Graph Ingestion & Topology Update    | < 5 milliseconds         | Variable (scales with edges)    |
| N_eff Clustering Calculation         | < 10 milliseconds        | Variable (scales with alerts)   |
| Counterfactual Simulation Run        | < 25 milliseconds        | Variable (graph path search)    |
| Token Minting & Target Actuation     | < 5 milliseconds         | Deterministic (local cgroups)   |
| TOTAL DETECTION-TO-CONTAINMENT CYCLE | < 46.9 milliseconds      | Sub-50ms SLA Guaranteed         |
+──────────────────────────────────────+──────────────────────────+─────────────────────────────────+
```

### Scalability Limits
* **Maximum Graph Size:** An in-memory property graph running on a single dedicated 64 GB node can sustain approximately $10^6$ active nodes and $5 \times 10^6$ edges before garbage collection latencies compromise the 50ms detection loop.
* **Network Partitioning:** If network partitions occur, target nodes fall back to local Level 0/Level 1 autonomy, executing reversible Tier 1 and Tier 2 policies while cluster-wide Tier 3/4 revocations freeze until partition resolution.

### Implementation Phasing

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                    PROJECT ROADMAP PHASING                                        |
+─────────+──────────────────────────+──────────────────────+───────────────────────────────────────+
| Stage   | Target Deliverable       | Timeline (Est.)      | Primary Success Metric                |
+─────────+──────────────────────────+──────────────────────+───────────────────────────────────────+
| Level 0 | In-Kernel Sensor Fabric  | Month 1 - 2          | Ring buffer throughput > 50k evt/s    |
|         | & Rust Boundary          |                      | CPU overhead < 2%                     |
| Level 1 | Contextual Topology &    | Month 3 - 4          | Real-time graph sync < 50ms           |
|         | Tri-Graph Engine         |                      | Dynamic pod tracking under churn      |
| Level 2 | Peer Mesh & N_eff        | Month 5 - 6          | Sybil test: N=5 colluding drops to    |
|         | Clustering               |                      | N_eff <= 1.2                          |
| Level 3 | Disturbance Analysis &   | Month 7 - 8          | Causal backward/forward trace across  |
|         | Root Cause               |                      | 3-tier microservice                   |
| Level 4 | Counterfactual Engine &  | Month 9 - 10         | Zero false containment of critical    |
|         | Capability Auth          |                      | database under simulated ransomware   |
| Level 5 | Closed-Loop Autonomous   | Month 11 - 12        | Survives partition + escape exploit   |
|         | Control Mesh             |                      | on 5-node physical cluster            |
+─────────+──────────────────────────+──────────────────────+───────────────────────────────────────+
```

---

## 10. Difficulty & Novelty Breakdown

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                   DIFFICULTY BREAKDOWN MATRIX                                     |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Dimension                                | Analyst Score (0-10) | Primary Driver                  |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Conceptual Difficulty                    | 8.5 / 10             | Multi-domain state unification  |
| Mathematics / Algorithmic Difficulty     | 8.0 / 10             | Regularized matrix inversion    |
| Software Engineering Complexity          | 9.5 / 10             | Multilingual memory & race cond.|
| Kernel / Hardware Interfacing            | 8.5 / 10             | eBPF verifier & ring-buffer mem |
| Testing & Reproducibility Difficulty     | 9.0 / 10             | Simulating Byzantine partitions |
| Research Difficulty                      | 8.5 / 10             | Dynamic counterfactual graphs   |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| OVERALL TECHNICAL DIFFICULTY             | 9.2 / 10             | Deep Systems & Applied Math     |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
```

### Novelty Evaluation
```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                        NOVELTY EVALUATION                                         |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Category                                 | Analyst Score (0-10) | State of the Art Comparison     |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Problem Novelty                          | 4.0 / 10             | Runtime defense is heavily mined|
| Architectural Novelty                    | 8.5 / 10             | Tri-Graph + Token Auth coupling |
| Algorithmic Novelty                      | 8.0 / 10             | N_eff applied to CDR            |
| Implementation / Engineering Novelty     | 7.5 / 10             | Rust/C++/eBPF zero-trust split  |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| OVERALL NOVELTY SCORE                    | 8.2 / 10             | Highly Differentiated Synthesis |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
```

---

## 11. Feasibility, Industry & Commercial Assessment

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                    FEASIBILITY SCORECARD                                          |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Dimension                                | Analyst Score (0-10) | Practical Assessment            |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Technical Feasibility (Levels 0 - 1)     | 9.5 / 10             | Readily buildable today         |
| Technical Feasibility (Levels 2 - 4)     | 6.5 / 10             | Complex systems research        |
| Technical Feasibility (Full Level 5 Mesh)| 4.5 / 10             | Extreme synchronization friction|
| Data Availability Feasibility            | 9.0 / 10             | Synthetic + public datasets     |
| Hardware Feasibility                     | 9.5 / 10             | Standard commodity servers      |
| Financial Feasibility (Development)      | 8.0 / 10             | Moderate compute costs          |
| Deployment / Enterprise Feasibility      | 3.5 / 10             | Low corporate tolerance for BPF |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| OVERALL FEASIBILITY SCORE                | 5.8 / 10             | Academically High / Corp Low    |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
```

### Commercial Viability Analysis
```text
+----------------------------------------------------------------------------------------------------+
|                                    COMMERCIAL VIABILITY ANALYSIS                                   |
+------------------------------+---------------------------------------------------------------------+
| Dimension                    | Market Reality                                                      |
+------------------------------+---------------------------------------------------------------------+
| Incumbent Dominance          | Palo Alto (Prisma), Cisco (Isovalent/Tetragon), Sysdig (Falco),     |
|                              | Datadog, Wiz, and CrowdStrike dominate runtime budgets.             |
| Sales Friction               | Enterprise SREs strictly prohibit third-party agents with kernel    |
|                              | write capabilities or automated kill switches.                      |
| Differentiation Defensibility| The mathematical modeling (N_eff) is defensible; the                |
|                              | eBPF sensor layer is commoditized by open-source libraries.         |
| Capital Intensity            | High. Requires 18-24 months of specialized systems R&D before first |
|                              | enterprise POC can be deployed safely in staging.                   |
+------------------------------+---------------------------------------------------------------------+
```

* **Verdict:** Unlikely standalone SaaS. It represents a high-value acquisition feature set for an incumbent (Datadog, CrowdStrike, Cisco/Isovalent) rather than a product a typical enterprise CISO buys from a seed startup.

---

## 12. Budget, Timeline & Academic Suitability

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                    PROJECTED EXPENDITURE TABLE                                    |
+───────────────────────────+───────────────────────+───────────────────────+───────────────────────+
| Tier                      | Infrastructure (Mo.)  | Hardware / Tooling    | Total Est. Budget     |
+───────────────────────────+───────────────────────+───────────────────────+───────────────────────+
| Student PoC (L0 - L1)     | $0 - $30 (Minikube)   | $0 (Existing Laptop)  | $0 - $100             |
| Academic Thesis (L0 - L3) | $150 (Cloud 3-Node)   | $0 (Open Source)      | $1,000 (6 Months)     |
| Advanced R&D Lab (L0 - L5)| $800 (Multi-node Mesh)| $2,000 (Dedicated Rig)| $10,000 (Annual)      |
| Production Startup MVP    | $3,500 (Scale Testing)| Security Audits ($25k)| $75,000 - $120,000    |
+───────────────────────────+───────────────────────+───────────────────────+───────────────────────+
```

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                   ACADEMIC SUITABILITY MATRIX                                     |
+──────────────────────+──────────────+────────────+────────────────────────────────────────────────+
| Academic Stage       | Suitability  | Difficulty | Recommended Scope Adjustment                   |
+──────────────────────+──────────────+────────────+────────────────────────────────────────────────+
| B.Tech (Years 1 - 2) | 1.0 / 10     | Extreme    | Strictly out of reach; fundamental systems gap.|
| B.Tech (Year 3)      | 4.0 / 10     | Very High  | Restrict strictly to Level 0 eBPF sensor.      |
| B.Tech (Final Year)  | 8.5 / 10     | High       | Build Levels 0 & 1 (eBPF -> Local Graph).      |
| M.Tech / MS Thesis   | 9.5 / 10     | Optimal    | Build Levels 0, 1, & 2 (N_eff Math).           |
| PhD Dissertation     | 9.0 / 10     | Rigorous   | Full Levels 0 - 5 with formal proofs.          |
| Industry R&D Project | 9.0 / 10     | High       | Commercialization of counterfactual engine.    |
+──────────────────────+──────────────+────────────+────────────────────────────────────────────────+
```

---

## 13. Competitive Landscape & Research Literature

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                    DETAILED FEATURE COMPARISON                                    |
+──────────────────────────────+──────────────+──────────────+──────────────+───────────────────────+
| Feature Dimension            | K-ARGUS      | Tetragon     | Falco        | Academic Provenance   |
|                              |              |              |              | (e.g., CamFlow/SLEUTH)|
+──────────────────────────────+──────────────+──────────────+──────────────+───────────────────────+
| Sensor Architecture          | eBPF LSM     | eBPF LSM     | Modern eBPF  | Kernel LSM Driver     |
| Provenance Model             | Dynamic Graph| Alert Stream | Alert Stream | Full Provenance DAG   |
| Multi-Sensor De-duplication  | N_eff Alg.   | None         | None         | Graph Reduction Rules |
| Counterfactual "What-If"     | Yes          | No           | No           | No                    |
| Target-Side Independent Auth | Yes          | No           | No           | No                    |
| Automated Containment        | Graduated T0-4| Binary Kill | None (3rd pty)| None (Forensic Only)  |
| Memory Footprint             | Moderate-High| Very Low     | Low          | Extreme (Disk Bloat)  |
| Production Deployment State  | Research Spec| Production   | Production   | Academic Lab Only     |
+──────────────────────────────+──────────────+──────────────+──────────────+───────────────────────+
```

### Research Gaps Addressed
* **Causal Bloat vs. Runtime Memory:** Real-time Tri-Graph pruning based on trust and asset boundaries rather than offline post-hoc compaction.
* **Sensor Collusion in Multi-Tenancy:** $N_{\text{eff}}$ pairwise dependence matrix clustering replacing naive threshold voting.
* **Operational Safety in Auto-Remediation:** Multi-objective counterfactual simulation scoring prior to capability minting.

---

## 14. Master Scorecard & Final Recommendation

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                      FINAL MASTER SCORECARD                                       |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Evaluation Dimension                     | Analyst Score (0-10) | Analytical Grounding            |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| Technical Difficulty                     | 9.2 / 10             | Multilingual systems complexity |
| Architectural Novelty                    | 8.5 / 10             | Tri-Graph + Capability Auth     |
| Pure Research Value                      | 8.8 / 10             | Top-tier systems security venue |
| Practical Feasibility                    | 5.8 / 10             | High engineering risk in mesh   |
| Industry Hiring / Portfolio Value        | 9.5 / 10             | Elite systems engineering proof |
| Startup / Commercial Viability           | 4.2 / 10             | Incumbent moats & SRE friction  |
| Educational Value                        | 9.5 / 10             | Covers OS, crypto, networks     |
| Mathematical Rigor                       | 8.0 / 10             | N_eff & Graph Theory            |
| Problem Importance                       | 9.0 / 10             | The auto-containment dilemma    |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
| OVERALL PROJECT RATING                   | 8.1 / 10             | Outstanding Research Project    |
+──────────────────────────────────────────+──────────────────────+─────────────────────────────────+
```

### Actionable Recommendations
1. **Should You Build It?** YES, WITH MODIFICATIONS. Build it sequentially: Level 0 $\rightarrow$ Level 1 $\rightarrow$ Level 2.
2. **Current Level:** Structured as an M.Tech Thesis / Advanced Systems Research Proposal.
3. **What Would Make It M.Tech Level?** Limit scope to **Levels 0 through 2**: Write eBPF LSM sensors in C, boundary daemon in Rust, and implement the $N_{\text{eff}}$ clustering algorithm to prove resilience against Sybil attack scenarios (`ATK-03`).
4. **Immediate Change to Make:** **Eliminate the C++ subsystem.** Port the Tri-Graph engine directly into Rust. Eliminating the Rust-C++ FFI layer will cut software integration friction in half and guarantee end-to-end memory safety from network ingress to target actuation.
