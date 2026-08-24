# HYPOTHETICAL UNIFIED PROJECT BLUEPRINT
## K-ARGUS: The Adaptive Runtime Security & Distributed State Mesh

**Project Codename:** `K-ARGUS`  
**Tagline:** *A Linux-first, state-aware runtime security and self-adaptive containment mesh operating under partially trustworthy evidence.*  
**Synthesis Doctrine:** Unifying the **practical engineering scaffolding of v1 (K-MeshShield)**, the **rigorous zero-trust systems security and formal independence algebra of v2 (PROJECT-CODENAME)**, and the **state-first counterfactual intelligence and graduated autonomy of v3 (ARGUS)**.

---

## 1. Architectural Fusion: The Best of All Three Worlds

```text
                               DISTRIBUTED PEER MESH
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 │                                               │
        [v2] Remote Peer Evidence                      [v2] Remote Capabilities
                 │                                               │
                 ▼                                               ▼
   ┌───────────────────────────┐                   ┌───────────────────────────┐
   │   RUST NETWORK GATEWAY    │                   │   RUST BOUNDARY INGRESS   │
   │  Hostile-input filtering, │                   │ Capability token decode,  │
   │  mTLS, Ed25519 validation │                   │ nonce & timestamp check   │
   └─────────────┬─────────────┘                   └─────────────┬─────────────┘
                 │ validated evidence                            │
                 ▼                                               ▼
   ┌───────────────────────────────────────────────┐ ┌─────────────────────────┐
   │            C++ ASSESSMENT DOMAIN              │ │ RUST AUTHORIZATION      │
   │ [v3] Tri-Graph State Model (Asset+Trust+Dep)  │ │ DOMAIN                  │
   │ [v2] Pairwise Independence Clustering (N_eff) │ │ [v3] Multi-objective   │
   │ [v3] Unified Disturbance & Attack Propagation │ │      cost-benefit check │
   │ [v3] Counterfactual "What-If" Simulation      │ │ [v2] Bounded token mint │
   │ ───────────────────────────────────────────── │ └───────────┬─────────────┘
   │            Emits ACTION PROPOSALS ONLY        │             │
   └───────────────────────┬───────────────────────┘             │
                           │ proposal                            │ capability
                           ▼                                     ▼
   ┌───────────────────────────────────────────────────────────────────────────┐
   │            TARGET-SIDE REVALIDATION & ENFORCEMENT DOMAIN                  │
   │ [v2] Independent target-side policy, blast-radius limit, finite actions   │
   │ [v3] Graduated Tier 0-Tier 4 actions: cgroup freeze, iptables, isolation  │
   └─────────────────────────────────────┬─────────────────────────────────────┘
                                         │
                                         ▼
                                MANAGED OS RESOURCE
                                         ▲
                                         │ ring buffer
   ┌─────────────────────────────────────┴─────────────────────────────────────┐
   │           C / eBPF KERNEL SENSOR & RUST EVIDENCE BOUNDARY                 │
   │ [v1/v2] In-kernel process/LSM/socket hooks (C)                            │
   │ [v2] Kernel-to-user ring buffer, monotonic clock, local Ed25519 signing  │
   │ [v3] Enrich with K8s pod metadata, network topology, SPIFFE workload ID   │
   └───────────────────────────────────────────────────────────────────────────┘
                                         ▲
                                         │ real-time telemetry stream
   ┌─────────────────────────────────────┴─────────────────────────────────────┐
   │          OPERATOR OBSERVABILITY & INTERACTIVE DASHBOARD                   │
   │ [v1] React + TypeScript + Vite UI: Real-time dynamic graph visualization, │
   │      live N_eff scores, counterfactual simulation viewer, manual override │
   └───────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Progressive Levels of Completion

To enable incremental engineering, academic grading (BTech $\rightarrow$ MTech $\rightarrow$ Research), and demonstrable milestones, the unified system is structured into **6 Progressive Completion Levels**.

---

### Level 0 — In-Kernel Observation & Cryptographic Evidence Fabric
> **Theme:** Real Kernel Telemetry, Zero Monolithic Daemons, Signed Evidence.

* **Components Borrowed:**
  * *From v1:* Aya/eBPF probe architecture and local test harness setup.
  * *From v2:* C-based in-kernel LSM/tracepoint hooks writing to BPF ring buffers; strictly isolated Rust Evidence Boundary daemon; Ed25519 per-node key generation.
  * *From v3:* Conceptual `Evidence` schema capturing process identity, namespace, socket, and raw observation.
* **Architecture & Mechanics:**
  * eBPF probes attached to `sched_process_exec`, `security_socket_connect`, and `commit_creds`.
  * The Rust Evidence Boundary reads kernel ring buffers, adds a monotonic sequence number and hardware timestamp, packages the observation into a canonical `Evidence` struct, and attaches a cryptographic signature.
* **Input $\rightarrow$ Output Contract:**
  * *Input:* Linux kernel syscalls and process execution events.
  * *Output:* Tamper-evident, signed `Evidence` records exposed over local domain socket (IPC).
* **Level 0 Verification / Demo:**
  * Run an unauthorized binary or reverse shell in a test container.
  * Prove via CLI that raw kernel events are captured with $<2\%$ CPU overhead and outputted as signed, byte-verifiable JSON/Bincode evidence streams.
* **Maturity / Deliverable Profile:** **Capstone Foundation / BTech Mid-Semester Checkpoint.**

---

### Level 1 — Contextual Topology & Continuous State Graph
> **Theme:** Moving from Alert Streams to Dynamic Entity-Relationship State.

* **Components Borrowed:**
  * *From v1:* Local detection engine and container-to-host correlation.
  * *From v2:* 8-stage pipeline normalization (Observation $\rightarrow$ Normalized Event $\rightarrow$ State Context).
  * *From v3:* **Tri-Graph Engine:** Reconstructing the **Asset Graph** (workloads, processes, databases), **Trust Graph** (SPIFFE identities, authorization policies), and **Causal/Dependency Graph** (which service talks to which).
* **Architecture & Mechanics:**
  * Ingests Level 0 local evidence and enriches it with Kubernetes API metadata and network namespace tracking.
  * The system constructs a live directed graph:
    $$\text{Process } P \longrightarrow \text{Pod } A \longrightarrow \text{Workload ID } I \longrightarrow \text{Socket } S \longrightarrow \text{Service } B$$
  * System state is tracked as continuous entities rather than isolated alert logs.
* **Input $\rightarrow$ Output Contract:**
  * *Input:* Signed `Evidence` stream + Kubernetes API watcher events.
  * *Output:* In-memory, continuously refreshed `SystemState` directed property graph.
* **Level 1 Verification / Demo:**
  * Launch a multi-tier microservice (e.g., frontend $\rightarrow$ auth $\rightarrow$ database).
  * Demonstrate in real time that starting/stopping pods or establishing network sockets updates the unified state graph within 50 milliseconds.
* **Maturity / Deliverable Profile:** **BTech Final / Core Capstone Demonstration.**

---

### Level 2 — Evidence-Independence Clustering & Resilient Peer Mesh
> **Theme:** Solving the "Voting on Truth" Problem via Mathematical Independence ($N_{\text{eff}}$).

* **Components Borrowed:**
  * *From v1:* Multi-node peer discovery and network messaging framework.
  * *From v2:* **Formal Evidence Independence Model ([DOC-05](file:///Users/arpit/projects/k-mesh/Docs/05_Evidence_Independence_Formal_Model.md)):** Pairwise dependence coefficient matrix $d(E_i, E_j)$; graph clustering for computing Effective Independent Evidence Count ($N_{\text{eff}} \le N$); Rust memory-safe Network Gateway.
  * *From v3:* Representation of distributed uncertainty, message delays, and conflicting observations across nodes.
* **Architecture & Mechanics:**
  * Nodes exchange signed evidence vectors across an mTLS mesh.
  * When multiple peers report anomalies about a workload, the C++ Assessment Engine computes their pairwise dependence based on:
    1. Sensor origin (same host or external network monitor).
    2. Detection mechanism (shared signature or independent behavioral anomaly).
    3. Forwarding path (shared proxy/gateway).
  * Alerts that share a common causal root or forwarder are clustered together. 10 duplicated alerts from 10 colluding containers yield $N_{\text{eff}} \approx 1.0$, preventing Sybil attacks.
* **Input $\rightarrow$ Output Contract:**
  * *Input:* Ingress stream of signed peer claims and local evidence.
  * *Output:* Corroborated `CompromiseAssessment` annotated with $N_{\text{eff}}$, confidence score, and independence audit matrix.
* **Level 2 Verification / Demo:**
  * **Adversarial Benchmark (`ATK-03` / Sybil Attack):** Launch 5 colluding compromised containers that spam identical false reports against a victim node.
  * Show that the system detects dependence, collapses $N = 5$ down to $N_{\text{eff}} = 1.1$, and refuses to trigger false containment.
* **Maturity / Deliverable Profile:** **MTech Thesis Core / Academic Research Contribution 1.**

---

### Level 3 — Cross-Domain Disturbance Analysis & Explainable Inference
> **Theme:** Unifying Security Attacks with System Failures and Performance Bottlenecks.

* **Components Borrowed:**
  * *From v1:* Modular rule-matching and attack categorization.
  * *From v2:* Security properties (`P1` to `P14`) and attack taxonomy (`ATK-01` to `ATK-16`).
  * *From v3:* **Unified Disturbance Theory:** Modeling attacks and operational failures through the same propagation machinery; Backward/Forward Root-Cause Reasoning; structured explainability chain.
* **Architecture & Mechanics:**
  * An eBPF privilege escalation event and an out-of-memory crash are both ingested as **disturbances**.
  * The C++ engine performs graph traversal across the Causal/Dependency Graph:
    * *Forward Propagation:* If Pod $X$ is compromised/degraded, what sensitive database or downstream service can be affected?
    * *Backward Root-Cause:* Trace unexpected high latency or unauthorized sockets back to the root container and process parent.
  * Every assessment generates an **Action Proposal** with an explicit explainability chain:
    $$\text{Evidence } (E_1, E_2) \longrightarrow \text{Inference } I_1 \longrightarrow \text{Affected Blast Radius } R_1 \longrightarrow \text{Action Proposal } A_1$$
* **Input $\rightarrow$ Output Contract:**
  * *Input:* `CompromiseAssessment` or `FailureEvent` on the state graph.
  * *Output:* Formally reasoned `ActionProposal` detailing candidate interventions, target nodes, and estimated blast radius.
* **Level 3 Verification / Demo:**
  * Simulate two simultaneous events: (1) an SQL injection / reverse shell on Web Pod A, and (2) a memory leak on Service B.
  * Show that the engine traces both along the dependency graph, highlights downstream assets at risk, and outputs explainable action proposals without manual operator investigation.
* **Maturity / Deliverable Profile:** **Advanced Research / Systems Engineering Milestone.**

---

### Level 4 — Counterfactual Simulation & Bounded Target-Side Authorization
> **Theme:** Safe Containment: Balancing Security Benefit vs. Operational Downtime.

* **Components Borrowed:**
  * *From v1:* Automated containment actuators (cgroup freeze, network drop).
  * *From v2:* **Authorization Domain & Target-Side Revalidation:** Proposal $\rightarrow$ Capability Token; target node independently verifies capability, nonce, TTL, and local blast-radius policy before acting; partition survival.
  * *From v3:* **Counterfactual "What-If" Simulation:** Predicting $P(S_{\text{next}} \mid S_{\text{curr}}, E, A)$; Multi-Objective Action Evaluation (maximizing security while minimizing downtime and latency impact).
* **Architecture & Mechanics:**
  * When an `ActionProposal` (e.g., "Isolate Pod B") is generated:
    1. The simulation engine clones the local dependency graph and models the counterfactual state: *Does isolating Pod B cause total service failure for 10,000 users?*
    2. The Multi-Objective Optimizer evaluates:
       $$\text{Score} = \alpha \cdot (\Delta \text{Security}) - \beta \cdot (\Delta \text{Availability Cost}) - \gamma \cdot (\text{Irreversibility})$$
    3. If the score exceeds policy thresholds, the Rust Authorization Domain mints a signed, time-bounded **Capability Token** (valid for 30 seconds, narrowly scoped to Pod B's network namespace).
    4. The Target Node receives the token, independently verifies the signature, verifies that the container exists locally, and executes a reversible cgroup throttle or packet drop.
* **Input $\rightarrow$ Output Contract:**
  * *Input:* `ActionProposal` + Global Policy constraints.
  * *Output:* Cryptographic `CapabilityToken` + Target-side enforcement execution record.
* **Level 4 Verification / Demo:**
  * Trigger a ransomware simulation on a non-critical worker vs. a critical database.
  * Demonstrate that for the non-critical worker, the system immediately isolates it ($Score > \text{threshold}$). For the critical database, counterfactual simulation warns of total system blackout, escalating to human approval (Tier 4) while applying non-destructive packet rate-limiting.
* **Maturity / Deliverable Profile:** **Conference Publication Standard / Top-Tier Research Paper.**

---

### Level 5 — Closed-Loop Autonomous Mesh & Interactive Control Fabric
> **Theme:** Full Self-Adaptive Operation, Graduated Autonomy, and Visual Operator Control.

* **Components Borrowed:**
  * *From v1:* Interactive React/TypeScript/Vite Dashboard, operator override console, end-to-end multi-node demo scripts.
  * *From v2:* Complete 16-attack experimental evaluation harness (`ATK-01` to `ATK-16`) and baseline comparisons (`B0` to `B3`).
  * *From v3:* **5-Tier Graduated Autonomy:**
    * *Tier 0:* Passive observability & telemetry enrichment.
    * *Tier 1:* Safe, non-intrusive actions (increase audit logs, trace syscalls).
    * *Tier 2:* Reversible local interventions (temporary socket block, cgroup throttle).
    * *Tier 3:* High-impact actions (kill PID, isolate pod, revoke SPIFFE token).
    * *Tier 4:* Human-gated actions (cluster repartitioning, node drain).
* **Architecture & Mechanics:**
  * The mesh runs continuously across distributed nodes.
  * Local hosts maintain autonomy during network splits: if a node is disconnected from the cluster, it continues local Tier 1–2 defenses autonomously while freezing cluster-wide Tier 3–4 actions.
  * The Web Dashboard connects via secure WebSocket, rendering:
    * Live 3D/2D force-directed topology of the Asset & Trust graphs.
    * Live $N_{\text{eff}}$ independence clusters during an attack.
    * Counterfactual preview slider ("Show system state if Pod X is isolated").
    * Single-click emergency operator override and policy tuning.
* **Input $\rightarrow$ Output Contract:**
  * *Input:* Entire live distributed infrastructure state and adversarial attacks.
  * *Output:* Continuously adapting, self-defending mesh with auditable logs and visual dashboard.
* **Level 5 Verification / Demo:**
  * **The Grand Final Demonstration:** Run a 5-node cluster subjected to simultaneous network partition, sybil spoofing attack, and an active container escape exploit.
  * Show that the mesh survives the partition, discards false alerts using $N_{\text{eff}}$, autonomously contains the escape on the target node without breaking unrelated services, and updates the operator dashboard in real time.
* **Maturity / Deliverable Profile:** **Production-Ready Prototype / Venture or Grand Thesis Defense.**

---

## 3. Technology Stack & Language Compartmentalization

| Component / Layer | Primary Language | Supporting Libraries / Tools | Architectural Role |
| :--- | :--- | :--- | :--- |
| **In-Kernel Sensors** | **C / eBPF** | Libbpf, Linux 5.15+ LSM Hooks | Ring buffer ingestion, zero-overhead kernel observation |
| **Evidence & Gateways** | **Rust** | Tokio, Ring, Ed25519-dalek, Tonic (gRPC) | Memory-safe hostile input parsing, signing, sequence stamping |
| **State & Reasoning** | **C++ (or Rust)** | Boost.Graph / Petgraph, nlohmann/json | High-throughput graph traversal, $N_{\text{eff}}$ matrix algebra |
| **Authorization Domain** | **Rust** | Cedar / Open Policy Agent (OPA), Rustls | Bounded capability token generation, target-side validation |
| **Enforcement Layer** | **C / Rust** | Netlink, Cgroups v2, iptables/nftables | Finite typed containment actions with strict TTL timeouts |
| **Operator UI** | **TypeScript** | React, Vite, D3.js / Cytoscape.js, TailwindCSS | Real-time graph visualization and counterfactual control |

---

## 4. Summary of Value: Why This Hypothetical Project Succeeds

1. **It Avoids the Naive Trap of v1:** It does not rely on flawed consensus voting or monolithic agents.
2. **It Avoids the Alert-Tunnel-Vision of v2:** It does not treat security as just an eBPF alert pipeline; it models whole-system state and balances security against availability.
3. **It Avoids the Over-Abstraction Trap of v3:** By grounding ARGUS's grand vision in concrete C/eBPF code, Rust boundaries, and clear Level 0–5 deliverable gates, it remains entirely buildable and demonstrable.
