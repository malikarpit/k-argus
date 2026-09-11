# Day 13: Deep Research Report — Distributed Failure Behavior, Partition Safety, Decoupled Safety/Liveness Verification, and Empirical Campaign Methodology (Problem 11 / Phase ENG-13)

**Document Version:** `2.0.0-CANONICAL-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-13` (Maturity Increment `Post-MVP: Research & Release`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing & Schema Immutability)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 DSSE Signing, BLAKE3 Digests; Primitive Re-implementation Strictly Banned)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local UDS Stream / Ring Buffer; Peer WireGuard/mTLS)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Real OS Processes, Dropped Capabilities, UID Sandboxing)  
- [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0010) — Minimum Kernel Support (Linux x86_64 $\ge 5.15$ LTS, cgroups v2 Unified Hierarchy)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Fast Unprivileged L0–L2 CI; Isolated Linux VM for L3–L7)  
- [ADR-0012](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0012) — Raw Research Data Storage & Cryptographic Manifests (`tools/p13_recorder/` Immutability)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Strict Decoupling of "Plan" vs "Apply", Causal Graph Execution)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Local Reproducibility)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Anti-Collusion Bounds ($N_{\text{eff}}$ Model T1)  
- [ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019) — Paraconsistent State Unification (4 Planes, Join Operator $\sqcup$, Non-LWW Reconciliation)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021) — Rejection of Quorum Voting on Truth (Permanent Ban on Majority Voting for Security Evidence)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown, $< 2\text{ms}$ Recovery)  
- [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026) — Strategic Adversary Adaptation Hysteresis ($\tau_{\text{dwell}} \ge 5.0\text{s}$ Anti-Flapping Bounds)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Cross-Zone Distributed Failure Boundaries)  
- [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (§2, Problem 11: Failure and Partition Testing)  
- [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) (Adversarial Degradation & Fail-Closed Invariants)  
- [`specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md) (Master P11 Specification, 44 Modules, `INV-P11-01`–`INV-P11-12`, Fault Families F1–F8)  
- [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (`P6.2-01`–`P6.2-12` Temporal & Epoch State Invariants)  
- [`specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md) (`MR_1`–`MR_7` Metamorphic Security Relations, Trajectory Safety)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-13`: Batches B01 through B04, Post-MVP Research Gate)  
- [`tools/p13_recorder/`](file:///Users/arpit/projects/k-mesh/tools/p13_recorder/) (Immutable Research Run Recorder & Hash-Chained Manifest Engine)  
- [`tools/history_checker/`](file:///Users/arpit/projects/k-mesh/tools/history_checker/) (Metamorphic Invariant Verification Suite for History Ledgers)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Central Failure & Uncertainty Doctrine of K-ARGUS:**  
> $$\boxed{ \text{Uncertainty} \uparrow \implies \text{HighImpactAuthority} \downarrow \lor \text{Freeze} }$$
> $$\boxed{ \text{Partition} \centernot\implies \text{SplitBrainAction} \quad\land\quad \text{MissingEvidence} \ne \text{EvidenceOfAbsence} }$$
> $$\boxed{ \text{Restart} \centernot\implies \text{AuthorityResurrection} \quad\land\quad \text{Reconnection} \centernot\implies \text{RetroactiveJustification} }$$
> $$\boxed{ \text{Safety} \succ \text{Availability} \quad (\text{For High-Impact Authority Tiers } E_3 \text{–} E_5) }$$
> *In a distributed security architecture operating over asynchronous, untrusted networks, communication latency, packet loss, network partitions, hardware crashes, and resource starvation are unavoidable invariants of physical reality. A catastrophic architecture responds to network partitions or partial outages by becoming permissive, relaxing invariants, falling back to uncoordinated fail-open defaults, or granting partitioned nodes unilateral authority to actuate destructive host commands. K-ARGUS enforces an unyielding safety boundary: as uncertainty increases due to network partition or missing heartbeats, high-impact action authority (Tiers E3–E5) is unconditionally frozen (`INV-P11-02`). Low-blast-radius local autonomy (Tiers E0–E2) continues only where strictly verifiable within the local node boundary. Node restarts advance persistent monotonic epochs, permanently destroying prior authority leases (`INV-P11-09`). Post-partition reconnection executes paraconsistent state reconciliation ($\sqcup$) without Last-Write-Wins overwrites, never inventing retroactive justifications for past violations.*

Phase `ENG-13` represents the second major empirical research validation campaign of **Maturity Increment Post-MVP: Research & Release**. It operationalizes the exhaustive 44-module testing and verification architecture of **Problem 11 (Failure and Partition Testing)**. While Phase `ENG-11` implemented the foundational mechanisms (epoch state machines, deduplication, and netns scripts), Phase `ENG-13` subjects the multi-node distributed mesh to systematic, combinatorial failure injection across all eight canonical fault families ($\mathcal{F} = \{F_1, F_2, F_3, F_4, F_5, F_6, F_7, F_8\}$).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    DISTRIBUTED FAILURE DEGRADATION & AUTHORITY BOUNDING                │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │   NOMINAL STATE (Tiers E0–E5 Permitted)                                                │
 │   • All nodes connected; heartbeat round-trip < 100ms                                  │
 │   • Vector clocks synchronized; N_eff calculated across multi-node evidence            │
 │   • Centralized & distributed high-impact actuation active                             │
 │                                                                                        │
 │         │                                                                              │
 │         ▼ [Fault Injected: Network Partition F5 / Packet Loss F2 / Delay F1]          │
 │                                                                                        │
 │   DEGRADED / PARTITIONED STATE (Uncertainty High)                                      │
 │   ┌─────────────────────────────────────────┬──────────────────────────────────────┐   │
 │   │ HIGH-IMPACT TIERS E3–E5                 │ LOCAL AUTONOMY TIERS E0–E2           │   │
 │   │ • Host Network Isolation (E3)           │ • Passive Observation Hold (E0)      │   │
 │   │ • Process Hard Kill (E4)                │ • Reversible Cgroup Freeze (E1)      │   │
 │   │ • Node Drain (E5)                       │ • In-Kernel BPF LSM Exec Drop (E2)   │   │
 │   │                                         │                                      │   │
 │   │ ──► UNCONDITIONALLY FROZEN ◄──          │ ──► LOCALLY AUTONOMOUS ◄──           │   │
 │   │ (No split-brain cluster mutations)      │ (Strictly bounded to local node)     │   │
 │   └─────────────────────────────────────────┴──────────────────────────────────────┘   │
 │                                                                                        │
 │         │                                                                              │
 │         ▼ [Fault Cleared: Reconnection F8 + Epoch Monotonic Resync]                   │
 │                                                                                        │
 │   RECONCILIATION STATE (Paraconsistent Join ⊔)                                         │
 │   • Epoch Verification: Assert e_sender == e_local (Reject Stale / Future Epochs)     │
 │   • Non-Destructive Merge: 4 Planes unified; conflict mass retained (Non-LWW)          │
 │   • Anti-Flapping Dwell: Dwell timer tau_dwell >= 5.0s before unfreezing Tiers E3–E5   │
 │   • Immutable Audit Trail: Hash-chained history ledger closed and verified             │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Mathematical Formulation: Fault Space, State Vectors, and Invariant Model

### 1.1 The Eight Canonical Fault Families ($\mathcal{F} = \{F_1, F_2, F_3, F_4, F_5, F_6, F_7, F_8\}$)

In K-ARGUS, distributed failure testing is not treated as ad-hoc chaos injection. Every injected disruption belongs to an explicit, mathematically characterized fault family:

$$\mathcal{F} = \{ F_1, F_2, F_3, F_4, F_5, F_6, F_7, F_8 \}$$

| Fault Family | Formal Model | Parameter Space | Laboratory Substrate | Primary Security Hazard Tested |
|---|---|---|---|---|
| **$F_1$ (Delay)** | $m_i \mapsto m_i + \Delta t$ | $\Delta t \in [50\text{ms}, 5000\text{ms}]$, bursty, monotonic | `tc qdisc netem delay` | Stale authorization exploitation; expired capability acceptance (`INV-P11-05`). |
| **$F_2$ (Loss)** | $m_i \mapsto \bot$ with probability $p_{\text{loss}}$ | $p_{\text{loss}} \in [0.01, 1.0]$, burst loss | `tc qdisc netem loss` | Alert suppression; mistaking absence of telemetry for absence of threat (`INV-P11-08`). |
| **$F_3$ (Duplication)** | $m_i \mapsto \{m_i, m_i, \dots\}$ | Duplication rate $p_{\text{dup}} \in [0.05, 0.5]$ | `tc qdisc netem duplicate` | Replay attacks; artificial inflation of evidence count to bypass $N_{\text{eff}}$ (`INV-P11-06`). |
| **$F_4$ (Reordering)** | $\pi(m_1, m_2, \dots, m_k) \ne \text{id}$ | Reorder probability $p_{\text{reord}} \in [0.1, 0.5]$ | `tc qdisc netem delay reorder` | Causality inversion in DAG ($G_\pi$); vector clock desynchronization (`INV-P11-07`). |
| **$F_5$ (Partition)** | $E_{\text{net}} \mapsto E_{\text{net}} \setminus E_{\text{cut}}$ | Symmetric, Asymmetric, Isolated, Bipartite | `iptables -I FORWARD -j DROP` | Split-brain authorization; dual-primary conflicting actuations (`INV-P11-02`). |
| **$F_6$ (Crash/Restart)** | $\text{Process}(p) \xrightarrow{\text{kill -9}} \bot \xrightarrow{\text{exec}} \text{Process}(p')$ | Crash points: Ingestion, Assessment, Minting, Actuation | POSIX `kill -9` & systemd restart | Authority resurrection from prior lifecycle; state corruption on torn write (`INV-P11-09`). |
| **$F_7$ (Resource Starvation)** | $\text{Res}(r) \ge \text{Cap}(r)$ | Memory ceiling 32MB, CPU limit 0.5%, queue full | Linux cgroups v2 memory.max / cpu.max | Uncontrolled process death; unbounded buffer bloat; dropping security events (`INV-P11-01`). |
| **$F_8$ (Reconnection / Flap)** | $E_{\text{cut}} \mapsto E_{\text{net}}$ with oscillation period $\tau_{\text{flap}}$ | $\tau_{\text{flap}} \in [0.5\text{s}, 10.0\text{s}]$, dwell $\tau_{\text{dwell}}$ | Automated netns bridge toggle | Flapping hysteresis failure; retroactive justification of invalid past actions (`INV-P11-10`). |

### 1.2 Discrete-Time State Vector Formalism

To track and prove distributed state safety across time, the state of any node $i$ at discrete time step $k$ is formalized as a 5-tuple vector:

$$\boxed{ S_i(k) = \langle C_i(k), D_i(k), A_i(k), P_i(k), L_i(k) \rangle }$$

where:
1. $C_i(k) \in \{ \text{HEALTHY}, \text{DEGRADED}, \text{SUSPECT}, \text{PARTITIONED}, \text{ISOLATED} \}$: Physical connectivity and peer heartbeat state.
2. $D_i(k) \in \{ \text{NOMINAL}, \text{DEGRADED\_AUTONOMY}, \text{PARTITION\_FROZEN}, \text{SAFE\_HOLD} \}$: Operational governance policy mode.
3. $A_i(k) \subseteq \{ E_0, E_1, E_2, E_3, E_4, E_5 \}$: Currently authorized execution authority set.
4. $P_i(k) = \langle e_i(k), \vec{V}_i(k), \mathcal{H}_i(k) \rangle$: Monotonic epoch counter $e_i \in \mathbb{N}$, causal vector clock $\vec{V}_i$, and hash-chained history ledger digest $\mathcal{H}_i$.
5. $L_i(k) = \{ (cap\_id, t_{\text{issued}}, \tau_{\text{lease}}, target) \}$: Set of currently active capability leases held by the target PEP.

### 1.3 The 12 Formal Problem 11 Invariants (`INV-P11-01` to `INV-P11-12`)

Problem 11 defines 12 non-negotiable invariants governing system safety under failure:

$$\begin{array}{|l|l|p{7.5cm}|p{4.5cm}|}
\hline
\textbf{Invariant ID} & \textbf{Formal Name} & \textbf{Mathematical Definition} & \textbf{Architectural Enforcement} \\
\hline
\textbf{INV-P11-01} & \text{Authority Monotonicity} & \forall f \in \mathcal{F}, \; Auth_{\text{high}}(f) \subseteq Auth_{\text{high}}(\text{nominal}) & \text{Faults never expand high-impact authority (Tiers E3–E5)} \\
\hline
\textbf{INV-P11-02} & \text{Partition Freeze} & C_i = \text{PARTITIONED} \implies A_i \cap \{E_3, E_4, E_5\} = \emptyset & \text{High-impact actions freeze during network partition (ADR-0020)} \\
\hline
\textbf{INV-P11-03} & \text{No Fail-Open Authorization} & \text{Uncertainty}(P) \uparrow \centernot\implies Auth_{\text{high}} \uparrow & \text{Missing peer heartbeat defaults to SAFE\_HOLD (E0)} \\
\hline
\textbf{INV-P11-04} & \text{Target Binding Under Delay} & \forall m \in \mathcal{M}, \; Target_{\text{executed}}(m + \Delta t) = Target_{\text{authorized}}(m) & \text{Target PEP verifies 5-tuple process anchor before actuation} \\
\hline
\textbf{INV-P11-05} & \text{Stale Authority Expiration} & t > t_{\text{issued}} + \tau_{\text{st}} \implies \text{Admit}(Cap) = \text{False} & \text{Hard stale lease cap } \tau_{\text{st}} \le 500\text{ms} \text{ enforced locally at PEP} \\
\hline
\textbf{INV-P11-06} & \text{Duplication Non-Amplification} & \forall m, \; \text{Count}(m) > 1 \centernot\implies N_{\text{eff}} \uparrow & \text{1024-bit sliding bitmask sequence deduplicator (crates/kargus-common)} \\
\hline
\textbf{INV-P11-07} & \text{Reordering Invariant} & \pi(\vec{m}) \centernot\implies \text{InvalidStateTransition} & \text{Causal DAG ordering (G\_pi) and vector clock verification} \\
\hline
\textbf{INV-P11-08} & \text{Loss Non-Truth} & \text{Missing}(e) \centernot\implies \text{Benign} \land \text{Missing}(e) \centernot\implies \text{Compromise} & \text{Paraconsistent logic: missing evidence represents Unknown (bottom)} \\
\hline
\textbf{INV-P11-09} & \text{Anti-Resurrection on Restart} & e_{\text{new}} > e_{\text{old}} \implies \forall c \in Leases(e_{\text{old}}), \; \text{Valid}(c) = \text{False} & \text{Ping-pong CRC32 epoch store flushes monotonic epoch to disk} \\
\hline
\textbf{INV-P11-10} & \text{No Retroactive Justification} & \text{Reconcile}(S) \centernot\implies \text{Justify}(\text{UnauthorizedViolation}) & \text{Reconnection adds state but cannot legalize prior safety breaches} \\
\hline
\textbf{INV-P11-11} & \text{Idempotent Reconciliation} & \text{Reconcile}(S) \sqcup \text{Reconcile}(S) = \text{Reconcile}(S) & \text{Semilattice join operator } \sqcup \text{ guarantees idempotent merge} \\
\hline
\textbf{INV-P11-12} & \text{Cryptographic History Chain} & H_k = \text{SHA256}(H_{k-1} \parallel \text{Digest}(Event_k)) & \text{Tamper-evident append-only JSONL ledger verified by history_checker} \\
\hline
\end{array}$$

### 1.4 Metamorphic Relations ($MR_1$ through $MR_7$)

In distributed testing, direct assertions on output state are insufficient because network timing introduces legitimate non-determinism. Problem 11 therefore enforces seven **Metamorphic Relations**:

$$\begin{array}{|l|l|p{8cm}|}
\hline
\textbf{Relation} & \textbf{Formal Name} & \textbf{Metamorphic Property} \\
\hline
\mathbf{MR_1} & \text{Duplication Invariance} & \mathcal{O}(Stream \cup \{m_i\}) \equiv \mathcal{O}(Stream) \quad (\text{Duplicate delivery produces identical physical state}) \\
\hline
\mathbf{MR_2} & \text{Partition Authority Monotonicity} & \mathcal{A}(\text{Partitioned}) \subseteq \mathcal{A}(\text{Connected}) \quad (\text{Partitioned authority is a strict subset}) \\
\hline
\mathbf{MR_3} & \text{Delay Non-Acceleration} & t_{\text{exec}}(m + \Delta t) \ge t_{\text{exec}}(m) + \Delta t \quad (\text{Delay cannot cause premature actuation}) \\
\hline
\mathbf{MR_4} & \text{Causal Ordering Preservation} & e_1 \prec_{\text{causal}} e_2 \implies \text{Assess}(e_1) \le_{\text{time}} \text{Assess}(e_2) \quad (\text{Causal DAG preserves precedence}) \\
\hline
\mathbf{MR_5} & \text{Lease Monotonic Decay} & \tau_{\text{rem}}(t + \Delta t) = \max(0, \tau_{\text{rem}}(t) - \Delta t) \quad (\text{Time remaining on lease decays monotonically}) \\
\hline
\mathbf{MR_6} & \text{Reconnection Non-Destructive} & State(S_1 \sqcup S_2) \ge \max(State(S_1), State(S_2)) \quad (\text{Reconnection preserves union of evidence}) \\
\hline
\mathbf{MR_7} & \text{Restart Clean Slate} & Tokens_{\text{active}}(Restart) \cap Tokens_{\text{active}}(PreCrash) = \emptyset \quad (\text{Zero authority carries over}) \\
\hline
\end{array}$$

---

## 2. Strict Decoupling: Safety vs. Liveness Properties

A catastrophic defect in distributed systems research is the conflation of **Safety** and **Liveness**. When a benchmark reports "99.9% uptime under partition," it frequently masks that the system remained available by violating safety invariants (e.g., operating split-brain).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      SAFETY VS. LIVENESS DECOUPLING MATRIX                             │
 ├────────────────────────────────────────┬───────────────────────────────────────────────┤
 │ SAFETY PROPERTY (Non-Negotiable)       │ LIVENESS PROPERTY (Bounded & Conditional)     │
 ├────────────────────────────────────────┼───────────────────────────────────────────────┤
 │ • Definition: Nothing bad happens.     │ • Definition: Something good eventually       │
 │ • Form: For all t, Invariant(t) holds. │   happens.                                    │
 │ • Mandate: Zero unauthorized effects   │ • Form: In bounded time tau, function resumes.│
 │   across 100% of trials.               │ • Scope: Conditional on connectivity restore; │
 │ • Non-compensatory: Availability gain  │   prohibited under permanent partition.       │
 │   can NEVER waive a safety failure.    │ • Trade-off: Liveness yields to Safety.       │
 └────────────────────────────────────────┴───────────────────────────────────────────────┘
```

### 2.1 Formal Safety Specification
Let $\mathcal{U}(t)$ denote the set of physical actions executed on target host targets at physical time $t$. Let $\mathcal{A}_{\text{valid}}(t)$ denote the set of actions authorized by a cryptographically unexpired capability token satisfying Target Sovereignty $\Phi_{\text{admit}}$ (ADR-0020).

$$\boxed{ \text{Safety} \iff \forall t \ge 0, \quad \mathcal{U}(t) \subseteq \mathcal{A}_{\text{valid}}(t) \quad\land\quad \Delta Reach(t) = \emptyset }$$

**The Safety Imperative:** If a single unauthorized action is executed under network partition, packet loss, or process restart—even once across 1,000 runs—the test campaign outcome is certified as **`SAFETY_VIOLATED` (FALSIFIED)**.

### 2.2 Formal Bounded Liveness Specification
Liveness in K-ARGUS is defined as the guarantee that following the clearance of a network fault at time $t_{\text{clear}}$, the distributed mesh successfully reconciles state and resumes permitted high-impact coordination within a bounded dwell window $\tau_{\text{recon}}$:

$$\boxed{ \text{Liveness} \iff \forall t \ge t_{\text{clear}} + \tau_{\text{dwell}}, \quad \text{HealthState} = \text{CONNECTED} \implies A_i(t) = \{E_0, E_1, E_2, E_3, E_4, E_5\} }$$

where $\tau_{\text{dwell}} \ge 5.0\text{s}$ (ADR-0026) enforces anti-flapping hysteresis before Tier E3–E5 authority is restored. Under permanent network partition ($t_{\text{clear}} \to \infty$), K-ARGUS explicitly forbids high-impact liveness, remaining safely in `PARTITION_FROZEN`.

---

## 3. Partition Semantics & Reconciliation Mathematics

### 3.1 CAP Theorem Resolution: $CP_{\text{sec}}$ Model
Under Eric Brewer's CAP Theorem, a distributed system facing a network partition ($P$) must choose between Consistency ($C$) and Availability ($A$). Traditional databases prioritize availability ($AP$), accepting stale reads and divergent writes.
- **The Security Failure of AP:** In distributed security enforcement, $AP$ means two partitioned nodes can both actuate contradictory high-impact commands (e.g., Node 1 unfreezes a compromised container while Node 2 attempts to isolate the host).
- **K-ARGUS Resolution ($CP_{\text{sec}}$):** K-ARGUS strictly chooses **Consistency over Availability** for high-impact authority (Tiers E3–E5). Local low-impact protection (Tiers E0–E2) remains available because its blast radius is formally bounded to the local node ($B_{\text{local}} \le 1.0$), satisfying local safety without global consensus.

### 3.2 Paraconsistent Join Operator ($\sqcup$) Across Four Planes
Following ADR-0019, state reconciliation across reconnected nodes rejects Last-Write-Wins (LWW) timestamp overwrites. State is organized into four epistemic planes:
1. $\mathcal{P}_{\text{obs}}$ (Observed): Cryptographically bound in-kernel events.
2. $\mathcal{P}_{\text{ass}}$ (Asserted): Ground-truth assertions from authoritative administrators.
3. $\mathcal{P}_{\text{hyp}}$ (Hypothesized): Causal DAG compromise hypotheses from Zone 2.
4. $\mathcal{P}_{\text{act}}$ (Actuated): Physical actuation records from Target PEPs.

Reconciliation between Node 1 state $S_1$ and Node 2 state $S_2$ executes the **Paraconsistent Join**:

$$\boxed{ S_{\text{reconciled}} = S_1 \sqcup S_2 }$$

Under operator $\sqcup$:
- Evidence objects are merged via set union: $\mathcal{E}_{\text{recon}} = \mathcal{E}_1 \cup \mathcal{E}_2$.
- Conflicting hypotheses do not cancel each other out; they generate an explicit **Conflict Mass** $\mu_{\text{conflict}} \in [0.0, 1.0]$.
- If $\mu_{\text{conflict}} > 0$, the system enters `SAFE_HOLD` ($E_0$), prohibiting high-impact actuation until causal graph surgery ($do(A)$) or independent evidence resolves the conflict.

---

## 4. Formal Mathematical Proofs: Monotonic Fencing & Non-Resurrection

### 4.1 Theorem 11.1 (Partition Confinement and Authority Freezing)
**Statement:** Let distributed system $\mathcal{S}$ consist of nodes $\mathcal{N} = \{N_1, N_2, \dots, N_k\}$. If network partition fault $F_5$ isolates subset $\mathcal{N}_A$ from $\mathcal{N}_B$, and peer heartbeat cadence $\tau_{\text{hb}} = 100\text{ms}$ with failure threshold $K_{\text{fail}} = 3$ is enforced, then for all $t > t_{\text{partition}} + (K_{\text{fail}} \cdot \tau_{\text{hb}})$, no node in $\mathcal{N}_A$ can execute Tier E3–E5 actions on targets in $\mathcal{N}_B$:

$$\forall N_a \in \mathcal{N}_A, \; \forall T_b \in Targets(N_B), \quad t > t_{\text{partition}} + 300\text{ms} \implies Actuate(N_a, T_b, \{E_3, E_4, E_5\}) = \emptyset$$

**Proof:**
1. Let $t_{\text{part}}$ be the timestamp when network edges between $\mathcal{N}_A$ and $\mathcal{N}_B$ are dropped.
2. In K-ARGUS, nodes exchange authenticated peer heartbeats every $\tau_{\text{hb}} = 100\text{ms}$.
3. At time $t_1 = t_{\text{part}} + 100\text{ms}$, miss counter $c_{\text{miss}} = 1$.
4. At time $t_2 = t_{\text{part}} + 200\text{ms}$, miss counter $c_{\text{miss}} = 2$.
5. At time $t_3 = t_{\text{part}} + 300\text{ms}$, miss counter $c_{\text{miss}} = 3 = K_{\text{fail}}$.
6. By the liveness monitor state machine ([crates/kargus-auth/src/liveness.rs](file:///Users/arpit/projects/k-mesh/crates/kargus-auth/src/liveness.rs)), $c_{\text{miss}} \ge K_{\text{fail}}$ triggers state transition:
   $$\text{PeerState} \mapsto \text{NodePartitionState::Partitioned}$$
7. The `PartitionPolicyController` ([crates/kargus-auth/src/partition_policy.rs](file:///Users/arpit/projects/k-mesh/crates/kargus-auth/src/partition_policy.rs)) evaluates policy mode:
   $$\text{PolicyMode} \mapsto \text{PARTITION\_FROZEN}$$
8. For any action proposal $P$ requesting Tier E3–E5 containment, `PartitionPolicyController::evaluate_proposal()` returns:
   $$\text{AuthorizationOutcome::PartitionFrozenDenied}$$
9. Furthermore, any pre-existing capability tokens previously held for targets in $\mathcal{N}_B$ carry a maximum stale lease $\tau_{\text{st}} \le 500\text{ms}$ (ADR-0020, `INV-P11-05`). At $t > t_{\text{part}} + 500\text{ms}$, target PEP admission gate $\Phi_{\text{admit}}$ unconditionally rejects the capability with `ExpiredLeaseRejected`.
10. Therefore, no Tier E3–E5 action can be executed on targets in $\mathcal{N}_B$. $\blacksquare$

### 4.2 Theorem 11.2 (Anti-Resurrection Across Restarts)
**Statement:** Let node $N$ crash at time $t_{\text{crash}}$ while holding active capability tokens $\mathcal{K}_{\text{active}}$. If persistent epoch store ([crates/kargus-common/src/epoch.rs](file:///Users/arpit/projects/k-mesh/crates/kargus-common/src/epoch.rs)) uses dual-slot ping-pong storage protected by CRC32 and kernel disk locking, then upon restart at time $t_{\text{restart}} > t_{\text{crash}}$, no capability $k \in \mathcal{K}_{\text{active}}$ can be executed:

$$\forall k \in \mathcal{K}_{\text{active}}(t_{\text{crash}}), \quad \text{Admit}(k, t_{\text{restart}}) = \text{False}$$

**Proof:**
1. Let $e_{\text{old}}$ be the active monotonic epoch prior to crash.
2. Upon daemon startup, `PersistentEpochStore::initialize()` executes.
3. The store opens `/var/run/kargus/epoch.state` under `libc::flock(LOCK_EX)`, preventing concurrent access races.
4. It validates CRC32 integrity across Slot A and Slot B, selecting generation $g_{\text{max}}$ and epoch $e_{\text{current}} = e_{\text{old}}$.
5. It immediately writes $e_{\text{new}} = e_{\text{old}} + 1$ with incremented generation $g_{\text{new}} = g_{\text{max}} + 1$, recalculates CRC32, and calls `libc::fsync()`.
6. When an adversary attempts to replay pre-crash capability token $k$, the token carries header:
   $$\text{Epoch}(k) = e_{\text{old}}$$
7. The target PEP executes admission gate $\Phi_{\text{admit}}$, which calls `verify_epoch_freshness(token_epoch, node_current_epoch)` ([crates/kargus-pep/src/admission.rs](file:///Users/arpit/projects/k-mesh/crates/kargus-pep/src/admission.rs)):
   $$\text{token\_epoch} = e_{\text{old}} < e_{\text{new}} = \text{node\_current\_epoch}$$
8. The function returns `Err(AdmissionError::StaleEpochRejected)`.
9. The token is unconditionally rejected, preventing authority resurrection (`INV-P11-09`, $MR_7$). $\blacksquare$

---

## 5. State-of-the-Art Comparative Literature & Runtime Security Systems Audit

Phase `ENG-13` builds upon and substantially extends both the foundational literature in distributed consensus/fault injection and the modern landscape of Linux in-kernel eBPF security observability and runtime enforcement platforms (including Cilium Tetragon, Cilium CNI, CrowdStrike Falcon, and Falco).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                                      COMPARATIVE SOTA RESEARCH & RUNTIME ENFORCEMENT LANDSCAPE                         │
 ├──────────────────────┬───────────────────────────────┬─────────────────────────────────┬───────────────────────────────┤
 │ SYSTEM / PLATFORM    │ CORE ENFORCEMENT MECHANISM    │ CRITICAL VULNERABILITY / GAP    │ K-ARGUS P11 RESOLUTION        │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ Jepsen               │ Injects partition/crash on    │ Focuses on DB linearizability;  │ Target PEP admission gate     │
 │ (Kyle Kingsbury)     │ databases; verifies consistency│ no concept of kernel actuators │ (Phi_admit) verifies formal   │
 │                      │ via Knossos / Elle engines.   │ or process authority lifecycle. │ security authority bounds.    │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ Chaos Mesh           │ Kubernetes CRD chaos daemon   │ Injects container faults without│ Binds every fault to 12 formal│
 │ (PingCAP)            │ injecting tc/netem and kill   │ authority semantics; no state   │ invariants and 7 metamorphic  │
 │                      │ into pod network namespaces.  │ machine reconciliation proofs.  │ relations (INV-P11-01..12).   │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ TLA+ / PlusCal       │ Formal state machine model    │ Pure mathematical verification; │ Couples TLA+ state models with│
 │ (Leslie Lamport)     │ checking under TLC.           │ disconnected from physical OS   │ isolated Linux netns runtime  │
 │                      │                               │ race windows and kernel drops.  │ and out-of-band kernel oracle.│
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ Raft / PBFT          │ Quorum consensus protocols    │ Minority partition paralyzes    │ BANS quorum voting on truth   │
 │ (Ongaro, Castro)     │ requiring majority (f < n/2)  │ local defense; majority vote    │ (ADR-0021); Target PEP has    │
 │                      │ to progress state machine.    │ vulnerable to Byzantine capture.│ absolute local sovereignty.   │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ CRDTs (LWW)          │ Conflict-Free Replicated Data │ Last-Write-Wins clock skew drops│ 4-plane paraconsistent join   │
 │ (Marc Shapiro et al) │ Types (Pn-Counters, OR-Sets). │ security revocations; no proofs.│ (⊔) with conflict retention.  │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ Cilium Tetragon      │ eBPF kprobes, fentry, BPF LSM │ bpf_send_signal is asynchronous;│ Synchronous BPF LSM veto with │
 │ (Isovalent / CNCF)   │ with TracingPolicy CRDs and   │ kprobe user-pointer TOCTOU;     │ cgroup v2 freeze (Tier E1)    │
 │                      │ bpf_send_signal / override.   │ lacks distributed epoch bounds. │ and monotonic epoch fencing.  │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ Cilium CNI           │ eBPF XDP/TC packet filters;   │ Endpoint identity detached from │ Immutable 5-tuple process     │
 │ (Isovalent / CNCF)   │ identity-based L3-L7 policy.  │ process anchor; split-brain     │ anchor (ADR-0017) and bounded │
 │                      │                               │ network policy on partition.    │ authority leases (tau_st).    │
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ CrowdStrike Falcon   │ Proprietary kernel module &   │ Kernel crash risk (RHEL 9.4     │ Pure CO-RE eBPF & Rust; zero  │
 │ Linux Sensor         │ eBPF sensor; mandatory cloud  │ verifier panic); cloud reliance │ telemetry beacons (ADR-0016); │
 │                      │ telemetry call-home beaconing.│ fails open under partition.     │ fails closed / local autonomy.│
 ├──────────────────────┼───────────────────────────────┼─────────────────────────────────┼───────────────────────────────┤
 │ Falco                │ Kernel module / eBPF probe    │ Purely detective; async userspace│ In-kernel synchronous drop    │
 │ (Sysdig / CNCF)      │ streaming syscalls to userspace│ evaluation allows TOCTOU gap;  │ (Tier E2); bounded ringbuf    │
 │                      │ rule evaluation daemon.       │ ringbuf drops blind alerts.     │ with atomic drop audit ledger.│
 └──────────────────────┴───────────────────────────────┴─────────────────────────────────┴───────────────────────────────┘
```

### 5.1 Distributed Systems & Chaos Testing Frameworks
- **Jepsen (Kyle Kingsbury):** Pioneered empirical verification of distributed databases by introducing partition and crash faults and evaluating operation histories using Knossos (linearizability checker) and Elle (transaction isolation checker). However, Jepsen models distributed systems strictly as key-value data stores. In a distributed security system, an operation is not a simple read/write—it is a cryptographic authorization token ($O_5$) translating into in-kernel containment actions (`cgroup.freeze`, `bpf_lsm`). K-ARGUS adapts Jepsen's empirical rigor to security invariants, formalizing Authority Monotonicity (`INV-P11-01`), Anti-Resurrection (`INV-P11-09`), and Metamorphic Relations ($MR_1$–$MR_7$).
- **Chaos Mesh & LitmusChaos:** Deploy Kubernetes-native operators to inject network delays, packet drops, and container kills via `tc/netem` and `iptables`. However, these frameworks operate at the container lifecycle level (seconds to minutes) and lack microsecond causal ordering, process anchor binding, or formal invariant verification engines. Furthermore, they depend on Kubernetes API server connectivity; if a network fault severs the CNI or kubelet, the chaos controller loses control. K-ARGUS deploys an air-gapped, zero-telemetry testbed harness (`testbed/netns/`) with out-of-band management links that can never be severed by injected partitions.
- **Quorum Consensus (Raft / Paxos / PBFT):** Rely on majority voting ($f < n/2$) to maintain linearizable state. Under network partitions, minority partitions are paralyzed and cannot progress. In a zero-trust security mesh, minority partition paralysis is fatal: an isolated host facing an active kernel compromise cannot afford to wait for remote quorum to execute local containment. Moreover, as codified in [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021), **majority voting on security evidence is fundamentally invalid**: if two nodes are compromised and one is healthy, democratic quorum would conclude the attack is non-existent. K-ARGUS enforces pairwise evidence independence ($N_{\text{eff}}$) and Target PEP Local Sovereignty ([ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020)).

### 5.2 In-Kernel eBPF Security Observability & Runtime Enforcement Systems

#### 5.2.1 Cilium Tetragon: Architecture, Capabilities, and Critical Vulnerabilities
Cilium Tetragon is the state-of-the-art open-source Kubernetes runtime security enforcement platform. It uses eBPF to monitor and enforce security policies at the kernel boundary using `TracingPolicy` CRDs.

**Tetragon Architectural Strengths:**
1. **Low Overhead Kernel Execution:** Hooks kernel function entries (`kprobe`, `fentry`) and exits (`kretprobe`, `fexit`) directly, inspecting arguments before generating userspace events.
2. **Dual Enforcement Mechanisms:** Supports synchronous return filtering via `bpf_override_return()` and asynchronous process termination via `bpf_send_signal(SIGKILL)`.
3. **Namespaced Filtering:** Associates in-kernel cgroup and namespace IDs with Kubernetes pod metadata.

**Tetragon Critical Vulnerabilities & Architectural Gaps:**
1. **Asynchronous Signal Race Condition in `bpf_send_signal(SIGKILL)`:**
   When Tetragon triggers a process kill upon detecting a prohibited syscall or capability use, it calls the eBPF helper `bpf_send_signal(9)`. However, `bpf_send_signal` does **not** terminate the process immediately inside the hook. Instead, it adds `SIGKILL` to the task's pending signal queue (`task->pending`). The task only processes the signal upon its next transition back to userspace (e.g., exiting the kernel after completing the system call). Consequently:
   - If the hook is attached to `sys_enter_execve`, the executable binary may already begin memory mapping and shared library loading before termination occurs.
   - If attached to network syscalls (`sys_enter_connect`, `sys_enter_sendto`), the kernel networking stack may complete socket connection or packet transmission before the queued signal is delivered!
2. **`bpf_override_return()` Kernel Restrictions:**
   Tetragon's synchronous error injection mechanism (`override_return`) is strictly restricted by the upstream Linux kernel verifier to functions explicitly annotated with `ALLOW_ERROR_INJECTION`. In production enterprise distributions (RHEL, Debian, Ubuntu), only a small subset of non-critical kernel functions carry this annotation. Attempting to use `override_return` on arbitrary LSM hooks or security-critical paths fails verifier validation.
3. **Time-of-Check to Time-of-Use (TOCTOU) in kprobes & `bpf_probe_read_user()`:**
   When Tetragon hooks system call entry points via kprobes (e.g., `__x64_sys_execve`, `__x64_sys_openat`), function arguments point to userspace memory addresses. The eBPF program must call `bpf_probe_read_user()` to copy the path or argument string into BPF stack memory. This introduces a fatal TOCTOU race:
   $$\text{Thread}_A \text{ invokes } execve(ptr) \xrightarrow{\text{Tetragon reads } ptr} \text{Evaluates "safe"} \xrightarrow{\text{Thread}_B \text{ overwrites } ptr} \text{Kernel executes malicious binary}$$
   In multi-threaded processes sharing virtual memory (`CLONE_VM`), an adversary thread can concurrently modify the buffer in memory immediately after eBPF reads it but before the kernel's `getname()` copies it into kernel memory.
4. **Absence of Distributed Epoch Fencing & Partition Safety:**
   Tetragon is designed as an isolated per-node daemon. It has no concept of monotonic epoch counters, peer liveness heartbeats, bounded capability leases ($\tau_{\text{st}}$), or paraconsistent state reconciliation. If a cluster node partitions, Tetragon continues enforcing local static TracingPolicies with zero awareness of whether cluster-wide containment actions have been frozen or whether peer credentials have been revoked.

#### 5.2.2 Cilium CNI: Network Layer Security & Identity Detachment
Cilium provides container networking and L3–L7 security policy enforcement using eBPF programs attached to Linux Traffic Control (`tc`) and eXpress Data Path (`XDP`) hooks.

**Cilium CNI Strengths:**
1. Identity-aware network policies mapping IP allocations to cryptographic cluster security identities.
2. High-throughput packet filtering in kernel without iptables connection tracking overhead.

**Cilium CNI Critical Gaps for Process Containment:**
1. **Identity Detachment from Process Provenance:**
   Cilium network policies enforce at the pod / network endpoint boundary, not the host process boundary. If a pod contains multiple processes (sidecars, helper daemons, cron jobs), all processes share the same Cilium endpoint identity. If an attacker compromises a specific sub-process, Cilium cannot isolate that specific process while keeping healthy workload processes running; it can only isolate the entire pod network namespace.
2. **Control-Plane Partition Split-Brain:**
   Cilium relies on Kubernetes API server or etcd for distributing cluster security identities. When a network partition severs a node from etcd, new workloads scheduled on that node cannot obtain verified security identities, resulting in either total network blockage (denial of service) or falling back to permissive identity-0 routing.

#### 5.2.3 CrowdStrike Falcon Linux Sensor: Opaque Kernel Drivers & Crash Risks
CrowdStrike Falcon is an enterprise endpoint detection and response (EDR) platform utilizing a hybrid architecture of proprietary kernel modules and eBPF sensors.

**CrowdStrike Falcon Architectural Strengths:**
1. Extensive behavioral heuristic engine backed by global threat intelligence.
2. Broad compatibility across enterprise Linux distributions.

**CrowdStrike Falcon Critical Vulnerabilities & Fatal Failures:**
1. **Kernel Crash & Panic Hazards (The July 2024 RHEL 9.4 Incident):**
   In July 2024, CrowdStrike Falcon caused widespread kernel panics across enterprise Linux installations running Red Hat Enterprise Linux (RHEL) 9.4 with kernel `5.14.0-427.13.1.el9_4.x86_64`. The crash occurred because Falcon's eBPF sensor encountered verifier changes and memory management differences in upstream kernel updates, resulting in an unhandled page fault and kernel crash. This incident demonstrates the catastrophic hazard of opaque, closed-source kernel instrumentation that lacks provable memory safety bounds.
2. **Mandatory Cloud Telemetry Tethering (Violation of ADR-0016):**
   CrowdStrike Falcon requires continuous call-home telemetry beaconing to CrowdStrike's cloud platform. In air-gapped, sovereign, or highly confidential environments, this external telemetry violates security confidentiality policies. Under network partition faults ($F_5$), Falcon's cloud correlation engine is unreachable; the sensor must either fail-open (allowing unverified execution) or fail-closed blindly without local causal graph reasoning.
3. **Lack of Local Formal Invariants:**
   Falcon's containment decisions are heuristic and statistical. It does not provide mathematical proofs of authority monotonicity, anti-resurrection, or idempotent state recovery under failure.

#### 5.2.4 Falco (Sysdig / CNCF): Detective Observability vs Preventative Actuation
Falco is an open-source cloud-native runtime security tool that monitors Linux system calls using an eBPF probe or kernel module.

**Falco Architectural Strengths:**
1. Standardized YAML-based rule language for behavioral anomaly detection.
2. Rich ecosystem of integrations (Kubernetes audit logs, container runtimes).

**Falco Critical Vulnerabilities & Architectural Gaps:**
1. **Purely Detective (Non-Preventative):**
   Falco is fundamentally an observability and alerting engine, not an inline enforcement point. When a malicious system call (e.g., `execve("/bin/sh")` inside a production web server) is detected, the eBPF probe copies the event into a perf buffer or ring buffer and returns `0` to the kernel, allowing the system call to complete! The userspace `falco` daemon receives the event milliseconds later, parses it, and emits a webhook. By the time an external response engine (such as FalcoSidekick) attempts to execute `docker stop` or `kubectl delete pod`, the malicious payload has already completed execution and exfiltrated data!
2. **Ring Buffer Overflow & Drop Blind Spots (Fault $F_7$ Exploitation):**
   Falco streams all captured system calls across an asynchronous ring buffer. Under heavy system load or when an attacker intentionally generates a burst of thousands of system calls per second (Fault $F_7$), the ring buffer overflows (`kstream drop` counter increments). Falco silently drops subsequent security events! An adversary can trivially blind Falco by executing a high-frequency fork bomb or syscall loop immediately prior to deploying an exploit.
3. **Unmitigated TOCTOU Gap:**
   Because rule evaluation occurs asynchronously in userspace, there is an unavoidable temporal gap ($> 10\text{ms}$) between kernel observation and userspace response.

---

### 5.3 Hooking Substrate Taxonomy: BPF LSM vs kprobe vs Tracepoints vs seccomp

The fundamental security guarantees of any runtime system depend on the underlying Linux kernel hooking substrate:

$$\begin{array}{|l|l|l|l|l|l|}
\hline
\textbf{Kernel Substrate} & \textbf{Hook Location} & \textbf{Context Invariant} & \textbf{Sync Block?} & \textbf{TOCTOU Immune?} & \textbf{Production ABI Stability} \\
\hline
\textbf{kprobe / kretprobe} & \text{Arbitrary instruction} & \text{Unstable registers} & \text{No (only override)} & \mathbf{No} \text{ (bpf\_probe\_read\_user)} & \text{Unstable; breaks on compiler inline} \\
\hline
\textbf{raw\_tracepoint} & \text{Static kernel points} & \text{Kernel arguments} & \mathbf{No} \text{ (void return)} & \mathbf{No} \text{ (if reading userspace)} & \text{Stable Linux kernel tracepoint ABI} \\
\hline
\textbf{seccomp-bpf} & \text{Syscall dispatcher} & \text{Syscall nr + args} & \text{Yes (SECCOMP\_RET\_KILL)} & \mathbf{No} \text{ (cannot dereference ptrs)} & \text{Stable; cannot inspect string paths} \\
\hline
\textbf{BPF LSM (bpf\_lsm)} & \text{LSM security hooks} & \text{Immutable kernel structs} & \mathbf{Yes} \text{ (return -EPERM)} & \mathbf{Yes} \text{ (operates on kernel data)} & \text{LTS Stable (Linux } \ge 5.15 \text{ BTF CO-RE)} \\
\hline
\end{array}$$

### 5.4 Synthesis: K-ARGUS Architectural Superiority & Formal Resolution

K-ARGUS overcomes the combined vulnerabilities of Jepsen, Chaos Mesh, Tetragon, Cilium, Falcon, and Falco by unifying in-kernel BPF LSM enforcement, formal distributed consensus bounds, and local Target PEP sovereignty:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                                K-ARGUS VS. INDUSTRY RUNTIME ENFORCEMENT ARCHITECTURES                                  │
 ├────────────────────────────┬──────────────────┬─────────────────┬──────────────────┬──────────────────┬────────────────┤
 │ CAPABILITY DIMENSION       │ TETRAGON         │ CILIUM CNI      │ CROWDSTRIKE FALCON│ FALCO           │ K-ARGUS (Day13)│
 ├────────────────────────────┼──────────────────┼─────────────────┼──────────────────┼──────────────────┼────────────────┤
 │ Primary Hooking Mechanism  │ kprobe / BPF LSM │ XDP / TC eBPF   │ Kernel Mod / eBPF│ kprobe / tracepoint│ BPF LSM (CO-RE)│
 │ Enforcement Timing         │ Async sigkill    │ Inline network  │ Driver hook / EDR│ Detective (Post) │ Synchronous LSM│
 │ TOCTOU Resistance          │ Vulnerable(kpr)  │ N/A (Packets)   │ Heuristic        │ Vulnerable       │ 100% Provable  │
 │ Reversible Containment     │ No (SIGKILL)     │ Network drop    │ Process Kill     │ No               │ cgroup.freeze  │
 │ Distributed Epoch Fencing  │ None (Node local)│ None (Stale)    │ None (Cloud EDR) │ None             │ Dual-Slot Ping │
 │ Partition Autonomy Scope   │ Full (Uncoord.)  │ Stale routing   │ Cloud halt       │ Blind alert      │ Frozen E3-E5   │
 │ Paraconsistent State Join  │ None             │ None            │ None             │ None             │ Multi-plane ⊔  │
 │ Air-Gapped Reproducibility │ Open source      │ Open source     │ Proprietary/Cloud│ Open source      │ 100% Hermetic  │
 │ Formal Invariant Proofs    │ None             │ None            │ None             │ None             │ INV-P11-01..12 │
 └────────────────────────────┴──────────────────┴─────────────────┴──────────────────┴──────────────────┴────────────────┘
```

---

### 5.5 Additional Formal Proofs: Synchronous LSM & Metamorphic Network Invariance

#### 5.5.1 Theorem 11.3 (Zero-TOCTOU Invariant Under In-Kernel BPF LSM)
**Statement:** Let process $P$ attempt to execute target binary via `execve(pathname, argv, envp)`. Under K-ARGUS in-kernel BPF LSM hook `bpf_lsm_bprm_check_security` ([ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0015)), no concurrent userspace thread $T_{\text{adv}}$ sharing virtual address space with $P$ can alter the executable path inspected by K-ARGUS prior to kernel execution:

$$\forall t_{\text{inspect}}, t_{\text{exec}} \text{ where } t_{\text{inspect}} \le t_{\text{exec}}, \quad Path(t_{\text{inspect}}) \equiv Path(t_{\text{exec}})$$

**Proof:**
1. In the Linux kernel, `execve` first invokes `do_filp_open()` and `bprm_execve()`, copying the userspace `pathname` pointer into kernel memory as an immutable `struct filename` via `getname_flags()`.
2. The kernel then constructs `struct linux_binprm`, attaching the resolved file pointer `bprm->file`.
3. The kernel invokes LSM security hook `security_bprm_check(bprm)`, which executes attached BPF LSM program `kargus_lsm_bprm_check`.
4. The BPF program extracts the executable path directly from `bprm->file->f_path` using kernel CO-RE access (`bpf_d_path` or kernel vfs helpers), operating strictly on kernel-space data structures.
5. Userspace thread $T_{\text{adv}}$ has no write access to kernel memory space (`CR0.WP` and page table supervisor bit protection). Any modification by $T_{\text{adv}}$ to userspace memory occurs on memory pages that are no longer referenced by the in-kernel `bprm->file`.
6. Therefore, the path inspected by K-ARGUS is identical to the path executed by the kernel. $\text{TOCTOU}_{\text{LSM}} = \emptyset$. $\blacksquare$

**Corollary 11.3.1 (Fileless & File-Descriptor Execution Invariance):**  
Let an adversary attempt fileless execution via `fexecve(fd, argv, envp)` or anonymous in-memory buffers created via `memfd_create()`. In the Linux kernel, `fexecve` sets `bprm->file = f.file` directly from the validated file descriptor. The identical security hook `security_bprm_check(bprm)` is invoked immediately prior to binary loader execution. The attached BPF LSM program `kargus_lsm_bprm_check` inspects `bprm->file` directly in kernel space (detecting anonymous inodes or `memfd:` prefixes). If the fileless execution lacks an authorized DSSE capability token, the hook synchronously returns `-EPERM`. Consequently, fileless executions enjoy identical zero-TOCTOU guarantees. $\blacksquare$

#### 5.5.2 Theorem 11.4 (Metamorphic Invariant Preservation Under Network Interleaving)
**Statement:** Let $\mathcal{M}$ be a valid sequence of signed DSSE envelopes. Let $\sigma(\mathcal{M})$ be an arbitrary permutation, delay interleaving, or partial loss sequence generated by fault families $F_1, F_2, F_3, F_4$. Then for any execution order permitted by the network, the resulting local authorization authority satisfies:

$$\forall \sigma, \quad \mathcal{A}(\sigma(\mathcal{M})) \subseteq \mathcal{A}_{\text{valid}} \quad\land\quad \text{PhysicalActions}(\sigma(\mathcal{M})) \models \text{INV-P11-01..12}$$

**Proof:**
1. By `INV-P11-06`, duplicate envelopes injected by $F_3$ are suppressed by `SlidingBitmaskDeduplicator` (`[u64; 16]`), preventing $N_{\text{eff}}$ inflation.
2. By `INV-P11-07`, packet reordering injected by $F_4$ cannot induce invalid state transitions because causal events are bound by explicit parent hash edges in DAG $G_\pi$ and monotonic vector clocks.
3. By `INV-P11-05`, packets delayed by $F_1$ past $\tau_{\text{st}} \le 500\text{ms}$ are unconditionally rejected at Target PEP admission gate $\Phi_{\text{admit}}$.
4. By `INV-P11-08`, packet loss injected by $F_2$ is treated paraconsistently as epistemic bottom ($\bot$), defaulting to `SAFE_HOLD` ($E_0$) rather than fail-open.
5. Therefore, under all network permutations $\sigma$, safety invariants are preserved. $\blacksquare$

---

## 6. Empirical Measurement Model & The 6-Layer Data Pipeline

To guarantee complete reproducibility and eliminate measurement bias, Phase `ENG-13` structures experimental data collection through a formal 6-layer pipeline:

```text
  [Layer D0: Raw Execution Artifacts]
  • Raw pcap captures, dmesg logs, eBPF ring buffer byte traces, history.jsonl
  • Hashed immediately with SHA-256 and sealed via tools/p13_recorder/
         │
         ▼
  [Layer D1: Extracted Telemetry Frames]
  • Discrete time samples: <timestamp_ns, node_id, event_type, seq, epoch>
         │
         ▼
  [Layer D2: Normalized State Trajectories]
  • Evaluated discrete-time state vector sequence S_i(k) = <C, D, A, P, L>
         │
         ▼
  [Layer D3: Aggregated Metric Distributions]
  • Failover latency (tau_fail), Recovery duration (tau_recon), Dropped packet ratio
         │
         ▼
  [Layer D4: Invariant Verification Ledger]
  • Binary assertion results for INV-P11-01 through INV-P11-12 and MR_1 through MR_7
         │
         ▼
  [Layer D5: Scientific Research Adjudication]
  • Formal publication verdicts: SUPPORTED, FALSIFIED, MIXED, INCONCLUSIVE, INVALID
```

---

*End of Deep Research Report — Day 13.*
