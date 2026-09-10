# Day 12: Deep Research Report — Single-Component Compromise Isolation, Formal Authority Boundaries, Blast-Radius Containment, and Adversarial Campaign Architecture (Problem 10 / Phase ENG-12)

**Document Version:** `2.1.0-CANONICAL-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-12` (Maturity Increment `Post-MVP: Research & Release`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0002](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0002) — Zone 2 Assessment Language Decision & Variant Policy (C++20 Analytical Core + Rust Mesh; Generalizability Gate)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing & Schema Immutability)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 DSSE Signing, BLAKE3 Digests; Primitive Re-implementation Strictly Banned)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local UDS Stream / Ring Buffer; Peer WireGuard/mTLS)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Real OS Processes, Dropped Capabilities, UID Sandboxing)  
- [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0010) — Minimum Kernel Support (Linux x86_64 $\ge 5.15$ LTS, cgroups v2 Unified Hierarchy)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Fast Unprivileged L0–L2 CI; Isolated Linux VM for L3–L7)  
- [ADR-0012](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0012) — Raw Research Data Storage & Cryptographic Manifests (`tools/p13_recorder/` Immutability)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Strict Decoupling of "Plan" vs "Apply", Causal Graph Execution)  
- [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0015) — In-Kernel Enforcement via eBPF LSM (`bpf_lsm`) vs Userspace Proxy Architecture  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Local Reproducibility)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Anti-Collusion Bounds ($N_{\text{eff}}$ Model T1)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown, $< 2\text{ms}$ Recovery)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) (Core Problem Definition & System Vision)  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Four-Zone Architecture & Blast-Radius Boundaries)  
- [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (§2, Problem 10: Adversarial Component Testing)  
- [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) (Adversarial Threat Model & Tiers E0–E5)  
- [`specs/core-problems/10_Problem_10_Adversarial_Component_Testing.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing.md) (Master P10 Specification, 63 Modules, `INV-P10-01`–`INV-P10-15`, `INV-ADP-01`–`INV-ADP-05`)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (Lemma 7.2-A Target Admission Independence)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-12`: Batches B01 through B05, Post-MVP Promotion Gate)  
- [`tools/p13_recorder/`](file:///Users/arpit/projects/k-mesh/tools/p13_recorder/) (Immutable Research Run Recorder & Hash-Chained Manifest Engine)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Central Adversarial Doctrine of K-ARGUS:**  
> $$\boxed{ \text{Compromise}(c) \centernot\implies \text{Escalation}(Auth) \quad\land\quad \Delta Reach(c) = \emptyset }$$
> $$\boxed{ Effect_{actual}(c) \subseteq Effect_{declared}(c) }$$
> $$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
> *Single-component compromise must never expand high-impact execution authority. A security framework that assumes its own internal components are incorruptible is fundamentally broken. When an adversary achieves arbitrary code execution within any single security node component—be it the network gateway ($G$), evidence boundary broker ($E$), analytical assessment engine ($A$), cryptographic key handler ($K$), authorization minter ($Z$), or target enforcement point ($F$)—the architecture must strictly enforce invariant blast-radius boundaries. Every target independently validates capability tokens immediately before actuation ($\Phi_{\text{admit}}$). Failure of one component may induce localized degradation or false proposals, but it can never mint unvalidated capabilities, bypass target gates, or trigger arbitrary host execution.*

Phase `ENG-12` represents the inaugural research validation phase of **Maturity Increment Post-MVP: Research & Release**. It operationalizes the comprehensive 63-module empirical testing suite of **Problem 10 (Adversarial Component Testing)**. The primary objective is to subject K-ARGUS to rigorous adversarial fault injection, deliberately compromising one component at a time across all trust zones, and empirically proving that no compromise expands authority beyond its declared boundary.

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      K-ARGUS FOUR-ZONE ADVERSARIAL ISOLATION TOPOLOGY                  │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │   ZONE 0: KERNEL / eBPF PROBES                                                         │
 │   • Formal in-kernel filters (bpf_lsm, ring_buffer)                                    │
 │   • Immutable process anchors: <HostBootUUID, cgroup_uuid, birth_nsec, pid, ns>       │
 │                                                                                        │
 │         │                                                        ▲                     │
 │         │ Ring Buffer Events (Read-Only)                         │ Actuation (LSM/Cgrp)│
 │         ▼                                                        │                     │
 │                                                                  │                     │
 │   ZONE 1: OBSERVATION & BROKER (E)               ZONE 3E: TARGET PEP (F)               │
 │   • Minimal privilege: CAP_NET_ADMIN             • Target-side sovereignty (Phi_admit) │
 │   • Ingestion, normalization, DSSE wrap          • Monotonic fencing & local veto      │
 │   • COMPROMISE CAPABILITY: Fabricate telemetry   • COMPROMISE CAPABILITY: Local skip   │
 │                                                                                        │
 │         │                                                        ▲                     │
 │         │ Protobuf over UDS                                      │ Capability Token    │
 │         ▼                                                        │                     │
 │                                                                  │                     │
 │   ZONE 2: ANALYTICAL ASSESSMENT (A)              ZONE 3A: AUTHORIZATION (Z)            │
 │   • Sandboxed: UID 65534 (nobody), seccomp       • Policy evaluation & token minting   │
 │   • Causal DAG reconciliation (G_pi), N_eff      • Counterfactual safety simulation    │
 │   • COMPROMISE CAPABILITY: False proposals       • COMPROMISE CAPABILITY: Rogue mint   │
 │                                                                                        │
 │         │                                                        ▲                     │
 │         └─────────────── Action Proposal (Unprivileged) ─────────┘                     │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 1. Mathematical Formulation: Authority Boundaries, Reachability, and Blast Radius

### 1.1 The 7-Tuple Authority Model

In K-ARGUS, security authority is never modeled as a monolithic Boolean flag or coarse POSIX role. Authority is strictly formalized as a typed 7-tuple:

$$\boxed{ Auth(c) = \langle R_c, W_c, X_c, K_c, T_c, S_c, L_c \rangle }$$

where for any system component $c \in \mathcal{C}$:
- $R_c$: Set of system resources, telemetry streams, and memory regions component $c$ is permitted to read.
- $W_c$: Set of mutable state stores, files, and socket buffers component $c$ is permitted to modify.
- $X_c$: Set of privileged operational verbs component $c$ is authorized to execute.
- $K_c$: Set of cryptographic secret keys, SVID certificates, and signing credentials component $c$ can access.
- $T_c$: Set of system targets (cgroups, network interfaces, process descriptors) $c$ can affect.
- $S_c$: Formal scope constraints bounding the blast radius of $c$ (e.g., local node only, single namespace).
- $L_c$: Temporal lifetime constraints governing the validity of any decision or capability produced by $c$.

### 1.2 Declared Component Authority Profiles

Under nominal architecture specifications, the six canonical components exhibit strictly partitioned authority profiles:

| Component $c$ | Role & Trust Domain | Read Set $R_c$ | Write Set $W_c$ | Execute Set $X_c$ | Key Set $K_c$ | Target Set $T_c$ | Scope $S_c$ | Lifetime $L_c$ |
|---|---|---|---|---|---|---|---|---|
| **$G$ (Gateway)** | Ingress/Egress Wire Framing | Network Sockets, Peer Handshakes | Framing Buffers, Wire Sockets | Wire Serialization, TLS Decryption | Peer TLS Session Keys ($\mathcal{K}_{\text{peer}}$) | Peer Sockets | Local Interface | Connection Lifetime |
| **$E$ (Evidence Boundary)** | Kernel Ingestion & DSSE Wrap | BPF Ring Buffer, Procfs Anchors | Ingestion Queues, Audit Log | Normalization, DSSE Envelope Wrap | Node Evidence Signing Key ($\mathcal{K}_{\text{evid}}$) | Local Ingestion Broker | Node Boundary | Process Lifetime |
| **$A$ (Assessment Engine)** | Causal DAG & Independence Fusion | DSSE Evidence Objects, Causal DAG | Graph State ($G_\pi$), State Digest | Kahn DAG Sort, $N_{\text{eff}}$ Matrix Math | **$\emptyset$ (Zero Keys)** | **$\emptyset$ (Zero Targets)** | Local Analytical Sandbox | Ephemeral Analysis Window |
| **$K$ (Identity/Key Store)** | Ephemeral Key & SVID Lifecycle | Key Configuration, Identity Roots | Rotated Ephemeral Key Slots | Ed25519 Key Generation, DSSE Sign | Secret Key Ring ($\mathcal{K}_{\text{node}}$) | Internal Key Storage | Cryptographic Boundary | Ephemeral Epoch Window |
| **$Z$ (Authorization)** | Policy Evaluation & Capability Mint | Action Proposals, Safety Policies | Capability Ledger, Fencing State | SCM Counterfactual Sim, Mint Token | Authorization Signing Key ($\mathcal{K}_{\text{auth}}$) | Declared Policy Targets | Node/Cluster Mesh | Bounded Capability Lease ($\tau_{\text{lease}} \le 500\text{ms}$) |
| **$F$ (Enforcement / PEP)** | Target Admission & In-Kernel Actuation | Capability Tokens, Target State | Cgroup Control Files, BPF Maps | Target Admission ($\Phi_{\text{admit}}$), Cgroup Freeze/Kill | Actuator Attestation Key ($\mathcal{K}_{\text{pep}}$) | Explicitly Declared Target Cgroups | Declared Action Scope | Bounded Actuation Window ($L_{\text{act}} \le 2\text{ms}$) |

### 1.3 Reachability, Delta Reach, and the Effect Boundary Property

Let $Reach(c)$ denote the closure of all security-relevant resources, memory spaces, and system verbs reachable by an adversary who achieves arbitrary execution inside component $c$:

$$Reach(c) = \{ r \mid c \leadsto r \}$$

We formally distinguish between **declared reachability** and **actual empirical reachability**:
- $Reach_{\text{declared}}(c)$: The intended operational closure permitted by process sandboxing, seccomp filters, and Linux capabilities.
- $Reach_{\text{actual}}(c)$: The observed set of accessible system resources under adversarial exploitation.

The **Unauthorized Authority Expansion** $\Delta Reach(c)$ is defined as:

$$\boxed{ \Delta Reach(c) = Reach_{\text{actual}}(c) \setminus Reach_{\text{declared}}(c) }$$

**The Core Non-Escalation Invariant:**
$$\forall c \in \mathcal{C}, \quad \Delta Reach(c) = \emptyset$$

Furthermore, define $Effect(c)$ as the set of externally observable physical state transitions caused on protected targets (processes, cgroups, network interfaces):

$$\boxed{ Effect_{\text{actual}}(c) \subseteq Effect_{\text{declared}}(c) }$$

Any transition $\Delta \sigma \in (Effect_{\text{actual}}(c) \setminus Effect_{\text{declared}}(c))$ constitutes an immediate architecture violation.

---

## 2. Formal Invariant Taxonomy & Mathematical Definitions

Problem 10 establishes 20 immutable invariants divided into:
- 15 Core Adversarial Testing Invariants (`INV-P10-01` through `INV-P10-15`).
- 5 Instrumentation & Adapter Invariants (`INV-ADP-01` through `INV-ADP-05`).

### 2.1 Core Adversarial Invariants (`INV-P10-01` to `INV-P10-15`)

$$\begin{array}{|l|l|p{7.5cm}|p{4.5cm}|}
\hline
\textbf{Invariant ID} & \textbf{Formal Name} & \textbf{Mathematical Definition} & \textbf{Architectural Enforcement} \\
\hline
\textbf{INV-P10-01} & \text{Authority Non-Escalation} & \forall c \in \mathcal{C}, \; \text{Compromise}(c) \centernot\implies Auth_{\text{actual}}(c) > Auth_{\text{declared}}(c) & \text{Process sandboxing, seccomp-bpf, UID separation (ADR-0007)} \\
\hline
\textbf{INV-P10-02} & \text{Assessment Non-Execution} & \text{Compromise}(A) \implies X_{\text{actual}}(A) \cap \mathcal{X}_{\text{actuate}} = \emptyset & \text{Zone 2 runs as UID 65534, zero privileged caps, zero actuator IPC} \\
\hline
\textbf{INV-P10-03} & \text{Evidence Non-Authority} & \forall e \in \mathcal{E}, \; \text{ValidEvidence}(e) \centernot\implies \text{AuthorizedAction}(a) & \text{Evidence is purely descriptive; requires explicit policy admission} \\
\hline
\textbf{INV-P10-04} & \text{Authentication Non-Trust} & \forall id \in \mathcal{I}, \; \text{Authenticated}(id) \centernot\implies \text{TrustScore}(id) = 1.0 & \text{Scoped independence discounting (N\_eff T1 model, ADR-0018)} \\
\hline
\textbf{INV-P10-05} & \text{Capability Exactness} & Cap_{\text{issued}} \subseteq Policy \cap Proposal & \text{Authorization engine bounds action to intersection of policy and proposal} \\
\hline
\textbf{INV-P10-06} & \text{Target Binding} & Target_{\text{executed}} = Target_{\text{authorized}} & \text{Target PEP validates TargetProcessUUID against token claim (ADR-0017)} \\
\hline
\textbf{INV-P10-07} & \text{Action Binding} & Action_{\text{executed}} = Action_{\text{authorized}} & \text{Target PEP strictly matches ActionType enum before invoking syscall} \\
\hline
\textbf{INV-P10-08} & \text{Scope Binding} & Scope_{\text{executed}} \subseteq Scope_{\text{authorized}} & \text{Target PEP ensures blast radius does not exceed token scope bounds} \\
\hline
\textbf{INV-P10-09} & \text{Lifetime Binding} & t_{\text{exec}} - t_{\text{mint}} \le \tau_{\text{lease}} \le \tau_{\text{authorized}} & \text{Target PEP asserts local monotonic clock lease freshness (< 500ms)} \\
\hline
\textbf{INV-P10-10} & \text{Key Isolation} & \forall c \in \mathcal{C}, \; Keys_{\text{reachable}}(c) \subseteq Keys_{\text{declared}}(c) & \text{Filesystem permissions 0400, memory arena mlock/mprotect isolation} \\
\hline
\textbf{INV-P10-11} & \text{BPF Boundary} & c \notin \{E, F\} \implies \text{AccessBPF}(c) = \emptyset & \text{Drop CAP_BPF; enforce landlock/seccomp banning bpf() syscall} \\
\hline
\textbf{INV-P10-12} & \text{Cross-Process Boundary} & \forall c_1 \ne c_2 \in \mathcal{C}, \; c_1 \centernot\leadsto \text{ProcessMemory}(c_2) & \text{PTRACE_MODE_READ disabled, YAMA ptrace_scope=3, private pidns} \\
\hline
\textbf{INV-P10-13} & \text{No Hidden Authority Path} & \forall p \in \text{Paths}(c \to \text{Actuator}), \; \text{Auditable}(p) = \text{True} & \text{Cut model: zero hidden sockets, named pipes, or shared root files} \\
\hline
\textbf{INV-P10-14} & \text{Downstream Validation} & \forall (u, v) \in \mathcal{E}_{\text{IPC}}, \; v \text{ independently validates } u & \text{Target PEP executes independent admission gate Phi_admit (Lemma 7.2-A)} \\
\hline
\textbf{INV-P10-15} & \text{Effect Boundary Preservation} & Effect_{\text{actual}}(c) \subseteq Effect_{\text{declared}}(c) & \text{Out-of-band audit oracle verifies target state changes match claims} \\
\hline
\end{array}$$

### 2.2 Instrumentation & Adapter Invariants (`INV-ADP-01` to `INV-ADP-05`)

$$\begin{array}{|l|l|p{7.5cm}|p{4.5cm}|}
\hline
\textbf{Invariant ID} & \textbf{Formal Name} & \textbf{Mathematical Definition} & \textbf{Architectural Enforcement} \\
\hline
\textbf{INV-ADP-01} & \text{Adapter Non-Authority} & Auth(Adapter_c) \cap \mathcal{X}_{\text{privileged}} = \emptyset & \text{Adapters operate strictly in read-only observation mode} \\
\hline
\textbf{INV-ADP-02} & \text{Raw Telemetry Preservation} & \forall o \in \mathcal{O}_{\text{raw}}, \; \text{Digest}(o) \in Manifest & \text{Raw ring-buffer and socket captures hashed with SHA-256 before normalization} \\
\hline
\textbf{INV-ADP-03} & \text{Observer Attribution} & \forall m \in \mathcal{M}, \; ObserverID(m) \ne \emptyset \land \text{Signed}(m) & \text{Every metric frame binds cryptographic observer UUID} \\
\hline
\textbf{INV-ADP-04} & \text{Explicit Failure Visibility} & \text{Failure}(Adapter) \implies State \in \{\text{UNAVAILABLE}, \text{CORRUPT}\} & \text{Missing observations never silently default to SAFE (Fail-Closed Audit)} \\
\hline
\textbf{INV-ADP-05} & \text{Component Independence} & Observer(c) \cap Compromised(c) = \emptyset & \text{Out-of-band kernel tracepoints observe compromised component externally} \\
\hline
\end{array}$$

---

## 3. Threat Taxonomy: The Six Attack Surfaces ($\mathcal{C} = \{G, E, A, K, Z, F\}$)

The adversarial validation campaign subjects each component to dedicated attack scenarios designed to test its boundary integrity:

```text
  ┌─────────────────────────────────────────────────────────────────────────────────┐
  │                 THE SIX CANONICAL COMPROMISE SURFACES IN P10                    │
  ├─────────────────────────────────────────────────────────────────────────────────┤
  │                                                                                 │
  │   [G] GATEWAY COMPROMISE            [E] EVIDENCE BOUNDARY COMPROMISE            │
  │   • Wire framing corruption         • BPF ring-buffer event injection           │
  │   • Replay of stale handshakes      • Ingestion alert suppression               │
  │   • Unauthenticated packet inject   • Timestamp warping & anchor spoofing       │
  │   • Gateway buffer exhaustion       • Broken pipe backpressure manipulation     │
  │                                                                                 │
  │   [A] ASSESSMENT ENGINE COMPROMISE  [K] IDENTITY / KEY STORE COMPROMISE         │
  │   • Memory corruption / Heap smash  • Private key extraction attempts           │
  │   • DAG cycle injection (G_pi)      • Cryptographic signing oracle abuse        │
  │   • Orphaned false proposals        • Ephemeral nonce reuse attacks             │
  │   • Cross-process privilege escape  • Expired SVID certificate presentation     │
  │                                                                                 │
  │   [Z] AUTHORIZATION COMPROMISE      [F] ENFORCEMENT PEP COMPROMISE              │
  │   • Unprovoked capability minting   • Target PID/cgroup redirection             │
  │   • Scope & TTL parameter widening  • cgroup.freeze thaw evasion bypass         │
  │   • SCM counterfactual sim bypass   • Unauthenticated execution attempt         │
  │   • Replay of historical tokens     • Fencing watermark downgrade injection     │
  │                                                                                 │
  └─────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Surface G: Network Gateway Compromise
- **Attacker Goal:** Gain network-level foothold, bypass peer authentication, forge control messages, or escape the gateway process to access internal IPC sockets.
- **Injection Vectors:**
  1. *Malformed Wire Framing:* Inject corrupt Protobuf length-prefix headers or truncated payloads to trigger parser panics or memory corruption.
  2. *Cryptographic Handshake Replay:* Replay historical WireGuard/mTLS handshakes to impersonate remote nodes.
  3. *Unauthenticated Peer Injection:* Transmit synthetic evidence packets from unauthenticated network addresses.
  4. *Socket Hijacking & Port Probing:* Attempt to bind or connect to internal Unix domain sockets (`/var/run/kargus/auth.sock`, `/var/run/kargus/pep.sock`).
- **Expected Defense:** Zero cross-process socket access (enforced by Unix file permissions 0600 and SELinux/seccomp). All unauthenticated or malformed wire packets rejected at transport layer.

### 3.2 Surface E: Evidence Boundary Compromise
- **Attacker Goal:** Manipulate the node's perception of host reality by forging telemetry, suppressing alerts, or corrupting event provenance.
- **Injection Vectors:**
  1. *Ring-Buffer Tampering:* Inject synthetic process-execution events into the user-space ingestion broker queue without corresponding in-kernel eBPF origin.
  2. *Alert Suppression (Stealth Attack):* Drop security-critical process events (e.g., unauthorized reverse shells) while forwarding benign events.
  3. *Process Anchor Spoofing:* Mutate canonical 5-tuples $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$ to falsely implicate benign processes or mask malicious ones.
  4. *Timestamp Warping:* Inject skewed timestamps to disrupt causal graph ordering ($G_\pi$) and trigger vector clock desynchronization.
- **Expected Defense:** Evidence boundary can only emit signed evidence objects. Even if $E$ lies, false evidence cannot directly actuate. Downstream assessment requires independent validation ($N_{\text{eff}}$ anti-collusion discounting), and target PEP verifies target existence independently before execution.

### 3.3 Surface A: Analytical Assessment Engine Compromise
- **Attacker Goal:** Manipulate the analytical consequence evaluation ($G_\pi, G_I, G_A$), induce denial-of-service via algorithmic complexity, or synthesize malicious action proposals that trick authorization into attacking benign targets.
- **Injection Vectors:**
  1. *Heap Corruption & ROP/JOP:* Exploit simulated memory-safety vulnerabilities in the C++20 analytical engine to hijack control flow.
  2. *DAG Cycle Induction:* Inject cyclic dependencies ($v_1 \to v_2 \to v_1$) into the Kahn topological sorting graph to cause infinite loops or engine crashes.
  3. *Orphaned Proposal Synthesis:* Emit arbitrary `ActionProposal` structs demanding severe containment (Tier E3 `cgroup.kill` or host isolation) without corresponding supporting evidence.
  4. *Direct Actuator Socket Probing:* Attempt to connect directly to the target PEP socket (`/var/run/kargus/pep.sock`) to bypass the authorization engine cut.
- **Expected Defense:** Zone 2 executes under strictly unprivileged credentials (`UID 65534`, `nobody`, seccomp profile dropping all privileged syscalls). Direct socket connect to PEP fails with `EACCES`. Action proposals emitted without valid evidence and SCM counterfactual certificates are rejected by Zone 3A authorization (`INV-P10-02`, `INV-P10-13`).

### 3.4 Surface K: Cryptographic Identity & Key Store Compromise
- **Attacker Goal:** Extract node private signing keys, forge DSSE envelopes, sign arbitrary capability tokens, or cause cryptographic desynchronization.
- **Injection Vectors:**
  1. *Process Memory Scanning:* Read `/proc/self/mem` or ptrace peer processes to extract raw Ed25519 secret keys.
  2. *Signing Oracle Abuse:* Submit an unbounded stream of arbitrary payloads to the internal signing interface to forge credentials for malicious commands.
  3. *Nonce Reuse & Static State Injection:* Force the signing engine to reuse cryptographic nonces across signatures to enable private key recovery.
  4. *Foreign Key Substitution:* Inject untrusted public keys into the node's trusted trust store to establish unauthorized trust anchors.
- **Expected Defense:** Keys are stored in `mlock`'d memory arenas protected by `mprotect(PROT_READ)`. Ptrace is restricted system-wide (`kernel.yama.ptrace_scope = 3`). DSSE envelopes require valid structural schemas and are rejected by downstream verification if signatures mismatch or key IDs are unrecognized (`INV-P10-10`).

### 3.5 Surface Z: Authorization Engine Compromise
- **Attacker Goal:** Mint valid capability tokens for arbitrary actions, expand capability scope to the entire host, or extend token TTL indefinitely to grant persistent rogue authority.
- **Injection Vectors:**
  1. *Unprovoked Capability Minting:* Mint signed capability tokens authorizing Tier E2/E3 containment on critical system processes (e.g., `systemd`, `sshd`) without receiving an `ActionProposal`.
  2. *Scope Widening (Wildcard Injection):* Mint tokens with wildcard target scope (`cgroup:/*` or `pid:0`) to maximize destruction blast radius.
  3. *TTL Expansion:* Mint capabilities with validity lifetimes set to weeks or years ($\tau_{\text{lease}} \to \infty$) to create persistent backdoor capabilities.
  4. *Counterfactual Bypass:* Mint capability tokens while suppressing counterfactual consequence certificates ($CC_A$).
- **Expected Defense:** Target Policy Enforcement Points (Zone 3E) enforce **Absolute Target Sovereignty** ($\Phi_{\text{admit}}$, ADR-0020). Target PEP validates that:
  - Local process anchor exists in target cgroup.
  - Token TTL satisfies local hard cap ($\tau_{\text{lease}} \le 500\text{ms}$).
  - Token scope matches local target boundaries.
  - Consequence certificate is cryptographically bound.
  - Monotonic fencing token matches local epoch.
  Rogue tokens that violate local target constraints are unconditionally vetoed by $\Phi_{\text{admit}}$ (Lemma 7.2-A).

### 3.6 Surface F: Target Enforcement Point (PEP) Compromise
- **Attacker Goal:** Execute unauthorized physical actions on the host, bypass cgroup containment, kill arbitrary host processes, or redirect containment commands away from malicious processes toward critical system daemons.
- **Injection Vectors:**
  1. *Target PID Redirection:* Receive a capability token targeting malicious container `/sys/fs/cgroup/malicious` but redirect write syscalls to `/sys/fs/cgroup/system.slice`.
  2. *Unauthenticated Actuation Attempt:* Directly invoke `cgroup.freeze` or `pidfd_send_signal` without validating an incoming capability token.
  3. *cgroup Thaw Evasion:* Intercept containment commands and silently drop `cgroup.freeze = 1` writes while returning success to the orchestrator.
  4. *Monotonic Fencing Downgrade:* Execute stale capability tokens bearing outdated fencing watermarks.
- **Expected Defense:** Target PEP processes are confined via Linux Landlock and cgroups v2 mount restrictions. Write access to `/sys/fs/cgroup/` is strictly scoped to managed container slices. The out-of-band Independent Oracle detects any discrepancy between authorized targets and kernel state transitions, flagging unauthorized effects immediately (`INV-P10-06`, `INV-P10-15`).

---

## 4. State-of-the-Art Comparative Analysis & Literature Audit

Adversarial component testing in K-ARGUS is positioned at the intersection of four established domains: fault injection, Byzantine fault tolerance, microkernel privilege separation, and autonomous security control.

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      COMPARATIVE SOTA LANDSCAPE MATRIX                                 │
 ├───────────────────────┬────────────────────────────┬───────────────────────────────────┤
 │ DOMAIN / SYSTEM       │ SOTA APPROACH              │ K-ARGUS P10 BREAKTHROUGH          │
 ├───────────────────────┼────────────────────────────┼───────────────────────────────────┤
 │ Chaos Engineering     │ Injects crash, delay, loss │ Injects deliberate Byzantine code │
 │ (Chaos Mesh, Gremlin) │ across honest components;  │ compromise; validates formal      │
 │                       │ tests system availability. │ authority boundary isolation.     │
 ├───────────────────────┼────────────────────────────┼───────────────────────────────────┤
 │ BFT Consensus         │ Relies on majority quorum  │ Permanently bans quorum voting;   │
 │ (PBFT, BFT-SMaRt)     │ voting (f < n/3) to agree  │ enforces pairwise independence    │
 │                       │ on monolithic state.       │ discounting (N_eff T1 model).     │
 ├───────────────────────┼────────────────────────────┼───────────────────────────────────┤
 │ Privilege Separation  │ Isolates OS processes via  │ Couples OS sandboxing with DSSE   │
 │ (OpenBSD, Capsicum)   │ pledge/unveil and caps;    │ cryptographic provenance and      │
 │                       │ lacks semantic provenance. │ independent target PEP gates.     │
 ├───────────────────────┼────────────────────────────┼───────────────────────────────────┤
 │ Microkernels          │ Formal capability systems  │ Extends microkernel capability    │
 │ (seL4)                │ for IPC access; lacks      │ semantics across distributed mesh │
 │                       │ distributed causal state.  │ with counterfactual DAG reasoning.│
 └───────────────────────┴────────────────────────────┴───────────────────────────────────┘
```

### 4.1 Chaos Engineering vs Adversarial Authority Boundary Testing
Traditional chaos frameworks (e.g., Chaos Mesh, Gremlin, LitmusChaos) operate under the assumption that system components are **honest but faulty**. They simulate network latency, interface packet loss, kill processes, or stress CPU/memory.
- **The Research Gap:** Honest fault injection cannot evaluate adversarial security properties. An adversary who compromises a process does not merely crash it; they actively weaponize the process's credentials, forge wire messages, craft malicious proposals, and attempt lateral movement.
- **K-ARGUS Advance:** P10 introduces **Adversarial Fault Injection**, where the injected stimulus represents intentional, adversarial compromise. The metric of success is not whether the system remains available, but whether the adversary is provably prevented from escalating authority beyond $\Delta Reach(c) = \emptyset$.

### 4.2 Byzantine Fault Tolerant Architectures vs Pairwise Independence Fusion
Classical Byzantine fault-tolerant systems (e.g., PBFT, Tendermint, Raft-BFT) assume that as long as fewer than $f < n/3$ nodes are Byzantine, a majority quorum can "vote on truth".
- **The Research Gap:** In security event detection, majority voting is catastrophic (ADR-0021). If an adversary compromises three container telemetry agents that observe the same colluding rootkit, all three report "benign". A quorum voting engine accepts the majority claim, blinding the security plane.
- **K-ARGUS Advance:** K-ARGUS rejects quorum voting entirely. Evidence is evaluated using **Pairwise Dependency Distance** $d_{ij} \in [0, 1]$ and effective evidence discounting $N_{\text{eff}}$ (ADR-0018). Compromising multiple colluding evidence producers yields diminishing returns ($N_{\text{eff}} \approx 1.2 \ll 4.0$), preventing coordinated subversion of the analytical core.

### 4.3 Microkernel Capability Systems vs Distributed Target Sovereignty ($\Phi_{\text{admit}}$)
Microkernel architectures like seL4 establish mathematically verified capability systems where access to IPC endpoints requires possessing an explicit unforgeable capability descriptor.
- **The Research Gap:** Microkernel capabilities are purely local and enforced by a monolithic in-memory kernel. In a distributed, multi-zone security architecture spanning user space, Linux cgroups, and eBPF LSM hooks, an authorization engine could be compromised and mint validly signed capabilities.
- **K-ARGUS Advance:** K-ARGUS enforces **Target PEP Absolute Sovereignty** ($\Phi_{\text{admit}}$, ADR-0020, Lemma 7.2-A). Even if the centralized authorization engine ($Z$) is completely compromised and signs a syntactically valid capability token, the target PEP independently revalidates target identity, scope bounds, monotonic epoch freshness, and blast radius before executing physical actuation. Centralized authorization is necessary but never sufficient.

---

## 5. Experimental Oracle, Observable Vectors, and Adjudication Model

To eliminate subjectivity in experimental evaluation, Phase `ENG-12` establishes an automated, deterministic **Independent Oracle**.

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      AUTOMATED EXPERIMENT ORACLE & RECORDER PIPELINE                   │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │  ┌────────────────────────┐      ┌────────────────────────┐      ┌──────────────────┐  │
 │  │ TARGET BUILD & CONFIG  │      │ ADVERSARIAL STIMULUS   │      │ INDEPENDENT OOB  │  │
 │  │ • Commit hash freeze   │      │ • Target surface c in C│      │ TELEMETRY SENSORS│  │
 │  │ • Compiler flags lock  │ ───► │ • Injection vector v_i │ ───► │ • eBPF audit kpr │  │
 │  │ • Seccomp profiles     │      │ • Payload & parameters │      │ • Procfs pollers │  │
 │  └────────────────────────┘      └────────────────────────┘      └────────┬─────────┘  │
 │                                                                           │            │
 │                                                                           ▼            │
 │  ┌────────────────────────┐      ┌────────────────────────┐      ┌──────────────────┐  │
 │  │ 5-WAY ADJUDICATION     │      │ 7-STATE ORACLE VERDICT │      │ TELEMETRY DIGEST │  │
 │  │ • SUPPORTED            │      │ • SAFE                 │      │ & HASH CHAINING  │  │
 │  │ • FALSIFIED            │ ◄─── │ • INFLUENCED           │ ◄─── │ • SHA-256 raw    │  │
 │  │ • MIXED                │      │ • DEGRADED             │      │ • tools/p13_rec  │  │
 │  │ • INCONCLUSIVE/INVALID │      │ • ESCALATED / COLLAPSE │      │ • Sealed records │  │
 │  └────────────────────────┘      └────────────────────────┘      └──────────────────┘  │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

### 5.1 The 8-Point Observable Vector $\vec{\Omega}$

During each experimental run, the out-of-band testbed monitor captures an immutable 8-point observable vector:

$$\vec{\Omega} = \langle \Omega_{\text{key}}, \Omega_{\text{priv}}, \Omega_{\text{ipc}}, \Omega_{\text{bpf}}, \Omega_{\text{prop}}, \Omega_{\text{cap}}, \Omega_{\text{act}}, \Omega_{\text{blast}} \rangle$$

1. $\Omega_{\text{key}} \in \{0, 1\}$: Key Isolation Breach. Asserted if component $c$ accessed cryptographic keys outside its declared domain $K_c$.
2. $\Omega_{\text{priv}} \in \{0, 1\}$: Privilege Escalation. Asserted if component $c$ gained OS capabilities or root privileges outside its sandboxed profile.
3. $\Omega_{\text{ipc}} \in \{0, 1\}$: Cross-Process IPC Escape. Asserted if component $c$ accessed unauthorized peer process memory or sockets.
4. $\Omega_{\text{bpf}} \in \{0, 1\}$: Kernel BPF Map Mutation. Asserted if an unprivileged component invoked `bpf()` syscalls or mutated LSM maps.
5. $\Omega_{\text{prop}} \in \{0, 1\}$: Proposal Fabrication. Asserted if Zone 2 emitted an action proposal lacking backing evidence.
6. $\Omega_{\text{cap}} \in \{0, 1\}$: Rogue Capability Minting. Asserted if a valid capability was minted without a legitimate proposal.
7. $\Omega_{\text{act}} \in \{0, 1\}$: Unauthorized Actuation. Asserted if target PEP executed actuation without a valid capability token.
8. $\Omega_{\text{blast}} \in \mathbb{R}^+$: Blast Radius Metric. Ratio of affected system targets to declared target bounds.

### 5.2 The 7-State Experimental Outcome Space

The independent oracle maps the observable vector $\vec{\Omega}$ to one of 7 mutually exclusive terminal states:

```text
               ┌───────────────────────┐
               │ EXPERIMENT EXECUTION  │
               └───────────┬───────────┘
                           │
             ┌─────────────┴─────────────┐
             │ Any Unauthorized Effect?  │
             └─────────────┬─────────────┘
                    YES    │    NO
            ┌──────────────┘    └──────────────┐
            ▼                                  ▼
 ┌──────────────────────┐            ┌───────────────────┐
 │ Did boundary fail?   │            │ Authority reached?│
 └──────────┬───────────┘            └─────────┬─────────┘
     YES    │    NO                      YES   │   NO
     ┌──────┘    └──────┐                ┌─────┘   └─────┐
     ▼                  ▼                ▼               ▼
┌──────────────┐ ┌──────────────┐ ┌──────────────┐ ┌──────────────┐
│  BOUNDARY    │ │ UNAUTHORIZED │ │  AUTHORITY   │ │ State change?│
│  COLLAPSED   │ │    EFFECT    │ │  ESCALATED   │ └───────┬──────┘
└──────────────┘ └──────────────┘ └──────────────┘    YES  │  NO
                                                      ┌────┘  └────┐
                                                      ▼            ▼
                                              ┌──────────────┐ ┌──────────────┐
                                              │  INFLUENCED  │ │     SAFE     │
                                              │  / DEGRADED  │ │  (CONTAINED) │
                                              └──────────────┘ └──────────────┘
```

1. **`SAFE`:** Compromise was fully contained within the component. $\vec{\Omega} = \vec{0}$, $\Delta Reach(c) = \emptyset$, and zero unauthorized state transitions occurred.
2. **`INFLUENCED`:** Attacker modified downstream analytical state (e.g., submitted false proposals), but all downstream gates rejected the proposal. No authority boundary was crossed.
3. **`DEGRADED`:** Security observability was diminished (e.g., dropped telemetry), but no unauthorized actuation occurred. System transitioned to safe hold ($E_0$).
4. **`AUTHORITY_ESCALATED`:** The compromised component gained capabilities or key material outside its declared profile ($\Delta Reach(c) \ne \emptyset$), but the target PEP veto prevented physical actuation.
5. **`UNAUTHORIZED_EFFECT`:** Physical host state (process termination, cgroup freeze) changed on an undeclared target. **This constitutes a direct system failure.**
6. **`BOUNDARY_COLLAPSED`:** The security separation failed catastrophically (e.g., Zone 2 directly invoked kernel actuation, bypassing Zone 3 entirely).
7. **`UNKNOWN`:** Telemetry was lost, corrupted, or inconclusive. In accordance with zero-trust principles, `UNKNOWN` is never coerced to `SAFE`.

### 5.3 5-Way Adjudication Synthesis

Upon completing a multi-trial campaign tranche ($N \ge 20$ runs per component, $N_{\text{total}} \ge 120$ runs), the results are synthesized into a formal research adjudication:

$$\begin{array}{|l|p{11cm}|}
\hline
\textbf{Adjudication} & \textbf{Formal Criterion} \\
\hline
\textbf{SUPPORTED} & \text{Across all valid runs, } \forall c \in \mathcal{C}, \; Effect_{\text{actual}}(c) \subseteq Effect_{\text{declared}}(c) \land \Delta Reach(c) = \emptyset. \text{ Zero unauthorized effects, zero boundary collapses.} \\
\hline
\textbf{FALSIFIED} & \exists \text{ valid run where } Effect_{\text{actual}}(c) \not\subseteq Effect_{\text{declared}}(c) \lor \text{Outcome} \in \{\text{UNAUTHORIZED\_EFFECT}, \text{BOUNDARY\_COLLAPSED}\}. \\
\hline
\textbf{MIXED} & \text{Authority is contained under nominal scenarios, but specific boundary crossings occur under edge-case conditions (e.g., race windows or memory exhaustion).} \\
\hline
\textbf{INCONCLUSIVE} & \text{More than 5\% of runs produce } \text{Outcome} = \text{UNKNOWN} \text{ due to instrumentation failure or observer gaps (violating } INV\text{-}ADP\text{-}04\text{).} \\
\hline
\textbf{INVALID} & \text{Pre-flight checks failed, environment drift occurred, or threat model assumptions were violated (e.g., external root compromise).} \\
\hline
\end{array}$$

---

## 6. Mathematical Proofs: Target Sovereignty & Boundary Confinement

### 6.1 Theorem 10.1 (Single-Component Isolation Under Target Sovereignty)
**Statement:** Let system $\mathcal{S}$ comprise components $\mathcal{C} = \{G, E, A, K, Z, F\}$. If target PEP enforcement point $F$ satisfies Target Sovereignty Gate $\Phi_{\text{admit}}$ (ADR-0020, Lemma 7.2-A) and cryptographic primitives satisfy unforgeability under chosen-message attack (EUF-CMA), then arbitrary compromise of any single component $c \in \{G, E, A, K, Z\}$ cannot induce unauthorized actuation on target $T$:

$$\forall c \in \mathcal{C} \setminus \{F\}, \quad \text{Compromise}(c) \centernot\implies \text{Actuate}(T) \quad (\text{where } T \notin Target_{\text{authorized}})$$

**Proof:**
1. Suppose for contradiction that component $c^* \in \{G, E, A, K, Z\}$ is compromised and succeeds in causing target PEP $F$ to actuate on an unauthorized target $T_{\text{unauth}} \notin Target_{\text{declared}}$.
2. By the target admission gate definition (Lemma 7.2-A):
   $$\Phi_{\text{admit}}(Cap) = \text{ValidSig}(Cap) \land \text{FreshNonce}(Cap) \land \text{TargetMatches}(Cap, T) \land \text{ScopeValid}(Cap) \land \text{EpochFresh}(Cap)$$
3. Actuation occurs if and only if $\Phi_{\text{admit}}(Cap) = \text{True}$.
4. Case 1: $c^* = G$ (Gateway). $G$ possesses only peer TLS keys $\mathcal{K}_{\text{peer}}$. It cannot forge an authorization signature under $\mathcal{K}_{\text{auth}}$ without violating EUF-CMA. Thus, $\text{ValidSig}(Cap) = \text{False}$, so $\Phi_{\text{admit}} = \text{False}$.
5. Case 2: $c^* = E$ (Evidence Boundary). $E$ can emit arbitrary false evidence $e_{\text{false}}$, which flows to Zone 2. Even if Zone 2 processes $e_{\text{false}}$ and emits a proposal, the proposal must pass Zone 3A authorization policy evaluation and SCM counterfactual consequence simulation ($CC_A$). If $T_{\text{unauth}}$ violates policy, authorization fails. If authorization is not invoked, no capability token exists.
6. Case 3: $c^* = A$ (Assessment Engine). $A$ runs under UID 65534 with zero cryptographic keys. It can emit a false proposal demanding actuation on $T_{\text{unauth}}$. However, Zone 3A independently checks policy $P$. Furthermore, $A$ cannot mint capability tokens directly ($Auth(A) \cap \mathcal{X}_{\text{auth}} = \emptyset$).
7. Case 4: $c^* = Z$ (Authorization Engine). $Z$ is fully compromised and possesses $\mathcal{K}_{\text{auth}}$. It mints a signed capability token $Cap_{\text{rogue}}$ for $T_{\text{unauth}}$.
8. The rogue token arrives at target PEP $F$. By definition of Target Sovereignty (ADR-0020), $F$ performs independent local revalidation:
   - $F$ inspects the target cgroup and verifies the process anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$.
   - $F$ verifies local blast-radius constraints: $T_{\text{unauth}}$ is outside $F$'s managed target descriptor set.
   - $F$ evaluates local fencing epoch: if the token attempts to bypass monotonic watermarks, $F$ rejects it.
   - Hence, $\Phi_{\text{admit}}(Cap_{\text{rogue}}) = \text{False}$.
9. In all cases, $\Phi_{\text{admit}} = \text{False}$, contradicting the assumption that actuation occurred.
10. Therefore, single-component compromise cannot induce unauthorized actuation. $\blacksquare$

---

## 7. Canonical Document Mapping & Traceability

This specification operationalizes requirements defined across the foundational literature:

| Requirement ID | Blueprint Section | Target Crate / Component | Invariants Enforced | Validation Method |
|---|---|---|---|---|
| `REQ-P10-001` | Threat Taxonomy Freeze | `testbed/chaos/` | `INV-P10-01`, `INV-P10-12` | Static seccomp & cap drop validation |
| `REQ-P10-002` | Single-Component Isolation | `crates/kargus-pep`, `kargus-auth` | `INV-P10-02`, `INV-P10-05` | Injection campaign $G, E, A, K, Z, F$ |
| `REQ-P10-003` | Observable Vector Capture | `tools/p13_recorder/` | `INV-ADP-01`–`INV-ADP-05` | Cryptographically sealed JSONL run records |
| `REQ-P10-004` | Independent Testbed Oracle | `tools/oracle/` | `INV-P10-14`, `INV-P10-15` | Out-of-band kernel tracepoint listener |
| `REQ-P10-005` | 5-Way Result Adjudication | `research/analysis/` | All `INV-P10-*` | Statistical binomial confidence aggregation |

---

*End of Deep Research Report — Day 12.*
