# K-ARGUS Day 5 Deep Research Report: Local Assessment Baseline, Causal DAG Engine & Threat Graph Architecture

**Document Version:** `2.0.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — Core Research Spec  
**Status:** Canonical Foundation for Phase `ENG-05` (Maturity Increment `MVP-1`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0002](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0002) — Zone 2 Assessment Language (C++20 Analytical Core Gate & Zero-Privilege Sandboxing)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Protobuf C++ / Length-Delimited Framing)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Uniform 4-Byte Length-Delimited Unix Domain Sockets)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Strict Unprivileged Zone 2, UID 65534 `nobody`, Dropped Caps)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Terraform/OpenTofu-Grade Plan vs. Apply)  
- [ADR-0022](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0022) — State-First Dynamic Tri-Graph Model ($G_T, G_\pi, G_A$)  
- [ADR-0023](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0023) — Counterfactual SCM Graph Surgery ($do(A)$ & Consequence Certificates $CC_A$)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` SLA $<2\text{ms}$)  
**Parent Specifications & Invariant Alignment:**  
- [`specs/core-problems/02_Problem_2_Independence_Definition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (`INV-IND-01` through `INV-IND-11`)  
- [`specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (`INV-DEP-01` through `INV-DEP-18`)  
- [`specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (`INV-ACT-01` through `INV-ACT-18`)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (`INV-SAF-01` through `INV-SAF-12`)  

---

## 1. Executive Research Summary & Problem Statement

Phase `ENG-05` advances K-ARGUS across **Maturity Increment MVP-1 (Local Security Loop)** by establishing the **Zone 2 Analytical Assessment Engine** (`services/kargus-assess`). In Day 3 and Day 4, the kernel eBPF probe and Rust Ingress Observation Broker achieved real-time syscall interception ($O_0$), semantic validation, and in-toto DSSE Ed25519 cryptographic signing ($O_1 \to O_2$).

Day 5 addresses the fundamental epistemological and systems question:  
$$\boxed{ \text{Assessment} \ne \text{Execution} \quad\land\quad \text{Detection} \ne \text{Containment} }$$

In conventional EDR, XDR, and cloud-native security agents, detection engines either trigger destructive actions directly from observation threads (creating devastating availability outages from false positives) or operate as passive alert loggers (yielding alert fatigue without containment guarantees). 

K-ARGUS establishes an **Ultimate Contender** paradigm inspired by declarative infrastructure reconciliation (Terraform/OpenTofu) and structural causal models (Pearl's do-calculus):
1. **Strict "Plan vs. Apply" Decoupling (`INV-ACT-09`):** Zone 2 is a read-only analytical planner. It accepts signed in-toto DSSE evidence envelopes ($O_2$), maintains an in-memory Causal Dependency DAG ($G_T$), runs local baseline detection rules ($B_0$), simulates containment consequence ($do(A)$), and emits an unprivileged **`ActionProposalObject`** ($O_4$). It possesses **zero actuation capabilities**.
2. **Deterministic Baseline Ladder ($B_0 \to T_1$):** To ensure empirical research rigor under Problem 12 and Problem 13, Day 5 implements the canonical heuristic baseline **$B_0$** (deterministic LOLBin and parent-child execution rules) tested against a frozen ground-truth fixture suite of 20+ scenarios across 6 categories.
3. **Sub-5ms Analytical Latency Budget ($L_{\text{assess}} \le 5\text{ ms}$):** Ingesting, parsing, and graph-evaluating evidence must complete in $\le 5\text{ ms}$ to honor the end-to-end hard containment budget $L_{E2E} \le 10\text{ ms}$ (Prime Directive 0.3).

---

## 2. Invariant Reconciliation Matrix: Action & Independence Governance

To guarantee architectural consistency across all repository layers, Day 5 directly enforces the formal invariants established in Core Problems P2, P3, P4, and P7:

| Invariant ID | Formal Name | Operational Enforcement in Zone 2 C++20 Pipeline |
|---|---|---|
| **`INV-ACT-01`** | **Ephemeral Identity Anchor** | Process entities in $G_T$ are permanently bound to the canonical 5-tuple anchor: $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$. |
| **`INV-ACT-03`** | **Interventional Distinction** | Action consequences must be evaluated via surgical structural intervention $do(A)$, never through naive observational conditioning ($P(Y \mid do(A)) \ne P(Y \mid A)$). |
| **`INV-ACT-04`** | **Non-Compensatory Safety** | High predicted security gain ($\Delta_{\text{security}} \to 1.0$) cannot compensate for a violation of hard availability constraints ($\Delta_{\text{SLA}} > \theta_{\text{veto}}$). |
| **`INV-ACT-05`** | **Forensic State Preservation** | Containment proposals must prioritize reversible cgroup freezing (Tier E1, `cgroup.freeze`) over destructive termination (Tier E4, `SIGKILL`), preserving in-memory forensics. |
| **`INV-ACT-09`** | **Zero Authorization Authority** | Zone 2 emits `ActionProposalObject` ($O_4$). It possesses **zero authority** to mint capability tokens ($O_5$) or invoke kernel containment APIs. |
| **`INV-ACT-10`** | **Deterministic Shield Veto** | If counterfactual simulation reveals an action's worst-case structural blast radius $\mathcal{B}(v_t)$ impacts a protected critical service, the action proposal is hard-vetoed. |
| **`INV-ACT-11`** | **Model Provenance & Horizon** | Every emitted proposal binds its analytical model version (`b0-strict-v1.0.0`), topological digest, and the exact supporting evidence IDs. |
| **`INV-ACT-13`** | **Decision-Sufficient Scoping** | Counterfactual consequence simulation is scoped strictly to the localized forward reachable set $\text{Reach}^+(v_t)$ in $G_T$, bounding traversal complexity to $O(D)$. |
| **`INV-IND-01`** | **Scoped Assurance** | Analytical claims are scoped to specific hypotheses and evidence domains, preventing cross-domain epistemic leakage. |
| **`INV-SAF-02`** | **Reversible Containment SLA** | Proposed containment actions specify a bounded dwell time ($\tau_{\text{dwell}} = 500\text{ ms}$) within which actions self-revert if not reinforced by consensus. |

---

## 3. Comparative Industry Benchmark: Tetragon vs. Falco vs. Falcon vs. K-ARGUS

| Dimension | Cilium Tetragon | Sysdig Falco | CrowdStrike Falcon | K-ARGUS (Ultimate Contender) |
|---|---|---|---|---|
| **Architectural Model** | In-kernel eBPF hooks + userspace Go daemon | In-kernel eBPF/kmod driver + userspace C++ agent | Proprietary OS kernel driver + global cloud graph | 4-Zone Isolation: eBPF (Zone 0) $\to$ Rust Broker (Zone 1) $\to$ Sandboxed C++20 DAG (Zone 2) $\to$ PEP (Zone 3) |
| **Process Lineage Representation** | Kernel BPF map tracking `exec_id` and parent PID table | Stateful userspace thread table (`libsinsp` / `libscap`) | Cloud "Threat Graph" database (nodes & edges via LSM trees) | Causal Directed Acyclic Graph ($G_T$) with 5-point temporal coordinates ($\mathcal{T}$) and canonical 5-tuple anchors |
| **Assessment & Actuation Coupling** | **Tight Coupling:** Inline eBPF filters can kill/SIGKILL directly at syscall interception | **Decoupled (Alert-Only):** Emits JSON alerts to stdout/gRPC; external plugins must act | **Cloud-Centric:** Policy rules delivered from cloud; agent contains if instructed | **Strict Declarative Decoupling (Plan vs. Apply):** Zone 2 emits `ActionProposal` with $CC_A$; Zone 3 PEP sovereignly checks $\Phi_{\text{admit}}$ |
| **Rule & Evaluation Engine** | `TracingPolicy` CRDs compiled to eBPF map selectors | YAML declarative rules with macros, lists, and condition trees | Proprietary cloud behavioral DSL & machine learning sequences | C++20 Rule Engine with Kahn's topological sort, SCM consequence simulation ($do(A)$), and Paraconsistent State Join ($\sqcup$) |
| **False-Positive Collateral Mitigation** | None; inline kill can crash legitimate services | Non-existent; relies on manual rule tuning/exceptions | Cloud-side exception lists and ML confidence thresholds | **Counterfactual Graph Surgery:** Simulates downstream SLA impact ($CC_A$) before proposing reversible `cgroup.freeze` |
| **Privilege Sandboxing of Analytical Engine** | Runs as root / `CAP_SYS_ADMIN` in host namespace | Runs as root / privileged container | Runs as SYSTEM / root kernel service | **Zero-Privilege Sandbox:** Linux UID 65534 (`nobody`), dropped capabilities, strict `seccomp` filter (ADR-0007) |
| **Cryptographic Provenance** | Unsigned JSON / gRPC events | Unsigned JSON alerts | Proprietary encrypted TLS beacons | In-toto DSSE (Ed25519 + BLAKE3) with PAE unambiguous envelope verification (ADR-0004, ADR-0005) |

### 3.1 Cilium Tetragon Insights & Lessons Learned
- **What Tetragon Got Right:** Tetragon replaces noisy userspace polling with event-driven eBPF tracking. By linking parent PIDs and preserving `exec_id`, Tetragon achieves sub-microsecond inline observation without missing short-lived ephemeral processes.
- **Where Tetragon Falls Short:** Tetragon's enforcement model allows `TracingPolicy` rules to execute `sigkill` directly inside the kernel at syscall time. In enterprise environments, a single brittle regex or misplaced path filter instantly halts production workloads without consequence validation. Furthermore, its user-space daemon runs with root privileges, violating least privilege.
- **K-ARGUS Adoption:** K-ARGUS adopts Tetragon's sidecar-free, node-level eBPF interception design, but strictly isolates detection logic from actuation.

### 3.2 Sysdig Falco Insights & Lessons Learned
- **What Falco Got Right:** Falco's declarative YAML rule format with macros and lists is expressive, readable, and highly extensible. Its C++ state engine (`libsinsp`) constructs process lineage by listening to `clone`, `fork`, `execve`, and `exit`.
- **Where Falco Falls Short:** Falco's rule engine evaluates events as ephemeral, isolated streams. It lacks a formal causal dependency graph and cannot compute graph-theoretic consequence. Furthermore, Falco is primarily an alert generator, pushing the containment burden onto external orchestration tooling.
- **K-ARGUS Adoption:** K-ARGUS adopts Falco's declarative rule transparency, but upgrades the underlying engine to a C++20 Causal DAG with deterministic baseline indexing ($B_0$).

### 3.3 CrowdStrike Falcon Threat Graph Insights
- **What CrowdStrike Got Right:** Falcon's Threat Graph treats security events not as disparate logs, but as an interconnected graph narrative (processes, parent-child relationships, network sockets, file modifications). This graph structure enables multi-hop traversal and LOLBin sequence detection.
- **Where CrowdStrike Falls Short:** Threat Graph requires streaming massive volumes of raw telemetry to a centralized cloud, violating air-gapped reproducibility and absolute confidentiality (Prime Directive 0.1). Furthermore, cloud roundtrips incur hundreds of milliseconds of latency, violating our $\le 10\text{ ms}$ hard containment SLA.
- **K-ARGUS Adoption:** K-ARGUS implements a high-performance **Local Causal DAG Engine** in C++20 that runs completely on-host, with zero network egress, achieving sub-5ms graph traversals.

---

## 4. Formal Mathematical Formulations & Algorithms for Day 5

### 4.1 Causal DAG Engine ($G_T$) & Topological Execution (ADR-0014, Problem 4)
The local system state is represented as a directed acyclic graph:
$$G_T = (V, E)$$
Where:
- $V = \{ v_1, v_2, \dots, v_n \}$ is the set of entities (active processes, namespaces, sockets, binary images). Each node $v_i$ is uniquely keyed by its canonical 5-tuple anchor:
  $$\text{Key}(v_i) = \langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$$
- $E \subseteq V \times V$ represents causal dependencies: $(u, v) \in E$ indicates that entity $u$ causally influenced or spawned entity $v$ (e.g., $u = \text{parent process}, v = \text{child execve}$).

#### Invariant P4.2 (DAG Acyclicity & Topological Order):
$$\forall (u, v) \in E \implies \text{Order}(u) < \text{Order}(v) \quad\land\quad \nexists \text{ path } v \leadsto u$$

#### Fast-Path Incremental Cycle Detection ($O(D)$ vs. $O(|V| + |E|)$):
In a process execution tree, edges are added strictly from parent $u$ to child $v$. An edge $(u, v)$ can only form a cycle if $v$ is already an ancestor of $u$.
Instead of running Kahn's algorithm across all $N$ nodes on every single event ($O(|V| + |E|)$), K-ARGUS executes an **ancestor reachability query**:
$$\text{IsAncestor}(v, u) \iff \text{Reach}_{\text{rev}}^+(u) \cap \{ v \} \ne \emptyset$$
Because process trees have bounded depth $D \le 16$, this check completes in $O(D) < 1\ \mu\text{s}$, preserving the sub-millisecond datapath. Full Kahn's topological sort is reserved for periodic batch reconciliation.

### 4.2 Bounded Graph Retention Model (Fork-Bomb & Memory Exhaustion Defense)
To prevent adversarial memory exhaustion from fork bombs or high container churn ($100{,}000\text{ ephemeral procs}$):
- **Node Ceiling:** $|V| \le N_{\max} = 10{,}000$ active nodes.
- **Retention Horizon:** Dead/exited processes are retained for $\Delta T_{\text{retention}} = 60\text{ seconds}$ to preserve forensic lineage.
- **LRU Pruning:** When $|V| > N_{\max}$, the engine prunes exited leaf nodes ($d_{\text{out}}(v) = 0$) whose termination age exceeds $\Delta T_{\text{retention}}$, guaranteeing a hard memory ceiling $\le 32\text{ MB}$.

### 4.3 Counterfactual SCM Graph Surgery ($do(A)$) (ADR-0023, `INV-ACT-03`)
Before proposing containment action $A$ against node $v_{\text{target}}$, the engine constructs the Structural Causal Model:
$$\mathcal{M} = \langle U, V, F, P(U) \rangle$$
Under surgical intervention $do(A = \text{cgroup.freeze}(v_{\text{target}}))$, the structural equation for $v_{\text{target}}$ is replaced by a constant, cutting incoming edges in the mutilated graph $G_{\overline{v_{\text{target}}}}$:
$$\mathcal{M}_{do(A)} = \mathcal{M} \setminus \{ f_{v_{\text{target}}} \} \cup \{ v_{\text{target}} \leftarrow \text{FROZEN} \}$$

The engine traverses the forward reachable set $\text{Reach}^+(v_{\text{target}})$ to compute the total **Blast Radius** $\mathcal{B}(v_{\text{target}})$:
$$\mathcal{B}(v_{\text{target}}) = \{ v_{\text{target}} \} \cup \{ u \in V \mid v_{\text{target}} \leadsto u \}$$

It constructs the **Consequence Certificate** $CC_A$:
$$CC_A = \langle v_{\text{target}}, A, |\mathcal{B}(v_{\text{target}})|, \Delta_{\text{security}}, \Delta_{\text{SLA}}, \tau_{\text{dwell}} \rangle$$
Where:
- $\Delta_{\text{security}} \in [0.0, 1.0]$: predicted threat reduction.
- $\Delta_{\text{SLA}} \in [0.0, 1.0]$: predicted availability and service degradation.
- $\tau_{\text{dwell}} = 500\text{ ms}$: bounded reversible dwell time (ADR-0024).

#### Invariant `INV-ACT-10` (Deterministic Shield Veto):
$$\text{VETO}(A) \iff \exists u \in \mathcal{B}(v_{\text{target}}) \text{ s.t. } \text{IsCriticalService}(u) \lor \Delta_{\text{SLA}} > \theta_{\text{veto}}$$
If any process in the blast radius is marked critical (e.g. `systemd`, `kubelet`, `sshd`), autonomous containment is vetoed, and the proposal is flagged with `require_human_override = true`.

### 4.4 Paraconsistent State Join ($\sqcup$) for Conflicting Telemetry
When multi-sensor observations report contradictory states for the same process entity, K-ARGUS avoids explosive contradiction ($\text{ex falso quodlibet}$) via **Belnap-Dunn 4-valued logic** $\mathcal{B}_4 = \{ \mathbf{T}, \mathbf{F}, \mathbf{B}, \mathbf{N} \}$ (Problem 6):
$$\text{State}(v) = \text{State}_1(v) \sqcup \text{State}_2(v)$$
If Sensor 1 asserts Clean ($\mathbf{T}$) and Sensor 2 asserts Compromised ($\mathbf{F}$), the joined state evaluates to Both/Conflict ($\mathbf{B}$). The engine flags the node as `Suspicious` with conflict mass $\mu_{\text{conflict}} > 0$, triggering elevated scrutiny without crashing the DAG.

### 4.5 Rule Baseline $B_0$: Heuristic Local LOLBin & Lineage Detection
To establish a reproducible empirical benchmark, baseline $B_0$ evaluates deterministic local heuristics:
1. **Rule B0-01 (Interactive Shell Spawned from Webserver / Network Daemon):**
   $$\text{is\_shell}(v_{\text{child}}) \land \text{is\_webserver}(v_{\text{parent}})$$
   Detects web shells and remote command execution vulnerabilities.
2. **Rule B0-02 (Temporary Directory / Fileless Execution):**
   $$v_{\text{child}}.\text{binary\_path} \in \{ \text{"/tmp/*"}, \text{"/var/tmp/*"}, \text{"/dev/shm/*"}, \text{"/run/user/*"} \}$$
   Detects droppers and memory-only malware execution.
3. **Rule B0-03 (Privilege Boundary Mutation):**
   $$v_{\text{child}}.\text{uid} = 0 \land v_{\text{parent}}.\text{uid} > 0 \land \neg \text{is\_legit\_sudo}(v_{\text{child}})$$
   Detects local privilege escalation exploits bypassing standard authentication channels.

---

## 5. Systems Architecture: Zero-Privilege Zone 2 Sandboxing (ADR-0002, ADR-0007)

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 K-ARGUS ZONE 2 SANDBOXED ARCHITECTURE                           │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                 │
│   Zone 1 Ingress Broker (Rust)                   Zone 2 Assessment Engine (C++20)               │
│   ┌───────────────────────────┐                 ┌───────────────────────────────────────────┐   │
│   │ • DSSE Signed Envelopes   │                 │ • Linux Process UID: 65534 (nobody)       │   │
│   │ • Protobuf O2 Framing     │                 │ • Capabilities: Dropped (0 caps)          │   │
│   │ • Length-prefixed UDS     │                 │ • Seccomp: BPF_PROG / NET / KILL BLOCKED  │   │
│   └─────────────┬─────────────┘                 └─────────────────────┬─────────────────────┘   │
│                 │                                                     │                         │
│                 │ Uniform 4-Byte Length-Prefixed Stream               │                         │
│                 ▼ (`/run/kargus/obs_to_assess.sock`)                  ▼                         │
│   ┌───────────────────────────┐                 ┌───────────────────────────────────────────┐   │
│   │ Unix Domain Socket Stream │ ──────────────> │ • RAII UdsStreamListener (POSIX poll)     │   │
│   └───────────────────────────┘                 │ • Google Protobuf C++ Zero-Copy Ingestion │   │
│                                                 │ • In-Toto DSSE Signature Verifier         │   │
│                                                 │ • Local Causal DAG Engine (Kahn + O(D))   │   │
│                                                 │ • Baseline B0 Heuristic Rule Evaluator    │   │
│                                                 │ • Consequence Simulator (do(A) + SCM)     │   │
│                                                 └─────────────────────┬─────────────────────┘   │
│                                                                       │                         │
│                                                                       ▼ Emits Unprivileged      │
│                                                 ┌───────────────────────────────────────────┐   │
│                                                 │ ActionProposalObject Protobuf (kargus.v1) │   │
│                                                 │ • Zero Execution Authority (INV-ACT-09)   │   │
│                                                 │ • Contains Consequence Certificate (CC_A) │   │
│                                                 └───────────────────────────────────────────┘   │
│                                                                                                 │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 5.1 Strict OS Privilege Quarantine (`REQ-ARCH-001`, `REQ-ARCH-002`)
Zone 2 executes with the following non-negotiable OS protections:
1. **User Identity:** Dedicated unprivileged user `kargus-assess` (UID `65534`, GID `65534` / `nobody`).
2. **Capability Mask:** `cap_set_proc` explicitly clears all capabilities:
   $$\text{CAP\_EFFECTIVE} = \emptyset, \quad \text{CAP\_PERMITTED} = \emptyset, \quad \text{CAP\_INHERITABLE} = \emptyset$$
3. **No New Privileges:** `prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)` is set at startup, preventing SUID binary escalation.
4. **Seccomp BPF Quarantine:** Zone 2 installs a seccomp filter blocking `bpf()`, `ptrace()`, `kill()`, `reboot()`, `socket(AF_NETLINK)`, `mount()`, and all raw socket primitives.

---

## 6. Definition of Done (DoD) for Day 5 Research & Design

- [x] Comparative benchmark analyzed across Cilium Tetragon, Sysdig Falco, and CrowdStrike Falcon.
- [x] Invariant Alignment Matrix established linking `INV-ACT-01..18`, `INV-IND-01..11`, and `INV-SAF-02`.
- [x] Strict Plan vs. Apply decoupling formulated: Zone 2 emits `ActionProposalObject`, never execution commands (`INV-ACT-09`).
- [x] In-memory Causal DAG engine ($G_T$) specified with $O(D)$ fast-path ancestor cycle check and Kahn topological sort.
- [x] Bounded graph retention model formulated ($N_{\max} = 10{,}000$, $\Delta T_{\text{retention}} = 60\text{s}$) to defeat fork-bomb DoS attacks.
- [x] Counterfactual SCM graph surgery ($do(A)$) and Deterministic Shield Veto (`INV-ACT-10`) mathematically defined.
- [x] Baseline $B_0$ rule taxonomy formalized for LOLBin, temporary directory, and privilege mutation.
- [x] Zero-privilege OS sandbox verified (UID 65534, dropped capabilities, seccomp profile).
