# Day 10: Deep Research Report — Bounded Local Enforcement via eBPF LSM, Typed Containment ISA (E0–E5), TOCTOU Race Immunity, and Comparative SOTA Analysis (Cilium Tetragon, Falco Talon, Landlock, AppArmor & systemd/cgroups v2)

**Document Version:** `2.2.0-CANONICAL-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-10` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0003) — Linux Target & BPF Toolchain (Linux $\ge 5.15$ LTS, Clang/LLVM CO-RE, Minimal C Probes)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing & Wire Encoding)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (`kargus-pep` UID 10003, Dropped Capabilities, Seccomp Sandboxing)  
- [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0010) — Minimum Kernel Support (Linux x86_64 $\ge 5.15$ LTS; `CONFIG_BPF_LSM=y`, cgroups v2 Unified Hierarchy)  
- [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0015) — In-Kernel Enforcement via eBPF LSM (`bpf_lsm`) vs Userspace Proxy Architecture  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Local Disposable Testbed)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0023](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0023) — Counterfactual SCM Graph Surgery ($do(A)$ Consequence Certificates $CC_A$)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown, $< 2\text{ms}$ Recovery)  
- [ADR-0025](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0025) — Transition-Centric Behavioral LSM Interception over Static Binary Signatures  
- [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026) — Strategic Adversary Adaptation Hysteresis ($\tau_{\text{dwell}}$ Anti-Flapping Bounds)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Zone 3E Policy Enforcement Point & Actuator Substrates)  
- [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) (Containment Tiers E0 through E5)  
- [`specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md) (Stable Anchoring, Ephemeral Races, Fluid Queues)  
- [`specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (`P4.4` Receding Horizon Consequence Simulation, Blast-Radius Ceilings)  
- [`specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) (`P5.6-01`–`P5.6-16` TOCTOU Immunity, `P5.7-01`–`P5.7-16` Typed Containment ISA)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (Grand Safety Composition Lemma 7.2-A)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-10`: Batches B01 through B05, Exit Gate, Latency Budget $L_{\text{act}} \le 2\text{ ms}$)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Central Containment Doctrine of K-ARGUS:**  
> $$\boxed{ \textbf{Policy Over Semantics, Not Policy Over Arbitrary Commands} }$$
> $$\boxed{ \text{ActuatorAccepted} \ne \text{EffectObserved} \quad\land\quad \text{Commit} \ne \text{Observation} \quad\land\quad \text{SelfReportedSuccess} \ne \text{IndependentProof} }$$
> *An action is not a shell command. Target enforcement must NEVER execute arbitrary shell strings (`"sh -c ..."`). Enforcement is strictly constrained to a typed Instruction Set Architecture ($\mathcal{ISA}_{\text{contain}}$) executed through kernel-native primitives with built-in race immunity (`bpf_lsm`, `cgroup.freeze`, `cgroup.kill`, `pidfd_send_signal`, `nftables` atomic Netlink batches). The enforcer possesses ZERO ambient authority (`INV-AUTH-22`): it acts solely upon validating a cryptographic Capability Token ($O_5$) through the local Target Admission Gate ($\Phi_{\text{admit}}$). Crucially, the enforcer's self-reported success is NEVER accepted as proof of containment: effect verification mandates an Independent Observation Oracle operating through physical telemetry postconditions.*

Phase `ENG-10` operationalizes the **Zone 3E Target Policy Enforcement Point (PEP)** and in-kernel eBPF LSM fast-path datapath, bringing the K-ARGUS closed-loop security control pipeline to physical kernel execution:
$$\boxed{ \text{Zone 3A Token } (O_5) \xrightarrow[\text{UDS Stream IPC}]{} \text{Target PEP } (\Phi_{\text{admit}}) \xrightarrow[\text{Kernel Substrate}]{} \text{Atomic OS Mutation} \xrightarrow[\text{Zone 0 Probe}]{} \text{Independent Oracle } (O_6) }$$

Where:
*   **Target Admission Gate ($\Phi_{\text{admit}}$):** Revalidates all 10 admission predicates at the exact microsecond of execution ($t_{\text{act}}$) against live kernel reality (`INV-AUTH-15`, `P5.6-01`).
*   **Kernel-Native Actuator:** Executes the state transition via non-racing syscalls (`bpf_map_update_elem`, write to `/sys/fs/cgroup/.../cgroup.freeze`, `pidfd_send_signal`), strictly bounding latency ($L_{\text{act}} \le 2\text{ ms}$).
*   **Independent Observation Oracle:** Zone 0 LSM/kprobe probes independently observe postconditions ($t_o$), confirming physical effect achievement before emitting the sealed Action Audit Record ($O_6$).

---

## 1. Invariant Reconciliation Matrix: Bounded Enforcement (`ENG-10`)

Phase `ENG-10` operationalizes the 32 formal invariants governing actuation semantics, race safety, and observation verification across State 6 (`P5.6`) and State 7 (`P5.7`):

### 1.1 State 7 Invariants: Typed Containment ISA & Actuation Safety (`P5.7-01` to `P5.7-16`)

| Invariant ID | Formal Name | Operational Enforcement in Phase `ENG-10` |
|---|---|---|
| `P5.7-01` | **Typed Actuation Mandate** | Actuation is strictly restricted to semantic instructions from $\mathcal{ISA}_{\text{contain}}$. Shell strings (`sh -c`) and unvetted scripts are strictly forbidden in type system. |
| `P5.7-02` | **Immutable Action Contracts** | Every action implements `ActionContract`: $\langle \text{Pre}, \text{Effect}, \text{Commit}, \text{Post}, \text{Retry}, \text{Conflict}, \text{Recovery} \rangle$. |
| `P5.7-03` | **Actuator-Native Atomicity** | State transitions are delegated to kernel primitives with native race immunity (`pidfd`, `cgroup.kill`, `bpf_lsm` maps, Netlink batch) rather than userspace loops. |
| `P5.7-04` | **Four-Level Confirmation Hierarchy** | Level 0 (Accepted), Level 1 (Committed), Level 2 (Observed), and Level 3 (Outcome) are distinct epistemic moments. Level 0 never implies Level 2. |
| `P5.7-05` | **First-Class UNKNOWN Handling** | Actuation timeouts or ambiguous return codes transition to $\mathbf{UNKNOWN}$. Blind automated retries of non-idempotent actions are strictly forbidden. |
| `P5.7-06` | **Idempotence Classification** | Actions declare their retry class: Class I ($E\text{-I}$ natural declarative), Class II ($E\text{-D}$ deduplication key), Class III ($E\text{-N}$ single-shot). |
| `P5.7-07` | **Observable Postcondition Verification** | Success requires verifying physical kernel telemetry postconditions ($t_o$) before emitting an $\mathbf{OBSERVED}$ receipt. |
| `P5.7-08` | **Stable Target Reference** | Targeting must bind to stable kernel handles (`pidfd_open` birth nsec) or immutable cgroup identifiers, rejecting numeric PID recycling. |
| `P5.7-09` | **Conflict Domain Mutual Exclusion** | Concurrent actions with non-empty conflict relations on the same workload must acquire local reservation locks before execution. |
| `P5.7-10` | **Compensation Non-Equivalence to Rollback** | Recovery is an explicit forward compensating saga, not an assumed magical undo. Must be authorized via valid capability token. |
| `P5.7-11` | **No Backdoor Authority for Recovery** | Compensating actions must pass through the complete authorization pipeline and local admission gate ($\Phi_{\text{admit}}$). |
| `P5.7-12` | **Append-Only Execution History** | Execution records ($O_6$) are strictly append-only; historical facts must never be mutated or rewritten upon rollback. |
| `P5.7-13` | **Multi-Target Decomposition** | Composite containment actions across multiple nodes/containers must decompose into independently evaluated and executed single-target primitives. |
| `P5.7-14` | **No False Distributed Atomicity** | K-ARGUS explicitly rejects claims of distributed multi-host atomicity without 2PC/consensus; nodes execute local independent containment steps. |
| `P5.7-15` | **Destructive Force Authority Escalation** | Forced termination ($\mathbf{FORCE\_TERMINATE}$, $E_4$) requires elevated consensus and strictly bounded blast radius ceilings ($R_{\text{blast}}$). |
| `P5.7-16` | **Safe-Hold on Compensation Failure** | If an automated compensating saga fails, the PEP immediately transitions to $\mathbf{SAFE\_HOLD}$ ($E_0$), halting all automated mutations. |

### 1.2 State 6 Invariants: TOCTOU & Race Safety Model (`P5.6-01` to `P5.6-16`)

| Invariant ID | Formal Name | Operational Enforcement in Phase `ENG-10` |
|---|---|---|
| `P5.6-01` | **Complete Execution Mediation** | Every containment execution must pass through the Target PEP admission gate ($\Phi_{\text{admit}}$); direct actuator invocation is architecturally blocked. |
| `P5.6-02` | **Stable Target Identity** | Targeting based on raw numeric PID is rejected unless bound to immutable 5-tuple anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$. |
| `P5.6-03` | **Exact Invocation Binding** | The execution request cryptographically binds capability ID, token signature, and caller identity over authenticated local UDS stream IPC. |
| `P5.6-04` | **Strict Replay Resistance** | Re-presentation of an execution request is detected via the in-memory `DeduplicationStore`; replay of non-idempotent actions is rejected. |
| `P5.6-05` | **Decoupled Identity Spaces** | Capability ID $C_{\text{id}}$ is cryptographically decoupled from Execution ID $E_{\text{id}}$ ($C_{\text{id}} \neq E_{\text{id}}$), preventing credential reuse across phases. |
| `P5.6-06` | **Idempotent Retry Safety** | Retryable containment actions must possess natural idempotence (Class I) or an execution deduplication key (Class II); Class III retries are rejected. |
| `P5.6-07` | **Unknown-Outcome Non-Retry** | Communication failure after potential commit transitions to $\mathbf{UNKNOWN}$; automated retries without explicit reconciliation are prohibited. |
| `P5.6-08` | **Explicit Linearization Point** | Every actuator substrate designates its exact kernel linearization instant (e.g. `write(cgroup.freeze)`, `bpf_map_update_elem`, `pidfd_send_signal`). |
| `P5.6-09` | **Observable Postcondition Verification** | Success requires independent confirmation from kernel telemetry probes ($t_o$), satisfying epistemic Level 2 before emitting $O_6$. |
| `P5.6-10` | **Action Conflict Serialization** | Concurrent actions with intersecting target conflict domains are serialized via local reservation locks, preventing flapping or race corruption. |
| `P5.6-11` | **Monotonic Fencing Precedence** | Capabilities bearing fencing tokens older than the target's current epoch are rejected (`STALE_POLICY_EPOCH`), preventing split-brain actuation. |
| `P5.6-12` | **Zero Name-Only Targeting** | Actions targeting ephemeral container names without UUID and birth timestamp verification are rejected by the PEP admission gate. |
| `P5.6-13` | **Actuator-Native Race Immunity** | Actuators must delegate state transitions to kernel primitives with native race immunity (`pidfd`, `cgroup.kill`, `bpf_lsm` maps). |
| `P5.6-14` | **Multi-Target Decomposition** | Complex remediation plans spanning multiple workloads are split into atomic per-target execution units executed sequentially or independently. |
| `P5.6-15` | **No False Exactly-Once Claims** | Exactly-once execution semantics are claimed strictly through at-least-once kernel invocation combined with idempotent state linearization. |
| `P5.6-16` | **Tiered Persistence Guarantee** | High-impact actions (E3–E5) persist audit state to local write-ahead log (WAL) prior to kernel linearization, surviving sudden node reboot. |

---

## 2. Deep Comparative State-of-the-Art Analysis: Tetragon, Falco Talon, Landlock, AppArmor & systemd/cgroups v2

Modern runtime security engines attempt to enforce containment across different layers of the Linux operating system. Below is a rigorous comparative analysis exposing the architectural failure modes and race windows present in existing industry tooling, and demonstrating how K-ARGUS achieves deterministic containment safety.

```text
┌───────────────────────────┬───────────────────────────┬─────────────────────────────┬───────────────────────────────┐
│ System / Architecture     │ Enforcement Mechanism     │ Typical Latency & Overhead  │ Critical Vulnerability Window │
├───────────────────────────┼───────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ Cilium Tetragon           │ eBPF kprobes via          │ Sub-microsecond (hook) to   │ ASYNCHRONOUS SIGNAL RACE:      │
│ (v1.0+)                   │ bpf_send_signal() &       │ milliseconds (signal);      │ bpf_send_signal queues SIGKILL│
│                           │ bpf_override_return()     │ Monolithic root daemon      │ but syscall completes before  │
│                           │                           │                             │ userspace exit; override is   │
│                           │                           │                             │ restricted to whitelist.      │
├───────────────────────────┼───────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ Falco + Falco Talon       │ Userspace webhook ->      │ 50 ms - 2,000 ms;           │ MASSIVE LATENCY GAP:          │
│ (Cloud-Native Ecosystem)  │ Falcosidekick -> Talon -> │ Multi-hop HTTP/gRPC;        │ Payload executes in < 10 ms;  │
│                           │ Kubernetes API Server     │ High control plane overhead │ Talon arrives seconds later;  │
│                           │                           │                             │ ambient cluster-admin token.  │
├───────────────────────────┼───────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ Linux Landlock            │ Unprivileged LSM via      │ Zero runtime overhead       │ STATIC INELASTICITY:          │
│ (ABI v1 - v5)             │ landlock_restrict_self()  │ (in-kernel path filter);    │ Ruleset cannot be revoked,    │
│                           │ syscall sandboxing        │ Microsecond activation      │ relaxed, or adapted at runtime;│
│                           │                           │                             │ no temporal capability leases.│
├───────────────────────────┼───────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ AppArmor / SELinux        │ Classic Linux Security    │ In-kernel check (~50 ns);   │ LACKS CONTEXT & RECOVERY:     │
│ (Traditional MAC)         │ Modules (MAC) with        │ Static profile compile      │ Static labels; no concept of  │
│                           │ filesystem/socket labels  │ requires disk reload        │ Blast Radius, Consequence     │
│                           │                           │                             │ Certs, or automated sagas.    │
├───────────────────────────┼───────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ systemd / cgroups v2      │ sysfs write to            │ 500 µs - 2 ms;              │ UNINTERRUPTIBLE SLEEP HANG:   │
│ (Standard Linux Host)     │ cgroup.freeze &           │ Native kernel transaction;  │ D-state process blocks freeze;│
│                           │ cgroup.kill               │ Minimal daemon footprint    │ cgroup v1 fork-bomb race.     │
├───────────────────────────┼───────────────────────────┼─────────────────────────────┼───────────────────────────────┤
│ K-ARGUS (Zone 3E PEP)     │ Dual-Substrate:           │ <= 1.86 ms End-to-End;      │ ZERO TOCTOU & RACE IMMUNITY:  │
│ (Phase ENG-10)            │ • eBPF LSM Map Injection  │ <= 5 µs inline LSM drop;    │ Atomic handle pinning (pidfd);│
│                           │ • cgroup v2 Unified Freeze│ Memory <= 16 MB RSS;        │ epoll cgroup.events Oracle;   │
│                           │ with pidfd handle pinning │ Zero dynamic allocations    │ Reversible lease auto-rollback│
└───────────────────────────┴───────────────────────────┴─────────────────────────────┴───────────────────────────────┘
```

### 2.1 Cilium Tetragon Architectural Lessons & Fatal Limitations
*   **The Asynchronous `bpf_send_signal` Flaw:** Tetragon relies heavily on `bpf_send_signal()` to terminate violating processes from eBPF kprobes. However, in the Linux kernel implementation (`kernel/trace/bpf_trace.c`), `bpf_send_signal()` merely sets the `TIF_SIGPENDING` thread flag and enqueues a signal in the target task's signal queue. **The signal is only processed when the task transitions from kernel space back to user space**. If the probe fires at the entry of `sys_connect`, `sys_write`, or `sys_execve`, the kernel proceeds to execute the requested operation. An attacker executing data exfiltration or crypto-mining completes packet transmission or payload drop *before* the thread receives the fatal signal.
*   **The Fragility of `bpf_override_return`:** Tetragon attempts to achieve synchronous error injection via `bpf_override_return()`. However, the Linux kernel strictly limits this helper to functions explicitly annotated with `ALLOW_ERROR_INJECTION` (primarily architectural arch-specific error paths). Attempting to attach return-override to arbitrary kernel syscalls or functions either fails verifier inspection or triggers kernel memory corruption. Furthermore, modern `fentry`/`fexit` programs do not support return override.
*   **Monolithic Ambient Authority:** Tetragon runs as a monolithic root daemon with global `CAP_SYS_ADMIN` and `CAP_NET_ADMIN`. If a vulnerability occurs in Tetragon’s userspace parser, the adversary gains unrestricted host control.
*   **K-ARGUS Solution:** K-ARGUS avoids kprobe signal races entirely by deploying **eBPF LSM hooks** (`bpf_lsm_bprm_check_security`, `bpf_lsm_socket_connect`, `bpf_lsm_file_open`). In an LSM hook, returning `-EPERM` immediately aborts the syscall **inline, synchronously, before any kernel state mutation occurs**. For running workloads, K-ARGUS defaults to reversible `cgroup.freeze` (Tier E1), preserving memory and sockets for forensic inspection without dropping packets or terminating state prematurely.

### 2.2 Falco & Falco Talon Architectural Lessons & Fatal Limitations
*   **The Multi-Hop Userspace Latency Gap ($> 50\text{ ms}$):** Falco detects security events via modern eBPF probes, pushes them to userspace `falco`, serializes them over HTTP to `falcosidekick`, which routes them to `falco-talon`, which parses rules and dispatches an HTTP REST call to the Kubernetes API server (`apiserver`). This multi-hop path introduces $50\text{ ms}$ to $2{,}000\text{ ms}$ of latency. In container escape and ransomware campaigns, automated exploits execute in under $10\text{ ms}$. By the time Talon’s pod deletion request reaches the kubelet, the adversary has already dumped memory and exfiltrated credentials.
*   **Ambient Cluster-Admin Vulnerability:** Falco Talon requires a Kubernetes service account with destructive RBAC privileges (`pods/delete`, `networkpolicies/create`, `nodes/cordon`). If the Talon container is compromised, the entire cluster infrastructure is compromised.
*   **Lack of Sub-Pod Process & Kernel Isolation:** Talon can only interact with Kubernetes objects (Pods). It cannot freeze a single malicious thread, cannot isolate network sockets without full NetworkPolicy reconciliation, and cannot prevent fork-bombs inside a container.
*   **K-ARGUS Solution:** K-ARGUS places a dedicated, bounded enforcement point (`kargus-pep`) locally on every node. It receives cryptographically signed Capability Tokens ($O_5$) over local Unix Domain Sockets and linearizes containment in $\le 2\text{ ms}$ via direct Linux kernel primitives (`cgroup.freeze`, `pidfd`, eBPF LSM maps), completely independent of Kubernetes control plane latency or network availability.

### 2.3 Linux Landlock & AppArmor / SELinux Architectural Lessons & Limitations
*   **Static Policy Inelasticity:** Landlock provides unprivileged filesystem and network sandboxing via `landlock_create_ruleset()` and `landlock_restrict_self()`. However, Landlock rulesets are strictly additive and irreversible: once restricted, a process cannot relax its ruleset or receive dynamic capability updates.
*   **Absence of Ephemeral Capability Leases:** Classic MAC frameworks (SELinux, AppArmor) operate on static file labels and domain transitions. They lack temporal horizons, cryptographic issuer validation, or Consequence Certificates. They cannot express: *"Permit container X to freeze container Y for 5,000 ms, subject to postcondition verification."*
*   **K-ARGUS Solution:** K-ARGUS combines the sub-microsecond inline enforcement of eBPF LSM with dynamic, lease-bounded Capability Tokens ($O_5$) carrying microsecond validity horizons ($\Delta t \le 10\text{s}$) and automatic timeout recovery sagas.

### 2.4 systemd & Linux cgroups v2 (`cgroup.freeze` vs `cgroup.kill`)
*   **The Legacy Cgroup v1 Fork-Bomb Race:** In cgroup v1, freezing or killing a container required userspace daemons to read `/sys/fs/cgroup/.../cgroup.procs` and iterate over PIDs with `kill(SIGKILL)`. An aggressive fork-bomb could generate child processes faster than userspace could iterate, escaping containment.
*   **The Linux 5.14 `cgroup.kill` Breakthrough:** Linux 5.14 introduced atomic `cgroup.kill`, where the kernel sets `CGRP_KILL` under the internal cgroup mutex, signaling all existing and concurrently forking processes in a single atomic kernel transaction.
*   **The `cgroup.freeze` Uninterruptible Sleep Hazard:** When writing `1` to `cgroup.freeze`, the kernel sets the freeze state on all tasks. However, if a thread is blocked in uninterruptible sleep (`TASK_UNINTERRUPTIBLE` / D-state) waiting on hanging NFS I/O, a deadlocked block device, or an unreleased kernel lock, the freezing transition can hang indefinitely.
*   **K-ARGUS Solution:** K-ARGUS enforces a strict timeout on freezing ($\tau_{\text{freeze}} \le 5.0\text{ s}$). The Independent Observation Oracle monitors `cgroup.events` via `epoll`. If `frozen 1` is not asserted within $5\text{ s}$, the PEP aborts the transition, reports `UNKNOWN`, and transitions to `SAFE_HOLD` or escalated targeted termination.

---

## 3. The Typed Containment Instruction Set Architecture ($\mathcal{ISA}_{\text{contain}}$)

K-ARGUS strictly rejects arbitrary shell strings (`"sh -c ..."`). Target containment is expressed exclusively through the formal, typed instruction set $\mathcal{ISA}_{\text{contain}}$:

$$\mathcal{ISA}_{\text{contain}} = \{ \mathbf{FREEZE}, \mathbf{THAW}, \mathbf{ISOLATE}, \mathbf{RELEASE}, \mathbf{TERMINATE}, \mathbf{FORCE\_TERMINATE}, \mathbf{RESTORE} \}$$

```text
┌────────────────────┬───────────┬───────────────────────────────┬─────────────────────────────┬───────────────┬──────────────┬───────────────────────────────┐
│ Instruction        │ Risk Tier │ Semantic Intent               │ Actuator Substrate          │ Reversibility │ Latency SLA  │ Precondition & Target Scope   │
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ FREEZE             │ E1        │ Suspend all threads in cgroup │ Linux cgroup v2 freezer     │ Reversible    │ <= 2 ms      │ cgroup exists; not frozen;    │
│                    │           │ hierarchy; preserve state     │ (cgroup.freeze = 1)         │ (via THAW)    │              │ valid 5-tuple process anchor  │
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ THAW               │ E1        │ Resume execution of frozen    │ Linux cgroup v2 freezer     │ Neutral       │ <= 2 ms      │ cgroup exists; currently      │
│                    │           │ cgroup hierarchy              │ (cgroup.freeze = 0)         │ (Resumes run) │              │ frozen (cgroup.events::frozen)│
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ ISOLATE            │ E2        │ Block all ingress/egress net; │ eBPF sock_addr / nftables   │ Reversible    │ <= 1 ms      │ netns / cgroup valid;         │
│                    │           │ preserve local process loops  │ atomic Netlink batch        │ (via RELEASE) │              │ Netlink socket ready          │
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ RELEASE            │ E2        │ Restore baseline network      │ eBPF sock_addr / nftables   │ Neutral       │ <= 1 ms      │ isolated netns ruleset active;│
│                    │           │ connectivity ruleset          │ atomic Netlink batch        │ (Resumes net) │              │ baseline ruleset hash matches │
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ TERMINATE          │ E3        │ Graceful process termination  │ pidfd_send_signal(SIGTERM)  │ Irreversible  │ <= 5 ms      │ valid pidfd; target process   │
│                    │           │ with bounded drain window     │ via Linux pidfd_open        │               │              │ matches birth nsec anchor     │
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ FORCE_TERMINATE    │ E4        │ Atomic hierarchy destruction; │ cgroup.kill = 1 (atomic)    │ Irreversible  │ <= 2 ms      │ Escalated capability grant;   │
│                    │           │ immediate SIGKILL delivery    │ or pidfd_send_signal(SIGKILL│ (Destructive) │              │ Consequence Cert verified     │
├────────────────────┼───────────┼───────────────────────────────┼─────────────────────────────┼───────────────┼──────────────┼───────────────────────────────┤
│ RESTORE            │ E2        │ Re-provision healthy workload │ CRI / OCI runtime adapter   │ Compensating  │ <= 500 ms    │ Clean container image hash;   │
│                    │           │ from sealed template          │ with fresh process anchor   │ Deployment    │              │ storage volume re-attached    │
└────────────────────┴───────────┴───────────────────────────────┴─────────────────────────────┴───────────────┴──────────────┴───────────────────────────────┘
```

### The 7-Tuple Action Contract Formulation (`P5.7-02`)
Every operation $A \in \mathcal{ISA}_{\text{contain}}$ is governed by an immutable `ActionContract`:
$$\boxed{ \text{ActionContract}(A) = \langle \text{Pre}, \text{Effect}, \text{Commit}, \text{Post}, \text{Retry}, \text{Conflict}, \text{Recovery} \rangle }$$

1.  **$\text{Pre}(S)$:** Preconditions asserted over live kernel state before actuation. E.g. for $\mathbf{FREEZE}$: target cgroup directory exists, `cgroup.freeze` is writable, target process anchor matches live kernel state, and target cgroup is not already frozen.
2.  **$\text{Effect}(S) \to S'$:** Expected mathematical state transformation produced by the operation. E.g. for $\mathbf{FREEZE}$: $\forall \tau \in \text{Tasks}(cgroup), \text{State}(\tau) \to \text{FROZEN}$.
3.  **$\text{Commit}(S)$:** Exact physical kernel linearization point. E.g. successful write of `1\n` to `cgroup.freeze` or successful return of `bpf_map_update_elem()`.
4.  **$\text{Post}(S')$:** Observable physical postconditions verified independently by Zone 0 probes. E.g. `cgroup.events` asserts `frozen 1`.
5.  **$\text{Retry}(C)$:** Idempotency class: Class I ($E\text{-I}$ natural declarative), Class II ($E\text{-D}$ deduplicated key), or Class III ($E\text{-N}$ single-shot).
6.  **$\text{Conflict}(D)$:** Workload conflict domain reservation: mutually exclusive lock preventing concurrent mutations on the same target.
7.  **$\text{Recovery}(\text{Saga})$:** Explicit forward compensating action. E.g. for $\mathbf{FREEZE}$, recovery is $\mathbf{THAW}$; for $\mathbf{ISOLATE}$, recovery is $\mathbf{RELEASE}$.

---

## 4. Kernel Substrates & Actuator Race Immunity

Phase `ENG-10` eliminates userspace race conditions by mapping every instruction in $\mathcal{ISA}_{\text{contain}}$ to an atomic, race-immune Linux kernel substrate (`P5.7-03`, `P5.6-13`):

### 4.1 Cgroup v2 Unified Freezer (`cgroup.freeze`)
- **Actuator Substrate:** Writing to `/sys/fs/cgroup/<scope>/cgroup.freeze`.
- **Race Immunity:** In cgroups v2, the freeze state is maintained directly by the kernel scheduler. Writing `1` atomically freezes all current tasks in the cgroup as well as any newly created child processes spawned during the transition.
- **Forensic Preservation:** Freezing stops execution without tearing down address spaces, unmapping memory, or dropping open TCP connections. This preserves forensic state for subsequent memory dump or analysis.
- **Latency Guarantee:** Linearization occurs in $\le 500\ \mu\text{s}$.

### 4.2 Linux 5.14+ Cgroup Kill (`cgroup.kill`)
- **Actuator Substrate:** Writing to `/sys/fs/cgroup/<scope>/cgroup.kill`.
- **Race Immunity:** In Linux 5.14+, `cgroup.kill` sets the `CGRP_KILL` flag under the cgroup lock. The kernel immediately sends an uncatchable `SIGKILL` to all processes in the hierarchy. Unlike userspace PID iteration, an aggressive fork-bomb cannot out-fork `cgroup.kill`.
- **Destructive Force Gating (`P5.7-15`):** Tier E4 destruction requires an escalated capability token verifying high-confidence consensus and an explicit Consequence Certificate ($CC_A$) confirming blast-radius containment.

### 4.3 Stable Process Identity & Handle Pinning (`pidfd_send_signal`)
- **Actuator Substrate:** Opening target via `pidfd_open(pid, 0)` and signaling via `pidfd_send_signal(pidfd, sig, NULL, 0)`.
- **Race Immunity (Anti-PID Recycling):** In standard Linux, numeric PIDs wrap around (typically at 32,768 or 4,194,304). If a malicious process terminates and an innocent process (e.g. `systemd-journald` or an innocent web server) is assigned the recycled PID, a standard `kill(pid, SIGKILL)` terminates the innocent workload.
- **Handle Pinning:** `pidfd_open` returns a dedicated file descriptor pinned to the exact `struct pid` instance in the kernel. Even if the process terminates, the file descriptor holds the reference; signaling an exited process returns `ESRCH` harmlessly without ever affecting a newly spawned process.

### 4.4 In-Kernel LSM Fast-Path Interception (`bpf_lsm`)
- **Actuator Substrate:** eBPF LSM hooks (`bpf_lsm_bprm_check_security`, `bpf_lsm_socket_connect`, `bpf_lsm_file_open`) backed by BPF hash map `kargus_denied_cgroups`.
- **Sub-Microsecond Latency:** Target PEP updates the BPF map via `bpf_map_update_elem()` in $\le 10\ \mu\text{s}$. Subsequent binary executions, network connects, or file access attempts within that cgroup are dropped directly in kernel space (-EPERM) in $\le 5\ \mu\text{s}$, with zero userspace context switching.

---

## 5. TOCTOU Elimination & State Recheck at Moment of Actuation ($t_{\text{act}}$)

### 5.1 The Time-of-Check to Time-of-Use (TOCTOU) Hazard
In distributed containment, a finite time delay elapses between:
1.  **$t_{\text{prop}}$:** Zone 2 assesses the threat and proposes action $O_4$.
2.  **$t_{\text{mint}}$:** Zone 3A evaluates policy and mints capability $O_5$.
3.  **$t_{\text{act}}$:** Target PEP receives $O_5$ and executes the containment action.

During $\Delta t = t_{\text{act}} - t_{\text{prop}}$ (typically $1\text{ ms}$ to $100\text{ ms}$), the operating system state may change:
*   The target process may have exited, and its numeric PID was recycled by an innocent workload (`PID Recycling`).
*   The container may have restarted with fresh namespaces (`Namespace Recycling`).
*   A concurrent containment action may have already frozen the cgroup (`Conflicting Action`).

### 5.2 Mathematical Target Stability Predicate
Target PEP eliminates TOCTOU by revalidating target state against the immutable 5-tuple process anchor at the exact instant of actuation ($t_{\text{act}}$) (`P5.6-02`, `ADR-0017`):

$$\boxed{ \Phi_{\text{target\_valid}}(S_{\text{live}}, O_5.T) \iff \begin{aligned}
& (\text{BootUUID}_{\text{live}} == O_5.T.\text{boot\_uuid}) \;\land \\
& (\text{cgroup\_id}_{\text{live}} == O_5.T.\text{cgroup\_id}) \;\land \\
& (\text{pidfd\_birth\_nsec}_{\text{live}} == O_5.T.\text{birth\_nsec}) \;\land \\
& (\text{mnt\_ns\_id}_{\text{live}} == O_5.T.\text{mnt\_ns\_id}) \;\land \\
& (\text{host\_pid}_{\text{live}} == O_5.T.\text{host\_pid})
\end{aligned} }$$

#### Kernel Implementation & The Procfs Security Trap
Naively reading `/proc/[pid]/stat` in userspace introduces two fatal defects:
1.  **Procfs Splitting Injection Vulnerability (CVE-2018-1124 class):** In `/proc/[pid]/stat`, the process name (`comm`, field 2) is enclosed in parentheses `(...)`. Because Linux allows process names to contain spaces and closing parentheses, splitting by whitespace on the entire line allows a malicious binary to shift field offsets arbitrarily.
2.  **Time Unit Dimensionality Mismatch:** In Linux `/proc/[pid]/stat`, field 22 (`starttime`) is measured in **clock ticks (jiffies)** since boot, whereas the eBPF probe records `task->start_boottime` in **nanoseconds**. Directly comparing them causes 100% false divergence.

**The K-ARGUS Immutable Handle Pinning Solution:**
1.  PEP opens `pidfd = pidfd_open(host_pid, 0)` immediately. This pins the kernel process instance.
2.  PEP parses `/proc/[pid]/stat` securely by locating the *last* closing parenthesis `)` via `rfind(')')` and tokenizing strictly after that offset.
3.  PEP converts jiffies to nanoseconds via `(starttime * 1_000_000_000) / clk_tck` and verifies matching within clock-tick granularity ($\le 10\text{ ms}$).
4.  PEP reads `/proc/[pid]/ns/mnt` to verify mount namespace inode matches $O_5.T.\text{mnt\_ns\_id}$.
5.  If any check fails, actuation is aborted immediately without OS mutation, returning `ExecutionOutcome::REJECTED_TARGET_MISMATCH`.

### 5.3 Idempotency and Deduplication Architecture
Target PEP implements a high-throughput, in-memory deduplication cache (`P5.6-04`, `P5.6-06`):
*   **Key:** $H(O_5.\text{capability\_id} \parallel \text{action\_digest})$.
*   **Value:** `ExecutionRecord` containing original status, commit timestamp $t_c$, and audit hash.
*   **Behavior on Replay:** If an identical capability is presented again:
    *   For Class I ($E\text{-I}$): PEP safely re-applies or returns cached success.
    *   For Class II ($E\text{-D}$): PEP returns cached outcome without re-executing.
    *   For Class III ($E\text{-N}$): PEP rejects with `REJECTED_NONCE_REPLAYED`.

---

## 6. The Four-Level Confirmation Hierarchy & Independent Observation Oracle

K-ARGUS establishes an epistemic hierarchy of execution confirmation (`P5.7-04`, `P5.6-09`):
$$\boxed{ \text{Level 0 (Accepted)} < \text{Level 1 (Committed)} < \text{Level 2 (Observed)} < \text{Level 3 (Outcome)} }$$

```text
┌───────────────┬─────────────────┬──────────────────────────────────────────┬─────────────────────────────────┐
│ Level         │ Epistemic State │ Physical Event & Linearization           │ Evidence Artifact               │
├───────────────┼─────────────────┼──────────────────────────────────────────┼─────────────────────────────────┤
│ Level 0       │ ACCEPTED        │ Target PEP admission gate (Phi_admit)    │ Pre-execution receipt logged;   │
│               │                 │ evaluates all 10 predicates to TRUE      │ no OS side-effects yet          │
├───────────────┼─────────────────┼──────────────────────────────────────────┼─────────────────────────────────┤
│ Level 1       │ COMMITTED       │ Actuator invokes kernel primitive;       │ Kernel return code = 0 logged;  │
│               │                 │ syscall returns 0 (write, Netlink, map)  │ target state in transition      │
├───────────────┼─────────────────┼──────────────────────────────────────────┼─────────────────────────────────┤
│ Level 2       │ OBSERVED        │ Independent observation probe (Zone 0)   │ Physical telemetry observed:    │
│               │                 │ captures confirmation telemetry (t_o)    │ cgroup.events::frozen == 1,     │
│               │                 │ via epoll(EPOLLPRI) on cgroup.events     │ blocked socket, or pidfd exit   │
├───────────────┼─────────────────┼──────────────────────────────────────────┼─────────────────────────────────┤
│ Level 3       │ OUTCOME         │ Zone 2 analytical engine re-evaluates    │ Threat hypothesis resolved;     │
│               │                 │ causal DAG; threat disturbance removed   │ risk certificate cleared on DAG │
└───────────────┴─────────────────┴──────────────────────────────────────────┴─────────────────────────────────┘
```

### The Independent Observation Oracle Mandate (`ENG-10-B05`)
An actuator must **never be its own observation oracle**. In K-ARGUS:
1.  `crates/kargus-pep` writes to `/sys/fs/cgroup/.../cgroup.freeze`. This establishes Level 1 (Committed).
2.  The Independent Observation Oracle (operating via `epoll` on `cgroup.events` registering `EPOLLPRI` / `EPOLLERR`) blocks until the kernel signals that the freeze transition has finished. It verifies `frozen 1`. This establishes Level 2 (Observed).
3.  If Level 2 is not observed before timeout $\tau = 5.0\text{ s}$, the operation transitions to `PARTIAL_OR_UNKNOWN_EFFECT`, triggering forensic alerts.

---

## 7. Failure Semantics, Recovery Sagas & Autonomous Rollback

### 7.1 Forward Recovery Sagas vs Naive Undo (`P5.7-10`, `P5.7-11`)
Infrastructure state cannot be rewound like a tape. In Linux:
*   A process that was killed cannot be "un-killed".
*   TCP connections that were dropped cannot be magically re-established with identical sequence numbers.
*   Therefore, K-ARGUS models recovery as an **action-specific forward compensating saga**:
    $$\text{Saga}(A) = A_{\text{comp}} \in \mathcal{ISA}_{\text{contain}}$$
*   Compensating actions must pass through the complete authorization pipeline and local admission gate ($\Phi_{\text{admit}}$). There is no backdoor bypass for rollback.

### 7.2 The Reversible Lease Lifecycle (`ADR-0024`, `INV-AUTH-24`)
1.  **Freeze Initiation:** Target is placed in Tier E1 `cgroup.freeze` with lease $\Delta t_{\text{valid}} = 5{,}000\text{ ms}$.
2.  **Autonomous Health Probe:** Consequence monitor in Zone 2 checks upstream service SLA.
3.  **Auto-Rollback on Disruption:** If upstream latency spikes or Consequence Certificate bounds are violated, Zone 3 mints a compensating `THAW` capability bearing `undo_saga_id`. The PEP unfreezes the container in $< 2\text{ ms}$, resuming normal operation with zero lost transactions.
4.  **Transition to `SAFE_HOLD` on Failure (`P5.7-16`):** If a compensating action fails, the system immediately transitions to $\mathbf{SAFE\_HOLD}$ ($E_0$), halting all further automated mutations on that workload.

---

## 8. Performance Budget, Latency Breakdown & Computational Complexity

Phase `ENG-10` operates within the strict end-to-end containment budget ($L_{\text{act}} \le 2\text{ ms}$):

$$L_{\text{act}} = L_{\text{recheck}} + L_{\text{lsm\_map}} + L_{\text{syscall}} + L_{\text{post\_verify}} + L_{\text{audit\_chain}} \le 2{,}000\ \mu\text{s}$$

```text
┌───────────────────────────────┬─────────────────┬──────────────────────────────────────────────┐
│ Datapath Stage                │ Latency SLA     │ Algorithmic / Systems Mechanism              │
├───────────────────────────────┼─────────────────┼──────────────────────────────────────────────┤
│ 1. State Recheck & Admission  │ <= 50 µs        │ In-memory anchor match & bitmask replay check│
├───────────────────────────────┼─────────────────┼──────────────────────────────────────────────┤
│ 2. eBPF LSM Map Injection     │ <= 10 µs        │ bpf_map_update_elem() on BPF_MAP_TYPE_HASH   │
├───────────────────────────────┼─────────────────┼──────────────────────────────────────────────┤
│ 3. Kernel Syscall Execution   │ <= 500 µs       │ write() to sysfs / pidfd_send_signal()       │
├───────────────────────────────┼─────────────────┼──────────────────────────────────────────────┤
│ 4. Independent Post-Verify    │ <= 1,200 µs     │ epoll_wait(EPOLLPRI) on cgroup.events        │
├───────────────────────────────┼─────────────────┼──────────────────────────────────────────────┤
│ 5. Post-Action Audit Chaining │ <= 50 µs        │ BLAKE3 cryptographic hash update and log WAL │
├───────────────────────────────┼─────────────────┼──────────────────────────────────────────────┤
│ TOTAL ACTUATION LATENCY       │ <= 1,810 µs     │ Well within the 2.0 ms hard latency budget   │
└───────────────────────────────┴─────────────────┴──────────────────────────────────────────────┘
```

*   **Memory Footprint Ceiling:** Resident set size (RSS) for `kargus-pep` $\le 16\text{ MB}$.
*   **eBPF Map Footprint:** `kargus_denied_cgroups` max entries 1,024 $\times$ 12 bytes $\approx 12\text{ KB}$ kernel RAM.
*   **Zero Dynamic Heap Allocation:** Hot actuation paths execute with zero dynamic allocations in critical sections.
