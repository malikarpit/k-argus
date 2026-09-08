# Day 09: Deep Research Report — Capability-Bounded Authorization, 10-Tuple Capability Schema, Target-Side Admission Gate ($\Phi_{\text{admit}}$), and Comparative SOTA Analysis (Tetragon & Falcon)

**Document Version:** `2.0.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-09` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing & Wire Encoding)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 Signing, BLAKE3 Digests, DSSE Envelopes)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local Unix Domain Socket Stream IPC)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (`kargus-auth` UID 10002, `kargus-pep` UID 10003, Dropped Caps)  
- [ADR-0009](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0009) — Configuration & Policy Format (Declarative Versioned RuleSets, Safe Defaults)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative DAG State Reconciliation (Plan vs Apply Decoupling)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Local Reproducibility)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0023](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0023) — Counterfactual SCM Graph Surgery ($do(A)$ Consequence Certificates $CC_A$)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown)  
- [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026) — Strategic Adversary Adaptation Hysteresis ($\tau_{\text{dwell}}$ Anti-Flapping Bounds)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) (Zone 3A Authority vs Zone 3E PEP)  
- [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) (Containment Tiers E0 to E5)  
- [`specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) (`INV-AUTH-01` through `INV-AUTH-25`, P5.1–P5.8)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (Grand Safety Composition Lemma 7.2-A)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-09`: Batches B01 through B05)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Central Research Doctrine of K-ARGUS:**  
> $$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
> $$\boxed{ \text{Identity} \ne \text{Authorization Decision} \ne \text{Capability Token} \ne \text{Execution Admission} }$$
> *Single-component compromise must never expand privileged action authority. Assessment engines compute analytical consequences and propose candidate actions ($O_4$), but possess ZERO intrinsic execution authority. Execution authority exists strictly as an immutable, cryptographically bounded Capability Token ($O_5$). Crucially, remote authorization is necessary but NEVER sufficient: the distributed target Policy Enforcement Point (Zone 3E) exercises absolute local sovereignty through the Target Admission Predicate ($\Phi_{\text{admit}}$), validating current local invariant health before actuating any change in the operating system kernel.*

Phase `ENG-09` bridges analytical consequence reasoning into cryptographically bounded, fail-closed containment authority. 

In Phase `ENG-07` and `ENG-08`, the system established the causal graph substrate, baseline evaluators, and the candidate independence model ($N_{\text{eff}}$ fusion engine). Now, Phase `ENG-09` formalizes the **Zone 3 Authorization and Capabilities Pipeline**:
$$\boxed{ O_4 \xrightarrow[\text{Zone 2 Assessment}]{} \text{Policy Decision Point (PDP)} \xrightarrow[\text{Zone 3A Authority}]{} O_5 \xrightarrow[\text{UDS / Mesh IPC}]{} \text{Policy Enforcement Point (PEP)} \xrightarrow[\text{Zone 3E Target}]{} O_6 }$$

---

## 1. Invariant Reconciliation Matrix: Capability Authorization (`ENG-09`)

Phase `ENG-09` operationalizes the 25 foundational invariants defined in Problem 5:

| Invariant ID | Formal Name | Operational Enforcement in Phase `ENG-09` |
|---|---|---|
| `INV-AUTH-01` | **Proposal-Authority Non-Equivalence** | Type system prevents `ActionProposal` ($O_4$) from being accepted by target PEP actuators. Only DSSE-signed `CapabilityToken` ($O_5$) is admitted. |
| `INV-AUTH-02` | **Process Isolation Boundary** | Enforces OS process boundary: Assessment (`kargus-assess`, UID 65534) $\ne$ Authority (`kargus-auth`, UID 10002) $\ne$ Enforcer (`kargus-pep`, UID 10003). |
| `INV-AUTH-03` | **Fail-Closed Deny-by-Default** | Any missing field, malformed signature, expired timestamp, or unmapped action class defaults strictly to `DENY` without side effects. |
| `INV-AUTH-04` | **10-Tuple Schema Completeness** | Every capability token binds all 10 mathematical dimensions: $\langle I, P, T, A_{\text{canon}}, \mathcal{B}_{\text{param}}, \mathcal{R}_{\text{cert}}, \mathcal{E}_{\text{epoch}}, \mathcal{V}_{\text{fresh}}, N_{\text{mono}}, \mathcal{O}_{\text{exec}} \rangle$. |
| `INV-AUTH-05` | **Deterministic Dry-Run Decision Trace** | Dry-run evaluation executes the identical policy and admission pipeline, emitting an authenticated decision trace without executing OS mutations. |
| `INV-AUTH-06` | **Immutable Target Anchoring** | Capabilities bind to immutable 5-tuple process anchors ($\text{PodUID}$, $\text{cgroup\_uuid}$, $\text{pidfd\_birth\_nsec}$). Reject mutable entity names (e.g. `billing-pod-xyz`). |
| `INV-AUTH-07` | **Canonical Action Digest Binding** | Canonical SHA-256 digest $A_{\text{canon}} = H(\text{ActionType} \parallel \text{Subsystem} \parallel \text{Primitive})$ prevents command injection and payload tampering. |
| `INV-AUTH-08` | **Parameter Escalation Shield** | Explicit numerical and semantic parameter bounds $\mathcal{B}_{\text{param}}$ prevent executor inflation (e.g., rate-limit altered into kill). |
| `INV-AUTH-09` | **Consequence Certificate Binding** | Binds cryptographic digest $\mathcal{R}_{\text{cert}} = H(CC_A)$ from Problem 4. Capabilities cannot be minted without evaluated consequence certificates. |
| `INV-AUTH-10` | **Multi-Epoch Freshness** | Token must satisfy both global policy epoch ($e_{\text{policy}} \ge e_{\text{local}}$) and cluster topology epoch ($e_{\text{state}} == e_{\text{current}}$). |
| `INV-AUTH-11` | **Ultra-Short Lease Duration** | Bounded capability validity interval $\Delta t_{\text{valid}} = t_{\text{expire}} - t_{\text{issue}} \le 10{,}000\text{ ms}$ (default $5{,}000\text{ ms}$). |
| `INV-AUTH-12` | **Monotonic Single-Shot Anti-Replay** | Sliding-window anti-replay cache and strictly monotonic target sequence numbers reject duplicated tokens ($O(1)$ lookup). |
| `INV-AUTH-13` | **Sender-Constrained Proof-of-Possession** | Presenter binding $P = \langle \text{SPIFFE\_ID}, H(K_{\text{pres}}) \rangle$ prevents token theft and man-in-the-middle replay. |
| `INV-AUTH-14` | **Post-Execution Audit Obligation** | Actuation obligates target PEP to emit irreversible post-action audit record ($O_6$) with BLAKE3 cryptographic hash chaining. |
| `INV-AUTH-15` | **Target PEP Absolute Sovereignty ($\Phi_{\text{admit}}$)** | Target PEP evaluates the 10-point admission predicate immediately prior to actuation; maintains autonomous local veto power (Lemma 7.2-A). |
| `INV-AUTH-16` | **Attenuation Monotonicity** | Delegated child capabilities must satisfy meet-semilattice restriction $Cap_{\text{child}} \sqsubseteq Cap_{\text{parent}}$ (rights cannot amplify). |
| `INV-AUTH-17` | **Reversible Tier Priority (E1 Freeze)** | Autonomous containment defaults to Tier E1 (`cgroup.freeze`), preserving memory and sockets. Destructive Tier E4/E5 actions require human quorum. |
| `INV-AUTH-18` | **Actuator Precondition Readiness** | Actuation validates target cgroup v2 controller health and mount paths before committing writes. |
| `INV-AUTH-19` | **Partition Fail-Closed Invariant** | Tiers E3–E5 fail-closed under network partition. Tiers E0–E2 operate on bounded cached leases with auto-rollback on timeout. |
| `INV-AUTH-20` | **Cryptographic Key Separation** | Evidence signing keys, capability authority keys, and PEP presenter keys use disjoint keypairs and key IDs. |
| `INV-AUTH-21` | **Microsecond Authorization Latency** | End-to-end policy evaluation and capability minting latency $L_{\text{auth}} \le 500\ \mu\text{s}$. Target admission $\le 50\ \mu\text{s}$. |
| `INV-AUTH-22` | **Zero Ambient Authority** | Enforcer daemon has zero ambient privileges; cannot initiate actions without presenting a validated capability token. |
| `INV-AUTH-23` | **Blast Radius Bound** | Capability specifies $\text{max\_blast\_radius} \le K$ nodes. Prevents automated containment storms across the fleet. |
| `INV-AUTH-24` | **Saga Rollback Identifier** | Reversible actions bind an `undo_saga_id` pointing to compensation workflows for zero-loss recovery. |
| `INV-AUTH-25` | **Tamper-Evident DSSE Envelope** | Tokens are wrapped in DSSE Ed25519 envelopes conforming to in-toto Pre-Authentication Encoding (`PAE`). |

---

## 2. Deep Comparative State-of-the-Art Analysis: Cilium Tetragon & CrowdStrike Falcon

To engineer K-ARGUS as the definitive benchmark in zero-trust distributed security, we analyze how industry-leading runtime security engines handle enforcement, capabilities, and containment, identifying their architectural trade-offs:

```text
┌────────────────────────┬───────────────────────────┬───────────────────────────┬────────────────────────────────┐
│ Architectural Vector   │ Cilium Tetragon           │ CrowdStrike Falcon        │ K-ARGUS (Phase ENG-09)         │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Enforcement Mechanism  │ In-kernel eBPF LSM/kprobe │ In-kernel Sensor / NDIS   │ In-kernel eBPF LSM + cgroup v2 │
│                        │ (`bpf_override_return`,   │ driver (WFP / NetFilter / │ (`cgroup.freeze` Tier E1,      │
│                        │ `Sigkill`)                │ kernel hooks)             │ `bpf_lsm` Tier E2)             │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Authorization Model    │ Local Kubernetes CRD      │ Central Cloud Command     │ Cryptographic 10-Tuple Token   │
│                        │ (`TracingPolicy`) applied │ (Console / SOAR / RTR API)│ ($O_5$) with Ed25519 DSSE      │
│                        │ statically by root daemon │ pushes action to agent    │ minted by Zone 3A Authority    │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Plan vs Apply Boundary │ Absent: Sensors evaluate  │ Absent: Detection triggers│ Strict: Zone 2 DAG Plan ($O_4$)│
│                        │ rules and block inline in │ automated policy response │ strictly separated from Zone 3 │
│                        │ the same probe context    │ within the sensor         │ Authority Apply ($O_5$)        │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Proof-of-Possession    │ None: Relies on Linux root│ Proprietary agent auth    │ DPoP Sender Constraint: Token  │
│ (Token Stealing Guard) │ namespace security        │ (cloud-sensor certs)      │ bound to presenter key hash    │
│                        │                           │                           │ $H(K_{\text{pres}})$ (`T13`)   │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Reversibility & Blast  │ Destructive defaults:     │ Network isolation cuts    │ Reversible First: cgroup freeze│
│ Radius Controls        │ `Sigkill` drops memory,   │ all traffic except cloud  │ preserves sockets ($<2\text{ms}$│
│                        │ sockets, and processes    │ heartbeat; manual restore │ restore); blast radius capped  │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Target Local Sovereignty│ Zero: Agent blindly obeys │ Zero: Agent executes cloud│ Absolute ($\Phi_{\text{admit}}$): Target│
│ (Controller Compromise)│ local root or k8s API     │ command; controller take- │ PEP locally vetoes invalid,    │
│                        │ without local invariant   │ over compromises all host │ stale, or dangerous remote     │
│                        │ admission check           │ endpoints                 │ tokens (Lemma 7.2-A)           │
├────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Partition Tolerance    │ Offline policies execute  │ Online cloud dependence:  │ Hybrid: Bounded leases ($\le 10s$│
│                        │ indefinitely (no decay)   │ isolated nodes degrade    │ auto-rollback); Tier E3+ fail- │
│                        │                           │ to Reduced Function (RFM) │ closed under partition         │
└────────────────────────┴───────────────────────────┴───────────────────────────┴────────────────────────────────┘
```

### 2.1 Cilium Tetragon Architectural Lessons & Limitations
1. **Sensor-Enforcer Coupling:** In Tetragon, `TracingPolicy` defines both the match condition (kprobe/LSM hook) and the enforcement action (`Sigkill`, `Override`). There is no cryptographic capability token mediating between detection and action. If an in-kernel probe false-positives or a container namespace is spoofed, Tetragon immediately executes `Sigkill`.
2. **Destructive Default Outages:** Tetragon's primary inline action is `Sigkill`. Executing `Sigkill` on a critical payment service drops in-flight memory transactions and severs TCP connections. K-ARGUS solves this via **ADR-0024**: autonomous containment defaults strictly to **Tier E1: Reversible cgroup freeze**, which suspends execution in kernel space without releasing file descriptors, enabling $< 2\text{ms}$ recovery upon false-positive resolution.
3. **Absence of Provenance & Target Admission:** Tetragon does not verify whether the action was counterfactually simulated ($do(A)$) or whether the target environment experienced a TOCTOU state race between detection and actuation. K-ARGUS introduces $\Phi_{\text{admit}}$, giving the target node local veto power.

### 2.2 CrowdStrike Falcon Architectural Lessons & Limitations
1. **Network Containment / Host Isolation Engine:** Falcon's host containment feature isolates a compromised endpoint from the network by altering OS firewall rules while maintaining an encrypted management heartbeat to the Falcon platform for Real-Time Response (RTR). This is a well-proven design pattern for incident response.
2. **The "God Mode" Cloud Controller Vulnerability ($T_{12}, T_{23}$):** Falcon's architecture is centralized. If the cloud control plane is compromised or issues an erroneous containment command, all enrolled endpoints immediately isolate themselves. K-ARGUS adheres to **ADR-0020**: remote authorization is necessary but never sufficient. The target PEP independently validates local blast radius, sequence freshness, and process anchors.
3. **Reduced Functionality Mode (RFM) under Partition:** When network connectivity to the cloud is severed, Falcon sensors can drop into RFM, potentially freezing updates. K-ARGUS solves this with **Bounded Leases + Epoch Invalidation**: low-impact actions (E0–E2) execute offline on bounded leases with automatic safety rollback if heartbeats cease.

---

## 3. The 10-Dimensional Capability Binding Tuple

To guarantee complete immunity against parameter escalation ($T_{16}$), cross-target replay ($T_{15}$), target aliasing ($T_{25}$), and confused-deputy manipulation ($T_{17}$), a K-ARGUS Capability ($O_5$) is defined as an immutable, cryptographically signed 10-tuple:

$$\boxed{ Cap = \Big\langle I, P, T, A_{\text{canon}}, \mathcal{B}_{\text{param}}, \mathcal{R}_{\text{cert}}, \mathcal{E}_{\text{epoch}}, \mathcal{V}_{\text{fresh}}, N_{\text{mono}}, \mathcal{O}_{\text{exec}} \Big\rangle }$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE 10-DIMENSIONAL CAPABILITY BINDING TUPLE                            │
├────┬──────────────────┬──────────────────────┬─────────────────────────────────────────────────────────┤
│ #  │ Field Name       │ Mathematical Symbol  │ Semantic Purpose & Bound Constraints                    │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 1  │ Issuer Authority │ I                    │ Unique ID and public key hash of Zone 3A authority.     │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 2  │ Presenter Workload│ P                   │ SPIFFE ID + Presenter Public Key Hash H(K_pres).        │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 3  │ Immutable Target │ T                    │ Process Anchor <BootUUID, cgroup, pidfd_nsec, PID, ns>. │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 4  │ Canonical Action │ A_canon = H(Action)  │ SHA-256 digest of canonicalized action parameters.      │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 5  │ Parameter Bounds │ B_param              │ Mathematical upper/lower limits on actuation values.    │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 6  │ Risk Certificate │ R_cert = H(Cert_P4)  │ Cryptographic digest of Problem 4 Consequence Cert.     │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 7  │ Freshness Epochs │ E_epoch              │ Policy Epoch e_policy + Topology/State Epoch e_state.   │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 8  │ Validity Window  │ V_fresh              │ Strict temporal interval [t_issue, t_expire] (<= 10s).  │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 9  │ Monotonic Nonce  │ N_mono               │ Monotonically increasing counter per target + UUIDv4.   │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 10 │ Downstream Oblig.│ O_exec               │ Mandatory post-execution tasks (audit, saga rollback).  │
└────┴──────────────────┴──────────────────────┴─────────────────────────────────────────────────────────┘
```

### Detailed Field Specifications
1. **Issuer Authority Identity ($I$):** Identifies the Zone 3A authority root key (`authority_id`, `key_id`, Ed25519).
2. **Presenter / Workload Binding ($P$):** Enforces Proof-of-Possession (`spiffe_id`, `public_key_hash`). The presenter presenting the token must prove possession of the private key matching `public_key_hash`.
3. **Immutable Target Identity ($T$):** Formally binds the 5-Tuple Process Anchor from ADR-0017: $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$. Prevents PID re-use and container recreation attacks ($T_{25}$).
4. **Canonical Action Digest ($A_{\text{canon}}$):** SHA-256 digest of canonicalized action parameters.
5. **Parameter Bounds ($\mathcal{B}_{\text{param}}$):** Explicit constraint boundaries (e.g. `max_duration_ms <= 10000`, `allow_kill_signal = false`, `preserve_state = true`).
6. **Consequence Reference ($\mathcal{R}_{\text{cert}}$):** Cryptographic digest $H(CC_A)$ and autonomy tier (E0–E5) evaluated by Problem 4 counterfactual analysis.
7. **Freshness Epochs ($\mathcal{E}_{\text{epoch}}$):** `policy_epoch` and `topology_epoch` counters.
8. **Strict Validity Window ($\mathcal{V}_{\text{fresh}}$):** Bounded interval $[t_{\text{from}}, t_{\text{until}}]$ where $\Delta t_{\text{valid}} \le 10{,}000\text{ ms}$.
9. **Monotonic Nonce & Sequence ($N_{\text{mono}}$):** Target-scoped monotonic sequence number and UUIDv4 anti-replay nonce.
10. **Downstream Execution Obligations ($\mathcal{O}_{\text{exec}}$):** Post-execution obligations (e.g., emit $O_6$ audit record, schedule rollback timer if lease is unrenewed).

---

## 4. The 10-Point Target Admission Predicate ($\Phi_{\text{admit}}$)

At execution time $t_{\text{exec}}$, the target Policy Enforcement Point (PEP) evaluates the Boolean admission predicate:

$$\boxed{ \text{Admit}\big(O_5, \sigma_{\text{pres}}, S_{\text{local}}, t_{\text{exec}}\big) \Longleftrightarrow \bigwedge_{j=1}^{10} \Phi_j }$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 10-POINT TARGET ADMISSION PREDICATE (Phi_admit)                       │
├────┬─────────────────────────────┬─────────────────────────────────────────────────────────────────────┤
│ #  │ Admission Check (Phi_j)     │ Formal Verification Condition & Rejection Cause                     │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 1  │ Cryptographic Integrity     │ Verify_Kauth(PAE(type, payload), signature) == TRUE                 │
│    │                             │ Rejection: REJECTED_SIGNATURE_INVALID                               │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 2  │ Proof-of-Possession (DPoP)  │ Verify_Kpres(H(O5) || t_exec, sig_pres) && H(Kpres) == O5.P.hash   │
│    │                             │ Rejection: REJECTED_PRESENTER_MISMATCH                              │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 3  │ Immutable Target Match      │ O5.T.cgroup == Local.cgroup && O5.T.pidfd_birth == Local.pidfd_birth│
│    │                             │ Rejection: REJECTED_TARGET_MISMATCH                                 │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 4  │ Action & Parameter Bounds   │ H(A_requested) == O5.A_canon && Args(A) in O5.B_param               │
│    │                             │ Rejection: REJECTED_PARAMETER_OUT_OF_BOUNDS                         │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 5  │ Temporal Freshness Window   │ O5.V.t_from <= t_exec <= O5.V.t_until                               │
│    │                             │ Rejection: REJECTED_LEASE_EXPIRED                                   │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 6  │ Epoch Freshness             │ O5.E.policy >= Local.min_policy_epoch && O5.E.state == Local.state  │
│    │                             │ Rejection: REJECTED_STALE_POLICY_EPOCH                              │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 7  │ Monotonic Replay Filter     │ O5.N.seq > Local.last_seq && O5.N.uuid not in Local.replay_cache    │
│    │                             │ Rejection: REJECTED_NONCE_REPLAYED                                  │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 8  │ Local Invariant Veto        │ LocalSafetyPredicate(A_requested) == TRUE (Sovereignty check)       │
│    │                             │ Rejection: REJECTED_LOCAL_INVARIANT_VETO                            │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 9  │ Actuator Readiness          │ ActuatorPreconditions(A_requested) == READY (cgroup fs accessible)  │
│    │                             │ Rejection: REJECTED_ACTUATOR_UNAVAILABLE                            │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 10 │ Blast Radius Constraint     │ AffectedTargetsCount <= O5.blast_radius_max_nodes                   │
│    │                             │ Rejection: REJECTED_BLAST_RADIUS_EXCEEDED                           │
└────┴─────────────────────────────┴─────────────────────────────────────────────────────────────────────┘
```

$$\text{If } \text{Admit}(\dots) == \mathbf{TRUE} \implies \text{Invoke Kernel Actuator} \longrightarrow O_6(\text{Status}=\mathbf{ADMITTED\_AND\_ENFORCED})$$
$$\text{If } \text{Admit}(\dots) == \mathbf{FALSE} \implies \text{Reject Execution} \longrightarrow O_6(\text{Status}=\mathbf{REJECTED\_...})$$

---

## 5. Granular Threat Model Defense ($T_{12}$ to $T_{27}$)

Phase `ENG-09` explicitly models and neutralizes 16 concrete authorization threat vectors:

1. **$T_{12}$ (Proposal Forgery):** Compromised Zone 2 analytics fabricates proposal $O_4$. Neutralized by Zone 3A independent policy evaluation against Consequence Certificate $CC_A$ digest.
2. **$T_{13}$ (Capability Interception & Theft):** Sniffed capability in transit. Neutralized by Presenter Proof-of-Possession binding $\Phi_2$ ($H(K_{\text{pres}})$).
3. **$T_{14}$ (Temporal Replay):** Expired token replayed later. Neutralized by ultra-short validity interval $\Phi_5$ ($\Delta t \le 10\text{s}$) and monotonic nonce $\Phi_7$.
4. **$T_{15}$ (Cross-Target Replay):** Token for Pod $X$ presented to Pod $Y$. Neutralized by immutable target process anchor match $\Phi_3$.
5. **$T_{16}$ (Parameter Escalation):** Executor escalates rate-limit into termination. Neutralized by canonical action digest $\Phi_4$ and bound constraints $\mathcal{B}_{\text{param}}$.
6. **$T_{17}$ (Confused Deputy):** Unprivileged component tricks enforcer into exercising high-privilege syscalls. Neutralized by zero ambient authority (`INV-AUTH-22`).
7. **$T_{18}$ (Stale Authorization / TOCTOU):** Target state changed between proposal and actuation. Neutralized by local invariant check $\Phi_8$ immediately before actuation.
8. **$T_{19}$ (Policy Drift):** Partitioned node executing revoked policy. Neutralized by policy epoch verification $\Phi_6$.
9. **$T_{20}$ (Revocation Lag):** In-flight actions execute after emergency human override. Neutralized by policy epoch bump and short 5-second lease expiry.
10. **$T_{21}$ (Delegation Amplification):** Helper process delegated freeze attempts to terminate. Neutralized by attenuation meet-semilattice ($Cap_{\text{child}} \sqsubseteq Cap_{\text{parent}}$).
11. **$T_{22}$ (Issuer Key Compromise):** Attacker steals Zone 2 evidence key and signs capability. Neutralized by disjoint key separation (`INV-AUTH-20`): Zone 3A uses independent Ed25519 keys.
12. **$T_{23}$ (Partition Abuse):** Attacker cuts network links to force unsafe defaults. Neutralized by fail-closed partition invariant (`INV-AUTH-19`): destructive actions require quorum.
13. **$T_{24}$ (Actuator Substitution):** Capability for cgroup freeze redirected to netns unshare. Neutralized by canonical action digest $A_{\text{canon}}$ explicitly binding subsystem.
14. **$T_{25}$ (Target Identity Aliasing):** Pod terminated, PID re-used by new pod. Neutralized by `pidfd_birth_nsec` and `cgroup_uuid` in Process Anchor ($\Phi_3$).
15. **$T_{26}$ (Duplicate Execution Race):** Retried tokens execute concurrently. Neutralized by monotonic sequence numbers and sliding-window deduplication ($\Phi_7$).
16. **$T_{27}$ (Semantic Action Mismatch):** Actuator interprets parameters differently. Neutralized by canonical serialization and strictly typed Containment ISA.

---

## 6. Capability Attenuation Meet-Semilattice Algebra

Authority rights form a bounded meet-semilattice $\langle \mathcal{L}_{\text{rights}}, \sqsubseteq, \sqcap, \top, \bot \rangle$:
*   $C_1 \sqsubseteq C_2$ denotes that $C_1$ is **more restricted than or equal to** $C_2$.
*   $\top$: Unbounded authority (banned, never instantiated).
*   $\bot$: Null authority (revoked / empty).
*   $\sqcap$: Meet operator (conjunction of restrictions).

$$\boxed{ Cap_{\text{child}} \sqsubseteq Cap_{\text{parent}} \Longleftrightarrow \begin{cases} 
T_{\text{child}} \subseteq T_{\text{parent}} & (\text{Target scope restriction}) \\
A_{\text{child}} \preceq A_{\text{parent}} & (\text{Tier hierarchy: e.g., Freeze } \preceq \text{ Kill}) \\
\mathcal{B}_{\text{child}} \subseteq \mathcal{B}_{\text{parent}} & (\text{Parameter bound tightening}) \\
\mathcal{V}_{\text{child}} \subseteq \mathcal{V}_{\text{parent}} & (\text{Temporal interval shrinkage}) \\
\mathcal{E}_{\text{child}} \ge \mathcal{E}_{\text{parent}} & (\text{Epoch floor elevation}) \\
\mathcal{O}_{\text{child}} \supseteq \mathcal{O}_{\text{parent}} & (\text{Superset of obligations})
\end{cases} }$$

### Monotonicity Theorem of Attenuation
$$\forall Cap_1, Cap_2 \in \mathcal{L}_{\text{rights}}, \quad \text{AdmittedActions}(Cap_1 \sqcap Cap_2) \subseteq \text{AdmittedActions}(Cap_1) \cap \text{AdmittedActions}(Cap_2)$$
**Attenuation can never amplify rights.** No concatenation of caveats or sub-delegation step can expand parameter bounds, extend TTL, or widen target scope (`INV-AUTH-16`).

---

## 7. Performance Budget & Computational Complexity

Phase `ENG-09` operates under strict microsecond datapath budgets:
- $L_{\text{auth}}$ (Policy evaluation + capability minting): $\le 500\ \mu\text{s}$ (ENG-09 budget).
- $L_{\text{admit}}$ ($\Phi_{\text{admit}}$ 10-point evaluation): $\le 50\ \mu\text{s}$ (target PEP).
- Memory footprint: $\le 4.0\text{ MB}$ RSS for `kargus-auth`, $\le 4.0\text{ MB}$ RSS for `kargus-pep`.
- Zero dynamic heap allocation in the hot admission verification loop: pre-allocated sliding-window replay filter and fixed-size cryptographic buffers.
