# Day 09: Deep Research Report — Capability-Bounded Authorization, 10-Tuple Capability Schema, Target-Side Admission Gate ($\Phi_{\text{admit}}$), and Comparative SOTA Analysis (Tetragon, Falcon, Biscuit, Macaroons & Cedar)

**Document Version:** `2.1.0-CANONICAL-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Architectural Foundation for Phase `ENG-09` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing & Wire Encoding)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 Signing, BLAKE3 Digests, DSSE Envelopes)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local Unix Domain Socket Stream IPC)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (`kargus-auth` UID 10002, `kargus-pep` UID 10003, Dropped Capabilities)  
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
- [`specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) ($CC_A$ Consequence Certificates, $O_4$ Action Proposals)  
- [`specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) (`INV-AUTH-01` through `INV-AUTH-25`, P5.1–P5.9)  
- [`specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (Grand Safety Composition Lemma 7.2-A)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-09`: Batches B01 through B05)  

---

## 0. Prime Directives & Foundational Doctrine

> **The Central Research Doctrine of K-ARGUS:**  
> $$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
> $$\boxed{ \text{Identity} \ne \text{Authorization Decision} \ne \text{Capability Token} \ne \text{Execution Admission} }$$
> *Single-component compromise must never expand privileged action authority. Assessment engines compute analytical consequences and propose candidate actions ($O_4$), but possess ZERO intrinsic execution authority. Execution authority exists strictly as an immutable, cryptographically bounded Capability Token ($O_5$). Crucially, remote authorization is necessary but NEVER sufficient: the distributed target Policy Enforcement Point (Zone 3E) exercises absolute local sovereignty through the Target Admission Predicate ($\Phi_{\text{admit}}$), validating current local invariant health before actuating any change in the operating system kernel.*

Phase `ENG-09` operationalizes the institutional, cryptographic, and mathematical boundary separating unprivileged analytical assessment from privileged kernel actuation.

In Phase `ENG-07` and `ENG-08`, K-ARGUS established the causal evidence graph, baseline ladders, and the candidate independence model ($N_{\text{eff}}$ fusion engine). Now, Phase `ENG-09` formalizes the **Zone 3 Authorization and Capabilities Pipeline**:
$$\boxed{ O_4 \xrightarrow[\text{Zone 2 Assessment}]{} \text{Policy Decision Point (PDP)} \xrightarrow[\text{Zone 3A Authority}]{} O_5 \xrightarrow[\text{UDS / Mesh IPC}]{} \text{Policy Enforcement Point (PEP)} \xrightarrow[\text{Zone 3E Target}]{} O_6 }$$

Where:
*   **$O_4$ (Action Proposal):** Emitted by Zone 2 analytical assessment; contains proposed containment action $A$, candidate target anchor, evaluated counterfactual consequence certificate $CC_A$, and availability loss bounds. Carries **zero intrinsic execution authority** (`INV-AUTH-01`).
*   **$O_5$ (Containment Capability Token):** Minted exclusively by Zone 3A Policy Authority; binds issuer identity, presenter key hash, immutable 5-tuple process anchor, canonical action digest, parameter bounds, risk certificate, freshness epochs, lease window, monotonic sequence, and execution obligations into an Ed25519 DSSE envelope (`INV-AUTH-04`).
*   **$O_6$ (Action Audit Record):** Generated by the target Policy Enforcement Point (Zone 3E); records the pre-execution 10-point admission evaluation, atomic OS actuation latency ($L_{\text{act}} \le 2\text{ms}$), outcome code, and BLAKE3 cryptographic hash chaining (`INV-AUTH-14`).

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
| `INV-AUTH-06` | **Immutable Target Anchoring** | Capabilities bind to immutable 5-tuple process anchors ($\text{BootUUID}$, $\text{cgroup\_uuid}$, $\text{pidfd\_birth\_nsec}$, $\text{host\_pid}$, $\text{mnt\_ns\_id}$). Rejects mutable names (e.g. `billing-pod-xyz`). |
| `INV-AUTH-07` | **Canonical Action Digest Binding** | Canonical BLAKE3-256 digest $A_{\text{canon}} = H(\text{ActionType} \parallel \text{Subsystem} \parallel \text{TargetPID} \parallel \mathcal{B}_{\text{param}})$ prevents command injection and payload tampering. |
| `INV-AUTH-08` | **Parameter Escalation Shield** | Explicit numerical and semantic parameter bounds $\mathcal{B}_{\text{param}}$ prevent executor inflation (e.g., rate-limit altered into kill). |
| `INV-AUTH-09` | **Consequence Certificate Binding** | Binds cryptographic digest $\mathcal{R}_{\text{cert}} = H(CC_A)$ from Problem 4. Capabilities cannot be minted without evaluated consequence certificates. |
| `INV-AUTH-10` | **Multi-Epoch Freshness** | Token must satisfy both global policy epoch ($e_{\text{policy}} \ge e_{\text{local}}$) and cluster topology epoch ($e_{\text{state}} == e_{\text{current}}$). |
| `INV-AUTH-11` | **Ultra-Short Lease Duration** | Bounded capability validity interval $\Delta t_{\text{valid}} = t_{\text{expire}} - t_{\text{issue}} \le 10{,}000\text{ ms}$ (default $5{,}000\text{ ms}$). |
| `INV-AUTH-12` | **Monotonic Single-Shot Anti-Replay** | Sliding-window anti-replay filter ($W = 1{,}024$) and strictly monotonic target sequence numbers reject duplicated tokens ($O(1)$ lookup). |
| `INV-AUTH-13` | **Sender-Constrained Proof-of-Possession** | Presenter binding $P = \langle \text{SPIFFE\_ID}, H(K_{\text{pres}}) \rangle$ prevents token theft and man-in-the-middle replay (`T13`). |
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

## 2. Deep Comparative State-of-the-Art Analysis: Tetragon, Falcon, Biscuit, Macaroons & Cedar

To engineer K-ARGUS as the definitive benchmark in distributed capability authorization, we analyze how industry-leading runtime security and capability systems handle enforcement, delegation, and containment:

```text
┌────────────────────────┬───────────────────────────┬───────────────────────────┬───────────────────────────┬───────────────────────────┬────────────────────────────────┐
│ Architectural Vector   │ Google Macaroons (2014)   │ Biscuit Tokens (2021)     │ AWS Cedar / OPA           │ Cilium Tetragon (eBPF)    │ K-ARGUS (Phase ENG-09)         │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Cryptographic Core     │ Symmetric HMAC SHA-256    │ Public-key Ed25519 blocks │ Central policy AST        │ In-kernel eBPF LSM/kprobe │ Asymmetric Ed25519 + DSSE PAE  │
│                        │ caveat chaining           │ with Datalog attenuation  │ (Cedar/Rego engines)      │ (`bpf_send_signal`)       │ + BLAKE3-256 token digest      │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Verification Latency   │ ~10–50 µs (fast HMAC)     │ > 5,000 µs (heavy Datalog │ ~500–2,000 µs (parser &   │ Inline hook overhead      │ <= 45 µs (zero-alloc Ed25519   │
│                        │                           │ engine evaluation)        │ rule traversal)           │ (< 5 µs), no auth token   │ verify + bitmask replay check) │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Key Exposure Hazard    │ Catastrophic: Verifier    │ Safe: Third-party caveats │ N/A (service identity     │ None: Kernel execution    │ Zero: Target holds only public │
│                        │ learns HMAC root key; can │ use public keys; verifier │ via IAM/TLS               │ via root context          │ authority key; cannot mint     │
│                        │ mint arbitrary tokens     │ cannot forge tokens       │                           │                           │ capability tokens              │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Sender Constraint      │ None (bearer token; theft │ Optional DPoP / public-key│ mTLS between client and   │ None (local kernel daemon │ Mandatory DPoP Proof-of-       │
│ (Anti-Theft T13)       │ equals full compromise)   │ holder binding            │ policy sidecar            │ invocation)               │ Possession: H(K_pres) bound    │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Target Local Veto      │ Zero: Verifier executes if│ Zero: Relies on Datalog   │ Zero: Client obeys OPA    │ Zero: Sensor immediately  │ Absolute Sovereignty (Phi_admit│
│ (Controller Takeover)  │ caveats hold; no local S  │ facts; no local invariant │ Allow/Deny; no target-    │ executes Sigkill; no local│ Target PEP independently vetoes│
│                        │ state verification        │ safety veto               │ state validation gate     │ state admission gate      │ dangerous remote tokens        │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Reversibility Default  │ N/A (Generic Auth)        │ N/A (Generic Auth)        │ N/A (Generic Auth)        │ Destructive: Sigkill drops│ Reversible First: cgroup freeze│
│                        │                           │                           │                           │ memory, sockets, processes│ (<2ms restore); auto-rollback  │
├────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼───────────────────────────┼────────────────────────────────┤
│ Partition Tolerance    │ Offline caveat check      │ Offline verification      │ Stalls under partition if │ Offline local policies;   │ Bounded Leases (<=10s) with    │
│                        │ (if root key is present)  │ (self-contained)          │ centralized; sidecar local│ no expiry or decay        │ automatic safe rollback        │
└────────────────────────┴───────────────────────────┴───────────────────────────┴───────────────────────────┴───────────────────────────┴────────────────────────────────┘
```

### 2.1 Cilium Tetragon Architectural Lessons & Limitations
1. **Sensor-Enforcer Coupling:** In Tetragon, `TracingPolicy` defines both the match condition (kprobe/LSM hook) and the enforcement action (`Sigkill`, `Override`). There is no cryptographic capability token mediating between detection and action. If an in-kernel probe encounters a false-positive or a container namespace is spoofed, Tetragon immediately executes `Sigkill`.
2. **Destructive Default Outages:** Tetragon's primary inline action is `Sigkill`. Executing `Sigkill` on a critical payment or consensus replica drops in-flight memory transactions and severs TCP connections. K-ARGUS solves this via **ADR-0024**: autonomous containment defaults strictly to **Tier E1: Reversible cgroup freeze**, which suspends execution in kernel space without releasing file descriptors, enabling $< 2\text{ms}$ recovery upon false-positive resolution.
3. **Absence of Provenance & Target Admission:** Tetragon does not verify whether the action was counterfactually simulated ($do(A)$) or whether the target environment experienced a TOCTOU state race between detection and actuation. K-ARGUS introduces $\Phi_{\text{admit}}$, giving the target node absolute local veto power.

### 2.2 CrowdStrike Falcon Architectural Lessons & Limitations
1. **Network Containment / Host Isolation Engine:** Falcon's host containment feature isolates a compromised endpoint from the network by altering OS firewall rules while maintaining an encrypted management heartbeat to the Falcon platform for Real-Time Response (RTR). This is a well-proven design pattern for incident response.
2. **The "God Mode" Cloud Controller Vulnerability ($T_{12}, T_{23}$):** Falcon's architecture is centralized. If the cloud control plane is compromised or issues an erroneous containment command, all enrolled endpoints immediately isolate themselves. K-ARGUS adheres to **ADR-0020**: remote authorization is necessary but never sufficient. The target PEP independently validates local blast radius, sequence freshness, and process anchors.
3. **Reduced Functionality Mode (RFM) under Partition:** When network connectivity to the cloud is severed, Falcon sensors can drop into RFM, potentially freezing updates. K-ARGUS solves this with **Bounded Leases + Epoch Invalidation**: low-impact actions (E0–E2) execute offline on bounded leases with automatic safety rollback if heartbeats cease.

### 2.3 Biscuit & Google Macaroons: Capability Token Tradeoffs
1. **Macaroons (Birgisson et al., 2014):** Macaroons use HMAC chains for caveat attenuation. However, Macaroons suffer from the **Verifier Key Leakage Hazard**: the target verifier must know the symmetric root key to verify the HMAC chain, allowing a compromised edge enforcer to mint valid tokens for any other node! K-ARGUS uses asymmetric Ed25519 signing: Zone 3E target PEPs store only the Authority public key.
2. **Biscuit Tokens (Clever Cloud, 2021):** Biscuit introduces public-key block attenuation, where each caveat is written in Datalog. While highly expressive, running a full Datalog inference engine at every packet or syscall admission introduces $> 5{,}000\ \mu\text{s}$ ($5\text{ ms}$) of evaluation latency. K-ARGUS rejects embedded logic engines in the admission datapath, enforcing a fixed-schema **10-Point Admission Predicate ($\Phi_{\text{admit}}$)** that executes in $\le 45\ \mu\text{s}$ with zero heap allocation.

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
│ 1  │ Issuer Authority │ I                    │ Unique ID and Ed25519 public key hash of Zone 3A.       │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 2  │ Presenter Binding│ P                    │ SPIFFE ID + Presenter Public Key BLAKE3-256 Hash H(K_pres).│
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 3  │ Immutable Target │ T                    │ Process Anchor <BootUUID, cgroup, pidfd_nsec, PID, ns>. │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 4  │ Canonical Action │ A_canon = H(Action)  │ BLAKE3-256 digest of canonicalized action parameters.   │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 5  │ Parameter Bounds │ B_param              │ Mathematical upper/lower limits on actuation values.    │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 6  │ Risk Certificate │ R_cert = H(CC_A)     │ Cryptographic digest of Problem 4 Consequence Cert.     │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 7  │ Freshness Epochs │ E_epoch              │ Policy Epoch e_policy + Topology/State Epoch e_state.   │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 8  │ Validity Window  │ V_fresh              │ Strict temporal interval [t_issue, t_expire] (<= 10s).  │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 9  │ Monotonic Nonce  │ N_mono               │ Target-scoped monotonic sequence + UUIDv4 nonce.        │
├────┼──────────────────┼──────────────────────┼─────────────────────────────────────────────────────────┤
│ 10 │ Downstream Oblig.│ O_exec               │ Mandatory post-execution tasks (audit, saga rollback).  │
└────┴──────────────────┴──────────────────────┴─────────────────────────────────────────────────────────┘
```

### Detailed Field Specifications
1. **Issuer Authority Identity ($I$):** Unambiguously identifies the Zone 3A policy authority (`authority_id`, `key_id`, Ed25519).
2. **Presenter / Workload Binding ($P$):** Enforces sender-constrained Proof-of-Possession (DPoP): $\langle \text{spiffe\_id}, H_{\text{blake3}}(K_{\text{pres}}) \rangle$. The presenting agent must prove possession of private key $K_{\text{pres}}$, defeating bearer token theft ($T_{13}$).
3. **Immutable Target Identity ($T$):** Formally binds the 5-Tuple Process Anchor from ADR-0017: $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$. Eliminates PID rollover and container recreation attacks ($T_{25}$).
4. **Canonical Action Digest ($A_{\text{canon}}$):** Deterministic BLAKE3-256 digest over canonicalized action fields:
   $$A_{\text{canon}} = \text{BLAKE3}\Big( \text{ActionType} \parallel \text{Subsystem} \parallel \text{TargetPID} \parallel \text{MaxDurationMs} \parallel \text{AllowKill} \Big)$$
5. **Parameter Bounds ($\mathcal{B}_{\text{param}}$):** Explicit constraint boundaries (e.g. `max_duration_ms <= 10000`, `allow_kill_signal = false`, `preserve_volatile_state = true`, `bandwidth_floor_kbps >= 1000`).
6. **Consequence Reference ($\mathcal{R}_{\text{cert}}$):** Cryptographic digest $H(CC_A)$ and autonomy tier (E0–E5) evaluated by Problem 4 counterfactual simulation. Tokens cannot be minted without evaluated consequence certificates (`INV-AUTH-09`).
7. **Freshness Epochs ($\mathcal{E}_{\text{epoch}}$):** `policy_epoch` (monotonic policy configuration version) and `topology_epoch` (cluster incarnation generation).
8. **Strict Validity Window ($\mathcal{V}_{\text{fresh}}$):** Bounded interval $[t_{\text{from}}, t_{\text{until}}]$ where lease duration $\Delta t_{\text{valid}} = t_{\text{until}} - t_{\text{from}} \le 10{,}000\text{ ms}$ (default $5{,}000\text{ ms}$).
9. **Monotonic Nonce & Sequence ($N_{\text{mono}}$):** Target-scoped monotonic sequence number $seq \in \mathbb{N}$ and UUIDv4 single-shot nonce for sliding-window deduplication.
10. **Downstream Execution Obligations ($\mathcal{O}_{\text{exec}}$):** Post-execution obligations (e.g., emit sealed $O_6$ audit record, arm autonomous rollback unfreeze timer if lease unrenewed, record saga compensation ID).

---

## 4. Target PEP Absolute Sovereignty & The 10-Point Admission Gate ($\Phi_{\text{admit}}$)

### 4.1 Grand Safety Composition Lemma 7.2-A

A foundational theorem of K-ARGUS is that **remote authorization is necessary but never sufficient** for actuation. Even under catastrophic compromise of upstream layers, local target invariants remain unviolated:

$$\textbf{Lemma 7.2-A (Grand Safety Composition under Component Compromise)}$$
> *Let $S_t$ denote the ground-truth local kernel state at execution time $t_{\text{exec}}$, and let $\mathcal{I}_{\text{local}}$ denote the set of critical local safety invariants (e.g., essential service availability, non-reentrancy, kernel controller health). Let Zone 2 (Analytical Assessment) and Zone 3A (Policy Authority) be subject to Byzantine compromise or network partition.*  
> *If the target Policy Enforcement Point (Zone 3E) enforces the 10-point admission predicate $\Phi_{\text{admit}}$ immediately before invoking any kernel actuator, then:*
> $$\forall O_5, \quad \text{Actuate}(O_5) \implies \mathcal{I}_{\text{local}}\big(S_t \oplus \text{Actuate}(O_5)\big) \equiv \mathbf{TRUE}$$

*Proof Outline:*  
1. Suppose Zone 2 or Zone 3A is fully compromised by an adversary $M$. $M$ can forge action proposals ($O_4^{\text{bad}}$) and mint arbitrary signed capability tokens ($O_5^{\text{bad}}$) attempting to destroy a critical service $T_{\text{crit}}$.
2. $O_5^{\text{bad}}$ is presented to the target PEP at $T_{\text{crit}}$.
3. The target PEP does not actuate based on authority signature alone. It evaluates $\Phi_{\text{admit}}(O_5^{\text{bad}}, \sigma_{\text{pres}}, S_{\text{local}}, t_{\text{exec}})$.
4. By definition:
   $$\Phi_{\text{admit}} = \bigwedge_{j=1}^{10} \Phi_j$$
5. Predicate $\Phi_8$ evaluates `LocalSafetyPredicate(A_requested, S_local)`. If $T_{\text{crit}}$ is marked as essential infrastructure, $\Phi_8$ evaluates to $\mathbf{FALSE}$, immediately halting actuation.
6. Predicate $\Phi_3$ verifies the local process anchor against live kernel `pidfd_birth_nsec` and `cgroup_uuid`. If $M$ attempts cross-target aliasing ($T_{25}$), $\Phi_3$ evaluates to $\mathbf{FALSE}$.
7. Predicate $\Phi_{10}$ evaluates current local blast radius. If $M$ attempts a cluster-wide isolation flood ($T_{23}$), $\Phi_{10}$ evaluates to $\mathbf{FALSE}$.
8. Because all $\Phi_j$ must hold conjunctionally, any failure emits a typed rejection $O_6$ with zero OS mutations, preserving $\mathcal{I}_{\text{local}}$ invariant health unconditionally. $\blacksquare$

### 4.2 The 10-Point Target Admission Predicate Table

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 10-POINT TARGET ADMISSION PREDICATE (Phi_admit)                       │
├────┬─────────────────────────────┬─────────────────────────────────────────────────────────────────────┤
│ #  │ Admission Check (Phi_j)     │ Formal Verification Condition & Rejection Cause                     │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 1  │ Cryptographic Integrity     │ Verify_Kauth(PAE(type, payload), sig) == TRUE && type == CAP_TYPE   │
│    │                             │ Rejection: REJECTED_SIGNATURE_INVALID                               │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 2  │ Proof-of-Possession (DPoP)  │ Verify_Kpres(H(O5) || t_exec, sig_pres) && H(Kpres) == O5.P.hash   │
│    │                             │ Rejection: REJECTED_PRESENTER_MISMATCH                              │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 3  │ Immutable 5-Tuple Match     │ O5.T == Local<BootUUID, cgroup_uuid, pidfd_birth, host_pid, mnt_ns> │
│    │                             │ Rejection: REJECTED_TARGET_MISMATCH                                 │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 4  │ Action & Parameter Bounds   │ H(A_requested) == O5.A_canon && Args(A) in O5.B_param (AllowList)   │
│    │                             │ Rejection: REJECTED_PARAMETER_OUT_OF_BOUNDS                         │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 5  │ Temporal Freshness Window   │ O5.V.not_before <= t_exec <= O5.V.not_after && Delta t <= 10s       │
│    │                             │ Rejection: REJECTED_LEASE_EXPIRED                                   │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 6  │ Epoch Freshness             │ O5.E.policy >= Local.min_policy_epoch && O5.E.state == Local.state  │
│    │                             │ Rejection: REJECTED_STALE_POLICY_EPOCH                              │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 7  │ Sliding Replay Filter       │ SeqInWindow(O5.N.seq) && O5.N.uuid not in Filter (DryRun: no commit)│
│    │                             │ Rejection: REJECTED_NONCE_REPLAYED                                  │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 8  │ Local Invariant Veto        │ LocalSafetyPredicate(A_requested, S_local) == TRUE (ADR-0020)       │
│    │                             │ Rejection: REJECTED_LOCAL_INVARIANT_VETO                            │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 9  │ Actuator Readiness          │ ActuatorPreconditions(A_requested) == READY (cgroup fs accessible)  │
│    │                             │ Rejection: REJECTED_ACTUATOR_UNAVAILABLE                            │
├────┼─────────────────────────────┼─────────────────────────────────────────────────────────────────────┤
│ 10 │ Blast Radius Constraint     │ LocalAffectedCount + 1 <= O5.blast_radius_max_nodes                 │
│    │                             │ Rejection: REJECTED_BLAST_RADIUS_EXCEEDED                           │
└────┴─────────────────────────────┴─────────────────────────────────────────────────────────────────────┘
```

$$\boxed{ \text{Admit}\big(O_5, \sigma_{\text{pres}}, S_{\text{local}}, t_{\text{exec}}\big) \Longleftrightarrow \bigwedge_{j=1}^{10} \Phi_j }$$

*   $\text{Admit}(\dots) == \mathbf{TRUE} \implies \text{Actuate Kernel Primitive} \longrightarrow O_6(\text{Status}=\mathbf{ADMITTED\_AND\_ENFORCED})$
*   $\text{Admit}(\dots) == \mathbf{FALSE} \implies \text{Zero OS Mutation} \longrightarrow O_6(\text{Status}=\mathbf{REJECTED\_*})$

### 4.3 Sliding-Window Bitmask Anti-Replay Architecture ($\Phi_7$)
To tolerate benign out-of-order network arrivals within the lease window while preventing replay attacks without unbounded memory growth:
1. Target maintains base sequence watermark $W_{\text{base}}$ and a 1,024-bit sliding window bitmap $B$:
   - If $seq < W_{\text{base}}$: Instantly rejected as stale (`REJECTED_LEASE_EXPIRED`).
   - If $W_{\text{base}} \le seq < W_{\text{base}} + 1024$: Offset $k = seq - W_{\text{base}}$. Check bit $k$ in $B$. If bit is 1, reject (`REJECTED_NONCE_REPLAYED`). If 0, mark bit 1 and admit.
   - If $seq \ge W_{\text{base}} + 1024$: Shift window forward by $seq - (W_{\text{base}} + 1023)$ bits, update $W_{\text{base}}$, set bit, and admit.
2. Complemented by a circular ring buffer of 1,024 UUIDv4 hashes for non-sequential nonce collision checking.
3. Memory consumption: strictly bounded to $128\text{ bytes}$ (bitmap) $+ 16\text{ KB}$ (ring buffer) per active target entity ($O(1)$ space and $O(1)$ time).

---

## 5. Exhaustive Defense Matrix for the 16 Threat Vectors ($T_{12}$ to $T_{27}$)

Phase `ENG-09` explicitly models and neutralizes 16 concrete authorization threat vectors:

1. **$T_{12}$ (Proposal Forgery):** Compromised Zone 2 analytics fabricates proposal $O_4$. Neutralized by Zone 3A independent policy evaluation against Consequence Certificate $CC_A$ digest (`INV-AUTH-01`).
2. **$T_{13}$ (Capability Interception & Theft):** Sniffed capability token in transit. Neutralized by Presenter Proof-of-Possession binding $\Phi_2$ ($H(K_{\text{pres}})$); thief lacks presenter private key.
3. **$T_{14}$ (Temporal Replay):** Expired token replayed later to disrupt system recovery. Neutralized by ultra-short validity interval $\Phi_5$ ($\Delta t \le 10\text{s}$) and monotonic nonce $\Phi_7$.
4. **$T_{15}$ (Cross-Target Replay):** Token authorizing isolation of Pod $X$ presented to isolate benign Pod $Y$. Neutralized by immutable target 5-tuple process anchor match $\Phi_3$.
5. **$T_{16}$ (Parameter Escalation):** Executor modifies 30-second throttle into permanent termination. Neutralized by canonical action digest $\Phi_4$ and bound constraints $\mathcal{B}_{\text{param}}$.
6. **$T_{17}$ (Confused Deputy):** Unprivileged component tricks enforcer into exercising high-privilege syscalls. Neutralized by zero ambient authority (`INV-AUTH-22`): enforcer requires signed capability for every action.
7. **$T_{18}$ (Stale Authorization / TOCTOU):** Target state changed between proposal and actuation (e.g. peer replica crashed). Neutralized by local invariant check $\Phi_8$ immediately before actuation.
8. **$T_{19}$ (Policy Drift):** Partitioned node executing under revoked policy ruleset. Neutralized by policy epoch verification $\Phi_6$ ($e_{\text{policy}} \ge e_{\text{local}}$).
9. **$T_{20}$ (Revocation Lag):** In-flight actions execute after emergency human override. Neutralized by policy epoch bump and short 5-second lease expiry.
10. **$T_{21}$ (Delegation Amplification):** Helper process delegated freeze attempts to terminate. Neutralized by attenuation meet-semilattice ($Cap_{\text{child}} \sqsubseteq Cap_{\text{parent}}$).
11. **$T_{22}$ (Issuer Key Compromise):** Attacker steals Zone 2 evidence key and signs capability. Neutralized by disjoint key separation (`INV-AUTH-20`): Zone 3A uses independent Ed25519 keys; Zone 2 keys cannot sign capabilities.
12. **$T_{23}$ (Partition Abuse):** Attacker cuts network links to force unsafe defaults. Neutralized by fail-closed partition invariant (`INV-AUTH-19`): destructive actions require quorum.
13. **$T_{24}$ (Actuator Substitution):** Capability for cgroup freeze redirected to netns unshare. Neutralized by canonical action digest $A_{\text{canon}}$ explicitly binding subsystem and primitive.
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

## 7. Reversible Containment Mechanics, Lease Lifecycle & Saga Rollback

### 7.1 Typed Containment ISA
K-ARGUS defines 6 strictly typed containment tiers (DOC-04, Problem 5 §8):
- **Tier E0 (`ACTION_TYPE_SAFE_HOLD`):** Read-only telemetry capture, increased sampling rate, zero process restriction.
- **Tier E1 (`ACTION_TYPE_CGROUP_FREEZE`):** Kernel freezer controller (`cgroup.freeze = 1`). Reversible in $< 2\text{ms}$. Preserves TCP sockets and memory state. Default autonomous containment mode (`ADR-0024`).
- **Tier E2 (`ACTION_TYPE_BPF_LSM_BLOCK`):** In-kernel eBPF LSM syscall interception (`bpf_override_return` or `-EPERM`). Blocks execution of unauthorized binaries without terminating process.
- **Tier E3 (`ACTION_TYPE_NETWORK_ISOLATE`):** TC/eBPF traffic shaping; drops external traffic, preserves local UDS and telemetry heartbeats.
- **Tier E4 (`ACTION_TYPE_PROCESS_TERMINATE`):** Kernel `SIGKILL` via pidfd. Strictly requires human approval quorum (`INV-AUTH-17`).
- **Tier E5 (`ACTION_TYPE_NODE_DRAIN`):** Node cordon and workload evacuation. Strictly requires multi-party human quorum.

### 7.2 The Reversible Lease Lifecycle & Autonomous Rollback (`INV-AUTH-24`, `ADR-0024`)
1. **Actuation:** Target PEP writes `1` to `/sys/fs/cgroup/<target>/cgroup.freeze` and arms a local hardware timer for lease duration $\Delta t_{\text{valid}} \le 10\text{s}$.
2. **Renewal:** To maintain freeze, Zone 3A must issue a renewal capability token before $t_{\text{until}}$.
3. **Autonomous Safe Rollback:** If the timer expires without renewal (due to network partition, controller crash, or false-positive resolution), the target PEP autonomously writes `0` to `cgroup.freeze`, restoring the workload without operator intervention.
4. **Saga Tracking:** Every reversible action binds an `undo_saga_id`. If an upstream orchestration workflow is cancelled, the saga compensation coordinator issues an authenticated rollback command referencing `undo_saga_id`.

---

## 8. Performance Budget & Computational Complexity

Phase `ENG-09` enforces strict real-time microsecond performance budgets:

| Operation | Budget Ceiling | Target in Phase `ENG-09` | Architectural Mechanism |
|---|---|---|---|
| **Proposal Parsing & Validation** | $\le 50\ \mu\text{s}$ | $\approx 10\ \mu\text{s}$ | Zero-copy Protobuf deserialization |
| **Policy Engine Evaluation** | $\le 150\ \mu\text{s}$ | $\approx 35\ \mu\text{s}$ | Pre-compiled declarative ruleset matching |
| **Ed25519 DSSE Token Minting** | $\le 300\ \mu\text{s}$ | $\approx 95\ \mu\text{s}$ | Constant-time `ed25519-dalek` signing over PAE |
| **Total Authority Latency ($L_{\text{auth}}$)** | $\mathbf{\le 500\ \mu\text{s}}$ | $\mathbf{\approx 140\ \mu\text{s}}$ | **Comfortably under budget** |
| **10-Point Admission ($\Phi_{\text{admit}}$)** | $\mathbf{\le 50\ \mu\text{s}}$ | $\mathbf{\approx 38\ \mu\text{s}}$ | $O(1)$ Ed25519 verify + bitmask replay check |
| **Kernel Actuation ($L_{\text{act}}$)** | $\le 2{,}000\ \mu\text{s}$ | $\approx 400\ \mu\text{s}$ | Direct synchronous sysfs write (`cgroup.freeze`) |
| **Post-Action Audit Record ($O_6$)** | $\le 100\ \mu\text{s}$ | $\approx 20\ \mu\text{s}$ | BLAKE3 hardware-accelerated hash chaining |
| **Resident Memory Footprint (RSS)** | $\le 4.0\text{ MB}$ | $\le 3.2\text{ MB}$ | Zero dynamic heap allocation in admission loop |
