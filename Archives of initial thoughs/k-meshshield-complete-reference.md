# K-MeshShield — Complete Project Reference
## Single Source of Truth

> **This document consolidates ALL 25 project specification documents (DOC-01 through DOC-25) into one comprehensive reference. Every section is traceable to its source document(s).**

---

# PART 1: PROJECT IDENTITY & FOUNDATIONS

## 1.1 What Is K-MeshShield?

K-MeshShield is a **distributed runtime-security system** for Linux infrastructure. It is simultaneously:

1. **A working cybersecurity system** — real kernel observation, real detection, real enforcement
2. **A distributed systems engineering project** — multi-node authenticated evidence exchange
3. **An experimental research platform** — hypothesis-driven experiments with measurable outcomes

### One-Sentence Definition
> K-MeshShield is a distributed security prototype in which real security evidence generated on one node is independently verified by peer nodes, evaluated through a configurable quorum policy, converted into a narrow and time-bounded authorization only when sufficient support exists, and independently revalidated by a target node before a real bounded local response is executed and verified.

*Sources: DOC-01, DOC-24*

---

## 1.2 The Core Problem

Traditional runtime security systems face a fundamental challenge when operating across distributed Linux infrastructure:

> **When security information is distributed between potentially untrusted machines, how can a node determine what information it may trust, what actions it may execute, and what should happen when another node, the network, or the security agent itself is compromised?**

### Why This Matters

| Problem | Consequence |
|---|---|
| Centralized SIEM/detection | Single point of failure; detection blind during outage |
| No distributed trust model | Compromised node can command all others |
| Evidence ≠ Authorization confusion | A valid observation auto-triggers destructive actions |
| No partition resilience | Network split disables local security entirely |
| No replay protection | Old evidence re-triggers containment |

### Research Gap

Existing tools (Tetragon, Falco, Cilium, etc.) focus on **single-node observation** or **centralized policy enforcement**. K-MeshShield investigates the under-explored space of:

- Peer-to-peer security evidence exchange
- Trust-aware distributed security decisions
- Resilient containment during degraded network conditions
- Separation of evidence credibility from action authorization

*Sources: DOC-01, DOC-02, DOC-06*

---

## 1.3 Project Scale & Documentation

| Metric | Value |
|---|---|
| Total specification documents | 25 |
| Total documentation volume | ~850,000+ words |
| Architecture levels | 6 (Level 0–5) |
| Implementation milestones | 5 (M0–M4) |
| Development phases | 9 (P0–P8) |
| Research questions | 8 (RQ-01 to RQ-08) |
| Research hypotheses | 5+ (H1–H5+) |
| Threat catalogue entries | 15+ |
| Experiment families | 10 |
| Team size | 3 members |

*Source: Project Overview*

---

## 1.4 Fundamental Project Rules

1. **Real kernel interaction is mandatory** — the system must observe real Linux behavior through eBPF, not simulate it
2. **Security claims require reproducible evidence** — no claim without a test
3. **Evidence ≠ Authorization** — a signed observation is NOT permission to act
4. **Dashboard is visualization, not the system** — the project must work without it
5. **Level 3 is the primary target** — stretch features (Level 4/5) must never delay Level 3
6. **Vertical slices over horizontal layers** — build thin end-to-end paths, not isolated components

*Sources: DOC-01, DOC-07, DOC-24, DOC-25*

---

# PART 2: THE LEVEL SYSTEM — PROGRESSIVE EVOLUTION

K-MeshShield uses a 6-level maturity hierarchy. Each level builds on the previous one.

## 2.1 Level 0 — Architecture & Environment

**Goal:** Development environment exists, repository structure exists, basic architecture contracts exist.

**Deliverables:**
- Design documents finalized
- Repository structure created
- Development toolchain installed
- Linux VMs provisioned
- Basic node connectivity verified

**Exit Criteria:** Team can build and run a Rust binary on a Linux VM.

---

## 2.2 Level 1 — Local Security Prototype

**Goal:** Real monitored event → Detection → Local response

**What It Proves:**
```
Real Linux process execution
        ↓
eBPF captures kernel event
        ↓
Agent normalizes event
        ↓
Detection rule matches
        ↓
Local containment applied
        ↓
Audit record created
```

**Exit Criteria:** A controlled test executable is detected and a bounded local enforcement action is independently verified.

---

## 2.3 Level 2 — Distributed Security Prototype

**Goal:** Node A detects → produces signed assertion → Node B receives and validates

**What It Proves:**
```
Local security evidence
        ↓
Canonical representation
        ↓
Node identity (Ed25519)
        ↓
Digital signature
        ↓
Peer transmission
        ↓
Independent verification
        ↓
Trust evaluation
        ↓
Policy decision → ACCEPT / REJECT / DEFER
```

**Exit Criteria:** Peer B independently validates a signed assertion from Node A and rejects tampered/replayed messages.

---

## 2.4 Level 3 — Evaluation-Ready Integrated System ⭐ PRIMARY TARGET

**Goal:** Complete end-to-end distributed security pipeline

**What It Proves:**
```
Real event occurs on source node
        ↓
Real sensor observes it
        ↓
Detection generates evidence
        ↓
Evidence is canonically represented & signed
        ↓
Independent peers receive and verify
        ↓
Peers apply their own configured policy
        ↓
Peers issue attributable votes
        ↓
Quorum evaluates sufficient support
        ↓
Bounded authorization created
        ↓
Target node independently validates authorization
        ↓
Real bounded local response executed
        ↓
Response independently verified
        ↓
Complete chain reconstructable via audit
```

**Level 3 Completion Criteria:**
- Multi-stage attack chain detected across nodes
- At least one real enforcement action demonstrated
- False evidence properly rejected
- Replay attack properly rejected
- Dashboard visualizes the complete chain
- System functions without dashboard

---

## 2.5 Level 4 — Experimentally Evaluated System

**Adds:** Benchmarks, baseline comparisons, fault experiments, partition experiments, adversarial experiments, reproducibility

---

## 2.6 Level 5 — Research Extensions

**Possible additions:** Quorum mechanisms, advanced trust models, CRDT state, formal verification, multi-domain federation, Byzantine resilience, adaptive policies

**Critical Rule:** Level 5 must NEVER delay Level 3.

*Sources: DOC-01, DOC-04, DOC-16, DOC-24*

---

# PART 3: SYSTEM ARCHITECTURE

## 3.1 High-Level Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    Host / Workload                          │
│   Application ── Container ── Namespace ── Host Kernel      │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    Kernel Observation
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    eBPF Boundary                            │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    Structured Events
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                  Local Security Agent                       │
│ Correlation / Assertion / Policy / Action / Identity        │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    Authenticated Mesh
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
           Peer A        Peer B       Peer C
              │            │            │
              └────────────┼────────────┘
                           ▼
                  Distributed Security State
```

## 3.2 Core Processing Pipeline

The fundamental data flow through the system:

```
Linux Kernel Event
        ↓
Raw Observation (eBPF capture)
        ↓
Normalized Event (structured internal representation)
        ↓
Evidence Object (correlated observations)
        ↓
Security Assertion (signed, attributable claim)
        ↓
Decision Context (local + remote evidence)
        ↓
Action Proposal (proposed security response)
        ↓
Authorization (policy-checked approval)
        ↓
Enforcement Result (real system state change)
        ↓
Audit Record (provenance trail)
```

Every stage is **deliberately separated**. An observation is not automatically evidence. Evidence is not automatically an assertion. An assertion is not automatically authorization.

## 3.3 Component Catalogue

| Component | Responsibility |
|---|---|
| **eBPF Sensor** | Kernel-side collection, narrowly-scoped enforcement hooks |
| **Event Normalizer** | Transforms kernel records into normalized internal event objects |
| **Correlation Engine** | Applies deterministic local detection rules, builds higher-level observations |
| **Assertion Engine** | Creates, signs, validates, and expires security assertions |
| **Identity Manager** | Manages node identity and key lifecycle |
| **Mesh Network** | Peer sessions, transport, message framing, validation, routing, replay protection |
| **State Manager** | Stores and derives security context (does NOT auto-mutate on message receipt) |
| **Policy Engine** | Determines whether action is allowed given current context and policy version |
| **Action Engine** | Converts authorized decision into concrete enforcement operation |
| **Audit Logger** | Records security-significant transitions |
| **API Server** | Local administration, status, and evaluation interfaces |
| **Dashboard** | Visualization and evaluation layer (NOT part of enforcement path) |

## 3.4 Security Assertion Lifecycle (Primary Protocol)

```
Linux Kernel/eBPF → Agent: Runtime event
Agent → Correlator: Normalized event
Correlator → Assertion Engine: Suspicious pattern
Assertion Engine: Build + sign assertion
Assertion Engine → Agent: Local assertion
Agent → Enforcement: Local action if authorized
Assertion Engine → Mesh: Authenticated assertion
Mesh → Peer: Peer message
Peer: Authenticate + validate
Peer → Decision Engine: Accepted evidence
Decision Engine: Correlate local + remote evidence
Decision Engine → Enforcement: Authorized action
Enforcement → Decision Engine: Action result
Decision Engine → Mesh: Result / state update
```

## 3.5 Distributed Security State Categories

The system maintains five distinct state classes (NOT collapsed into one database):

| State | Description |
|---|---|
| **S1 — Observational** | What a node says it observed |
| **S2 — Correlation** | What combinations of assertions have been associated |
| **S3 — Reputation/Trust** | How much confidence the system gives to a peer's observations |
| **S4 — Security Policy** | What rules should currently be enforced |
| **S5 — Containment** | What workloads/identities/nodes/flows are currently restricted |

## 3.6 Action Classes

### Class A — Local Autonomous Action
The node acts immediately when: event is within local policy scope, action is explicitly authorized, delay would increase risk, action doesn't alter remote security state.

Examples: Terminate suspicious process, block local network flow, quarantine local workload, increase local tracing.

### Class B — Distributed Advisory Action
Shared as recommendation, not forced command. Peers independently decide how to use.

Examples: Mark workload as suspicious, raise peer risk score, propagate observation.

### Class C — Higher-Impact Distributed Action
Requires stronger authorization (threshold/quorum).

Examples: Cluster-wide identity revocation, remote-node quarantine, global deny rule.

**Critical Rule:** Class C actions must NEVER be triggered merely because one node sent a validly signed assertion.

*Sources: DOC-05, DOC-06, DOC-09*

---

# PART 4: THREAT MODEL & SECURITY ARCHITECTURE

## 4.1 Dual Security Problem

K-MeshShield must protect:
1. **Workloads** — against runtime attacks (process compromise, credential theft, lateral movement)
2. **Itself** — against manipulation of its own distributed security mechanisms

## 4.2 Security Objectives (SO-001 through SO-010)

| ID | Objective |
|---|---|
| SO-001 | **Workload Protection** — Detect and contain selected malicious runtime behavior |
| SO-002 | **Evidence Integrity** — Security evidence not modified in transit, associated with authenticated source |
| SO-003 | **Evidence Freshness** — Prevent stale/replayed observations from being treated as new |
| SO-004 | **Action Authorization** — Security evidence not confused with authorization to perform high-impact action |
| SO-005 | **Compromised-Node Resilience** — Limit damage a compromised node can cause |
| SO-006 | **Partition-Aware Security** — Preserve local defense when peers unreachable |
| SO-007 | **Auditability** — Reconstruct why an action occurred |
| SO-008 | **Fail-Safe Behavior** — Prefer controlled containment over silent security failure |
| SO-009 | **Separation of Privilege** — Observer doesn't automatically have unrestricted cluster-wide authority |
| SO-010 | **Research Measurement** — Every security claim associated with testable condition |

## 4.3 Adversary Model

| Adversary | Description | Key Capability |
|---|---|---|
| **A1 — Compromised Workload** | Attacker controls code inside container/process | Execute arbitrary code, spawn processes, access credentials, attempt lateral movement |
| **A2 — Compromised Host/Node** | Attacker has significant control over a Linux host | Control workloads, read agent state, produce false evidence, drop/delay messages |
| **A3 — Malicious Security Agent** | K-MeshShield agent itself is manipulated | Generate false assertions, suppress evidence, propose harmful actions |
| **A4 — Network Attacker** | Observe, delay, reorder, drop, duplicate traffic | Replay, tampering, impersonation, injection, partition creation |
| **A5 — Replay Attacker** | Records valid assertion and retransmits later | Trick system into treating stale evidence as new |
| **A6 — False-Evidence Attacker** | Submits inaccurate evidence intentionally | Trigger false quarantines, create DoS through security system |
| **A7 — Sybil/Unauthorized Node** | Unauthorized machine attempts to join mesh | Submit evidence without enrollment |

### The Central Distinction
```
Authentication answers: "Who sent this?"
Trust analysis asks: "Should the system believe what this node claims?"
```

## 4.4 Security Properties (SP-001 through SP-010)

| ID | Property |
|---|---|
| SP-001 | **Message Authenticity** — Receiver can determine which enrolled node produced a message |
| SP-002 | **Message Integrity** — Receiver can detect modification |
| SP-003 | **Freshness/Replay Resistance** — Previously accepted evidence cannot be blindly reused |
| SP-004 | **Action Authorization** — Cannot execute arbitrary high-impact action merely by receiving assertion |
| SP-005 | **Local Safety** — Node remains capable of local containment when distributed connectivity unavailable |
| SP-006 | **Bounded Distributed Influence** — Compromised participant has bounded effect on global security state |
| SP-007 | **Evidence Provenance** — Assertions traceable to source observations |
| SP-008 | **Audit Consistency** — System can identify action, actor, reason, and evidence for all actions |
| SP-009 | **No Silent Fail-Open** — Network/peer failure must not silently disable local security |
| SP-010 | **Controlled Fail-Closed** — High-impact actions denied when required authorization/evidence unavailable |

## 4.5 Trust Boundaries

| Boundary | Between | Key Rule |
|---|---|---|
| B-01 | Workload → Kernel | Workload behavior must NOT be trusted simply because it originates locally |
| B-02 | Kernel → Userspace | Userspace must validate structure/context before converting to evidence |
| B-03 | Agent → Peer | Peer may be malicious, compromised, stale, or impersonated |
| B-04 | Evidence → Action | **Signed Evidence ≠ Authorized Action** (most important boundary) |
| B-05 | Administrator → System | Administrative interfaces are high-value attack surfaces |

## 4.6 Security Assumptions

| ID | Assumption |
|---|---|
| SA-001 | Linux kernel and eBPF verification operate correctly for tested environment |
| SA-002 | Initial key distribution occurs through controlled mechanism in testbed |
| SA-003 | Bounded local clock behavior for timestamps, but NOT sole basis for correctness |
| SA-004 | Initial policies provisioned from trusted source |
| SA-005 | Limited cluster compromise (explicit bound on compromised participants) |
| SA-006 | Runtime security for selected detectable behaviors, NOT every attack |

## 4.7 Threat Catalogue (Key Scenarios)

| ID | Scenario | Expected Behavior |
|---|---|---|
| T-001 | Unexpected shell execution | Capture event, normalize, correlate, generate assertion, local containment |
| T-002 | Sensitive credential access | Capture and correlate with workload identity |
| T-003 | Suspicious network connection | Detect and locally deny/contain |
| T-004 | Multi-stage attack chain (RCE→Shell→Creds→Lateral) | **Preferred Level-3 demo** — shows correlation value |
| T-005 | False security assertion | Record claim, but NO auto high-impact action |
| T-006 | Replay attack | Identify as duplicate/expired/stale, prevent treatment as new evidence |
| T-007 | Message tampering | Signature/integrity validation fails |
| T-008 | Unauthorized peer join | Reject until valid enrollment |

*Sources: DOC-06, DOC-11*

---

# PART 5: TECHNOLOGY STACK

## 5.1 Primary Stack

| Layer | Technology | Status |
|---|---|---|
| **Host OS** | Linux (Ubuntu LTS recommended) | Required |
| **Kernel instrumentation** | eBPF (tracepoints, LSM hooks) | Required |
| **eBPF development** | Aya / Rust ecosystem | Primary candidate |
| **Systems language** | Rust | Primary |
| **Async runtime** | Tokio | Primary |
| **Agent/API framework** | Axum | Primary |
| **Node communication** | gRPC or QUIC over authenticated channels | Initial candidate |
| **Cryptographic identity** | Ed25519 | Primary candidate |
| **Transport security** | TLS 1.3 / mTLS | Primary |
| **Hashing** | SHA-256 or BLAKE3 | Candidate |
| **Container runtime** | containerd / Docker | Environment-dependent |
| **Kubernetes** | kind / k3s | Level 2+ integration |
| **Dashboard** | React + TypeScript + Vite | Primary |
| **Serialization** | JSON (initial) → Protobuf (later if needed) | Decision gate |
| **Structured logs** | JSON via `tracing` + `tracing-subscriber` | Primary |
| **Metrics** | Prometheus-compatible | Primary candidate |
| **CI** | GitHub Actions | Preferred |

## 5.2 Why Rust?

Rust is selected because K-MeshShield is a **systems-security project**, not a web application. The core agent must handle:
- Privileged Linux interaction
- High-frequency event handling
- Asynchronous networking
- Cryptographic verification
- State machines
- Security-sensitive parsing
- Concurrent execution
- Long-running daemon behavior

## 5.3 eBPF Strategy

### Initial Event Classes
1. Process execution (tracepoint/kprobe)
2. File/sensitive-object access
3. Network connection attempts
4. Privilege/security-context changes

### Learning Sequence
```
Basic eBPF program → Tracepoint observation → BPF maps/ring buffer
→ Userspace event ingestion → Process lifecycle detection
→ Network event detection → Sensitive-file detection
→ LSM enforcement → Performance optimization → CO-RE portability
```

### Important Constraint
The Mac is a development/orchestration machine. The **actual eBPF sensor must run on Linux**:
```
MacBook
  ├── IDE, Git, documentation, dashboard, test orchestration
  └── Linux virtualization
            ↓
        Linux kernel → eBPF → K-MeshShield Agent
```

## 5.4 Cryptography

| Function | Technology |
|---|---|
| Node identity | Ed25519 key pairs |
| Message signing | Ed25519 signatures |
| Hashing | SHA-256 or BLAKE3 |
| Channel security | TLS 1.3 |
| Transport + message-level | Dual-layer (transport auth + application signature) |

**Transport security:** "Is this channel associated with an authenticated peer?"
**Message signature:** "Did this exact assertion originate from the claimed identity and remain unchanged?"

## 5.5 Local Storage

Minimize persistent storage. Recommended logical stores:
- Node identity, peer registry, replay state
- Security assertions, local policy state
- Audit events, experiment metadata
- SQLite if persistence needed (no distributed SQL)

*Sources: DOC-05, DOC-07, DOC-25*

---

# PART 6: PROTOCOL & DATA MODEL

## 6.1 Four Communication Planes

| Plane | Between | Purpose |
|---|---|---|
| **Local Security** | eBPF ↔ Agent | Kernel event delivery |
| **Node Mesh** | Agent ↔ Agent | Security evidence exchange |
| **Control/API** | Dashboard/API ↔ Agent | Status, policy, visualization |
| **Audit/Telemetry** | Agent → observability | Structured logs, metrics |

## 6.2 Protocol Design Principles

- P-001: Explicit trust boundaries (every message has defined sender identity and purpose)
- P-002: Least authority (receiving a message ≠ authority to execute)
- P-003: Fail safely (malformed/unauthenticated/replayed messages fail closed)
- P-004: Deterministic validation (no dashboard/human dependency)
- P-005: Idempotent high-impact operations
- P-006: Replay resistance
- P-007: Versioned contracts
- P-008: Bounded payloads (explicit max sizes)
- P-009: Auditability
- P-010: Extensibility

## 6.3 Session Lifecycle

```
DISCONNECTED → CONNECTING → AUTHENTICATING → AUTHENTICATED → ACTIVE → DEGRADED → DISCONNECTING → DISCONNECTED
```

Failed auth path: `AUTHENTICATING → AUTH_FAILED → DISCONNECTED`

### Session Handshake
```
Node A                        Node B
  │ ---- HELLO --------------→│
  │ ←--- HELLO_ACK -----------│
  │ ---- AUTH ----------------→│
  │ ←--- AUTH_ACK ------------│
  │ ---- SESSION_READY ------→│
  │ ←--- SESSION_READY_ACK ---│
  │====== ACTIVE SESSION =====│
```

## 6.4 Canonical Data Objects (20 types)

```
01 NodeIdentity          11 EnforcementResult
02 PeerMembership        12 AuditEvent
03 RawKernelObservation  13 SecurityState
04 NormalizedEvent       14 StateSnapshot
05 EvidenceObject        15 StateDelta
06 SecurityAssertion     16 Heartbeat
07 CorrelationContext    17 ExperimentRun
08 SecurityPolicy        18 BenchmarkRecord
09 ActionProposal        19 ErrorRecord
10 ActionAuthorization   20 TrustObservation
```

## 6.5 Time Model

Every object uses separate time concepts:
- `occurred_at` — when event actually occurred
- `observed_at` — when K-MeshShield observed it
- `created_at` — when object was created
- `received_at` — when another node received it
- `effective_at` — when policy/action becomes effective
- `expires_at` — when object is no longer valid

**Critical Rule:** Timestamps must NOT be the sole basis for replay protection, event ordering, or authorization. Combine with: sequence, message ID, causal reference, session context.

## 6.6 Global Identifier Strategy

Human-debuggable prefixes:
```
node-    peer-    obs-     evt-     ev-      asr-
corr-    pol-     act-     auth-    res-     audit-
state-   snap-    delta-   exp-     bench-   err-     trust-
```

## 6.7 API Endpoints (Initial)

```
GET  /health          GET  /nodes
GET  /events          GET  /assertions
GET  /policies        GET  /actions
GET  /metrics
POST /policy/validate
POST /test/attack
```

Lab API (`/api/v1/lab/...`) must never exist in production builds.

*Sources: DOC-09, DOC-10*

---

# PART 7: IMPLEMENTATION MILESTONES (M0–M4)

## 7.1 M0 — Sensor Observation (DOC-19)

**Question:** Can K-MeshShield observe real Linux activity through a real kernel mechanism?

**Vertical Slice:**
```
Real Linux process execution
        ↓
Kernel event (tracepoint)
        ↓
eBPF program captures data
        ↓
Ring buffer / BPF map
        ↓
Userspace receives event
        ↓
SecurityEvent object created
```

**Sensor Approach Comparison:**
| Approach | Recommendation |
|---|---|
| A: Linux audit/log consumption | Fallback/baseline only |
| B: Polling process state | Not recommended |
| C: ptrace-based | Not recommended |
| D: Traditional tracepoints | Event attachment points, not complete solution |
| **E: eBPF + Tracepoint** | **Primary recommended path** |

---

## 7.2 M1 — Local Detection & Bounded Enforcement (DOC-20)

**Question:** Can K-MeshShield take a real observed event, classify it with a deterministic rule, apply a safe bounded local response, and independently prove the response changed system state?

**Vertical Slice:**
```
Controlled Linux activity
        ↓
Real sensor observes process execution
        ↓
SecurityEvent
        ↓
Detection rule matches
        ↓
DetectionResult
        ↓
Local action request
        ↓
Bounded enforcement
        ↓
Independent verification
        ↓
Audit records full sequence
```

**M1 is NOT complete** when:
- A warning appears (insufficient)
- An enforcement function returns success (insufficient)

**M1 requires** a verifiable system-state transition.

---

## 7.3 M2 — Signed Security Evidence (DOC-21)

**Question:** Can K-MeshShield produce a security assertion from a real event chain and allow another verifier to independently determine whether it was produced by the claimed identity and whether contents were altered?

**Vertical Slice:**
```
Real M0/M1 security event
        ↓
SecurityAssertion construction
        ↓
Canonical representation
        ↓
Cryptographic digest/signing input
        ↓
Digital signature (Ed25519)
        ↓
Serialized signed assertion
        ↓
Independent verification
        ↓
Tamper rejection
```

**Critical Design:** Must NOT simply "sign JSON" — must define canonical representation explicitly to handle field ordering/formatting differences.

---

## 7.4 M3 — Peer Validation & Policy Decision (DOC-22)

**Question:** Can Node B independently receive an assertion from Node A, verify it against its own trust information, apply its own policy, and make a decision without trusting Node A merely because it claims to be trustworthy?

**Vertical Slice:**
```
Node A: Real Event → Detection → Signed Assertion → Peer Transmission
        ↓
Node B: Parse → Schema Validation → Key Resolution → Signature Verification
        → Identity Association → Freshness/Replay Evaluation
        → Local Policy Evaluation → PeerDecision (ACCEPT/REJECT/DEFER)
```

**Three Security Layers:**
1. **Evidence Verification:** Is the assertion authentic and intact?
2. **Peer Trust Evaluation:** Is this issuer acceptable in this peer's trust context?
3. **Policy Decision:** Given valid evidence from acceptable issuer, what should this node do?

**Critical Rule:** `VALID SIGNATURE ≠ AUTOMATIC ACCEPTANCE`

---

## 7.5 M4 — Multi-Peer Authorization & Distributed Response (DOC-23)

**Question:** Can a group of independently identified nodes require sufficient validated peer support before authorizing a bounded security response on another node?

**Vertical Slice:**
```
Node A: produces signed security evidence
        ↓
Node B: independently verifies and votes
        ↓
Node C: independently verifies and votes
        ↓
Coordinator: evaluates configured quorum
        ↓
AuthorizationDecision
        ↓
Signed/Protected Authorization
        ↓
Target Node: validates authorization → bounded enforcement → verification
```

**Central Result:** No single source node should be able to directly force a protected target node to execute a distributed security action merely by sending a command.

**M4 is NOT:** a blockchain, cryptocurrency, Paxos/Raft/PBFT, replicated database, or remote shell.

*Sources: DOC-19 through DOC-23*

---

# PART 8: TESTBED & DEPLOYMENT

## 8.1 Hardware Testbed Progression

### Minimum Development (Level 1)
```
MacBook → Linux VM → K-MeshShield single-node prototype
```

### Distributed (Level 2)
```
MacBook
 ├── Linux VM A
 ├── Linux VM B
 └── Linux VM C
```

### Recommended Level-3 Testbed
```
                    MacBook (Development / Control)
                        │
               ┌────────┴────────┐
               │                 │
           Linux VM A        Linux VM B
               │                 │
               └───────┬─────────┘
                       │
                  Real LAN / VPN
                       │
                       ▼
                 Raspberry Pi 5
                   Linux ARM64
```

This creates heterogeneous environment with:
- Apple development hardware
- Virtualized Linux nodes
- Real ARM Linux node
- Real inter-node network communication

## 8.2 Machine Roles

| Machine | Role |
|---|---|
| **MacBook** | Development, Git, docs, dashboard, build, test orchestration, VM host |
| **Linux VM A** | Primary sensor/detection node, event generation, assertion generation |
| **Linux VM B** | Peer/receiver node, assertion validation, policy evaluation |
| **Raspberry Pi 5** | Real ARM64 Linux node, heterogeneous validation, resource-constrained benchmarking |
| **x86 Linux (optional)** | Architecture portability, larger experiments |

## 8.3 Kubernetes Integration Strategy

**Sequence (NOT reverse):**
```
Standalone Linux node
        ↓
Multi-node Linux mesh
        ↓
Containerized workloads
        ↓
Kubernetes node integration
        ↓
DaemonSet deployment
        ↓
Kubernetes-aware policy/context
```

**Options:** kind (CI/integration), k3s (Pi/multi-node), full K8s (only if needed)

## 8.4 Environment Recording

Every experiment MUST report:
```
OS distribution, kernel version, architecture, CPU, memory,
K-MeshShield commit, compiler/toolchain versions, eBPF toolchain versions,
container runtime version, Kubernetes version (if applicable)
```

*Sources: DOC-07, DOC-12, DOC-18*

---

# PART 9: VALIDATION & RESEARCH

## 9.1 Validation Philosophy

```
Works? → Secure? → Distributed? → Efficient? → Resilient?
```

A feature is successful ONLY when a repeatable experiment demonstrates intended behavior under defined conditions.

### Evidence Hierarchy
| Level | Evidence Type | Description |
|---|---|---|
| E1 | Code evidence | Feature exists in repository (weakest) |
| E2 | Functional evidence | Controlled test shows feature works |
| E3 | End-to-end system evidence | Complete chain works (minimum for Level-3 claims) |
| E4 | Experimental evidence | Repeated under controlled conditions, compared with baselines (Level 4+) |

## 9.2 Ten Experiment Families

```
EXP-01  Functional          EXP-06  Distributed Decision
EXP-02  Kernel/eBPF         EXP-07  Fault/Partition
EXP-03  Local Security      EXP-08  Performance
EXP-04  Distributed Comm    EXP-09  Adversarial
EXP-05  Evidence Integrity  EXP-10  Reproducibility
```

## 9.3 Research Questions (RQ-01 through RQ-08)

| ID | Question |
|---|---|
| RQ-01 | Can local autonomous enforcement maintain useful containment when distributed communication is unavailable? |
| RQ-02 | Can compact, authenticated assertions be distributed without propagating all raw kernel telemetry? |
| RQ-03 | Can K-MeshShield distinguish evidence credibility from authorization to execute high-impact actions? |
| RQ-04 | How does network partition affect local detection, containment, propagation, decision latency, convergence? |
| RQ-05 | What performance/resource overhead is introduced by the full pipeline? |
| RQ-06 | How does cost change as event rate, node count, message size, network latency increase? |
| RQ-07 | How does the system behave when authenticated agents provide false/conflicting evidence? |
| RQ-08 | What trade-off between stronger distributed agreement and security-response latency? |

## 9.4 Research Hypotheses

| ID | Hypothesis |
|---|---|
| H1 | Local enforcement maintains useful containment during temporary loss of distributed connectivity |
| H2 | Distributing compact assertions reduces network overhead while preserving decision information |
| H3 | Separating evidence submission from action authorization reduces unauthorized actions by dishonest nodes |
| H4 | Stronger distributed agreement increases security confidence but also latency |
| H5 | Separating local/distributed actions preserves local protection while reducing global authority during partition |

## 9.5 Performance Metrics

### Operational Metrics
```
events_ingested_total, assertions_created_total, assertions_verified_total,
messages_sent/received_total, actions_proposed/authorized/enforced_total,
message_rejection_total, peer_connection_count
```

### Performance Metrics
```
event_ingestion_latency, assertion_generation_latency,
message_propagation_latency, verification_latency,
decision_latency, enforcement_latency,
CPU usage, memory usage, network bandwidth
```

*Sources: DOC-08, DOC-13, DOC-14*

---

# PART 10: DEVELOPMENT PLAN

## 10.1 Development Phases

| Phase | Name | Output | Target Level |
|---|---|---|---|
| P0 | Project Initialization | Reproducible development baseline | 0 |
| P1 | Local Security Vertical Slice | Real local detect/respond | 1 |
| P2 | Evidence and Identity | Signed assertions | 2 |
| P3 | Secure Mesh | Real node-to-node propagation | 2 |
| P4 | Distributed Decision and Action | Policy-bounded response | 3 |
| P5 | Integration and Observability | Full system visibility | 3 |
| P6 | Hardening and Demonstration | Stable evaluation build | 3 |
| P7 | Experimental Evaluation | Measured Level-4 system | 4 |
| P8 | Enhancement Window | Selected advanced work | 5 |

## 10.2 Timeline Estimate

| Type | Duration |
|---|---|
| Minimum aggressive | 8–10 weeks |
| Realistic | 12–16 weeks |
| Comfortable | 16–22 weeks |

**Critical Rule:** Person-hours ≠ Calendar duration ÷ people. Dependencies force sequential work.

## 10.3 Build Strategy

**DO:**
```
Small real event → small real detection → small real containment
→ small real assertion → small real transmission
→ small real peer validation → small real action
```
Then expand each layer.

**DO NOT:**
```
Build all backend → then all sensor → then all network → then UI
```

## 10.4 Repository Structure

```
k-meshshield/
├── Cargo.toml, Cargo.lock, rust-toolchain.toml, README.md
├── crates/
│   ├── kms-core/         (shared types, errors, IDs)
│   ├── kms-identity/     (node identity, key management)
│   ├── kms-protocol/     (message types, serialization)
│   ├── kms-crypto/       (signing, verification, canonicalization)
│   ├── kms-policy/       (policy evaluation)
│   ├── kms-quorum/       (quorum/threshold logic)
│   ├── kms-audit/        (audit records)
│   └── kms-enforcement/  (bounded local actions)
├── apps/
│   ├── kms-source/       (event-generating node)
│   ├── kms-validator/    (peer validator)
│   ├── kms-coordinator/  (quorum coordinator)
│   ├── kms-target/       (enforcement target)
│   └── kms-demo/         (demo orchestrator)
├── sensor/
│   ├── ebpf/             (kernel-side programs)
│   └── userspace/        (event ingestion)
├── apps/dashboard/       (React + TypeScript + Vite)
├── configs/, scripts/, tests/, experiments/, docs/
```

*Sources: DOC-16, DOC-17, DOC-25*

---

# PART 11: DEMONSTRATION & EVALUATION

## 11.1 Demonstration Layers

| Layer | Content | Duration |
|---|---|---|
| A — System Understanding | Problem, architecture, what makes it distributed | 2–4 min |
| B — Live Technical Demo | Normal state → attack → detection → containment → evidence → peer → distributed action | 5–10 min |
| C — Engineering Defense | Architecture, protocol, security model, kernel implementation, testing, benchmarks, limitations | 5–15 min |

## 11.2 Core Demonstration Principle

> **Every important security claim should have an observable artifact.**

The panel should NOT have to trust "Our system detected the attack." Instead, every step must be visibly traceable through the dashboard and audit logs.

## 11.3 Preferred Demo Scenario: Multi-Stage Attack Chain

```
Normal workload operation
        ↓
Attacker gains code execution (RCE)
        ↓
Unexpected shell spawned (/bin/bash)
        ↓
Credential file accessed
        ↓
Suspicious outbound connection
        ↓
Lateral movement attempt
        ↓
K-MeshShield detects, correlates, contains, propagates, authorizes distributed response
```

## 11.4 Dashboard Views Required

| View | Shows |
|---|---|
| Cluster/mesh topology | Nodes, connectivity, status, trust |
| Event stream | Time, source, type, target, severity |
| Evidence graph | Observation → assertion → correlation → action chain |
| Action history | Action, target, authorization state, execution state, reason |
| Performance | Events/sec, detection latency, propagation latency, CPU/memory |

*Sources: DOC-15, DOC-24*

---

# PART 12: FEASIBILITY & RISK MITIGATION

## 12.1 Feasibility Experiments (DOC-18)

Before full implementation, prove:
1. Can the chosen Linux sensor observe required real activity?
2. Can userspace reliably receive and normalize events?
3. Can a local security response be applied and independently verified?
4. Can two heterogeneous Linux nodes exchange and validate security assertions?
5. Can the complete path operate within student-project hardware constraints?

## 12.2 Key Decision Gates

| Gate | Decision |
|---|---|
| eBPF sensor feasibility | Aya vs C/BPF vs fallback |
| Transport selection | gRPC vs QUIC vs simple TCP+TLS |
| Serialization | JSON vs Protobuf |
| Distributed state | Eventual consistency vs stronger agreement |
| Kubernetes integration | kind vs k3s vs full K8s |

## 12.3 Test Safety Boundary

All attack scenarios use:
- Owned machines, isolated networks, synthetic workloads
- Synthetic credentials (`KMeshDemoToken`, `KMeshFakeCredential`)
- Disposable containers/VMs
- NO real credentials, NO public internet exploitation, NO uncontrolled malware

*Sources: DOC-11, DOC-18*

---

# APPENDIX A: DOCUMENT INDEX

| Doc ID | Title | Focus |
|---|---|---|
| DOC-01 | Master Project Specification | Project intent, boundaries, levels, success criteria |
| DOC-02 | Problem, Necessity & Research Justification | Research gap, ecosystem comparison, research questions |
| DOC-03 | System Requirements & Scope | Functional/non-functional requirements, acceptance criteria |
| DOC-04 | Multi-Level System Evolution | Level 0–5 deliverables and exit criteria |
| DOC-05 | System Architecture & Technical Design | High-level architecture, component catalogue, identity model |
| DOC-06 | Threat Model & Security Model | Adversary model, trust boundaries, security properties, attack catalogue |
| DOC-07 | Implementation & Technology Stack | Languages, kernel tech, testbed, development tooling |
| DOC-08 | Validation & Benchmarking Plan | Experiment families, metrics, pass/fail criteria |
| DOC-09 | API & Protocol Specification | Message contracts, session lifecycle, replay protection |
| DOC-10 | Data & Security Evidence Schema | Data model, object relationships, time model, identifiers |
| DOC-11 | Test & Attack Specification | Test categories, attack scenarios, safety boundary |
| DOC-12 | Deployment & Operations Manual | Provisioning, installation, configuration, recovery |
| DOC-13 | Research Experiment Plan | Research methodology, hypotheses, variables, baselines |
| DOC-14 | Results & Benchmark Report Template | Standardized result recording structure |
| DOC-15 | Final Demonstration & Evaluation | Demo architecture, presentation flow, fallback plans |
| DOC-16 | Development Roadmap & WBS | Phases, dependencies, timeline, team allocation |
| DOC-17 | Repository Architecture & Blueprint | Module structure, interfaces, build order |
| DOC-18 | Dev Environment & Feasibility Plan | Machine roles, feasibility experiments, decision gates |
| DOC-19 | Sensor Architecture & M0 Spec | Sensor approaches, eBPF strategy, M0 implementation |
| DOC-20 | Local Detection & M1 Spec | Detection model, bounded enforcement, M1 implementation |
| DOC-21 | Security Assertion & M2 Spec | Node identity, canonical signing, M2 implementation |
| DOC-22 | Peer Validation & M3 Spec | Trust boundaries, peer decisions, M3 implementation |
| DOC-23 | Distributed Authorization & M4 Spec | Quorum logic, bounded distributed response, M4 implementation |
| DOC-24 | Level-3 Evaluation System | Frozen Level-3 scope, mandatory boundaries, completion criteria |
| DOC-25 | Sprint-0 Execution Plan | Repository blueprint, first sprint, first executable |

---

# APPENDIX B: KEY FORMULAS & INVARIANTS

### The Golden Rule
```
Signed Evidence ≠ Authorized Action
```

### Authentication vs Trust
```
Authentication: "Who sent this?"
Trust: "Should I believe what they claim?"
```

### The Complete Chain (Must Always Be Auditable)
```
Raw Event → Assertion → Peer Receipt → Correlation → Decision
→ Authorization → Enforcement → Result
```

### Action Authorization Checks (All 6 Must Pass)
1. Is the proposer authorized to propose this class of action?
2. Are the referenced assertions valid?
3. Is the target within allowed scope?
4. Is the policy version compatible?
5. Is the authorization sufficient?
6. Has the action already been applied?

### Validation Hierarchy
```
Works? → Secure? → Distributed? → Efficient? → Resilient?
```

---

> **End of K-MeshShield Complete Project Reference**
> *Consolidated from 25 specification documents (DOC-01 through DOC-25)*
