# K-MeshShield — DOC-05
## System Architecture & Technical Design Specification

**Document Type:** System Architecture, Component Design, Protocol Design, and Technical Implementation Specification  
**Project:** K-MeshShield  
**Status:** Draft Engineering Baseline / Architecture for Implementation  
**Parent Document:** DOC-01 — Master Project Specification  
**Related Documents:**  
- DOC-02 — Problem, Necessity & Research Justification  
- DOC-03 — System Requirements & Scope Specification  
- DOC-04 — Multi-Level System Evolution & Deliverable Specification  

**Primary Architecture Principle:** Real-system-first, local enforcement first, authenticated evidence second, distributed decision-making only where justified.  

---

# 0. Executive Architecture Statement

K-MeshShield is designed as a **distributed runtime-security system for Linux-based computing environments** in which each participating node can:

1. observe selected runtime behavior at or near the Linux kernel;
2. convert raw observations into structured security evidence;
3. make immediate local security decisions without depending on the rest of the mesh;
4. authenticate and exchange security evidence with authorized peer nodes;
5. maintain distributed security context;
6. distinguish between locally safe actions and higher-impact distributed actions;
7. tolerate selected failures, delays, duplicates, and network partitions without silently trusting malformed or unauthorized input; and
8. expose a complete, auditable chain from kernel observation to final security action.

The architectural objective is **not** to replace existing endpoint security, SIEM, Kubernetes, or network-policy products. The project instead explores whether a runtime-security system can provide a useful additional layer in which **security evidence itself becomes a first-class distributed object**, enabling nodes to corroborate observations and coordinate containment while retaining autonomous local protection.

The system shall be engineered so that a Level-3 implementation is a real working multi-node system, not a simulation. The kernel observation and enforcement path must execute on Linux. A macOS host may serve as the primary development, orchestration, visualization, and virtualization environment, but it is not treated as the Linux eBPF enforcement target.

---

# 1. Architectural Objectives

## 1.1 Primary Objectives

The architecture shall support the following core capabilities:

### AO-001 — Real Kernel Runtime Observation

Selected process, file, privilege, and network behaviors shall be observable through Linux kernel instrumentation using eBPF and/or appropriate Linux security hooks.

### AO-002 — Local Autonomous Protection

A node shall be capable of enforcing explicitly authorized low-scope security actions using information available locally, without requiring remote approval for every immediate response.

### AO-003 — Structured Security Evidence

Raw kernel events shall be normalized and correlated into a bounded, authenticated security-assertion representation before they are shared across the mesh.

### AO-004 — Trusted Node Communication

Security assertions exchanged between nodes shall have an authenticated origin and integrity protection. Unauthenticated or malformed messages shall not become trusted state.

### AO-005 — Distributed Security Context

Nodes shall be capable of learning about security-relevant observations made elsewhere in the mesh.

### AO-006 — Separation of Observation, Interpretation, and Enforcement

The architecture shall separate:

```text
Kernel observation
        ↓
Event normalization
        ↓
Local interpretation
        ↓
Evidence generation
        ↓
Distributed exchange
        ↓
Security decision
        ↓
Enforcement
```

This prevents the kernel instrumentation layer from becoming responsible for complex distributed logic.

### AO-007 — Explicit Action Authority

The system shall not interpret “received security information” as equivalent to “received command to execute.” Security evidence and security actions are separate object types.

### AO-008 — Resilience

The system shall continue local security operation during selected communication failures and must not silently fail open merely because the distributed mesh is unavailable.

### AO-009 — Auditability

A human or automated evaluator shall be able to trace a security action backward to the observations and evidence that influenced it.

### AO-010 — Experimental Extensibility

The architecture shall support later evaluation of stronger mechanisms such as CRDT-based convergence, threshold authorization, Byzantine evidence filtering, formal verification, or cross-cluster federation without redesigning the kernel layer.

---

# 2. Architectural Non-Objectives

The following are deliberately **not** architecture requirements for the core implementation:

- replacing enterprise EDR/XDR;
- replacing a SIEM;
- replacing Cilium, Falco, Tetragon, or Kubernetes;
- making every event globally consistent;
- putting complex cryptographic protocols inside eBPF programs;
- creating a blockchain merely because the original project discussion considered blockchain-like systems;
- selecting Raft, CRDT, PBFT, HotStuff, or another consensus primitive before its need has been demonstrated;
- guaranteeing absolute detection of arbitrary attacks;
- claiming enterprise production readiness from a student testbed;
- making the dashboard the security mechanism;
- using machine learning merely to make the project appear more advanced.

---

# 3. System Context

## 3.1 High-Level Context

```mermaid
graph TD
    W[Workload / Process] --> K[Linux Kernel]
    K --> E[eBPF / Security Hooks]
    E --> A[Local K-MeshShield Agent]
    A --> M[Security Assertion]
    M --> T[Trusted Mesh Transport]
    T --> P[Peer Nodes]
    P --> S[Distributed Security State]
    S --> D[Decision / Correlation Engine]
    D --> X[Action Authorization]
    X --> ENF[Local Enforcement]
    A --> API[Local/API Gateway]
    API --> UI[Dashboard]
    A --> AUD[Audit Store]
    D --> AUD
    X --> AUD
```

The architecture is a **mesh of security agents**, not a single central application with passive sensors.

A deployment can still include a visualization/API component, but the security correctness of the system should not depend on the dashboard being alive.

---

# 4. Architectural Layers

K-MeshShield is decomposed into seven logical layers.

```text
┌─────────────────────────────────────────────────────────────────────┐
│ Layer 7 — Visualization & Evaluation                              │
│ Dashboard, attack replay, topology, audit, metrics                 │
├─────────────────────────────────────────────────────────────────────┤
│ Layer 6 — Control / API                                            │
│ Administrative API, configuration, experiment control              │
├─────────────────────────────────────────────────────────────────────┤
│ Layer 5 — Distributed Security Intelligence                         │
│ Evidence exchange, correlation, security state, trust evaluation   │
├─────────────────────────────────────────────────────────────────────┤
│ Layer 4 — Local Security Decision & Enforcement                     │
│ Policy evaluation, action authorization, quarantine, response       │
├─────────────────────────────────────────────────────────────────────┤
│ Layer 3 — Local Event Processing                                   │
│ Normalization, filtering, correlation, assertion generation        │
├─────────────────────────────────────────────────────────────────────┤
│ Layer 2 — Kernel Instrumentation                                   │
│ eBPF programs, LSM hooks where applicable, ring buffers/maps        │
├─────────────────────────────────────────────────────────────────────┤
│ Layer 1 — Linux Host / Workload                                    │
│ Processes, containers, namespaces, networking, filesystems        │
└─────────────────────────────────────────────────────────────────────┘
```

The most security-sensitive boundary is between Layers 2 and 3. Kernel-side code should remain small and narrowly scoped; complex parsing, cryptography, distributed-state handling, and UI behavior belong in userspace.

---

# 5. Physical / Deployment Architecture

## 5.1 Recommended Student Testbed

The project should be buildable without requiring an expensive hardware cluster.

### Minimum practical topology

```text
                    ┌──────────────────────┐
                    │     Developer Mac     │
                    │   macOS / Apple ARM   │
                    │                      │
                    │ IDE / Git / Dashboard│
                    │ Build / Orchestration│
                    │ Linux VM management  │
                    └──────────┬───────────┘
                               │
                       Virtual / Network Link
                               │
              ┌────────────────┴────────────────┐
              │                                 │
              ▼                                 ▼
      ┌────────────────┐                ┌────────────────┐
      │ Linux Node A   │                │ Linux Node B   │
      │ eBPF + Agent   │◄──────────────►│ eBPF + Agent   │
      └────────────────┘                └────────┬───────┘
                                                 │
                                                 ▼
                                        ┌────────────────┐
                                        │ Linux Node C   │
                                        │ eBPF + Agent   │
                                        └────────────────┘
```

Node A and Node B may initially be Linux VMs hosted on the Mac.

Node C may be:

- another Linux VM;
- a Raspberry Pi 5 running Linux;
- an optional remote/cloud Linux host.

## 5.2 Preferred Level-4 Topology

```text
                               Developer / Control Host
                              ┌────────────────────────┐
                              │ MacBook / Apple Silicon│
                              │ Dashboard + Tooling    │
                              └───────────┬────────────┘
                                          │
                            ┌─────────────┴─────────────┐
                            │                           │
                            ▼                           ▼
                 ┌────────────────────┐     ┌────────────────────┐
                 │ Linux VM / Node A  │     │ Linux VM / Node B  │
                 │ eBPF + Agent      │     │ eBPF + Agent      │
                 └──────────┬─────────┘     └──────────┬─────────┘
                            │                          │
                            │       Mesh Network       │
                            └────────────┬─────────────┘
                                         │
                                         ▼
                               ┌────────────────────┐
                               │ Raspberry Pi 5     │
                               │ Linux ARM64        │
                               │ eBPF + Agent       │
                               └─────────┬──────────┘
                                         │
                                         ▼
                               Optional Remote Node
                               Linux x86_64 / ARM64
```

## 5.3 Mac Role

The Mac is primarily:

- development workstation;
- repository host/client;
- build environment;
- dashboard host;
- experiment controller;
- Linux VM host;
- traffic/test orchestration host.

It is not assumed to expose Linux eBPF/LSM interfaces directly through macOS.

## 5.4 Raspberry Pi Role

The Raspberry Pi is useful as a genuine physical Linux endpoint for:

- ARM64 kernel instrumentation;
- edge-style security experiments;
- physical-network testing;
- resource-constrained benchmarks;
- cross-architecture validation.

The Pi is not mandatory for Level 1 or Level 2 if Linux VMs are available, but it adds strong realism to Level 4.

---

# 6. Node Architecture

Every participating node runs the same logical security-agent stack, subject to platform capabilities.

```mermaid
graph TD
    subgraph Node[Linux Security Node]
        K[Linux Kernel]
        B[eBPF Programs / Security Hooks]
        R[Ring Buffer / BPF Maps]
        EP[Event Processor]
        CE[Correlation Engine]
        AE[Assertion Engine]
        PE[Policy Engine]
        ID[Identity & Crypto]
        MT[Mesh Transport]
        SS[Security State]
        AA[Action Authorization]
        EN[Enforcement Adapter]
        AL[Audit Logger]
        AP[API Server]

        K --> B
        B --> R
        R --> EP
        EP --> CE
        CE --> AE
        AE --> MT
        MT --> SS
        SS --> CE
        CE --> PE
        PE --> AA
        AA --> EN
        EP --> AL
        AE --> AL
        AA --> AL
        ID --> AE
        ID --> MT
        ID --> AA
        AP --> PE
        AP --> AL
    end
```

---

# 7. Component Catalogue

## 7.1 Kernel Observation Layer

### Responsibility

Observe selected security-relevant runtime events as close to the Linux kernel as practical.

### Initial event classes

The first implementation should prioritize:

1. process execution;
2. selected file access;
3. selected network connection events;
4. selected privilege/security-context changes where practical.

### Examples

```text
execve / shell execution
sensitive file open/read
outbound connection
unexpected listening socket
privilege transition
container identity / namespace context
```

### Design principle

The kernel layer should answer:

> **“What happened?”**

It should not attempt to answer the full question:

> **“Is this a distributed attack?”**

That interpretation belongs in userspace.

---

# 8. eBPF Internal Design

## 8.1 Candidate Structure

```text
kernel hook
    ↓
minimal event capture
    ↓
context extraction
    ↓
bounded filtering
    ↓
ring buffer / BPF map
    ↓
userspace agent
```

## 8.2 eBPF Responsibilities

Allowed responsibilities:

- capture event type;
- extract stable identifiers;
- capture selected process metadata;
- capture selected file/network metadata;
- associate event with process/container context when available;
- apply narrowly scoped kernel-side blocking rules where required by the chosen enforcement path;
- emit events efficiently.

## 8.3 eBPF Non-Responsibilities

The eBPF program should not contain:

- distributed peer communication;
- cryptographic certificate management;
- complex signature verification;
- CRDT logic;
- consensus logic;
- dashboard logic;
- persistent database management;
- high-level attack-graph reasoning.

## 8.4 Why This Boundary Exists

Kernel code is privileged and harder to debug safely. Keeping the kernel component small lowers risk, makes performance measurement easier, and prevents the security agent from becoming a large amount of trusted kernel-side logic.

---

# 9. Event Ingestion Pipeline

## 9.1 Pipeline

```text
Kernel event
    ↓
BPF ring buffer
    ↓
Rust userspace reader
    ↓
Schema validation
    ↓
Normalization
    ↓
Context enrichment
    ↓
Local correlation
    ↓
Security assertion
```

## 9.2 Event Normalization

Different raw sources should be transformed into a canonical internal structure.

Conceptual example:

```json
{
  "event_id": "evt-01J...",
  "event_type": "process_exec",
  "timestamp": "2026-08-23T...Z",
  "node_id": "node-a",
  "process": {
    "pid": 4127,
    "ppid": 3911,
    "uid": 1000,
    "comm": "bash",
    "path": "/bin/bash"
  },
  "workload": {
    "namespace": "demo",
    "pod": "frontend-7d...",
    "container_id": "..."
  },
  "source": "ebpf"
}
```

The exact schema shall be finalized during implementation, but its semantic responsibilities are fixed:

- unique identity;
- origin;
- timestamp;
- event type;
- contextual subject;
- relevant object/action;
- source metadata.

---

# 10. Local Correlation Engine

## 10.1 Purpose

The local correlation engine converts low-level events into higher-level interpretations without requiring distributed communication for every raw event.

## 10.2 Why Local Correlation Exists

Without local correlation:

```text
10,000 kernel events
       ↓
10,000 network messages
       ↓
Distributed overload
```

With local correlation:

```text
10,000 kernel events
       ↓
local correlation
       ↓
3 meaningful assertions
       ↓
distributed exchange
```

## 10.3 Initial Correlation Rules

The Level-3 project should use deterministic, explainable rules.

Possible examples:

### Rule R1 — Suspicious Shell Chain

```text
network-facing process
      +
unexpected shell execution
      +
shortly followed by outbound connection
```

Result:

```text
ASSERTION: suspicious_execution_chain
```

### Rule R2 — Credential Access Chain

```text
unexpected process
      +
sensitive credential file access
      +
external network activity
```

Result:

```text
ASSERTION: potential_credential_theft_chain
```

### Rule R3 — Lateral Movement Pattern

```text
workload identity
      +
unusual peer connection
      +
failed authentication attempts
```

Result:

```text
ASSERTION: possible_lateral_movement
```

The exact rules should remain few enough to explain in a project evaluation.

---

# 11. Security Assertion Model

A security assertion is the primary distributed object of K-MeshShield.

## 11.1 Conceptual Structure

```text
Security Assertion
├── identity
│   ├── assertion_id
│   ├── originating_node
│   └── origin_key_id
├── temporal
│   ├── observed_at
│   ├── created_at
│   └── expiry
├── subject
│   ├── host
│   ├── process
│   ├── workload
│   └── identity
├── classification
│   ├── assertion_type
│   ├── severity
│   └── confidence
├── evidence
│   ├── event references
│   ├── evidence hashes
│   └── correlation identifier
├── scope
│   ├── local
│   ├── workload
│   ├── node
│   └── mesh advisory
├── provenance
│   ├── source
│   ├── rule/model version
│   └── parent assertions
└── authentication
    ├── signature
    └── cryptographic metadata
```

## 11.2 Important Distinction

A security assertion is **evidence or interpretation**, not a remote executable command.

For example:

```text
VALID:
“Node A observed credential-access chain in workload X.”

NOT EQUIVALENT TO:
“Node A commands Node B to kill workload X.”
```

This distinction protects the mesh against trivial command injection.

---

# 12. Node Identity Architecture

## 12.1 Identity Model

Each node receives a stable cryptographic identity.

```text
Node Identity
├── node_id
├── public_key
├── private_key
├── key_id
├── metadata
└── lifecycle state
```

## 12.2 Key Storage

For the student prototype, private keys may be stored in a protected filesystem location with least-privilege permissions.

For stronger later versions, the architecture may support:

- OS-protected keystores;
- TPM-backed keys;
- hardware security modules;
- confidential computing mechanisms.

These are not required for Level 3.

## 12.3 Node Enrollment

Initial enrollment should use an explicit trust bootstrap rather than automatic anonymous peer discovery.

Candidate model:

```text
Administrator / test harness
          ↓
Approve node public key
          ↓
Assign node identity
          ↓
Install trust configuration
          ↓
Node may establish mesh session
```

Automatic trust based only on “a node connected” is prohibited in the core design.

---

# 13. Mesh Communication Architecture

## 13.1 Initial Transport Choice

The implementation should begin with a **simple authenticated point-to-point transport** rather than immediately adopting a sophisticated decentralized networking stack.

Recommended implementation direction:

- Rust;
- Tokio asynchronous runtime;
- TLS 1.3 or a secure authenticated transport;
- gRPC or QUIC depending on implementation complexity;
- explicit node authentication.

The exact transport shall be selected after a prototype comparison.

## 13.2 Later Transport Option

A peer-to-peer framework such as libp2p may be evaluated after the basic security protocol is stable.

It should not be introduced merely to increase the apparent technical complexity.

## 13.3 Message Classes

The mesh should have explicit message types:

```text
HELLO
IDENTITY_INFO
HEARTBEAT
SECURITY_ASSERTION
EVIDENCE_REQUEST
EVIDENCE_RESPONSE
STATE_UPDATE
ACTION_PROPOSAL
ACTION_RESULT
POLICY_VERSION
REVOCATION_NOTICE
ERROR
```

Not every message type is required for Level 3.

Minimum Level-3 message set:

```text
HELLO
HEARTBEAT
SECURITY_ASSERTION
STATE_UPDATE
ACTION_PROPOSAL
ACTION_RESULT
ERROR
```

---

# 14. Message Processing Pipeline

Every incoming security-relevant message follows this sequence:

```text
Receive
  ↓
Transport authentication
  ↓
Frame decoding
  ↓
Schema validation
  ↓
Origin verification
  ↓
Signature verification
  ↓
Timestamp / freshness validation
  ↓
Replay / duplicate check
  ↓
Scope validation
  ↓
Semantic validation
  ↓
Only then → security state / decision engine
```

A message shall not alter security state before authentication and validation.

---

# 15. Replay Protection

The minimum design should include:

- unique message/assertion IDs;
- originating node identity;
- timestamp or monotonic sequence information;
- expiration or validity period;
- duplicate cache / seen-set;
- signature over the complete security-relevant content.

Example:

```text
Assertion A
id = A123
origin = Node A
created = t1
expires = t1 + Δ
signature = Sign(private_key_A, payload)
```

If the same assertion is received twice:

```text
first receipt   → accepted
second receipt  → duplicate / ignored
```

If a stale assertion exceeds its permitted validity:

```text
stale → rejected / recorded
```

---

# 16. Distributed Security State

## 16.1 State Categories

The system should maintain several distinct state classes.

### S1 — Observational State

What a node says it observed.

### S2 — Correlation State

What combinations of assertions have been associated.

### S3 — Reputation / Trust State

How much confidence the system gives to observations originating from a peer.

### S4 — Security Policy State

What rules should currently be enforced.

### S5 — Containment State

What workloads, identities, nodes, or flows are currently restricted.

These state classes should not be collapsed into one undifferentiated database.

---

# 17. State Semantics

The architecture distinguishes three basic semantics:

```text
Evidence
  = “this was observed / asserted.”

Advisory state
  = “this is relevant security context.”

Committed action state
  = “this action is authorized and has been applied.”
```

This is critical because an assertion can be true while an associated containment action is not authorized.

Example:

```text
Node A assertion:
“Node X appears compromised.”

Does NOT automatically mean:
“Kill Node X.”
```

---

# 18. Local-vs-Distributed Decision Architecture

This is one of the central design decisions in K-MeshShield.

## 18.1 Action Class A — Local Autonomous Action

The local node may act immediately when:

- the event is within local policy scope;
- the action is explicitly authorized;
- delay would increase risk;
- the action does not alter remote security state.

Examples:

```text
Terminate suspicious process
Block local network flow
Temporarily restrict local workload
Increase local tracing
```

## 18.2 Action Class B — Distributed Advisory Action

The action is shared as a recommendation rather than a forced command.

Examples:

```text
“Workload X is high-risk.”
“Identity Y is associated with suspicious behavior.”
“Observe IP Z.”
```

Peers independently decide how to use this information.

## 18.3 Action Class C — Higher-Impact Distributed Action

Examples:

```text
cluster-wide identity revocation
remote-node quarantine
global deny rule
cluster policy transition
```

These require stronger authorization than ordinary evidence replication.

The exact Level-3 mechanism may be a thresholded authorization scheme or another explicitly justified protocol. The choice remains an architecture decision gate.

---

# 19. Action Authorization Model

A distributed action request must contain explicit fields such as:

```json
{
  "action_id": "act-123",
  "action_type": "quarantine_workload",
  "target": "namespace/demo/pod/frontend",
  "scope": "cluster",
  "reason_assertions": ["a123", "b456"],
  "proposer": "node-a",
  "policy_version": "17",
  "expires_at": "...",
  "authorization": "..."
}
```

The receiving node should determine:

1. Is the proposer authorized to propose this class of action?
2. Are the referenced assertions valid?
3. Is the target within allowed scope?
4. Is the policy version compatible?
5. Is the authorization sufficient?
6. Has the action already been applied?

Only then may enforcement occur.

---

# 20. Policy Engine

## 20.1 Responsibility

The policy engine converts security context into explicit allowed or denied actions.

It should support rules such as:

```text
IF assertion.type == credential_theft_chain
AND assertion.confidence >= 0.90
AND action.scope == local
THEN allow immediate quarantine
```

Another example:

```text
IF proposed_action.scope == cluster
THEN require distributed authorization
```

## 20.2 Policy Design Principles

Policies must be:

- explicit;
- versioned;
- scope-bounded;
- auditable;
- deterministic for identical inputs;
- deny-by-default for unauthorized action classes.

---

# 21. Enforcement Architecture

## 21.1 Enforcement Adapter

The enforcement adapter is the boundary between security decisions and real host action.

Possible adapters:

```text
Process adapter
Network adapter
Container adapter
Kubernetes adapter
Local firewall adapter
```

## 21.2 Level-1 Enforcement

The simplest real implementation may terminate a targeted process or apply a local network restriction.

## 21.3 Level-2/3 Enforcement

Add workload-aware controls where practical.

For example:

```text
Security Decision
      ↓
Enforcement Adapter
      ↓
Target container / process
      ↓
Real host state changes
```

The dashboard only reports this action; it does not pretend to perform it.

---

# 22. Audit Architecture

Every meaningful transition should be auditable.

```text
Raw Event
   ↓
Assertion
   ↓
Peer Receipt
   ↓
Correlation
   ↓
Decision
   ↓
Authorization
   ↓
Enforcement
   ↓
Result
```

All steps should carry a shared correlation ID where possible.

This allows the panel to ask:

> “Why did Node B quarantine this workload?”

and the system to answer:

```text
Action A-71
↓
authorized by policy version 17
↓
based on assertions A12 + B33
↓
A12 originated at Node A
↓
B33 originated at Node B
↓
both validated at time T
↓
containment executed locally
```

---

# 23. Dashboard Architecture

The dashboard is a visualization and evaluation layer.

```text
                 Dashboard
                     │
        ┌────────────┼─────────────┐
        ▼            ▼             ▼
      Nodes         Events       Actions
        │            │             │
        ▼            ▼             ▼
    topology     evidence      enforcement
```

## 23.1 Required Views

### View A — Cluster/mesh topology

Show:

- nodes;
- connectivity;
- node status;
- architecture/platform;
- trust status.

### View B — Event stream

Show:

- event time;
- source node;
- type;
- target workload;
- severity/confidence.

### View C — Evidence graph

Show:

```text
Node A observed event
        ↓
Assertion A
        ↓
Node B corroborated
        ↓
Correlation C
        ↓
Action proposal
        ↓
Containment
```

### View D — Action history

Show:

- action;
- target;
- authorization state;
- execution state;
- reason/correlation ID.

### View E — Performance

Show:

- events per second;
- detection latency;
- evidence propagation latency;
- containment latency;
- CPU/memory overhead.

---

# 24. API Architecture

## 24.1 API Categories

### Local agent API

Used to query:

- health;
- local events;
- active assertions;
- active containment;
- metrics.

### Mesh API

Used for:

- peer session establishment;
- evidence exchange;
- state updates;
- action proposals.

### Administrative API

Used for:

- loading policies;
- enrolling/revoking nodes;
- starting experiments;
- resetting test state.

The administrative API must not bypass the authorization rules of the security engine.

---

# 25. Technology Stack

The following is the **recommended engineering baseline**, subject to implementation validation.

## 25.1 Programming Languages

### Rust — Primary

Use Rust for:

- security agent;
- event-processing pipeline;
- cryptographic integration;
- mesh protocol;
- policy engine;
- action engine;
- API server;
- core test harness.

Reasoning:

- memory safety;
- systems-level performance;
- strong asynchronous ecosystem;
- suitable for Linux tooling;
- strong fit for security-oriented systems programming.

### Rust-based eBPF tooling

Aya is the preferred initial direction because it allows the team to keep much of the development model within Rust.

The architecture should still retain enough abstraction that selected C/libbpf-based components can be introduced later if a kernel capability or performance requirement warrants it.

### TypeScript

Use for the evaluation dashboard.

Recommended:

```text
React
TypeScript
Vite
```

## 25.2 Kernel / Runtime

```text
Linux
Linux 6.x-class development kernel where available

eBPF
BTF / CO-RE
LSM hooks where necessary
```

The exact supported kernel matrix shall be documented during implementation rather than assuming every eBPF capability is identical across distributions.

## 25.3 Async Runtime

```text
Tokio
```

Use for:

- mesh connections;
- concurrent event processing;
- timers;
- APIs;
- background tasks.

## 25.4 API Framework

Recommended initial choice:

```text
Axum
```

Reason:

- native Rust ecosystem;
- async-compatible;
- simple HTTP/JSON/WebSocket integration;
- appropriate for project-scale service interfaces.

## 25.5 Data Serialization

Initial recommendation:

```text
JSON for human-facing APIs
binary serialization for performance-sensitive mesh messages if needed later
```

The first prototype should prefer debuggability over premature optimization.

## 25.6 Transport

Initial experiment:

```text
TLS 1.3 + gRPC / secure HTTP2 transport
```

Alternative for later comparison:

```text
QUIC
```

P2P framework such as libp2p remains optional.

## 25.7 Cryptography

Baseline direction:

```text
Ed25519 signatures
SHA-256 and/or BLAKE3 for hashing
TLS 1.3 for channel security
```

The project shall use established cryptographic libraries and shall not implement cryptographic primitives from scratch.

## 25.8 Containerization

```text
Docker / OCI-compatible containers
```

## 25.9 Kubernetes

Use Kubernetes only after the basic Linux-agent prototype is stable.

Possible development modes:

```text
kind
k3d
k3s
```

The final choice should depend on which gives the cleanest multi-node Linux environment for the team's hardware.

## 25.10 Storage

The Level-3 project does not require a heavy distributed database.

A pragmatic design is:

```text
Local append-only audit log
+
small local state store
+
optional SQLite / embedded DB if needed
```

A larger database should not be introduced merely to increase the stack.

---

# 26. Proposed Repository Architecture

```text
k-meshshield/
│
├── README.md
├── LICENSE
├── docs/
│   ├── architecture/
│   ├── protocol/
│   ├── threat-model/
│   ├── experiments/
│   └── deployment/
│
├── agent/
│   ├── src/
│   │   ├── main.rs
│   │   ├── config.rs
│   │   ├── events/
│   │   ├── correlation/
│   │   ├── assertions/
│   │   ├── identity/
│   │   ├── policy/
│   │   ├── action/
│   │   ├── audit/
│   │   └── api/
│   └── Cargo.toml
│
├── ebpf/
│   ├── src/
│   │   ├── process.rs
│   │   ├── file.rs
│   │   ├── network.rs
│   │   └── common.rs
│   └── Cargo.toml
│
├── mesh/
│   ├── src/
│   │   ├── transport.rs
│   │   ├── protocol.rs
│   │   ├── peers.rs
│   │   ├── verification.rs
│   │   └── replay.rs
│   └── Cargo.toml
│
├── state/
│   ├── src/
│   │   ├── evidence.rs
│   │   ├── trust.rs
│   │   ├── policy.rs
│   │   └── containment.rs
│   └── Cargo.toml
│
├── enforcement/
│   ├── src/
│   │   ├── process.rs
│   │   ├── network.rs
│   │   └── workload.rs
│   └── Cargo.toml
│
├── dashboard/
│   ├── src/
│   └── package.json
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── adversarial/
│   └── performance/
│
├── attack-scenarios/
│   ├── scenario-01-shell-exec/
│   ├── scenario-02-credential-access/
│   └── scenario-03-lateral-movement/
│
├── deployments/
│   ├── local-vm/
│   ├── docker/
│   ├── kubernetes/
│   └── raspberry-pi/
│
└── scripts/
    ├── setup/
    ├── attacks/
    ├── network-faults/
    └── benchmarking/
```

This structure may be simplified during implementation if a smaller codebase is more maintainable.

---

# 27. Core Module Responsibilities

## 27.1 `ebpf`

Responsible only for kernel-side collection and narrowly defined enforcement hooks.

## 27.2 `events`

Transforms kernel records into normalized internal event objects.

## 27.3 `correlation`

Applies deterministic local detection rules and builds higher-level security observations.

## 27.4 `assertions`

Creates, signs, validates, and expires security assertions.

## 27.5 `identity`

Manages node identity and key lifecycle.

## 27.6 `mesh`

Handles:

- peer sessions;
- transport;
- message framing;
- message validation;
- routing;
- replay protection.

## 27.7 `state`

Stores and derives security context.

It should not automatically mutate enforcement state simply because a message arrived.

## 27.8 `policy`

Determines whether an action is allowed given current context and policy version.

## 27.9 `action`

Converts an authorized decision into a concrete enforcement operation.

## 27.10 `audit`

Records security-significant transitions.

## 27.11 `api`

Provides local administration, status, and evaluation interfaces.

---

# 28. Security Assertion Lifecycle

This is the primary protocol lifecycle.

```mermaid
sequenceDiagram
    participant K as Linux Kernel/eBPF
    participant A as Agent
    participant C as Correlator
    participant S as Assertion Engine
    participant M as Mesh
    participant P as Peer
    participant D as Decision Engine
    participant X as Enforcement

    K->>A: Runtime event
    A->>C: Normalized event
    C->>S: Suspicious pattern
    S->>S: Build + sign assertion
    S->>A: Local assertion
    A->>X: Local action if authorized
    S->>M: Authenticated assertion
    M->>P: Peer message
    P->>P: Authenticate + validate
    P->>D: Accepted evidence
    D->>D: Correlate local + remote evidence
    D->>X: Authorized action
    X-->>D: Action result
    D-->>M: Result / state update
```

---

# 29. Example End-to-End Scenario

Consider a frontend container.

## Stage 1 — Initial behavior

```text
frontend
  → internal API
  → internal database proxy
```

## Stage 2 — Compromise

An attacker causes:

```text
frontend
   ↓
/bin/bash
```

The kernel observation layer emits a process-exec event.

## Stage 3 — Local correlation

The local agent observes:

```text
network-facing service
+
unexpected shell
```

The local confidence rises.

## Stage 4 — Credential access

The same process accesses a protected demonstration credential.

The correlation engine forms:

```text
potential_credential_theft_chain
```

## Stage 5 — Local action

If the local policy allows:

```text
quarantine local workload
```

## Stage 6 — Evidence propagation

The agent sends a signed assertion to peers.

## Stage 7 — Peer observations

Another node may already have observed:

```text
failed authentication attempts
```

A third node may observe:

```text
unexpected connection from the same identity
```

## Stage 8 — Distributed interpretation

The mesh correlates the observations.

## Stage 9 — Higher-impact action

Only if the relevant authorization requirements are satisfied does the system issue a broader action.

## Stage 10 — Audit

The dashboard presents:

```text
Kernel event
 ↓
Assertion A
 ↓
Peer evidence B
 ↓
Correlation C
 ↓
Decision D
 ↓
Action E
 ↓
Execution result
```

---

# 30. Failure and Partition Architecture

## 30.1 Node Failure

If a peer disappears:

```text
Node A ─── X ─── Node B
```

Node A should:

- continue local security;
- mark B unavailable;
- avoid treating silence as trust;
- queue or expire relevant information according to policy;
- recover peer state when connectivity returns.

## 30.2 Network Partition

Example:

```text
Partition 1          Partition 2
Node A ─ Node B      Node C ─ Node D
```

During partition:

- local actions continue;
- previously valid local policy continues according to expiry rules;
- new remote evidence cannot be assumed to exist;
- high-impact actions requiring unavailable authorization may be delayed;
- the system must avoid using stale peer information as fresh evidence.

## 30.3 Reconnection

When connectivity returns:

```text
reconnect
   ↓
re-authenticate
   ↓
exchange state summaries
   ↓
resolve duplicates/conflicts
   ↓
apply safe updates
   ↓
resume normal operation
```

The exact conflict-resolution mechanism is a later architecture decision.

---

# 31. CRDT Decision Gate

The original concept considered a CRDT-based security state.

This architecture intentionally does **not** require a CRDT before evidence shows one is needed.

A CRDT should be considered if the experiments show that:

- multiple nodes need concurrent updates;
- updates can be merged without centralized ordering;
- eventual convergence is an acceptable semantic;
- deterministic merge functions are possible;
- the data type can be expressed safely.

Possible candidates:

```text
Observed IOC set
Evidence receipt set
Temporary quarantine observations
Peer availability state
```

A CRDT should not be used for a state that requires strict global authorization unless the design proves that semantic is safe.

---

# 32. Consensus Decision Gate

Consensus may be useful when the system needs:

- one globally ordered security action;
- quorum authorization;
- protection against a malicious proposer;
- consistent policy epoch transitions.

However, the project must first establish experimentally that such a requirement exists.

Potential candidate mechanisms:

```text
Raft
threshold signatures
quorum authorization
BFT protocol
```

The chosen mechanism must be justified against:

- number of nodes;
- fault model;
- latency;
- implementation complexity;
- proof obligations;
- demonstration value.

---

# 33. Trust Model

Trust should not be binary in the architecture unless a particular mechanism requires binary authorization.

Useful trust dimensions may include:

```text
identity trust
message authenticity
observation confidence
peer reliability
action authority
```

These are distinct.

A node may be:

```text
identity-valid
but observation-unreliable.
```

Likewise:

```text
observation-valid
but action-not-authorized.
```

This distinction is central to K-MeshShield.

---

# 34. Compromised Node Model

The system must assume that an authorized node can become malicious.

A compromised node may attempt to:

- send false assertions;
- replay old assertions;
- flood the mesh;
- propose unauthorized actions;
- impersonate another node;
- send malformed messages;
- manipulate its own local observations;
- attempt to isolate another node;
- abuse the security system to cause denial of service.

The Level-3 system does not need to solve every Byzantine behavior.

It does need to make the trust boundary explicit and prevent the most direct unsafe behaviors.

---

# 35. Threat Boundary Around the Agent

```text
                 UNTRUSTED / POTENTIALLY COMPROMISED
                             │
                     Workload / Process
                             │
                             ▼
                    ┌─────────────────┐
                    │ Linux Kernel    │
                    │ / eBPF Boundary│
                    └────────┬────────┘
                             │
                   Trusted security path
                             │
                             ▼
                    ┌─────────────────┐
                    │ K-MeshShield    │
                    │ Security Agent  │
                    └───────┬─────────┘
                            │
                     authenticated mesh
                            │
             ┌──────────────┼──────────────┐
             ▼              ▼              ▼
          Peer A         Peer B         Peer C
```

The system must never assume that “inside the cluster” automatically means trustworthy.

---

# 36. Performance Architecture

The system has four different latency domains.

## P1 — Kernel observation latency

```text
behavior → eBPF event delivery
```

## P2 — Local detection latency

```text
event → assertion
```

## P3 — Evidence propagation latency

```text
assertion → peer receipt
```

## P4 — Containment latency

```text
detection / authorization → actual enforcement
```

The project must not report one blended “response latency” without identifying which component was measured.

---

# 37. Performance Measurement Model

For each experiment capture:

```text
event timestamp
assertion timestamp
peer-send timestamp
peer-receive timestamp
decision timestamp
enforcement-start timestamp
enforcement-complete timestamp
```

Then compute:

```text
Detection latency
= assertion_timestamp - event_timestamp

Propagation latency
= peer_receive - peer_send

Decision latency
= action_decision - first_relevant_evidence

Containment latency
= enforcement_complete - action_decision
```

This creates a defensible engineering measurement chain.

---

# 38. Resource-Use Model

At minimum measure:

```text
CPU usage
memory usage
eBPF event rate
userspace event rate
network bytes/sec
message count/sec
storage growth
```

Measurements should be recorded for:

1. idle system;
2. normal workload;
3. synthetic event storm;
4. attack scenario;
5. multi-node evidence exchange.

---

# 39. Security Test Architecture

The project must contain a separate attack/test harness.

```text
                Test Harness
                     │
        ┌────────────┼────────────┐
        ▼            ▼            ▼
     Process       File         Network
     attacks      attacks       attacks
        │            │            │
        └────────────┼────────────┘
                     ▼
              K-MeshShield
                     │
             detection/result
                     │
                     ▼
                 Evaluator
```

The attack scenarios must be isolated to the project test environment.

---

# 40. Minimum Demonstration Scenarios

## Scenario A — Local Detection

```text
Unexpected shell execution
        ↓
eBPF event
        ↓
K-MeshShield alert
```

## Scenario B — Local Containment

```text
Suspicious process
        ↓
Policy match
        ↓
Real process termination or restriction
```

## Scenario C — Evidence Propagation

```text
Node A detects
        ↓
Signed assertion
        ↓
Node B receives
        ↓
Node B verifies
```

## Scenario D — Distributed Correlation

```text
Node A observes event 1
Node B observes event 2
        ↓
Shared security context
        ↓
Correlation
```

## Scenario E — Partition

```text
Mesh connected
   ↓
partition introduced
   ↓
local security continues
   ↓
partition healed
   ↓
state recovery
```

---

# 41. Interface Contracts

## IF-001 — Kernel → Agent

**Input:** normalized kernel event record.  
**Guarantee:** event is syntactically valid and associated with a supported source.  
**Failure:** invalid event discarded and counted.

## IF-002 — Agent → Mesh

**Input:** authenticated security assertion.  
**Guarantee:** message is signed before transmission.  
**Failure:** assertion is not transmitted as trusted state.

## IF-003 — Mesh → State Manager

**Input:** verified message.  
**Guarantee:** only authenticated, fresh, semantically valid evidence enters state evaluation.

## IF-004 — State Manager → Action Engine

**Input:** explicit action decision with scope and authorization.  
**Guarantee:** action engine never receives raw remote text as executable instruction.

## IF-005 — Agent → Dashboard

**Input:** sanitized status/metrics/audit information.  
**Guarantee:** dashboard failures do not stop core security operation.

## IF-006 — Test Harness → Agent

**Input:** controlled experiment commands.  
**Guarantee:** test mode is explicit and cannot silently alter production-like policy outside the experiment environment.

---

# 42. State Machines

## 42.1 Node Lifecycle

```text
PROVISIONED
    ↓
ENROLLING
    ↓
AUTHENTICATED
    ↓
ACTIVE
    ├────► DEGRADED
    │          ↓
    │       RECOVERING
    │          ↓
    └──────── ACTIVE
    ↓
REVOKED
```

## 42.2 Assertion Lifecycle

```text
OBSERVED
   ↓
CORRELATED
   ↓
CREATED
   ↓
SIGNED
   ↓
DISSEMINATED
   ↓
RECEIVED
   ↓
VERIFIED
   ↓
ACCEPTED
   ├──► EXPIRED
   ├──► REJECTED
   └──► CORRELATED WITH PEERS
```

## 42.3 Action Lifecycle

```text
PROPOSED
   ↓
VALIDATED
   ↓
AUTHORIZED
   ↓
DISPATCHED
   ↓
EXECUTING
   ├──► SUCCEEDED
   ├──► FAILED
   └──► CANCELLED / EXPIRED
```

---

# 43. Error Handling Architecture

The following errors must be explicit:

```text
invalid message
unknown peer
signature failure
expired assertion
duplicate assertion
schema mismatch
policy mismatch
unauthorized action
unavailable enforcement target
peer timeout
state conflict
storage failure
kernel instrumentation failure
```

Each error should produce:

- internal reason code;
- audit entry where security-relevant;
- safe fallback behavior;
- operator-visible status where appropriate.

---

# 44. Fail-Safe / Fail-Open Policy

There is no single global rule that every action must fail closed.

Instead:

### Local containment

Prefer fail-safe behavior where it is safe and bounded.

### Distributed advisory information

Loss of peer connectivity should not prevent local protection.

### High-impact distributed action

Lack of required authorization should generally prevent the action rather than silently assume approval.

This creates a policy matrix such as:

| Action | Communication unavailable | Expected behavior |
|---|---|---|
| Local process containment | Yes | Continue locally |
| Local monitoring escalation | Yes | Continue locally |
| Peer advisory propagation | Yes | Queue/expire/retry |
| Global identity revocation | Yes | Do not assume authorization |
| Remote-node quarantine | Yes | Require valid authorization or defer |

The exact behavior is governed by the action's policy class.

---

# 45. Technology Decision Gates

The architecture intentionally contains several decision points.

## TDG-001 — Aya vs libbpf

Start with Aya.

Switch or supplement only when:

- a required kernel capability is significantly easier with libbpf;
- verification shows a performance or compatibility issue;
- the learning cost is justified.

## TDG-002 — gRPC/TLS vs QUIC

Start with the simpler secure transport.

Benchmark both only after the base message protocol works.

## TDG-003 — Embedded store vs SQLite

Start with a simple append-only file/state representation if sufficient.

Introduce SQLite when queryability or persistence requires it.

## TDG-004 — CRDT

Introduce only if concurrent state merge semantics are clearly required.

## TDG-005 — Consensus / quorum

Introduce only for an action class that cannot be made safe using simpler authorization.

## TDG-006 — Kubernetes

Do not move the project into Kubernetes complexity until the single Linux node and multi-node agent work.

---

# 46. Recommended Build Order

The implementation should follow dependency order rather than feature glamour.

```text
1. Linux fundamentals lab
       ↓
2. Minimal eBPF observer
       ↓
3. Rust userspace event agent
       ↓
4. Local correlation
       ↓
5. Local containment
       ↓
6. Node identity
       ↓
7. Secure peer communication
       ↓
8. Signed assertions
       ↓
9. Multi-node evidence exchange
       ↓
10. Distributed state
       ↓
11. Distributed action proposal
       ↓
12. Higher-impact authorization
       ↓
13. Fault injection
       ↓
14. Dashboard
       ↓
15. Benchmarking
       ↓
16. Kubernetes packaging
```

The dashboard deliberately appears late in the dependency chain. A dashboard should visualize a real system, not substitute for one.

---

# 47. Level Mapping to Architecture

| Component | L0 | L1 | L2 | L3 | L4 | L5 |
|---|---:|---:|---:|---:|---:|---:|
| Architecture | Yes | Yes | Yes | Yes | Yes | Yes |
| eBPF observation | Mock/Prototype | Real | Real | Real | Real | Real |
| Local correlation | Prototype | Real | Real | Real | Stronger | Research |
| Local containment | No | Real | Real | Real | Real | Real |
| Node identity | Design | Basic | Real | Real | Strong | Strong |
| Signed evidence | Design | Optional | Required | Required | Strong | Strong |
| Mesh transport | Mock | No | Real | Real | Real | Real |
| Distributed state | Design | No | Basic | Required | Strong | Research |
| Distributed actions | Design | No | Advisory | Controlled | Strong | Advanced |
| Partition testing | Design | Basic | Basic | Required | Extensive | Research |
| Dashboard | Mock | Basic | Basic | Required | Strong | Strong |
| Kubernetes | Design | Optional | Optional | Recommended | Strong | Strong |
| Byzantine defenses | No | No | Basic boundary | Limited | Stronger | Research |
| Formal verification | Design | No | No | Optional | Candidate | Research |

---

# 48. Level-3 Reference Architecture

The Level-3 panel system should be the first architecture to consider “complete” for the college project.

```text
                          ┌────────────────────────────┐
                          │      React Dashboard       │
                          └─────────────┬──────────────┘
                                        │
                                  HTTP/WebSocket
                                        │
                        ┌───────────────▼──────────────┐
                        │     Rust Control/API Layer   │
                        └───────────────┬──────────────┘
                                        │
          ┌─────────────────────────────┴────────────────────────────┐
          │                                                          │
          ▼                                                          ▼
┌────────────────────────┐                                  ┌───────────────────────┐
│      Linux Node A      │◄──────── authenticated ─────────►│      Linux Node B     │
│                        │                                  │                       │
│ eBPF                   │                                  │ eBPF                  │
│ Event Processor        │                                  │ Event Processor       │
│ Correlator             │                                  │ Correlator            │
│ Assertion Engine       │                                  │ Assertion Engine      │
│ Identity/Crypto        │                                  │ Identity/Crypto       │
│ Policy                 │                                  │ Policy                │
│ Action Engine          │                                  │ Action Engine         │
└──────────┬─────────────┘                                  └──────────┬────────────┘
           │                                                          │
           │                                                          │
           └───────────────────────┬──────────────────────────────────┘
                                   │
                                   ▼
                         ┌────────────────────┐
                         │ Optional Node C    │
                         │ Linux / Pi 5       │
                         └────────────────────┘
```

The panel should be able to cause a real attack on Node A and observe a real security reaction without relying on a cloud service.

---

# 49. Level-4 Expansion Architecture

Level 4 adds:

```text
more nodes
heterogeneous architectures
network partitions
fault injection
peer trust degradation
state recovery
stronger authorization
performance measurement
Kubernetes deployment
```

Potential topology:

```text
                 ┌───────────────┐
                 │ Control Host  │
                 │ MacBook       │
                 └───────┬───────┘
                         │
              ┌──────────┼──────────┐
              ▼          ▼          ▼
           Node A      Node B      Node C
           Linux VM    Linux VM    Pi 5
              │          │          │
              └──────┬───┴──────┬───┘
                     │           │
                     ▼           ▼
                 Node D       Node E
                 x86 Linux    optional
```

This environment allows the project to study failures that do not exist in a single-machine demo.

---

# 50. Security Boundary Map

```text
                    SECURITY BOUNDARIES

     Workload boundary
            │
            ▼
   ┌──────────────────────┐
   │ Linux Kernel / eBPF  │
   └──────────┬───────────┘
              │
       kernel/user boundary
              │
              ▼
   ┌──────────────────────┐
   │ K-MeshShield Agent   │
   └──────────┬───────────┘
              │
       node/network boundary
              │
              ▼
   ┌──────────────────────┐
   │ Authenticated Mesh   │
   └──────────┬───────────┘
              │
       peer trust boundary
              │
              ▼
   ┌──────────────────────┐
   │ Peer Security Agent  │
   └──────────────────────┘
```

Every boundary must define:

- identity assumptions;
- authentication;
- integrity;
- allowed inputs;
- failure behavior;
- audit requirement.

---

# 51. Data Flow Example

A single malicious action should create a traceable data flow:

```text
/bin/bash launched
      │
      ▼
[Kernel event]
      │
      ▼
[BPF event record]
      │
      ▼
[Normalized Event]
      │
      ▼
[Correlation Rule R1]
      │
      ▼
[Security Assertion A123]
      │
      ├──────────────► Local Policy Engine
      │                         │
      │                         ▼
      │                  Local containment
      │
      ▼
[Signature]
      │
      ▼
[Mesh transport]
      │
      ▼
[Peer verifies]
      │
      ▼
[Peer security state]
      │
      ▼
[Cross-node correlation]
      │
      ▼
[Potential higher-impact action]
```

This chain is the core story of the project.

---

# 52. What the System Must Never Do

The architecture prohibits the following patterns unless a later research document explicitly justifies them:

### N-001 — Blind remote command execution

A peer cannot send arbitrary shell commands and ask another peer to execute them.

### N-002 — Trust from transport alone

A successful TCP/TLS session does not automatically mean that every message is authorized.

### N-003 — Raw event broadcast by default

The system should not broadcast every low-level kernel event to every peer.

### N-004 — Dashboard-driven security

The dashboard cannot be the only place where policy decisions occur.

### N-005 — Kernel-side distributed consensus

Consensus logic must not be placed into eBPF unless a future design proves an overwhelming reason.

### N-006 — Automatic escalation from evidence to action

An assertion is not inherently an authorization.

### N-007 — Silent failure

Security-relevant failures should be observable and auditable.

---

# 53. Operational Configuration Model

A node should have configuration approximately grouped as:

```yaml
node:
  id: node-a
  environment: linux

identity:
  key_id: node-a-key
  trust_store: ./config/trusted-peers/

observation:
  process_exec: true
  sensitive_files: true
  network_connect: true

correlation:
  enabled: true
  rule_set: v1

mesh:
  enabled: true
  peers:
    - node-b
    - node-c

policy:
  version: 1
  local_actions: true
  distributed_actions: true

containment:
  process_kill: true
  network_block: true

logging:
  audit: true
  level: info
```

This is conceptual. Exact configuration format will be finalized during implementation.

---

# 54. Deployment Modes

## Mode A — Single Linux Host

Used for Level 1.

```text
Linux
 ├── workload
 └── K-MeshShield agent
```

## Mode B — Multi-VM Linux Mesh

Used for early Level 2/3.

```text
Mac
 ├── VM A
 ├── VM B
 └── VM C
```

## Mode C — Physical + Virtual Hybrid

Used for Level 4.

```text
Mac
 ├── VM A
 └── VM B
       │
       ▼
   Raspberry Pi
```

## Mode D — Kubernetes

Used after node agent stability.

```text
Kubernetes cluster
 ├── Node A → agent
 ├── Node B → agent
 └── Node C → agent
```

---

# 55. Kubernetes Integration Architecture

Kubernetes should be an integration layer around the core node agent rather than the core security mechanism itself.

Potential deployment:

```text
DaemonSet
   │
   ├── Node A → K-MeshShield Agent
   ├── Node B → K-MeshShield Agent
   └── Node C → K-MeshShield Agent
```

The agent can obtain selected workload context such as:

- pod identity;
- namespace;
- container ID;
- service metadata;
- labels.

But the architecture should remain useful on a Linux host without Kubernetes.

This makes the project a **Linux runtime security architecture with Kubernetes integration**, rather than merely a Kubernetes plugin.

---

# 56. Security State Synchronization Strategy

At Level 2, a simple model is sufficient:

```text
Node A
  │
  ├── Assertion A1
  ├── Assertion A2
  └── Assertion A3
         │
         ▼
      Mesh peers
```

Each peer stores a set of validated assertions.

At Level 3, add:

```text
correlation identifiers
expiry
state transitions
action outcomes
```

At Level 4, evaluate:

```text
convergent replicated state
conflict resolution
partition recovery
```

At Level 5, consider formal distributed-state specifications.

---

# 57. Evidence Integrity Model

For each assertion:

```text
payload
   │
   ├── canonical serialization
   │
   ▼
cryptographic hash
   │
   ├── signer identity
   ▼
signature
```

Verification:

```text
received payload
      ↓
canonicalize
      ↓
verify signature
      ↓
verify identity
      ↓
verify freshness
      ↓
accept / reject
```

This provides integrity and origin authentication.

It does **not** prove that the originating node was truthful. That is a separate trust/research problem.

---

# 58. Truth vs Authenticity

This distinction must be explicit throughout the system.

```text
Authentication answers:
“Did authorized Node A sign this?”

Truthfulness asks:
“Was Node A's claim actually correct?”
```

K-MeshShield's initial cryptographic layer can establish the first.

The distributed correlation and later trust mechanisms investigate how the second can be approximated or strengthened.

This is one of the project's most important conceptual boundaries.

---

# 59. Evidence Quality Model

A later trust engine may score evidence using dimensions such as:

```text
origin validity
freshness
specificity
independent corroboration
historical reliability
scope
confidence
```

For Level 3, keep the model deterministic.

Example:

```text
Evidence A
origin valid = 1.0
freshness = 1.0
specificity = 0.8
peer corroboration = 0.0

Current confidence = 0.72
```

After independent corroboration:

```text
A + B + C
       ↓
correlation confidence = 0.94
```

The precise formula is an implementation decision and should be benchmarked rather than invented as a “magic AI score.”

---

# 60. Experimental Research Hooks

The architecture intentionally leaves controlled places for future research.

## RH-001 — Evidence fusion

Compare:

```text
single-node evidence
vs
multi-node corroborated evidence
```

## RH-002 — Partition behavior

Compare:

```text
centralized security response
vs
mesh local-autonomous response
```

## RH-003 — False evidence

Measure how quickly a compromised node can influence the system.

## RH-004 — State convergence

Evaluate eventual convergence under simultaneous updates.

## RH-005 — Authorization mechanisms

Compare:

```text
single authorized coordinator
threshold authorization
quorum voting
BFT-style decision protocol
```

## RH-006 — Resource overhead

Determine whether distributed security exchange creates acceptable overhead.

---

# 61. Recommended Initial Security Policies

Keep the first policy set small.

### P-001

Reject unknown peers.

### P-002

Reject unsigned/invalid assertions.

### P-003

Reject stale assertions.

### P-004

Ignore duplicate assertions.

### P-005

Allow local quarantine for explicitly defined high-confidence local patterns.

### P-006

Do not permit a remote peer to execute arbitrary commands.

### P-007

Require stronger authorization for cross-node containment.

### P-008

Preserve an audit record for every enforced action.

---

# 62. Minimum Working Architecture for Level 3

The Level-3 system should contain, at minimum:

```text
3 Linux nodes

Each node:
├── eBPF process observation
├── at least one additional security observation path
├── Rust agent
├── local correlation
├── local enforcement
├── node identity
├── signed security assertions
├── authenticated peer communication
├── evidence validation
└── audit log

Mesh:
├── peer discovery/bootstrap
├── assertion exchange
├── basic distributed state
├── action proposal
└── controlled cross-node response

Dashboard:
├── topology
├── event stream
├── evidence chain
├── action result
└── metrics
```

---

# 63. Level-3 Panel Demonstration Architecture

The demo should have a known, repeatable scenario.

```text
                        PANEL VIEW

                  ┌─────────────────┐
                  │   Dashboard     │
                  └────────┬────────┘
                           │
           ┌───────────────┼─────────────────┐
           ▼               ▼                 ▼
        Node A           Node B            Node C
       attacked         observes           observes
           │               │                 │
           ▼               ▼                 ▼
         eBPF           eBPF              eBPF
           │               │                 │
           └───────────────┼─────────────────┘
                           ▼
                    Distributed evidence
                           │
                           ▼
                     Correlation
                           │
                           ▼
                  Authorized response
                           │
                           ▼
                    REAL enforcement
```

The panel should be able to see the difference between:

```text
observed event
assertion
peer corroboration
decision
action
result
```

---

# 64. What Counts as a Real System

K-MeshShield qualifies as a real implementation only when:

1. a real Linux kernel emits the observed security event;
2. the event is captured by the actual instrumented system;
3. the security assertion is generated by the actual agent;
4. the assertion is transmitted over a real network path;
5. another actual node verifies it;
6. the decision engine consumes the verified information;
7. the enforcement mechanism changes actual host/workload state;
8. the dashboard reports the resulting state rather than fabricating it.

A video or animation may illustrate a capability, but cannot replace these tests.

---

# 65. Development Environments

## Development Environment A — Mac

Use for:

- Rust toolchain;
- frontend development;
- documentation;
- Git;
- test orchestration;
- Linux VM management.

## Development Environment B — Linux VM

Use for:

- eBPF development;
- kernel experiments;
- agent execution;
- attack scenarios.

## Development Environment C — Raspberry Pi

Use for:

- ARM64 validation;
- physical node testing;
- resource-constrained experiments.

---

# 66. Build Dependencies / Learning Dependencies

The implementation assumes the team develops practical competency in:

```text
Linux internals
processes and system calls
networking
Docker
Kubernetes basics
Rust
async programming
eBPF
cryptographic signatures
distributed systems fundamentals
Git/testing
```

The project should be developed while learning these technologies rather than waiting for complete mastery before starting.

---

# 67. Architectural Risks

## AR-001 — eBPF learning curve

Mitigation:

Start with one tracepoint and one event type.

## AR-002 — Kernel compatibility

Mitigation:

Freeze supported Linux distributions/kernels for the project testbed and document capability checks.

## AR-003 — Distributed protocol complexity

Mitigation:

Start with authenticated point-to-point evidence exchange.

## AR-004 — Overengineering

Mitigation:

Use decision gates for CRDT/BFT/advanced P2P.

## AR-005 — Dashboard before backend

Mitigation:

Dashboard only after the real security path works.

## AR-006 — False sense of research novelty

Mitigation:

Perform dedicated literature and prior-art research before making publication claims.

## AR-007 — Unsafe demo attacks

Mitigation:

Use isolated lab workloads and documented, non-destructive scenarios.

## AR-008 — Project scope explosion

Mitigation:

Level-based completion and enhancement gates.

---

# 68. Architecture Quality Attributes

The system should be evaluated against:

| Attribute | Priority | Reason |
|---|---:|---|
| Security correctness | Critical | The project is security-focused |
| Real enforcement | Critical | Required to avoid fake demonstration |
| Auditability | Critical | Needed for research and panel validation |
| Modularity | High | Supports staged development |
| Portability | High | Mac + Linux VM + Pi strategy |
| Performance | High | Kernel/security system must remain lightweight |
| Resilience | High | Core distributed-systems value |
| Explainability | High | Student project must be defensible |
| Scalability | Medium | Important for Level 4/5 |
| UI sophistication | Medium | Useful but not core |
| Kubernetes integration | Medium | Important after core Linux stack |
| Formal verification | Optional | Research extension |

---

# 69. Decision Records Required Before Implementation Lock

The team must explicitly record decisions for:

1. exact Linux distribution(s);
2. kernel version range;
3. eBPF framework;
4. event hooks;
5. enforcement mechanism;
6. transport protocol;
7. message serialization;
8. identity enrollment method;
9. signature implementation;
10. local state storage;
11. assertion expiry strategy;
12. action authorization model;
13. partition behavior;
14. Kubernetes integration method;
15. dashboard API;
16. test harness architecture.

Each decision record should contain:

```text
Decision
Options considered
Reason
Evidence
Trade-offs
Revisit condition
```

---

# 70. Recommended Initial Decisions

For the first engineering cycle, the baseline should be:

| Area | Initial Direction |
|---|---|
| Core language | Rust |
| Dashboard | React + TypeScript |
| Linux runtime | Linux 6.x-class environment |
| eBPF | Aya-first |
| Async | Tokio |
| API | Axum |
| Transport | TLS 1.3 + gRPC/HTTP2 initially |
| Signatures | Ed25519 |
| Hashing | SHA-256 and/or BLAKE3 |
| Local storage | append-only file / embedded store |
| Containers | Docker/OCI |
| Kubernetes | kind/k3d/k3s after core agent |
| Distributed state | simple validated replicated state initially |
| CRDT | deferred decision |
| Consensus | deferred decision |
| P2P framework | deferred decision |
| ML | deferred unless justified |

These are **implementation baselines**, not immutable requirements.

---

# 71. Architecture-to-Requirement Traceability

The primary DOC-03 requirements map to architecture as follows:

| Requirement Area | Primary Component |
|---|---|
| Runtime observation | eBPF layer |
| Event metadata | Event normalizer |
| Local correlation | Correlation engine |
| Security assertion | Assertion engine |
| Node identity | Identity module |
| Peer authentication | Mesh transport + identity |
| Replay protection | Mesh verification |
| Evidence exchange | Mesh protocol |
| Distributed state | State manager |
| Local policy | Policy engine |
| Remote action control | Action authorization |
| Enforcement | Enforcement adapter |
| Auditability | Audit store |
| Dashboard | API + UI |
| Partition handling | Mesh/state/decision engine |
| Attack testing | Experiment harness |
| Performance measurement | Telemetry/benchmark harness |

---

# 72. Architecture Exit Criteria

The architecture phase is complete when:

- all Level-3 requirements have a corresponding component;
- every component has one primary responsibility;
- trust boundaries are explicit;
- security assertion lifecycle is defined;
- action lifecycle is defined;
- node lifecycle is defined;
- failure handling is specified at a level sufficient for implementation;
- the kernel/userspace boundary is fixed;
- technology choices are documented;
- undecided mechanisms are listed as decision gates;
- no core requirement depends on an undefined component.

---

# 73. What Comes After DOC-05

DOC-05 defines **what the system is made of and how those components interact**.

It intentionally does not yet freeze every wire-level field or every attack experiment.

The next documents should move from architecture into those details:

```text
DOC-06
Threat Model, Security Model & Attack Catalogue

        ↓

DOC-07
Implementation Stack, Development Environment & Testbed

        ↓

DOC-08
Validation, Benchmarking, Research & Enhancement Plan
```

After those are accepted, the project can create more implementation-specific documents:

```text
Protocol Specification
Data / Evidence Schema
API Specification
Test & Attack Specification
Deployment Manual
Experiment Plan
Evaluation Rubric
Final Demonstration Specification
```

---

# 74. Final Architecture Position

K-MeshShield should be understood as:

> **A Linux runtime-security architecture in which local kernel-level observation and enforcement are combined with cryptographically authenticated distributed security evidence, enabling nodes to retain autonomous local protection while collaboratively building security context and authorizing selected broader containment actions.**

The key architectural innovation being explored is therefore not a new kernel sensor by itself.

It is the **security meaning assigned to observations after they cross node boundaries**:

```text
                    LOCAL SECURITY

        What happened?
              ↓
        Can I contain it?
              ↓
        I can act locally.

                    +

              DISTRIBUTED SECURITY

        Who observed it?
              ↓
        Can I authenticate the claim?
              ↓
        What other evidence exists?
              ↓
        What action is actually authorized?
              ↓
        Can broader containment be justified?
```

That separation is the foundation on which the later research questions can be tested.

---

# Appendix A — Initial Glossary

| Term | Meaning in K-MeshShield |
|---|---|
| Agent | Local userspace K-MeshShield security process |
| Assertion | Authenticated representation of an observed/security-relevant claim |
| Evidence | Observation or supporting data associated with a claim |
| Mesh | Authorized collection of K-MeshShield nodes |
| Peer | Another authenticated K-MeshShield node |
| Local action | Security action limited to the current node |
| Distributed action | Security action whose effect or authorization spans nodes |
| Containment | Action intended to limit malicious or risky behavior |
| Trust | Confidence/authorization relationship, not merely network connectivity |
| Correlation | Combining observations into a higher-level security interpretation |
| State | Persisted or derived security context |
| Partition | Network condition where subsets of nodes cannot communicate normally |
| Enforcement | Actual host/workload security change |

---

# Appendix B — Architecture Summary for Coordinator

```text
PROJECT:
K-MeshShield

CORE PLATFORM:
Linux + eBPF + Rust

CORE SECURITY LOOP:
Observe → Correlate → Contain → Authenticate → Share → Verify →
Correlate → Authorize → Contain → Audit

PRIMARY REAL TEST ENVIRONMENT:
Linux VMs + optional Raspberry Pi 5

MAC ROLE:
Development / orchestration / visualization / Linux VM host

LEVEL-3 TARGET:
Real multi-node security demonstration

LEVEL-4 TARGET:
Real experimental security system with failure and adversarial testing

PRIMARY RESEARCH QUESTION:
How can distributed runtime-security evidence be authenticated,
correlated, and converted into bounded distributed containment
while preserving local autonomous security and resisting selected
failure/adversarial conditions?

DEFERRED QUESTIONS:
CRDT necessity
Consensus necessity
Byzantine tolerance depth
Cross-cluster federation
Formal verification
Advanced trust scoring
```

---

**Document Status:** Architecture Baseline for Detailed Threat-Model and Implementation Planning  
**Next Document:** DOC-06 — Threat Model, Security Model & Attack Catalogue
