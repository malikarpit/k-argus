# K-MeshShield
## DOC-03 — System Requirements & Scope Specification

**Project:** K-MeshShield — Distributed Runtime Security and Autonomous Containment Mesh  
**Document ID:** K-MeshShield-DOC-03  
**Document Type:** System Requirements & Scope Specification  
**Parent Document:** DOC-01 — Master Project Specification  
**Preceding Document:** DOC-02 — Problem, Necessity & Research Justification  
**Status:** Baseline for coordinator review  
**Version:** 1.0  
**Prepared:** 23 August 2026  
**Scope Horizon:** Level 0 through Level 4, with Level 5 research extensions defined but non-mandatory

---

## 0. Purpose of This Document

This document converts the K-MeshShield project idea into a **precise, testable system boundary**.

It is intentionally more rigorous than a conventional college-project feature list. The objective is to ensure that:

1. the coordinator can determine exactly what is being proposed;
2. the implementation team knows what must be built and what is explicitly outside scope;
3. each project level has measurable completion criteria;
4. the Level 3 evaluation-panel deliverable is protected from scope creep;
5. the Level 4 real-world experimental target is distinguishable from the Level 3 demonstration;
6. future research extensions can be added without changing the definition of the core system;
7. technical claims can be tested rather than asserted.

This document does **not** freeze every implementation technology. Architecture and mechanism choices such as the exact distributed-state algorithm, transport, policy engine, and consensus mechanism are finalized in the later architecture and threat-model documents after the requirements in this document are accepted.

---

# 1. Relationship to the Project Document Suite

K-MeshShield is being developed as a **document-controlled engineering and research project** rather than a single uncontrolled report.

| Document | Primary Question |
|---|---|
| DOC-01 | What is K-MeshShield and what is the overall project plan? |
| DOC-02 | Why is the problem important, what already exists, and what research gap are we investigating? |
| **DOC-03** | **Exactly what must the system do, what are the boundaries, and what constitutes completion?** |
| DOC-04 | How will the project evolve across Levels 0–5 and what does each level deliver? |
| DOC-05 | What is the detailed technical architecture and how do components interact? |
| DOC-06 | What attackers, failures, trust assumptions, and security guarantees are we designing against? |
| DOC-07 | What languages, frameworks, machines, environments, and deployment mechanisms will be used? |
| DOC-08 | How will we test, benchmark, validate, publish, and extend the system? |

### Authority rule

When requirements conflict with later implementation documents, the following precedence applies unless a formal change is approved:

1. Approved project scope and safety constraints
2. DOC-03 system requirements
3. DOC-06 security/threat constraints
4. DOC-05 architecture
5. DOC-07 implementation choices
6. individual implementation details

A technology choice may change without changing the project requirement. For example, the requirement may be **"authenticated node-to-node evidence exchange"** while the implementation may initially use gRPC and later move to QUIC/libp2p. The security and functional requirement remains stable.

---

# 2. System Definition

## 2.1 One-Sentence Definition

> **K-MeshShield is a Linux-based distributed runtime-security system in which individual nodes observe and enforce local security policy while exchanging authenticated security evidence so that higher-impact containment decisions can be made from distributed evidence under explicitly defined trust and failure conditions.**

## 2.2 Core Principle

The defining design principle is:

> **Local evidence may justify local protection; wider-impact security actions require stronger evidence and stronger authorization than a single node should possess on its own.**

This principle prevents the system from becoming either:

- a purely local endpoint/runtime sensor, or
- a fully centralized controller that depends on one decision point for every security response.

## 2.3 Core System Loop

```text
REAL RUNTIME EVENT
        ↓
KERNEL / eBPF OBSERVATION
        ↓
LOCAL EVENT PROCESSING
        ↓
SECURITY ASSERTION
        ↓
LOCAL POLICY DECISION
        ├───────────────→ LOCAL CONTAINMENT
        │
        └───────────────→ AUTHENTICATED DISTRIBUTED EVIDENCE
                                      ↓
                               PEER VERIFICATION
                                      ↓
                               EVIDENCE CORRELATION
                                      ↓
                         HIGHER-IMPACT ACTION DECISION
                                      ↓
                              DISTRIBUTED ACTION
                                      ↓
                               LOCAL ENFORCEMENT
                                      ↓
                                  AUDIT / METRICS
```

## 2.4 What Makes the System Different from a Simple eBPF Demonstrator

K-MeshShield must contain all of the following conceptual layers before it qualifies as the intended system:

1. **Real Linux runtime observation**
2. **Local security interpretation**
3. **Authenticated node identity**
4. **Authenticated security evidence exchange**
5. **Distributed security-state handling**
6. **A defined policy boundary between local and distributed actions**
7. **Real enforcement**
8. **Failure and adversarial testing**
9. **Measurement of the complete pipeline**

An eBPF program that prints alerts to a terminal is therefore a valid learning prototype, but **not K-MeshShield by itself**.

---

# 3. Project Goals

## 3.1 Primary Goals

### G-001 — Real Runtime Observation

Build a real Linux runtime-security component capable of observing a defined set of security-relevant process, file, privilege, and network behaviors.

### G-002 — Real Local Enforcement

Demonstrate that selected policy violations can trigger actual local containment actions in a controlled Linux environment.

### G-003 — Structured Security Evidence

Convert low-level runtime observations into a bounded, structured representation that can be authenticated, transmitted, stored, correlated, and independently evaluated.

### G-004 — Trusted Node-to-Node Exchange

Enable K-MeshShield nodes to authenticate one another and exchange security assertions with integrity and anti-replay protections.

### G-005 — Distributed Security Context

Allow a node to incorporate security observations originating on other nodes without treating every peer claim as automatically authoritative.

### G-006 — Local-vs-Global Action Separation

Define which responses are safe to execute locally and which require broader authorization or corroborating evidence.

### G-007 — Resilience Testing

Evaluate the effect of network partitions, delay, node failure, malformed messages, stale state, replay attempts, and malicious evidence on the system.

### G-008 — Reproducible Evaluation

Produce scripted environments, attack scenarios, logs, metrics, configurations, and reproducible procedures sufficient for independent project evaluation.

### G-009 — Research Measurement

Measure whether distributed evidence actually provides a meaningful benefit compared with a local-only or centralized baseline.

### G-010 — Controlled Extensibility

Provide clean interfaces so that advanced mechanisms such as CRDTs, quorum authorization, Byzantine evidence filtering, formal verification, or cross-cluster federation can be added without rewriting the complete foundation.

---

# 4. Explicit Non-Goals

The following are **not** required for Level 3 and must not be allowed to consume the core schedule unless explicitly approved.

## NG-001 — Full Enterprise EDR Replacement

K-MeshShield is not required to replace commercial EDR/XDR platforms.

## NG-002 — Full SIEM

K-MeshShield is not required to become a general-purpose log management and Security Information and Event Management platform.

## NG-003 — Complete CNAPP

The project does not attempt to implement every aspect of cloud-native application protection.

## NG-004 — Full Kubernetes Security Suite

Kubernetes support is an integration target, not the definition of the project.

## NG-005 — Blockchain by Default

A blockchain, ledger, or token economy is not a requirement. A distributed mechanism is selected only if it addresses a defined consistency, trust, audit, or coordination requirement.

## NG-006 — Mandatory Raft/CRDT/BFT Combination

The project shall not include Raft, CRDTs, PBFT, HotStuff, BFT, or other distributed mechanisms solely because the original idea mentioned them. Their inclusion requires a documented reason and measurable benefit.

## NG-007 — Artificial AI Novelty

Machine learning is not required for the core detection or correlation pipeline. AI/ML may be an optional enhancement if a strong dataset and evaluation method exist.

## NG-008 — Unsupported Security Claims

The project must not claim to prevent all attacks, detect all malware, guarantee availability under all failures, or provide enterprise-grade security assurance without evidence.

## NG-009 — Fake Enforcement

The dashboard must never present a UI animation as proof that a process was actually blocked, a workload was actually quarantined, or a policy was actually enforced.

---

# 5. Scope Boundary

## 5.1 In-Scope Core

The core system includes:

- Linux runtime observation;
- selected eBPF and/or Linux security-hook instrumentation;
- userspace event processing;
- structured security assertions;
- node identity;
- cryptographic message authentication;
- peer authorization;
- evidence exchange;
- local security state;
- distributed evidence/state handling;
- action authorization;
- local enforcement;
- auditability;
- fault and attack testing;
- measurement.

## 5.2 Conditionally In-Scope

The following are included only after the core requirements are stable:

- Kubernetes DaemonSet deployment;
- Kubernetes workload identity mapping;
- distributed state using a CRDT;
- quorum-based high-impact response;
- partition-aware degraded modes;
- adaptive trust scores;
- multi-cluster federation;
- formal verification;
- large-scale fault injection.

## 5.3 Out-of-Scope for Core Delivery

- global commercial threat intelligence;
- endpoint fleet management;
- production-grade SaaS control plane;
- autonomous malware reverse engineering;
- complete vulnerability scanner;
- complete SIEM replacement;
- high-speed ISP-scale DDoS defense;
- hardware TEE dependency;
- cross-cloud production orchestration;
- automatic response against arbitrary unknown attacks.

---

# 6. Deployment Scope

## 6.1 Supported Primary Environment

The baseline target is:

> **Linux-based machines capable of running an appropriate kernel and eBPF/security instrumentation.**

The primary experimental system is therefore Linux-first.

## 6.2 MacBook Role

A macOS host may serve as:

- development workstation;
- source-control workstation;
- build environment;
- orchestration machine;
- dashboard host;
- documentation environment;
- Linux VM host;
- network coordination endpoint.

The macOS kernel itself is **not** treated as the primary K-MeshShield enforcement environment.

### Reason

K-MeshShield's core requirements depend on Linux kernel/eBPF capabilities. The correct engineering strategy is therefore to run the K-MeshShield Linux agent within a Linux environment on or reachable from the Mac.

## 6.3 Raspberry Pi Role

A Raspberry Pi 5 or equivalent ARM64 Linux machine is a strong test node because it provides:

- a real physical Linux system;
- ARM64 architecture;
- a separate network identity;
- a second physical trust/failure domain;
- low-cost experimentation.

## 6.4 Minimum Physical/Virtual Testbed

The minimum serious distributed demonstration should contain at least **three logically independent Linux nodes**.

Example:

```text
MacBook
 ├── Linux VM / Node A
 └── Linux VM / Node B

Raspberry Pi 5
 └── Linux / Node C
```

Additional nodes may be virtualized.

## 6.5 Level 4 Testbed

Preferred Level 4 arrangement:

```text
                Development / Dashboard
                       MacBook
                          │
              ┌───────────┼───────────┐
              │           │           │
              ▼           ▼           ▼
          Linux VM A  Linux VM B   Raspberry Pi
              │           │           │
              └───────────┴─────┬─────┘
                                │
                         Optional remote
                         Linux/x86 node
```

The exact architecture is validated in DOC-07.

---

# 7. Functional Requirements

The following requirements are normative. **"Shall" means mandatory for the stated project level.**

---

## 7.1 Runtime Observation Requirements

### FR-OBS-001 — Process Observation

The system shall be capable of observing selected process execution activity on supported Linux nodes.

**Minimum example events:**

- process execution;
- process termination;
- selected parent-child process relationships.

**Acceptance:**

A repeatable test launches a designated process and the K-MeshShield agent records the corresponding security event with sufficient metadata to identify the process and workload context.

---

### FR-OBS-002 — File Observation

The system shall support observation of a defined subset of security-relevant file activity.

**Minimum example:**

- access to explicitly protected demonstration files;
- optionally sensitive configuration or credential-like paths in a controlled lab.

**Acceptance:**

A controlled access generates a detectable event associated with the responsible process.

---

### FR-OBS-003 — Network Observation

The system shall support observation of selected outbound/inbound connection events.

**Minimum example:**

- process-to-destination connection;
- destination IP/port metadata where available;
- workload identity association.

**Acceptance:**

A test process creates a designated connection and K-MeshShield records the event with enough information to evaluate the policy.

---

### FR-OBS-004 — Event Metadata

Every event selected for security processing shall contain, where technically available and appropriate:

- event identifier;
- node identifier;
- timestamp;
- event type;
- process/workload identity;
- process identifier or suitable identity;
- resource/network target;
- policy version;
- evidence/provenance reference;
- integrity/authentication metadata where the event becomes distributed evidence.

Unavailable fields shall be explicitly represented as unavailable rather than fabricated.

---

### FR-OBS-005 — Kernel/User-Space Separation

The implementation shall keep kernel-resident logic minimal and safe. Complex correlation and distributed communication should be performed outside the kernel where practical.

**Rationale:**

The project should avoid making the eBPF layer responsible for cryptographic protocols, distributed consensus, dashboard logic, or complex state management unless there is a measured requirement for doing so.

---

# 8. Local Security Processing Requirements

## FR-LOC-001 — Local Event Pipeline

The agent shall provide a defined pipeline:

```text
Kernel observation
 → event transport
 → normalization
 → local enrichment
 → rule/correlation evaluation
 → security assertion
 → action decision
```

## FR-LOC-002 — Security Assertion Creation

The agent shall be capable of combining one or more raw observations into a higher-level security assertion.

Example:

```text
Raw event 1: unexpected shell execution
Raw event 2: protected credential access
Raw event 3: unusual outbound connection
                 ↓
Assertion: suspicious credential-access chain
```

## FR-LOC-003 — Confidence Representation

Where a scoring model is used, the confidence value shall be:

- explicitly defined;
- reproducible for a given input/configuration;
- logged;
- distinguishable from cryptographic proof.

A score such as `0.94` shall never be presented as a mathematically proven probability unless the model actually provides that interpretation.

## FR-LOC-004 — Local Decision

The system shall support local policies that can decide whether an observation may trigger immediate local containment.

## FR-LOC-005 — Local Containment

At least one containment mechanism shall be implemented at Level 1 and expanded for Level 3.

Potential mechanisms include:

- terminating a designated process;
- blocking a designated network action;
- changing a controlled workload policy;
- isolating a demonstration workload;
- disabling a temporary credential or identity within the test environment.

The chosen mechanism shall be safe, reversible where practical, and appropriate to the test environment.

---

# 9. Node Identity Requirements

## FR-ID-001 — Unique Node Identity

Every K-MeshShield node shall have a unique cryptographic identity.

## FR-ID-002 — Key Material

Each node shall possess protected cryptographic key material appropriate for authenticating outbound assertions/messages.

## FR-ID-003 — Peer Authentication

A node shall authenticate the peer before accepting security evidence as a trusted mesh message.

## FR-ID-004 — Unauthorized Peer Rejection

Evidence from unknown or unauthorized peers shall not silently enter trusted distributed state.

## FR-ID-005 — Identity Lifecycle

The system shall document how a node is:

- enrolled;
- authorized;
- rotated/rekeyed if applicable;
- disabled;
- removed;
- restored.

The complete enterprise PKI lifecycle is not required for Level 3, but the experimental implementation shall have a controlled and documented enrollment process.

---

# 10. Distributed Evidence Requirements

## FR-EVD-001 — Evidence Exchange

Authorized nodes shall be able to transmit security assertions to peer nodes.

## FR-EVD-002 — Integrity Protection

A receiver shall be able to detect modification of a distributed security assertion.

## FR-EVD-003 — Origin Authentication

The receiver shall be able to establish which authorized node produced the assertion.

## FR-EVD-004 — Replay Resistance

The system shall detect or reject stale/replayed security assertions according to the defined protocol.

The exact mechanism may include a combination of:

- unique event identifiers;
- monotonic counters or sequence values;
- timestamps with bounded acceptance windows;
- nonce/challenge mechanisms;
- persisted evidence identifiers.

The final mechanism is specified in DOC-05/DOC-06.

## FR-EVD-005 — Duplicate Handling

Duplicate delivery shall not result in repeated execution of the same high-impact action.

## FR-EVD-006 — Stale Evidence

The system shall define when evidence becomes stale and what actions, if any, remain valid after its freshness period expires.

## FR-EVD-007 — Evidence Provenance

The system shall preserve enough provenance to answer:

> Who reported the observation, when, from which node, based on what local evidence, and under what policy version?

## FR-EVD-008 — Evidence Scope

A security assertion shall contain only the information necessary for the defined use case wherever possible. Raw event streams shall not be indiscriminately broadcast across all nodes.

---

# 11. Distributed State Requirements

## FR-STATE-001 — State Categories

The implementation shall distinguish at least three conceptual state classes:

1. **Local observation state** — facts known by one node.
2. **Shared evidence state** — authenticated observations that peers may use.
3. **Global action state** — actions/decisions whose effects extend beyond a single node.

## FR-STATE-002 — State Semantics

Each shared state element shall have defined semantics for:

- creation;
- update;
- expiry;
- conflict;
- duplication;
- removal/revocation;
- recovery after outage.

## FR-STATE-003 — Convergence

If the selected distributed-state design claims eventual convergence, the claim shall be measured under a defined failure model.

## FR-STATE-004 — No Implicit Trust from Replication

A piece of evidence shall not become more truthful merely because it has been replicated. Replication and corroboration are separate concepts.

## FR-STATE-005 — Future CRDT Compatibility

The architecture shall leave a clean boundary where a CRDT-based state mechanism can be evaluated later, but Level 3 does not require CRDT usage unless justified by the final design.

---

# 12. Local-vs-Distributed Action Requirements

This is a **core K-MeshShield requirement**.

## FR-ACT-001 — Action Classes

All security actions shall belong to an explicit action class.

### Class A — Local Autonomous Action

Example:

```text
Kill suspicious process on the node where it was observed.
```

Requirements:

- executable without remote approval if policy allows;
- must have bounded scope;
- must be logged.

### Class B — Distributed Advisory Action

Example:

```text
Share that workload identity X is suspicious.
```

Requirements:

- authenticated;
- non-destructive by default;
- peers decide independently whether to act.

### Class C — Higher-Impact Distributed Action

Example:

```text
Revoke identity X across the cluster.
```

Requirements:

- stronger policy authorization;
- evidence provenance;
- duplicate protection;
- explicit audit trail;
- defined failure behavior.

## FR-ACT-002 — No Unbounded Remote Command

A remote security assertion shall not automatically become an unrestricted command execution primitive.

## FR-ACT-003 — Action Scope

Every distributed action shall specify:

- target;
- scope;
- duration or expiry where applicable;
- issuer/provenance;
- authorization basis;
- expected effect;
- rollback/recovery path where applicable.

## FR-ACT-004 — Idempotency

A high-impact action shall be idempotent or have a mechanism ensuring repeated delivery cannot cause progressively more damage.

## FR-ACT-005 — Fail-Safe vs Fail-Open Policy

For each action class, the system shall document whether a communication failure causes:

- continued local protection;
- temporary suspension of the action;
- retention of the last known policy;
- rollback;
- fail-open behavior;
- fail-closed behavior.

There shall not be one universal rule for all actions.

---

# 13. Failure and Partition Requirements

## FR-FAIL-001 — Node Failure

A node becoming unreachable shall not cause the remaining nodes to crash or enter an undefined state.

## FR-FAIL-002 — Temporary Network Partition

The system shall define behavior when nodes cannot communicate temporarily.

## FR-FAIL-003 — Delayed Messages

The system shall handle messages arriving after a significant delay without interpreting stale evidence as fresh evidence.

## FR-FAIL-004 — Duplicate Messages

Duplicate messages shall be safely ignored or merged.

## FR-FAIL-005 — Reordered Messages

Message ordering shall not be assumed unless the protocol explicitly guarantees it.

## FR-FAIL-006 — Security During Partition

Local security controls shall continue functioning during temporary loss of peer connectivity.

This is one of the primary properties that motivates the K-MeshShield architecture.

## FR-FAIL-007 — Global Action During Partition

The architecture shall define which global actions are:

- prohibited without communication;
- possible from existing trusted state;
- allowed using a quorum available in the partition;
- deferred until connectivity returns.

The implementation must prefer explicit safety over ambiguous behavior.

---

# 14. Adversarial Requirements

## FR-ADV-001 — Malformed Message Handling

Malformed or invalid messages shall be rejected without crashing the agent.

## FR-ADV-002 — Unauthorized Message Handling

Evidence from an unauthorized identity shall be rejected or isolated from trusted state.

## FR-ADV-003 — False Evidence

The Level 4 system shall be able to conduct controlled experiments in which a node sends false or misleading security evidence.

## FR-ADV-004 — Compromised Node Boundary

The system shall explicitly document what a compromised node is capable of influencing.

It shall not claim to provide Byzantine resilience unless the implementation and experiments support that claim.

## FR-ADV-005 — Replay Test

The test suite shall include replay attempts against distributed evidence.

## FR-ADV-006 — Flooding Test

The test suite shall evaluate whether excessive security messages from a node can exhaust resources or trigger excessive processing.

## FR-ADV-007 — Self-Protection

The security agent's message parser, state manager, and policy engine shall be treated as an attack surface.

---

# 15. Audit and Observability Requirements

## FR-AUD-001 — Event Logging

The system shall log security-relevant events and decisions.

## FR-AUD-002 — Decision Traceability

For a distributed containment event, an investigator shall be able to reconstruct:

```text
initial event
 → local interpretation
 → assertion creation
 → peer receipt
 → verification
 → correlation
 → authorization
 → action
 → enforcement result
```

## FR-AUD-003 — Correlation Identifier

Related events and assertions shall be linkable through a correlation identifier or equivalent structure.

## FR-AUD-004 — Human-Readable Explanation

The dashboard/reporting layer shall explain why an action occurred in understandable terms.

It should answer:

- What happened?
- Which node saw it?
- What evidence exists?
- Why was it considered suspicious?
- Which peers contributed evidence?
- Why was the action allowed?
- What action was taken?

## FR-AUD-005 — Tamper Awareness

Logs that are part of the security evidence chain shall have integrity protections appropriate to the project level.

---

# 16. Dashboard Requirements

The dashboard is **supporting evidence**, not the system itself.

## FR-UI-001 — Node Status

Display active K-MeshShield nodes and their connectivity state.

## FR-UI-002 — Security Event Stream

Display relevant high-level events without requiring the reviewer to read raw kernel logs.

## FR-UI-003 — Evidence Graph

Show relationships such as:

```text
Node A observed event
        ↓
Assertion generated
        ↓
Node B corroborated
        ↓
Node C received
        ↓
Global action authorized
```

## FR-UI-004 — Action History

Display local and distributed security actions.

## FR-UI-005 — Attack Replay

Provide a controlled demonstration mode that makes it easy to reproduce a documented attack scenario.

This mode must execute the real experiment; it must not merely animate a predetermined story.

## FR-UI-006 — Health Metrics

Display at least a useful subset of:

- event rate;
- assertion rate;
- propagation latency;
- active nodes;
- local action count;
- distributed action count;
- failed/invalid message count.

## FR-UI-007 — Evidence vs Interpretation

The interface shall distinguish:

- raw observation;
- derived assertion;
- confidence score;
- verified cryptographic property;
- policy decision.

These must not be visually conflated.

---

# 17. API and Interface Requirements

Detailed APIs will be frozen in DOC-05, but the system must have conceptual interfaces for the following.

## IF-001 — Kernel → Agent

Purpose:

Transfer selected kernel observations to userspace.

Expected characteristics:

- efficient;
- bounded;
- structured;
- resilient to bursts;
- safe under malformed/overloaded conditions.

## IF-002 — Agent → Mesh Transport

Purpose:

Transmit authenticated security assertions.

## IF-003 — Mesh Transport → State Manager

Purpose:

Validate and incorporate peer evidence.

## IF-004 — State Manager → Action Engine

Purpose:

Provide authorized security actions to the enforcement layer.

## IF-005 — Agent → Dashboard/API

Purpose:

Expose current state, events, actions, and metrics.

## IF-006 — Test Harness → Agent

Purpose:

Generate controlled attacks, partitions, replays, malformed inputs, and workload events.

---

# 18. Data Requirements

## 18.1 Canonical Security Assertion

The exact serialization is deferred to DOC-05, but the logical structure should contain fields similar to:

```json
{
  "assertion_id": "unique-id",
  "schema_version": 1,
  "issuer_node": "node-A",
  "created_at": "timestamp",
  "event_class": "credential_access_chain",
  "subject": {
    "workload_id": "frontend"
  },
  "evidence_refs": ["event-1", "event-2", "event-3"],
  "policy_version": "policy-17",
  "confidence": 0.94,
  "expiry": "timestamp",
  "signature": "..."
}
```

This is a **conceptual schema**, not yet the final wire format.

## 18.2 Security Action Object

Conceptually:

```json
{
  "action_id": "action-42",
  "action_class": "GLOBAL_CONTAINMENT",
  "target": "workload:frontend",
  "scope": "cluster",
  "reason": "correlated credential theft chain",
  "evidence_refs": ["assertion-A", "assertion-B"],
  "issued_by": "policy-engine",
  "expires_at": "timestamp"
}
```

## 18.3 Versioning

All security messages shall be versioned. Schema changes shall not silently break older nodes.

---

# 19. Security Requirements for the System Itself

The system is not only a defense mechanism; it is also a security-sensitive distributed application.

## SEC-001 — Memory Safety

The userspace security agent should prioritize a memory-safe implementation language for critical components.

## SEC-002 — Input Validation

All peer-provided data shall be validated before use.

## SEC-003 — Cryptographic Verification Before Trust

A peer message shall not affect trusted security state before required authentication/integrity checks succeed.

## SEC-004 — Least Privilege

Userspace components shall run with only the privileges required for their operation wherever practical.

## SEC-005 — Minimize Kernel Complexity

The eBPF component shall not contain unnecessary functionality that can be safely implemented in userspace.

## SEC-006 — Secret Protection

Private keys and credentials shall not be stored in plaintext in version control or demonstration configuration.

## SEC-007 — Safe Test Attacks

Attack simulations shall be confined to dedicated lab workloads/nodes and shall not intentionally target unrelated infrastructure.

---

# 20. Non-Functional Requirements

These are as important as the functional requirements because this is a systems-security project.

## NFR-001 — Performance Overhead

The project shall measure CPU, memory, and network overhead introduced by K-MeshShield.

A final numeric threshold shall be selected after establishing a baseline on the chosen hardware. It shall not be fabricated before measurement.

## NFR-002 — Detection Latency

The system shall measure the time from:

```text
runtime action
 → kernel observation
 → local recognition
```

## NFR-003 — Propagation Latency

The system shall measure:

```text
assertion creation
 → peer receipt/verification
```

## NFR-004 — Containment Latency

The system shall measure:

```text
security event
 → actual local enforcement
```

and, separately:

```text
security event
 → distributed authorization
 → remote enforcement
```

## NFR-005 — Reliability

The agent should survive routine malformed input, peer disconnects, duplicate messages, and expected workload bursts without crashing.

## NFR-006 — Reproducibility

A reviewer shall be able to reproduce the core Level 3 experiment from documented instructions.

## NFR-007 — Portability

The core userspace agent should support the project's selected Linux architectures where practical.

## NFR-008 — Observability

Important system transitions should have measurable logs/metrics.

## NFR-009 — Maintainability

The codebase shall separate kernel code, userspace event processing, transport, state handling, policy, enforcement, and visualization sufficiently to allow independent evolution.

## NFR-010 — Graceful Degradation

Failure of a peer or central visualization component shall not automatically disable local protection.

---

# 21. Level-Based Requirement Matrix

The project is not considered one monolithic release. Requirements become progressively stronger.

| Requirement Group | Level 0 | Level 1 | Level 2 | **Level 3** | Level 4 | Level 5 |
|---|:---:|:---:|:---:|:---:|:---:|:---:|
| Architecture & threat assumptions | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| Real Linux environment | Optional | **Required** | Required | **Required** | Required | Required |
| eBPF/runtime observation | Prototype | **Required** | Required | **Required** | Required | Required |
| Local security assertion | Prototype | **Required** | Required | **Required** | Required | Required |
| Real local containment | — | **Required** | Required | **Required** | Required | Required |
| Node identity | — | Basic | **Required** | **Required** | Strong | Strong |
| Authenticated peer exchange | — | — | **Required** | **Required** | Strong | Strong |
| Distributed evidence | — | — | **Required** | **Required** | Advanced | Advanced |
| Local/global action separation | Design | Basic | **Required** | **Required** | Strong | Strong |
| Fault injection | Design | Basic | Basic | **Required** | Extensive | Extensive |
| Partition testing | — | — | Basic | **Required** | Extensive | Research-grade |
| Compromised-node testing | — | — | Optional | Basic | **Required** | Advanced |
| Distributed high-impact action | — | — | Prototype | **Required** | **Required** | Advanced |
| Dashboard | Design | Basic | Basic | **Required** | Strong | Strong |
| Benchmarking | — | Baseline | Basic | **Required** | Extensive | Publication-grade |
| Reproducible test harness | — | Basic | Basic | **Required** | Strong | Strong |
| CRDT | — | — | Optional | Optional | Candidate | Research |
| Quorum/consensus | — | — | — | Optional | Candidate | Research |
| Byzantine resilience | — | — | — | — | Candidate | Research |
| Formal verification | — | — | — | — | Optional | Research |

**Interpretation:** a checkmark means the project level requires a meaningful implementation or validated prototype, not necessarily the most advanced form of the capability.

---

# 22. Level 3 — Evaluation Panel Acceptance Specification

This is the most important operational section for the college project.

## 22.1 Required Demonstration Story

The panel demonstration should follow a real attack lifecycle such as:

```text
1. Normal workload operates.
2. Controlled malicious behavior is introduced.
3. Linux kernel event occurs.
4. K-MeshShield detects the event.
5. Local policy produces a security assertion.
6. A real local containment action is executed.
7. The assertion is cryptographically authenticated.
8. Peer nodes receive and validate the assertion.
9. Independent evidence is introduced or corroborated.
10. A higher-impact policy action is authorized.
11. The affected workload/identity is actually contained.
12. The dashboard reconstructs the evidence-to-action chain.
13. A failure/partition scenario is demonstrated.
14. Local protection remains operational during the selected failure.
```

## 22.2 Level 3 Must Not Be a Fake Demo

The following do **not** count as Level 3 evidence:

- clicking a button labeled "attack" that only changes dashboard state;
- printing a fake "blocked" message without actual enforcement;
- preloading logs and replaying them without causing the underlying event;
- simulating node communication only within one process while presenting it as a multi-node test;
- showing architectural diagrams without live system behavior.

Synthetic traffic may be used as part of a valid experiment, but the system's claimed security response must correspond to actual executable behavior.

## 22.3 Minimum Level 3 Node Count

Target: **3 independently addressable Linux nodes**.

Virtualized Linux nodes are acceptable as long as they have genuinely independent process/network identities and real Linux kernels.

## 22.4 Level 3 Minimum Security Scenario

At least one multi-stage scenario shall exist.

Example:

```text
Unexpected shell execution
        +
Sensitive file access
        +
Suspicious network connection
        ↓
High-confidence assertion
        ↓
Local containment
        ↓
Evidence propagation
        ↓
Distributed response
```

The final attack scenario will be specified in DOC-08.

## 22.5 Level 3 Pass/Fail Gate

**PASS** requires all of the following:

- real runtime event observed;
- real local detection;
- real local enforcement;
- real authenticated evidence transmission;
- real peer verification;
- real multi-node security decision or policy propagation;
- actual enforcement of the distributed response;
- documented failure behavior;
- recorded metrics;
- reproducible procedure.

Failure of a stretch feature such as Byzantine consensus must **not** fail Level 3 if all Level 3 requirements are satisfied.

---

# 23. Level 4 — Real-World Experimental System Acceptance Specification

Level 4 is not defined as "production ready."

It is defined as:

> **A real, reproducible, adversarially tested experimental system that can support meaningful engineering and research conclusions.**

## 23.1 Level 4 Requirements

The system should support:

- multiple physical/virtual Linux nodes;
- heterogeneous architecture testing where practical;
- node enrollment and removal;
- authenticated evidence exchange;
- stale/replay handling;
- network partitions;
- node failure;
- malicious/false evidence tests;
- bounded high-impact actions;
- measurable overhead;
- detailed audit trail;
- experiment automation;
- baseline comparisons;
- reproducible deployment.

## 23.2 Level 4 Research Readiness

A Level 4 implementation is research-ready only if the research question can be mapped to a controlled experiment with measurable variables.

For example:

```text
Research Question:
Does distributed evidence improve multi-node attack identification?

Independent variable:
Local-only vs distributed-evidence mode

Dependent variables:
precision, recall, false positives, decision latency

Controls:
fixed workload and attack traces

Repetitions:
defined number of runs

Result:
measured comparison
```

---

# 24. Acceptance Gates

The following gates define the project progression.

## Gate G0 — Specification Acceptance

Pass if:

- requirements approved;
- scope boundaries accepted;
- threat-model work scheduled;
- success criteria understood.

## Gate G1 — Real Observation

Pass if:

- Linux test environment works;
- selected eBPF/runtime events are captured reliably;
- event path is reproducible.

## Gate G2 — Real Local Enforcement

Pass if:

- controlled policy violation occurs;
- K-MeshShield identifies it;
- local enforcement changes actual runtime behavior;
- enforcement is safely reversible or the test environment is resettable.

## Gate G3 — Distributed Evidence

Pass if:

- multiple nodes have real identities;
- messages are authenticated;
- evidence travels over an actual network;
- replay/duplicate handling is demonstrated.

## Gate G4 — Distributed Value

Pass if:

- at least one multi-node scenario demonstrates measurable benefit compared with a local-only baseline.

The benefit may be:

- improved confidence;
- improved detection of cross-node behavior;
- faster or more resilient response under a tested failure;
- reduced false positives under a defined scenario.

## Gate G5 — Failure Resilience

Pass if:

- a selected network partition or node-failure test is executed;
- the documented local-protection guarantee remains true;
- no undefined destructive behavior occurs.

## Gate G6 — Level 3 Demonstration

Pass if all Level 3 panel requirements are demonstrated live.

## Gate G7 — Level 4 Experimental Readiness

Pass if:

- benchmark harness exists;
- attack/fault harness exists;
- reproducible deployment exists;
- results are recorded;
- scope limitations are documented;
- research claims are supported by evidence.

---

# 25. Requirement Traceability Model

Every important requirement shall eventually map to:

```text
Requirement
    ↓
Architecture component
    ↓
Implementation module
    ↓
Test case
    ↓
Evidence / result
```

Example:

```text
FR-EVD-003
Origin authentication
        ↓
Node Identity + Message Verification
        ↓
Rust security agent / transport module
        ↓
TEST-EVD-003
        ↓
Valid message accepted
Forged message rejected
```

This traceability model is essential for both evaluation and research credibility.

---

# 26. Required Test Categories

The complete test specification is deferred to DOC-08, but these categories are mandatory.

## 26.1 Functional Tests

- process observation;
- file observation;
- network observation;
- assertion generation;
- local action;
- evidence exchange;
- remote state update;
- distributed action.

## 26.2 Negative Tests

- invalid peer identity;
- invalid signature;
- malformed message;
- expired evidence;
- duplicate evidence;
- replayed evidence;
- unauthorized action.

## 26.3 Failure Tests

- node crash;
- network disconnect;
- network delay;
- packet loss;
- message reordering;
- temporary partition;
- dashboard failure.

## 26.4 Adversarial Tests

- false evidence;
- evidence flooding;
- malicious node behavior;
- forged message;
- replay attempt;
- compromised-workload scenario;
- conflicting evidence.

## 26.5 Performance Tests

- event throughput;
- CPU overhead;
- memory overhead;
- network overhead;
- evidence propagation latency;
- local enforcement latency;
- distributed decision latency.

---

# 27. Proposed Performance Measurement Framework

No performance claim shall be accepted merely because the system "feels fast."

## 27.1 Baselines

At minimum, compare:

### Baseline A
Application/workload without K-MeshShield instrumentation.

### Baseline B
K-MeshShield local observation only.

### Configuration C
K-MeshShield observation + local processing.

### Configuration D
K-MeshShield observation + distributed evidence.

### Configuration E
K-MeshShield + distributed high-impact response, where implemented.

## 27.2 Measurements

Measure at minimum:

- CPU utilization;
- memory consumption;
- event rate;
- dropped events, if any;
- detection latency;
- assertion creation latency;
- network bytes per assertion;
- peer verification time;
- containment latency;
- recovery time after failure.

## 27.3 Threshold Policy

The project shall not invent universal thresholds before benchmarking.

Instead:

1. establish baseline;
2. select meaningful target envelope;
3. benchmark repeatedly;
4. report measured trade-offs;
5. revise architecture if overhead is excessive.

---

# 28. Safety Requirements

This project performs real security enforcement. Therefore safety requirements are mandatory.

## SAFE-001 — Lab Isolation

All destructive demonstrations shall target dedicated lab workloads and machines.

## SAFE-002 — Reversibility

Demonstrations shall provide a controlled restoration path.

## SAFE-003 — No Production Credentials

Production secrets shall never be used as test material.

## SAFE-004 — No Uncontrolled Scanning

Attack scenarios shall not intentionally scan or attack unrelated networks.

## SAFE-005 — Bounded Actions

Distributed actions shall have explicit scope and, where practical, expiry.

## SAFE-006 — Kill Switch

There shall be an operator-controlled method to disable K-MeshShield enforcement before destructive testing.

## SAFE-007 — Recovery Procedure

The team shall maintain a reset procedure for affected VMs, containers, nodes, policies, and keys.

---

# 29. Configuration and Policy Requirements

## CFG-001 — Versioned Policy

Security policies shall have explicit versions.

## CFG-002 — Configuration Provenance

The active policy configuration shall be recoverable for an experiment.

## CFG-003 — Safe Defaults

The system shall avoid default configurations that can cause broad unexpected disruption.

## CFG-004 — Explicit Enforcement Mode

The system should support a development mode in which actions are logged without enforcement, followed by a controlled enforcement mode for validated policies.

This enables safe incremental development:

```text
Observe-only
    ↓
Alert-only
    ↓
Local enforcement
    ↓
Distributed advisory
    ↓
Distributed enforcement
```

---

# 30. Development Maturity Model

K-MeshShield should progress through these implementation modes:

## Mode 0 — Observation

Only observe and record.

## Mode 1 — Detection

Generate security assertions.

## Mode 2 — Local Enforcement

Perform controlled local actions.

## Mode 3 — Distributed Advisory

Share evidence without automatically issuing destructive remote actions.

## Mode 4 — Distributed Authorized Enforcement

Perform bounded remote actions after required authorization.

## Mode 5 — Adversarial/Research Mode

Intentionally inject failures and malicious behavior to evaluate guarantees.

This maturity model protects the team from introducing dangerous distributed actions before the lower-level mechanisms are validated.

---

# 31. Change-Control Rules

A project of this type can easily grow without limit. Scope must therefore be governed.

## CR-001 — No New Core Feature Without a Requirement

Every major feature must answer:

> Which documented requirement or research question requires this?

## CR-002 — No Technology-Driven Scope Expansion

A library or framework shall not become a project requirement merely because it is interesting.

## CR-003 — Stretch Features Cannot Block the Core

An enhancement shall not delay the Level 3 acceptance target unless the coordinator explicitly changes the schedule.

## CR-004 — Research Claims Require Evidence

A proposed research gap becomes a supported claim only after literature/prior-art analysis and experiment.

## CR-005 — Architecture Revisions Must Preserve Interfaces Where Practical

Changing the internal state mechanism shall not require rewriting the dashboard or test harness unless necessary.

---

# 32. Requirements That Are Deliberately Deferred

The following decisions must **not** be prematurely frozen in DOC-03.

### D-001 — Exact eBPF hook set

Reason: selected after runtime detection scenarios are finalized.

### D-002 — Exact userspace/kernel communication method

Candidate mechanisms may include BPF ring buffers or perf-buffer style mechanisms, but the final selection belongs in DOC-05/07.

### D-003 — Exact transport protocol

Candidate: gRPC, QUIC, or another secure transport. The requirement is authenticated and reliable exchange, not a specific library.

### D-004 — CRDT type

Not selected until the semantics of shared security state are defined.

### D-005 — Consensus algorithm

Not required unless a high-impact action requires stronger agreement.

### D-006 — Threat-scoring model

A simple deterministic rule engine is preferred for the baseline. ML is optional.

### D-007 — Kubernetes dependency

The core must work on Linux without requiring Kubernetes. Kubernetes becomes an integration layer.

### D-008 — Exact performance thresholds

Defined after first baseline experiments.

---

# 33. Proposed Requirement Prioritization

| Priority | Meaning | Examples |
|---|---|---|
| P0 | Mandatory for Level 3 | Real observation, local enforcement, signed evidence, peer authentication |
| P1 | Required for strong Level 4 | partition testing, replay resistance, adversarial node testing, reproducibility |
| P2 | Strong enhancement | CRDT state, quorum actions, adaptive trust |
| P3 | Research/stretch | Byzantine consensus, formal verification, federation, ML |

A P2 or P3 feature must never be allowed to silently become a P0 feature.

---

# 34. Proposed Core Work Breakdown

## Workstream A — Linux/eBPF Runtime Layer

Deliver:

- selected event probes;
- event extraction;
- userspace transport;
- safe teardown;
- performance baseline.

## Workstream B — Security Assertion Engine

Deliver:

- event normalization;
- correlation;
- assertion schema;
- deterministic rule evaluation.

## Workstream C — Secure Node Identity

Deliver:

- enrollment;
- node key management;
- peer authentication;
- message verification.

## Workstream D — Distributed Evidence Mesh

Deliver:

- transport;
- evidence propagation;
- validation;
- deduplication;
- stale/replay handling.

## Workstream E — Security Action Engine

Deliver:

- local actions;
- distributed advisory actions;
- bounded high-impact actions;
- idempotency;
- rollback/expiry.

## Workstream F — Dashboard

Deliver:

- node map;
- event stream;
- evidence flow;
- action history;
- metrics.

## Workstream G — Test and Fault Harness

Deliver:

- attack scenarios;
- failure injection;
- partition simulation;
- malformed/replay tests;
- benchmark automation.

## Workstream H — Documentation/Research

Deliver:

- architecture decisions;
- experiment plans;
- benchmark reports;
- limitations;
- reproducibility package.

---

# 35. Estimated Engineering Timeline Derived from Requirements

This document does not replace the detailed project roadmap, but the requirement load implies the following practical planning envelope.

## Weeks 1–2 — Foundation

- Linux systems revision
- eBPF fundamentals
- toolchain setup
- threat-model refinement
- architecture freeze for Level 1

## Weeks 3–5 — Real Local Runtime Prototype

- process observation
- file/network observation
- userspace agent
- local security assertions
- first local enforcement

**Target:** Gate G1 + Gate G2

## Weeks 6–9 — Distributed Mesh Foundation

- node identities
- authenticated transport
- message schema
- evidence exchange
- replay/duplicate handling

**Target:** Gate G3

## Weeks 10–12 — Distributed Security Behavior

- evidence correlation
- local/global action separation
- distributed advisory action
- controlled distributed containment
- initial dashboard

## Weeks 13–14 — Evaluation-Panel Hardening

- attack demonstration
- partition demonstration
- metrics
- reproducibility
- failure handling
- UI polish
- documentation

**Target:** Level 3

## Months 4–6 — Level 4

- deeper fault injection
- compromised-node experiments
- heterogeneous nodes
- improved state management
- stronger action authorization
- benchmark suite
- experiment automation
- research analysis

**Target:** Level 4

These durations assume that the team learns concepts while implementing them and does not wait to achieve complete mastery before beginning.

---

# 36. What Counts as a Successful Project?

K-MeshShield is successful at three different scales.

## Success Level A — Engineering Success

We can reliably demonstrate:

```text
real event
→ real detection
→ real local enforcement
→ real evidence exchange
→ real distributed response
```

## Success Level B — Systems Success

We can additionally demonstrate:

```text
node failure
partition
replay
false evidence
resource overhead
recovery
```

and produce measured results.

## Success Level C — Research Success

We can answer at least one research question with controlled evidence and determine whether the underlying hypothesis is supported, weakened, or disproven.

**A disproven hypothesis is not a failed project.** A rigorously demonstrated negative result is a legitimate research outcome.

---

# 37. Level 3 Evaluation Panel Checklist

The final evaluation panel should be able to answer **yes** to these questions:

- [ ] Are we running a real Linux environment?
- [ ] Is the security event produced by real system behavior?
- [ ] Is eBPF or an equivalent Linux security instrumentation layer involved for the relevant observation?
- [ ] Did K-MeshShield actually detect the event?
- [ ] Did the local security policy actually change system behavior?
- [ ] Are multiple nodes communicating over a real network?
- [ ] Are messages authenticated?
- [ ] Can one node contribute security evidence to another?
- [ ] Is distributed evidence visibly distinct from raw local observations?
- [ ] Is there a real multi-node security decision/action?
- [ ] Is the actual target workload affected by the response?
- [ ] Can the team explain what happens when connectivity is lost?
- [ ] Are metrics shown?
- [ ] Can the experiment be reproduced?
- [ ] Can the team explain what K-MeshShield does **not** claim to solve?

If several answers are no, the project should not be presented as Level 3-complete.

---

# 38. Enhancement Entry Criteria

Enhancements may be integrated only when all applicable core conditions are satisfied.

## Enhancement may begin if:

1. Level 3 core functionality is stable;
2. no critical security defect remains in the baseline;
3. test harness is repeatable;
4. documentation is current;
5. remaining core schedule is protected;
6. enhancement has a measurable purpose.

## Example enhancement decisions

### Add CRDT if:

- distributed security state requires concurrent merge;
- experiments show its semantics are beneficial;
- conflict behavior can be clearly defined.

### Add quorum authorization if:

- a high-impact action cannot safely rely on one node;
- a concrete trust threat exists;
- quorum behavior can be tested.

### Add Byzantine filtering if:

- a compromised-node threat is central to the selected research question;
- sufficient test infrastructure exists.

### Add ML correlation if:

- the deterministic baseline exists;
- a suitable dataset is available;
- ML is expected to answer a specific research question.

### Add formal verification if:

- the security state machine is stable;
- the invariants are precisely defined.

---

# 39. Minimum Required Documentation Produced by the Implementation Team

Before calling Level 3 complete, the repository shall contain at least:

```text
README.md
ARCHITECTURE.md
THREAT_MODEL.md
SETUP.md
DEMO.md
TESTING.md
CONFIGURATION.md
PROTOCOL.md
RESULTS.md
LIMITATIONS.md
```

The project document suite remains the authoritative specification; repository documentation explains how the implementation realizes it.

---

# 40. Final Scope Statement

K-MeshShield's core scope is intentionally narrow enough to build but broad enough to be technically meaningful:

> **Build a real Linux runtime-security system that can observe security-relevant behavior at kernel level, convert observations into authenticated security evidence, exchange that evidence between independent nodes, distinguish local protection from higher-impact distributed actions, and enforce those actions under clearly defined trust and failure conditions.**

The project does **not** require the team to invent a new operating system, a new Kubernetes platform, a new SIEM, or a new cryptographic primitive.

Its value depends on answering a more focused engineering and research question:

> **Can runtime security benefit from a distributed evidence-and-containment model in which local protection remains available during connectivity loss while wider-impact actions are constrained by authenticated evidence and explicit security policy?**

That question becomes the backbone linking DOC-03 to the later architecture, threat model, implementation, and research documents.

---

# Appendix A — Requirement Identifier Index

| Prefix | Requirement family |
|---|---|
| FR-OBS | Runtime observation |
| FR-LOC | Local processing |
| FR-ID | Node identity |
| FR-EVD | Distributed evidence |
| FR-STATE | Distributed state |
| FR-ACT | Security actions |
| FR-FAIL | Failure/partition behavior |
| FR-ADV | Adversarial resilience |
| FR-AUD | Audit/observability |
| FR-UI | Dashboard |
| IF | Interfaces |
| SEC | Security of the system itself |
| NFR | Non-functional requirements |
| SAFE | Safety requirements |
| NG | Non-goals |
| CFG | Configuration/policy |
| CR | Change control |
| D | Deferred design decision |
| G | Project goal |

---

# Appendix B — Requirement Completeness Rule

A requirement is not considered complete merely because code exists.

For every P0/P1 requirement, the preferred completion evidence is:

```text
Requirement
   ↓
Implementation
   ↓
Test
   ↓
Observed result
   ↓
Recorded evidence
```

Where practical, each requirement shall therefore have a corresponding test identifier in DOC-08.

---

# Appendix C — Coordinator Review Questions

Before approving the next architecture document, the coordinator should be able to answer:

1. Is the Level 3 scope understandable without reading implementation details?
2. Is the project still feasible within the academic schedule?
3. Are real machines used rather than simulated-only components?
4. Are the safety boundaries acceptable?
5. Are research claims appropriately cautious?
6. Are the distributed-security objectives sufficiently different from ordinary eBPF monitoring?
7. Is there a defined fallback if advanced distributed mechanisms take too long?
8. Can the project produce a convincing result even if a research hypothesis is disproven?
9. Are Level 4 and Level 5 clearly separated from the minimum evaluation deliverable?
10. Does every major technology have a requirement-driven justification?

---

# Appendix D — Current Baseline Assumptions

These are planning assumptions, not immutable requirements.

- Core enforcement environment: Linux.
- Primary kernel-security mechanism: eBPF and/or appropriate Linux security hooks.
- Preferred core implementation language: Rust.
- Preferred demonstration client/dashboard: React + TypeScript.
- Primary development machine: Apple Silicon Mac.
- Secondary physical Linux node: Raspberry Pi 5 or equivalent.
- Minimum serious distributed demonstration: three independently addressable Linux nodes.
- Kubernetes: integration target after the core Linux security loop works.
- Distributed state mechanism: **not yet frozen**.
- Consensus mechanism: **not yet frozen**.
- ML/AI: optional.
- Blockchain: not required.
- Level 3: evaluation-panel baseline.
- Level 4: preferred real-world experimental target.
- Level 5: optional research extension.

---

# Appendix E — Source Basis and Terminology Discipline

This specification inherits its high-level framing from the supplied K-MeshShield blueprint and the preceding project justification document. The supplied blueprint describes K-MeshShield as an eBPF/LSM-based distributed kernel-enforcement concept and proposes a hybrid Mac/Raspberry Pi/Linux environment. Those ideas are treated here as **project inputs**, not as evidence that the proposed mechanisms are already proven or novel.

Terminology used in this document follows the project's current vocabulary:

- **security event** — an individual runtime observation;
- **security evidence** — structured information derived from observations and suitable for security reasoning;
- **security assertion** — a bounded statement made by a node about an observation/correlation result;
- **local containment** — an action whose effects remain on the observing node/workload;
- **distributed action** — an action whose effects extend beyond the originating node;
- **higher-impact action** — a distributed action requiring stronger authorization than a local action;
- **mesh** — the collection of participating K-MeshShield nodes and their communication relationships.

No term in this specification should be interpreted as providing a stronger guarantee than the implementation and experiments demonstrate.

---

# Document End

**Next document:** DOC-04 — Multi-Level System Evolution & Deliverable Specification

**Purpose of DOC-04:** convert the requirements in this document into a detailed Level 0 → Level 5 execution ladder, with deliverables, dependencies, engineering gates, weekly milestones, fallback paths, demonstration criteria, and the exact definition of what the evaluation panel will see at Level 3.
