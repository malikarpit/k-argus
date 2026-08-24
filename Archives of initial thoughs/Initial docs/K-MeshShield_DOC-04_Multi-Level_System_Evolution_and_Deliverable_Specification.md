# K-MeshShield — DOC-04
## Multi-Level System Evolution & Deliverable Specification

**Document Type:** Project Evolution, Milestone, and Deliverable Specification  
**Project:** K-MeshShield  
**Status:** Draft for Coordinator Review / Execution Baseline  
**Parent Document:** DOC-01 — Master Project Specification  
**Related Documents:** DOC-02 — Problem, Necessity & Research Justification; DOC-03 — System Requirements & Scope Specification  
**Implementation Philosophy:** Real-system-first, staged capability growth, evidence-based completion  

---

## 1. Purpose of This Document

This document defines **how K-MeshShield evolves from an architectural concept into a real, working, experimentally defensible security system**.

The purpose is not merely to divide the project into arbitrary “modules” or “versions.” The levels represent increasing degrees of reality, completeness, security assurance, distributed behavior, and research maturity.

The project therefore follows a controlled progression:

```text
Concept
   ↓
Architecture Proof
   ↓
Real Local Security
   ↓
Real Distributed Security
   ↓
Evaluation-Panel System
   ↓
Real-World Experimental System
   ↓
Research Extensions
```

The central rule of this document is:

> **A higher level may only be declared complete when the lower level beneath it has been demonstrated with reproducible evidence.**

A visually impressive dashboard, architecture diagram, or simulated attack does not by itself qualify as completion of a level that claims real enforcement.

---

# 2. Evolution Philosophy

K-MeshShield is intentionally designed so that failure to complete the most ambitious research features does **not** invalidate the project.

The project has:

- a **minimum viable engineering path**,
- a **panel-demonstrable target**,
- a **real-world experimental target**, and
- an **optional research-extension path**.

This protects the project from the two most common student-project failures:

1. attempting a research-scale architecture immediately and never obtaining a working system;
2. producing a polished demonstration that does not actually implement the claimed security behavior.

The progression is therefore:

```text
                         RESEARCH / EXTENSION
                                Level 5
                                   ▲
                                   │
                    REAL EXPERIMENTAL SYSTEM
                                Level 4
                                   ▲
                                   │
                    EVALUATION-PANEL SYSTEM
                                Level 3
                                   ▲
                                   │
                    DISTRIBUTED PROTOTYPE
                                Level 2
                                   ▲
                                   │
                     LOCAL REAL SECURITY
                                Level 1
                                   ▲
                                   │
                       ARCHITECTURE PROOF
                                Level 0
```

---

# 3. Level Definitions at a Glance

| Level | Name | Core Question | Real Machines? | Real Enforcement? | Distributed? | Intended Use |
|---|---|---|---|---|---|---|
| 0 | Architecture Proof | Does the design make sense? | Optional | No | No/Simulated | Design validation |
| 1 | Real Local Security | Can we detect and contain real behavior? | Yes, Linux | Yes | No | Functional foundation |
| 2 | Real Distributed Mesh | Can real nodes exchange trusted security evidence? | Yes | Yes locally | Yes | Distributed prototype |
| 3 | Evaluation-Panel System | Can we demonstrate the complete security loop reliably? | Yes | Yes | Yes | **Official panel target** |
| 4 | Real-World Experimental System | Can the system survive realistic failures and attacks? | Yes | Yes | Yes | Final engineering target |
| 5 | Research Extension | Can we investigate stronger distributed-security guarantees? | Yes | Yes | Yes | Optional research/publication path |

---

# 4. Level 0 — Architecture Proof

## 4.1 Objective

Level 0 exists to prove that the proposed system can be decomposed into implementable components before significant engineering effort is spent.

This is a design and protocol validation level, not a security-system demonstration.

## 4.2 Required Outputs

The team must produce:

1. component architecture;
2. node architecture;
3. event lifecycle;
4. security assertion structure;
5. trust and identity model draft;
6. local-vs-distributed action model;
7. threat model;
8. attack scenarios;
9. initial state-machine definitions;
10. interface definitions;
11. test strategy;
12. Level-1 implementation plan.

## 4.3 Conceptual Proof

At minimum, the following logical flow must be demonstrable on paper and through a lightweight software prototype:

```text
Kernel Observation
      ↓
Event Normalization
      ↓
Local Security Assertion
      ↓
Local Decision
      ↓
Signed Evidence
      ↓
Peer Verification
      ↓
Distributed State Update
      ↓
Optional Distributed Action
```

## 4.4 What Is Allowed at Level 0

Simulation is permitted here.

Examples:

- simulated kernel events;
- simulated network nodes;
- mocked signatures;
- mocked policy decisions;
- protocol sequence diagrams;
- state-machine testing without real kernel enforcement.

## 4.5 What Cannot Be Claimed

The team must not claim at Level 0 that:

- K-MeshShield blocks real attacks;
- K-MeshShield protects a Linux machine;
- K-MeshShield is production-ready;
- distributed containment works in real network conditions.

## 4.6 Exit Criteria

Level 0 is complete when:

- architecture is internally consistent;
- requirements have traceable implementation targets;
- core data structures are defined;
- attack flows are explicitly modeled;
- implementation dependencies are identified;
- unresolved design decisions are documented rather than hidden;
- the team can explain how the prototype will become a real Linux system.

## 4.7 Estimated Time

**1–2 weeks.**

---

# 5. Level 1 — Real Local Security System

## 5.1 Objective

Level 1 is the first point at which K-MeshShield becomes a **real security system rather than a conceptual prototype**.

The target is one Linux environment with real kernel-level observation and at least one real containment mechanism.

## 5.2 Target Architecture

```text
                LINUX MACHINE

        ┌──────────────────────────┐
        │   Workload / Process     │
        └────────────┬─────────────┘
                     │
                     ▼
              Linux Kernel
                     │
                     ▼
                  eBPF
                     │
              Kernel Event
                     │
                     ▼
            K-MeshShield Agent
              ┌──────┴──────┐
              │             │
              ▼             ▼
         Event Engine   Policy Engine
              │             │
              └──────┬──────┘
                     ▼
              Local Response
```

## 5.3 Real Behaviors Required

The system should detect a deliberately generated set of controlled security events such as:

- unexpected process execution;
- suspicious shell spawning;
- selected sensitive file access;
- abnormal outbound connection attempts;
- selected privilege-related behavior.

The exact kernel hooks are to be finalized during implementation, but the system must use genuine Linux kernel telemetry rather than prewritten log files pretending to be kernel events.

## 5.4 Real Enforcement

At least one action must change system behavior for real.

Examples include:

- process termination;
- denial of selected network behavior;
- workload quarantine;
- restriction through a real Linux/Kubernetes security control.

The enforcement path must be observable and repeatable.

## 5.5 Level-1 Demonstration

Example:

```text
Normal process
      ↓
Launches prohibited command
      ↓
eBPF detects event
      ↓
Agent classifies event
      ↓
Policy matched
      ↓
Process blocked/terminated
      ↓
Audit record generated
```

## 5.6 Level-1 Deliverables

- working Linux node;
- eBPF program(s);
- userspace agent;
- local event schema;
- policy engine;
- at least one enforcement mechanism;
- command-line monitoring interface;
- reproducible attack/test scripts;
- installation instructions;
- initial performance measurements.

## 5.7 Exit Criteria

Level 1 is complete when the same test can be executed repeatedly and produces the same security outcome within an explicitly measured tolerance.

A recorded demo is useful, but the coordinator should also be able to observe the behavior live.

## 5.8 Estimated Time

**3–5 weeks.**

---

# 6. Level 2 — Real Distributed Security Mesh

## 6.1 Objective

Level 2 introduces the project’s defining distributed component.

The target is multiple real Linux nodes that can securely exchange security evidence.

## 6.2 Minimum Topology

Three nodes are the preferred minimum:

```text
                 ┌──────────────┐
                 │    Node A    │
                 │ eBPF + Agent │
                 └──────┬───────┘
                        │
                  Secure Mesh
                   /          \
                  /            \
         ┌───────▼──────┐  ┌──▼─────────────┐
         │    Node B    │  │     Node C     │
         │ eBPF + Agent │  │  eBPF + Agent  │
         └──────────────┘  └────────────────┘
```

Nodes may initially be Linux VMs on the developer’s Mac, provided each VM has a real Linux kernel.

A Raspberry Pi 5 can later be introduced as a physical ARM64 node.

## 6.3 Distributed Requirements

Each node must be able to:

- establish an authenticated identity;
- establish peer trust according to the selected model;
- create security assertions;
- sign assertions;
- send assertions to peers;
- verify peer assertions;
- detect duplicate/replayed assertions;
- maintain local distributed security state;
- record received evidence;
- expose the state through the dashboard/API.

## 6.4 Security Assertion Model

A conceptual assertion should contain at least:

```text
Assertion ID
Node ID
Timestamp
Event/Assertion Type
Affected Workload Identity
Evidence Reference / Digest
Policy Version
Confidence / Severity
Sequence / Nonce
Signature
```

The final schema belongs to the later Data and Protocol specification.

## 6.5 Local vs Distributed Decisions

Level 2 must preserve the distinction:

### Local decision

```text
Immediate threat
      ↓
Local evidence sufficient
      ↓
Local containment
```

### Distributed decision

```text
Local observation
      ↓
Share evidence
      ↓
Peer verification / correlation
      ↓
Potential shared action
```

A node must not automatically receive unlimited authority merely because another node sends a message.

## 6.6 Level-2 Demonstration

A minimum demonstration:

```text
Node A detects event
      ↓
Node A creates signed assertion
      ↓
Node B receives assertion
      ↓
Node B verifies signature
      ↓
Node C receives assertion
      ↓
All nodes display consistent evidence state
```

The proof must involve actual network communication.

## 6.7 Level-2 Fault Demonstrations

At least one of the following must be tested:

- message loss;
- duplicate delivery;
- temporary node disconnection;
- delayed message;
- peer restart.

## 6.8 Exit Criteria

Level 2 is complete when the system demonstrates that distributed security evidence is real, authenticated, observable, and recoverable from basic faults.

## 6.9 Estimated Time

**4–6 weeks**, in addition to Level 1 dependencies.

---

# 7. Level 3 — Evaluation-Panel System

# 7.1 Status

**Level 3 is the official project-evaluation target.**

This is the version that should be displayed before the project evaluation panel.

It must be substantially more than a dashboard or simulation.

## 7.2 Panel-Level Definition

The panel should see a system that can perform the following complete loop:

```text
              REAL ATTACK / TEST ACTION
                       ↓
              REAL LINUX KERNEL EVENT
                       ↓
                  REAL eBPF
                       ↓
              REAL K-MeshShield AGENT
                       ↓
                REAL DETECTION
                       ↓
                LOCAL CONTAINMENT
                       ↓
              SIGNED SECURITY EVIDENCE
                       ↓
              REAL NETWORK PROPAGATION
                       ↓
              PEER VERIFICATION
                       ↓
             DISTRIBUTED CORRELATION
                       ↓
             DISTRIBUTED DECISION
                       ↓
              REAL SECURITY ACTION
                       ↓
                  AUDIT / GRAPH
```

## 7.3 Recommended Panel Topology

```text
                      K-MeshShield Dashboard
                              │
                   ┌──────────┴──────────┐
                   │                     │
              Linux Node A          Linux Node B
                   │                     │
                   │                     │
                eBPF + Agent          eBPF + Agent
                   │                     │
                   └──────────┬──────────┘
                              │
                         Linux Node C
                              │
                         eBPF + Agent
```

Optional:

```text
Raspberry Pi 5 = physical ARM node
MacBook = dashboard/orchestration/development host
```

## 7.4 Recommended Panel Scenario

### Stage 1 — Normal State

Show:

- all nodes online;
- normal policy state;
- no active threat;
- baseline communication.

### Stage 2 — Trigger Controlled Attack

Use a harmless, isolated test workload.

The test should produce a known security event such as:

```text
unexpected shell execution
      +
selected sensitive-file access
      +
selected suspicious outbound connection
```

### Stage 3 — Local Detection

Show the event arriving from the kernel observation layer.

### Stage 4 — Local Containment

Show the actual process/workload being restricted.

### Stage 5 — Evidence Creation

Show:

- assertion ID;
- node identity;
- event type;
- timestamp;
- signature status;
- evidence digest.

### Stage 6 — Distributed Propagation

Show Node B and Node C receiving the assertion.

### Stage 7 — Distributed Correlation

Demonstrate that a broader response depends on the defined policy/decision mechanism rather than blind trust in Node A.

### Stage 8 — Distributed Security Response

Show the resulting security state being applied where appropriate.

### Stage 9 — Recovery

Return the system to a clean test state and demonstrate recovery.

---

# 8. Level 3 Acceptance Criteria

The panel target is considered complete only when all mandatory conditions below are satisfied.

## 8.1 Real Hardware / Kernel Condition

At least one security node must use an actual Linux kernel.

## 8.2 Real eBPF Condition

At least one demonstrated security signal must originate from a functioning eBPF-based component.

## 8.3 Real Enforcement Condition

At least one demonstrated response must alter the behavior of a real process, workload, or network action.

## 8.4 Real Distributed Condition

At least two distinct security nodes must exchange actual security evidence over a network.

Three nodes are preferred for the panel demonstration.

## 8.5 Authentication Condition

Security assertions must be authenticated according to the implementation’s trust model.

## 8.6 Repeatability Condition

The same demonstration must be reproducible without manually editing event records during the demonstration.

## 8.7 Observability Condition

The panel must be able to understand:

- what happened;
- which node observed it;
- why the event was considered suspicious;
- how evidence moved;
- why the response occurred;
- what changed on the protected system.

## 8.8 Safety Condition

The demonstration must be conducted in isolated or intentionally controlled environments.

No demonstration should rely on attacking production systems or third-party infrastructure.

---

# 9. Level 3 Presentation Requirements

The panel presentation should be structured around the actual system rather than around slides alone.

Recommended sequence:

1. Problem statement.
2. Existing ecosystem.
3. K-MeshShield's proposed gap.
4. Architecture.
5. Live system topology.
6. Normal-state observation.
7. Controlled attack.
8. Local detection.
9. Local containment.
10. Distributed evidence propagation.
11. Peer verification.
12. Distributed response.
13. Metrics.
14. Known limitations.
15. Future research.

The presentation should never claim that the system has stronger guarantees than those actually measured.

---

# 10. Level 3 Backup Demonstration Strategy

Live demonstrations can fail because of networking, VM issues, kernel problems, or hardware problems.

Therefore, the project must prepare three evidence modes.

## Mode A — Live

Preferred.

Everything occurs during the panel.

## Mode B — Local fallback

If multi-node networking fails:

```text
Real Linux node
   ↓
Real eBPF
   ↓
Real detection
   ↓
Real enforcement
```

This preserves proof of the Level-1 system.

## Mode C — Recorded evidence

A pre-recorded complete demonstration may be shown only as supporting evidence, not as a substitute for the claim that the system is currently functional.

---

# 11. Level 4 — Real-World Experimental System

## 11.1 Objective

Level 4 transforms the panel system into a rigorous experimental platform.

The system should be capable of handling realistic faults, adversarial behaviors, and performance measurement.

It is not automatically a production enterprise security product.

It is a **real experimental security system with reproducible engineering and security behavior**.

## 11.2 Additional Capabilities

Level 4 should add, as feasible:

- persistent node identity;
- secure onboarding;
- key rotation;
- anti-replay protection;
- policy versioning;
- distributed-state recovery;
- node restart handling;
- network partition handling;
- fault injection;
- compromised-node testing;
- security-event replay testing;
- benchmark automation;
- audit integrity;
- controlled cluster scaling.

## 11.3 Heterogeneous Testbed

Preferred configuration:

```text
                  MacBook M3
               Development Host
                      │
           ┌──────────┼──────────┐
           │          │          │
           ▼          ▼          ▼
        Linux VM   Linux VM   Linux VM
           │
           │
           ▼
      Raspberry Pi 5
        ARM64 Node
           │
           ▼
     Optional Linux x86
       Cloud/Physical
```

The purpose of the heterogeneous setup is to test whether the security protocol depends on a homogeneous node environment.

## 11.4 Experimental Campaign

At minimum, run controlled experiments covering:

### Normal behavior

Measure baseline performance.

### Security event detection

Measure:

- detection latency;
- false positives;
- false negatives where a suitable test set exists.

### Distributed propagation

Measure:

- assertion transmission latency;
- verification time;
- state update latency.

### Node failure

Restart or remove a node and observe recovery.

### Network partition

Disconnect peers and observe whether local security continues functioning.

### Malicious evidence

Inject a deliberately invalid assertion and confirm that it is rejected according to the security model.

### Duplicate/replay attack

Replay an old assertion and verify that it is not accepted as a new event.

### Resource overhead

Measure CPU, memory, network and event-processing overhead.

---

# 12. Level 4 Completion Criteria

Level 4 is complete when the team can provide:

1. reproducible deployment instructions;
2. reproducible attack scenarios;
3. reproducible fault-injection scenarios;
4. measured security behavior;
5. measured performance behavior;
6. documented failure modes;
7. recovery evidence;
8. security limitations;
9. architecture diagrams matching the implementation;
10. versioned test configurations;
11. experiment results;
12. implementation source and documentation.

---

# 13. Level 4 Estimated Timeline

**Approximately 4–6 months total project duration**, assuming the team reaches Level 3 without major architectural rework.

A realistic progression is:

```text
Month 1
Architecture + Linux/eBPF foundation

Month 2
Real local security

Month 3
Distributed evidence mesh

Month 4
Panel-grade integration

Month 5
Fault injection + adversarial testing

Month 6
Benchmarking + documentation + final polish
```

This is a target rather than a guarantee. Difficulty in eBPF enforcement, Linux kernel compatibility, distributed state, or security protocol design can extend the schedule.

---

# 14. Level 5 — Research Extension

Level 5 exists only after Level 3 or Level 4 has been completed sufficiently.

It must never be allowed to delay the panel target.

Potential research directions include:

## 14.1 Byzantine Security Nodes

Ask:

> What happens when one or more security agents intentionally produce false evidence or malicious control proposals?

Potential investigations:

- Byzantine evidence validation;
- quorum decisions;
- trust weighting;
- conflicting observations;
- malicious policy proposals.

## 14.2 Partition-Aware Security

Ask:

> How should security decisions behave when nodes cannot communicate?

Possible properties:

- continue local enforcement;
- prevent unsafe global actions;
- preserve evidence for later reconciliation;
- reconcile safely after reconnect.

## 14.3 Distributed Security State

Investigate whether CRDT-like approaches are appropriate for selected classes of security knowledge.

Important distinction:

```text
Eventually consistent knowledge
        ≠
Strongly agreed irreversible action
```

## 14.4 Consensus-Backed Security Actions

Investigate whether stronger agreement is appropriate for high-impact actions such as:

- global identity revocation;
- cluster-wide quarantine;
- policy epoch changes.

Consensus should be introduced because a security guarantee requires it, not merely because consensus is available.

## 14.5 Formal Verification

Potentially model security state transitions using a formal method such as TLA+ or SMT-based verification.

## 14.6 Adaptive Trust

Develop a trust model in which nodes accumulate or lose confidence according to observed behavior and evidence quality.

## 14.7 Cross-Cluster Federation

Investigate communication between separately administered K-MeshShield domains.

## 14.8 Research Publication

If a clearly supported research contribution emerges, prepare:

- formal problem statement;
- prior-art comparison;
- threat model;
- algorithm/protocol description;
- proofs or arguments where applicable;
- benchmark methodology;
- reproducible artifacts;
- limitations.

---

# 15. Considerable Enhancement Policy

Enhancements are accepted only when the project satisfies the current mandatory level.

## Enhancement Priority Groups

### Tier A — High-value enhancements

1. Better attack correlation.
2. Partition-aware local operation.
3. Stronger node authentication.
4. Replay resistance.
5. Automated fault injection.
6. Improved evidence visualization.

### Tier B — Research-oriented enhancements

1. Byzantine evidence handling.
2. quorum-based response.
3. distributed trust scoring.
4. formal verification.
5. CRDT security-state experiments.

### Tier C — Advanced platform enhancements

1. Kubernetes Operator.
2. Cross-cluster federation.
3. Multi-architecture automated deployment.
4. Long-running benchmark platform.
5. production-grade configuration management.

---

# 16. Enhancement Entry Gate

An enhancement may enter active development only if all of the following are true:

```text
Current mandatory level complete
        AND
Critical bugs manageable
        AND
Core demonstration reproducible
        AND
Documentation current
        AND
Research/evaluation evidence captured
        AND
Remaining schedule has safety margin
```

If any condition fails, enhancement work stops and the team returns to the core project.

---

# 17. Recommended Project Calendar

The following schedule assumes a three-person technical team capable of working consistently throughout the project.

## Weeks 1–2 — Level 0

### Week 1

- architecture review;
- threat-model review;
- Linux fundamentals review;
- eBPF experiment setup;
- requirements freeze for Level 1.

### Week 2

- protocol draft;
- data model draft;
- initial proof-of-concept;
- test scenario definitions.

**Milestone M0:** Architecture Accepted.

---

## Weeks 3–5 — Level 1 Foundation

### Week 3

- Linux test environment;
- eBPF development environment;
- first kernel events;
- userspace event reader.

### Week 4

- event normalization;
- policy representation;
- local decision engine.

### Week 5

- first real enforcement action;
- logging;
- repeated attack/test runs;
- baseline performance measurement.

**Milestone M1:** Real Local Security Demonstration.

---

## Weeks 6–9 — Level 2 Distributed Mesh

### Week 6

- node identity;
- secure transport;
- peer registration.

### Week 7

- signed security assertions;
- validation;
- replay/duplicate handling.

### Week 8

- distributed state;
- evidence propagation;
- node restart behavior.

### Week 9

- network failure tests;
- multi-node demonstrations;
- dashboard integration.

**Milestone M2:** Real Distributed Security Mesh.

---

# 18. Weeks 10–14 — Level 3 Panel System

### Week 10

- integrated attack workflow;
- local containment;
- evidence generation.

### Week 11

- distributed correlation;
- distributed response.

### Week 12

- dashboard;
- visualization;
- end-to-end test.

### Week 13

- reproducibility testing;
- failure/fallback preparation;
- performance measurements.

### Week 14

- documentation;
- panel rehearsal;
- live-demo hardening;
- backup demonstration capture.

**Milestone M3:** Panel-Ready K-MeshShield.

---

# 19. Months 4–6 — Level 4 Experimental System

After Level 3, the project shifts from “make it work” to “prove what it does.”

Focus:

- adversarial testing;
- fault injection;
- partition experiments;
- resource measurements;
- multi-node scaling;
- heterogeneous hardware;
- repeatability;
- security analysis;
- research documentation.

**Milestone M4:** Experimental System Complete.

---

# 20. Weekly Team Allocation

For a three-person team, a possible division is:

## Member A — Kernel / Runtime Security

Owns:

- eBPF;
- Linux security events;
- enforcement;
- container/workload runtime behavior.

## Member B — Distributed Security / Protocol

Owns:

- node identity;
- communication;
- signed assertions;
- distributed state;
- failure behavior.

## Member C — Platform / Evaluation

Owns:

- Kubernetes/container environment;
- dashboard;
- deployment;
- attack harness;
- benchmark automation.

All members should understand the complete architecture.

Ownership is not isolation.

---

# 21. Shared Mandatory Knowledge by Level

| Knowledge | Level 0 | Level 1 | Level 2 | Level 3 | Level 4 |
|---|---:|---:|---:|---:|---:|
| Linux | Basic | Intermediate | Intermediate | Strong | Strong |
| Networking | Basic | Intermediate | Strong | Strong | Strong |
| Containers | Basic | Basic | Intermediate | Strong | Strong |
| Kubernetes | Optional | Basic | Intermediate | Strong | Strong |
| eBPF | Awareness | Strong | Strong | Strong | Advanced |
| Rust | Basic | Intermediate | Strong | Strong | Strong |
| Cryptography | Basic | Basic | Intermediate | Strong | Strong |
| Distributed systems | Basic | Basic | Intermediate | Strong | Advanced |
| Security testing | Basic | Intermediate | Strong | Strong | Advanced |
| Benchmarking | Awareness | Basic | Intermediate | Strong | Strong |

---

# 22. Completion Rules

The team must follow the following rules.

## Rule 1 — No hidden simulation

A simulated event may be used for unit testing, but a simulated event cannot be presented as proof of kernel-level detection.

## Rule 2 — No unsupported claims

If a property has not been tested, it must be labeled as a design intention or future work.

## Rule 3 — Every level has evidence

Completion requires artifacts such as:

- code;
- logs;
- test reports;
- screenshots where useful;
- recordings where useful;
- benchmark results;
- reproducible commands/configuration.

## Rule 4 — Lower-level stability precedes higher-level complexity

Do not add BFT, advanced CRDT logic, ML, or cross-cluster federation while the local enforcement loop remains unreliable.

## Rule 5 — Security-critical changes require regression testing

Changing policy, message validation, trust logic, or enforcement behavior requires rerunning the relevant test suite.

---

# 23. Project Completion Matrix

| Capability | L0 | L1 | L2 | L3 | L4 | L5 |
|---|---|---|---|---|---|---|
| Architecture | Required | Maintained | Maintained | Finalized | Refined | Research-grade |
| Real Linux | Optional | Required | Required | Required | Required | Required |
| eBPF | Concept | Real | Real | Real | Real | Real |
| Local detection | Simulated | Real | Real | Real | Real | Real |
| Local enforcement | No | Real | Real | Real | Real | Real |
| Node identity | Design | Basic | Required | Required | Hardened | Research-grade |
| Signed evidence | Design | Optional | Required | Required | Required | Advanced |
| Distributed evidence | Simulated | No | Real | Real | Real | Advanced |
| Distributed response | Design | No | Basic | Required | Hardened | Advanced |
| Fault testing | Design | Basic | Required | Required | Extensive | Research-grade |
| Adversarial testing | Design | Limited | Basic | Required | Extensive | Advanced |
| Dashboard | Mock | Optional | Basic | Required | Mature | Advanced |
| Heterogeneous testbed | Design | Optional | Optional | Recommended | Required | Required |
| Formal verification | Future | No | Optional | Optional | Optional | Research |
| Byzantine model | Future | No | No | Optional | Optional | Research |
| Cross-cluster federation | Future | No | No | No | Optional | Research |

---

# 24. Definition of “Working Project”

For K-MeshShield, a **working project** has a specific meaning.

It does not mean:

```text
A website opens
A dashboard shows green nodes
A graph displays fake events
A script prints “Attack detected”
```

It means:

```text
A real security event occurs on a real Linux system
        ↓
The kernel instrumentation observes it
        ↓
K-MeshShield interprets it
        ↓
The system takes a real security action
        ↓
Evidence is generated
        ↓
Evidence travels to another real node
        ↓
The peer verifies and processes it
        ↓
The distributed state changes appropriately
        ↓
Any required response changes real system behavior
```

This definition should govern every future milestone.

---

# 25. What Happens If the Team Runs Out of Time?

The fallback path is intentionally simple.

## If Level 0 is the only complete level

Submit the architecture/protocol work as a design-stage project, clearly labeled as such.

## If Level 1 is complete

Demonstrate a real single-node Linux security system.

## If Level 2 is complete

Demonstrate real distributed security evidence propagation.

## If Level 3 is complete

Use this as the official evaluation-panel project.

## If Level 4 is complete

Present the project as a full experimental security platform with quantitative validation.

## If Level 5 is reached

Treat it as a research extension and investigate publication or further development.

This means the project always has a defensible stopping point.

---

# 26. What Happens If the Team Finishes Early?

The priority order should be:

```text
1. Improve reliability
2. Improve security correctness
3. Improve measurements
4. Improve reproducibility
5. Add high-value enhancements
6. Explore research extensions
```

The team should **not** immediately add more features simply to make the architecture diagram larger.

A smaller system with strong evidence is better than a large system with unverified claims.

---

# 27. Recommended Final Project State

The preferred end-state is:

```text
                         K-MeshShield
                              │
          ┌───────────────────┴───────────────────┐
          │                                       │
     LOCAL SECURITY                         DISTRIBUTED SECURITY
          │                                       │
       eBPF                                     Identity
          │                                    Evidence
      Detection                                 Trust
          │                                      State
      Enforcement                               Response
          │                                       │
          └───────────────────┬───────────────────┘
                              │
                         Experimental
                           Evaluation
                              │
                ┌─────────────┼─────────────┐
                ▼             ▼             ▼
             Security     Performance    Resilience
             Testing      Benchmarking    Testing
```

The project should be able to answer three questions convincingly:

### Question 1
**Can it observe and respond to a real runtime security event?**

### Question 2
**Can independent nodes securely exchange and reason about security evidence?**

### Question 3
**Does the distributed design provide a measurable advantage under at least one realistic operating condition or failure mode?**

The third question is especially important for research.

If the distributed architecture cannot demonstrate an advantage over a simpler centralized baseline, the team must honestly document that result rather than assuming distributed architecture is automatically better.

---

# 28. Final Milestone Structure

```text
M0 — Architecture Accepted
        ↓
M1 — Real Local Security
        ↓
M2 — Real Distributed Evidence Mesh
        ↓
M3 — Panel-Ready System
        ↓
M4 — Experimental System
        ↓
M5 — Research Extension
```

### Minimum Project Success

**M1**

### Strong Project

**M2**

### Evaluation-Panel Target

**M3**

### Preferred Final Project

**M4**

### Research / Publication Target

**M5**

---

# 29. Coordinator Review Checklist

A coordinator reviewing this document should be able to answer “yes” to the following:

- Is there a clear minimum deliverable?
- Is there a clearly defined panel target?
- Is there a higher real-system target?
- Can the project be demonstrated on real machines?
- Is the project allowed to stop safely at an earlier level?
- Are future enhancements separated from mandatory work?
- Is there a realistic timeline?
- Are the main technical dependencies identified?
- Is the project measurable?
- Can the team prove whether the system works?
- Are security claims tied to actual experiments?
- Is there a defined path from academic prototype to research extension?

If any of these answers is “no,” the corresponding project document should be revised before implementation proceeds.

---

# 30. Relationship to Future Documents

This document defines **when and why** system capabilities are introduced.

It does not fully specify their internal implementation.

The following documents should provide that detail:

```text
DOC-05
System Architecture & Technical Design
        ↓
DOC-06
Threat Model, Security Model & Attack Catalogue
        ↓
DOC-07
Implementation, Technology Stack & Testbed Specification
        ↓
DOC-08
Validation, Benchmarking, Research & Enhancement Plan
```

Later engineering documents can then define:

```text
API & Protocol Specification
Data & Evidence Schema
Test & Attack Specification
Deployment & Operations Manual
Research Experiment Plan
Results & Benchmark Report
Final Demonstration Specification
```

---

# 31. Final Decision Baseline

The project should proceed with the following baseline assumption:

> **K-MeshShield is a staged real-system project whose official evaluation target is Level 3 and whose preferred final engineering target is Level 4. Level 5 is optional research work that is only activated after core completion.**

The project does not require every proposed advanced distributed-systems mechanism to be implemented from the beginning.

Instead, mechanisms such as CRDTs, consensus, Byzantine tolerance, adaptive trust, formal verification, and cross-cluster federation will be introduced only when the security or research problem demonstrates that they are necessary.

This keeps the project:

- buildable;
- measurable;
- defensible;
- demonstrable;
- extensible;
- research-oriented without pretending to be research before it has evidence.

---

## Document Status

**Current status:** Approved as the planned level structure pending coordinator feedback.  
**Next document:** DOC-05 — System Architecture & Technical Design.  
**Critical principle:** Build the smallest real system first, then earn complexity through demonstrated need.
