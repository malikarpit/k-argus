# K-MeshShield — Project Stats & Overview

> **Distributed Runtime Security and Autonomous Containment Mesh**

---

## 📋 Project Identity

| Field | Value |
|---|---|
| **Full Name** | K-MeshShield |
| **Type** | Academic Research & Engineering System |
| **Domain** | Cybersecurity × Distributed Systems × Linux Kernel |
| **Core Language** | Rust |
| **Kernel Tech** | eBPF (via Aya framework) |
| **Dashboard** | React + TypeScript + Vite |
| **Team Size** | 3 members |
| **Target Evaluation** | Level 3 (Panel Demo) |
| **Preferred Final** | Level 4 (Experimental System) |
| **Document Suite** | 25 specifications (DOC-01 → DOC-25) |

---

## 📊 Documentation Scale

| Metric | Value |
|---|---|
| **Total Documents** | 25 |
| **Total Lines** | 53,199 |
| **Total Size** | ~967 KB (~1 MB) |
| **Largest Doc** | DOC-05 — System Architecture (3,311 lines / 77.7 KB) |
| **Smallest Doc** | DOC-02 — Research Justification (318 lines / 23.7 KB) |
| **Avg Lines/Doc** | ~2,128 |

### Document Breakdown

| Document | Title | Lines | Size (KB) |
|---|---|---|---|
| DOC-01 | Master Project Specification | 345 | 25.6 |
| DOC-02 | Problem, Necessity & Research Justification | 318 | 23.7 |
| DOC-03 | System Requirements & Scope | 2,063 | 58.9 |
| DOC-04 | Multi-Level Deliverable Specification | 1,464 | 37.3 |
| DOC-05 | System Architecture & Technical Design | 3,311 | 77.7 |
| DOC-06 | Threat Model, Security & Attack Catalogue | 1,872 | 50.3 |
| DOC-07 | Implementation Stack & Testbed | 1,834 | 41.3 |
| DOC-08 | Validation, Benchmarking & Enhancement Plan | 2,851 | 47.9 |
| DOC-09 | API & Protocol Specification | 2,803 | 42.4 |
| DOC-10 | Data & Security Evidence Schema | 3,103 | 48.4 |
| DOC-11 | Test & Attack Specification | 2,927 | 39.9 |
| DOC-12 | Deployment & Operations Manual | 2,764 | 38.8 |
| DOC-13 | Research Experiment Plan | 2,542 | 39.1 |
| DOC-14 | Results & Benchmark Report Template | 1,402 | 24.7 |
| DOC-15 | Final Demonstration & Evaluation | 1,445 | 27.6 |
| DOC-16 | Development Roadmap, WBS & Time Estimation | 2,741 | 33.4 |
| DOC-17 | Repository Architecture & Module Structure | 2,024 | 30.0 |
| DOC-18 | Dev Environment & Hardware Feasibility | 1,834 | 29.3 |
| DOC-19 | Sensor Architecture (M0 Spec) | 1,526 | 23.2 |
| DOC-20 | Local Detection & Enforcement (M1 Spec) | 1,760 | 29.9 |
| DOC-21 | Security Assertion & Identity (M2 Spec) | 2,231 | 33.9 |
| DOC-22 | Peer Validation & Trust Boundaries (M3 Spec) | 2,489 | 40.3 |
| DOC-23 | Distributed Authorization & Quorum (M4 Spec) | 2,814 | 46.9 |
| DOC-24 | Integrated Level-3 Evaluation System | 2,346 | 43.8 |
| DOC-25 | Level-3 Roadmap & Sprint-0 Execution Plan | 2,390 | 32.7 |

---

## 🏗️ Multi-Level Architecture Overview

K-MeshShield is structured as a **6-level progressive system** where each level is a complete, demonstrable milestone. Higher levels build upon and require completion of lower levels.

```
                         ┌─────────────────────┐
                         │     Level 5          │  Research Extensions
                         │  (6–12+ months)      │  Byzantine, Formal Verification
                         └──────────┬───────────┘
                                    │
                         ┌──────────▼───────────┐
                         │     Level 4          │  Real-World Experimental System
                         │   (4–6 months)       │  Fault injection, Benchmarks
                         └──────────┬───────────┘
                                    │
                    ┌───────────────▼───────────────┐
                    │         Level 3               │  ★ EVALUATION TARGET ★
                    │      (10–14 weeks)            │  Full end-to-end live demo
                    └───────────────┬───────────────┘
                                    │
                         ┌──────────▼───────────┐
                         │     Level 2          │  Distributed Mesh Prototype
                         │    (4–6 weeks)       │  Multi-node evidence exchange
                         └──────────┬───────────┘
                                    │
                         ┌──────────▼───────────┐
                         │     Level 1          │  Real Local Security
                         │    (3–5 weeks)       │  eBPF detection + enforcement
                         └──────────┬───────────┘
                                    │
                         ┌──────────▼───────────┐
                         │     Level 0          │  Architecture Proof
                         │    (1–2 weeks)       │  Design validation
                         └─────────────────────┘
```

---

## 📈 Level-by-Level Analysis

### Scoring Legend

| Rating | Meaning |
|---|---|
| ⬜⬜⬜⬜⬜ | Very Low |
| 🟩⬜⬜⬜⬜ | Low |
| 🟩🟩⬜⬜⬜ | Moderate |
| 🟩🟩🟩⬜⬜ | High |
| 🟩🟩🟩🟩⬜ | Very High |
| 🟩🟩🟩🟩🟩 | Extreme |

---

### Level 0 — Architecture Proof

| Dimension | Rating | Notes |
|---|---|---|
| **Difficulty** | 🟩🟩⬜⬜⬜ Moderate | Requires strong conceptual understanding of distributed security, but no real code execution. |
| **Uniqueness** | 🟩⬜⬜⬜⬜ Low | Architecture documentation is standard practice. The framing as a distributed security mesh is distinctive. |
| **Feasibility** | 🟩🟩🟩🟩🟩 Extreme | Purely design-level. Simulation and mocked proofs are explicitly allowed. |
| **Risk** | 🟩⬜⬜⬜⬜ Low | No real system to break. Risk is only in poor design decisions propagating forward. |
| **Research Value** | 🟩🟩⬜⬜⬜ Moderate | Threat model and state-machine design have scholarly value if rigorous. |
| **Effort** | ~1–2 weeks | 10–18 person-hours |

**What's Delivered:** Component architecture, threat model, event lifecycle, security assertion structure, trust model draft, attack scenarios, state-machine definitions, interface definitions, test strategy.

**What's NOT Claimed:** No real attack blocking, no real Linux protection, no distributed containment.

---

### Level 1 — Real Local Security Prototype

| Dimension | Rating | Notes |
|---|---|---|
| **Difficulty** | 🟩🟩🟩⬜⬜ High | First real eBPF programming. Kernel verifier constraints, userspace agent, event pipeline, and a real enforcement mechanism. |
| **Uniqueness** | 🟩🟩⬜⬜⬜ Moderate | eBPF-based security monitoring exists (Tetragon, Falco). Uniqueness lies in the custom agent + assertion model. |
| **Feasibility** | 🟩🟩🟩🟩⬜ Very High | Well-documented eBPF ecosystem. Aya framework provides Rust bindings. Primary risk: kernel/toolchain compatibility. |
| **Risk** | 🟩🟩🟩⬜⬜ High | eBPF verifier complexity, kernel version dependencies, Aya maturity on ARM64. |
| **Research Value** | 🟩🟩⬜⬜⬜ Moderate | Building block — not novel by itself, but essential foundation. |
| **Effort** | ~3–5 weeks | 100–200 person-hours |

**Key Deliverables:**
- Working Linux node with eBPF programs
- Userspace security agent (Rust)
- Local event schema + policy engine
- At least one real enforcement mechanism (process kill, network deny, quarantine)
- Reproducible attack/test scripts
- Initial performance measurements

**Detected Events:** Process execution, suspicious shell spawning, sensitive file access, abnormal outbound connections, privilege-related behavior.

---

### Level 2 — Real Distributed Security Mesh

| Dimension | Rating | Notes |
|---|---|---|
| **Difficulty** | 🟩🟩🟩🟩⬜ Very High | Introduces cryptographic identity, signed assertions, authenticated peer mesh, distributed state, and replay protection across real network nodes. |
| **Uniqueness** | 🟩🟩🟩🟩⬜ Very High | This is where K-MeshShield separates from existing tools. No major open-source project treats runtime security evidence as a first-class distributed, authenticated object. |
| **Feasibility** | 🟩🟩🟩⬜⬜ High | Technically achievable with Ed25519 + mTLS + structured message transport. Complexity lies in correct replay/freshness handling and state reconciliation. |
| **Risk** | 🟩🟩🟩🟩⬜ Very High | Distributed protocol ambition, message ordering, duplicate handling, partition behavior, key lifecycle management. |
| **Research Value** | 🟩🟩🟩🟩⬜ Very High | Core research contribution area: authenticated evidence exchange under partial trust. |
| **Effort** | ~4–6 weeks | 150–300 person-hours |

**Key Deliverables:**
- 3+ real Linux nodes (VMs or physical)
- Authenticated node identity (Ed25519)
- Signed security assertions with anti-replay
- Peer-to-peer verified evidence exchange
- Local vs distributed decision separation
- Basic fault handling (message loss, duplicate, peer restart)

**Minimum Topology:**
```
       Node A (eBPF + Agent)
            │
      Secure Mesh
       /         \
 Node B          Node C
(eBPF + Agent)  (eBPF + Agent)
```

---

### Level 3 — Evaluation-Panel System ⭐ PRIMARY TARGET

| Dimension | Rating | Notes |
|---|---|---|
| **Difficulty** | 🟩🟩🟩🟩🟩 Extreme | Complete end-to-end system: kernel event → detection → local containment → signed evidence → network propagation → peer verification → distributed correlation → distributed decision → real enforcement → audit trail. |
| **Uniqueness** | 🟩🟩🟩🟩🟩 Extreme | No existing open-source or academic project demonstrates this full chain as a live, working system with real kernel enforcement and distributed security evidence. |
| **Feasibility** | 🟩🟩🟩⬜⬜ High | All building blocks exist. The integration challenge is the primary risk — connecting every layer into a reliable, reproducible demo. |
| **Risk** | 🟩🟩🟩🟩🟩 Extreme | Integration complexity, timing issues, demo reliability, scope creep from optional features consuming the schedule. |
| **Research Value** | 🟩🟩🟩🟩🟩 Extreme | First reproducible demonstration of distributed runtime-security evidence and containment. |
| **Effort** | ~10–14 weeks total | 400–700+ person-hours (cumulative) |

**Panel Demonstration Flow (8 Steps):**

| Step | Action | Proof Required |
|---|---|---|
| 1 | Normal state — 3+ nodes operational | Live node/status view |
| 2 | Trigger — controlled malicious action | Actual process/network/file action |
| 3 | Kernel observation — eBPF captures event | Recorded event with timestamp + node ID |
| 4 | Local response — agent contains locally | Blocked/terminated behavior observed |
| 5 | Evidence propagation — signed assertion sent | Verified message/event log on peers |
| 6 | Distributed correlation — peers combine evidence | Visible decision/evidence graph |
| 7 | Wider containment — enforcement on another node | Actual policy/enforcement effect |
| 8 | Recovery — system returns to valid state | Recovery state + audit log |

---

### Level 4 — Real-World Experimental System

| Dimension | Rating | Notes |
|---|---|---|
| **Difficulty** | 🟩🟩🟩🟩🟩 Extreme | Adds controlled fault injection, network partitions, compromised-node simulation, false evidence attacks, replay attempts, policy conflicts, and systematic benchmarking. |
| **Uniqueness** | 🟩🟩🟩🟩🟩 Extreme | Experimental adversarial evaluation of a distributed security system under realistic failure conditions — very rare in academic projects. |
| **Feasibility** | 🟩🟩🟩⬜⬜ High | Requires Level 3 stability first. Fault injection and partition testing are well-understood techniques. |
| **Risk** | 🟩🟩🟩🟩⬜ Very High | Time pressure after Level 3. Experimental results may invalidate design assumptions. |
| **Research Value** | 🟩🟩🟩🟩🟩 Extreme | Publication-quality experimental results comparing distributed vs centralized security under adversarial conditions. |
| **Effort** | ~4–6 months total | 600–1000+ person-hours (cumulative) |

**Additional Capabilities:**
- Fault injection framework
- Network partition simulation
- Compromised-node experiments
- False evidence injection testing
- Performance benchmarking suite
- Recovery and reconciliation validation
- Multi-architecture testing (ARM64 + x86)

---

### Level 5 — Research Extensions (Optional)

| Dimension | Rating | Notes |
|---|---|---|
| **Difficulty** | 🟩🟩🟩🟩🟩 Extreme | Advanced distributed systems theory applied to security: Byzantine fault tolerance, formal verification, CRDT convergence, federation. |
| **Uniqueness** | 🟩🟩🟩🟩🟩 Extreme | Publication-grade original research territory. |
| **Feasibility** | 🟩🟩⬜⬜⬜ Moderate | Each extension is individually feasible but collectively exceeds project scope. Selective pursuit recommended. |
| **Risk** | 🟩🟩🟩🟩🟩 Extreme | Unbounded scope. Must never delay Level 3 or Level 4. |
| **Research Value** | 🟩🟩🟩🟩🟩 Extreme | Frontier research contributions if completed rigorously. |
| **Effort** | ~6–12+ months | 1000+ person-hours |

**12 Candidate Enhancements:**

| ID | Enhancement | Priority |
|---|---|---|
| E1 | CRDT-based distributed security knowledge | High |
| E2 | Byzantine-resistant evidence handling | Very High |
| E3 | Threshold/quorum-backed global containment | High |
| E4 | Adaptive node trust scoring | Medium-High |
| E5 | Partition-aware autonomous security mode | Very High |
| E6 | Cross-cluster federation | Medium |
| E7 | Formal verification (TLA+/SMT) | Medium-High |
| E8 | Advanced attack correlation (ML-assisted) | Low |
| E9 | Kubernetes operator / DaemonSet packaging | Medium |
| E10 | Real-time attack graph visualization | Medium |
| E11 | Multi-architecture benchmark suite | Medium |
| E12 | Production-oriented packaging | Medium |

---

## 🔬 Comparative Summary Matrix

| Dimension | L0 | L1 | L2 | L3 ⭐ | L4 | L5 |
|---|---|---|---|---|---|---|
| **Difficulty** | ⬛⬛⬜⬜⬜ | ⬛⬛⬛⬜⬜ | ⬛⬛⬛⬛⬜ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬛ |
| **Uniqueness** | ⬛⬜⬜⬜⬜ | ⬛⬛⬜⬜⬜ | ⬛⬛⬛⬛⬜ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬛ |
| **Feasibility** | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬜ | ⬛⬛⬛⬜⬜ | ⬛⬛⬛⬜⬜ | ⬛⬛⬛⬜⬜ | ⬛⬛⬜⬜⬜ |
| **Risk** | ⬛⬜⬜⬜⬜ | ⬛⬛⬛⬜⬜ | ⬛⬛⬛⬛⬜ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬜ | ⬛⬛⬛⬛⬛ |
| **Research Value** | ⬛⬛⬜⬜⬜ | ⬛⬛⬜⬜⬜ | ⬛⬛⬛⬛⬜ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬛ | ⬛⬛⬛⬛⬛ |
| **Real Machines?** | Optional | Yes | Yes | Yes | Yes | Yes |
| **Real Enforcement?** | No | Yes | Local | Full | Full | Full |
| **Distributed?** | No | No | Yes | Yes | Yes | Yes |
| **Duration** | 1–2 wk | 3–5 wk | 4–6 wk | 10–14 wk | 4–6 mo | 6–12+ mo |

---

## 🧰 Technology Stack

### Core Implementation

| Layer | Technology | Rationale |
|---|---|---|
| Systems Language | **Rust** | Memory-safe systems programming; covers agent, crypto, networking, concurrency |
| Async Runtime | **Tokio** | Industry-standard Rust async runtime |
| API Framework | **Axum** | Rust web framework by Tokio team |
| Kernel Instrumentation | **eBPF via Aya** | Rust-native eBPF development |
| Cryptographic Identity | **Ed25519** | Fast, secure public-key signatures |
| Transport Security | **TLS 1.3 / mTLS** | Mutual authentication between nodes |
| Hashing | **SHA-256 or BLAKE3** | Evidence integrity |
| Serialization | **serde + serde_json** | With deterministic canonicalization for signatures |
| Logging | **tracing** | Structured logging |
| Dashboard | **React + TypeScript + Vite** | Modern frontend stack |
| Containers | **Docker / containerd** | OCI-compatible |
| Orchestration | **Kubernetes / k3s / kind** | Level 2+ integration |
| CI | **GitHub Actions** | Automated builds and tests |
| Testing | **Rust unit/integration + shell/Python** | Multi-layer test strategy |

### Hardware & Testbed

| Environment | Role |
|---|---|
| Apple Silicon Mac | Development, orchestration, dashboard, VM hosting |
| Linux VMs | Primary eBPF agent development and multi-node testing |
| Raspberry Pi 5 | Physical ARM64 node for heterogeneous testing |
| Optional x86 Linux/Cloud VM | Architecture diversity and scale testing |

---

## 🔐 Security Architecture Highlights

### Core Security Principle

> **Local evidence may justify local protection; wider-impact security actions require stronger evidence and stronger authorization than a single node should possess on its own.**

### Security Objectives (10 Defined)

| ID | Objective |
|---|---|
| SO-001 | Workload Protection |
| SO-002 | Evidence Integrity |
| SO-003 | Evidence Freshness |
| SO-004 | Action Authorization |
| SO-005 | Compromised-Node Resilience |
| SO-006 | Partition-Aware Security |
| SO-007 | Auditability |
| SO-008 | Fail-Safe Behavior |
| SO-009 | Separation of Privilege |
| SO-010 | Research Measurement |

### The Central Security Paradox

> *A distributed security system faces a paradox: local nodes must be trusted enough to protect themselves, but not trusted so much that a compromised node can dictate security decisions for every other node.*

### End-to-End Security Pipeline

```
Observation → Evidence → Assertion → Corroboration → Authorized Action → Enforcement
```

---

## 🔬 Research Dimensions

### 7 Core Research Questions

| ID | Question | Primary Evidence |
|---|---|---|
| RQ1 | Can authenticated assertions propagate without increasing local detection overhead? | CPU, memory, event rate, latency |
| RQ2 | Can distributed evidence improve confidence in multi-stage attacks? | Detection precision, false positives |
| RQ3 | How to divide local autonomous vs globally coordinated actions? | Safety analysis, attack experiments |
| RQ4 | What happens to containment during network partitions? | Fault-injection experiments |
| RQ5 | How does a compromised node affect the mesh? | Adversarial-node experiments |
| RQ6 | What is the performance cost of distributed evidence? | Throughput, latency, bandwidth, CPU |
| RQ7 | When does this architecture beat centralized response? | Comparative scenario evaluation |

### 5 Falsifiable Hypotheses

| ID | Hypothesis | Falsified If... |
|---|---|---|
| H1 | Distributed evidence improves multi-node attack confidence | Correlation doesn't improve precision/recall |
| H2 | Local-first containment works during connectivity loss | Loss of connectivity stops security response |
| H3 | Authenticated evidence limits compromised-node damage | Single malicious node can force global containment |
| H4 | Coordination overhead is acceptable | CPU/network costs dominate the workload |
| H5 | Bounded action policy reduces false containment | Decision logic doesn't improve safety |

---

## ⏱️ Effort Estimation Summary

### Total Estimated Person-Hours by Work Package

| WBS Area | Min Hours | Max Hours |
|---|---|---|
| 0. Project Control | 12 | 22 |
| 1. Development Environment | 28 | 60 |
| 2. Kernel/Sensor Layer | 58 | 126 |
| 3. Event Pipeline | 32 | 68 |
| 4. Detection Layer | 48 | 106 |
| 5. Local Enforcement | 38 | 86 |
| 6. Identity & Cryptography | 40 | 80 |
| 7. Evidence Assertion Layer | 36 | 72 |
| 8. Secure Mesh Transport | 50 | 122 |
| 9. Peer Validation | 32 | 72 |
| 10. Policy & Authority | 52 | 104 |
| 11. Distributed Action | 48 | 106 |
| 12. State & Audit | 44 | 104 |
| 13. API | 36 | 76 |
| 14. Dashboard | 68 | 144 |
| 15. Integration | 80 | 190 |
| 16. Testing | 90 | 220 |
| **Total (Level 3)** | **~792** | **~1,758** |

### Calendar Timeline

| Scenario | Duration |
|---|---|
| **Minimum Aggressive** | 8–10 weeks |
| **Realistic** | 12–16 weeks |
| **Comfortable** | 16–22 weeks |
| **+ Level 4 Experiments** | +3–6 additional weeks |

---

## ⚠️ Risk Register

| Risk | Impact | Mitigation |
|---|---|---|
| eBPF complexity exceeds expectations | 🔴 High | Start with narrow event set and one enforcement mechanism |
| Distributed protocol becomes too ambitious | 🔴 High | Freeze minimal signed-message protocol before CRDT/consensus |
| Dashboard consumes engineering time | 🟡 Medium | Treat as thin observability layer, not the core system |
| Kubernetes integration delays core loop | 🔴 High | Complete Linux-node prototype first |
| Research novelty overstated | 🔴 High | DOC-02 literature/prior-art verification required |
| Hardware compatibility (Mac/ARM) | 🟡 Medium | Use Linux VMs; Mac is orchestration only |
| Stretch features consume schedule | 🔴 High | Enhancements gated behind Level 3/4 completion |

---

## 🎯 Success Criteria (Level 3 Minimum)

| Criterion | Minimum Expectation |
|---|---|
| Real kernel observation | ≥1 security-relevant behavior observed from real Linux kernel/eBPF |
| Real local enforcement | ≥1 policy/action produces measurable real security effect |
| Authenticated messaging | Peer nodes authenticate and verify security assertions |
| Distributed evidence | ≥2 nodes contribute/validate evidence for a broader decision |
| Distributed containment | Wider action changes enforcement beyond initially affected node |
| Auditability | Events traceable from observation → decision → enforcement |
| Reproducibility | Main scenario repeatable using documented setup/scripts |
| Performance measurement | Latency, CPU/memory overhead, message volume measured |

---

## 🧭 Decision Gates (Should We Continue?)

| Gate | Question | Pass Condition |
|---|---|---|
| G1 | Can we observe real runtime events? | Reliable real Linux event capture in repeatable tests |
| G2 | Can we perform safe local containment? | Containment without unstable side effects |
| G3 | Can nodes authenticate and exchange evidence? | Messages authenticated, integrity-protected, replay-resistant |
| G4 | Does distributed evidence add value? | ≥1 scenario shows measurable advantage over local-only baseline |
| G5 | Can the system survive a selected failure? | Guarantees hold during tested partition or node failure |
| G6 | Is overhead acceptable? | Measured overhead within defined thresholds |
| G7 | Is the research gap defensible? | Literature analysis identifies scoped unanswered question |

---

## 🌍 Competitive Landscape

K-MeshShield acknowledges that it does **not** replace existing tools. Here is how it positions relative to the ecosystem:

| Existing System | What It Already Solves | What K-MeshShield Investigates |
|---|---|---|
| **Cilium** | Identity-aware networking, eBPF-based network policy enforcement | Distributed security *evidence* exchange and *containment decisions* beyond network policy |
| **Tetragon** | Real-time eBPF security observability and runtime enforcement | How security assertions from multiple independent agents can be *authenticated, correlated, and converted into wider actions* |
| **Falco** | Runtime threat detection via kernel events | Whether *distributed evidence* from multiple nodes improves confidence vs single-node detection |
| **Kubernetes NetworkPolicy** | Pod communication control | Runtime *behavior-based* security decisions that go beyond allowed communication paths |
| **Commercial EDR/XDR** | Enterprise endpoint detection and response | Distributed containment under *partial trust, partitions, and compromised nodes* |

### K-MeshShield's Differentiating Question

> *How should security evidence and containment decisions be distributed, authenticated, correlated, and made resilient to node compromise, connectivity loss, or centralized-control failure?*

---

## 🎓 Learning & Engineering Coverage

This project uniquely spans **8 core CS/cybersecurity domains** in a single integrated system:

| Domain | K-MeshShield Application |
|---|---|
| **Operating Systems** | Processes, syscalls, namespaces, capabilities, kernel hooks |
| **Cybersecurity** | Threat modeling, runtime detection, containment, attack simulation |
| **Networking** | Secure node communication, message delivery, partitions |
| **Cryptography** | Identity, signatures, integrity, anti-replay |
| **Distributed Systems** | State, convergence, failures, consistency, coordination |
| **Systems Programming** | Rust, memory safety, concurrency, performance |
| **Cloud/Container Security** | Kubernetes workloads, node-level enforcement |
| **Research Methodology** | Hypotheses, baselines, metrics, reproducible experiments |

---

## 📐 Milestone Architecture (Implementation Milestones M0–M4)

| Milestone | Name | Proves |
|---|---|---|
| **M0** | Sensor & Event Pipeline | Real host activity → Real sensor → SecurityEvent |
| **M1** | Local Detection & Enforcement | SecurityEvent → Detection → Bounded Local Action → Independent Verification |
| **M2** | Security Assertion & Identity | Detection → Cryptographic Assertion → Signed Evidence |
| **M3** | Peer Validation & Trust | Signed Evidence → Peer Exchange → Trust Boundary → Accept/Reject/Defer |
| **M4** | Distributed Authorization & Quorum | Validated Evidence → Quorum/Policy → Authorized Distributed Action → Remote Enforcement |

### Complete Chain (Level 3 Demo)

```
REAL ATTACK / TEST ACTION
         ↓
REAL LINUX KERNEL EVENT
         ↓
REAL eBPF CAPTURE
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

---

## 🏷️ Key Project Rules

1. **No technology is mandatory** merely because it appears in an early diagram — it must earn inclusion through requirements or experiments.
2. **No research novelty claim is final** until literature and prior-art review is completed.
3. **Level 3 scope is protected** — stretch features cannot delay the panel deliverable.
4. **Every security claim must map** to a test or measurement.
5. **Every architecture decision** records the alternative considered and reason for rejection.
6. **A higher level may only be declared complete** when the lower level has been demonstrated with reproducible evidence.
7. **Build a real system** — not a simulated dashboard-only demonstration.

---

*Generated from analysis of the K-MeshShield 25-document specification suite (DOC-01 → DOC-25). All data points are sourced directly from the project specifications.*
