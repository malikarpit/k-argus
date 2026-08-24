# K-MeshShield
## PROBLEM, NECESSITY & RESEARCH JUSTIFICATION
### DOC-02 | Master Project Document Suite

Version 1.0 | 23 August 2026

**Purpose: establish, with explicit boundaries, why K-MeshShield is worth building, what problem is already solved by current systems, what remains unresolved, and what research questions the project can legitimately investigate.**

# Document Control and Relationship to DOC-01

This document is subordinate to DOC-01 (K-MeshShield Master Project Specification) and provides the evidence and reasoning needed to justify the project. It does not freeze the final implementation architecture. Technology choices such as CRDT, Raft, BFT, gossip, or a specific transport remain implementation hypotheses until the threat model, requirements, and experiments establish that they are necessary.

| **Field** | **Value** |
|----|----|
| Document ID | K-MeshShield-DOC-02 |
| Document title | Problem, Necessity & Research Justification |
| Parent document | DOC-01 Master Project Specification |
| Status | Baseline / coordinator review |
| Review point | Before Level 1 implementation is frozen |
| Research claim status | No novelty claim is treated as established until prior-art verification is completed |

# 1. Executive Justification

K-MeshShield is worth pursuing because it addresses a real security problem at the intersection of two mature areas: Linux/runtime security and distributed systems. Existing products and platforms already provide strong local runtime detection, kernel-level enforcement, identity-aware network policy, and centralized security operations. The project therefore cannot be justified by merely saying “eBPF can detect attacks” or “Kubernetes needs better security.” Those capabilities already exist.

The project is justified only if it investigates a narrower question: how security evidence generated independently by multiple compute nodes can be authenticated, shared, correlated, and converted into wider containment decisions when nodes may be partially compromised and when centralized connectivity or control cannot always be assumed.

This changes the project from “another eBPF security monitor” into an experimental study of distributed security decision-making. The distinction is the central justification for the project.

# 2. The Real-World Problem

## 2.1 Distributed infrastructure changes the security boundary

Modern cloud-native systems are distributed across multiple nodes, clusters, regions, and sometimes different infrastructure providers. Kubernetes already provides a control-plane model for distributing desired state, while systems such as Cilium implement identity-aware networking and policy enforcement across cluster nodes. Cilium documentation states that Kubernetes can distribute policy to all nodes and that Cilium applies those policies at the node level. \[R1\]\[R2\]

Runtime security follows a related but different path. Tetragon, for example, provides eBPF-based security observability and runtime enforcement for process execution, system calls, I/O, file and network activity, with Kubernetes-aware workload identity. \[R3\] Falco similarly provides runtime threat detection using kernel event sources including modern eBPF instrumentation. \[R4\]

These systems are strong precisely because they establish reliable, repeatable local enforcement mechanisms. The open question for K-MeshShield is what should happen when the security decision itself becomes distributed.

## 2.2 The central security dilemma

**A distributed security system faces a paradox: local nodes must be trusted enough to protect themselves, but not trusted so much that a compromised node can dictate security decisions for every other node.**

Suppose Node A observes behavior consistent with credential theft. There are three possible reactions: trust A and propagate a cluster-wide block immediately; ignore A and wait for a central security system; or treat A’s observation as authenticated but incomplete evidence that other nodes can independently validate and correlate. K-MeshShield is designed to explore the third model.

| **Approach** | **Strength** | **Weakness / research question** |
|----|----|----|
| Centralized security decision | Simple global policy; easy governance | Central controller, connectivity, or control-plane failure can delay or prevent response |
| Local-only enforcement | Fast containment; no dependency on network | Cannot easily establish cluster-wide context; may miss distributed attack patterns |
| K-MeshShield hypothesis | Local containment + distributed evidence + bounded global actions | Introduces trust, consistency, false-evidence, replay, partition, and coordination problems |

# 3. Existing Systems and What They Already Solve

K-MeshShield must be positioned relative to existing systems rather than pretending the broader problem is untouched. The current ecosystem provides several mature building blocks.

## 3.1 Kubernetes NetworkPolicy

Kubernetes NetworkPolicy is the standard baseline for network-level isolation of pods. It addresses allowed communication paths, but it is not a complete runtime-security or distributed evidence system. The Kubernetes documentation defines NetworkPolicy as a way to control network communication for pods; K-MeshShield operates at a different layer by investigating runtime behavior and security evidence. \[R5\]

## 3.2 Cilium

Cilium extends Kubernetes networking with identity-aware policy, Layer 3/4 and selected Layer 7 enforcement, host policy capabilities, and cluster-mesh functionality. Its documentation explicitly describes policy distribution through Kubernetes and enforcement on each cluster node. \[R1\]\[R2\]\[R6\] This means “distributed policy enforcement” alone is not a sufficient novelty claim for K-MeshShield.

## 3.3 Tetragon

Tetragon provides real-time eBPF security observability and runtime enforcement, including inline enforcement in the kernel and actions such as overriding a function result or terminating a process. \[R3\]\[R7\] It is therefore a direct baseline for K-MeshShield’s local sensor and enforcement layer.

## 3.4 Falco

Falco is another established runtime security approach centered on security-relevant kernel events and rule-based detection. Its documentation describes kernel event sources and eBPF-based instrumentation. \[R4\] K-MeshShield should be capable of being compared against this class of system for local detection and overhead.

## 3.5 Central SIEM / XDR / SOC workflows

Most enterprise security operations aggregate telemetry into centralized or logically centralized analysis systems and use orchestration to drive response. These systems provide important advantages in governance, correlation, and analyst visibility. K-MeshShield is not intended to replace them. Its narrower question is whether some security decisions can remain effective even when a central security path is delayed, partitioned, or itself an unreliable dependency.

# 4. What Is Actually New Here?

At the current project stage, “new” must be treated as a research hypothesis, not a conclusion. The strongest candidate for investigation is the intersection shown below.

**Candidate research gap: distributed, authenticated runtime-security evidence and partition-aware containment decisions among partially trusted nodes.**

| **Capability** | **Existing ecosystem** | **K-MeshShield investigation** |
|----|----|----|
| Kernel/runtime observation | Strongly established (eBPF, Tetragon, Falco) | Use as baseline rather than novelty claim |
| Network microsegmentation | Strongly established (Kubernetes NetworkPolicy, Cilium) | Use as complementary enforcement layer |
| Centralized correlation | Widely established (SIEM/XDR/SOC) | Use as comparison point |
| Authenticated node identity | Established security practice | Needed foundation for evidence exchange |
| Distributed security evidence | Pieces exist across many systems | Investigate evidence semantics, authenticity, anti-replay and correlation |
| Partition-aware autonomous response | Not yet established as a single K-MeshShield capability | Primary research direction |
| Compromised security-node resistance | Relevant to the trust model | Primary security challenge |
| Quorum-backed high-impact containment | Distributed systems provides mechanisms | Investigate only where threat model requires it |

# 5. Why Build It If Systems Already Exist?

## 5.1 The project has value even if it does not replace existing products

A research and engineering project does not need to replace an industry platform to be valuable. K-MeshShield can provide value by testing an architectural hypothesis, producing a reproducible open implementation, measuring trade-offs, and identifying conditions under which a distributed security approach is preferable to a centralized one.

## 5.2 Value as a systems-security engineering project

The project combines real Linux kernel instrumentation, systems programming, cryptographic authentication, distributed communication, fault handling, container isolation, and measurable security response. The resulting artifact demonstrates how these layers interact in a working system rather than as isolated course exercises.

## 5.3 Value as research

The project creates a testable research surface. Instead of asking whether distributed security sounds useful, the team can measure whether distributed evidence propagation reduces response delay under selected failures, how much false evidence increases false containment, and what overhead is imposed by authentication and coordination.

## 5.4 Value as a future product concept

A product direction becomes more credible in environments where continuous central connectivity cannot be assumed or where autonomous local response is important: edge deployments, industrial or remote compute, multi-cluster systems, high-assurance infrastructure, and hybrid environments. The project should not claim market fit until these environments are evaluated against actual deployment constraints.

# 6. When and Where Could K-MeshShield Be Useful?

| **Environment** | **Why the problem matters** | **Potential K-MeshShield role** | **Priority** |
|----|----|----|----|
| Kubernetes / cloud-native clusters | Fast-moving workloads and high event volume | Distributed runtime evidence + containment coordination | High |
| Edge computing | Intermittent connectivity or limited central reachability | Local-first protection with delayed synchronization | Very high |
| Remote / industrial compute | Availability and local autonomy can be safety-critical | Local containment with bounded peer coordination | High |
| Multi-cluster / hybrid cloud | Security state spans more than one administrative domain | Evidence federation and policy/containment exchange | Medium-high |
| Research testbeds | Need reproducible experiments in distributed adversarial behavior | Experimental platform for security/distributed-systems research | Very high |
| Typical office endpoint fleet | Mature EDR/XDR products already exist | Limited advantage unless a specific gap is identified | Low initially |

# 7. The Core Research Problem

The central research problem is deliberately narrower than the full K-MeshShield product vision:

**How can multiple runtime-security nodes exchange trustworthy evidence and make bounded containment decisions when some nodes may be compromised and network connectivity may be delayed or partitioned?**

## 7.1 Research dimensions

- Evidence authenticity: Can another node prove which node observed an event and whether the observation was altered?

- Evidence freshness: Can replayed or delayed observations be detected and prevented from triggering stale actions?

- Evidence trust: How should the system treat evidence from a node that may itself be compromised?

- Local versus global action: Which actions can safely be autonomous and which require additional evidence or quorum?

- Partition behavior: What security guarantees remain when nodes temporarily cannot communicate?

- Convergence: How quickly can nodes arrive at compatible security state after communication is restored?

- Safety versus availability: How much false containment is acceptable to prevent successful lateral movement?

- Overhead: What CPU, memory, network, and latency costs are introduced by distributed evidence handling?

# 8. Research Questions

| **ID** | **Research question** | **Primary evidence** |
|----|----|----|
| RQ1 | Can authenticated runtime-security assertions be propagated between Linux nodes without materially increasing local detection overhead? | CPU, memory, event rate, propagation latency |
| RQ2 | Can distributed evidence improve confidence in multi-stage attacks compared with a node acting alone? | Detection/containment precision, false positives |
| RQ3 | How should security actions be divided into local autonomous actions and globally coordinated actions? | Safety analysis and controlled attack experiments |
| RQ4 | What happens to containment guarantees during network partitions? | Fault-injection experiments |
| RQ5 | How does a compromised security node affect the mesh, and what constraints limit false global actions? | Adversarial-node experiments |
| RQ6 | What is the performance cost of signed evidence exchange and distributed state maintenance? | Throughput, latency, bandwidth, CPU, memory |
| RQ7 | Under what deployment conditions does this architecture provide a meaningful advantage over centralized response? | Comparative scenario evaluation |

# 9. Hypotheses and Falsification Criteria

The project should use hypotheses that can fail. A result is valuable even if the hypothesis is rejected.

| **Hypothesis** | **Expected result** | **Can be falsified if…** |
|----|----|----|
| H1 | Distributed evidence improves confidence for attacks spanning multiple nodes. | Correlation does not improve precision/recall or adds unacceptable delay. |
| H2 | Local-first containment remains effective during temporary loss of central connectivity. | Loss of connectivity causes security response to stop or becomes unsafe. |
| H3 | Authenticated evidence reduces the ability of one compromised node to force unjustified global actions. | A single malicious node can repeatedly trigger high-impact global containment. |
| H4 | The coordination overhead is acceptable for the selected event rates. | CPU/network costs dominate the workload or security agent. |
| H5 | A bounded action policy can reduce false containment compared with “trust every node” behavior. | The added decision logic does not measurably improve safety. |

# 10. What K-MeshShield Is Not

- It is not a replacement for Tetragon, Falco, Cilium, Kubernetes NetworkPolicy, SIEM, XDR, EDR, or a SOC.

- It is not a new eBPF runtime security framework merely because it uses eBPF.

- It is not automatically a blockchain project. A ledger or blockchain must only be introduced if experiments prove an actual requirement.

- It is not a promise that a compromised node can never cause harm. The threat model must define what a compromised node can do and what the system can prevent.

- It is not production-ready enterprise security at the evaluation-panel stage.

- It is not permitted to claim “novel research” solely from architecture diagrams; novelty requires literature and prior-art analysis.

# 11. Research Scope and Boundaries

## 11.1 In scope

- Linux runtime-security telemetry and enforcement.

- eBPF-based observation and selected enforcement mechanisms.

- Structured security assertions derived from low-level events.

- Cryptographic node identity and authenticated evidence.

- Peer-to-peer or controlled node-to-node evidence exchange.

- Distributed security-state representation.

- Local containment and selected distributed containment actions.

- Network partitions, message delay, replay, false evidence and compromised-node experiments.

- Performance, reliability and security evaluation.

## 11.2 Out of scope unless promoted by later research

- Full enterprise SIEM/XDR functionality.

- Complete malware analysis or commercial-grade threat intelligence feeds.

- Universal support for all operating systems and kernels.

- Full formal verification of the entire operating system.

- Production certification, compliance certification, or guaranteed enterprise security.

- Terabit-scale deployment claims without a suitable test environment.

# 12. Research Contribution Candidates

The following are candidate contributions to be tested, not promised contributions.

1.  A taxonomy and threat model for distributed runtime-security evidence and containment under partial trust.

2.  A working architecture separating local observation/containment from distributed evidence/decision logic.

3.  An authenticated evidence protocol with anti-replay and explicit provenance.

4.  A policy model that categorizes actions into local, distributed-soft, and distributed-hard actions.

5.  A reproducible adversarial testbed measuring partitions, malicious nodes, message delay and false evidence.

6.  An empirical comparison with centralized or existing runtime-security baselines for selected scenarios.

# 13. Practical Necessity for This Student Project

For the project team, the system provides a rare combination of depth and demonstrability. A single live experiment can expose a real Linux kernel event, generate a cryptographically authenticated assertion, propagate that assertion to another machine, correlate it with independent evidence, and trigger an actual containment mechanism. Each step corresponds to a different core area of computer science and cybersecurity.

| **Learning / engineering area** | **K-MeshShield application** |
|----|----|
| Operating systems | Processes, syscalls, namespaces, capabilities, kernel hooks |
| Cybersecurity | Threat modeling, runtime detection, containment, attack simulation |
| Networking | Secure node communication, message delivery, partitions |
| Cryptography | Identity, signatures, integrity, anti-replay |
| Distributed systems | State, convergence, failures, consistency, coordination |
| Systems programming | Rust, memory safety, concurrency, performance |
| Cloud/container security | Kubernetes workloads and node-level enforcement |
| Research methodology | Hypotheses, baselines, metrics, reproducible experiments |

# 14. Necessity Test: When Should We Continue?

K-MeshShield should only proceed to increasingly ambitious levels if measured results justify the added complexity. The following decision gates prevent the project from becoming technology-driven.

| **Gate** | **Question** | **Pass condition** |
|----|----|----|
| G1 | Can we observe real runtime events? | Reliable real Linux event capture in repeatable tests |
| G2 | Can we perform safe local containment? | Containment works without unstable side effects in the test environment |
| G3 | Can nodes authenticate and exchange evidence? | Messages are authenticated, integrity-protected and replay-resistant |
| G4 | Does distributed evidence add value? | At least one scenario shows measurable advantage over a local-only baseline |
| G5 | Can the system survive a selected failure? | Defined guarantees hold during a tested partition or node failure |
| G6 | Is overhead acceptable? | Measured overhead remains within project thresholds defined in DOC-03/DOC-08 |
| G7 | Is the research gap defensible? | Literature/prior-art analysis identifies a clearly scoped unanswered or under-evaluated question |

# 15. Relationship to Evaluation-Panel Demonstration

The panel demonstration should not attempt to display the entire research vision. It should display the smallest complete chain that proves the architecture works in reality.

**Recommended panel story: attack → real kernel observation → local containment → authenticated evidence → independent peer evidence → distributed decision → real containment → measured result.**

This narrative gives the panel a clear before/after comparison and avoids a common failure mode in security projects: showing dashboards without proving that the underlying control action actually occurred.

# 16. Enhancement Principle

Enhancements are deliberately separated from the base project. The team should only attempt them after the Level-3 demonstration chain is complete and stable.

| **Enhancement** | **Why it matters** | **Dependency** | **Priority if ahead of schedule** |
|----|----|----|----|
| Distributed security-state CRDT | Faster state convergence under concurrent observations | Level 2 mesh | High |
| Quorum / threshold containment | Limits unilateral global actions | Authenticated evidence + threat model | High |
| Byzantine evidence filtering | Models malicious security nodes | Threat model + distributed state | Very high |
| Adaptive node trust | Makes evidence weighting dynamic | Reliable evidence history | Medium-high |
| Partition-aware policy modes | Formalizes degraded security behavior | Fault-injection framework | Very high |
| Formal verification of action invariants | Strengthens safety claims | Stable state machine | Medium-high |
| Multi-cluster federation | Extends beyond one Kubernetes cluster | Stable single-cluster version | Medium |
| ML-assisted event correlation | Adds statistical/ML detection research | Large labeled dataset | Low initially |

# 17. Final Justification

K-MeshShield is not necessary because the world lacks runtime-security tools; it is worth building because mature tools expose a rich foundation on which a narrower distributed-security question can be experimentally studied. The project has a legitimate engineering purpose if it produces real kernel-level observation and enforcement, a legitimate systems purpose if it demonstrates authenticated multi-node coordination under failure, and a legitimate research purpose if experiments reveal measurable trade-offs that are not already adequately characterized by prior work.

The safest project posture is therefore: build a real local security baseline first, integrate a real distributed evidence layer second, and only then invest in consensus, CRDTs, Byzantine resilience, or other advanced mechanisms when experiments show that they solve a clearly defined problem. This sequence preserves feasibility while keeping open a credible research path.

# Appendix A — Source and Prior-Art Snapshot (August 2026)

The following sources are authoritative current documentation used to establish what the existing ecosystem already provides. They do not prove or disprove K-MeshShield novelty; that requires a dedicated literature/prior-art review in later documents.

| **ID** | **Source** | **URL** |
|----|----|----|
| R1 | Cilium Documentation — Network Policy / Kubernetes policy distribution. | https://docs.cilium.io/en/stable/network/kubernetes/policy/ |
| R2 | Cilium Documentation — Policy Enforcement. | https://docs.cilium.io/en/latest/security/network/policyenforcement/ |
| R3 | Tetragon Documentation — Overview / eBPF security observability and runtime enforcement. | https://tetragon.io/docs/overview/ |
| R4 | Falco Documentation — Kernel event sources and eBPF. | https://falco.org/docs/concepts/event-sources/kernel/ |
| R5 | Kubernetes Documentation — Network Policies. | https://kubernetes.io/docs/concepts/services-networking/network-policies/ |
| R6 | Cilium Documentation — Cilium and Cluster Mesh / multi-cluster security. | https://docs.cilium.io/en/latest/overview/intro/ |
| R7 | Tetragon Documentation — Enforcement. | https://tetragon.io/docs/concepts/enforcement/ |

# Appendix B — Source-Truth Rules for the Project

- Established industry capabilities must be described as existing capabilities, not reinvented features.

- Candidate research gaps must be described as hypotheses until literature and prior-art analysis supports them.

- Every major research claim must eventually map to an experiment, measurement, or citation.

- A failed hypothesis is an acceptable research result if the experiment is rigorous and reproducible.

- The project must never use a simulated dashboard result as proof of real enforcement.
