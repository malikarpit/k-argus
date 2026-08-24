> [!CAUTION]
> **SUPERSEDED DOCUMENT — HISTORICAL ARCHIVE ONLY**  
> This version (`DOC-01 v0.1.0`) is superseded by `DOC-01 v2.0.0` (`01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`).  
> Preserved for project authorship, provenance, and historical auditability in accordance with `DOC-00`.

# PROJECT-CODENAME
## Master Vision, Problem, Scope, Research Direction, and System Evolution

**Document ID:** DOC-01  
**Document Status:** **SUPERSEDED / HISTORICAL ARCHIVE**  
**Superseded By:** `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md` (DOC-01 v2.0.0)  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Public Name:** Undecided  
**Project Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark Placeholder:** `PROJECT_MARK_PLACEHOLDER`  
**Version:** 0.1.0 (Archived)  
**Date:** 2026-08-26  
**Precedence:** **SUPERSEDED**. Refer to `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md` for active strategic scope.  
**Related Foundational Document:** `00_Project_Ownership_Provenance_and_Authorship.md`

---

# 0. Executive Definition

`PROJECT-CODENAME` is a **Linux-first, platform-extensible, distributed runtime-security research and production-oriented system** that collects security-relevant runtime evidence from multiple computing nodes, preserves the provenance and authenticity of that evidence, correlates observations across nodes, evaluates whether the evidence is sufficiently independent and trustworthy to support a compromise hypothesis, and—when policy permits—converts validated evidence into narrowly scoped authorization for bounded containment that is independently revalidated by the target before execution.

The system is fundamentally built around five ideas:

```text
REAL LOCAL OBSERVATION
        ↓
PROVENANCE-PRESERVING EVIDENCE
        ↓
DISTRIBUTED EVIDENCE CORRELATION
        ↓
EVIDENCE-AWARE SECURITY AUTHORIZATION
        ↓
BOUNDED, INDEPENDENTLY VERIFIED RESPONSE
```

The project is **not** defined as:

- a replacement for Linux;
- a new operating system;
- a generic SIEM;
- a conventional centralized IDS;
- a blockchain;
- a cryptocurrency;
- a distributed database;
- a universal malware detector;
- an AI-dependent security system;
- a kernel modification project whose primary contribution is changing Linux itself;
- a system that assumes a signed report is necessarily truthful;
- a system that grants unrestricted authority to any detector;
- a system whose dashboard is part of the security trust path.

The central security principle is:

> **Evidence can contribute to authority without itself becoming authority.**

The principal research direction is therefore not simply collaborative intrusion detection. Collaborative and trust-aware intrusion detection are established fields. The project instead investigates the modern intersection of **kernel-level runtime evidence, cryptographic provenance, evidence independence, distributed compromise assessment, and bounded security authorization**.

---

# 1. Document Purpose

This document establishes the project's strategic source of truth before implementation is expanded into detailed engineering specifications.

It defines:

1. why the project exists;
2. what problem it is intended to solve;
3. the boundary between established prior art and the project's intended contribution;
4. the relationship among Versions 1–7 developed during project ideation;
5. which capabilities belong to the current system;
6. which capabilities are explicitly deferred;
7. how the system should be evaluated without overstating its claims;
8. what a compromise means within the project's threat model;
9. what the system can and cannot reasonably protect against;
10. how the project can progress from BTech demonstration to MTech-level research, publication, and production engineering;
11. the research questions that can be supported by the system;
12. criteria for adding future technologies such as AI/ML without turning them into unnecessary project decoration.

This document is intentionally strategic. Detailed module interfaces, message schemas, exact Linux privileges, process sandbox profiles, cryptographic wire formats, benchmark procedures, and implementation tasks belong in the architecture and implementation documents derived from this specification.

---

# 2. Source-of-Truth Rules

The project will use the following hierarchy:

```text
DOC-00
Project Ownership / Provenance / Authorship
        ↓
DOC-01
Master Vision / Problem / Scope
        ↓
DOC-02
Architecture / Trust Model / Technical Design
        ↓
DOC-03
Implementation / Validation / Research / Enhancements
        ↓
implementation specifications
        ↓
source code
        ↓
experiments
        ↓
research results
```

No downstream document should silently introduce a new core capability that materially changes project scope without an explicit scope revision in DOC-01.

A downstream document may refine implementation details without changing the strategic intent.

The project must prefer **explicit exclusion** over accidental ambiguity. If a capability is intentionally deferred, the document must say so rather than leaving it implied.

---

# 3. Project Lineage: The Seven Versions

The seven project directions developed during ideation are not seven unrelated projects.

They divide naturally into two families:

```text
                         CORE PRINCIPLE
        eBPF-based programmable local system + distributed control
                              │
                ┌─────────────┴─────────────┐
                │                           │
       SECURITY RESEARCH FAMILY      GENERAL SYSTEMS FAMILY
                │                           │
       V1 → V2 → V3 → V4 → V5        V6 and V7
```

## 3.1 V1–V5: One natural progression

V1–V5 are different maturity and research directions of the same security system idea.

### V1 — K-MeshShield baseline

Distributed runtime security using eBPF-derived runtime observations, authenticated evidence, peer validation, policy, distributed decision-making, and bounded response.

### V2 — Evidence-Independent K-MeshShield

V1 strengthened with explicit evidence provenance, evidence independence, causal relationships, conflict handling, and evidence-aware rather than merely node-count-based distributed authorization.

### V3 — EvidenceMesh concepts

A stronger distributed evidence fabric: evidence objects, provenance relationships, evidence graph, cross-node correlation, contradiction representation, and eventually a reusable evidence substrate.

### V4 — Security Capability Fabric concepts

Authorization becomes a first-class cryptographic object. A validated distributed security decision generates narrowly scoped authority rather than a generic “allow” signal.

### V5 — Self-Protecting Security Plane

The security infrastructure itself becomes an object of protection. The system attempts to detect or contain compromised agents, security components, or other parts of its own control plane. This includes possible future integration with stronger attestation and trusted-computing mechanisms.

These five versions therefore form one evolution:

```text
V1  Detect and coordinate
 ↓
V2  Reason about evidence quality and independence
 ↓
V3  Build a durable distributed evidence fabric
 ↓
V4  Turn trusted evidence into bounded authority
 ↓
V5  Protect the security system itself
```

---

## 3.2 V6 — Distributed eBPF Scheduler

V6 leaves the security product family and becomes an operating-systems/distributed-systems research direction.

The idea is to use programmable Linux scheduling mechanisms such as `sched_ext` to make local scheduling decisions informed by distributed workload state.

This belongs to future research and **is not part of the current system**.

It is retained because it demonstrates the broader principle that eBPF can act as a programmable systems substrate, not merely a security sensor.

---

## 3.3 V7 — eBPF + DPU Distributed Dataplane

V7 is a networking/hardware systems research direction spanning host eBPF/XDP, SmartNICs/DPUs and potentially programmable switch fabrics.

This also belongs entirely to future research.

It is retained because it demonstrates the broader trajectory:

```text
application
 → kernel/eBPF
 → NIC/DPU
 → programmable network
```

The current project will not add DPU, SmartNIC or programmable-switch dependencies merely to make the project appear more advanced.

---

# 4. Decision: The Current Project Is V2 + Selected V3 + Selected V4

The base system is defined as:

```text
V1 foundation
   +
V2 core research contribution
   +
selected V3 evidence-fabric capabilities
   +
selected V4 authorization capabilities
```

V5, advanced V3 capabilities, advanced V4 capabilities, V6, and V7 are future work.

This decision is deliberate.

The project should become **deep before it becomes wide**.

---

# 5. The Current Core Goal

## 5.1 Primary goal

> **Build and experimentally evaluate a production-oriented, Linux-first distributed runtime-security system that can use independently collected and cryptographically attributable runtime evidence from multiple nodes to assess compromise and safely authorize narrowly scoped containment without giving any single detector unrestricted authority.**

## 5.2 Research interpretation

The principal research question behind the system is:

> **Can provenance-aware and evidence-independence-aware distributed runtime-security decisions reduce unsafe or unjustified automated response compared with local-only detection or simple node-count quorum when some participating nodes or evidence sources may be unreliable or compromised?**

This question deliberately contains both a positive and negative possibility. The project must be allowed to discover that distributed corroboration improves some scenarios but introduces latency, complexity, correlated-failure risk, or other disadvantages in others.

The system is therefore an **experimental research platform**, not a proof that distributed security decisions are automatically superior.

---

# 6. The Core Security Philosophy

The architecture is based on a sequence of distinctions.

## 6.1 Observation is not evidence

An observation is what a sensor reports happened.

Example:

```text
process X executed /bin/sh
```

An evidence object is an observation enriched with enough context and provenance for another component to reason about it.

```text
process X
executed /bin/sh
inside workload W
on host H
at time T
observed by sensor S
under observation context C
```

---

## 6.2 Evidence is not an assertion

An evidence object may be raw or normalized. An assertion is a structured, attributable statement built from evidence.

```text
Evidence:
    E1 = unexpected shell execution
    E2 = outbound connection
    E3 = privileged transition

Assertion:
    A1 = workload W exhibits a suspicious post-exploitation chain
```

---

## 6.3 An assertion is not authorization

A valid signed message means:

```text
"This enrolled identity produced this exact message."
```

It does **not** mean:

```text
"The message is true."
```

And it certainly does not mean:

```text
"The sender is authorized to make every system change described by the message."
```

---

## 6.4 Authorization is not unrestricted authority

The project will prefer:

```text
ALLOW:
    workload = W
    action = network_isolate
    scope = namespace N
    duration = 300 seconds
    policy = P17
```

over:

```text
ALLOW = TRUE
```

This makes authorization a bounded security capability rather than a generic privileged command.

---

## 6.5 Enforcement must be independently validated

The target receiving an authorization must independently verify:

- sender/issuer identity;
- authorization integrity;
- referenced evidence or decision identifiers;
- policy compatibility;
- target identity;
- action scope;
- expiry/freshness;
- replay state;
- whether the action has already been applied;
- whether the local enforcement policy permits the action.

A distributed decision must therefore not be able to bypass the target's local security boundary.

---

# 7. The Real-World Problem

Modern infrastructure is increasingly distributed:

```text
physical servers
virtual machines
containers
Kubernetes clusters
microservices
cloud services
edge nodes
hybrid environments
```

Security-relevant behavior is correspondingly distributed.

A single attack may produce a sequence such as:

```text
initial access
    ↓
process execution
    ↓
credential access
    ↓
privilege change
    ↓
lateral movement
    ↓
remote execution
    ↓
data access
    ↓
containment challenge
```

No single sensor necessarily sees every step.

A 2010 survey of coordinated attacks and collaborative intrusion detection identified precisely this general challenge: evidence for distributed attacks may be spread across multiple networks and therefore requires collaboration and alert correlation. Later research continued to address distributed and trust-aware IDS architectures, including malicious or unreliable detector participants. [1][2]

This establishes that **distributed security evidence is a genuine problem**, not a problem invented for this project.

However, the existence of this field means the project cannot claim novelty simply from “multiple machines exchange security alerts.”

---

# 8. Why the Problem Is Still Relevant

Recent incident data shows that compromises remain strongly associated with credentials, vulnerabilities, system intrusion, and increasingly interconnected third parties.

Verizon's 2025 DBIR analyzed more than 22,000 incidents and 12,195 confirmed breaches. It reported credential abuse in 22% of breaches and vulnerability exploitation in 20%, with exploitation increasing 34% from the previous report and third-party involvement doubling to 30%. Ransomware was present in 44% of breaches. [3]

Mandiant's M-Trends 2025, based on more than 450,000 hours of incident-response investigations from 2024, reported exploits as the most common initial infection vector at 33% and stolen credentials as the second-most-common at 16%. [4]

These statistics do **not** prove that this project will solve those problems. They do support the broader premise that modern security systems must reason about compromises that can originate from credential misuse or exploitation and then unfold across interconnected infrastructure.

The project therefore addresses a **general class of infrastructure security problem**, while the exact proposed solution remains a more specialized research direction.

---

# 9. Niche Problem or General Problem?

The answer must be separated into two layers.

## 9.1 General problem

This is general:

> **How can a distributed computing environment make trustworthy security decisions when security-relevant evidence is fragmented across systems and some evidence sources may be unreliable?**

This applies to:

- cloud infrastructure;
- Kubernetes;
- enterprise servers;
- distributed applications;
- edge systems;
- multi-tenant environments;
- critical infrastructure;
- large internal networks.

Collaborative and trust-aware IDS literature already recognizes the broad need for distributed evidence and trust among detection nodes. [1][2]

## 9.2 Niche proposed solution

The specialized part is:

```text
Linux kernel runtime evidence
        ↓
 eBPF-derived observations
        ↓
 provenance-rich evidence
        ↓
 evidence independence analysis
        ↓
 distributed compromise assessment
        ↓
 cryptographically bounded authorization
        ↓
 target-side local enforcement
```

This is where the project's research novelty should be investigated.

The project must not claim that every component of this chain is new independently.

---

# 10. Prior-Art Positioning: What Has Already Been Done?

## 10.1 eBPF runtime security is established

Tetragon is an important production reference point. It provides eBPF-based security observability and runtime enforcement, including process execution, syscall activity, network and file I/O, and Kubernetes workload context. It also maintains a public production-adopter list. [5][6]

Falco, Tracee, KubeArmor, Cilium and other systems likewise occupy overlapping parts of runtime monitoring, kernel observation, network security and enforcement.

Therefore:

> **The project's novelty is not “using eBPF to watch Linux.”**

---

## 10.2 Collaborative intrusion detection is established

Collaborative IDS research predates this project by many years. Research has studied:

- centralized versus distributed architectures;
- alert correlation;
- evidence sharing;
- malicious participants;
- trust models;
- insider attacks;
- scalability;
- accuracy.

A 2010 survey specifically frames coordinated attacks as difficult to detect when evidence is distributed across multiple networks. A 2022 IEEE survey reviews trust-based collaborative intrusion detection, including detector trust, insider attacks, distributed topologies and research challenges. [1][2]

Therefore:

> **The project's novelty is not “multiple security nodes cooperate.”**

---

## 10.3 Distributed fault tolerance and intrusion detection have already been connected

ByzID, published in 2014, explored using intrusion detection to construct Byzantine failure detectors and a practical Byzantine-fault-tolerant protocol. [7]

Therefore:

> **The project must not claim that intrusion detection plus distributed trust/fault tolerance is unprecedented.**

The modern contribution must be narrower and tied to the specific runtime-evidence and authorization model.

---

# 11. Why eBPF Is Still a Strategic Choice

The eBPF runtime provides a programmable mechanism for executing constrained programs at selected kernel hooks after verification. It turns parts of the operating system into a dynamically programmable substrate without requiring a complete kernel fork for every new observation or enforcement experiment. [8]

Recent systems research demonstrates that eBPF is now being used for considerably more than packet filtering:

- DINT applies eBPF to accelerate distributed in-memory transactions in the kernel and reports up to 2.6× the throughput of its evaluated DPDK-based comparison on typical transaction workloads. [9]
- eTran makes kernel transport behavior programmable with eBPF and reports substantial throughput and latency gains for evaluated TCP/DCTCP and Homa workloads. [10]
- XRP uses eBPF for in-kernel storage functions close to NVMe and received the OSDI 2022 Best Paper Award. [11]

This supports the broader project principle:

> **Move selected, latency-sensitive, context-rich decisions closer to the system event while keeping a larger control plane outside the kernel.**

Our project uses this principle for security evidence rather than trying to turn eBPF into the entire security product.

---

# 12. eBPF's Correct Role in the Project

eBPF is the **local observation and bounded kernel interaction substrate**.

It is not the distributed brain.

The intended flow is:

```text
Linux kernel
    ↓
C eBPF programs
    ↓
structured runtime observations
    ↓
Rust privileged broker
    ↓
C++ analytical core
    ↓
distributed evidence processing
```

The eBPF layer should be:

- narrowly scoped;
- deterministic where practical;
- small;
- performance-conscious;
- minimally stateful;
- independently versioned;
- portable through appropriate BTF/CO-RE techniques where supported;
- prohibited from containing complex distributed policy logic unless a later research extension proves that such placement is necessary.

---

# 13. What We Observe

The project will treat **eBPF as the primary host-level runtime sensor**, while allowing multiple supplementary data sources.

## 13.1 Primary source: eBPF

Candidate initial event classes:

```text
process execution and exit
process ancestry
selected syscall activity
selected file/sensitive-object access
network connection attempts
credential/privilege changes
selected security/LSM events
container/cgroup/namespace context
```

Not every possible hook should be enabled simultaneously.

Each event source must justify itself against:

```text
security relevance
context richness
kernel support
performance
portability
false-positive risk
implementation complexity
```

---

## 13.2 Additional Linux sources

Potential supplementary sources include:

- Linux Audit where useful;
- LSM state or policy decisions;
- IMA measurements where available;
- cgroup information;
- namespace information;
- `/proc` context;
- systemd/journald events where useful;
- netlink/network state;
- filesystem metadata;
- local authentication events;
- container-runtime metadata.

These must remain **secondary evidence sources** unless experiments demonstrate that they are indispensable.

---

## 13.3 Network context

Candidate network evidence includes:

- eBPF socket/network events;
- connection metadata;
- DNS-related observations where legally and technically appropriate;
- CNI/Kubernetes networking context;
- selected packet metadata;
- connection tracking information;
- workload-to-workload identity relationships.

The project is not intended to become a full packet-capture or NDR product.

Network data is collected primarily to provide:

```text
corroboration
causal context
lateral-movement context
contradiction detection
```

---

## 13.4 Container and orchestration context

Where available, observations should be enriched with:

```text
container identity
pod identity
namespace
workload/service identity
image identity
service account
cgroup
network namespace
process ancestry
```

This allows the same runtime event to be interpreted at multiple scopes.

---

# 14. What Does a Compromise Mean?

“Compromised” must not be treated as a single boolean at every stage.

The project will use an explicit hypothesis model.

## 14.1 State 0 — Normal / no meaningful evidence

The system has no accepted compromise hypothesis.

This does not mean the node is guaranteed secure.

It means:

```text
no current evidence sufficient to establish suspicion
```

---

## 14.2 State 1 — Suspicious

The system observes behavior that violates expectations or matches a weak indicator.

Examples:

```text
unexpected shell
unusual binary execution
unexpected privilege transition
unusual network endpoint
unexpected credential access
```

A suspicious state must not automatically equal containment.

---

## 14.3 State 2 — Strong compromise indicator

Multiple related observations support a coherent malicious hypothesis.

Example:

```text
unexpected ingress
    ↓
unusual child process
    ↓
shell execution
    ↓
credential access attempt
    ↓
suspicious outbound connection
```

The system may create an accepted compromise hypothesis but must still distinguish confidence from certainty.

---

## 14.4 State 3 — Policy-defined confirmed compromise

Within the project's defined threat model and evidence requirements, sufficient validated evidence exists to classify a workload, process, or host as compromised for a specified decision scope.

“Confirmed” therefore means:

> **confirmed under the system's declared evidence and policy model**, not metaphysical proof of compromise.

---

## 14.5 State 4 — Security-plane compromise

This means the infrastructure used to produce or interpret security decisions may itself be compromised.

Examples:

```text
security agent compromised
collector manipulated
credential/key material compromised
policy engine manipulated
enforcement component manipulated
host/kernel compromise affecting sensor trust
```

State 4 is primarily a V5 enhancement and is **not required for the base system to solve every aspect**. The base system must nevertheless model the possibility and limit component authority accordingly.

---

# 15. Compromise Scopes

The system must distinguish at least:

```text
PROCESS COMPROMISE
        ↓
WORKLOAD / CONTAINER COMPROMISE
        ↓
HOST COMPROMISE
        ↓
SECURITY-AGENT COMPROMISE
        ↓
KERNEL / TRUST-ROOT COMPROMISE
```

These are not equivalent.

For example:

```text
A compromised container
```

does not necessarily imply:

```text
The Linux host is compromised.
```

Likewise:

```text
A malicious security agent
```

does not necessarily imply:

```text
The Linux kernel is compromised.
```

A core design principle is therefore **scope-limited trust and scope-limited authority**.

---

# 16. What a Concrete Attack Chain Looks Like

A canonical demonstration scenario will use a controlled, synthetic environment.

Example:

```text
NORMAL WORKLOAD
      ↓
external request reaches service
      ↓
unexpected child process
      ↓
/bin/sh
      ↓
suspicious reconnaissance
      ↓
sensitive-object access attempt
      ↓
credential-related activity
      ↓
outbound connection to another node
      ↓
lateral movement attempt
```

Node A may observe:

```text
E1 = suspicious process relationship
E2 = shell execution
E3 = sensitive-object access
E4 = unusual privilege event
E5 = outbound network connection
```

Node B may independently observe:

```text
E6 = corresponding traffic involving Node A
E7 = subsequent connection from Node A to a protected workload
```

The evidence engine should ask:

```text
Are E1–E7 related?
Which events share a causal root?
Which events are independent?
Which are duplicates?
Which contradict one another?
Which are stale?
Which source identities produced them?
Does the source have sufficient trust for this decision?
```

Only after these stages may a compromise hypothesis influence authorization.

---

# 17. Evidence Independence: The Core Research Direction

A key design improvement over simple quorum is the difference between:

```text
number of nodes reporting
```

and:

```text
amount and diversity of independent evidence
```

Suppose four nodes report:

```text
Node A → malicious
Node B → malicious
Node C → malicious
Node D → benign
```

A naive quorum might count:

```text
3 vs 1
```

But suppose A, B and C all derived their reports from the same compromised machine or replicated upstream feed.

Then the three reports may not represent three independent pieces of evidence.

The project should instead model:

```text
source independence
host independence
sensor independence
evidence-type diversity
causal independence
time independence
administrative-domain independence
```

The goal is not to assume that every different node is independent.

The goal is to experimentally determine whether **evidence independence is a better signal for safe security authorization than raw node count**.

This is a central candidate research contribution.

---

# 18. Evidence Graph Concept

The project will use an evidence graph as a conceptual model even if the first implementation uses a simpler internal representation.

Example:

```text
                    Attack hypothesis H1
                           │
             ┌─────────────┼─────────────┐
             │             │             │
             ▼             ▼             ▼
       process event   credential     network event
             │          access              │
             │             │                │
           Node A        Node A            Node B
             │             │                │
             └─────────────┼────────────────┘
                           │
                   supports / correlates
```

Edges may later include:

```text
causes
supports
contradicts
duplicates
derives-from
observed-after
same-origin
same-host
depends-on
```

The graph is not intended merely for visualization.

It should support reasoning about:

- evidence provenance;
- evidence duplication;
- causality;
- conflict;
- independence;
- trust;
- authorization justification.

---

# 19. V3 Features We Keep in the Base

The following V3 concepts are included now:

### Keep

- canonical evidence object;
- evidence provenance;
- distributed evidence exchange;
- evidence correlation;
- evidence graph model;
- contradiction representation;
- traceable evidence-to-decision relationships;
- reusable evidence schema.

### Defer

- generalized cross-domain evidence federation;
- universal multi-OS evidence fabric implementation;
- large-scale evidence query language;
- distributed evidence database;
- privacy-preserving multi-organization evidence exchange;
- very large graph-storage optimization;
- complex evidence-compression research.

These are valid future directions but must not delay the core system.

---

# 20. V4 Features We Keep in the Base

The following V4 concepts are included now:

- separation of evidence and authority;
- cryptographically verifiable authorization object;
- target-scoped authorization;
- action-scoped authorization;
- time-bounded authorization;
- nonce/replay resistance;
- policy-version binding;
- target-side verification;
- idempotent bounded action model;
- least-privilege authority.

### Defer

- complex capability delegation trees;
- multi-domain delegation;
- sophisticated capability revocation protocols;
- aggregate-signature optimization;
- threshold-signature optimization;
- hardware-backed capability release;
- full cross-domain federation.

These become research extensions after the core authorization model is proven.

---

# 21. V5 Is Explicitly an Enhancement Family

V5 is deliberately not part of the minimum core.

Future V5 work may include:

```text
security-agent integrity monitoring
security-plane anomaly detection
compromised-agent trust degradation
agent isolation
agent replacement/re-enrollment
signed BPF program verification
secure boot relationships
TPM-backed identity
remote attestation
TEE-assisted trust
hardware root of trust
```

The base architecture must, however, already observe the principle:

> **A compromised analytical component must not automatically inherit kernel privilege, long-term signing authority, or unrestricted enforcement authority.**

This is achieved through architectural privilege separation rather than requiring V5-level attestation in the initial implementation.

---

# 22. V6 and V7 Are Future Research Only

## V6

Distributed eBPF scheduling / `sched_ext`.

Future question:

> Can distributed workload knowledge improve local programmable scheduling without introducing more coordination cost than the performance benefit justifies?

## V7

Host eBPF + DPU/SmartNIC + programmable network dataplane.

Future question:

> Which security, transport, filtering, and data-processing functions should execute on the CPU, kernel, eBPF layer, DPU, or programmable network fabric?

Neither branch is part of the current implementation scope.

---

# 23. Platform Scope

The project is **Linux-first but architecture-extensible**.

The initial implementation and validation environment will be Linux because the current sensor/enforcement model fundamentally depends on Linux kernel facilities including eBPF and potentially BPF-LSM, namespaces, cgroups and related mechanisms.

The architecture should nevertheless abstract platform-specific observation and enforcement behind stable concepts:

```text
PlatformAdapter
    ├── Linux
    ├── Windows (future)
    ├── macOS (future)
    ├── embedded/edge Linux
    └── other future environments
```

The common conceptual model is:

```text
Platform event
   ↓
Normalized security observation
   ↓
Evidence object
   ↓
Evidence graph / distributed reasoning
   ↓
Platform-specific authorization
   ↓
Platform-specific bounded enforcement
```

The project must not claim cross-platform equivalence until the corresponding platform implementation and evaluation exist.

---

# 24. Language and Implementation Strategy

The current language decision is:

```text
C       → eBPF kernel programs
C++     → analytical / correlation / graph / high-throughput core
Rust    → security boundaries / hostile input / cryptography / identity /
          privileged broker / authorization verification / enforcement
```

This division is intentional.

## 24.1 C

Used for the constrained eBPF layer because of ecosystem maturity, kernel alignment, verifier-oriented development, and broad compatibility with libbpf/CO-RE workflows.

## 24.2 C++

Used for computationally intensive and research-oriented processing where the project benefits from explicit control of memory layout, concurrency, data structures and performance characteristics.

Potential responsibilities:

```text
event normalization
correlation
provenance graph management
evidence aggregation
compromise hypothesis evaluation
performance-heavy algorithms
```

## 24.3 Rust

Used at security boundaries where memory safety, ownership and explicit API boundaries are particularly valuable.

Potential responsibilities:

```text
BPF privilege broker
external network gateway
cryptographic identity service
signature generation/verification
authorization/capability service
enforcement broker
security-sensitive parsing
```

The project must never treat language separation itself as a security boundary. **Process isolation and operating-system controls are the security boundaries.**

---

# 25. Security Architecture Principle: Compartmentalization

The complete project must not be a single privileged daemon.

The intended security architecture is:

```text
                           LINUX KERNEL
                                │
                         C eBPF programs
                                │
                                ▼
                      ┌──────────────────┐
                      │ Rust BPF broker  │
                      │ privileged/minimal│
                      └────────┬─────────┘
                               │
                        narrow local IPC
                               │
                               ▼
                      ┌──────────────────┐
                      │    C++ Core      │
                      │ analytics/graph  │
                      └──────┬───────┬───┘
                             │       │
                ┌────────────┘       └─────────────┐
                ▼                                  ▼
       ┌──────────────────┐              ┌──────────────────┐
       │ Rust Crypto /    │              │ Rust Network     │
       │ Identity Service │              │ Gateway          │
       └────────┬─────────┘              └──────────────────┘
                │                                  │
                └────────────────┬─────────────────┘
                                 ▼
                         ┌──────────────────┐
                         │ Rust Enforcer    │
                         │ bounded privilege│
                         └────────┬─────────┘
                                  ▼
                           bounded action
```

No single externally reachable or high-complexity component should simultaneously possess:

```text
raw network exposure
+
long-term private keys
+
BPF/kernel privilege
+
unrestricted enforcement authority
```

This is a project-level invariant.

---

# 26. Can Complete Project Compromise Be Prevented from Becoming OS Compromise?

Not absolutely.

The project will **not** make an unconditional claim such as:

> “Even if the entire security system is compromised, the kernel can never be compromised.”

That is stronger than any realistic software architecture can guarantee because kernel, hardware, configuration, privilege-escalation and other vulnerabilities remain possible.

Instead, the project will target this property:

> **Compromise of a project component—or even multiple project components—must not inherently imply unrestricted compromise of the host OS or kernel. The architecture minimizes the project's trusted computing base, privilege footprint, and authority concentration.**

Required mechanisms include, as appropriate:

```text
separate processes
separate Unix users
Linux capabilities
seccomp
namespaces
cgroups
Landlock where appropriate
restricted filesystem access
narrow IPC
strict message validation
bounded actions
separation of observation and enforcement
cryptographic identity isolation
secret/key isolation
```

The exact mechanism for each process belongs in DOC-02.

---

# 27. Failure Independence Principle

Every subsystem must define what happens if it fails.

The preferred failure model is:

```text
failure of component A
        ↓
loss of A's function
        ↓
explicit degraded state
        ↓
other components continue if safe
```

rather than:

```text
failure of component A
        ↓
whole system loses all safety guarantees
```

Examples:

### Network gateway failure

```text
distributed communication degraded
local evidence collection continues
local bounded security policy continues
```

### Analytics failure

```text
correlation unavailable
raw/normalized observation remains available
no automatic high-impact authority is created
```

### Crypto service failure

```text
new signed claims cannot be generated
existing local safety controls continue
high-impact distributed authority should fail closed
```

### Enforcement broker failure

```text
containment capability degraded
observation continues
system must not silently convert failure into unrestricted action
```

### Dashboard failure

```text
visualization unavailable
security pipeline remains operational
```

This is one of the fundamental production-engineering properties of the project.

---

# 28. Core Data Flow

The strategic data flow is:

```text
REAL LINUX EVENT
        ↓
RAW OBSERVATION
        ↓
NORMALIZED OBSERVATION
        ↓
EVIDENCE OBJECT
        ↓
PROVENANCE / CORRELATION
        ↓
SIGNED ASSERTION
        ↓
PEER VALIDATION
        ↓
EVIDENCE GRAPH
        ↓
INDEPENDENCE / TRUST EVALUATION
        ↓
COMPROMISE HYPOTHESIS
        ↓
POLICY EVALUATION
        ↓
ACTION PROPOSAL
        ↓
BOUNDED AUTHORIZATION
        ↓
TARGET-SIDE REVALIDATION
        ↓
LOCAL ENFORCEMENT
        ↓
INDEPENDENT VERIFICATION
        ↓
AUDIT / RESULT
```

The system must preserve the ability to reconstruct this chain.

---

# 29. State Model

The system will keep logically distinct state classes.

## S1 — Observation state

What a node says it observed.

## S2 — Evidence/correlation state

How observations have been grouped and related.

## S3 — Trust state

How much influence a source is permitted to have under current policy and evidence.

## S4 — Policy state

Which conditions and responses are currently authorized.

## S5 — Compromise state

Current hypotheses and policy-defined classifications of affected processes, workloads, hosts or security components.

## S6 — Authorization state

Which bounded security capabilities have been issued, remain valid, have expired, or have been consumed.

## S7 — Containment state

Which actions are active on which target scopes and their expected expiry/recovery state.

No single message should implicitly mutate all seven state categories.

---

# 30. What the Base System Can Protect Against

The system's initial protection scope includes **observable and policy-relevant runtime behaviors** such as:

- unexpected process execution;
- suspicious process ancestry;
- selected privilege changes;
- selected sensitive file/object access;
- unusual network connections;
- suspicious lateral-movement patterns;
- repeated or corroborated suspicious behavior;
- false or replayed security messages;
- unauthorized distributed action requests;
- a single malicious participant attempting to directly force a protected action;
- temporary network partitions that would otherwise disable all distributed protection;
- compromised workloads that generate recognizable runtime behavior;
- security decisions that would otherwise confuse evidence with authorization.

This is a bounded security product, not a universal prevention system.

---

# 31. What the Base System Does Not Claim to Protect Against

The base system does not claim complete protection against:

- previously unknown vulnerabilities that generate no observable evidence;
- a fully compromised kernel controlling or disabling all sensors;
- malicious firmware or hardware;
- total compromise of the host root of trust;
- stolen long-term cryptographic keys unless key-compromise controls exist;
- a globally coordinated attacker controlling enough independent evidence sources to defeat the declared model;
- attacks occurring entirely outside the monitored environment;
- physical compromise;
- every form of side-channel attack;
- every form of encrypted-traffic content inference;
- every application-layer semantic attack;
- arbitrary malware detection without relevant observable behavior.

These limitations are not weaknesses to hide. They define the research boundary.

---

# 32. Threat Model Summary

The base project should model at least:

```text
A1  compromised workload/process
A2  compromised host/node
A3  malicious or manipulated security agent
A4  network attacker
A5  replay attacker
A6  evidence fabrication / false-evidence attacker
A7  unauthorized/Sybil participant
A8  conflicting evidence source
A9  partitioned or intermittently connected participant
A10 stale/degraded participant
```

The system will distinguish between:

```text
authenticated
trusted
currently healthy
independent
truthful
authorized
```

These are different properties.

---

# 33. Authentication vs Truth

This distinction is mandatory.

```text
Authentication:
    Who produced this message?

Integrity:
    Was the message changed?

Freshness:
    Is the message still valid/new under the protocol?

Trust:
    How much influence should this source have?

Evidence quality:
    How strong and relevant is this observation?

Independence:
    Is this genuinely corroborating evidence?

Truth:
    Does the evidence actually correspond to reality?
```

Cryptography can provide strong guarantees about some of the first three.

It cannot, by signature alone, prove the last one.

This is a central conceptual boundary of the project.

---

# 34. Distributed Decision Model

The project should not reduce decision-making to:

```text
N out of M nodes voted yes
```

Instead the conceptual decision function is:

```text
Decision = f(
    evidence validity,
    provenance,
    freshness,
    source trust,
    evidence independence,
    causal consistency,
    local evidence,
    policy,
    target scope,
    action severity,
    current network/partition state
)
```

Quorum/threshold mechanisms may remain as one part of this function, but they are not the sole research contribution.

---

# 35. Action Classes

The base system will use at least three action levels.

## Class A — Local autonomous action

Low-blast-radius actions that can be justified entirely by local policy.

Examples:

```text
increase observation
terminate a narrowly identified suspicious process
locally deny a specific flow
increase audit level
```

## Class B — Distributed advisory action

A node informs peers but does not grant them authority.

Examples:

```text
workload appears suspicious
host confidence changed
peer should increase observation
```

## Class C — Higher-impact distributed authorization

Actions that affect another security domain, host, workload, identity or broader cluster state.

Examples:

```text
remote workload isolation
identity restriction
cluster-level deny rule
cross-node containment
```

Class C actions require stronger authorization and target-side validation.

---

# 36. Authorization as a Capability

A base authorization object should conceptually contain:

```text
authorization_id
target_identity
action
action_scope
evidence_references
issuer_identity
supporting_decision_id
policy_version
issued_at
expires_at
nonce
replay context
constraints
signature
```

A target should never infer broader authority than explicitly encoded.

For example:

```text
ALLOW:
    isolate workload W
    for 300 seconds
    on interface set I
```

must not be interpreted as:

```text
ALLOW:
    administrator-level access to host H
```

---

# 37. Human and Autonomous Operation Modes

The base system must support both:

## Mode A — Observe

```text
observe
→ classify
→ record
```

## Mode B — Recommend

```text
observe
→ correlate
→ assess
→ recommend
→ human approves
→ enforce
```

## Mode C — Autonomous bounded containment

```text
observe
→ correlate
→ assess
→ policy threshold
→ authorization
→ target validation
→ reversible bounded action
```

Mode C should initially be restricted to a small action vocabulary and safe experimental environments.

---

# 38. Why the System Should Support Both Human and Autonomous Modes

A purely human system cannot demonstrate complete automated distributed authorization.

A fully autonomous destructive system is inappropriate for a student research platform and makes experimental interpretation harder.

The combined model enables:

```text
research mode
    ↓
manual confirmation

production-oriented mode
    ↓
policy-defined automation
```

This also lets experiments compare:

```text
human response latency
vs
bounded autonomous response latency
```

without changing the evidence pipeline.

---

# 39. AI/ML Boundary

AI/ML is **outside the trusted core**.

The base system must be complete and useful without AI.

Potential future insertion points include:

```text
Evidence graph
      ↓
AI anomaly detector
      ↓
Evidence ranking
      ↓
Compromise hypothesis support
```

or:

```text
Evidence graph
      ↓
ML clustering
      ↓
attack-chain hypothesis
      ↓
deterministic authorization policy
```

The AI component must never directly bypass:

```text
identity
provenance
policy
authorization
scope validation
target-side verification
```

AI additions are justified only if they produce measurable benefit such as:

- lower false-positive rate;
- higher detection recall for a defined class of attacks;
- better evidence prioritization;
- faster analyst investigation;
- better multi-stage correlation;
- lower alert volume;
- improved decision quality.

“AI” by itself is not a project requirement.

---

# 40. BTech, MTech, Research, Production Progression

The project is designed as one system that grows in research depth.

## 40.1 BTech final-year target

A complete vertical system must include:

```text
3 or more Linux nodes
real eBPF events
local detection
normalized evidence
cryptographic identity
signed evidence exchange
peer validation
basic evidence correlation
basic evidence independence
compromise hypothesis
bounded authorization
real bounded containment
independent action verification
audit trail
dashboard/demo
```

The BTech system does not need the most sophisticated trust algorithm, federation, AI, or attestation.

It must, however, demonstrate an end-to-end real system rather than simulated buttons.

---

## 40.2 Advanced BTech / early MTech target

Add:

```text
conflicting evidence
replay attacks
tampered messages
partition simulation
malicious participant simulation
performance measurements
container context
policy versioning
multiple action classes
```

---

## 40.3 MTech target

Add:

```text
formal threat model
formal evidence semantics
evidence independence algorithm
trust model
causal/provenance graph
Byzantine-style participant experiments
partition/recovery experiments
scalability analysis
Kubernetes deployment
cross-architecture testing
research-grade baselines
```

---

## 40.4 Research-paper target

A paper should isolate a clear contribution rather than simply describe the entire software system.

Candidate paper focus:

```text
Evidence independence
```

or:

```text
Distributed runtime-security authorization
```

or:

```text
Compromised-participant resilience
```

or:

```text
eBPF-derived provenance and distributed compromise assessment
```

Each paper must have:

```text
problem
prior art
research gap
hypothesis
system design
baseline
experimental method
results
limitations
reproducibility
```

---

## 40.5 Production-grade target

Production does not mean “student demo deployed online.”

Production hardening requires:

```text
key lifecycle
secure enrollment
upgrade/rollback
configuration management
resource limits
observability
HA/failure recovery
strict privilege separation
supply-chain provenance
SBOM
signed releases
security advisories
backward compatibility
operational documentation
policy governance
incident response
```

The production target is therefore a subsequent engineering phase, not a claim made merely because the prototype works.

---

# 41. The Research Questions

The following research questions are candidates supported by the architecture.

## RQ-01 — Local evidence richness

> Can kernel-level runtime observations provide sufficiently rich and low-overhead evidence for distributed compromise assessment?

## RQ-02 — Evidence representation

> What information must a runtime-security evidence object contain to preserve provenance, integrity, contextual usefulness, and correlation value across nodes?

## RQ-03 — Distributed corroboration

> Does combining observations from multiple nodes improve compromise assessment relative to local-only evidence for defined distributed attack scenarios?

## RQ-04 — Evidence independence

> How can a distributed security system distinguish independent corroborating evidence from duplicated, causally dependent, or attacker-influenced reports?

## RQ-05 — Quorum versus evidence quality

> Is evidence-independence-aware decision-making more robust to compromised participants than simple node-count quorum for bounded security actions?

## RQ-06 — Trust evolution

> Can a node's influence be adjusted according to evidence quality, historical behavior, and declared trust policy without allowing a compromised node to dominate the decision process?

## RQ-07 — Distributed authorization

> Can validated distributed evidence be safely transformed into narrowly scoped cryptographic authorization for automated security response?

## RQ-08 — Target-side protection

> How much does independent target-side authorization validation reduce unsafe or unauthorized distributed security actions?

## RQ-09 — Partition resilience

> Can useful local security containment continue during loss or degradation of distributed connectivity without incorrectly granting global authority?

## RQ-10 — Conflicting evidence

> How should the system behave when authenticated nodes produce contradictory observations about the same security hypothesis?

## RQ-11 — Malicious participants

> How does the system's decision quality and safety change when a subset of evidence-producing nodes becomes malicious or unreliable?

## RQ-12 — Performance

> What CPU, memory, network, storage, and latency overhead is introduced by the complete evidence-to-authorization pipeline?

## RQ-13 — Scalability

> How do event rate, node count, evidence size, graph complexity, and network latency affect decision latency and resource consumption?

## RQ-14 — Evidence compression

> Can compact security assertions preserve the decision-relevant information of richer local telemetry while substantially reducing cross-node network traffic?

## RQ-15 — Platform abstraction

> Which portions of the evidence and authorization model can remain platform-independent when Linux/eBPF is replaced or supplemented by other operating-system telemetry mechanisms?

## RQ-16 — Security-plane resilience

> What can be achieved if the security agent or another component of the security plane becomes compromised?

This is primarily a V5 extension.

---

# 42. Candidate Research Hypotheses

## H1

Independent cross-node evidence can improve compromise assessment accuracy over single-node detection for selected multi-stage attack scenarios.

## H2

Simple node-count quorum is vulnerable to correlated or compromised evidence sources and can authorize unsafe actions under conditions where evidence-independence analysis rejects or defers the same action.

## H3

Separating evidence from authorization reduces the maximum authority a malicious evidence source can exercise.

## H4

Target-side validation reduces the probability of unauthorized distributed actions compared with direct remote-command enforcement.

## H5

Local bounded containment preserves useful protection during network partitions while avoiding unrestricted cluster-wide authority.

## H6

Evidence-aware distributed decisions incur measurable latency and resource overhead, creating a trade-off between stronger corroboration and response speed.

## H7

A compartmentalized security architecture limits the blast radius of compromise of individual project components compared with a monolithic privileged agent.

## H8

The usefulness of distributed evidence depends more strongly on evidence diversity and causal independence than on raw participant count for selected adversarial scenarios.

H8 is a particularly important candidate hypothesis because it aligns closely with the intended V2 research contribution.

---

# 43. Baseline Systems for Evaluation

The project must compare itself against more than “nothing.”

At minimum, experiments should consider:

## Baseline A — No project

Normal operating environment without the proposed distributed evidence mechanism.

Purpose:

```text
What happens without our system?
```

## Baseline B — Local-only runtime detection

A single host detects and responds to defined behavior.

Purpose:

```text
What advantage comes from distribution?
```

## Baseline C — Centralized security decision

All evidence is sent to one coordinator.

Purpose:

```text
What advantage comes from distributed trust/decision-making?
```

## Baseline D — Distributed raw voting

Nodes sign reports and a simple quorum decides.

Purpose:

```text
What advantage comes from evidence independence?
```

## Baseline E — Proposed evidence-aware system

Provenance + evidence independence + policy + bounded authorization.

Purpose:

```text
Does the proposed mechanism improve safety/accuracy enough to justify its cost?
```

The project should not select the baseline that makes its own result look best. Baselines must be technically meaningful and documented before experiments.

---

# 44. Statistical Question: Does the System Solve a Genuine Problem?

The project must not infer significance from a successful demonstration.

It should establish three separate claims.

## Claim A — The underlying problem exists

Use:

- breach statistics;
- incident-response studies;
- peer-reviewed collaborative IDS research;
- runtime-security operational experience;
- attack datasets;
- failure/false-positive evidence;
- documented production security architectures.

## Claim B — Current systems have an identifiable limitation relevant to the project

This requires direct comparison with:

- Tetragon;
- Falco;
- Tracee;
- Cilium;
- KubeArmor;
- centralized EDR/XDR/SIEM architectures where relevant;
- collaborative/trust-aware IDS literature.

The comparison must be precise. It is not acceptable to write that another system is “centralized” or “single-node” without identifying exactly what that system already provides.

## Claim C — The proposed mechanism improves a measurable outcome

Potential outcomes:

```text
false authorization rate
false-positive containment rate
false-negative compromise assessment rate
detection latency
containment latency
network overhead
CPU overhead
memory overhead
blast radius under malicious participant
recovery time after partition
```

---

# 45. What “Success” Means

The project is successful only if it can answer all of the following with reproducible evidence:

```text
Does it work?
        ↓
Is it secure within the declared model?
        ↓
Does distribution provide measurable value?
        ↓
Does evidence independence add measurable value?
        ↓
Is the overhead acceptable for the intended deployment?
        ↓
Does it remain useful under defined faults and adversaries?
```

A feature existing in code is not sufficient evidence.

---

# 46. Core Evaluation Dimensions

## Functional

```text
eBPF event capture
message exchange
signature verification
correlation
compromise assessment
authorization
enforcement
verification
```

## Security

```text
tampering
replay
spoofing
false evidence
malicious participant
unauthorized action
privilege boundary failure
```

## Distributed behavior

```text
message loss
latency
reordering
duplication
partition
reconnection
conflicting state
```

## Performance

```text
events/sec
CPU
memory
network bandwidth
event-to-decision latency
decision-to-enforcement latency
99th/99.9th percentile latency where appropriate
```

## Resilience

```text
component crash
node crash
network partition
stale participant
sensor unavailable
crypto service unavailable
analytics unavailable
enforcer unavailable
```

---

# 47. Metrics

At minimum:

```text
events_ingested_total
observations_created_total
evidence_created_total
assertions_created_total
assertions_verified_total
messages_sent_total
messages_received_total
messages_rejected_total
replays_detected_total
conflicts_detected_total
compromise_hypotheses_created_total
compromise_hypotheses_confirmed_total
actions_proposed_total
actions_authorized_total
actions_rejected_total
actions_enforced_total
actions_verified_total
```

Latency metrics:

```text
event_ingestion_latency
normalization_latency
correlation_latency
evidence_generation_latency
signature_latency
verification_latency
propagation_latency
decision_latency
authorization_latency
enforcement_latency
end_to_end_response_latency
```

Resource metrics:

```text
CPU
memory
network bandwidth
eBPF map usage
ring-buffer pressure
queue depth
storage usage
```

---

# 48. Attack and Failure Experiments

At minimum, the test plan should include:

### Experiment 1 — Normal workload

Establish baseline noise.

### Experiment 2 — Local suspicious event

Demonstrate local observation.

### Experiment 3 — Multi-stage attack chain

Demonstrate cross-event correlation.

### Experiment 4 — Cross-node corroboration

Demonstrate distributed evidence.

### Experiment 5 — Tampered message

Modify a signed assertion and verify rejection.

### Experiment 6 — Replay

Resend a previously valid assertion and verify freshness/replay protection.

### Experiment 7 — False evidence

A participant intentionally produces false but correctly signed evidence.

### Experiment 8 — Correlated evidence

Several participants report evidence derived from the same underlying source. Evaluate naive quorum versus evidence independence.

### Experiment 9 — Contradiction

Some participants support and others reject a compromise hypothesis.

### Experiment 10 — Partition

Disconnect nodes and evaluate local versus distributed behavior.

### Experiment 11 — Compromised analysis component

Simulate or safely isolate a compromised analytical component and measure what authority it can exercise.

### Experiment 12 — Performance

Increase event rate, node count, and evidence volume.

---

# 49. Production Feasibility Criteria

The project should eventually be considered production-oriented only when:

```text
privileges are minimized
components are compartmentalized
keys are managed securely
updates are controlled
rollbacks exist
failure states are explicit
metrics are available
security events are auditable
policy is versioned
artifacts are reproducible or provenance-attested
third-party dependencies are tracked
container/host deployment is documented
operator recovery is documented
```

A working lab demonstration is not a production certification.

---

# 50. Production Integration Position

The project should not attempt to replace all established runtime-security products.

A more plausible production architecture is:

```text
Existing runtime/security sensors
        ↓
Tetragon / Falco / Tracee / platform telemetry / other sources
        ↓
PROJECT-CODENAME evidence layer
        ↓
provenance / independence / trust / distributed authorization
        ↓
existing or PROJECT-CODENAME bounded enforcement
```

The project can also operate with its own C eBPF sensors for research control.

This gives two modes:

```text
Research sensor mode
    ↓
own eBPF programs

Integration mode
    ↓
consume mature external security telemetry
```

This distinction will help prevent the project from being judged solely as a competitor to mature runtime-security products.

---

# 51. Development Philosophy

The implementation must use **vertical slices**.

The correct sequence is:

```text
small real observation
        ↓
small real evidence
        ↓
small real signature
        ↓
small real transmission
        ↓
small real peer verification
        ↓
small real decision
        ↓
small real authorization
        ↓
small real containment
        ↓
repeat and expand
```

Do not build:

```text
all backend
→ all networking
→ all sensor code
→ all dashboard
→ then attempt integration
```

The end-to-end chain must exist early.

---

# 52. First Real Vertical Slice

The first useful end-to-end slice should be:

```text
Linux process execution
        ↓
C eBPF tracepoint program
        ↓
Rust BPF broker
        ↓
C++ event normalization
        ↓
security evidence object
        ↓
Rust signature service
        ↓
Node B
        ↓
Rust network gateway
        ↓
signature verification
        ↓
C++ evidence correlation
        ↓
security decision
        ↓
Rust authorization/enforcement broker
        ↓
bounded local response
        ↓
verification
```

This is intentionally small. It is the seed from which the whole project grows.

---

# 53. Recommended Initial Testbed

The initial testbed should use:

```text
Development host
       │
       ├── Linux VM A
       ├── Linux VM B
       └── Linux VM C
```

A later heterogeneous testbed can add:

```text
ARM64 Linux node
x86_64 Linux node
physical LAN
container runtime
Kubernetes/k3s
```

The project should preserve environment metadata for every experiment:

```text
OS distribution
kernel version
architecture
CPU
memory
project commit
compiler/toolchain versions
eBPF toolchain versions
container runtime
Kubernetes version if applicable
```

---

# 54. Safety Boundary for Demonstrations

All attack experiments must remain within:

```text
owned or explicitly authorized systems
isolated networks/labs
synthetic credentials
synthetic payloads
controlled workloads
reversible containment
```

Do not use:

```text
real credentials
public targets
uncontrolled malware
unapproved exploitation
production systems
```

The project is intended to study system behavior, not to create operational harm.

---

# 55. Future Enhancement Gate

An enhancement may be added only if it satisfies at least one of:

1. improves the core security property;
2. answers a research question;
3. improves measured production feasibility;
4. provides a necessary integration point;
5. reduces a documented limitation;
6. materially improves reproducibility or observability.

An enhancement must be deferred if it:

- adds technology without a measurable purpose;
- makes the system harder to validate without increasing research value;
- consumes substantial time without strengthening the core research question;
- exists primarily for visual/demo appeal;
- duplicates a mature external system without contributing new knowledge.

---

# 56. Enhancement Roadmap

## Phase E1 — Remaining V3

Potential additions:

```text
large-scale evidence fabric
federated evidence exchange
privacy-preserving evidence sharing
rich query language
large graph optimization
cross-domain evidence correlation
```

## Phase E2 — Remaining V4

Potential additions:

```text
capability delegation
revocation
threshold signatures
aggregate signatures
multi-domain authorization
cross-domain trust
```

## Phase E3 — V5

Potential additions:

```text
security-plane monitoring
agent trust degradation
agent isolation
secure re-enrollment
attestation
TPM/TEE integration
signed BPF release policies
```

## Phase E4 — AI/ML

Only if justified by measurable improvement.

## Phase E5 — V6

Distributed eBPF scheduling.

## Phase E6 — V7

eBPF + DPU/SmartNIC + programmable network dataplane.

---

# 57. Candidate Paper Portfolio

The system is intentionally designed as a research platform rather than a single-paper artifact.

## Paper A — Evidence Independence

Possible title direction:

> Evidence Independence in Distributed Runtime Security Decisions

Core question:

```text
Does evidence diversity/independence outperform raw node-count quorum
when participants may be compromised or correlated?
```

---

## Paper B — Distributed Security Authorization

Possible direction:

> From Runtime Evidence to Bounded Distributed Security Authority

Core contribution:

```text
evidence
→ validated decision
→ narrow cryptographic capability
→ target-side verification
```

---

## Paper C — Compromised Participant Resilience

Possible direction:

> Security Decisions Under Malicious Runtime-Security Participants

Core question:

```text
How much damage can one or more false evidence sources cause?
```

---

## Paper D — Partition-Aware Security

Possible direction:

> Local Containment Under Distributed Security Partition

Core question:

```text
How should authority degrade when the security mesh cannot communicate?
```

---

## Paper E — Performance

Possible direction:

> Cost of Provenance-Aware Distributed Runtime Security with eBPF

Core question:

```text
What is the CPU/network/latency price of richer security reasoning?
```

---

# 58. Criteria for a Successful Research Paper

The project should not publish merely because a prototype works.

A publishable result requires:

```text
clearly bounded problem
        ↓
credible literature gap
        ↓
explicit hypothesis
        ↓
reproducible implementation
        ↓
strong baselines
        ↓
adversarial cases
        ↓
quantitative results
        ↓
limitations
        ↓
reproducible artifact
```

A negative result may also be scientifically valuable if it demonstrates that a proposed architecture fails under realistic correlated evidence, overhead, or partition conditions.

---

# 59. What Would Make the Project Truly Valuable?

The project should ideally demonstrate all four:

## 1. Better reasoning

The system distinguishes meaningful evidence from noise or duplicate reports.

## 2. Safer authority

A compromised detector cannot directly force a high-impact action.

## 3. Useful resilience

Local protection continues when the distributed system is degraded.

## 4. Acceptable cost

The added reasoning and communication overhead is measurable and justified.

If one of these four fails, the project must document the trade-off rather than hide it.

---

# 60. What Would Make the Project a Failure?

The project would be strategically unsuccessful if it becomes any of the following:

### A dashboard demo without kernel reality

```text
fake attack
→ UI animation
```

### A clone of Tetragon/Falco

```text
eBPF events
→ alerts
```

with no distributed research contribution.

### A blockchain project in disguise

Adding blockchain solely to claim decentralization is explicitly rejected.

### A naive quorum system

```text
3/5 reports = true
```

without examining independence/correlation.

### An AI wrapper

```text
logs → LLM → block
```

without measurable benefit or deterministic safety boundaries.

### A monolithic privileged daemon

A single process owning:

```text
network
keys
BPF
root
enforcement
```

would contradict the project's security architecture.

### An overextended academic prototype

Attempting to implement every V3/V4/V5/V6/V7 capability before the base system is scientifically evaluated is explicitly prohibited.

---

# 61. Current Scope: INCLUDED

The following are current core scope:

```text
✓ Linux-first runtime observation
✓ C eBPF sensor layer
✓ multiple data sources where justified
✓ multi-node environment
✓ normalized security observations
✓ provenance-rich evidence
✓ cryptographic node identity
✓ signed security assertions
✓ authenticated peer exchange
✓ replay/tamper protection
✓ local and remote evidence correlation
✓ evidence independence model
✓ compromise hypotheses
✓ trust-aware decision context
✓ bounded action authorization
✓ cryptographic authorization object
✓ target-side validation
✓ bounded reversible containment
✓ independent enforcement verification
✓ auditability
✓ fault/partition experiments
✓ performance evaluation
✓ BTech/MTech/research progression
✓ production-oriented architecture
```

---

# 62. Current Scope: EXCLUDED FROM CORE

```text
✗ blockchain
✗ cryptocurrency
✗ generic distributed database
✗ full autonomous destructive remediation
✗ universal malware detection
✗ DPU/SmartNIC requirement
✗ programmable switch requirement
✗ sched_ext requirement
✗ mandatory AI/ML
✗ mandatory Kubernetes dependency
✗ complete multi-OS implementation
✗ full V5 self-protecting security plane
✗ global federation at Internet scale
```

These can become future research or engineering branches only if justified.

---

# 63. The Project's Central Invariants

The following statements are architectural invariants.

### Invariant I1

```text
Signed evidence ≠ truth
```

### Invariant I2

```text
Signed evidence ≠ authorization
```

### Invariant I3

```text
Authentication ≠ trust
```

### Invariant I4

```text
Node count ≠ evidence independence
```

### Invariant I5

```text
Distributed recommendation ≠ unrestricted execution authority
```

### Invariant I6

```text
A compromised analytical component must not automatically gain kernel authority
```

### Invariant I7

```text
A failed network must not silently disable all local security
```

### Invariant I8

```text
A failed dashboard must not disable enforcement
```

### Invariant I9

```text
The core system must not depend on AI/ML
```

### Invariant I10

```text
A higher-impact action must have stronger authorization than a low-impact observation
```

### Invariant I11

```text
Every major security claim must be experimentally testable
```

### Invariant I12

```text
Project complexity must not grow faster than measurable research value
```

---

# 64. Current Definition of “Production Grade”

For this project, “production grade” means the design and implementation have addressed, rather than merely mentioned:

```text
security boundaries
failure behavior
key lifecycle
policy lifecycle
upgrade path
rollback
observability
resource limits
supply-chain provenance
reproducibility
compatibility
operational deployment
incident handling
```

It does not mean:

```text
“we ran it on one VM and it didn't crash.”
```

---

# 65. Current Definition of “Research Grade”

Research grade means:

```text
a specific question is answerable
        ↓
a hypothesis can be falsified
        ↓
baselines are credible
        ↓
experiments are repeatable
        ↓
results have statistical treatment where appropriate
        ↓
limitations are explicit
        ↓
artifacts can be inspected/reproduced
```

---

# 66. Current Definition of “BTech Grade”

BTech grade does not mean “simple.”

It means the system has a manageable complete story:

```text
real kernel observation
→ evidence
→ authenticated exchange
→ cross-node reasoning
→ bounded authorization
→ real containment
→ visible proof
```

The advanced mathematical trust model can remain limited, but the architectural loop must be real.

---

# 67. Current Definition of “MTech Grade”

MTech grade adds:

```text
formalized model
+ adversarial participants
+ partition/failure evaluation
+ meaningful comparison
+ performance characterization
+ evidence-independence analysis
```

The difference is not merely “more code.”

It is more **knowledge generation**.

---

# 68. Current Definition of “Research Publication Grade”

The system becomes publication-grade when a limited subset of its capabilities has produced a defensible, measurable contribution.

The full production system does not need to be finished before a research paper can be written.

For example:

```text
BTech complete system
       ↓
MTech adversarial experiments
       ↓
Paper specifically on evidence independence
```

This avoids delaying research until every production feature exists.

---

# 69. Current Definition of “Production Prototype”

A production prototype is reached when:

```text
core architecture works
+ security boundaries are hardened
+ operational deployment is documented
+ failures are controlled
+ upgrades are safe
+ provenance is established
+ performance is characterized
```

Only then should a controlled deployment beyond the research lab be considered.

---

# 70. Decision Matrix for Future Additions

Before adding a proposed feature, answer:

| Question | Required answer |
|---|---|
| What problem does it solve? | Specific problem |
| Which invariant does it strengthen? | Named invariant |
| Which research question does it support? | RQ identifier |
| What new attack surface does it add? | Documented |
| What performance cost does it add? | Measurable |
| Can the core system function without it? | Yes/No |
| Can it be isolated? | Yes/No |
| Does mature external software already solve it? | Comparison |
| Is it required now? | Yes/No |
| If deferred, where does it belong? | V3/V4/V5/V6/V7/other |

If the answer to the last question is “not required now,” defer it.

---

# 71. Current Long-Term Vision

The long-term project family may eventually become:

```text
                    PROJECT-CODENAME
                           │
             ┌─────────────┼─────────────┐
             │             │             │
        Security       Authorization   Trust
             │             │             │
             └─────────────┼─────────────┘
                           │
                   Distributed Evidence
                           │
             ┌─────────────┼─────────────┐
             │             │             │
           Linux        Other OSes      Edge
             │
            eBPF
             │
        future V5
             │
      trusted computing
             │
        future V6/V7
             │
     programmable systems
```

The project should grow as a family of technically coherent research directions rather than as one endlessly expanding monolith.

---

# 72. Core Strategic Statement

The project should ultimately be explainable in one paragraph:

> A distributed Linux infrastructure cannot safely treat every security observation as authority, especially when some participating nodes may themselves be compromised. `PROJECT-CODENAME` therefore collects real runtime evidence close to the operating-system event using eBPF and related mechanisms, preserves provenance and cryptographic attribution, shares compact evidence among independently operating nodes, evaluates evidence quality and independence instead of blindly counting reports, and converts only policy-approved evidence into narrowly scoped security authority. The target node independently validates that authority before performing a bounded local response. The architecture deliberately compartmentalizes observation, analysis, communication, cryptographic trust, and enforcement so that failure or compromise of one component does not automatically grant unrestricted authority to another or to the host kernel.

That paragraph is the strategic heart of the project.

---

# 73. Source and Research Basis

This document was prepared from the existing project specification and the project-design discussions, then checked against current technical and research sources.

Important external references include:

### [1] Zhou, Leckie, Karunasekera et al., “A survey of coordinated attacks and collaborative intrusion detection,” Computers & Security, 2010.
https://doi.org/10.1016/j.cose.2009.06.008

Use in project reasoning: establishes that distributed/coordination attacks create evidence fragmented across observation domains and that architecture plus alert correlation are longstanding collaborative IDS problems.

### [2] Li, Meng, Kwok, “Surveying Trust-based Collaborative Intrusion Detection: State-of-the-Art, Challenges and Future Directions,” IEEE Communications Surveys & Tutorials, published 2022.
https://doi.org/10.1109/COMST.2021.3139052

Use in project reasoning: establishes prior research on distributed/collaborative IDS, trust among detectors, insider attacks and practical challenges.

### [3] Verizon, 2025 Data Breach Investigations Report.
https://www.verizon.com/about/news/2025-data-breach-investigations-report

Use in project reasoning: current public incident statistics relevant to credentials, vulnerability exploitation, third-party involvement and ransomware.

### [4] Google Cloud / Mandiant, M-Trends 2025.
https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2025

Use in project reasoning: incident-response observations concerning exploitation and stolen credentials.

### [5] Cilium Tetragon project.
https://github.com/cilium/tetragon

Use in project reasoning: current production-oriented eBPF security observability/runtime-enforcement reference system.

### [6] Tetragon production users and deployment references.
https://github.com/cilium/tetragon/blob/main/USERS.md

Use in project reasoning: evidence that eBPF runtime-security systems are already deployed operationally.

### [7] Duan, Levitt, Meling, Peisert, “ByzID: Byzantine Fault Tolerance from Intrusion Detection,” SRDS 2014.
DOI: https://doi.org/10.1109/SRDS.2014.28

Use in project reasoning: establishes prior connection between intrusion detection and Byzantine failure detection/fault-tolerant distributed services.

### [8] Gbadamosi et al., “The eBPF Runtime in the Linux Kernel,” 2024.
https://arxiv.org/abs/2410.00026

Use in project reasoning: background on eBPF runtime design, verification, dynamic kernel programmability and production trajectory.

### [9] Zhou et al., “DINT: Fast In-Kernel Distributed Transactions with eBPF,” NSDI 2024.
https://www.usenix.org/conference/nsdi24/presentation/zhou-yang

Use in project reasoning: demonstrates eBPF's intersection with distributed systems and kernel networking.

### [10] Chen et al., “eTran: Extensible Kernel Transport with eBPF,” NSDI 2025.
https://www.usenix.org/conference/nsdi25/presentation/chen-zhongjie

Use in project reasoning: demonstrates programmable kernel transport and eBPF's expanding role in systems networking.

### [11] Zhong et al., “XRP: In-Kernel Storage Functions with eBPF,” OSDI 2022.
https://www.usenix.org/conference/osdi22/presentation/zhong

Use in project reasoning: demonstrates eBPF as a programmable kernel/storage substrate beyond networking.

### [12] Zhang et al., “Virtualizing eBPF with Late-Binding,” OSDI 2026.
https://www.usenix.org/conference/osdi26/presentation/zhang-jing

Use in future-research reasoning: current 2026 work showing active research around multi-tenant eBPF isolation and virtualization.

### [13] Linux eBPF documentation.
https://docs.kernel.org/bpf/

Use in project reasoning: normative reference for Linux BPF architecture, verifier, maps, program types and related kernel mechanisms.

---

# 74. Evidence Classification for Future Literature Review

Every later claim about novelty should be labeled mentally—and where useful explicitly—as one of:

```text
ESTABLISHED FACT
    supported directly by a source

PRIOR ART
    demonstrated by an existing paper/project/product

PROJECT DESIGN CHOICE
    deliberately selected for PROJECT-CODENAME

RESEARCH HYPOTHESIS
    proposed but not yet proven

EXPERIMENTAL RESULT
    measured by the project

OPEN QUESTION
    unresolved after literature review
```

This prevents the final thesis/paper from turning a design assumption into a factual claim.

---

# 75. Current Novelty Position — Provisional

The current project must **not** claim that any one of the following is novel by itself:

```text
eBPF runtime security
collaborative IDS
trust among IDS nodes
signed messages
quorum voting
distributed security telemetry
runtime containment
```

The provisional novelty candidate is the **combination and evaluation of**:

```text
rich Linux runtime evidence
        +
cryptographic provenance
        +
evidence independence
        +
distributed compromise assessment
        +
separation of evidence and authority
        +
capability-bounded security authorization
        +
target-side revalidation
        +
partition-aware bounded response
        +
compartmentalized implementation
```

This is explicitly **provisional** until the deeper prior-art review is completed.

---

# 76. Final Scope Freeze for This Document Version

## Build now

```text
V1 foundation
V2 evidence independence/provenance core
selected V3 evidence fabric
selected V4 bounded authorization
Linux-first implementation
C eBPF
C++ analytical core
Rust security boundaries
human-approved containment
policy-controlled autonomous bounded containment
```

## Defer until base is complete

```text
advanced V3 federation/query/privacy features
advanced V4 delegation/revocation/aggregate crypto
V5 security-plane self-protection
AI/ML
```

## Future research only

```text
V6 distributed eBPF scheduling
V7 eBPF + DPU/programmable dataplane
```

---

# 77. Next Document Dependency

This document is the parent for `02_System_Architecture_Trust_Model_and_Technical_Design.md`.

DOC-02 must convert the strategic decisions here into:

```text
component architecture
process boundaries
trust zones
privilege model
eBPF hook strategy
C/C++/Rust boundaries
IPC architecture
data structures
cryptographic protocol
identity model
evidence model
evidence graph model
compromise-state model
authorization protocol
enforcement model
failure states
recovery behavior
platform abstraction
```

DOC-02 must not introduce V6/V7 implementation requirements or make V5 mandatory.

---

# 78. Final Decision Summary

```text
Project name:
    Temporary technical codename; final name undecided.

Project family:
    V1–V5 = one evolving security architecture.
    V6–V7 = separate future research branches.

Current system:
    V2 + selected V3 + selected V4.

Primary problem:
    Trustworthy distributed security decisions from fragmented runtime evidence.

Primary research angle:
    Evidence independence + provenance + bounded authorization.

Primary sensor:
    eBPF, supplemented by justified Linux/platform telemetry.

Initial platform:
    Linux.

Long-term architecture:
    Platform-extensible.

Languages:
    C → eBPF.
    C++ → analytical/high-performance core.
    Rust → security/privilege/crypto/network/enforcement boundaries.

Containment:
    Human-approved and policy-controlled autonomous bounded containment.

AI:
    Outside core; future only where measurably useful.

Security:
    Strong process and privilege compartmentalization.

Core invariant:
    No evidence source should automatically possess unrestricted security authority.

Core research claim candidate:
    Evidence independence may provide safer distributed security decisions than
    simple participant-count quorum under correlated or compromised evidence.

Academic trajectory:
    complete BTech vertical slice
    → MTech adversarial/experimental depth
    → focused research paper(s)
    → hardened production prototype.

Ultimate direction:
    a production-oriented, research-grade distributed security platform
    whose local runtime sensing and bounded enforcement are close to the OS,
    while trust and security authority remain distributed and compartmentalized.
```

---

# 79. End of DOC-01

**Document ID:** DOC-01  
**Technical Codename:** `PROJECT-CODENAME`  
**Status:** Foundational / Source of Truth  
**Next document:** `02_System_Architecture_Trust_Model_and_Technical_Design.md`
