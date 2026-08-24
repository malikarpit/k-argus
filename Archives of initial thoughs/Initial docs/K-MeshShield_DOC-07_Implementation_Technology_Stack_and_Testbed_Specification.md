# K-MeshShield — DOC-07
## Implementation, Technology Stack & Testbed Specification

**Document ID:** KM-DOC-07  
**Project:** K-MeshShield  
**Status:** Engineering Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Student Development Team, Technical Evaluators, Research Supervisor  
**Depends On:** DOC-01 through DOC-06  

---

## 1. Purpose

This document converts the K-MeshShield architecture and security model into a concrete implementation environment.

It defines:

- languages and programming ecosystems;
- kernel and eBPF technologies;
- user-space agent technologies;
- distributed communication technologies;
- cryptographic primitives;
- container and Kubernetes technologies;
- dashboard and API technologies;
- development machines;
- Linux virtual machines;
- Raspberry Pi deployment;
- optional x86 Linux/cloud nodes;
- testbed topology;
- software prerequisites;
- repository structure;
- build and deployment workflow;
- development tooling;
- technology selection rationale;
- per-level implementation requirements;
- fallback technologies when an initial choice proves unsuitable;
- resource requirements and practical constraints.

This document does **not** freeze every technology permanently. Technologies that materially affect research validity—especially the distributed-state mechanism—remain subject to explicit architectural decision gates.

---

# 2. Implementation Philosophy

K-MeshShield is intended to be a **real executable experimental system**, not a UI simulation.

The implementation shall therefore prioritize the following order:

```text
Real Linux behavior
        ↓
Real kernel observation
        ↓
Real security event generation
        ↓
Real node-to-node communication
        ↓
Real authentication and evidence validation
        ↓
Real decision logic
        ↓
Real enforcement
        ↓
Measurement
        ↓
Research interpretation
```

A dashboard may visualize the system, but it is not itself the system.

The Level-3 project demonstration must remain functional even if the dashboard is removed.

---

# 3. Reference Technology Stack

## 3.1 Primary Stack

| Layer | Primary Technology | Status |
|---|---|---|
| Host OS | Linux | Required for real kernel-security experiments |
| Kernel security instrumentation | eBPF | Required |
| eBPF development | Aya / Rust ecosystem | Primary candidate |
| Systems language | Rust | Primary |
| Async runtime | Tokio | Primary |
| Agent/API framework | Axum | Primary |
| Node communication | gRPC or QUIC over authenticated channels | Initial candidate |
| Cryptographic identity | Ed25519 | Primary candidate |
| Transport security | TLS 1.3 / mTLS | Primary |
| Hashing | SHA-256 or BLAKE3 | Candidate; benchmark if relevant |
| Container runtime | containerd / Docker | Environment-dependent |
| Kubernetes | Kubernetes | Level 2+ integration |
| Kubernetes node-local deployment | DaemonSet | Level 2+ |
| Cluster development | kind / k3s | Based on testbed phase |
| Dashboard | React + TypeScript + Vite | Primary |
| API serialization | Protobuf or versioned JSON | Decision gate |
| Structured logs | JSON | Primary |
| Metrics | Prometheus-compatible metrics | Primary candidate |
| Visualization | React dashboard / graph view | Level 2+ |
| CI | GitHub Actions | Preferred |
| Containers | OCI-compatible images | Required for packaged agent |
| Testing | Rust unit/integration + shell/Python orchestration | Primary |

The table represents the **default implementation direction**, not a claim that every technology must remain unchanged through Level 4.

---

# 4. Why Rust Is the Primary Language

Rust is selected as the primary implementation language because K-MeshShield is fundamentally a systems-security project rather than a conventional web application.

The core agent must handle:

- privileged Linux interaction;
- high-frequency event handling;
- asynchronous networking;
- cryptographic verification;
- state machines;
- security-sensitive parsing;
- concurrent execution;
- long-running daemon behavior.

Rust is therefore preferred for the security-critical path.

### Primary Rust responsibilities

```text
kmesh-agent
├── event ingestion
├── event normalization
├── local correlation
├── evidence generation
├── cryptographic identity
├── peer communication
├── distributed state handling
├── policy evaluation
├── action authorization
├── audit logging
└── control API
```

### Rust is not chosen merely for novelty

The selection is based on the project's need for memory-safe systems software and a single language that can cover the privileged agent, networking, cryptography, and control plane.

---

# 5. eBPF Implementation Strategy

## 5.1 Role of eBPF

The eBPF layer is responsible for kernel-adjacent observation and selected enforcement primitives.

Linux documents eBPF-based LSM programs as a mechanism for runtime instrumentation of LSM hooks that can implement system-wide mandatory-access-control and audit policies. citeturn835395search5

The project shall initially target a small, explainable event surface rather than attempting to observe every kernel event.

### Initial event classes

1. Process execution
2. File/sensitive-object access
3. Network connection attempts
4. Privilege/security-context changes where practical

---

## 5.2 Recommended eBPF Learning/Implementation Sequence

```text
Basic eBPF program
      ↓
Tracepoint-based observation
      ↓
BPF maps / ring buffer
      ↓
Userspace event ingestion
      ↓
Process lifecycle detection
      ↓
Network event detection
      ↓
Sensitive-file detection
      ↓
LSM enforcement
      ↓
Performance optimization
      ↓
CO-RE portability work
```

BTF is important to this path because the Linux kernel documents BTF as the metadata contract used by BPF tooling, including type information and CO-RE relocation information. citeturn835395search0

---

## 5.3 Aya

Aya is the primary candidate for the Rust eBPF layer.

Its current development documentation requires a Rust stable toolchain, a nightly toolchain with `rust-src`, `bpf-linker`, `cargo-generate`, and `bpftool` for common development workflows. citeturn835395search6

This means the team must maintain a **Linux development environment** for the final eBPF toolchain even when development is initiated from macOS.

---

# 6. Linux Requirement

## 6.1 Core Rule

The actual K-MeshShield kernel sensor must run on **Linux**.

The Mac is therefore a development/orchestration machine, not the primary target kernel for eBPF enforcement.

### Correct architecture

```text
MacBook
  │
  ├── IDE
  ├── Git
  ├── documentation
  ├── dashboard
  ├── test orchestration
  └── Linux virtualization
            │
            ▼
        Linux kernel
            │
            ▼
           eBPF
            │
            ▼
       K-MeshShield Agent
```

---

## 6.2 Why the Mac remains useful

The Mac can host:

- source code;
- build orchestration;
- Git repository;
- documentation;
- dashboard development;
- API development;
- Kubernetes client tools;
- Linux virtual machines;
- multiple test nodes;
- traffic generation;
- experiment orchestration;
- result collection.

The Mac may also act as an ordinary participating machine at the application/network level, but the project shall not claim that macOS itself provides equivalent Linux eBPF/LSM functionality.

---

# 7. Recommended Hardware Testbed

## 7.1 Minimum Development Testbed

```text
Developer MacBook
      │
      ▼
Linux VM
      │
      ▼
K-MeshShield single-node prototype
```

Purpose:

- learn eBPF;
- develop the agent;
- run local attacks;
- validate enforcement;
- debug event pipelines.

---

## 7.2 Level-2 Distributed Testbed

```text
MacBook
 ├── Linux VM A
 ├── Linux VM B
 └── Linux VM C
```

Purpose:

- node authentication;
- distributed messages;
- evidence propagation;
- state convergence;
- failure testing.

The three nodes do not need to be physically separate to test the protocol. However, at least one physically separate Linux machine should be introduced before claiming hardware/network realism.

---

## 7.3 Recommended Level-3 Testbed

```text
                    MacBook
              Development / Control
                      │
              ┌───────┴────────┐
              │                │
           Linux VM A       Linux VM B
              │                │
              └──────┬─────────┘
                     │
                Real LAN / VPN
                     │
                     ▼
                Raspberry Pi 5
                  Linux ARM64
```

This creates a heterogeneous test environment with:

- Apple development hardware;
- virtualized Linux nodes;
- a real ARM Linux node;
- real inter-node network communication.

This is particularly valuable for the project's heterogeneous-node objective.

---

# 8. Raspberry Pi Role

The Raspberry Pi 5 should be treated as a **real Linux security node**, not merely an auxiliary display device.

It can be used for:

- ARM64 K-MeshShield agent execution;
- eBPF runtime measurements;
- remote-node communication;
- network impairment experiments;
- resource-constrained benchmarking;
- heterogeneous-node validation.

### Raspberry Pi experiment examples

```text
Experiment A
x86 Linux VM vs ARM64 Pi event latency

Experiment B
CPU overhead under event load

Experiment C
security-state propagation across heterogeneous nodes

Experiment D
node disconnection / reconnection
```

---

# 9. Optional x86 Linux Machine or Cloud VM

A Linux x86_64 machine is recommended but not mandatory for Level 3.

It becomes useful for:

- validating architecture portability;
- comparing x86_64 and ARM64 behavior;
- larger experiments;
- Kubernetes worker testing;
- optional remote-network experiments.

The project should not depend on expensive cloud infrastructure.

A small Linux VM or existing lab machine is sufficient for many experiments.

---

# 10. Linux Distribution Strategy

## Primary recommendation

Use a current, stable Ubuntu LTS Linux environment for initial development and experiments unless a specific kernel feature requires another distribution.

Reasons:

- broad tooling availability;
- predictable package management;
- good Rust/eBPF tooling support;
- extensive documentation;
- straightforward VM and Raspberry Pi workflows.

The exact kernel version used in experimental results must always be recorded.

### Every experiment should report

```text
OS distribution
kernel version
architecture
CPU
memory
K-MeshShield commit
compiler/toolchain versions
eBPF toolchain versions
container runtime version
Kubernetes version, if applicable
```

---

# 11. Kubernetes Integration Strategy

Kubernetes is not the first dependency.

The system should work as a **standalone Linux security agent before Kubernetes integration**.

This prevents Kubernetes complexity from hiding kernel/security bugs.

### Sequence

```text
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

A Kubernetes DaemonSet is appropriate for a node-local security agent because Kubernetes defines DaemonSets specifically for running a copy of a Pod on all or selected nodes, including node-local monitoring and related infrastructure facilities. citeturn835395search1

The K-MeshShield DaemonSet therefore becomes a Level-2/Level-3 integration mechanism, not a prerequisite for the basic security engine.

---

# 12. Kubernetes Distribution Options

## Option A — kind

Recommended for local multi-node Kubernetes experiments where most nodes are represented as containers.

### Advantage

- easy cluster recreation;
- good for CI;
- low resource overhead;
- excellent repeatability.

### Limitation

It is not the preferred environment for the most realistic kernel-level experiments because the node/kernel relationship is not equivalent to independent physical Linux hosts.

Therefore:

> kind is primarily an integration/test environment, not the sole evidence for production-like eBPF performance claims.

---

## Option B — k3s

Use when the project needs lightweight Kubernetes on the Raspberry Pi or multiple independent Linux machines.

This is especially useful for the heterogeneous Level-3 testbed.

---

## Option C — full Kubernetes distribution

Only consider this when the project requires features unavailable in the lightweight environments.

Do not add operational complexity without a concrete requirement.

---

# 13. Userspace Agent Architecture

The core agent should be one executable initially.

Suggested process structure:

```text
kmesh-agent
│
├── ebpf-loader
├── event-ingestor
├── normalizer
├── correlator
├── evidence-engine
├── identity-manager
├── mesh-network
├── state-manager
├── decision-engine
├── enforcement-manager
├── audit-log
└── metrics
```

Later these modules may split into separate processes if measurement or isolation demonstrates a benefit.

Do not create microservices for cosmetic architectural complexity.

---

# 14. Distributed Communication

## 14.1 Initial Communication Strategy

Begin with authenticated point-to-point communication.

```text
Node A ←── secure channel ──→ Node B
Node A ←── secure channel ──→ Node C
Node B ←── secure channel ──→ Node C
```

The first protocol should optimize for:

- clarity;
- observability;
- debuggability;
- deterministic tests.

A lightweight gRPC or QUIC-based design is therefore preferred initially.

---

## 14.2 Later Communication Strategy

A more decentralized peer-discovery or overlay mechanism may be evaluated later.

`libp2p` should be considered only if the requirements demonstrate a need for:

- dynamic peer discovery;
- NAT traversal;
- multiple transports;
- larger peer sets;
- decentralized topology management.

Do not adopt it simply because the project is called a mesh.

---

# 15. Cryptographic Technology

## 15.1 Node identity

Each node receives a cryptographic identity.

Conceptually:

```text
Node Identity
├── public key
├── private key
├── node identifier
├── certificate/credential
└── enrollment status
```

---

## 15.2 Message authentication

Security assertions should be cryptographically authenticated.

A conceptual assertion:

```json
{
  "assertion_id": "A-1024",
  "node_id": "node-a",
  "event_type": "credential_access_chain",
  "observed_at": "...",
  "sequence": 1812,
  "policy_epoch": 4,
  "evidence_digest": "...",
  "confidence": 0.94,
  "signature": "..."
}
```

The receiver must validate:

1. signer identity;
2. signature;
3. message freshness;
4. sequence/replay state;
5. schema validity;
6. authorization to submit that class of assertion.

---

# 16. Transport Security

Authenticated transport is preferred in addition to application-level signatures.

```text
TLS/mTLS
     +
message-level signature
```

The two layers answer different questions.

### Transport security

> Is this communication channel associated with an authenticated peer?

### Message signature

> Did this exact security assertion originate from the claimed signing identity and remain unchanged?

This separation is consistent with the threat model established in DOC-06.

---

# 17. Data Serialization

## Initial recommendation

Use versioned JSON for debugging and early development where human readability is more valuable than maximum efficiency.

Example:

```json
{
  "version": 1,
  "type": "security_assertion",
  "id": "A-1024",
  "node": "node-a",
  "timestamp": "..."
}
```

## Later recommendation

Evaluate Protobuf when:

- message volume becomes significant;
- schema evolution becomes complex;
- bandwidth becomes a measured bottleneck;
- performance experiments require binary serialization.

The project should measure rather than assume that binary serialization is necessary.

---

# 18. Local Storage

The first versions should minimize persistent storage.

Recommended logical stores:

```text
node identity
peer registry
recent replay state
security assertions
local policy state
audit events
experiment metadata
```

A lightweight embedded database may be used when persistence is required.

SQLite is a reasonable initial candidate because the project does not require distributed SQL in its first phases.

A larger database should only be introduced if a requirement justifies it.

---

# 19. Dashboard Stack

## Frontend

```text
React
TypeScript
Vite
```

## Backend

The Rust agent can expose an API directly through Axum.

### Dashboard responsibilities

```text
node status
threat events
security assertions
evidence graph
policy state
containment actions
peer relationships
partition status
timeline
metrics
```

The dashboard should never become a dependency of the enforcement path.

---

# 20. API Strategy

Initial API categories:

```text
GET  /health
GET  /nodes
GET  /events
GET  /assertions
GET  /policies
GET  /actions
GET  /metrics
POST /policy/validate
POST /test/attack
```

Production-oriented endpoints should be designed separately from experiment-only endpoints.

For example:

```text
/api/v1/...
/api/v1/lab/...
```

The lab API must never automatically exist in a production build.

---

# 21. Metrics and Observability

K-MeshShield must measure itself.

Required base metrics include:

```text
events_ingested_total
assertions_created_total
assertions_verified_total
messages_sent_total
messages_received_total
actions_proposed_total
actions_authorized_total
actions_enforced_total
message_rejection_total
policy_updates_total
peer_connection_count
security_state_version
```

Performance metrics:

```text
event_ingestion_latency
assertion_generation_latency
message_propagation_latency
verification_latency
decision_latency
enforcement_latency
CPU usage
memory usage
network bandwidth
```

---

# 22. Development Environment on the Mac

## Required

```text
Git
GitHub CLI (optional but useful)
VS Code / preferred IDE
Rust toolchain
Node.js
Docker
kubectl
kind or equivalent Kubernetes tooling
SSH
Python 3 for experiment scripts
```

The exact installation mechanism should be captured in a later environment bootstrap script.

---

# 23. Linux Development Environment

The Linux VM should contain:

```text
Rust stable
Rust nightly where required by eBPF build tooling
cargo
bpf-linker
bpftool
LLVM/Clang as required by the selected workflow
git
build-essential
kernel headers/development packages as required
Docker/containerd
tcpdump
a standard networking toolkit
```

Aya's current documentation explicitly calls out stable Rust, nightly Rust with `rust-src`, `bpf-linker`, `cargo-generate`, and `bpftool` as part of its development setup. citeturn835395search6

---

# 24. Repository Structure

Recommended repository structure:

```text
kmeshshield/
│
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
├── Cargo.toml
│
├── crates/
│   ├── kmesh-agent/
│   ├── kmesh-common/
│   ├── kmesh-crypto/
│   ├── kmesh-protocol/
│   ├── kmesh-policy/
│   ├── kmesh-state/
│   ├── kmesh-audit/
│   └── kmesh-api/
│
├── ebpf/
│   ├── programs/
│   │   ├── process/
│   │   ├── file/
│   │   ├── network/
│   │   └── lsm/
│   └── headers/
│
├── dashboard/
│   ├── src/
│   └── public/
│
├── deploy/
│   ├── docker/
│   ├── kubernetes/
│   └── systemd/
│
├── configs/
│   ├── dev/
│   ├── lab/
│   └── evaluation/
│
├── experiments/
│   ├── attacks/
│   ├── faults/
│   ├── traffic/
│   ├── benchmarks/
│   └── results/
│
├── tests/
│   ├── unit/
│   ├── integration/
│   ├── security/
│   └── distributed/
│
├── scripts/
│   ├── bootstrap/
│   ├── deploy/
│   ├── cleanup/
│   └── reproduce/
│
└── docs/
```

This structure is intentionally modular without becoming microservice-heavy.

---

# 25. Branching Strategy

Recommended:

```text
main
│
├── develop
│
├── feature/ebpf-process
├── feature/evidence-protocol
├── feature/node-identity
├── feature/mesh-transport
└── feature/enforcement
```

Security-critical changes should undergo review by at least one other team member.

---

# 26. CI Requirements

The CI pipeline should eventually perform:

```text
formatting
linting
unit tests
integration tests
protocol schema validation
security checks
container build
reproducibility checks
```

eBPF-specific CI should distinguish:

```text
build validation
Linux-kernel integration tests
runtime tests
```

A macOS-only CI runner must not be used as evidence that the Linux eBPF subsystem works.

---

# 27. Security-Sensitive Build Requirements

The following must be treated as high-risk components:

- eBPF programs;
- node authentication;
- message verification;
- policy evaluation;
- enforcement actions;
- deserialization;
- privileged filesystem/network operations.

Requirements:

1. Minimize unsafe Rust.
2. Isolate privileged code.
3. Validate all externally supplied fields.
4. Version security protocols.
5. Log security-relevant failures.
6. Avoid silent fallback from secure mode to insecure mode.
7. Keep test-only bypasses visibly separated from production paths.

---

# 28. Licensing Considerations for eBPF

The team must review licensing requirements for the actual eBPF programs and helpers used.

Linux kernel documentation notes that some BPF program types, including BPF LSM programs, have GPL-compatibility requirements due to the kernel interfaces they use. citeturn835395search3

Therefore the project must decide its repository licensing and packaging structure before public release.

This is a release-engineering issue, not an implementation blocker for private development.

---

# 29. Level-Specific Technology Requirements

## Level 0 — Architecture Proof

Required:

```text
Mac
Markdown documentation
architecture diagrams
protocol examples
basic Rust development environment
```

Linux eBPF is optional at this stage.

---

## Level 1 — Real Local Security

Required:

```text
Linux VM or physical Linux
Linux kernel with required eBPF support
Rust
Aya/eBPF toolchain
bpftool
basic attack workload
```

Deliverable:

> Real event detection and at least one real enforcement mechanism.

---

## Level 2 — Real Distributed Mesh

Required:

```text
2–3 Linux nodes
Rust agent
secure node identity
authenticated networking
security assertion protocol
local state
basic distributed evidence propagation
```

The nodes may initially be VMs.

---

## Level 3 — Evaluation Panel

Required:

```text
3+ Linux-capable nodes
at least one physical Linux node preferred
real eBPF
real enforcement
real distributed messaging
signed assertions
real attack scenario
real multi-node security response
dashboard
recorded benchmark results
repeatable deployment scripts
```

Recommended hardware:

```text
MacBook
Raspberry Pi 5
2 Linux VMs
```

---

## Level 4 — Real Experimental System

Recommended:

```text
3–6 Linux nodes
ARM + x86 where possible
physical + virtual nodes
Kubernetes integration
partition/fault testing
adversarial security-node testing
repeatable experiment harness
benchmark automation
```

---

## Level 5 — Research Extension

Possible additions:

```text
CRDT security state
BFT evidence agreement
adaptive trust
formal verification
federated clusters
large-scale simulation
formal attack models
cross-domain federation
```

---

# 30. Development-to-Lab Deployment Pipeline

```text
Developer Mac
       │
       ▼
Source code
       │
       ▼
Rust build / tests
       │
       ▼
Linux build environment
       │
       ▼
eBPF compilation
       │
       ▼
Container/package
       │
       ▼
Linux VM
       │
       ▼
Raspberry Pi / physical node
       │
       ▼
Multi-node experiment
       │
       ▼
Recorded result
```

Every important experiment should be reproducible from a Git commit plus configuration.

---

# 31. Testbed Topologies

## Topology A — Single Node

```text
Linux VM
 ├── victim workload
 ├── attacker workload
 └── K-MeshShield agent
```

Purpose: Level 1.

---

## Topology B — Three Virtual Nodes

```text
Node A ─── Node B
   \       /
      Node C
```

Purpose:

- mesh communication;
- evidence propagation;
- replay testing;
- partition testing.

---

## Topology C — Physical Heterogeneous Lab

```text
                 Mac
              /       \
            VM A      VM B
              \       /
               \     /
                Pi 5
```

Purpose:

- real network effects;
- architecture diversity;
- hardware-performance comparison.

---

## Topology D — Kubernetes Cluster

```text
             Control Plane
                   │
       ┌───────────┼───────────┐
       ▼           ▼           ▼
     Node A      Node B      Node C
       │           │           │
      Agent       Agent       Agent
```

The agent can be deployed as a DaemonSet for node-local operation, matching Kubernetes' intended DaemonSet semantics. citeturn835395search1

---

# 32. Failure Injection Environment

The testbed should be capable of simulating:

```text
packet loss
latency
jitter
node shutdown
agent crash
peer restart
clock skew within safe test bounds
message duplication
message reordering
network partition
resource pressure
malicious assertions
```

Linux traffic-control tooling can be used for network impairment; experiment scripts should make the configuration reproducible.

---

# 33. Attack Workload Environment

The project shall use intentionally controlled workloads.

Examples:

```text
benign web service
simulated attacker container
credential-access test workload
network-scanning test workload
privilege-change test workload
suspicious child-process workload
```

The attacks should be designed specifically for a safe lab environment.

No real credential theft or uncontrolled external targeting is required.

---

# 34. Resource Requirements

## Minimum

```text
Development laptop
8+ GB RAM available to Linux tooling
virtualization support
network connectivity
Raspberry Pi optional
```

## Recommended

```text
MacBook with sufficient RAM
Raspberry Pi 5
16+ GB development environment capacity
2–3 Linux VMs
local LAN
```

## Strong Level-4 setup

```text
MacBook
Raspberry Pi 5
2+ Linux VMs
1 x86 Linux machine/VM
managed local switch or equivalent network
optional low-cost cloud VM
```

The project should remain buildable without expensive dedicated infrastructure.

---

# 35. What Will Run on Which Machine?

| Component | Mac | Linux VM | Raspberry Pi | x86 Linux |
|---|---:|---:|---:|---:|
| Dashboard | Yes | Optional | No | Optional |
| Source development | Yes | Yes | Optional | Yes |
| Core agent | Optional client role | Yes | Yes | Yes |
| eBPF sensor | No native target | Yes | Yes | Yes |
| LSM enforcement | No native target | Yes | Yes | Yes |
| Distributed mesh | Yes as test client/control role | Yes | Yes | Yes |
| Attack workload | Yes at application level | Yes | Yes | Yes |
| Kubernetes client | Yes | Yes | Yes | Yes |
| Kubernetes worker | Optional | Yes | Yes | Yes |
| Main experiment control | Yes | Optional | No | Optional |
| Benchmark collection | Yes | Yes | Yes | Yes |

The table does not claim that every component should be deployed on every device.

---

# 36. Mac Demonstration Strategy

The final presentation can be controlled entirely from the Mac.

Example:

```text
Mac dashboard
      │
      ▼
Node A Linux VM
Node B Linux VM
Raspberry Pi
```

The evaluator sees the Mac dashboard but the enforcement occurs on Linux nodes.

This gives the team a polished presentation without compromising technical authenticity.

---

# 37. What the Evaluator Should Be Able to Verify

The panel should be able to observe at least the following chain:

```text
1. Linux workload is running.
2. A controlled malicious behavior is triggered.
3. Kernel-level event is observed.
4. K-MeshShield creates an evidence record.
5. Evidence is authenticated.
6. Evidence reaches another node.
7. The receiving node validates it.
8. Decision logic runs.
9. A security action is authorized.
10. The action changes actual system behavior.
11. The dashboard reflects the same event.
12. Logs permit reconstruction afterward.
```

This is the minimum standard for calling the Level-3 demonstration a real system.

---

# 38. Technology Decision Gates

The following must remain open decisions until experiments justify a final choice.

## TDG-01 — gRPC vs QUIC

Choose based on:

- latency;
- debugging;
- implementation complexity;
- message pattern;
- partition/reconnect behavior.

## TDG-02 — JSON vs Protobuf

Choose based on measured message overhead and schema needs.

## TDG-03 — CRDT vs log replication vs consensus

Do not decide from terminology.

Measure which guarantees the system actually requires.

## TDG-04 — libp2p vs direct peer transport

Introduce libp2p only if dynamic peer networking becomes a real requirement.

## TDG-05 — embedded storage vs file-based state

Keep state as simple as possible until persistence requirements become clear.

---

# 39. Recommended Initial Decisions

For the first implementation sprint:

```text
Rust
Tokio
Aya
Linux
JSON
TLS/mTLS
Ed25519
HTTP/REST for control API
simple authenticated TCP/HTTP2 or gRPC-style transport
SQLite or files only if persistence is needed
React + TypeScript dashboard
```

This is intentionally simpler than the full Level-4 architecture.

---

# 40. What We Should NOT Build Initially

Do not begin with:

```text
full Kubernetes operator
blockchain
BFT consensus
complex CRDT framework
large-scale SIEM
AI/ML detection
multi-cloud federation
service mesh integration
full production PKI
large database
microservice explosion
```

Each can become an enhancement after the basic real system works.

---

# 41. Implementation Order

The engineering order is fixed around dependency logic:

```text
1. Linux fundamentals
2. eBPF proof of life
3. event capture
4. local Rust agent
5. local policy/enforcement
6. evidence object
7. node identity
8. secure node-to-node transport
9. evidence verification
10. distributed state
11. distributed action model
12. multi-node containment
13. dashboard
14. Kubernetes packaging
15. fault injection
16. benchmarking
17. Level-3 demonstration
18. Level-4 hardening
19. research extensions
```

This order minimizes the risk of building an impressive architecture around an unproven kernel mechanism.

---

# 42. Estimated Setup Time

| Task | Expected Time |
|---|---:|
| Mac development setup | 0.5–1 day |
| Linux VM creation | 0.5–1 day |
| Rust environment | 0.5 day |
| eBPF/Aya toolchain | 1–2 days |
| First eBPF observation | 1–3 days |
| Raspberry Pi Linux setup | 0.5–1 day |
| Multi-node networking | 1–2 days |
| Basic container setup | 0.5–1 day |
| Basic Kubernetes lab | 1–2 days |
| Reproducible test scripts | 2–4 days |

These are planning estimates, not guaranteed durations.

---

# 43. Known Technical Challenges

## Challenge 1 — eBPF learning curve

The verifier, hook selection, kernel differences and privileged execution are significant sources of difficulty.

### Mitigation

Start with observation-only programs.

---

## Challenge 2 — Kernel portability

Different kernels may expose different hooks or behavior.

### Mitigation

Record kernel versions and use BTF/CO-RE techniques where appropriate. Linux documents BTF and CO-RE relocation metadata as part of the BPF ecosystem. citeturn835395search0

---

## Challenge 3 — Privileged execution

The agent can affect the entire host.

### Mitigation

Use dedicated lab nodes and intentionally constrained demonstrations.

---

## Challenge 4 — Distributed false evidence

A malicious agent can submit convincing but false observations.

### Mitigation

Do not treat signatures as proof of truth. Use the trust model in DOC-06.

---

## Challenge 5 — Network partitions

Distributed state can become inconsistent.

### Mitigation

Explicitly separate local safety from global agreement.

---

## Challenge 6 — Excessive complexity

The project can easily expand into multiple research problems.

### Mitigation

Enforce the level gates of DOC-04.

---

# 44. Training Requirements Before Level 1

The team should be comfortable with:

```text
Linux command line
processes/PIDs
permissions
signals
basic syscalls
TCP/IP basics
containers
Rust ownership/concurrency basics
Git
basic cryptography concepts
basic distributed-systems terminology
```

The team does **not** need advanced Kubernetes, advanced BFT, kernel development, or formal verification before starting.

Those belong to later phases.

---

# 45. Definition of a Real Build

The phrase "real system" shall have the following meaning within this project:

> A K-MeshShield build is considered real only when its security path executes against an actual Linux kernel, its security evidence is produced from actual observed runtime behavior, its inter-node messages traverse an actual network stack, and its claimed enforcement changes actual workload or host behavior.

A screenshot, animation, pre-recorded event, or dashboard-only simulation does not satisfy this definition.

---

# 46. Level-3 Environment Freeze

Before the Level-3 panel demonstration, freeze:

```text
Linux distribution
kernel versions
Rust version
Aya/toolchain version
container runtime
Kubernetes version
node topology
agent build
dashboard build
experiment scripts
attack scripts
configuration files
```

Create one release tag:

```text
kmeshshield-level3-demo-v1.0
```

The demonstration should run from that exact release.

---

# 47. Reproducibility Package

The repository should eventually contain:

```text
README
bootstrap script
Linux setup script
VM setup instructions
Pi setup instructions
agent build script
eBPF build script
cluster deployment files
attack scripts
fault scripts
benchmark scripts
sample expected outputs
experiment configuration
```

A new evaluator should be able to rebuild the demonstration without requiring undocumented manual steps.

---

# 48. Recommended Team Tooling

Use:

```text
GitHub
GitHub Issues / Projects
Markdown documentation
Mermaid diagrams
VS Code / Cursor / preferred IDE
terminal-based Linux tools
Wireshark/tcpdump where appropriate
Docker
kubectl
```

The documentation repository should remain synchronized with implementation decisions.

---

# 49. Hardware Acquisition Policy

No new hardware purchase should occur merely because it appears in the architecture diagram.

Purchase only when:

1. the existing virtual testbed cannot answer the research question;
2. the hardware provides a unique experimental condition;
3. the purchase fits the project budget.

The Raspberry Pi already provides substantial value as a real heterogeneous Linux node.

---

# 50. Final Recommended Level-3 Stack

The preferred panel-ready environment is:

```text
                    MacBook M3
              ┌──────────────────┐
              │ Dashboard        │
              │ Control scripts  │
              │ Repository       │
              └────────┬─────────┘
                       │
               Real network / VPN
                       │
          ┌────────────┼─────────────┐
          ▼            ▼             ▼
     Linux VM A   Linux VM B    Raspberry Pi 5
       x86/ARM      x86/ARM        ARM64
          │            │             │
          └────────────┼─────────────┘
                       ▼
                K-MeshShield mesh
                       │
              ┌────────┴────────┐
              ▼                 ▼
          eBPF/LSM         Security Agent
              │                 │
              └────────┬────────┘
                       ▼
                Real enforcement
```

The exact VM architecture may vary with the virtualization platform available on the Mac.

---

# 51. Final Recommended Level-4 Stack

```text
MacBook
   │
   ├── experiment controller
   ├── dashboard
   └── development

Physical / virtual Linux nodes
   │
   ├── ARM64 node(s)
   ├── x86_64 node(s)
   ├── Kubernetes workers
   └── optional remote Linux node

Every node
   │
   ├── Linux kernel
   ├── eBPF/LSM instrumentation
   ├── K-MeshShield agent
   ├── cryptographic identity
   ├── secure peer communication
   ├── distributed security state
   └── local enforcement
```

---

# 52. Technology Stack Acceptance Criteria

DOC-07 is considered implemented when:

- [ ] A Linux development environment can build the K-MeshShield agent.
- [ ] The eBPF toolchain can compile a project-owned program.
- [ ] The program can attach to a selected supported Linux hook/event source.
- [ ] A userspace Rust process receives the event.
- [ ] A physical or virtual Linux node can run the agent.
- [ ] Two Linux nodes can authenticate and exchange a signed test assertion.
- [ ] The Raspberry Pi can run a compatible agent build or documented subset.
- [ ] The dashboard can consume real agent state.
- [ ] The Level-3 environment can be recreated from documented steps.

---

# 53. Technology Decision Summary

| Decision | Default | Why |
|---|---|---|
| Core language | Rust | Systems/security fit |
| eBPF language/ecosystem | Rust + Aya | Unified implementation direction |
| Kernel | Linux | Required for target eBPF/LSM functionality |
| Runtime | Tokio | Async agent/networking |
| API | Axum | Lightweight Rust API |
| Transport | gRPC/QUIC candidate | Efficient authenticated node communication |
| Node auth | Ed25519 + certificates/credentials | Strong node identity |
| Transport security | TLS/mTLS | Channel authentication |
| Message format | JSON initially | Debuggability |
| Binary format | Protobuf later | Performance/schema evolution if needed |
| Container | OCI-compatible | Portable packaging |
| Kubernetes | kind/k3s initially | Low-cost reproducible testbeds |
| Kubernetes deployment | DaemonSet | Node-local security agent model |
| Dashboard | React/TypeScript | Fast evaluation interface |
| Metrics | Prometheus-compatible | Standard observability model |
| Storage | Files/SQLite initially | Minimal complexity |

---

# 54. Dependencies on Future Documents

DOC-07 provides the implementation environment required by:

- **DOC-08:** Validation, Benchmarking, Research & Enhancement Plan;
- future protocol specification;
- data/evidence schema;
- deployment manual;
- test/attack specification.

The exact production-grade protocol choices shall be finalized only after implementation evidence and the research comparison are available.

---

# 55. Coordinator Decision Checklist

The coordinator should be able to approve the implementation environment by answering:

1. Is the project feasible on the existing hardware?
2. Is Linux available for the real eBPF component?
3. Is the Mac correctly positioned as a development/control machine rather than a fake eBPF target?
4. Can the Raspberry Pi serve as a real ARM64 node?
5. Is the stack sufficiently lightweight for a student team?
6. Are advanced technologies deferred until justified?
7. Can Level 3 be demonstrated without expensive infrastructure?
8. Can the experiment be reproduced by another evaluator?
9. Are privileged kernel operations constrained to a laboratory environment?
10. Is the project still capable of producing a useful result if advanced distributed-state work is reduced?

A "yes" to these questions supports proceeding to implementation.

---

# 56. Final Engineering Position

K-MeshShield shall be built as a **real Linux security system with a distributed security-control layer**, not as a simulated network visualization.

The recommended engineering path is:

```text
Mac for development/control
        ↓
Linux VM for first real kernel work
        ↓
Rust + Aya eBPF agent
        ↓
real local enforcement
        ↓
multiple Linux nodes
        ↓
Raspberry Pi heterogeneous node
        ↓
authenticated evidence mesh
        ↓
distributed security response
        ↓
Kubernetes integration
        ↓
fault/adversarial testing
        ↓
performance measurement
        ↓
Level-3 evaluation system
        ↓
Level-4 experimental platform
```

The architecture deliberately begins with the smallest set of technologies that can prove the core idea. Complexity is earned through measured requirements rather than added for appearance.

---

## 57. Source Notes

The implementation direction in this document is supported by current primary documentation for Linux eBPF/BTF/LSM, Aya development, and Kubernetes DaemonSets. Linux documents BPF LSM programs as a mechanism for implementing runtime MAC/audit controls; BTF is part of the kernel's BPF metadata and relocation infrastructure; Aya documents the current Rust/eBPF development prerequisites; and Kubernetes documents DaemonSet as the node-local workload primitive. citeturn835395search5turn835395search0turn835395search6turn835395search1

Current source verification should be repeated before the implementation environment is frozen because kernel, compiler, eBPF tooling, and Kubernetes versions change over time.
