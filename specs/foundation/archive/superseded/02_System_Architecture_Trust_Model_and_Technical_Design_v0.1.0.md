> [!CAUTION]
> **SUPERSEDED DOCUMENT — HISTORICAL ARCHIVE ONLY**  
> This version (`DOC-02 v0.1.0`) is superseded by `DOC-02 v2.0.0` (`02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`).  
> Preserved for project authorship, provenance, and historical auditability in accordance with `DOC-00`.

# PROJECT-CODENAME
## System Architecture, Trust Model, Security Boundaries, and Technical Design

**Document ID:** DOC-02  
**Document Status:** **SUPERSEDED / HISTORICAL ARCHIVE**  
**Superseded By:** `02_System_Architecture_Trust_Model_and_Technical_Design_v2.md` (DOC-02 v2.0.0)  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Public Name:** Undecided  
**Project Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark Placeholder:** `PROJECT_MARK_PLACEHOLDER`  
**Version:** 0.1.0 (Archived)  
**Date:** 2026-08-26  
**Depends on:** `00_Project_Ownership_Provenance_and_Authorship.md`, `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`  
**Precedence:** **SUPERSEDED**. Refer to `02_System_Architecture_Trust_Model_and_Technical_Design_v2.md` for active architecture.

---

# 0. Purpose of This Document

This document defines **how PROJECT-CODENAME works**.

It establishes:

- the physical and logical system architecture;
- the position of eBPF within the stack;
- the major system components;
- component responsibilities;
- C/eBPF, C++, and Rust boundaries;
- process and privilege boundaries;
- trust zones;
- data flow;
- telemetry flow;
- evidence flow;
- cryptographic identity and provenance;
- distributed communication;
- evidence correlation;
- compromise assessment;
- evidence independence;
- authorization;
- bounded enforcement;
- target-side revalidation;
- failure isolation;
- network partition behavior;
- security assumptions;
- performance and latency requirements;
- platform-abstraction strategy;
- base-system and enhancement boundaries.

This document deliberately does **not** define every implementation detail such as exact C++ classes, exact Rust crates, final RPC framework, or final database technology. Those decisions belong in downstream implementation documents and MUST be selected without violating the architectural invariants defined here.

---

# 1. Architectural Definition

PROJECT-CODENAME is a **Linux-first, platform-extensible distributed runtime-security system**.

Its fundamental architecture is:

```text
                    LOCAL REALITY
                         │
                         ▼
                KERNEL-LEVEL OBSERVATION
                         │
                       eBPF
                         │
                         ▼
                NORMALIZED OBSERVATION
                         │
                         ▼
                PROVENANCE-RICH EVIDENCE
                         │
                         ▼
                 CRYPTOGRAPHIC IDENTITY
                         │
                         ▼
            DISTRIBUTED EVIDENCE EXCHANGE
                         │
                         ▼
         CORRELATION + PROVENANCE + INDEPENDENCE
                         │
                         ▼
                 COMPROMISE HYPOTHESIS
                         │
                         ▼
                   LOCAL POLICY
                         │
                         ▼
              DISTRIBUTED AUTHORIZATION
                         │
                         ▼
             NARROW SCOPED CAPABILITY
                         │
                         ▼
                 TARGET REVALIDATION
                         │
                         ▼
                BOUNDED ENFORCEMENT
                         │
                         ▼
                INDEPENDENT VERIFICATION
                         │
                         ▼
                      AUDIT
```

The architecture therefore separates:

```text
Observation
    ≠
Evidence
    ≠
Trust
    ≠
Decision
    ≠
Authorization
    ≠
Enforcement
```

These separations are security invariants, not merely software-organization preferences.

---

# 2. Fundamental Architectural Principles

## AP-001 — Kernel observation must be real

The system MUST use real Linux kernel mechanisms in the initial implementation.

The primary observation mechanism is eBPF.

Simulation-only telemetry does not satisfy the base-system definition.

Linux documents eBPF as a kernel mechanism for runtime extension and instrumentation without changing kernel source or loading traditional kernel modules; its supported attachment domains include networking, tracing, and LSM. [Linux kernel BPF documentation](https://docs.kernel.org/bpf/) and [eBPF Userspace API](https://docs.kernel.org/7.1/userspace-api/ebpf/index.html).

---

## AP-002 — eBPF is an observation/enforcement substrate, not the complete security system

eBPF programs MUST remain narrowly scoped.

They should generally:

- observe;
- extract context;
- perform lightweight filtering;
- maintain narrowly defined kernel-side state;
- optionally perform narrowly bounded local enforcement where appropriate;
- emit events.

They SHOULD NOT contain:

- distributed policy;
- complex evidence reasoning;
- cryptographic key management;
- arbitrary network protocol parsing;
- complex persistence;
- unrestricted action logic.

The complex system logic belongs in userspace.

---

## AP-003 — No monolithic privileged security daemon

The system MUST NOT be designed as one all-powerful process that simultaneously:

- loads arbitrary eBPF programs;
- accepts untrusted network input;
- stores long-term keys;
- performs complex analysis;
- makes security decisions;
- executes arbitrary privileged actions.

The architecture MUST instead compartmentalize these responsibilities.

---

## AP-004 — Compromise must be contained

Compromise of one component SHOULD NOT automatically imply compromise of:

- every other component;
- long-term project cryptographic keys;
- enforcement authority;
- host root;
- kernel state.

Compromise of the complete PROJECT-CODENAME userspace stack SHOULD still not inherently imply kernel compromise.

This is a goal of privilege separation and defense in depth, not an absolute mathematical guarantee.

---

## AP-005 — Evidence is not authority

A node can produce valid evidence without acquiring authority to perform a high-impact action.

```text
SIGNED EVIDENCE
      ≠
AUTHORIZED ACTION
```

The architecture MUST preserve this boundary.

---

## AP-006 — Target-side validation is mandatory

A receiving target MUST NOT execute a high-impact distributed action merely because another node requested it.

The target MUST independently validate:

- message authenticity;
- freshness;
- target identity;
- action type;
- action scope;
- authorization validity;
- policy compatibility;
- expiration;
- replay state;
- idempotency state.

---

## AP-007 — Local security survives distributed degradation

Distributed communication is an enhancement to local security, not its single point of failure.

A network partition MUST NOT silently disable all local defensive capability.

Local containment may continue according to locally configured policy while distributed authority becomes more restrictive.

---

## AP-008 — Least privilege is mandatory

Every process receives only the privileges required for its role.

The project MUST prefer:

- dedicated users;
- Linux capabilities;
- seccomp;
- namespaces where beneficial;
- Landlock where applicable;
- restricted filesystem access;
- narrow IPC;
- separated credentials.

Linux provides `CAP_BPF` for privileged BPF operations and `CAP_PERFMON` for performance monitoring, reducing the need to rely indiscriminately on the broader `CAP_SYS_ADMIN`. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

---

## AP-009 — High-complexity code should not hold maximum privilege

The C++ analytical core is intentionally powerful and complex.

Therefore it SHOULD NOT have:

- unrestricted BPF loading privileges;
- long-term signing keys;
- arbitrary enforcement authority;
- unrestricted host administration privileges.

Instead, it communicates with smaller privileged services through narrow, typed interfaces.

---

## AP-010 — AI/ML is outside the trusted core

The system MUST function without AI/ML.

Future AI/ML components MAY assist with:

- anomaly ranking;
- evidence prioritization;
- clustering;
- attack-path hypothesis ranking;
- analyst support;
- risk estimation.

AI MUST NOT be allowed to bypass evidence requirements or directly acquire unrestricted privileged authority.

---

# 3. Physical Stack Placement

The physical data path is conceptually:

```text
                        NETWORK
                           │
                           ▼
                    ┌─────────────┐
                    │     NIC     │
                    └──────┬──────┘
                           │
                        DMA/IRQ
                           │
                           ▼
                    ┌─────────────┐
                    │ NIC DRIVER  │
                    └──────┬──────┘
                           │
                  ┌────────┴────────┐
                  │                 │
                  ▼                 ▼
                XDP              network stack
                  │                 │
                  │                 ▼
                  │              sockets
                  │                 │
                  └────────┬────────┘
                           │
                           ▼
                    Linux kernel
                           │
             ┌─────────────┼──────────────┐
             │             │              │
             ▼             ▼              ▼
          tracing         LSM         cgroups/
          hooks           hooks        task context
             │             │              │
             └─────────────┼──────────────┘
                           │
                         eBPF
                           │
                           ▼
                  userspace telemetry
                           │
                           ▼
                    PROJECT-CODENAME
```

eBPF can attach to multiple kernel subsystems; it is therefore not a conventional horizontal software layer like TCP/IP. It is a **programmability mechanism cutting vertically across kernel subsystems**. [Linux kernel BPF documentation](https://docs.kernel.org/bpf/).

---

# 4. Logical Stack

The logical architecture is:

```text
┌───────────────────────────────────────────────────────────┐
│                         Operators                         │
│            CLI / Dashboard / Investigation                │
├───────────────────────────────────────────────────────────┤
│                    Security Control Plane                  │
│ Policy / lifecycle / configuration / administration       │
├───────────────────────────────────────────────────────────┤
│                  Distributed Security Plane                │
│ Evidence exchange / trust / correlation / authorization   │
├───────────────────────────────────────────────────────────┤
│                     Local Security Plane                   │
│ Observation ingestion / evidence / local detection        │
├───────────────────────────────────────────────────────────┤
│                     Privileged Boundary                    │
│ BPF loader / security broker / enforcement broker          │
├───────────────────────────────────────────────────────────┤
│                         eBPF / LSM                        │
│ Kernel observation / narrow enforcement                    │
├───────────────────────────────────────────────────────────┤
│                       Linux kernel                         │
├───────────────────────────────────────────────────────────┤
│                         Hardware                           │
└───────────────────────────────────────────────────────────┘
```

---

# 5. Why the System Is Divided into Security Zones

The architecture intentionally uses multiple processes.

A language boundary alone is not a security boundary.

For example:

```text
C++ ── FFI ── Rust
```

inside one process does NOT isolate a compromised C++ component from Rust.

The real security boundary is:

```text
Process A
   │
   │ restricted IPC
   ▼
Process B
```

combined with:

- different users;
- different capabilities;
- separate filesystem permissions;
- seccomp;
- namespaces where useful;
- controlled IPC;
- separate credentials.

---

# 6. Trust-Zone Architecture

PROJECT-CODENAME uses four primary security zones.

```text
┌───────────────────────────────────────────────────────────┐
│ ZONE 0 — KERNEL TRUST ZONE                               │
│                                                           │
│ Linux kernel / BPF verifier / LSM / kernel objects        │
└──────────────────────────────┬────────────────────────────┘
                               │
                       narrow privileged
                          interface
                               ▼
┌───────────────────────────────────────────────────────────┐
│ ZONE 1 — PRIVILEGED OBSERVATION ZONE                     │
│                                                           │
│ BPF loader / restricted observation broker                 │
└──────────────────────────────┬────────────────────────────┘
                               │
                         bounded IPC
                               ▼
┌───────────────────────────────────────────────────────────┐
│ ZONE 2 — UNTRUSTED / PROCESSING ZONE                     │
│                                                           │
│ C++ analytics / correlation / distributed reasoning       │
│ Rust network gateway / crypto service                    │
└──────────────────────────────┬────────────────────────────┘
                               │
                    narrow capability request
                               ▼
┌───────────────────────────────────────────────────────────┐
│ ZONE 3 — INDEPENDENT ENFORCEMENT ZONE                    │
│                                                           │
│ Minimal Rust enforcement broker                           │
└───────────────────────────────────────────────────────────┘
```

---

# 7. Zone 0 — Kernel Trust Zone

Zone 0 includes:

- Linux kernel;
- eBPF verifier;
- kernel BPF subsystem;
- LSM subsystem;
- selected kernel security controls;
- BPF maps;
- ring buffers;
- kernel networking and task infrastructure.

The project does not treat Zone 0 as an ordinary application dependency. It is part of the platform's trusted computing base.

The eBPF verifier constrains BPF programs before execution. The kernel documentation also makes clear that signed BPF programs are still subject to normal privilege requirements and verifier checks; signatures establish origin/integrity, not program safety. [BPF signing](https://docs.kernel.org/next/bpf/signing.html).

---

# 8. Zone 1 — Privileged Observation Zone

Zone 1 is deliberately small.

Its responsibility is to bridge:

```text
kernel/eBPF
       ↕
userspace telemetry
```

It may:

- load approved BPF objects;
- attach approved programs;
- access approved BPF maps/ring buffers;
- receive kernel events;
- perform minimal event framing;
- expose a restricted local interface.

It SHOULD NOT:

- accept arbitrary remote network traffic;
- own distributed policy;
- own long-term authorization keys;
- execute arbitrary shell commands;
- make high-level compromise decisions;
- contain complex graph logic.

---

# 9. Zone 2 — Processing Zone

Zone 2 contains the majority of the project's complex logic.

Potential components include:

```text
event-normalizer
evidence-engine
correlation-engine
independence-engine
compromise-engine
network-gateway
distributed-state-engine
policy-evaluator
```

These processes are explicitly treated as potentially exploitable.

The architecture assumes:

> **complex code can fail; the system must survive component failure or compromise.**

---

# 10. Zone 3 — Independent Enforcement Zone

The enforcement broker is deliberately small.

It receives:

```text
validated authorization request
```

not:

```text
arbitrary command
```

The broker decides whether an action is allowed under the local security boundary.

Example action classes:

```text
ACTION_LOCAL_BLOCK_FLOW
ACTION_LOCAL_ISOLATE_WORKLOAD
ACTION_LOCAL_SUSPEND_PROCESS
ACTION_LOCAL_RESTRICT_NETWORK
ACTION_LOCAL_INCREASE_MONITORING
```

The implementation MUST avoid arbitrary command execution as a general-purpose enforcement primitive.

---

# 11. Language Allocation

The confirmed language architecture is:

| Area | Language | Primary reason |
|---|---|---|
| eBPF kernel programs | C | Linux/BPF ecosystem maturity and direct kernel alignment |
| BPF privileged broker | Rust | Small security-critical component |
| External network gateway | Rust | hostile input boundary |
| Cryptographic authority | Rust | security-critical code and strong typing |
| Capability verification | Rust | authority boundary |
| Enforcement broker | Rust | minimal privileged security component |
| Event normalization | C++ | high-throughput systems processing |
| Evidence graph | C++ | complex data structures and performance research |
| Correlation | C++ | high-performance algorithms |
| Compromise reasoning | C++ | research flexibility and systems experimentation |
| Distributed analytics | C++ | concurrency/performance study |
| Dashboard | TypeScript/React | UI concern |

This division exists because each language has a specific advantage.

---

# 12. C: eBPF Layer

C is restricted primarily to BPF programs.

Typical source:

```text
sensor/ebpf/
├── process_exec.bpf.c
├── process_lifecycle.bpf.c
├── network_connect.bpf.c
├── privilege_change.bpf.c
├── file_activity.bpf.c
├── lsm_policy.bpf.c
└── shared_types.bpf.h
```

The BPF layer SHOULD follow:

```text
observe
→ minimally filter
→ capture bounded context
→ emit
```

rather than:

```text
observe
→ perform complex distributed reasoning
→ sign evidence
→ make global decision
```

---

# 13. BPF Hook Strategy

The initial hook set SHOULD be selected through feasibility experiments rather than assumed to be fixed forever.

Candidate classes:

```text
tracepoints
fentry/fexit
kprobes where justified
LSM hooks
cgroup hooks
socket hooks
XDP/TC where network-level evidence is required
```

The project should prefer stable, context-rich mechanisms.

Linux's LSM BPF support permits privileged users to implement system-wide MAC and audit policies at LSM hook points. BTF and generated `vmlinux.h` support portable kernel-context access. [LSM BPF Programs](https://docs.kernel.org/bpf/prog_lsm.html).

---

# 14. BTF and CO-RE

The BPF layer SHOULD use BTF/CO-RE for portability.

Conceptually:

```text
BPF source
    │
    ▼
Clang/LLVM
    │
    ▼
BPF object + BTF/CO-RE metadata
    │
    ▼
libbpf loader
    │
    ▼
target kernel BTF
    │
    ▼
relocation
    │
    ▼
loaded BPF program
```

Linux documents that libbpf uses BTF from the running kernel to resolve CO-RE relocations, allowing one BPF application binary to support multiple kernel versions/configurations without target-side source recompilation. [libbpf Overview](https://docs.kernel.org/6.10/bpf/libbpf/libbpf_overview.html).

---

# 15. BPF Maps and Event Transport

BPF maps provide kernel/userspace shared storage and state. [BPF Maps](https://docs.kernel.org/bpf/maps.html).

For high-frequency telemetry, the initial event transport SHOULD use BPF ring buffers where appropriate.

The BPF ring buffer provides:

- shared buffer semantics across CPUs;
- ordering advantages relative to per-CPU perf buffers;
- memory-mappable userspace access;
- epoll support;
- optional busy polling for lower latency.

These properties are directly relevant to high-rate process and network event streams. [BPF ring buffer](https://docs.kernel.org/6.15/bpf/ringbuf.html).

The initial architecture therefore becomes:

```text
kernel event
    │
    ▼
eBPF
    │
    ▼
BPF ring buffer
    │
    ▼
Rust observation broker
    │
    ▼
C++ processing
```

---

# 16. Rust Privileged Broker

The Rust privileged broker exists to prevent the C++ analytical system from needing direct privileged BPF access.

Responsibilities:

```text
BPF program lifecycle
BPF map lifecycle
ring buffer consumption
event framing
approved configuration application
health reporting
```

It SHOULD:

- run as a separate process;
- run under the minimum BPF-related capability set required by the target kernel;
- expose a narrow local IPC interface;
- drop unnecessary privileges after initialization when technically feasible;
- validate received configuration against a strict schema.

The exact Linux capabilities required MUST be tested per kernel/program type rather than assumed globally.

Linux explicitly provides `CAP_BPF` for privileged BPF operations, with certain BPF operations also depending on other capabilities such as `CAP_PERFMON`. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

---

# 17. Event Boundary Between Rust and C++

The collector-to-analytics boundary is performance-sensitive.

It should therefore avoid unnecessary serialization.

Preferred conceptual transport:

```text
BPF
 │
 ▼
Rust collector
 │
 │ fixed-size / bounded event
 ▼
shared-memory or low-copy local IPC
 │
 ▼
C++ analytics
```

The first implementation may use a simpler Unix-domain-socket or other strongly bounded local IPC mechanism while correctness is established.

Only after measurement demonstrates the need should zero-copy/shared-memory transport be introduced.

---

# 18. C++ Analytical Core

The C++ domain should contain:

```text
event normalization
evidence assembly
provenance graph
cross-event correlation
evidence independence
compromise hypothesis management
distributed evidence aggregation
decision preparation
performance-sensitive state management
```

The C++ core MUST NOT directly perform privileged kernel operations.

It also SHOULD NOT hold long-term private signing keys.

---

# 19. Why C++ Is Used Here

The C++ core is where the project deliberately provides a deep systems-programming environment.

It will allow experimentation with:

- RAII;
- ownership and lifetime;
- move semantics;
- `std::span`;
- `std::expected`;
- strong domain types;
- atomics;
- thread pools;
- lock-free or low-lock queues where justified;
- cache-aware structures;
- graph representations;
- parallel algorithms;
- asynchronous I/O;
- deterministic state machines.

The architectural goal is not “use C++ because C++ is fast.”

The goal is:

> **place complex, performance-sensitive research logic in a memory-efficient systems language while preventing that complexity from becoming the privileged security boundary.**

---

# 20. Rust Network Gateway

The distributed network gateway is attacker-facing.

Therefore:

```text
UNTRUSTED BYTES
      │
      ▼
Rust parser
      │
      ├── length check
      ├── framing check
      ├── schema check
      ├── protocol-version check
      ├── peer authentication
      ├── replay/freshness check
      └── cryptographic verification
      │
      ▼
validated message
      │
      ▼
C++ analytical core
```

The C++ core SHOULD consume already-validated structures rather than raw remote bytes.

---

# 21. Rust Cryptographic Authority

The crypto authority owns:

- node identity;
- private signing keys;
- peer public keys;
- key rotation;
- signature generation;
- signature verification;
- authorization signatures;
- cryptographic hashes.

A private key SHOULD not be available to the C++ core as a raw byte array.

Instead:

```text
C++:
"Please sign evidence digest E."

Rust:
verify caller authorization
    ↓
sign E
    ↓
return signature
```

Future production deployments MAY use hardware-backed key storage.

---

# 22. Cryptographic Layers

The system uses several conceptually distinct cryptographic layers.

## Layer A — Transport security

Purpose:

```text
secure peer session
authenticated channel
confidentiality/integrity
```

Candidate:

```text
TLS 1.3 / mTLS
```

---

## Layer B — Object-level evidence signature

Purpose:

```text
Who created this evidence?
Was it modified after creation?
```

Candidate:

```text
Ed25519
```

---

## Layer C — Authorization signature

Purpose:

```text
Who authorized this exact action?
For this target?
Under which policy?
For how long?
```

---

## Layer D — Hash/reference identity

Purpose:

```text
Which exact evidence object is being referenced?
```

Candidate:

```text
SHA-256 or BLAKE3
```

The final choice must be benchmarked and documented separately.

---

# 23. Authentication Is Not Trust

The project MUST preserve:

```text
Authentication:
    Who sent this?

Trust:
    How much should this source influence my decision?

Truth:
    Is the claim actually correct?
```

A valid signature proves attribution and integrity, not factual truth.

Linux's BPF signing documentation makes the same general distinction at another layer: a valid signature establishes origin/integrity but does not replace the verifier or prove the program's operational safety. [BPF signing](https://docs.kernel.org/next/bpf/signing.html).

---

# 24. Evidence Object

The core evidence model SHOULD resemble:

```text
EvidenceObject
{
    evidence_id,
    source_node_id,
    source_sensor_id,
    source_component_id,

    subject_identity,
    host_identity,
    workload_identity,
    process_identity,

    event_type,
    event_payload,

    occurred_at,
    observed_at,
    created_at,

    causal_parent_ids[],
    related_evidence_ids[],

    evidence_hash,
    signature,

    schema_version,
    policy_context,
    expiration
}
```

The object MUST NOT contain unrestricted arbitrary payloads.

Maximum size must be bounded.

---

# 25. Time Model

The architecture uses multiple time notions:

```text
occurred_at
observed_at
created_at
received_at
effective_at
expires_at
```

These MUST NOT be treated as interchangeable.

Wall-clock timestamps MUST NOT alone determine:

- replay resistance;
- causality;
- authorization validity;
- global ordering.

The system SHOULD combine:

- unique identifiers;
- sequence information;
- session context;
- causal references;
- expiration;
- local monotonic timing where appropriate.

---

# 26. Provenance Model

Every evidence object should answer:

```text
WHO observed it?
WHAT was observed?
WHERE?
WHEN?
THROUGH WHICH SENSOR?
UNDER WHICH WORKLOAD CONTEXT?
WHAT OTHER EVIDENCE PRECEDED IT?
WHAT EXACT BYTES WERE SIGNED?
```

The target architecture therefore uses:

```text
Observation
    │
    ▼
Evidence
    │
    ├── source identity
    ├── source sensor
    ├── workload
    ├── host
    ├── time
    ├── parent evidence
    └── cryptographic signature
```

---

# 27. Evidence Graph

Instead of treating evidence as a flat list, the system SHOULD construct relationships.

Possible edge types:

```text
causes
supports
contradicts
duplicates
depends_on
observed_after
same_origin
same_process_tree
same_network_flow
same_workload
```

Example:

```text
E1: incoming network connection
      │
      └── precedes
               ▼
E2: unexpected process spawn
               │
               └── causes
                        ▼
E3: shell execution
                        │
                        └── precedes
                                 ▼
E4: sensitive file access
```

Across nodes:

```text
Node A: E1 → E2 → E3
                   │
                   │ corroborates
                   ▼
Node B: E5 network observation
```

---

# 28. Evidence Independence

A major research component is determining whether evidence is actually independent.

The system MUST distinguish:

```text
4 nodes report attack
```

from:

```text
4 independent evidence sources support attack
```

These are not equivalent.

Potential independence factors:

- different hosts;
- different administrative domains;
- different sensors;
- different evidence classes;
- different causal roots;
- different workload paths;
- different network vantage points;
- different observation mechanisms.

Potential dependence factors:

- same source event;
- forwarded copy of the same alert;
- same compromised host;
- same attacker-controlled artifact;
- same telemetry stream;
- same upstream detector.

---

# 29. Compromise Hypothesis

The system should not use a single Boolean:

```text
compromised = true
```

Instead:

```text
CompromiseHypothesis
{
    subject,
    status,
    evidence_refs[],
    confidence_context,
    independent_support,
    contradictions[],
    scope,
    created_at,
    expires_at,
    policy_basis
}
```

Potential states:

```text
NORMAL
SUSPICIOUS
STRONGLY_SUSPICIOUS
ASSESSMENT_PENDING
ACCEPTED_COMPROMISE
REJECTED_HYPOTHESIS
CONFLICTED
INSUFFICIENT_EVIDENCE
EXPIRED
```

---

# 30. Compromise Scope

Compromise must be modeled at multiple levels.

```text
Process
   ↓
Workload
   ↓
Host
   ↓
Security Agent
   ↓
Security Plane
   ↓
Kernel / Platform
```

These represent different threat classes.

A compromised process does not automatically mean the host is compromised.

A compromised host does not automatically imply that every peer is compromised.

A compromised security agent is not equivalent to a compromised kernel.

The evidence model MUST therefore include the scope of the compromise hypothesis.

---

# 31. Example Compromise Chain

A representative controlled test scenario:

```text
Normal application
       │
       ▼
unexpected network input
       │
       ▼
application spawns shell
       │
       ▼
shell executes unexpected commands
       │
       ▼
sensitive file access
       │
       ▼
privilege-related activity
       │
       ▼
outbound connection
       │
       ▼
cross-node corroboration
```

Local eBPF observations may provide:

```text
E1 process spawn
E2 process ancestry
E3 network connect
E4 file activity
E5 credential/privilege activity
```

Another node may provide:

```text
E6 independent network observation
```

The system then evaluates:

```text
Are E1–E6 related?
Are they independent?
Are any contradictory?
Are sources trusted?
Is the hypothesis sufficiently supported?
```

---

# 32. Distributed Evidence Plane

Every node has a local security agent.

```text
                 SECURITY MESH

       ┌────────────┐
       │   Node A   │
       │ eBPF +     │
       │ local agent│
       └─────┬──────┘
             │
       signed evidence
             │
     ┌───────┼────────┐
     ▼       ▼        ▼
  Node B   Node C   Node D
```

The network layer should communicate **evidence and authorization objects**, not arbitrary administrative commands.

---

# 33. Four Communication Planes

The system SHOULD separate:

## Plane 1 — Local Security Plane

```text
eBPF ↔ observation broker ↔ local analytics
```

Purpose:

- kernel telemetry;
- local events;
- bounded local state.

---

## Plane 2 — Peer Security Plane

```text
Agent ↔ Agent
```

Purpose:

- evidence exchange;
- peer authentication;
- trust information;
- distributed decisions;
- authorization propagation.

---

## Plane 3 — Administration Plane

```text
Operator ↔ local API
```

Purpose:

- configuration;
- inspection;
- policy management;
- experiment control.

---

## Plane 4 — Observability Plane

```text
Agent → metrics/logs/traces
```

Purpose:

- operational visibility;
- performance measurement;
- debugging.

The dashboard MUST NOT be required for enforcement.

---

# 34. Peer Session State Machine

Conceptually:

```text
DISCONNECTED
      │
      ▼
CONNECTING
      │
      ▼
AUTHENTICATING
      │
      ├── failure ──► AUTH_FAILED ──► DISCONNECTED
      │
      ▼
AUTHENTICATED
      │
      ▼
ACTIVE
      │
      ├── network degradation ──► DEGRADED
      │
      ▼
DISCONNECTING
      │
      ▼
DISCONNECTED
```

The peer protocol MUST have bounded payloads and explicit protocol versions.

---

# 35. Peer Authentication

At connection establishment:

```text
Node A
   │
   │ hello
   ▼
Node B
   │
   │ identity challenge / authentication
   ▼
Node A
   │
   │ session established
   ▼
Node B
```

The exact handshake protocol remains an implementation decision.

The architecture requires:

- authenticated peer identity;
- replay-resistant session establishment;
- explicit protocol version;
- key rotation support;
- session expiration;
- controlled reconnect behavior.

---

# 36. Evidence Receipt Pipeline

A received evidence object MUST pass:

```text
Network receive
      │
      ▼
Framing validation
      │
      ▼
Size validation
      │
      ▼
Schema validation
      │
      ▼
Version compatibility
      │
      ▼
Peer authentication
      │
      ▼
Signature validation
      │
      ▼
Freshness/replay validation
      │
      ▼
Provenance validation
      │
      ▼
Trust evaluation
      │
      ▼
Evidence graph insertion
```

A failure at one stage must not silently become acceptance at a later stage.

---

# 37. Replay Protection

Replay resistance SHOULD combine:

- unique message/evidence ID;
- sender identity;
- session context;
- sequence number where applicable;
- expiration;
- cached accepted identifiers;
- causal references;
- action idempotency.

Timestamps alone MUST NOT be used as the only replay protection.

---

# 38. Distributed State Model

The core system should keep these state classes conceptually separate:

```text
S1 — Observation
    what a node says it saw

S2 — Evidence/Correlation
    what observations are related

S3 — Trust
    how much influence a source should have

S4 — Policy
    what actions are allowed

S5 — Containment
    what restrictions are active
```

No arbitrary received message should directly mutate all five classes.

For example:

```text
remote assertion received
        ↓
updates S1/S2 candidate state
        ↓
trust evaluation may affect S3
        ↓
policy evaluates S4
        ↓
only authorization can cause S5 change
```

---

# 39. Evidence-to-Authority Transition

The central architecture is:

```text
Evidence
   │
   ▼
Validation
   │
   ▼
Trust evaluation
   │
   ▼
Independence analysis
   │
   ▼
Correlation
   │
   ▼
Security hypothesis
   │
   ▼
Policy
   │
   ▼
Authorization
```

No shortcut is allowed from:

```text
peer message
```

directly to:

```text
high-impact enforcement
```

---

# 40. Authorization Model

An authorization object SHOULD conceptually contain:

```text
ActionAuthorization
{
    authorization_id,

    target_identity,
    target_scope,

    action_type,
    action_parameters,

    evidence_refs[],

    issuer_identity,
    issuer_set[],

    policy_version,

    issued_at,
    effective_at,
    expires_at,

    nonce,
    causal_refs[],

    constraints,
    authorization_signature
}
```

---

# 41. Capability Semantics

An authorization should behave like a narrow capability.

Example:

```text
ALLOW

Target:
    workload-X

Action:
    isolate-network

Scope:
    namespace-Y

Duration:
    300 seconds

Evidence:
    E1, E2, E3

Policy:
    P17

Expiration:
    T+300

Nonce:
    N123
```

This MUST NOT be interpreted as:

```text
"the issuing node may control workload X forever"
```

---

# 42. Target-Side Authorization Validation

Before executing:

```text
authorization received
       │
       ▼
target identity matches?
       │
       ▼
action allowed?
       │
       ▼
scope allowed?
       │
       ▼
policy compatible?
       │
       ▼
evidence references valid?
       │
       ▼
authorization not expired?
       │
       ▼
nonce not replayed?
       │
       ▼
action not already performed?
       │
       ▼
EXECUTE BOUNDED ACTION
```

Any required check failing results in rejection or safe deferral.

---

# 43. Enforcement Broker

The enforcement broker is a separate process.

It SHOULD have:

- minimum required Linux capabilities;
- a tiny codebase;
- no public network listener;
- no arbitrary command execution;
- strict request schema;
- strict action allowlist;
- independent policy check;
- complete audit logging.

Potential implementation pattern:

```text
C++ decision engine
      │
      ▼
Capability request
      │
      ▼
Rust enforcement broker
      │
      ├── cryptographic validation
      ├── local policy
      ├── target validation
      ├── scope check
      └── idempotency check
      │
      ▼
bounded Linux action
```

---

# 44. Enforcement Action Classes

## Class A — Low-impact / reversible

Examples:

- increase telemetry;
- enable additional tracing;
- block a single network flow;
- temporarily restrict a specific workload;
- suspend a process.

May be allowed with lower authorization thresholds depending on local policy.

---

## Class B — Moderate impact

Examples:

- isolate workload network namespace;
- quarantine a container;
- revoke a temporary workload identity;
- stop a specific service process.

Requires stronger evidence and policy.

---

## Class C — High-impact distributed action

Examples:

- cluster-wide deny;
- node quarantine;
- broad identity revocation.

Requires:

- stronger evidence;
- stronger authority;
- explicit policy;
- target-side validation;
- short lifetime;
- safe rollback strategy.

---

# 45. Human Approval Mode

The same architecture supports human approval.

```text
Evidence
  ↓
Decision
  ↓
Action proposal
  ↓
Human review
  ↓
Authorization
  ↓
Enforcement
```

The human approval layer is outside the kernel path.

Removing the dashboard/human layer must not remove the ability to perform already-authorized automated enforcement in autonomous mode.

---

# 46. Autonomous Mode

Autonomous containment is permitted only when local policy explicitly enables it.

The policy should specify:

```text
allowed action class
required confidence/evidence condition
required evidence diversity
target scope
maximum duration
maximum blast radius
rollback behavior
```

The system MUST fail closed for high-impact actions when required authority is absent.

---

# 47. Local Autonomy During Partition

A partition should not cause:

```text
"network unavailable → disable security"
```

Instead:

```text
                 NORMAL

local evidence ────────────────► yes
local containment ─────────────► yes
peer evidence ─────────────────► yes
distributed authorization ─────► yes


                PARTITION

local evidence ────────────────► yes
local containment ─────────────► yes
peer evidence ─────────────────► unavailable/degraded
high-impact distributed actions ► restricted
```

This preserves local security while reducing distributed authority.

---

# 48. Reconnection and Reconciliation

After reconnection:

```text
partition
   │
   ▼
reconnect
   │
   ▼
authenticate
   │
   ▼
exchange state summaries
   │
   ▼
detect missing/conflicting evidence
   │
   ▼
reconcile
   │
   ▼
re-evaluate active hypotheses
   │
   ▼
expire stale authorization
```

Reconciliation MUST NOT automatically retroactively authorize expired actions.

---

# 49. Failure Modes

The system should explicitly model:

```text
BPF program failure
collector failure
C++ analytics crash
network gateway crash
crypto service failure
decision engine failure
enforcer failure
network partition
message delay
message loss
message duplication
message reordering
node compromise
false evidence
key compromise
disk/storage failure
kernel restart
```

Every failure must have a defined behavior.

---

# 50. Component Failure Matrix

| Component | Failure | Desired behavior |
|---|---|---|
| eBPF program | no telemetry | local alarm/degraded state; no silent trust increase |
| observation broker | stopped | local runtime detection unavailable; existing controls remain |
| C++ analytics | crash | restart; pending high-impact actions not automatically executed |
| network gateway | compromise | attacker cannot directly acquire enforcement authority |
| crypto service | unavailable | new signatures/authorizations fail safely |
| crypto service | compromise | rotate/revoke identity; do not automatically grant kernel authority |
| decision engine | compromise | enforcer independently validates authorization |
| enforcer | unavailable | high-impact action denied/deferred |
| peer network | partition | local security continues; global authority narrows |
| one peer | compromised | trust reduced; evidence may be quarantined/rejected |
| several peers | compromised | bounded influence according to threat threshold |
| complete userspace system | compromised | should not inherently imply kernel compromise |

---

# 51. Privilege Separation

The project SHALL NOT run all components as root.

Illustrative identities:

```text
kms-bpf
kms-collector
kms-evidence
kms-network
kms-crypto
kms-decision
kms-enforcer
```

The exact names are implementation details.

The important property is distinct privilege domains.

---

# 52. Linux Capabilities

Capabilities should be granted per component.

Candidate categories include:

```text
CAP_BPF
CAP_PERFMON
CAP_NET_ADMIN
CAP_NET_RAW
other narrowly necessary capabilities
```

The final capability set MUST be derived from actual operations rather than copied wholesale.

`CAP_SYS_ADMIN` should not be treated as the default substitute for all privileged functions where narrower capabilities are available.

Linux documents `CAP_BPF` as separating privileged BPF operations from the broader `CAP_SYS_ADMIN`, and `CAP_PERFMON` as providing a narrower path for performance-monitoring operations. [capabilities(7)](https://man7.org/linux/man-pages/man7/capabilities.7.html).

---

# 53. seccomp

Each process SHOULD have a minimal syscall allowlist.

Example concept:

```text
Network Gateway
    allowed:
        socket
        connect
        accept
        read
        write
        epoll*
        clock*
        memory-management subset

    denied unless explicitly required:
        mount
        reboot
        ptrace
        module loading
        raw administrative operations
```

Seccomp reduces the kernel attack surface available to a process but is not a complete sandbox by itself. The Linux documentation explicitly describes seccomp as a mechanism for reducing exposed kernel surface, not as a complete sandbox. [Seccomp BPF](https://docs.kernel.org/userspace-api/seccomp_filter.html).

---

# 54. Landlock

Landlock SHOULD be considered for processes that require limited filesystem access.

Example:

```text
network gateway

ALLOW:
    project config
    project runtime socket

DENY:
    private keys
    /etc/shadow
    arbitrary host files
    BPF source/objects
```

Landlock is intended to add access restrictions to processes and their descendants and can complement other Linux controls. [Landlock](https://docs.kernel.org/userspace-api/landlock.html).

---

# 55. Namespaces

Namespaces MAY be used selectively for:

- network isolation;
- PID visibility reduction;
- mount isolation;
- user isolation;
- IPC isolation.

They MUST NOT be treated as a complete access-control solution.

Linux's Landlock documentation explicitly notes that namespaces are useful for sandboxing but are not themselves fine-grained access-control mechanisms.

---

# 56. Filesystem Security

Key material should be isolated.

For example:

```text
/var/lib/project/identity/
/var/lib/project/evidence/
/var/lib/project/config/
/run/project/
```

The crypto process owns private-key access.

The C++ process should only receive:

```text
public identity
signature results
verification results
```

unless a deliberate design requires otherwise.

---

# 57. Network Security

The externally visible network component should be the Rust network gateway.

The C++ core should normally not listen directly on public network interfaces.

Conceptual flow:

```text
NIC
 ↓
network stack
 ↓
Rust network gateway
 ↓
authenticated message
 ↓
bounded local IPC
 ↓
C++ core
```

This significantly reduces the attack surface of the high-complexity analytical core.

---

# 58. IPC Security

Each IPC interface MUST define:

- sender;
- receiver;
- allowed message types;
- message size;
- framing;
- timeout;
- version;
- failure semantics;
- authentication requirement;
- authorization requirement.

Example:

```text
collector → analytics

allowed:
    NormalizedEvent

forbidden:
    ExecuteAction
    LoadBPF
    RotateMasterKey
```

The protocol MUST enforce this separation.

---

# 59. Zero-Copy vs Isolation Tradeoff

The project is intentionally designed around:

```text
security isolation
```

but must also maintain:

```text
low latency
```

Therefore the project will use a progressive optimization strategy.

### Level 1

Correctness-first local IPC.

### Level 2

Batching.

### Level 3

shared-memory bounded queues where measured.

### Level 4

zero-copy or low-copy optimizations only where benchmarks justify their complexity.

We MUST NOT remove a security boundary merely because a microbenchmark looks faster.

---

# 60. Latency Classes

Not every operation requires the same latency.

## Hot path

Per-event ingestion:

```text
kernel event
→ userspace
→ normalization
```

Target: very low overhead.

## Warm path

Correlation:

```text
events
→ evidence graph
→ hypothesis
```

Target: low milliseconds or workload-dependent.

## Control path

Distributed evidence exchange:

```text
node → node
```

Target: milliseconds to seconds depending on network and scale.

## Cold path

Human review / historical analysis:

```text
seconds/minutes
```

This separation allows us to spend security complexity where it matters without unnecessarily slowing every event.

---

# 61. Data Path vs Control Path

This architecture follows a common systems principle.

## Data path

```text
eBPF
→ event
→ normalize
→ correlate
```

optimized for speed.

## Control path

```text
policy
→ trust
→ authorization
→ configuration
```

optimized for correctness and security.

The control path SHOULD NOT be inserted into every hot event unless policy requires it.

---

# 62. Example: Normal Event

```text
Application
   │
   ▼
execve()
   │
   ▼
eBPF tracepoint
   │
   ▼
ring buffer
   │
   ▼
Rust broker
   │
   ▼
C++ normalization
   │
   ▼
event stored
   │
   ▼
no suspicious relationship
   │
   ▼
no distributed propagation
```

The system should do as little work as necessary for benign events.

---

# 63. Example: Suspicious Event

```text
process spawn
     │
     ▼
eBPF
     │
     ▼
Rust broker
     │
     ▼
C++ correlation
     │
     ▼
unexpected process lineage
     │
     ▼
Evidence E1
     │
     ▼
local policy says monitor
     │
     ▼
additional telemetry enabled
```

Not every suspicious event creates a cluster-wide security message.

---

# 64. Example: Multi-Node Compromise Hypothesis

```text
Node A:
    E1 shell spawned
    E2 sensitive file access
    E3 outbound connection

Node B:
    E4 corresponding network observation

Node C:
    E5 workload identity anomaly
```

Then:

```text
E1
E2
E3
E4
E5
 │
 ▼
evidence graph
 │
 ▼
independence analysis
 │
 ▼
correlated hypothesis
 │
 ▼
high-confidence compromise
 │
 ▼
distributed policy
 │
 ▼
authorization capability
 │
 ▼
target validation
 │
 ▼
bounded containment
```

---

# 65. Example: Malicious Peer

Node A sends:

```text
"Node B is compromised.
Quarantine it immediately."
```

Even if A's signature is valid:

```text
signature valid
       ≠
action authorized
```

The receiving system:

```text
verify signature
   ↓
assess trust
   ↓
look for local evidence
   ↓
look for independent evidence
   ↓
check policy
   ↓
possibly DEFER
```

A valid but untrusted assertion cannot directly force high-impact action.

---

# 66. Example: False Evidence

Suppose a compromised node fabricates:

```text
E999:
Node C is malicious.
```

The system records:

```text
issuer = A
signature = valid
```

but then evaluates:

```text
trust(A) = degraded
independent support = 0
local evidence = contradictory
```

Decision:

```text
REJECT / CONFLICT / DEFER
```

depending on policy.

---

# 67. Example: Replay Attack

Attacker captures:

```text
Authorization #123
```

and sends it again.

The target checks:

```text
nonce already used?
expiration?
authorization ID?
policy still valid?
action already applied?
```

If any replay criterion fails:

```text
REJECT
```

---

# 68. Example: Network Partition

Before partition:

```text
A ↔ B ↔ C
```

During partition:

```text
A      ||      B
              C
```

Node A continues:

```text
local observation
local detection
bounded local containment
```

but may lose authority to perform actions that policy requires peer corroboration for.

Upon reconnection:

```text
A ↔ B ↔ C
     │
state reconciliation
     │
evidence reconciliation
```

Expired authorizations remain expired.

---

# 69. Platform Extensibility

The architecture is platform-extensible but Linux-first.

The platform-neutral layers should consume concepts such as:

```text
Process
Workload
Host
NetworkFlow
FileObject
Identity
Observation
Evidence
Authorization
Enforcement
```

The Linux adapter maps:

```text
eBPF
LSM
cgroups
namespaces
Linux capabilities
procfs/audit/etc.
```

to those abstractions.

Future adapters MAY map:

```text
Windows:
    ETW / WFP / Windows security facilities

macOS:
    Endpoint Security / system facilities

other platforms:
    platform-specific telemetry and enforcement
```

The project MUST NOT claim identical observability or enforcement semantics across operating systems.

---

# 70. Container Architecture

Containers are treated as workloads, not as complete trust boundaries.

Relevant context may include:

```text
container ID
pod ID
namespace
cgroup
image identity
service account
workload identity
host identity
process lineage
```

The same process event can therefore be interpreted differently depending on its workload context.

---

# 71. Kubernetes Integration

Kubernetes is not part of the minimum kernel-core requirement.

Integration should proceed:

```text
Linux host
   ↓
multi-node host system
   ↓
containers
   ↓
Kubernetes-aware context
   ↓
DaemonSet-style deployment
```

Kubernetes metadata should enrich evidence but should not become a hard dependency for basic operation.

---

# 72. Data Ownership and Direction

The project should follow explicit ownership:

```text
Kernel
  owns kernel event truth at source

Observation broker
  owns transport from kernel to userspace

C++ evidence engine
  owns derived evidence and graph state

Crypto service
  owns cryptographic operations and key protection

Network gateway
  owns external protocol sessions

Decision engine
  owns hypotheses and decisions

Enforcer
  owns execution of bounded authorized actions
```

One component should not silently mutate another component's state.

---

# 73. State Mutation Rules

Examples:

```text
Remote evidence received
    → may create candidate evidence

Remote evidence received
    → must NOT directly change containment state

Decision produced
    → may create authorization request

Authorization created
    → may be presented to target

Authorization accepted
    → may cause bounded enforcement

Enforcement result
    → creates audit record
```

This prevents implicit authority escalation.

---

# 74. Auditability

Every security-significant transition SHOULD be reconstructable as:

```text
Observation
    ↓
Evidence
    ↓
Assertion
    ↓
Peer receipt
    ↓
Validation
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

The audit record SHOULD contain references rather than blindly copying all raw data.

---

# 75. Audit vs Evidence

Evidence is:

> information used for security reasoning.

Audit is:

> a record of what the system did and why.

They overlap but are not identical.

For example:

```text
Evidence:
"Process 123 accessed object X."

Audit:
"Authorization A27 permitted isolation action P due to
evidence E12/E15 under policy P17."
```

---

# 76. Storage Model

The base system should minimize persistent storage.

Candidate stores:

```text
identity
peer registry
replay state
active evidence
evidence graph metadata
policy
authorization state
audit events
experiment metadata
```

SQLite or another local embedded store may be used where persistence is necessary.

A distributed database is NOT required for the core project.

---

# 77. Configuration and Policy

Configuration should be separated from runtime evidence.

Policy should be explicit and versioned.

Example:

```text
Policy P17

action:
    isolate_workload

requirements:
    minimum evidence classes = 2
    minimum independent sources = 2
    maximum authorization lifetime = 300s
    local approval = not required
    human approval = required
```

The exact policy language is a future implementation decision.

---

# 78. Security Policy Update

Policy changes are security-sensitive.

A remote node MUST NOT be able to arbitrarily modify another node's local policy unless it has explicit administrative authority.

Policy should be:

```text
authenticated
versioned
auditable
scope-limited
rollback-capable
```

---

# 79. Compromise of the C++ Core

The architectural objective is:

```text
C++ core compromised
        │
        ├── may manipulate hypotheses
        ├── may suppress analysis
        ├── may produce malicious requests
        │
        X
        │
        ├── cannot directly access private keys
        ├── cannot directly load arbitrary BPF
        ├── cannot directly execute arbitrary enforcement
        └── cannot directly administer the OS
```

The enforcement broker still checks authority.

The crypto process still protects keys.

The BPF broker still controls kernel-facing privileges.

---

# 80. Compromise of the Network Gateway

Desired result:

```text
network gateway compromised
       │
       ├── may forge/alter inbound data before validation
       │
       ▼
downstream validation
       │
       ├── signature failure
       ├── schema failure
       ├── trust failure
       └── provenance inconsistency
```

No high-impact action should follow merely from gateway compromise.

---

# 81. Compromise of Crypto Service

This is one of the most dangerous cases.

The future production design SHOULD support:

- rapid identity revocation;
- key rotation;
- multiple authorization issuers;
- short-lived capabilities;
- hardware-backed key storage where available.

The base system should at least model crypto service compromise as a distinct threat.

---

# 82. Complete Userspace Compromise

The system aims for:

```text
attacker controls:
    network gateway
    C++ core
    crypto service
    decision engine
    dashboard
```

Yet:

```text
kernel
eBPF verifier
host OS
enforcement constraints
```

remain outside the project's automatic trust.

This is why the enforcement broker and privilege boundaries are fundamental.

Absolute prevention is not claimed.

The architectural objective is **containment of blast radius**.

---

# 83. Kernel Compromise

If the kernel itself is compromised:

```text
PROJECT-CODENAME cannot guarantee trustworthy observation or enforcement.
```

The system MUST therefore treat:

```text
kernel compromise
```

as outside the base trust boundary.

Future research may use:

- measured boot;
- TPM-based attestation;
- remote attestation;
- hardware security;
- trusted execution technologies.

These belong to V5/future security-plane extensions.

---

# 84. Performance Architecture

Performance matters because security telemetry can be high volume.

The pipeline should therefore:

```text
filter early
batch where safe
avoid unnecessary serialization
avoid unnecessary copies
keep BPF programs small
avoid expensive distributed messages for benign events
cache verification state carefully
```

For example:

```text
all raw kernel events
        │
        ▼
cheap local filtering
        │
        ├── benign/high-volume → local metrics only
        │
        ▼
security-relevant events
        │
        ▼
normalized evidence
        │
        ▼
candidate distributed evidence
```

---

# 85. Event Sampling vs Security Completeness

Sampling MUST NOT be used blindly for security-critical event types.

The system should distinguish:

```text
must not sample:
    security-critical events

may aggregate:
    high-volume benign events

may sample:
    optional observability-only data
```

Any sampling policy MUST be explicitly documented because it affects detection claims.

---

# 86. Scalability Model

The architecture should scale along:

```text
event rate
node count
evidence size
peer count
graph size
message rate
policy complexity
```

We should distinguish:

### Local scalability

Can one node process its own event stream?

### Mesh scalability

Can N nodes exchange relevant evidence without O(N²) explosion?

### Decision scalability

Can distributed reasoning remain bounded as the cluster grows?

The base prototype may use simple peer topology.

The production architecture should support hierarchical or selective propagation if necessary.

---

# 87. Evidence Propagation Strategy

Not every node needs every event.

Preferred conceptual model:

```text
raw telemetry
    → stays local

derived evidence
    → shared selectively

high-value correlation
    → distributed

authorization
    → targeted
```

This reduces:

- bandwidth;
- privacy exposure;
- attack surface;
- duplicated computation.

---

# 88. Security of Evidence Distribution

Evidence should be:

```text
authenticated
integrity protected
versioned
bounded
replay protected
time-scoped
provenance-preserving
```

Confidentiality depends on the transport/security requirements and may be provided by TLS/mTLS or equivalent secure transport.

---

# 89. Privacy Boundary

Security evidence can itself be sensitive.

Examples:

```text
file paths
command lines
process names
user identities
network endpoints
container metadata
```

Therefore the production system should implement data minimization.

Potential future controls:

```text
field-level redaction
hashing of sensitive identifiers
role-based access
encrypted storage
purpose-limited evidence
retention limits
```

---

# 90. Platform Abstraction Boundary

The project should define interfaces such as:

```text
PlatformObserver
PlatformContextProvider
PlatformEnforcer
PlatformIdentityProvider
```

Linux implements:

```text
LinuxObserver
LinuxContextProvider
LinuxEnforcer
LinuxIdentityProvider
```

Future platforms can implement their own adapters.

This lets the evidence model remain mostly platform-neutral.

---

# 91. Base vs Enhancement Architecture

## BASE — mandatory

```text
C eBPF observation
Rust observation broker
C++ processing
Rust network boundary
Rust crypto/identity
distributed evidence exchange
provenance
evidence graph
evidence independence
compromise hypothesis
distributed trust
capability-style authorization
target-side validation
bounded enforcement
audit
partition-aware behavior
privilege separation
```

---

## DEFERRED V3 ENHANCEMENTS

Potentially:

```text
advanced evidence queries
large-scale evidence federation
advanced graph analytics
cross-domain evidence federation
privacy-preserving evidence exchange
```

---

## DEFERRED V4 ENHANCEMENTS

Potentially:

```text
delegated capabilities
capability revocation frameworks
advanced threshold authorization
aggregate signatures
multi-domain authorization
formal capability algebra
```

---

## V5 ENHANCEMENTS

Potentially:

```text
security-agent self-monitoring
agent integrity
BPF artifact integrity
remote attestation
TPM integration
trusted execution
security-plane compromise recovery
```

---

## FUTURE V6

Programmable distributed scheduling with eBPF/sched_ext.

Not part of current implementation.

---

## FUTURE V7

eBPF/XDP + SmartNIC/DPU + programmable network dataplane.

Not part of current implementation.

---

# 92. Failure Independence Matrix

The target architecture is:

| Compromised/failing area | Other areas should remain protected? |
|---|---:|
| C++ analytics | Yes |
| Rust network gateway | Yes |
| Rust crypto service | Yes, with degraded authorization |
| Rust enforcer | Yes; privileged action becomes unavailable |
| BPF broker | Yes as far as kernel trust remains intact |
| Dashboard | Yes |
| One peer | Yes |
| Network | Yes, local security continues |
| Entire userspace project | Goal: yes with bounded privileges |
| Linux kernel | No absolute guarantee |

---

# 93. Security Invariant Set

The following invariants are mandatory.

### INV-001

A signed assertion does not automatically authorize an action.

### INV-002

A single peer cannot directly force a high-impact distributed action.

### INV-003

The C++ analytical core cannot directly perform privileged kernel operations.

### INV-004

The network-facing component cannot directly execute enforcement actions.

### INV-005

Long-term private signing keys are not stored in the analytical core.

### INV-006

High-impact enforcement requires target-side authorization validation.

### INV-007

Network partition cannot silently disable local security.

### INV-008

Expired authorization cannot be executed.

### INV-009

Authorization is scoped to a specific target and action.

### INV-010

Every security-significant action is auditable.

### INV-011

Every remotely received security object is schema- and size-validated.

### INV-012

The base system can operate without a dashboard.

### INV-013

The base system can operate without AI/ML.

### INV-014

The base system does not depend on Kubernetes.

### INV-015

The base system does not depend on blockchain.

---

# 94. Core Data Flow

The complete path is:

```text
                    PHYSICAL EVENT
                          │
                          ▼
                     Linux kernel
                          │
                          ▼
                         eBPF
                          │
                          ▼
                   BPF ring buffer
                          │
                          ▼
                Rust observation broker
                          │
                          ▼
                  bounded local IPC
                          │
                          ▼
                  C++ analytics core
                          │
                   normalization
                          │
                    correlation
                          │
                   evidence graph
                          │
             provenance/independence
                          │
                   compromise model
                          │
                 distributed evidence
                          │
                          ▼
                 Rust network gateway
                          │
                      peer mesh
                          │
                          ▼
               remote Rust gateway
                          │
                    validation
                          │
                          ▼
                  remote C++ core
                          │
                   local evidence
                          │
                    trust/policy
                          │
                          ▼
                 authorization engine
                          │
                          ▼
              Rust enforcement broker
                          │
                  target validation
                          │
                          ▼
                 bounded local action
                          │
                          ▼
                      audit
```

---

# 95. Low-Latency Path

For events that require immediate local response:

```text
event
 ↓
eBPF
 ↓
Rust broker
 ↓
C++ local rule
 ↓
local policy
 ↓
bounded action request
 ↓
Rust enforcer
```

The distributed network SHOULD NOT be inserted into this path unless policy explicitly requires distributed corroboration.

---

# 96. Distributed Confirmation Path

For actions requiring corroboration:

```text
event
 ↓
evidence
 ↓
signed assertion
 ↓
peer propagation
 ↓
peer verification
 ↓
independent local observation
 ↓
evidence graph
 ↓
independence
 ↓
distributed assessment
 ↓
authorization
 ↓
target-side verification
 ↓
enforcement
```

---

# 97. Recovery Path

After a component crash:

```text
component fails
      │
      ▼
health monitor
      │
      ▼
restart
      │
      ▼
re-authenticate
      │
      ▼
reload bounded state
      │
      ▼
resume
```

The system MUST NOT treat mere process restart as proof of trust restoration.

---

# 98. Health and Liveness

Components should expose:

```text
process health
IPC health
BPF attachment health
ring-buffer health
peer session health
crypto service health
enforcer health
state freshness
```

But health status itself should not automatically authorize security actions.

---

# 99. Configuration Security

Configuration files can affect security.

They must therefore be:

```text
versioned
validated
auditable
permission-restricted
```

Production configuration may eventually be signed.

---

# 100. BPF Program Trust

The BPF subsystem has a particularly high privilege level.

Future production deployments should support:

```text
approved program identities
program artifact hashing
signed BPF artifacts
version pinning
load audit
rollback
```

Linux supports signed BPF loading while still applying ordinary privilege and verifier checks; the signature is an origin/integrity control, not a replacement for the verifier. [BPF signing](https://docs.kernel.org/next/bpf/signing.html).

---

# 101. Threat Boundary Summary

## Trusted or assumed

For the base system:

```text
Linux kernel
BPF verifier
cryptographic primitives/libraries
initial node enrollment
local configuration root
```

These are assumptions, not statements that they are mathematically perfect.

---

## Potentially compromised

```text
workload
user process
network peer
network gateway
analytics engine
security agent
distributed participant
stored evidence
```

The architecture is designed around these possibilities.

---

# 102. Security Goal for Total Project Compromise

The target property is:

> If all PROJECT-CODENAME userspace components are compromised, the attacker should still not automatically obtain unrestricted kernel or host-administration authority.

The intended path is:

```text
COMPLETE USERSPACE COMPROMISE
             │
             ▼
project privilege set
             │
             ▼
capability / sandbox barriers
             │
             X
      no automatic kernel
      or unrestricted OS access
```

This property MUST be validated experimentally rather than merely claimed.

---

# 103. Experimental Validation of Isolation

The research program should eventually attempt controlled compromise of:

```text
network component
analytics component
crypto component
enforcer
collector
```

For each scenario measure whether the attacker can:

```text
read private keys?
load unauthorized BPF?
change policy?
invoke unauthorized enforcement?
access other component state?
escape sandbox?
reach OS-admin interfaces?
```

This turns architectural security claims into testable research claims.

---

# 104. Experimental Security Boundaries

Each boundary should have a test:

```text
TEST-B01:
compromise network gateway
→ cannot invoke enforcement

TEST-B02:
compromise C++ core
→ cannot read private key

TEST-B03:
compromise analytics
→ cannot load arbitrary BPF

TEST-B04:
compromise crypto service
→ cannot directly modify kernel

TEST-B05:
compromise all userspace
→ cannot obtain unrestricted OS administration
```

The exact exploit mechanisms must remain within an isolated, owned test environment.

---

# 105. Production Deployment Model

A production node may look conceptually like:

```text
Host
│
├── Linux kernel
│
├── BPF broker
│
├── observation broker
│
├── C++ analytics
│
├── Rust network gateway
│
├── Rust crypto service
│
├── Rust enforcement broker
│
└── node-local storage
```

A cluster:

```text
             CONTROL / MANAGEMENT PLANE
                         │
             ┌───────────┼───────────┐
             ▼           ▼           ▼
          Node A       Node B      Node C
             │           │           │
          eBPF          eBPF        eBPF
             │           │           │
        evidence      evidence    evidence
             └───────────┼───────────┘
                         ▼
                distributed evidence
```

---

# 106. Production Integration Strategy

The project should eventually be able to consume or cooperate with mature infrastructure rather than attempt to replace every existing security product.

Potential integrations include:

```text
Tetragon
Cilium
Falco
Kubernetes
containerd
systemd/journald
Linux audit
Prometheus
OpenTelemetry
```

Integration decisions must be justified by whether the external system provides unique evidence or operational capability.

---

# 107. Boundary with Existing Runtime-Security Tools

PROJECT-CODENAME should be positioned as:

```text
        mature runtime/security sensors
                  │
                  ▼
         PROJECT-CODENAME
                  │
       evidence/trust/authority
                  │
                  ▼
           bounded actions
```

not:

```text
PROJECT-CODENAME recreates
every mature runtime-security subsystem.
```

---

# 108. Why This Architecture Is Researchable

The architecture permits controlled comparisons:

```text
Baseline A:
single-node detection

Baseline B:
centralized security decision

Baseline C:
distributed simple quorum

Baseline D:
trust-aware distributed decision

Target:
provenance + independence-aware authorization
```

Then measure:

```text
false positive rate
false negative rate
unsafe-action rate
detection latency
authorization latency
containment latency
CPU overhead
memory overhead
network overhead
compromised-peer influence
partition behavior
recovery time
```

---

# 109. Research Hypothesis Mapping

This architecture supports:

### H1
Multiple independent runtime observations improve compromise assessment relative to single-node evidence.

### H2
Evidence-independence analysis is more resilient to compromised participants than simple node-count quorum.

### H3
Separating evidence from authorization reduces unauthorized high-impact actions.

### H4
Target-side authorization validation reduces the blast radius of malicious decision components.

### H5
Local autonomous containment remains useful during network partition.

### H6
Privilege separation prevents compromise of high-complexity components from directly acquiring kernel/enforcement authority.

### H7
The latency/overhead cost of evidence-aware distributed reasoning remains acceptable for selected runtime-security scenarios.

These are hypotheses to test, not claims of success.

---

# 110. Architectural Decision Summary

The current architecture is therefore:

```text
C eBPF
    ↓
Rust privileged observation boundary
    ↓
C++ analytical core
    ↓
Rust network / cryptographic security boundaries
    ↓
C++ distributed reasoning
    ↓
Rust authorization / enforcement
    ↓
Linux bounded action
```

This deliberately creates:

```text
fast processing
+
memory-safe trust boundaries
+
kernel isolation
+
distributed reasoning
+
cryptographic authority separation
```

---

# 111. What Is Explicitly Not Being Designed Here

The base architecture does NOT require:

- blockchain;
- cryptocurrency;
- a custom operating system;
- kernel modification;
- replacing Kubernetes;
- replacing Tetragon/Cilium/Falco;
- a distributed SQL database;
- full Byzantine consensus;
- AI/ML;
- SmartNICs;
- DPUs;
- P4;
- sched_ext.

These are either unnecessary for the core system or future research directions.

---

# 112. Future Architecture Expansion Points

## V3 extensions

```text
advanced evidence federation
large-scale evidence query
privacy-preserving telemetry
cross-domain evidence federation
```

## V4 extensions

```text
delegated capabilities
threshold/aggregate authorization
advanced revocation
cross-domain authority
formal capability model
```

## V5 extensions

```text
agent self-protection
BPF artifact attestation
TPM/TEE
remote attestation
security-plane recovery
```

## V6

```text
distributed sched_ext
```

## V7

```text
eBPF/XDP + SmartNIC/DPU + programmable dataplane
```

---

# 113. Architecture Invariants for All Future Documents

Every downstream document MUST preserve the following:

```text
1. Real kernel observation.
2. eBPF as a narrow kernel substrate.
3. Evidence/provenance separation.
4. Evidence/authorization separation.
5. Target-side authorization validation.
6. Distributed authority is bounded.
7. Local security survives partition.
8. C++ analytical complexity is not granted unrestricted privilege.
9. Rust security boundaries remain independently protected.
10. Long-term cryptographic keys are isolated.
11. High-impact actions are allowlisted and bounded.
12. AI is optional and outside the trusted core.
13. Linux is the initial implementation target.
14. The architecture remains platform-extensible.
15. V6/V7 remain future research branches.
16. Every security claim must eventually be experimentally validated.
```

---

# 114. Final Architecture Diagram

```text
                         PROJECT-CODENAME
              PROVENANCE-AWARE DISTRIBUTED SECURITY

                           EXTERNAL NETWORK
                                  │
                                  ▼
                     ┌────────────────────────┐
                     │ RUST NETWORK GATEWAY   │
                     │                        │
                     │ Parse                  │
                     │ Authenticate           │
                     │ Validate               │
                     │ Rate-limit              │
                     └───────────┬────────────┘
                                 │
                           Validated data
                                 │
                                 ▼
              ┌────────────────────────────────────┐
              │         C++ ANALYTICAL CORE        │
              │                                    │
              │ Event normalization                │
              │ Correlation                        │
              │ Evidence graph                     │
              │ Independence analysis               │
              │ Compromise hypotheses               │
              │ Distributed reasoning              │
              └───────────────┬────────────────────┘
                              │
                    cryptographic request
                              │
                ┌─────────────┴─────────────┐
                ▼                           ▼
      ┌───────────────────┐       ┌────────────────────┐
      │ RUST CRYPTO       │       │ RUST PEER/NETWORK  │
      │ AUTHORITY         │       │ SECURITY           │
      │                   │       │                    │
      │ identity          │       │ peer sessions      │
      │ signatures        │       │ protocol           │
      │ key protection    │       │ replay protection  │
      └─────────┬─────────┘       └──────────┬─────────┘
                │                            │
                └──────────────┬─────────────┘
                               │
                          authorization
                               │
                               ▼
                    ┌────────────────────────┐
                    │ RUST ENFORCEMENT       │
                    │ BROKER                  │
                    │                        │
                    │ verify authority        │
                    │ target check            │
                    │ policy check            │
                    │ scope check             │
                    │ bounded execution       │
                    └────────────┬───────────┘
                                 │
                           bounded action
                                 │
                                 ▼
┌───────────────────────────────────────────────────────────────┐
│                         LINUX HOST                            │
│                                                               │
│     ┌───────────────────────────────────────────────────┐     │
│     │               RUST BPF BROKER                     │     │
│     │      limited privileged observation role           │     │
│     └──────────────────────┬────────────────────────────┘     │
│                            │                                  │
│                       BPF ring buffer                         │
│                            │                                  │
│                            ▼                                  │
│     ┌───────────────────────────────────────────────────┐     │
│     │             C eBPF PROGRAMS                       │     │
│     │                                                   │     │
│     │ tracepoints / fentry / LSM / sockets / XDP / TC  │     │
│     └──────────────────────┬────────────────────────────┘     │
│                            │                                  │
│                            ▼                                  │
│                     LINUX KERNEL                              │
└───────────────────────────────────────────────────────────────┘
```

---

# 115. Closing Architectural Principle

The architecture is intentionally built around a paradox:

> **The security system must have enough privilege to observe and contain attacks, but not enough privilege for the compromise of the security system to automatically become a compromise of the host.**

The solution is not to rely on one language, one cryptographic primitive, one BPF verifier, or one sandbox.

It is:

```text
small privileged components
+
separate processes
+
least privilege
+
memory-safe security boundaries
+
typed/authenticated IPC
+
cryptographic separation
+
target-side validation
+
bounded authority
+
kernel-enforced controls
+
independent verification
```

The resulting design goal is therefore not “make every component impossible to compromise.”

It is:

> **Make compromise non-transitive wherever practical, minimize the trusted computing base, minimize each component's authority, and require an attacker to cross multiple independent security boundaries before host-wide impact is possible.**

This principle is foundational to every implementation and research experiment that follows.
