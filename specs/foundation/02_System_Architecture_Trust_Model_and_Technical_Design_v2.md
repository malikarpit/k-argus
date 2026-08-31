# PROJECT-CODENAME
## System Architecture, Trust Model, Technical Design, and Component Boundaries

**Document ID:** DOC-02  
**Status:** Reconciled Technical Source of Truth — Version 2  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Name:** Undecided  
**Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark:** `PROJECT_MARK_PLACEHOLDER`  
**Date:** 2026-08-26  

**Depends on:** DOC-00 and DOC-01 v2  
**Sibling:** DOC-03 Implementation/Roadmap; DOC-04 Security/Trust/Threat/Containment  
**Precedence:** DOC-01 controls project purpose and scope. DOC-02 controls component architecture and technical boundaries.

---

# 0. Purpose

DOC-02 defines how the validated project described in DOC-01 is implemented.

It specifies:

- physical and logical stack placement;
- component responsibilities;
- C/eBPF/C++/Rust boundaries;
- trust zones;
- process boundaries;
- privilege boundaries;
- evidence flow;
- identity and cryptographic boundaries;
- distributed evidence exchange;
- assessment flow;
- authorization flow;
- enforcement interfaces;
- failure and partition behavior;
- platform extensibility.

It deliberately does not freeze every library, serialization format, cryptographic primitive, kernel hook, or threshold. Those require feasibility and research validation.

---

# 1. Architecture in One View

```text
                         DISTRIBUTED ENVIRONMENT
                                  │
                         External network
                                  │
                                  ▼
                    ┌─────────────────────────┐
                    │ RUST NETWORK GATEWAY    │
                    │ hostile-input boundary  │
                    └────────────┬────────────┘
                                 │ validated messages
                                 ▼
             ┌────────────────────────────────────────┐
             │        C++ ASSESSMENT DOMAIN           │
             │                                        │
             │ normalization / graph / correlation    │
             │ dependence-diversity analysis          │
             │ compromise hypotheses                  │
             │ action proposals                       │
             └──────────────────┬─────────────────────┘
                                │
                           proposal only
                                ▼
             ┌────────────────────────────────────────┐
             │       RUST AUTHORIZATION DOMAIN        │
             │ identity / policy / capability checks  │
             └──────────────────┬─────────────────────┘
                                │ bounded capability
                                ▼
             ┌────────────────────────────────────────┐
             │      MINIMAL ENFORCEMENT DOMAIN        │
             │ finite typed operations / TTL / scope  │
             └──────────────────┬─────────────────────┘
                                │
                                ▼
                         managed OS resource

                         LOCAL HOST PATH
                                ▲
                                │
             ┌──────────────────┴─────────────────────┐
             │         RUST EVIDENCE BOUNDARY        │
             │ validate / sequence / bind / protect  │
             └──────────────────┬─────────────────────┘
                                ▲
                           BPF ring buffer
                                ▲
             ┌──────────────────┴─────────────────────┐
             │          C eBPF OBSERVATION            │
             │ process / privilege / file / network   │
             │ selected LSM and other justified hooks │
             └──────────────────┬─────────────────────┘
                                ▲
                         Linux kernel
```

---

# 2. Architectural Invariants

1. Real Linux runtime observation is mandatory for the Linux-first system.
2. eBPF is an observation/narrow-enforcement substrate, not the entire security system.
3. Raw observation, evidence, claim, assessment, authorization, and enforcement are distinct.
4. Authentication is not trust.
5. Cryptographic verification is not semantic truth.
6. Evidence is not authority.
7. Assessment is not execution.
8. C++ analytical processing has no direct unrestricted privileged authority.
9. Long-lived cryptographic secrets are isolated from the analytical core.
10. High-impact actions are finite, scoped, time-bounded, and independently validated.
11. Network failure does not automatically become compromise.
12. The distributed plane cannot silently disable local protection.
13. AI/ML is outside the trusted core.
14. Hardware/kernel compromise is not claimed to be completely solved.
15. A language boundary without a process/OS boundary is not a security boundary.

---

# 3. Physical and Logical Stack Placement

## 3.1 Physical stack

```text
Hardware
  ↓
firmware / hypervisor
  ↓
Linux kernel
  ├── networking
  ├── processes
  ├── filesystems
  ├── credentials
  ├── cgroups/namespaces
  ├── LSM
  └── BPF
       ↓
BPF event transport
       ↓
userspace security processes
       ↓
host networking / storage
       ↓
distributed peer network
```

eBPF is best understood as a programmable mechanism that reaches vertically into several kernel subsystems, rather than as one conventional horizontal layer.

---

## 3.2 Logical stack

```text
Operator / API / Dashboard
          ↓
Security control plane
          ↓
Distributed evidence/assessment plane
          ↓
Local evidence plane
          ↓
Privileged/security boundaries
          ↓
eBPF / LSM
          ↓
Linux kernel
```

---

# 4. Trust Zones

## Zone 0 — Platform/KERNEL

Contains:

- Linux kernel;
- BPF verifier;
- LSM;
- BPF maps/ring buffers;
- kernel security mechanisms.

This is an assumed platform trust boundary for the base system.

---

## Zone 1 — Minimal privileged observation

Contains:

- approved BPF lifecycle control;
- event transport;
- privileged kernel-facing operations required by the implementation.

This zone must remain small.

It must not become the place where:

- distributed reasoning;
- public network parsing;
- arbitrary command execution;
- global policy;
- long-term analytics

are implemented.

---

## Zone 2 — Complex processing

Contains:

- event normalization;
- evidence graph;
- correlation;
- dependence/diversity analysis;
- compromise assessment;
- distributed state.

This zone should be treated as more likely to contain exploitable complexity.

The C++ core lives primarily here.

---

## Zone 3 — Authority and bounded enforcement

Contains:

- authorization validation;
- capability checking;
- action scoping;
- target validation;
- TTL/expiry;
- minimal execution adapters.

This zone must be much smaller than Zone 2.

---

# 5. Component Model

## 5.1 C/eBPF Observation Layer

Responsibilities:

- observe selected runtime events;
- extract bounded context;
- perform minimal filtering;
- maintain narrow kernel-side state;
- emit structured observations.

It should not:

- perform distributed reasoning;
- own long-term keys;
- parse arbitrary remote input;
- execute arbitrary remediation.

Candidate event families:

```text
process execution
process lineage
privilege/credential transitions
selected file activity
selected network activity
selected LSM/security events
sensor-health-related events where technically observable
```

Exact hooks are a feasibility decision.

---

# 6. BPF Loader / Privileged Boundary

A separate privileged service/process should control BPF lifecycle.

Conceptual lifecycle:

```text
approved artifact
     ↓
verify identity/integrity
     ↓
load/attach
     ↓
health check
     ↓
drop unnecessary authority or terminate
```

The long-running analytical core must not inherit BPF-loading authority merely because it consumes BPF events.

---

# 7. Rust Evidence Boundary

Responsibilities:

- receive kernel observations;
- validate structure;
- bound payloads;
- add source/target identity;
- attach sequence/freshness context;
- canonicalize evidence;
- hash/sign where required;
- protect sensitive key material;
- expose narrow local IPC;
- reject malformed or unauthorized requests.

This is a security boundary, but its security comes primarily from:

```text
separate process
+
least privilege
+
OS controls
+
typed IPC
+
cryptographic protections
```

not merely from Rust.

---

# 8. C++ Assessment Domain

Responsibilities:

- normalized-event processing;
- evidence graph;
- correlation;
- claim creation;
- contradiction handling;
- dependence/diversity analysis;
- compromise hypothesis management;
- distributed assessment;
- proposal generation.

It should be:

```text
unprivileged
resource-bounded
seccomp-restricted where feasible
filesystem-restricted where feasible
network-restricted except for required IPC
```

It must not directly:

```text
load arbitrary BPF
read long-term private keys
execute arbitrary privileged commands
authorize itself
```

---

# 9. Rust Network Gateway

The network-facing component should be separate from the C++ analytical process.

Flow:

```text
untrusted network bytes
        ↓
Rust parser
        ↓
framing/size validation
        ↓
schema validation
        ↓
identity/authentication
        ↓
signature/freshness checks
        ↓
validated internal message
        ↓
C++ assessment domain
```

This limits the exposure of complex C++ parsing code to hostile input.

---

# 10. Identity and Cryptographic Domain

Identity classes:

```text
node identity
workload identity
component identity
key identity
authorization identity
```

They are distinct.

The project should support an abstract identity provider.

Production-compatible integration with standardized workload identity systems such as SPIFFE/SPIRE is a future option; the base implementation should not become dependent on a full external identity platform before the core problem is validated.

---

# 11. Evidence Object Boundary

The logical object should preserve at least:

```text
evidence_id
source_identity
target_identity
source_type
target_scope
observation_type
normalized_event
observation_time
collection_time
evidence_time
schema_version
serialization/version context
provenance references
dependency metadata
freshness context
cryptographic protection
```

The exact wire schema is a downstream protocol decision.

Raw observations should remain referenceable when retention policy permits.

---

# 12. Evidence Graph

The analytical domain maintains relationships such as:

```text
precedes
causes
supports
contradicts
duplicates
depends_on
same_source
same_causal_root
```

The graph must retain enough provenance to answer:

> Why did the system form this compromise hypothesis?

The graph is an analytical data structure, not a claim that all relationships are objectively true.

---

# 13. Dependence/Diversity Engine

The project needs more than node count.

Candidate factors:

```text
same causal root
same host
same sensor family
same software dependency
same administrative domain
same control plane
same network path
same maintenance/deployment path
temporal coupling
```

The formal evidence-independence model may implement:

```text
pairwise dependence coefficient
→ clustering
→ effective evidence count (N_eff)
→ dependence-aware fusion
```

But:

- weights are not validated constants;
- thresholds are experimental parameters;
- contradiction fusion remains a research problem;
- Sybil-consistent collusion is a known limitation.

The formal model is therefore downstream of this architecture, not an unconditional architectural fact.

---

# 14. Assessment Domain

Assessment consumes:

```text
local evidence
+
external evidence
+
control-plane evidence
+
attested evidence when available
+
meta-evidence
```

It produces:

```text
compromise hypothesis
```

not:

```text
automatic privileged action
```

Possible state:

```text
NORMAL
SUSPICIOUS
ASSESSMENT_PENDING
INSUFFICIENT_EVIDENCE
CONFLICTED
ACCEPTED_COMPROMISE
REJECTED
EXPIRED
```

---

# 15. Distributed Evidence Plane

The network carries selectively shared:

```text
evidence
claims
assessment context
authorization objects
health/state summaries
```

It should not require all raw telemetry to be broadcast.

Preferred:

```text
raw telemetry      → mostly local
derived evidence   → selective
high-value claims  → targeted
authorization      → tightly scoped
```

---

# 16. Distributed Assessment ≠ Consensus

The assessment plane allows:

```text
uncertainty
conflict
different views
```

Classical agreement protocols may become relevant for a narrower question:

> Does a high-impact action require multiple independent authorization domains?

That is an **authority-plane** problem.

Assessment and authorization must remain separate.

---

# 17. Authorization Domain

A proposal becomes an authorization only after:

```text
policy evaluation
source authority check
evidence-reference validation
target validation
action-class validation
scope validation
freshness/expiry validation
replay/idempotency validation
```

Conceptual object:

```text
ActionAuthorization
{
    authorization_id
    action_type
    target_id
    target_scope
    evidence_refs
    issuer_identity
    policy_version
    issued_at
    expires_at
    nonce
    constraints
    signature
}
```

---

# 18. Enforcement Domain

The enforcer accepts only finite typed operations.

Preferred:

```text
restrict_managed_workload_network()
suspend_managed_process()
isolate_managed_workload()
remove_node_from_project_participation()
increase_monitoring()
```

Avoid:

```text
execute_arbitrary_command()
```

The target resource must be explicitly managed/enrolled for autonomous action.

---

# 19. Action Classes

```text
E0 — observation / alert
E1 — low-impact reversible restriction
E2 — workload containment
E3 — project/node containment
E4 — host-wide action
E5 — destructive/kernel-level action
```

Base autonomous operation should primarily use E0–E2.

E3 requires stronger authority.

E4 is not automatically enabled in the base project.

E5 is outside automatic core authorization.

---

# 20. Time-Bounded Authority

Every autonomous action should have:

```text
scope
maximum duration
expiry
rollback where possible
```

Default preference:

```text
temporary restriction
```

over:

```text
permanent modification
```

This limits the damage of incorrect assessments.

---

# 21. IPC Architecture

Security boundaries use narrow IPC.

Conceptually:

```text
BPF/Rust → C++:
    normalized bounded observations

C++ → Rust authorization:
    action proposals

Rust authorization → enforcer:
    bounded capabilities

Rust gateway → C++:
    validated peer messages
```

Each interface defines:

```text
sender
receiver
allowed message types
maximum size
timeouts
schema version
failure semantics
authorization
```

---

# 22. Low-Latency Path

Not every security decision must wait for the distributed network.

```text
eBPF
 ↓
Rust boundary
 ↓
C++ local assessment
 ↓
local policy
 ↓
low-impact bounded action
```

High-impact actions may require:

```text
peer corroboration
distributed assessment
multiple authorization domains
```

This preserves both security and latency.

---

# 23. Platform Extensibility

The project is Linux-first but should expose platform-neutral concepts:

```text
Process
Workload
Host
NetworkFlow
Identity
Observation
Evidence
Assessment
Authorization
Enforcement
```

Linux implements these through:

```text
eBPF
LSM
cgroups
namespaces
capabilities
Linux security interfaces
```

Future Windows/macOS/platform adapters may map equivalent concepts, but semantic equivalence must be established rather than assumed.

---

# 24. Kubernetes Position

Order:

```text
standalone Linux
→ multi-node Linux
→ containers
→ Kubernetes-aware context
```

Kubernetes is an enrichment/deployment target, not a mandatory dependency of the base architecture.

---

# 25. Failure Model

Important distinctions:

```text
process crash
≠ compromise

network partition
≠ malicious node

missing telemetry
≠ safe behavior

stale evidence
≠ false evidence

conflict
≠ total system failure
```

Each state must be represented explicitly.

---

# 26. Architecture Under Component Compromise

## C++ compromised

Should still lack:

```text
BPF load authority
long-term private keys
arbitrary enforcement
```

It can generate malicious proposals, which the independent authorization/enforcement boundary must reject when invalid.

## Network gateway compromised

Should not directly gain:

```text
authorization
BPF privilege
enforcement authority
```

## Crypto service compromised

Requires:

```text
key rotation
revocation/degradation
identity recovery
```

and must not automatically imply kernel authority.

## Enforcer compromised

Its action interface must already be narrow enough that compromise does not become arbitrary host control.

---

# 27. What the Architecture Cannot Guarantee

It does not guarantee immunity from:

```text
kernel compromise
hardware/firmware compromise
a deliberately over-privileged component
unknown Linux kernel vulnerability
compromise of all applicable trust anchors
```

Instead, it aims for:

```text
non-transitive compromise
least privilege
bounded authority
independent validation
small trusted computing base
```

---

# 28. Technology Selection Rules

Exact libraries remain open.

Selection must optimize:

```text
security
maturity
latency
portability
observability
maintainability
reproducibility
student learning value
```

The project must prefer established cryptographic/networking libraries over implementation of primitives from scratch.

---

# 29. Kernel BPF Subsystem, Ring Buffer, and CO-RE Architecture

## 29.1 Hook Selection & Attachment (Candidate Architecture)
Exact kernel hook selection remains an empirical feasibility decision during early prototyping. Candidate hooks under evaluation include:
- **Tracepoints & Raw Tracepoints:** Candidate stable kernel observation points (e.g., `sched_process_exec`, `sched_process_exit`).
- **LSM BPF (`bpf_lsm`):** Candidate security hooks (e.g., `file_open`, `bprm_check_security`, `socket_connect`) for high-fidelity security-context extraction and kernel-level validation where kernel LSM BPF support is enabled.
- **`fentry` / `fexit`:** Candidate low-overhead probes where return-value inspection is needed.

## 29.2 Event Transport: BPF Ring Buffer
- Targets modern `BPF_MAP_TYPE_RINGBUF` (Linux 5.8+) as the primary event transport, providing memory-mapped single ring buffer structures shared across CPUs to avoid per-CPU buffer event reordering.
- Requirement: Ring-buffer overflow and drop behavior must be measurable and exposed through explicit telemetry counters (e.g., buffer fullness watermarks and dropped record counts).

## 29.3 Portability: BTF and CO-RE
- BPF objects are compiled against BTF-derived type information (e.g., `vmlinux.h`) and use CO-RE (Compile Once – Run Everywhere) relocations so that a compatible object can adapt to supported kernel type layouts at load time without requiring compiler toolchains or kernel headers on target nodes.

---

# 30. Cryptographic Hierarchy & Key Management

The architecture defines four logical cryptographic tiers:

```text
Candidate Implementation Hierarchy:
Layer A → Mutually authenticated secure transport
Layer B → Standardized asymmetric signatures (provenance)
Layer C → Independently verifiable authorization credentials (capabilities)
Layer D → Standardized cryptographic hashing (digests & deduplication)

Initial Prototype Candidates:
  ├── Layer A (Transport)    : mTLS 1.3 (peer authentication & link encryption)
  ├── Layer B (Object/Auth)  : Ed25519 (attestation & attribution across relays)
  ├── Layer C (Capabilities) : Ed25519 / Bounded Tokens (scoped action authorizations)
  └── Layer D (Digests)      : BLAKE3 / SHA-256 (content-addressable deduplication)
```

> **Design Principle:** Final primitive and library selection is subject to implementation feasibility, platform compatibility, cryptographic review, and benchmarking.

### Key Isolation Rule
- **Long-Lived Host / Node Private Keys:** Held exclusively by the isolated Rust Identity / Gateway process in Zone 1.
- **Zone 2 C++ Analytical Core:** Has zero access to signing keys; it only verifies public keys and formats unsigned action proposals.
- **Zone 3 Minimal Enforcer:** Verifies capability signatures against authorized issuer trust anchors before taking bounded action.

---

# 31. Process Sandboxing & Least Privilege

Required operating-system capabilities are derived per operation and hook. No capability is granted merely because a component belongs to the BPF subsystem:

| Component | Language | Zone | Candidate Linux Capabilities | Sandbox / Restriction Controls |
|---|---|---|---|---|
| **BPF Broker / Loader** | Rust / C | Zone 1 | `CAP_BPF`, `CAP_PERFMON`, candidate `CAP_NET_ADMIN` (operation-dependent) | Dedicated UID/GID, ephemeral or minimal lifecycle role |
| **Rust Evidence Boundary** | Rust | Zone 1 | None (unprivileged after BPF map fd inheritance) | Seccomp-BPF filter, no filesystem write |
| **Rust Network Gateway** | Rust | Zone 1 | None | Seccomp-BPF network filter, Landlock read-only /var/run |
| **C++ Analytical Core** | C++ | Zone 2 | None (`CAP_SYS_ADMIN` strictly forbidden) | Strict seccomp filter (no raw sockets, no execve), isolated IPC endpoints |
| **Rust Enforcer** | Rust | Zone 3 | Scoped `CAP_NET_ADMIN` or cgroup ACLs | Dedicated UID, typed IPC listener, Landlock-jailed |

> **Lifecycle Authority Rule:** The BPF lifecycle authority must retain only the minimum capabilities and file descriptors required for its declared lifecycle operations (e.g. program reload, map updates, rollback), and any capability not required after initialization must be dropped.

---

# 32. Component Compromise Isolation Verification Suite

The architectural compartmentalization is validated through five explicit adversary injection tests:

- **TEST-B01 (Zone 2 C++ Memory Corruption):** Malicious crafted payload injected into C++ parser; verify that memory corruption cannot forge an Ed25519 signature or trigger an unauthorized containment action.
- **TEST-B02 (Zone 1 Gateway Bypass Attempt):** Malicious peer sends oversized, malformed, or replayed wire frames; verify that the Rust parser rejects frames before forwarding to Zone 2.
- **TEST-B03 (Forged Capability Execution):** Zone 2 analytical core attempts to send an unsigned or expired containment capability directly to Zone 3 enforcer; verify that Zone 3 rejects the command.
- **TEST-B04 (BPF Loader Privilege Minimization):** Verify that the privileged loader retains only declared minimum lifecycle capabilities and drops all unneeded privileges after probe initialization.
- **TEST-B05 (Stale Evidence Replay Attack):** Replay valid historical evidence packets during an active compromise hypothesis; verify that the freshness validator and nonce cache discard the replayed events.

---

# 33. Technical Source Hierarchy

For technical decisions:

```text
DOC-01
   ↓
DOC-02
   ↓
Protocol/schema specifications
   ↓
Implementation specifications
```

A downstream implementation file cannot silently change a trust boundary.