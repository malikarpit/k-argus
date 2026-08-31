> [!CAUTION]
> **SUPERSEDED DOCUMENT — HISTORICAL ARCHIVE ONLY**  
> This version (`DOC-03 v0.1.0`) is superseded by `DOC-03 v2.0.0` (`03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`).  
> Preserved for project authorship, provenance, and historical auditability in accordance with `DOC-00`.

# PROJECT-CODENAME
## Implementation Roadmap, Validation Strategy, Research Program, Academic Scope, Production Path, and Enhancement Criteria

**Document ID:** DOC-03  
**Document Status:** **SUPERSEDED / HISTORICAL ARCHIVE**  
**Superseded By:** `03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md` (DOC-03 v2.0.0)  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Public Name:** Undecided  
**Project Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark Placeholder:** `PROJECT_MARK_PLACEHOLDER`  
**Version:** 0.1.0 (Archived)  
**Date:** 2026-08-26  
**Depends on:** `00_Project_Ownership_Provenance_and_Authorship.md`, `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`, `02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`  
**Precedence:** **SUPERSEDED**. Refer to `03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md` for active execution plan.

---

# 0. Purpose

DOC-03 answers:

```text
HOW DO WE BUILD THE SYSTEM?
HOW DO WE KNOW IT WORKS?
HOW DO WE KNOW IT IS SECURE?
HOW DO WE KNOW IT SOLVES A REAL PROBLEM?
HOW DO WE KNOW THE DISTRIBUTED DESIGN IS BETTER?
WHEN IS IT BTECH-GRADE?
WHEN IS IT MTECH-GRADE?
WHEN IS IT PAPER-GRADE?
WHEN IS IT PRODUCTION-GRADE?
WHEN SHOULD DEFERRED FEATURES BE ADDED?
```

The project is deliberately treated as **one evolving system** rather than several unrelated academic projects.

The progression is:

```text
Foundation
    ↓
BTech-complete system
    ↓
MTech research system
    ↓
Research-paper system
    ↓
Production-oriented prototype
    ↓
Production hardening
```

The core system is based on:

```text
C eBPF
    ↓
Rust privileged/security boundaries
    ↓
C++ analytical/distributed core
    ↓
Rust cryptographic/network/enforcement boundaries
    ↓
Linux bounded action
```

The current implementation target is:

```text
V2
+
selected V3
+
selected V4
```

with:

```text
remaining V3 → deferred
remaining V4 → deferred
V5 → deferred enhancement/research extension
V6 → future research branch
V7 → future research branch
```

---

# 1. Non-Negotiable Execution Principles

## N-001 — Build vertical slices first

The project MUST NOT be developed as:

```text
all eBPF
→ all backend
→ all crypto
→ all networking
→ all dashboard
→ integration at the end
```

Instead:

```text
tiny real event
→ tiny real observation
→ tiny real evidence
→ tiny real peer exchange
→ tiny real decision
→ tiny real authorization
→ tiny real bounded action
→ verification
```

Then expand.

This principle is already part of the project lineage and remains mandatory.

---

## N-002 — No feature is complete without observable behavior

A component is not considered complete because:

- the code compiles;
- a function exists;
- a log statement appears;
- a unit test passes in isolation.

For security-critical claims, completion requires a reproducible system-level observation.

Minimum evidence levels:

```text
E1 — Code exists
E2 — Functional test
E3 — End-to-end test
E4 — Repeated controlled experiment
E5 — Comparative research evidence
```

BTech completion generally requires E3 for major claims.

Research-grade claims require E4/E5.

---

## N-003 — Security claims require adversarial testing

A statement such as:

> "replay is prevented"

is invalid until replay has been attempted in the testbed.

Likewise:

```text
tampering
false evidence
malicious peer
partition
expired authorization
duplicate authorization
compromised component
```

must be actively tested.

---

## N-004 — Performance claims require baselines

The project must never claim:

> "eBPF is fast"

or:

> "distributed correlation has low overhead"

without a defined baseline and measured experiment.

---

## N-005 — The dashboard is not part of the security proof

The project must function from CLI/API/test harness without the dashboard.

The dashboard visualizes:

```text
events
evidence
graphs
decisions
authorizations
actions
performance
```

but must not become a trusted security dependency.

---

## N-006 — AI is not required for correctness

The core system must work without AI/ML.

Any later AI feature must improve a measurable outcome.

---

# 2. Implementation Maturity Model

The project will use six practical maturity levels.

## Level 0 — Development Foundation

```text
repository
toolchain
Linux test environment
basic C eBPF build
basic C++ build
basic Rust build
CI
provenance headers
```

Success:

```text
team can build and run the smallest cross-language vertical slice
```

---

## Level 1 — Real Local Runtime Security

```text
Linux event
→ eBPF
→ Rust broker
→ C++ event processing
→ deterministic local detection
→ bounded local action
→ independent verification
```

Success:

> A controlled test workload produces a real kernel event, the system identifies it, performs a bounded action, and independently confirms the resulting system state.

---

## Level 2 — Cryptographically Attributed Evidence

```text
local event
→ evidence
→ canonical serialization
→ hash
→ signature
→ verification
```

Success:

- authentic evidence accepted;
- modified evidence rejected;
- unknown signer rejected;
- expired/replayed evidence rejected.

---

## Level 3 — Distributed Evidence and Authorization

```text
Node A
→ evidence
→ Node B
→ independent validation
→ Node B local context
→ distributed assessment
→ bounded authorization
→ target validation
→ enforcement
```

Success:

- multi-node exchange works;
- local and remote evidence remain distinct;
- a peer cannot directly force a high-impact action;
- target validates authorization independently.

---

## Level 4 — Research-Evaluated System

Adds:

- baselines;
- performance measurements;
- adversarial participants;
- partitions;
- false evidence;
- contradictory evidence;
- scalability experiments;
- reproducibility package.

---

## Level 5 — Production-Oriented Prototype

Adds:

- robust deployment;
- key lifecycle;
- upgrade/rollback;
- package/release signing;
- observability;
- operational recovery;
- resource limits;
- integration with real runtime-security ecosystems;
- platform adapter strategy;
- security hardening.

---

## Level 6 — Production Deployment Readiness

Requires:

- sustained reliability testing;
- security review;
- supply-chain controls;
- incident response procedures;
- production policy governance;
- compatibility matrix;
- upgrade guarantees;
- documented operational runbooks;
- compliance/legal review where applicable.

The project should not claim Level 6 merely because Level 5 is working.

---

# 3. BTech / MTech / Research / Production Scope

## BTech Completion Target

A BTech-complete implementation should contain:

```text
✓ Linux nodes
✓ real eBPF observation
✓ Rust privileged observation broker
✓ C++ event/evidence processing
✓ Rust peer gateway
✓ cryptographic identity
✓ signed evidence
✓ evidence provenance
✓ basic evidence graph
✓ basic evidence independence model
✓ compromise hypothesis
✓ distributed evidence exchange
✓ simple trust evaluation
✓ capability-style bounded authorization
✓ target-side validation
✓ one or more real bounded containment actions
✓ audit trail
✓ dashboard/CLI demonstration
✓ reproducible attack scenarios
```

It does NOT require:

```text
✗ advanced Byzantine model
✗ hardware attestation
✗ sophisticated ML
✗ large-scale federation
✗ SmartNIC/DPU
✗ formal proof of all security properties
```

---

## MTech Completion Target

Adds:

```text
✓ richer evidence graph
✓ contradiction handling
✓ dynamic trust
✓ partition experiments
✓ malicious-peer experiments
✓ compromised-agent modeling
✓ performance evaluation
✓ scalability testing
✓ Kubernetes/container integration
✓ cross-platform abstraction experiments
✓ advanced authorization
✓ stronger statistical methodology
```

---

## Research Paper Target

A paper-grade system must have:

```text
research question
+
hypothesis
+
baseline
+
independent variables
+
dependent variables
+
controlled environment
+
reproducible implementation
+
statistical analysis
+
threats to validity
+
limitations
```

A functioning demo alone is not a research result.

---

## Production Prototype Target

Adds:

```text
operational security
+
key lifecycle
+
upgrade safety
+
resource quotas
+
failure recovery
+
integration with existing security systems
+
long-duration tests
+
observability
+
release provenance
```

---

# 4. Recommended Development Sequence

The recommended implementation sequence is:

```text
P0 — Project foundation
P1 — eBPF observation
P2 — Rust/C++ boundary
P3 — Local evidence
P4 — Local detection
P5 — Cryptographic identity
P6 — Peer communication
P7 — Evidence validation
P8 — Evidence graph
P9 — Independence assessment
P10 — Distributed compromise hypothesis
P11 — Capability authorization
P12 — Target enforcement
P13 — Adversarial testing
P14 — Fault/partition testing
P15 — Performance evaluation
P16 — Kubernetes/container integration
P17 — Production hardening
P18 — Research extensions
```

---

# 5. P0 — Project Foundation

## Objectives

Create:

```text
repository
CI
coding standards
source-file provenance
build toolchains
test environment
development documentation
```

Required languages:

```text
C
C++
Rust
```

Optional:

```text
Python
TypeScript
Shell
```

Python may be used for experiment automation but MUST NOT become a dependency of the security-critical runtime.

---

## P0 exit criteria

```text
[ ] C eBPF sample builds
[ ] Rust broker builds
[ ] C++ core builds
[ ] cross-language CI runs
[ ] Linux VM boots
[ ] BPF loading works
[ ] provenance headers exist
[ ] Git metadata is reproducible
[ ] test harness can start/stop nodes
```

---

# 6. P1 — eBPF Observation

Start with one event.

Recommended first event:

```text
process execution
```

Flow:

```text
test process
    ↓
Linux exec event
    ↓
eBPF
    ↓
BPF ring buffer
    ↓
Rust broker
    ↓
C++ event structure
```

The first goal is not sophisticated security detection.

The goal is:

> **prove the kernel-to-userspace boundary works correctly.**

---

# 7. P1 Event Schema

Initial event:

```text
RuntimeObservation
{
    event_id,
    host_id,
    process_id,
    parent_process_id,
    process_identity,
    executable_identity,
    timestamp,
    event_type,
    raw_context,
    schema_version
}
```

Do not overdesign the initial schema.

The schema must evolve through versioning.

---

# 8. P1 First Test

Controlled workload:

```text
demo-process
```

Expected:

```text
spawn demo-process
      ↓
eBPF event
      ↓
Rust receives
      ↓
C++ prints/stores normalized event
```

No distributed behavior yet.

---

# 9. P2 — Cross-Language Security Boundary

Implement:

```text
C eBPF
   ↓
Rust broker
   ↓
bounded IPC
   ↓
C++ core
```

The purpose is to validate the language architecture itself.

Tests:

```text
collector crash
C++ crash
malformed IPC
oversized IPC
unexpected message type
rapid event bursts
```

The expected result is:

```text
failure of one side
≠
automatic failure of the whole host
```

---

# 10. P3 — Local Evidence Engine

Transform:

```text
RuntimeObservation
```

into:

```text
EvidenceObject
```

The evidence object includes:

```text
source
subject
host
workload
event
time
provenance
causal references
hash
signature
```

At this stage, evidence can be locally generated and validated.

---

# 11. P4 — Local Detection

Start with deterministic rules.

Example:

```text
Rule R001:
unexpected interactive shell in protected workload
```

Input:

```text
process execution
+
workload identity
+
parent process
```

Output:

```text
SecurityHypothesis H001
```

Do not add machine learning merely because anomaly detection sounds impressive.

The baseline must be deterministic and explainable.

---

# 12. P5 — Cryptographic Identity

Each node obtains:

```text
NodeIdentity
    public key
    private key
    node ID
    certificate/identity metadata
```

The system implements:

```text
canonicalize
→ hash
→ sign
→ verify
```

The first cryptographic experiment should include:

```text
valid signature
tampered payload
wrong public key
unknown identity
expired identity
replayed object
```

---

# 13. Canonicalization Requirement

Do not sign arbitrary serialized JSON if equivalent semantic objects can serialize differently.

Canonicalization MUST be deterministic.

Conceptually:

```text
Evidence fields
    ↓
canonical representation
    ↓
hash/sign
```

The exact canonicalization format is an implementation decision and should be selected based on compatibility, simplicity, and reproducibility.

---

# 14. P6 — Peer Communication

Begin with two nodes.

```text
Node A
   │
   │ TLS/mTLS or authenticated transport
   ▼
Node B
```

A sends:

```text
signed evidence
```

B performs:

```text
parse
→ schema validation
→ identity validation
→ signature verification
→ freshness/replay
→ trust evaluation
```

B MUST NOT immediately execute a high-impact action.

---

# 15. P7 — Evidence Validation

Introduce deliberate adversarial messages.

Test cases:

```text
T1 valid evidence
T2 modified payload
T3 fake signer
T4 unknown signer
T5 replay
T6 expired evidence
T7 oversized evidence
T8 invalid schema
T9 contradictory evidence
T10 duplicate evidence
```

Expected behavior should be deterministic and auditable.

---

# 16. P8 — Evidence Graph

Implement graph relationships.

Start with:

```text
precedes
supports
contradicts
duplicates
causes
```

Example:

```text
E1 process spawn
   │
   ├── precedes → E2 shell
   │
   └── supports → H1 compromise
```

The graph should be queryable.

Example queries:

```text
What evidence supports H1?
What contradicts H1?
Which node produced E3?
Which evidence has a common root?
Which evidence was duplicated?
```

---

# 17. P9 — Evidence Independence

This is the central V2 research component.

Start simple.

For every evidence object classify:

```text
source_node
source_sensor
host
workload
causal_root
evidence_class
```

Then define relationships:

```text
independent
dependent
duplicate
unknown
```

Example:

```text
E1:
Node A / process sensor / workload W / root R1

E2:
Node B / network sensor / workload W / root R2

E3:
Node C / forwarded copy / root R1
```

Possible result:

```text
E1 and E2 → potentially independent
E3 → dependent on E1
```

This is preferable to blindly counting signatures.

---

# 18. P10 — Distributed Compromise Hypothesis

Now multiple evidence sources can contribute.

Example:

```text
Node A:
E1 unexpected shell
E2 suspicious network activity

Node B:
E3 independent network observation

Node C:
E4 workload identity anomaly
```

The system evaluates:

```text
correlation
+
source trust
+
independence
+
freshness
+
contradictions
+
policy
```

Output:

```text
CompromiseHypothesis
```

not immediately:

```text
execute containment
```

---

# 19. Compromise State Machine

Recommended initial state machine:

```text
NORMAL
   │
   ▼
SUSPICIOUS
   │
   ▼
ASSESSMENT_PENDING
   │
   ├───────────────┐
   │               │
   ▼               ▼
INSUFFICIENT     CONFLICTED
EVIDENCE            │
   │                │
   ▼                ▼
REJECTED         REASSESS
   │
   └───────────────┐
                   ▼
          ACCEPTED_COMPROMISE
                   │
                   ▼
             ACTION ELIGIBLE
```

Evidence can expire and cause hypotheses to become:

```text
EXPIRED
```

---

# 20. P11 — Trust Evaluation

Trust is separate from authentication.

The first implementation may use static trust levels:

```text
TRUSTED
LIMITED
DEGRADED
UNTRUSTED
REVOKED
```

Later enhancements may incorporate:

```text
historical consistency
false-evidence rate
availability
contradiction rate
key health
attestation
```

Trust changes MUST be auditable.

---

# 21. P12 — Capability Authorization

Introduce:

```text
ActionAuthorization
```

rather than a Boolean:

```text
authorized = true
```

Minimum fields:

```text
target
action
scope
evidence refs
policy version
issuer
expiration
nonce
signature
```

---

# 22. Action Policy

Every action must have:

```text
allowed scope
required evidence
required confidence
maximum lifetime
maximum blast radius
rollback behavior
```

Example:

```text
isolate workload X
for ≤ 300 seconds
under policy P17
```

---

# 23. P13 — Target-Side Enforcement

The target receives:

```text
authorization
```

and independently validates it.

Example:

```text
Target Node
   │
   ├── target identity matches?
   ├── authorization authentic?
   ├── capability unexpired?
   ├── nonce unused?
   ├── action allowed locally?
   ├── scope valid?
   ├── policy compatible?
   └── action idempotent?
```

Only after all required checks pass:

```text
bounded action
```

---

# 24. First Bounded Actions

The initial enforcement set should be small.

Recommended:

```text
increase tracing
block selected flow
temporarily isolate workload
suspend selected process
temporarily restrict selected network path
```

Avoid arbitrary shell execution as the enforcement primitive.

---

# 25. P14 — Adversarial Testing

Create a controlled attacker simulator.

The simulator should generate:

```text
false evidence
replay
tampering
credential misuse
unexpected process chains
unexpected outbound traffic
malicious peer behavior
message delay
message duplication
```

The attacker simulator MUST remain isolated to the owned test environment.

---

# 26. P15 — Partition and Fault Testing

Use controlled network conditions:

```text
delay
packet loss
duplication
reordering
temporary partition
partial partition
node crash
component restart
```

Measure:

```text
local detection continuity
decision delay
authorization availability
containment availability
false action rate
recovery time
```

---

# 27. P16 — Component-Compromise Testing

Controlled compromise experiments should target individual zones.

### Test C1 — Network gateway compromise

Question:

> Can a malicious gateway force enforcement?

Expected:

```text NO
```

### Test C2 — C++ analytics compromise

Question:

> Can it read private keys?

Expected:

```text NO
```

### Test C3 — Analytics compromise

Question:

> Can it load arbitrary BPF?

Expected:

```text NO
```

### Test C4 — Enforcer compromise

Question:

> Can it perform actions outside its allowlist?

Expected:

```text NO
```

### Test C5 — Full userspace compromise

Question:

> Does compromise automatically equal unrestricted kernel access?

Expected:

```text NO, within stated kernel/host assumptions
```

---

# 28. P17 — Production Hardening

Production-oriented hardening includes:

```text
signed releases
SBOM
dependency scanning
static analysis
sanitizers for test builds
fuzzing
runtime resource limits
key rotation
certificate lifecycle
secure configuration
rollback
health monitoring
structured logging
audit retention
upgrade strategy
compatibility matrix
```

For C++ specifically:

```text
AddressSanitizer
UndefinedBehaviorSanitizer
ThreadSanitizer where applicable
fuzzing
clang-tidy
static analysis
warnings-as-errors
```

For Rust:

```text
cargo audit
cargo deny or equivalent
fuzzing
Clippy
strict linting
dependency review
```

For C/eBPF:

```text
clang warnings
BPF verifier validation
CO-RE compatibility tests
kernel-version matrix
BPF object hashing/signing
```

---

# 29. C++ Safety Strategy

Because C++ is intentionally used in the analytical core, its security process must be stricter.

Required principles:

```text
avoid raw owning pointers
RAII
bounded containers
strong domain types
explicit ownership
exception policy defined
checked serialization
fuzz network-adjacent interfaces upstream of C++
sanitizers in CI
static analysis
dependency scanning
```

The C++ core should not parse hostile network bytes directly when they can be validated by the Rust network gateway first.

---

# 30. Rust Safety Strategy

Rust components are still security-sensitive and can contain:

```text
logic errors
authorization errors
cryptographic misuse
unsafe code
dependency vulnerabilities
```

Rust does not replace threat modeling.

Rules:

```text
minimize unsafe
audit unsafe blocks
avoid unnecessary FFI
strict dependency policy
explicit authorization types
```

---

# 31. C/eBPF Safety Strategy

BPF programs are high-trust code.

Rules:

```text
small programs
bounded memory
bounded loops where necessary
no unnecessary helper access
limited map sizes
limited program privileges
source review
CO-RE testing
verifier testing
artifact identity
```

Every BPF program should have:

```text
program ID
purpose
hook type
required privileges
expected input context
expected map access
security impact
```

---

# 32. Build/Test Matrix

The project needs a reproducible environment matrix.

At minimum:

```text
Linux distribution
kernel version
architecture
CPU
memory
compiler
Clang/LLVM
Rust version
C++ compiler
libbpf version
container runtime
Kubernetes version where used
project commit
eBPF object version
```

The experiment result is incomplete if these are absent.

---

# 33. Initial Testbed

Recommended:

```text
Mac/primary development machine
        │
        ├── Linux VM A
        ├── Linux VM B
        └── Linux VM C
```

Then add:

```text
Raspberry Pi 5 / ARM64 Linux
```

to test architecture diversity.

Optional:

```text
real x86 Linux host
additional ARM64 host
```

The original project reference already established a Mac development host, Linux VMs and a Raspberry Pi 5 as a heterogeneous testbed. This architecture remains suitable.

---

# 34. Testbed Expansion

## Stage 1

```text
1 Linux VM
```

## Stage 2

```text
2 Linux VMs
```

## Stage 3

```text
3 Linux nodes
```

## Stage 4

```text
3 Linux nodes
+
containers
```

## Stage 5

```text
3–5 nodes
+
Kubernetes
```

## Stage 6

```text
5–20 nodes if laboratory resources allow
```

Do not optimize for huge node counts before proving the model on small clusters.

---

# 35. Controlled Attack Scenarios

Initial scenarios should be synthetic and owned.

## Scenario A — Suspicious shell

```text
application
→ unexpected shell
```

## Scenario B — Credential-access pattern

```text
workload
→ suspicious file/object access
```

Use synthetic credentials.

## Scenario C — Suspicious outbound connection

```text
process
→ unexpected remote endpoint
```

## Scenario D — Multi-stage chain

```text
unexpected connection
→ shell
→ file access
→ outbound traffic
```

## Scenario E — False evidence

```text
malicious peer
→ fabricated security assertion
```

## Scenario F — Replay

```text
capture valid evidence
→ resend later
```

## Scenario G — Partition

```text
split peer network
→ test local security
```

---

# 36. What Is a "Compromised Machine" in the Experiments?

The system should not claim to establish compromise merely because one event occurred.

Experiments should define explicit hypotheses.

Example:

```text
H1:
workload compromised

required indicators:
    shell
    suspicious process lineage
    sensitive access
    suspicious network behavior
```

Then:

```text
H2:
host security boundary compromised

required indicators:
    unauthorized privilege transition
    security-agent tampering
    abnormal privileged behavior
```

V5 experiments may define:

```text
H3:
security agent compromised
```

but H3 is outside the base system's full assurance capability.

---

# 37. Baseline Systems

Every research experiment should compare against appropriate baselines.

## Baseline B0 — No distributed assistance

```text
local eBPF/runtime detection
→ local decision
```

## Baseline B1 — Centralized decision

```text
nodes
→ central collector
→ centralized decision
```

## Baseline B2 — Distributed simple quorum

```text
nodes
→ votes
→ count
→ action
```

## Baseline B3 — Trust-aware quorum

```text
nodes
→ trust-weighted votes
→ action
```

## Target T1 — PROJECT-CODENAME

```text
provenance
+
evidence graph
+
independence
+
trust
+
bounded authorization
```

The comparison MUST be fair.

---

# 38. Primary Metrics

## Security metrics

```text
true positive rate
false positive rate
false negative rate
unsafe action rate
missed attack rate
malicious-peer influence
replay acceptance rate
tampering acceptance rate
unauthorized-action rate
```

---

## Time metrics

```text
event ingestion latency
normalization latency
evidence generation latency
signature latency
propagation latency
verification latency
correlation latency
decision latency
authorization latency
enforcement latency
```

---

## Resource metrics

```text
CPU
memory
network bandwidth
storage
BPF map memory
ring buffer utilization
IPC overhead
```

---

## Reliability metrics

```text
availability
recovery time
event loss
duplicate handling
partition behavior
state divergence
restart recovery
```

---

# 39. Important Composite Metric: Unsafe Authority

A central metric should be:

```text
Unsafe Action Rate
=
high-impact actions executed
without sufficient valid authority
/
total high-impact action attempts
```

Desired:

```text
0
```

within the defined threat model.

---

# 40. Important Composite Metric: Malicious Influence

For a compromised node:

```text
Malicious Influence
=
fraction of protected decisions materially changed
by malicious evidence
```

Compare:

```text
simple quorum
vs
trust-aware
vs
evidence-independent target
```

This directly tests the V2 research thesis.

---

# 41. Important Composite Metric: Containment Utility

We should not optimize only for "block more attacks".

Define:

```text
Containment Utility
=
security benefit
-
false-containment cost
-
decision latency cost
-
resource cost
```

The exact mathematical formulation can be refined during research.

The point is to prevent:

```text
"always quarantine everything"
```

from appearing statistically successful.

---

# 42. Experimental Variables

Independent variables may include:

```text
node count
event rate
network latency
packet loss
message size
peer trust level
number of malicious peers
evidence diversity
evidence correlation
partition duration
workload type
CPU capacity
memory capacity
```

Dependent variables:

```text
detection accuracy
unsafe action rate
decision latency
containment time
network overhead
CPU overhead
recovery time
```

---

# 43. Statistical Method

For each major experiment:

```text
repeat N times
```

Record:

```text
mean
median
standard deviation
percentiles
confidence intervals where appropriate
```

For latency, emphasize:

```text
P50
P95
P99
```

rather than mean alone.

For binary security outcomes:

```text
TP
FP
TN
FN
precision
recall
F1
```

where the experimental scenario supports these definitions.

---

# 44. Statistical Significance

Do not automatically use a t-test for everything.

The statistical test must match the data distribution and experimental design.

Potential methods may include:

```text
Mann–Whitney U
Welch t-test
paired tests
bootstrap confidence intervals
permutation tests
chi-square/Fisher exact tests
mixed-effects models
```

The final method should be selected after inspecting the actual distributions.

---

# 45. Reproducibility

Every published result must include:

```text
code commit
configuration
kernel version
hardware
software versions
dataset/attack scenario
seed where applicable
experiment duration
number of trials
environment variables
result-generation script
```

Where legally and operationally possible, the project should provide:

```text
reproduction scripts
synthetic datasets
experiment configurations
measurement definitions
```

---

# 46. Research Question Catalog

The following questions are supported by the current architecture.

## RQ-01 — Local Observation

> Can kernel-level runtime observations provide sufficiently rich evidence for distributed compromise assessment without unacceptable host overhead?

---

## RQ-02 — Evidence Model

> What information is necessary for a distributed runtime-security evidence object to preserve provenance, context, integrity, freshness, and useful correlation?

---

## RQ-03 — Evidence Independence

> How can a system distinguish genuinely independent corroboration from duplicated or causally dependent security reports?

---

## RQ-04 — Distributed Assessment

> Does combining independent runtime evidence across nodes improve compromise assessment compared with local-only detection?

---

## RQ-05 — Malicious Participants

> How resilient is evidence-aware assessment to compromised participants compared with simple peer-count quorum?

---

## RQ-06 — Evidence vs Authority

> Does explicitly separating evidence from authorization reduce unsafe distributed security actions?

---

## RQ-07 — Capability Authorization

> Can narrowly scoped cryptographic authorization safely convert distributed security evidence into bounded automated containment?

---

## RQ-08 — Target Revalidation

> Does independent target-side validation reduce the blast radius of malicious or compromised decision components?

---

## RQ-09 — Partitions

> How does network partition affect local security, distributed assessment, authorization availability, and containment latency?

---

## RQ-10 — Trust Evolution

> Can peer trust be updated from observed behavior without allowing a malicious participant to acquire disproportionate influence?

---

## RQ-11 — Performance

> What CPU, memory, bandwidth, and latency overhead is introduced by provenance-aware distributed runtime security?

---

## RQ-12 — Scalability

> How does evidence-processing and peer-communication cost scale with node count, event rate, and evidence volume?

---

## RQ-13 — Evidence Diversity

> Is evidence diversity a better predictor of safe distributed security decisions than raw peer count?

This is one of the strongest research candidates.

---

## RQ-14 — Compromise Scope

> Can the system distinguish workload compromise from host compromise and security-agent compromise with useful confidence boundaries?

---

## RQ-15 — Platform Abstraction

> How much of the evidence and authorization model can remain platform-neutral while preserving meaningful OS-specific security semantics?

---

## RQ-16 — C++/Rust Compartmentalization

> Can performance-oriented C++ analytics be combined with Rust security boundaries to achieve low latency without allowing compromise of high-complexity processing to directly acquire privileged authority?

This is a possible systems-engineering paper, but only if measured rigorously.

---

## RQ-17 — Security of the Security Plane

Deferred toward V5:

> Can compromised security agents be detected or contained without relying entirely on their own assertions?

---

## RQ-18 — AI Enhancement

Future only:

> Where can AI/ML measurably improve evidence prioritization, anomaly detection, or investigation quality without entering the trusted authorization core?

---

# 47. Highest-Priority Research Questions

For the first serious paper, prioritize:

```text
RQ-03 Evidence independence
RQ-04 Distributed assessment
RQ-05 Malicious participants
RQ-06 Evidence vs authority
RQ-08 Target revalidation
RQ-09 Partition behavior
RQ-11 Performance
RQ-13 Evidence diversity
```

The strongest potential central research question is:

> **Does independence-aware provenance-rich runtime evidence produce safer distributed security authorization than simple peer-count quorum when some participants are compromised?**

---

# 48. Paper Candidate A — Evidence Independence

## Proposed problem

Distributed security systems can receive multiple reports that appear independent but actually derive from the same underlying event or compromised source.

## Hypothesis

Evidence-independence analysis reduces unsafe decisions compared with raw peer-count quorum.

## Evaluation

```text
Baseline:
2/3, 3/5 quorum

Target:
independence-aware authorization
```

Attack:

```text
correlated duplicate evidence
malicious node collusion
```

Metrics:

```text
unsafe action rate
false containment
decision latency
```

---

# 49. Paper Candidate B — Evidence-to-Authority

## Problem

A validly signed security claim can be mistaken for authority.

## Hypothesis

Separating evidence from narrowly scoped authorization reduces unauthorized high-impact actions.

## Compare:

```text
signed evidence → action
```

versus:

```text
signed evidence
→ policy
→ capability
→ target validation
→ action
```

---

# 50. Paper Candidate C — Partition-Aware Security

## Problem

Centralized security decision systems can become unavailable during communication outages.

## Hypothesis

Local autonomous containment plus restricted distributed authority preserves useful protection during partitions.

Metrics:

```text
detection continuity
containment continuity
unsafe global actions
recovery time
```

---

# 51. Paper Candidate D — Security-System Compromise

Deferred V5.

## Problem

The security system itself may become compromised.

## Hypothesis

Privilege-separated security architecture limits blast radius.

Experiments:

```text
gateway compromised
analytics compromised
crypto component compromised
enforcer compromised
complete userspace compromised
```

Measure:

```text
kernel access
private-key access
unauthorized actions
lateral component compromise
```

---

# 52. Paper Candidate E — Low-Latency Secure Architecture

Potential systems paper.

## Question

Can high-performance C++ analytics and Rust trust boundaries provide useful security isolation without unacceptable latency?

Compare:

```text
monolithic process
vs
fully separated processes
vs
shared-memory optimized separation
```

This paper should only be pursued if the measurements are interesting.

---

# 53. What Counts as a Genuine Research Contribution?

At least one must be true:

```text
new algorithm/model
new protocol
new architecture with measurable benefit
new security property
new empirical finding
new performance technique
new threat-resilience mechanism
```

The following alone are NOT sufficient:

```text
used Rust
used C++
used eBPF
used Ed25519
used TLS
made a dashboard
used Kubernetes
```

Technology selection is implementation detail unless it produces a measurable contribution.

---

# 54. Production Feasibility Gates

A feature may move toward production only after:

```text
functional correctness
+
security testing
+
performance testing
+
failure testing
+
upgrade testing
+
operational observability
```

---

# 55. Production Gate P1 — Correctness

Required:

```text
known inputs produce expected outputs
invalid inputs rejected
replay rejected
tampering rejected
scope violations rejected
```

---

# 56. Production Gate P2 — Security

Required:

```text
threat model
component boundaries
privilege review
dependency review
fuzzing
sanitizer runs
static analysis
security test suite
```

---

# 57. Production Gate P3 — Performance

Required:

```text
CPU budget
memory budget
latency budget
event-loss budget
network bandwidth budget
```

These must be defined per deployment class rather than one universal number.

---

# 58. Production Gate P4 — Reliability

Required:

```text
restart tests
partition tests
disk-full tests
high-load tests
peer churn
key rotation
configuration rollback
upgrade rollback
```

---

# 59. Production Gate P5 — Operability

Required:

```text
health endpoints
metrics
logs
diagnostics
safe configuration
rollback
alerting
documentation
runbooks
```

---

# 60. Production Gate P6 — Supply Chain

Required:

```text
signed source/release where applicable
SBOM
dependency tracking
artifact hashes
reproducible build effort
build provenance
CI security
third-party attribution
```

The ownership/provenance practices are defined in DOC-00.

---

# 61. Enhancement Framework

No feature should be added merely because it is technically interesting.

Every enhancement must answer:

```text
What problem does it solve?
Why is the current design insufficient?
What new threat does it introduce?
What complexity does it add?
What performance cost does it add?
Can it be isolated?
How will it be tested?
What research question does it support?
```

---

# 62. Enhancement Scorecard

Score each proposal 0–5:

```text
Problem value
Research value
Production value
Security value
Feasibility
Integration cost (reverse score)
Performance impact (reverse score)
Attack-surface impact (reverse score)
Maintenance cost (reverse score)
```

Features should normally require a strong total score and no unacceptable security regression.

---

# 63. Deferred V3 Enhancements

Possible enhancements:

```text
large-scale evidence federation
advanced evidence query language
cross-domain evidence sharing
privacy-preserving evidence
evidence compression
advanced graph indexing
distributed evidence storage
```

Promote when:

```text
base evidence model stable
performance baseline established
BTech/MTech core complete
research question identified
```

---

# 64. Deferred V4 Enhancements

Possible enhancements:

```text
capability delegation
capability revocation
threshold signatures
aggregate signatures
multi-issuer authorization
cross-domain authority
formal capability algebra
```

Promote when:

```text
basic authorization is stable
threat model documented
target-side enforcement proven
```

---

# 65. V5 Enhancement Boundary

V5 is the self-protecting security plane.

Possible features:

```text
agent integrity monitoring
BPF artifact verification
security-agent trust scoring
key compromise response
TPM-backed identity
remote attestation
measured boot
trusted execution
security-plane recovery
```

Do NOT add V5 merely because it sounds advanced.

The trigger should be a research or production requirement:

> "The security system itself must tolerate compromised security components."

---

# 66. V6 Future Research Branch

V6 is not part of the security implementation.

Concept:

```text
eBPF/sched_ext
+
distributed workload state
+
local scheduler
```

Potential research:

```text
distributed scheduling
tail latency
fairness
heterogeneous resources
local/global trade-offs
```

No V6 implementation should be allowed to delay the security system.

---

# 67. V7 Future Research Branch

V7 is also excluded from the core.

Concept:

```text
eBPF/XDP
+
SmartNIC/DPU
+
programmable network
```

Potential research:

```text
where to compute?
CPU vs kernel vs DPU vs switch
network security offload
latency
throughput
energy
```

Again:

```text
V7 does not belong in the core implementation.
```

---

# 68. AI Extension Boundary

AI can be added only if it improves a measurable outcome.

Potential modules:

```text
AnomalyRanker
EvidencePrioritizer
AttackPathRanker
EvidenceClusterer
InvestigationAssistant
RiskEstimator
```

AI MUST return bounded outputs such as:

```text
rank
score
hypothesis
cluster
explanation
```

The core authorization engine must still enforce deterministic policy.

Architecture:

```text
Evidence
   │
   ├─────────────► deterministic engine
   │
   └─────────────► optional AI
                         │
                     suggestion
                         │
                         ▼
                  deterministic policy
                         │
                         ▼
                    authorization
```

AI cannot directly call the enforcement broker.

---

# 69. Cross-Platform Roadmap

## Phase A

Linux only.

## Phase B

Container/Kubernetes context.

## Phase C

Platform-neutral evidence schema.

## Phase D

Windows adapter research.

## Phase E

macOS adapter research.

The core security claim should remain explicit about which platform actually generated the evidence.

---

# 70. Data Collection Strategy

The project should collect multiple categories.

## Kernel/runtime

```text
process
network
file
privilege
identity
scheduler-related context where useful
```

## Host context

```text
OS
kernel
container
cgroup
namespace
network namespace
service identity
```

## Network context

```text
connection metadata
DNS context where appropriate
flow metadata
remote identity
```

## Authentication context

```text
login
credential changes
service identity
SSH events where observable
```

## Orchestration context

```text
pod
deployment
service account
image
node assignment
```

The project should explicitly document which fields are collected, why, retention, sensitivity, and whether each field is required or optional.

---

# 71. Data Minimization

The project MUST NOT collect everything just because it can.

Each telemetry field must have:

```text
purpose
sensitivity
retention
owner
consumer
```

The question should always be:

> "Does this data materially improve detection, provenance, correlation, authorization, or evaluation?"

If not, exclude it.

---

# 72. Experimental Dataset Strategy

Use three categories.

## Dataset A — Synthetic controlled attacks

Best for:

```text
known ground truth
repeatability
statistical experiments
```

## Dataset B — Replayable real-world security traces

Use where licensing and availability permit.

## Dataset C — Real benign workload traces

Needed to evaluate false positives.

The project should not use public malware samples or uncontrolled exploitation environments as a requirement for the base system.

---

# 73. Ground Truth

Every experiment must identify ground truth.

Examples:

```text
ATTACK_TRUE
ATTACK_FALSE
COMPROMISE_TRUE
COMPROMISE_FALSE
```

For synthetic attacks:

```text
ground truth = experiment controller
```

For retrospective traces:

```text
ground truth = dataset metadata / published labels
```

Ground truth uncertainty must be explicitly documented.

---

# 74. Model Without PROJECT-CODENAME

For every major scenario, we need a baseline behavior.

Example:

```text
Node A detects suspicious activity.
```

Without PROJECT-CODENAME:

```text
local alert
local action
or
central controller action
```

Potential weakness:

```text
single detector can cause false containment
```

---

# 75. Model With PROJECT-CODENAME

```text
Node A evidence
    ↓
provenance
    ↓
Node B/C corroboration
    ↓
independence
    ↓
policy
    ↓
bounded authorization
    ↓
target validation
```

Hypothesis:

```text
fewer unsafe distributed actions
```

But this is a hypothesis.

The experiment must determine the actual result.

---

# 76. General vs Niche Problem Test

The project must formally investigate:

```text
Is the underlying problem general?
```

Evidence to collect:

```text
security industry reports
incident reports
runtime security systems
collaborative IDS literature
cloud-native security systems
distributed authorization literature
```

Then separate:

```text
GENERAL PROBLEM
trustworthy security decisions in distributed infrastructure

from

NICHE PROBLEM
eBPF-derived provenance-aware evidence independence
for automated bounded authorization
```

The second may be a niche implementation/research space inside the first.

---

# 77. Prior-Art Review Matrix

Maintain:

| System/research | Runtime observation | Distributed evidence | Trust | Provenance | Independence | Authorization | Target validation | eBPF |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Falco | Yes | Limited/indirect | — | — | — | Policy | Local | Yes |
| Tetragon | Yes | Node/K8s context | — | Event context | — | Policy | Local | Yes |
| Cilium | Yes | Distributed infrastructure | Policy | Flow/context | — | Network policy | Local | Yes |
| Collaborative IDS literature | Yes | Yes | Often | Varies | Often implicit | Varies | Varies | Historically no |
| Trust-aware CIDS | Yes | Yes | Yes | Varies | Varies | Varies | Varies | Historically no |
| ByzID | IDS | Distributed | Byzantine model | Varies | Byzantine replicas | Protocol-driven | Protocol-driven | No |
| PROJECT-CODENAME | Yes | Yes | Yes | **Core** | **Core** | **Core** | **Core** | **Core** |

This table is a research-aid template, not a complete literature review. Every entry must be verified before publication.

---

# 78. Research Literature Starting Set

The implementation and research team should read:

## eBPF / kernel systems

- Linux kernel BPF documentation.
- libbpf documentation.
- BPF verifier documentation.
- BPF ring-buffer documentation.
- BPF LSM documentation.
- BPF signing documentation.
- sched_ext documentation.

## eBPF systems research

- **DINT** — in-kernel distributed transactions.
- **eTran** — extensible kernel transport with eBPF.
- **XRP** — in-kernel storage functions with eBPF.
- recent work on virtualizing BPF/eBPF for multi-tenancy.
- recent work on BPF runtime security and verifier fuzzing.

## Runtime security

- Tetragon.
- Falco.
- Cilium.
- Tracee.
- KubeArmor.

## Distributed security

- collaborative intrusion-detection literature;
- trust-aware collaborative IDS literature;
- Byzantine intrusion-detection research including ByzID.

The purpose of these sources is not to copy them but to establish:

```text
what exists
what does not
what assumptions they make
what trade-offs they expose
```

---

# 79. Validation of the V2 Research Thesis

The central experiment family should construct:

```text
Case A:
one local report

Case B:
multiple independent reports

Case C:
multiple dependent reports

Case D:
malicious peer

Case E:
malicious peer + dependent reports

Case F:
partition

Case G:
partition + stale evidence
```

For each case compare:

```text
simple quorum
vs
trust-aware
vs
evidence-independent
```

This is the most direct route to a meaningful paper.

---

# 80. Expected Findings Must Not Be Assumed

The project documentation MUST distinguish:

```text
HYPOTHESIS
```

from:

```text
OBSERVED RESULT
```

Never write:

> "evidence independence reduces false positives"

before the experiment demonstrates it.

Write:

> "H2 hypothesizes that evidence independence reduces unsafe actions."

---

# 81. Research Threats to Validity

Every paper must discuss:

## Internal validity

Could implementation bugs bias the result?

## Construct validity

Does "independence" actually represent the concept we claim?

## External validity

Do three-node lab results apply to production-scale infrastructure?

## Dataset validity

Are synthetic attack patterns representative?

## Measurement validity

Are latency/CPU measurements affected by virtualization?

## Adversary validity

Are simulated compromised peers representative enough?

---

# 82. Production vs Research Mode

The system should support explicit modes.

## Research mode

Allows:

```text
fault injection
synthetic identity
attack simulation
verbose evidence
debug tracing
experimental policies
```

## Production mode

Disables:

```text
lab endpoints
synthetic attacks
unsafe debug controls
unrestricted policy modification
```

The two modes MUST NOT silently share production authority.

---

# 83. Test Safety

All attack experiments MUST remain within:

```text
owned machines
isolated networks
synthetic credentials
disposable workloads
controlled traffic
```

Do not use:

```text
real credentials
uncontrolled malware
public targets
unapproved exploitation
```

---

# 84. Repository/Implementation Decomposition

The repository should approximately follow:

```text
project-codename/
│
├── LICENSE
├── NOTICE
├── AUTHORS.md
├── PROVENANCE.md
├── PROJECT_MANIFEST.md
├── README.md
├── Cargo.toml / Rust workspace files
├── CMakeLists.txt
├── rust-toolchain.toml
│
├── ebpf/
│   ├── src/
│   ├── include/
│   └── build/
│
├── crates/
│   ├── bpf-broker/
│   ├── network-gateway/
│   ├── crypto-authority/
│   ├── enforcement-broker/
│   ├── common-protocol/
│   └── platform-linux/
│
├── cpp/
│   ├── core/
│   ├── evidence/
│   ├── correlation/
│   ├── graph/
│   ├── compromise/
│   └── decision/
│
├── api/
├── dashboard/
├── configs/
├── policies/
├── tests/
├── attacks/
├── experiments/
├── benchmarks/
├── scripts/
└── docs/
```

This is an architectural starting point, not a final repository contract.

---

# 85. Test Organization

```text
tests/
├── unit/
├── integration/
├── e2e/
├── security/
├── protocol/
├── replay/
├── partition/
├── compromise/
└── performance/
```

---

# 86. Benchmark Organization

```text
benchmarks/
├── ingestion/
├── ringbuffer/
├── ipc/
├── crypto/
├── graph/
├── correlation/
├── network/
├── authorization/
└── enforcement/
```

---

# 87. Experiment Organization

```text
experiments/
├── EXP-01-functional/
├── EXP-02-ebpf/
├── EXP-03-local-security/
├── EXP-04-distributed/
├── EXP-05-integrity/
├── EXP-06-decision/
├── EXP-07-partition/
├── EXP-08-performance/
├── EXP-09-adversarial/
└── EXP-10-reproducibility/
```

---

# 88. Experiment Record

Every experiment should record:

```text
experiment_id
question
hypothesis
baseline
target
independent_variables
dependent_variables
environment
kernel
hardware
software versions
configuration
attack scenario
number of trials
raw output location
analysis method
result
limitations
```

---

# 89. Performance Test Categories

## Microbenchmarks

Measure:

```text
BPF event cost
ring-buffer transfer
IPC
signature
verification
graph insert
graph query
policy evaluation
authorization validation
```

## End-to-end

Measure:

```text
kernel event
→ action
```

## Stress

Increase:

```text
events/sec
node count
message size
peer count
```

## Faulted performance

Repeat under:

```text
loss
delay
restarts
malicious evidence
```

---

# 90. Event Rate Scaling

Run workloads at progressively increasing event rates:

```text
low
medium
high
saturation
```

Determine:

```text
where events start dropping
where latency grows
where CPU saturates
where memory grows
```

The goal is to characterize the system, not manufacture one flattering benchmark.

---

# 91. Node Scaling

At small scale:

```text
1
2
3
5
10
```

Larger scale only if resources permit.

Measure:

```text
messages/node
total messages
decision latency
graph growth
CPU
memory
```

---

# 92. Evidence Size Scaling

Vary:

```text
small evidence
medium evidence
large bounded evidence
```

Measure:

```text
serialization
network
verification
storage
```

---

# 93. Trust/Independence Experiment Matrix

| Evidence condition | Quorum | Trust-aware | Independence-aware |
|---|---:|---:|---:|
| independent honest | expected | expected | expected |
| one malicious | compare | compare | compare |
| two malicious | compare | compare | compare |
| duplicate evidence | compare | compare | expected advantage |
| same compromised host | compare | compare | expected advantage |
| contradictory | compare | compare | compare |
| partition | compare | compare | compare |

The expected advantage column is a hypothesis, not a result.

---

# 94. BTech Demo Gate

The BTech demonstration should show:

```text
1. normal workload
2. controlled attack
3. eBPF observation
4. local evidence
5. signed assertion
6. peer receipt
7. independent validation
8. evidence correlation
9. compromise hypothesis
10. authorization
11. target-side validation
12. bounded containment
13. verified state transition
14. audit reconstruction
```

No dashboard click should be necessary to prove that these occurred.

---

# 95. MTech Demonstration Gate

Add:

```text
malicious peer
false evidence
replay
partition
contradictory evidence
trust degradation
evidence independence
```

Show:

```text
simple quorum
vs
PROJECT-CODENAME
```

and demonstrate a case where the additional reasoning changes the decision.

---

# 96. Research Demonstration Gate

The demonstration should include:

```text
baseline comparison
controlled adversary
quantitative performance
repeatability
failure recovery
statistical results
```

The story becomes:

```text
problem
→ hypothesis
→ experiment
→ result
→ limitation
```

rather than:

```text
look at our architecture
```

---

# 97. Production Demonstration Gate

Demonstrate:

```text
install
configure
enroll
run
monitor
upgrade
fail
recover
rotate key
rollback
```

within an isolated production-like environment.

---

# 98. Promotion Criteria

A feature moves from:

```text
experimental
```

to:

```text
core
```

only when:

```text
functional
+
security-tested
+
performance-characterized
+
documented
+
reproducible
```

---

# 99. Rollback Strategy

Every high-impact feature needs:

```text
disable switch
safe policy
previous version
state migration path
```

No experimental feature should permanently alter host state without a tested rollback path.

---

# 100. Versioning

Use semantic versioning for software releases where appropriate:

```text
MAJOR.MINOR.PATCH
```

But separately version:

```text
protocol schema
evidence schema
policy schema
authorization schema
BPF artifact
experiment schema
```

A software release and evidence schema release are not necessarily the same thing.

---

# 101. Compatibility

The system should define compatibility classes:

```text
same-version compatible
backward-compatible
forward-incompatible
migration-required
```

Peer nodes with unsupported schema versions MUST fail safely rather than guessing.

---

# 102. Security Update Policy

For security vulnerabilities:

```text
identify
→ classify
→ isolate
→ patch
→ test
→ release
→ revoke compromised artifacts if necessary
```

BPF artifact updates should be especially controlled because BPF can operate at kernel privilege.

---

# 103. BPF Upgrade Strategy

A production-oriented design should support:

```text
old program
   │
   ▼
new program loaded
   │
   ▼
health check
   │
   ▼
switch
   │
   ▼
observe
   │
   ├── healthy → retain
   │
   └── unhealthy → rollback
```

Exact mechanisms depend on program type and kernel facilities.

---

# 104. Key Lifecycle

The eventual production key lifecycle:

```text
provision
→ enrollment
→ activation
→ rotation
→ suspension/revocation
→ replacement
→ destruction
```

Keys should not be treated as permanent static project files.

---

# 105. Node Enrollment

A node should not simply join because it can connect.

Enrollment should establish:

```text
identity
trust context
capabilities
policy
software version
protocol version
```

A node can be:

```text
enrolled
active
degraded
suspended
revoked
```

---

# 106. Compromised Peer Lifecycle

If Node B becomes suspicious:

```text
healthy
   ↓
degraded
   ↓
restricted
   ↓
quarantined
   ↓
revoked
   ↓
re-enrollment
```

A peer's trust status should not automatically delete historical evidence.

Historical evidence should retain provenance even when the source later becomes untrusted.

---

# 107. Historical Evidence Semantics

A peer becoming compromised later does NOT mean every historical observation is automatically false.

Instead:

```text
source trust at observation time
+
source status
+
evidence properties
+
corroboration
```

must be considered.

This is important for forensic correctness.

---

# 108. Research Extension: Temporal Trust

Future trust models can consider:

```text
trust(t)
```

rather than:

```text
trust = fixed
```

Example:

```text
Node A
high trust at T1
degraded at T2
revoked at T3
```

Evidence from T1 should remain tied to the historical state rather than being rewritten as if it were produced after compromise.

---

# 109. Enhancement Trigger for V5

V5 should only begin after the base system can answer:

```text
How much does our own security infrastructure need to be trusted?
```

If research shows that compromised security components dominate the threat model, promote V5.

Otherwise, leave it deferred.

---

# 110. Enhancement Trigger for AI

AI should be promoted only if:

```text
baseline deterministic method
```

has a measurable problem such as:

```text
false-positive overload
large evidence graph
unknown-pattern coverage
analyst investigation cost
```

Then:

```text
AI intervention
```

must be tested against baseline.

---

# 111. Enhancement Trigger for Cross-Platform Support

Add another operating system only if:

```text
core evidence abstractions stable
Linux implementation mature
platform-specific observation adapter can map semantics honestly
```

Do not force false platform uniformity.

---

# 112. Enhancement Trigger for Large-Scale Deployment

Move toward larger clusters only after:

```text
small-cluster correctness
+
performance baseline
+
protocol stability
```

Otherwise scaling magnifies architectural mistakes.

---

# 113. Enhancement Trigger for DPU/V7

V7 should only begin if there is a research question involving:

```text
host CPU bottleneck
network dataplane overhead
hardware offload
latency
throughput
energy
```

Not simply because DPU is fashionable.

---

# 114. Enhancement Trigger for V6

V6 should only begin if the project shifts into:

```text
OS scheduling research
```

and a concrete performance question exists.

It remains a separate branch.

---

# 115. Final Project Progression

The agreed path is therefore:

```text
                         PROJECT-CODENAME

                               │
                               ▼
                         V1 FOUNDATION
                               │
                               ▼
                  V2 EVIDENCE INDEPENDENCE
                               │
                    ┌──────────┴──────────┐
                    ▼                     ▼
               selected V3            selected V4
             Evidence Fabric       Capability Authority
                    │                     │
                    └──────────┬──────────┘
                               ▼
                     CURRENT CORE SYSTEM
                               │
                 ┌─────────────┼─────────────┐
                 ▼             ▼             ▼
              BTech          MTech         Paper
                 │             │             │
                 └─────────────┼─────────────┘
                               ▼
                    Production Prototype
                               │
                ┌──────────────┼──────────────┐
                ▼              ▼              ▼
              V5              V6              V7
        security-plane      scheduler       dataplane
          research          research         research
```

---

# 116. Current Definition of "Done"

The current base system is done only when all of the following are true:

```text
[ ] real eBPF observation
[ ] multi-node operation
[ ] provenance-rich evidence
[ ] cryptographic attribution
[ ] peer authentication
[ ] replay protection
[ ] evidence graph
[ ] independence analysis
[ ] compromise hypothesis
[ ] distributed trust evaluation
[ ] bounded authorization
[ ] target-side validation
[ ] bounded enforcement
[ ] audit reconstruction
[ ] partition-aware behavior
[ ] component isolation tests
[ ] malicious-peer tests
[ ] performance baseline
[ ] reproducible experiment suite
[ ] BTech demonstration complete
```

---

# 117. Current Definition of MTech-Ready

MTech readiness adds:

```text
[ ] rigorous adversarial model
[ ] evidence-independence evaluation
[ ] malicious participant experiments
[ ] contradiction analysis
[ ] partition study
[ ] scalability study
[ ] advanced capability authorization
[ ] Kubernetes context
[ ] platform abstraction
[ ] statistical analysis
```

---

# 118. Current Definition of Paper-Ready

Paper readiness requires:

```text
[ ] clear novel question
[ ] prior-art matrix
[ ] precise contribution statement
[ ] strong baselines
[ ] controlled experiments
[ ] repeated trials
[ ] statistical analysis
[ ] threat-to-validity analysis
[ ] reproducibility package
[ ] honest limitation section
```

---

# 119. Current Definition of Production-Oriented

Production-oriented means:

```text
[ ] hardened process boundaries
[ ] least privilege
[ ] secure IPC
[ ] key lifecycle
[ ] signed releases
[ ] SBOM
[ ] dependency security
[ ] failure recovery
[ ] upgrade/rollback
[ ] operational monitoring
[ ] configuration governance
[ ] compatibility matrix
[ ] sustained load testing
```

---

# 120. Production Readiness Is Not Implied by Academic Success

A research system can produce an excellent paper and still be unsuitable for production.

Therefore:

```text
Paper-grade
    ≠
Production-grade
```

Production additionally requires:

```text
reliability
maintainability
security operations
compatibility
supportability
governance
```

---

# 121. Research-to-Production Transition

The transition should be:

```text
Research prototype
   ↓
reproducible prototype
   ↓
hardened prototype
   ↓
pilot
   ↓
production candidate
   ↓
production
```

At each step, claims must be narrowed or expanded based on new evidence.

---

# 122. Master Risk Register

| Risk | Impact | Mitigation |
|---|---|---|
| eBPF portability | High | BTF/CO-RE + kernel matrix |
| C++ memory bug | High | isolation + Rust boundaries + sanitizers |
| privileged broker compromise | Critical | minimize code/capabilities |
| crypto-key compromise | Critical | separate authority + rotation |
| evidence explosion | High | selective propagation |
| false positives | High | evidence independence + bounded action |
| malicious peers | High | trust + provenance + independence |
| network partition | High | local autonomous security |
| dashboard dependency | Medium | CLI/API-first |
| AI scope creep | Medium | explicit extension gate |
| Kubernetes complexity | Medium | defer integration |
| V5 scope explosion | High | separate enhancement boundary |
| DPU/V7 scope explosion | High | future-only |
| research novelty overclaim | High | prior-art matrix |
| insufficient dataset | High | synthetic + benign traces |
| virtualization measurement distortion | Medium | real hardware validation |
| third-party dependency risk | Medium | SBOM + review |
| undocumented ownership | High | DOC-00 provenance system |

---

# 123. Decision Gate: Stop Conditions

The project should pause implementation and revisit architecture if:

```text
eBPF cannot observe required evidence
```

or:

```text
the C++/Rust boundaries introduce unacceptable latency
```

or:

```text
the evidence model cannot distinguish dependent observations
```

or:

```text
the enforcement broker cannot be safely isolated
```

or:

```text
research experiments show no meaningful benefit over simpler baselines
```

The correct response is to revise the architecture, not conceal the negative result.

---

# 124. Negative Research Results Are Valid

If the experiments find:

```text
simple quorum performs as well as independence-aware logic
```

that is still a result.

If:

```text
distributed evidence costs more than its security benefit
```

that is a result.

If:

```text
C++/Rust separation adds too much latency
```

that is a result.

The project should preserve the ability to discover that the hypothesis was wrong.

---

# 125. The Central Scientific Experiment

The most important experiment family should eventually answer:

```text
               GIVEN:
       partially compromised nodes

               compare:

      A — local detection
      B — central decision
      C — simple quorum
      D — trust-aware quorum
      E — evidence-independent
          PROJECT-CODENAME

               measure:

      ┌──────────────────────────┐
      │ unsafe actions           │
      │ false containment        │
      │ attack detection         │
      │ decision latency         │
      │ resource cost            │
      │ malicious influence      │
      │ partition resilience     │
      └──────────────────────────┘
```

If the target architecture wins on meaningful dimensions without unacceptable cost, the project's core thesis is supported.

If it does not, the result should be reported honestly.

---

# 126. Core Research Statement

The current research statement is:

> **PROJECT-CODENAME investigates whether provenance-preserving, independence-aware runtime evidence collected at the operating-system level can enable safer distributed security authorization than conventional local detection, centralized decisions, or raw peer-count quorum when some participants or observations are unreliable or compromised.**

This statement should remain stable unless research evidence requires refinement.

---

# 127. Core Engineering Statement

The engineering statement is:

> **PROJECT-CODENAME implements this research model as a Linux-first distributed runtime-security system using C eBPF for kernel observation, a compartmentalized Rust security boundary, a C++ analytical core, cryptographically attributable evidence, distributed evidence correlation, capability-style authorization, and independently validated bounded enforcement.**

---

# 128. Core Security Statement

The security statement is:

> **No single observed event, peer assertion, analytical result, or distributed message should automatically acquire unrestricted authority over another system component.**

---

# 129. Core Resilience Statement

The resilience statement is:

> **The compromise or failure of one component should not automatically become compromise or failure of the entire security system, and distributed communication loss should not silently disable local protection.**

---

# 130. Core Research/Production Boundary

Research mode asks:

```text
Does the idea work?
```

Production mode asks:

```text
Can people safely depend on it?
```

Both require different evidence.

---

# 131. Final Implementation Doctrine

The project will be built according to:

```text
MEASURE FIRST
    ↓
IMPLEMENT MINIMUM
    ↓
TEST FAILURE
    ↓
HARDEN
    ↓
MEASURE AGAIN
    ↓
EXPAND
```

Not:

```text
BUILD EVERYTHING
    ↓
ASSUME IT WORKS
    ↓
DEMONSTRATE HAPPY PATH
```

---

# 132. Final Scope Lock

## Current Core

```text
V2:
evidence independence / provenance-aware distributed security

+
selected V3:
evidence fabric / graph / correlation

+
selected V4:
capability-style authorization / target validation
```

## Deferred

```text
remaining V3
remaining V4
V5
```

## Future research only

```text
V6
V7
```

## Optional future layer

```text
AI/ML
cross-platform adapters
hardware attestation
advanced cryptographic mechanisms
```

---

# 133. Final Dependency Direction

The project should maintain the following dependency direction:

```text
C eBPF
   ↓
Rust observation boundary
   ↓
C++ analytical domain
   ↓
Rust security services
   ↓
Rust enforcement
   ↓
Linux
```

No layer should bypass a security boundary merely for convenience.

---

# 134. Final Build Philosophy

The strongest implementation is not the one with the most technology.

It is the one where every technology has a defensible purpose:

```text
eBPF
    because kernel-level runtime observation matters

C
    because eBPF needs a mature kernel-facing toolchain

C++
    because high-performance analytical systems work is a research target

Rust
    because hostile input, authority, crypto, and privilege boundaries
    benefit from stronger memory-safety and type guarantees

cryptography
    because provenance and authority need authenticity/integrity

distributed systems
    because the evidence and authority problem spans multiple machines

graphs/provenance
    because events cannot always be treated as independent flat alerts

capabilities
    because evidence must not become unrestricted authority

process isolation
    because any complex component may eventually fail or be compromised
```

---

# 135. Final Future Path

```text
CURRENT
V2 + selected V3 + selected V4
        │
        ▼
BTech complete
        │
        ▼
research evaluation
        │
        ▼
MTech / paper
        │
        ▼
production-oriented hardening
        │
        ├───────────────┐
        ▼               ▼
       V5             platform/
security-plane        AI/ML
        │
        └───────────────┐
                        ▼
               future research
                   V6 / V7
```

The project must not expand horizontally until the existing vertical path is demonstrably correct.

---

# 136. Final Checklist

Before beginning implementation, confirm:

```text
[ ] DOC-00 ownership/provenance rules accepted
[ ] DOC-01 scope accepted
[ ] DOC-02 architecture accepted
[ ] DOC-03 execution model accepted
[ ] project codename still temporary
[ ] PROJECT_OWNER placeholder retained until finalized
[ ] project mark placeholder retained until finalized
[ ] eBPF = C
[ ] analytical core = C++
[ ] security boundaries = Rust
[ ] Linux-first
[ ] cross-platform architecture retained
[ ] BTech/MTech/research/production progression retained
[ ] AI outside trusted core
[ ] V5 deferred
[ ] V6 deferred
[ ] V7 deferred
[ ] blockchain excluded
[ ] arbitrary command execution excluded
[ ] target-side validation mandatory
[ ] evidence ≠ authority
[ ] local security survives partition
[ ] component compromise isolation is a core test requirement
```

---

# 137. Source and Research References

The project should maintain a research bibliography separately, but the following are foundational references for this execution plan.

## Official Linux/eBPF documentation

- Linux Kernel BPF documentation: https://docs.kernel.org/bpf/
- Linux BPF userspace API: https://docs.kernel.org/userspace-api/ebpf/index.html
- BPF verifier: https://docs.kernel.org/bpf/verifier.html
- BPF maps: https://docs.kernel.org/bpf/maps.html
- BPF ring buffer: https://docs.kernel.org/bpf/ringbuf.html
- BPF LSM programs: https://docs.kernel.org/bpf/prog_lsm.html
- libbpf overview: https://docs.kernel.org/6.10/bpf/libbpf/libbpf_overview.html
- BPF signing: https://docs.kernel.org/next/bpf/signing.html
- sched_ext: https://docs.kernel.org/scheduler/sched-ext.html
- Linux capabilities: https://man7.org/linux/man-pages/man7/capabilities.7.html
- seccomp: https://docs.kernel.org/userspace-api/seccomp_filter.html
- Landlock: https://docs.kernel.org/userspace-api/landlock.html

## eBPF research

- DINT: Fast In-Kernel Distributed Transactions with eBPF, NSDI 2024.
  https://www.usenix.org/conference/nsdi24/presentation/zhou-yang
- eTran: Extensible Kernel Transport with eBPF, NSDI 2025.
  https://www.usenix.org/conference/nsdi25/presentation/chen-zhongjie
- XRP: In-Kernel Storage Functions with eBPF, OSDI 2022.
  https://www.usenix.org/conference/osdi22/presentation/zhong
- Linux/eBPF runtime research and verifier/security literature should be tracked as the project evolves.

## Runtime-security systems

- Cilium Tetragon: https://github.com/cilium/tetragon
- Cilium: https://github.com/cilium/cilium
- Falco: https://falco.org/
- Tracee: https://aquasecurity.github.io/tracee/
- KubeArmor: https://kubearmor.io/

## Distributed intrusion detection research

The literature review must include:

- collaborative intrusion detection surveys;
- trust-aware collaborative intrusion detection;
- Byzantine intrusion detection and ByzID;
- distributed alert correlation;
- distributed security response.

These sources establish that collaborative security, trust-aware detectors, and distributed IDS are established research areas. PROJECT-CODENAME therefore must not claim novelty merely for being distributed.

---

# 138. Document Control

This document is complete enough to serve as the initial execution/research source of truth.

Any future modification should record:

```text
change ID
date
author
reason
affected architectural section
research/engineering impact
compatibility impact
```

A major scope change requires a corresponding revision to DOC-01 and, if applicable, DOC-02.

---

# 139. Final Principle

The project should grow by answering increasingly difficult questions:

```text
Can we observe?
    ↓
Can we detect?
    ↓
Can we produce trustworthy evidence?
    ↓
Can multiple machines reason about it?
    ↓
Can they distinguish independent evidence?
    ↓
Can they resist a malicious participant?
    ↓
Can they safely convert evidence into authority?
    ↓
Can the target independently verify that authority?
    ↓
Can the security system survive failure of its own components?
    ↓
Can all of this operate with acceptable cost?
    ↓
Can the result be reproduced scientifically?
    ↓
Can it be hardened enough for production?
```

That sequence—not the number of features—is the project's actual roadmap.
