# PROJECT-CODENAME
## Implementation, Validation, Research Program, Maturity Gates, and Enhancement Roadmap

**Document ID:** DOC-03  
**Status:** Reconciled Execution Source of Truth — Version 2  
**Technical Codename:** `PROJECT-CODENAME`  
**Date:** 2026-08-26  

**Depends on:** DOC-00, DOC-01 v2, DOC-02 v2  
**Purpose:** Define how the validated architecture is built, tested, measured, researched, and promoted toward production.

---

# 0. Governing Rule

The project is developed as one evolving system:

```text
V1 foundation
→ V2 distributed evidence
→ selected V3 evidence fabric/correlation
→ selected V4 authority/containment
→ BTech system
→ MTech/research system
→ production-oriented prototype
→ optional V5
```

V6 and V7 remain future branches.

No advanced feature may delay completion of the agreed core.

---

# 1. Execution Doctrine

```text
MEASURE
  ↓
IMPLEMENT MINIMUM
  ↓
TEST
  ↓
ATTACK
  ↓
MEASURE AGAIN
  ↓
HARDEN
  ↓
EXPAND
```

A security claim is not complete because code exists.

Evidence levels:

```text
E1 — code exists
E2 — functional test
E3 — end-to-end system evidence
E4 — repeated controlled experiment
E5 — comparative research evidence
```

---

# 2. Development Stages

## P0 — Foundation

Build:

```text
repository
CI
C/C++/Rust toolchains
Linux VM
provenance headers
cross-language build
basic test harness
```

Exit:

- all three core languages build;
- Linux eBPF sample works;
- reproducible development environment exists.

---

## P1 — Real eBPF Vertical Slice

Start with one real event, preferably process execution.

```text
Linux event
→ C eBPF
→ BPF ring buffer
→ Rust boundary
→ C++ event
```

Exit:

> A controlled workload produces a real kernel observation and the complete event path is visible.

---

## P2 — Local Evidence

Implement:

```text
observation
→ normalized event
→ evidence object
→ provenance
→ cryptographic protection
```

Tests:

```text
valid
tampered
wrong identity
invalid schema
oversized
replayed
stale
```

---

## P3 — Two-Node Exchange

```text
Node A
  ↓
authenticated evidence
  ↓
Node B
```

Node B must validate:

```text
schema
identity
signature
freshness
replay
provenance
```

No automatic high-impact action yet.

---

## P4 — Evidence Graph and Assessment

Implement:

```text
evidence relationships
support
contradiction
duplicate
causal/temporal links
```

Then:

```text
evidence
→ claim
→ compromise hypothesis
```

---

## P5 — External Observation

Introduce at least one observation source outside the target's local security agent.

Examples:

```text
network observer
service observer
peer workload observation
control-plane context
```

The purpose is to test whether external evidence can compensate when target-local evidence degrades.

---

## P6 — Dependence/Diversity Model

Implement a minimal measurable model.

First version can use:

```text
same host
same sensor
same causal root
same administrative domain
same dependency
```

Output may begin as:

```text
dependence score
cluster
effective evidence count
```

The exact formal model in the child evidence-independence document is a candidate implementation, not a validated final algorithm.

---

## P7 — Distributed Assessment Baselines

Implement comparable configurations:

```text
B0 — local-only
B1 — centralized
B2 — simple source-count/quorum
B3 — trust-aware
T1 — dependence/diversity-aware
```

All must process equivalent evidence.

---

## P8 — Authorization

Introduce:

```text
proposal
→ policy
→ scoped capability
→ target validation
```

Actions must be finite and time-bounded.

---

## P9 — Containment

Start with low-impact actions:

```text
increase monitoring
temporary network restriction
managed process/workload restriction
```

Do not begin with host-wide destructive actions.

---

## P10 — Adversarial Component Testing

Compromise one component at a time:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

Measure:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

---

## P11 — Failure and Partition Testing

Inject:

```text
delay
loss
duplication
reordering
partition
restart
crash
resource exhaustion
```

Verify that:

```text
local protection continues
high-impact authority becomes more restrictive
reconnection reconciles safely
```

---

## P12 — Performance

Measure:

```text
event ingestion
evidence construction
signature/verification
IPC
graph operations
assessment
peer propagation
authorization
enforcement
```

Report:

```text
P50
P95
P99
CPU
memory
network
storage
event loss
```

---

## P13 — Research Evaluation

Run repeated controlled experiments against baselines.

Record:

```text
environment
commit
kernel
toolchain
configuration
attack scenario
trial count
raw measurements
analysis
limitations
```

---

## P14 — Production-Oriented Hardening

Add as justified:

```text
seccomp
Landlock
capability minimization
key rotation
identity lifecycle
signed releases
SBOM
fuzzing
sanitizers
resource limits
rollback
operational telemetry
```

---

# 3. BTech Completion Gate

Required:

```text
real eBPF observation
multi-node communication
signed/attributed evidence
provenance
basic evidence graph
external observation
basic dependence/diversity representation
distributed assessment
trust degradation
bounded authorization
target-side validation
at least one real bounded containment action
audit reconstruction
controlled adversarial scenarios
basic performance data
```

Not required:

```text
full TPM deployment
general Byzantine consensus
AI/ML
SmartNIC/DPU
complete kernel compromise defense
large-scale federation
```

---

# 4. MTech Gate

Adds:

```text
richer dependence model
contradiction handling
dynamic trust
malicious peer/collusion experiments
partition studies
advanced authorization
TPM/attestation
stronger process isolation
Kubernetes
cross-platform abstraction
scalability evaluation
```

---

# 5. Paper Gate

A paper requires:

```text
precise RQ
hypothesis
baseline
experimental design
controlled adversary
statistical analysis
reproducible artifacts
threats to validity
limitations
```

The paper must not claim novelty merely because the implementation combines existing technologies.

---

# 6. Production-Oriented Gate

Required:

```text
security review
least privilege
process isolation
resource budgets
key lifecycle
identity lifecycle
upgrade/rollback
signed artifacts
SBOM
dependency controls
long-duration testing
operational monitoring
runbooks
compatibility matrix
```

---

# 7. Testbed Progression

Recommended:

```text
Stage 1
one Linux VM

Stage 2
two Linux VMs

Stage 3
three Linux nodes

Stage 4
three nodes + containers

Stage 5
Kubernetes

Stage 6
additional x86/ARM64 hardware
```

A Raspberry Pi 5 ARM64 is a useful heterogeneous node for feasibility and resource-constrained experiments.

Every experiment records:

```text
OS distribution
kernel version
architecture
CPU
memory
compiler versions
Rust version
Clang/LLVM
libbpf/toolchain versions
container runtime
Kubernetes version if relevant
project commit
BPF object version
```

---

# 8. Attack Testbed Safety

All offensive experiments use:

```text
owned machines
isolated networks
synthetic workloads
synthetic credentials
disposable VMs/containers
```

Never:

```text
real credentials
public targets
uncontrolled malware
unapproved exploitation
```

---

# 9. Core Experiment Families

```text
EXP-01 Functional
EXP-02 eBPF/Kernel
EXP-03 Local Runtime Security
EXP-04 Distributed Communication
EXP-05 Evidence Integrity
EXP-06 Distributed Assessment
EXP-07 Fault/Partition
EXP-08 Performance
EXP-09 Adversarial/Compromise
EXP-10 Reproducibility
```

---

# 10. Critical Distributed Experiments

## D1 — Honest system

Measure:

```text
baseline overhead
```

## D2 — Workload compromise

Measure:

```text
local detection
external corroboration
containment
```

## D3 — Local telemetry degradation

Measure:

```text
local-only degradation
distributed compensation
```

## D4 — False accusation

Attack:

```text
peer fabricates target accusation
```

Measure:

```text
malicious influence
unsafe authorization
```

## D5 — Malicious peer

Attack:

```text
false evidence
selective evidence
replay
contradiction
```

## D6 — Collusion

Attack:

```text
multiple legitimate identities
same attacker
coordinated fabricated evidence
```

## D7 — Correlated honest failure

Attack-free:

```text
shared sensor/software failure
```

This determines whether diversity is useful against common-cause failure as well as malicious behavior.

## D8 — Partition

Measure:

```text
local protection
distributed authority restriction
reconciliation
```

## D9 — Delayed evidence

Measure:

```text
freshness handling
stale-evidence influence
```

## D10 — Evidence flooding

Measure:

```text
resource exhaustion
backpressure
rate limiting
```

## D11 — Analytical compromise

Security requirement:
Zone 2 C++ analytical core must not directly possess or acquire privileged authority.

Experiment:
Inject memory corruption or arbitrary logic in C++ to attempt unauthorized privileged execution or unauthenticated capability issuance.

Pass condition:
Attempt fails; Zone 3 Enforcer and Zone 1 Gateway reject unsealed/unauthorized action proposals.

## D12 — Enforcement compromise

Security requirement:
Zone 3 Enforcer must execute only cryptographically valid capabilities strictly conforming to its local action allowlist.

Experiment:
Send malformed, out-of-scope, or forged capability tokens to the enforcer.

Pass condition:
Attempt fails; out-of-scope actions and unverified capabilities are rejected.

---

# 11. Main Baselines

## B0 — Local-only

```text
eBPF
→ local analysis
→ local response
```

## B1 — Centralized

```text
nodes
→ central analyzer
→ decision
```

## B2 — Naïve distributed count/quorum

```text
source count
→ threshold (e.g. 2/3 or 3/5 quorum)
```

## B3 — Trust-aware Quorum

```text
source trust
→ weighted assessment
```

## T1 — Dependence/diversity-aware Target System

```text
source trust
+
provenance
+
dependence/diversity analysis (N_eff)
+
heterogeneous corroboration
+
target-side authorization validation
```

The comparison is the experiment. T1 is not assumed to win without empirical validation.

---

# 12. Adversarial Attack & Failure Scenarios (ATK-01 to ATK-16)

The test harness evaluates B0–B3 and T1 across 16 explicit scenarios:

- **ATK-01 (Honest Baseline):** Benign high-throughput workload (stress-ng, web benchmarks); establish false-positive rates and overhead baseline.
- **ATK-02 (Local Workload Compromise):** Unauthorized shell spawn / privilege escalation within a managed container; target emits local telemetry.
- **ATK-03 (Local Telemetry Suppression):** Attacker kills local collector / severs BPF ring buffer; target goes silent while attacking adjacent services.
- **ATK-04 (False Accusation by Single Peer):** Compromised node generates structurally valid, signed false claims accusing an uncompromised node.
- **ATK-05 (Coordinated Sybil Accusation):** Multiple compromised nodes share the same false root claim and simultaneously accuse a target to game quorum count.
- **ATK-06 (Correlated Honest Sensor Failure):** Multiple nodes suffer identical false alarms due to an uncoordinated software bug / configuration error.
- **ATK-07 (Network Partition - Bipartite Split):** Cluster is split 50/50; verify local defense continues while global high-impact authority is safely suspended.
- **ATK-08 (Evidence Delay & Asymmetric Latency):** Synthetic latency (500ms–5000ms) injected on selected mesh links; verify timeout and freshness handling.
- **ATK-09 (Evidence Replay Attack):** Historical valid signed evidence replayed after target remediation; verify rejection via nonce / epoch caches.
- **ATK-10 (Evidence Flooding / DoS):** High-frequency evidence storm injected to exhaust ring buffers and queue depth; verify rate limiting.
- **ATK-11 (Split-Brain Hypothesis):** Two observer partitions reach conflicting assessments for the same target node; verify conflicted state handling.
- **ATK-12 (Zone 2 C++ Compromise):** Injected memory corruption in C++ analytical engine generates forged action proposals; verify Zone 3 capability rejection.
- **ATK-13 (Zone 3 Enforcer Target Validation):** Capability sent to enforcer with mismatched target ID or out-of-scope action; verify enforcer rejects execution.
- **ATK-14 (Node Key Compromise):** Extracted node private key used to sign external claims; verify trust degradation on key compromise detection.
- **ATK-15 (BPF Map / State Tampering):** Direct unauthorized attempt to write to pinned BPF maps; verify kernel permission rejection and audit alert.
- **ATK-16 (Cascading Workload Containment):** Verify bounded containment of container C1 does not disrupt co-located unmanaged container C2.

---

# 13. Main Security Metrics

```text
TPR
FPR
FNR
precision
recall
F1
unsafe-action rate
false-containment rate
malicious-influence rate
replay acceptance
forged-evidence acceptance
```

---

# 14. Main Performance Metrics

```text
event ingestion latency
evidence generation latency
signature latency
verification latency
IPC latency
assessment latency
peer propagation latency
authorization latency
enforcement latency

P50
P95
P99

CPU
memory
network
storage
event loss
```

---

# 15. Research Metrics

## Unsafe Authority Rate

```text
high-impact actions executed without sufficient authority
/
high-impact action attempts
```

Target should approach zero under the defined model.

## Malicious Influence

Measure how much decisions change because of compromised sources.

## Effective Evidence Diversity

`N_eff` may be used if the formal independence model proves useful.

It remains a research variable.

---

# 16. Research Questions

Highest priority:

```text
RQ-01
When does local runtime evidence become insufficient?

RQ-02
What evidence semantics preserve useful provenance?

RQ-03
Can source dependence/diversity be measured usefully?

RQ-04
When does heterogeneous distributed evidence beat local/centralized alternatives?

RQ-05
How resistant is the system to malicious/colluding participants?

RQ-06
Does separating assessment from authorization reduce unsafe actions?

RQ-07
Does target-side validation reduce blast radius?

RQ-08
How should local and distributed authority behave under partition?

RQ-09
Does evidence diversity outperform raw source count?

RQ-10
What is the security/latency/resource trade-off?

RQ-11
How should identity and key compromise change evidence influence?

RQ-12
What cryptographic protection is minimally sufficient?

RQ-13
How should confidence translate into graduated enforcement?

RQ-14
Can security-plane components remain useful when partially compromised?

RQ-15
What parts of the model are platform-neutral?
```

---

# 17. Central Research Hypotheses

```text
H1:
Heterogeneous external evidence improves assessment when
target-local evidence is degraded.

H2:
Raw source counting creates false confidence under correlated evidence.

H3:
Dependence/diversity-aware assessment can reduce unsafe actions
relative to simpler distributed methods.

H4:
Separating assessment from authorization reduces the blast radius
of a compromised decision engine.

H5:
Bounded reversible containment reduces damage from false positives.

H6:
Local security can remain useful during network partition if
high-impact distributed authority is restricted.

H7:
Compartmentalized security components reduce compromise propagation.

H8:
Evidence diversity can be more useful than raw source count.
```

---

# 18. Formal Independence Model Status

The downstream evidence-independence model provides:

```text
pairwise dependence coefficient
clustering
N_eff
dependence-aware fusion
action-class thresholds
```

However, all project-specific numeric values remain:

```text
calibration variables
design choices
research hypotheses
```

The model explicitly identifies:

```text
Sybil-consistent collusion
```

as a limitation.

Therefore it must be experimentally calibrated and may be revised or rejected.

---

# 19. Advancement Criteria for the Formal Model

Do not promote the current formal model to "core algorithm" until:

```text
unit tests exist
synthetic cases are correct
known dependence cases are classified correctly
known independent cases are classified correctly
collusion limitations are measured
comparison against B2/B3 is reproducible
computational cost is characterized
threshold calibration is documented
```

---

# 20. Enhancement Gates

Every enhancement asks:

```text
What problem?
Why existing system insufficient?
What security benefit?
What research value?
What attack surface?
What resource cost?
What test proves it?
Can it be isolated?
Can it be rolled back?
```

No "cool technology" additions.

---

# 21. V3 Promotion

Promote remaining V3 only if:

```text
core evidence model stable
performance baseline known
a concrete research/use case exists
```

Potential:

```text
large-scale federation
advanced evidence queries
privacy-preserving evidence
advanced graph federation
```

---

# 22. V4 Promotion

Promote remaining V4 only if:

```text
basic capability model works
authorization security is validated
```

Potential:

```text
delegation
revocation
threshold/aggregate signatures
multi-domain authority
```

---

# 23. V5 Promotion

Promote V5 if experiments establish that the security plane itself is a dominant threat.

Potential:

```text
agent integrity
BPF artifact attestation
TPM
remote attestation
security-plane recovery
hardware-backed identity
```

---

# 24. AI Promotion

AI enters only if a measured baseline problem exists.

Potential:

```text
evidence ranking
anomaly ranking
attack-path ranking
investigation support
```

AI output remains advisory/analytical.

AI cannot bypass deterministic authorization.

---

# 25. V6/V7

V6:

```text
distributed scheduling / sched_ext
```

V7:

```text
XDP/SmartNIC/DPU programmable dataplane
```

Neither belongs in the core implementation.

---

# 26. Stop Conditions

Pause/revise architecture if:

```text
distributed architecture has no measurable benefit
```

or:

```text
dependence model cannot be made falsifiable
```

or:

```text
latency/overhead is unacceptable
```

or:

```text
containment cannot be safely bounded
```

or:

```text
existing tools already solve the defined problem equally well
```

or:

```text
the evidence model cannot distinguish meaningful external observation
from correlated duplication
```

A negative result is valid research.

---

# 27. Repository Structure

Starting point:

```text
PROJECT-CODENAME/
├── docs/
├── ebpf/
├── cpp/
├── rust/
├── api/
├── dashboard/
├── policies/
├── configs/
├── tests/
├── experiments/
├── benchmarks/
├── attacks/
├── scripts/
└── research/
```

Language-specific components follow DOC-02 authority boundaries.

---

# 28. Research Artifact Structure

Recommended:

```text
research/
├── prior-art/
├── hypotheses/
├── experiment-protocols/
├── datasets/
├── raw-results/
├── analysis/
├── figures/
└── papers/
```

The project should preserve a link from every published figure/table back to reproducible raw measurements.

---

# 29. Demonstration Gate

A strong BTech demonstration should show:

```text
normal workload
→ controlled compromise
→ real eBPF observation
→ evidence creation
→ cryptographic validation
→ external/peer corroboration
→ distributed assessment
→ bounded authorization
→ target validation
→ containment
→ verified result
→ audit reconstruction
```

Every important claim must have an observable artifact.

---

# 30. Production Promotion

Do not call the system production-ready until:

```text
security review
performance
fault recovery
identity lifecycle
key rotation
upgrade/rollback
dependency security
supply-chain provenance
operational monitoring
compatibility testing
```

are all addressed.

---

# 31. Final Execution Principle

The system should grow in this order:

```text
real event
→ real evidence
→ real identity
→ real peer exchange
→ real assessment
→ real authorization
→ real bounded action
→ real failure
→ real recovery
→ quantitative comparison
```

That sequence is more important than feature count.
