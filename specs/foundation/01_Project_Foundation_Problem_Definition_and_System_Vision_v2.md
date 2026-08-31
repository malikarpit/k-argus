# PROJECT-CODENAME
## Project Foundation, Problem Definition, Scope, System Vision, and Research Direction

**Document ID:** DOC-01  
**Document Status:** **SOURCE OF TRUTH — VERSION 2**  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Public Name:** **Undecided**  
**Project Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark Placeholder:** `PROJECT_MARK_PLACEHOLDER`  
**Version:** 2.0.0  
**Date:** 2026-08-26  

**Depends on:** `00_Project_Ownership_Provenance_and_Authorship.md`  
**Technical companion:** `02_System_Architecture_Trust_Model_and_Technical_Design.md`  
**Execution companion:** `03_Implementation_Roadmap_Validation_Research_and_Enhancements.md`  

**Validation inputs incorporated into this revision:**

- VAL-01 — Problem Validation
- VAL-02 — Threat and Trust-Boundary Validation
- VAL-03 — Evidence Validation
- VAL-04 — Distributed-System Validation
- VAL-05 — Cryptographic and Identity Validation
- VAL-06 — Enforcement and Containment Validation
- `05_Evidence_Independence_Formal_Model.md` as a downstream technical specification candidate
- prior PROJECT-CODENAME / K-MeshShield reference material
- current eBPF/runtime-security and remote-attestation literature reviewed during validation

**Precedence rule:** This document establishes the strategic identity, problem definition, scope, core principles, maturity boundaries, and research direction of PROJECT-CODENAME. Downstream documents may refine implementation details only where those details remain consistent with this document. A material change to the problem, core security model, mandatory trust boundaries, core language allocation, or active V2+V3+V4 scope requires an explicit revision to DOC-01.

---

# 0. What This Document Is

This is the **strategic source of truth** for PROJECT-CODENAME.

It answers:

```text
WHAT ARE WE BUILDING?
WHY DOES IT EXIST?
WHAT EXACT PROBLEM ARE WE SOLVING?
WHAT IS ALREADY SOLVED?
WHAT IS ACTUALLY INTERESTING ABOUT OUR PROBLEM?
WHAT ARE WE NOT TRYING TO SOLVE?
WHAT DOES COMPROMISE MEAN?
WHY MUST THE SYSTEM BE DISTRIBUTED?
WHY DO WE NEED CRYPTOGRAPHY?
WHY ARE C, C++, AND RUST SPLIT?
WHAT CAN THE SYSTEM SAFELY DO?
WHAT MUST IT NEVER DO?
WHAT IS BTECH SCOPE?
WHAT IS MTECH SCOPE?
WHAT IS RESEARCH SCOPE?
WHAT IS PRODUCTION SCOPE?
WHICH STATEMENTS ARE HYPOTHESES RATHER THAN FACTS?
```

This document does **not** specify every API, struct, wire format, implementation library, or benchmark parameter. Those belong downstream.

The central rule is:

> **DOC-01 defines what the project is allowed to become.**

---

# 1. Project Identity

## 1.1 Temporary name

The project deliberately does **not** yet have a final public name.

```text
Technical Codename = PROJECT-CODENAME
Final Name         = UNDECIDED
```

The codename is a development identifier and does not constitute a trademark claim.

---

## 1.2 What the project is

PROJECT-CODENAME is a:

> **Linux-first, platform-extensible distributed runtime-security system for compromise assessment under partially trustworthy security evidence.**

It combines:

```text
kernel-level runtime observation
+
provenance-preserving evidence
+
cryptographic identity/integrity
+
heterogeneous distributed observation
+
evidence dependence/diversity analysis
+
distributed compromise assessment
+
separation of assessment from authority
+
bounded, independently validated containment
```

The project is simultaneously:

```text
A systems-security project
A distributed-systems project
A kernel/eBPF project
A cryptographic provenance project
A security-engineering project
An experimental research platform
A production-oriented architecture
```

It is **not** merely:

```text
an eBPF monitoring tool
an IDS clone
a blockchain
an ordinary consensus protocol
an AI security system
an attestation-only system
```

---

# 2. One-Sentence Definition

The current working definition is:

> **PROJECT-CODENAME collects high-fidelity runtime observations, preserves their provenance and cryptographic attribution, combines local and heterogeneous external evidence, assesses the security state of distributed systems while accounting for evidence dependence and source trust, and converts sufficiently supported assessments into narrowly scoped, time-bounded containment authorizations that are independently validated before execution.**

This is deliberately more precise than the earlier idea of:

> "collect eBPF data from multiple machines and decide whether a machine is compromised."

The latter is too broad and implies that multiple machines can simply "vote on truth."

---

# 3. The Core Problem

## 3.1 The problem in plain language

Modern infrastructure is increasingly distributed:

```text
services
containers
virtual machines
hosts
clusters
cloud systems
edge nodes
```

Runtime-security systems can already observe and respond to activity inside these environments. eBPF-based systems have established substantial kernel-level observability and enforcement capabilities.

The harder problem begins when the system asks:

> **What should we believe when the machine producing security evidence, the security agent producing the evidence, the peer making a security claim, or the communication path carrying the claim may itself be unreliable or compromised?**

That is the problem this project investigates.

---

# 4. The Problem Is Not "eBPF Detection"

This distinction is mandatory.

Existing technologies already cover significant parts of:

```text
process observation
syscall/runtime observation
file activity
network activity
privilege changes
container runtime monitoring
kernel-level policy enforcement
```

Tetragon, Falco, Tracee, KubeArmor, Cilium and related systems establish that eBPF-backed runtime observation and enforcement are already practical engineering capabilities.

Therefore:

> **"We use eBPF to detect attacks" is not the project's research contribution.**

Similarly:

```text
C++
Rust
eBPF
TLS
Ed25519
Kubernetes
graphs
```

are technologies supporting the architecture, not novelty claims by themselves.

---

# 5. The More Precise Problem

The project studies:

> **Distributed security assessment when observations, evidence producers, security agents, communication channels, and decision participants may be only partially trustworthy.**

In simpler language:

> A compromised computer may not honestly report its own condition. A compromised security agent may manipulate the evidence it produces. Several computers may repeat the same incorrect information without providing independent corroboration. Therefore, a distributed security system should distinguish authentic reports from independently supported evidence, and should distinguish security assessment from authority to take damaging action.

This is the core problem.

---

# 6. Why This Problem Is Real

The project does not claim that local runtime-security systems are ineffective.

The validated claim is narrower:

```text
Local runtime security can work very well
for ordinary workload compromise.

However:

The trustworthiness of local security evidence
can degrade as an attack gains privilege or
interferes with the observation/decision path.
```

Recent incident data shows that compromises remain strongly associated with credentials, vulnerabilities, system intrusion, and increasingly interconnected third parties:

- **Verizon's 2025 DBIR** analyzed more than 22,000 incidents and 12,195 confirmed breaches, reporting credential abuse in 22% of breaches and vulnerability exploitation in 20% (with exploitation increasing 34% from the previous report and third-party involvement doubling to 30%). Ransomware was present in 44% of breaches.
- **Mandiant's M-Trends 2025**, based on over 450,000 hours of incident-response investigations, reported exploits as the most common initial infection vector at 33% and stolen credentials as the second-most-common at 16%.

These statistics do not prove that this project solves all those problems; they establish the reality of multi-stage attacks unfolding across distributed systems that begin with single entry points and spread laterally.

Potential degradation includes:

```text
event suppression
event delay
event loss
configuration manipulation
collector compromise
security-agent compromise
BPF state manipulation
BPF program manipulation
credential/key compromise
host compromise
network partition
malicious peer behavior
correlated sensor failure
```

Recent research into monitor-state and eBPF-security failure modes supports studying this class of problem, but all concrete exploitability claims remain dependent on the attacker privilege model, kernel version, configuration, and deployment.

Therefore the project does **not** claim that every eBPF monitoring system is trivially compromised.

---

# 7. The Central Trust Problem

The project separates five questions:

```text
1. DID A SYSTEM OBSERVE SOMETHING?
2. DID THE SYSTEM PRESERVE THE OBSERVATION CORRECTLY?
3. WHO PRODUCED THE RESULT?
4. HOW MUCH SHOULD WE TRUST THE RESULT?
5. WHAT AUTHORITY, IF ANY, SHOULD FOLLOW FROM IT?
```

These questions are deliberately separate.

For example:

```text
valid signature
      ≠
truth

truth
      ≠
authorization

authorization
      ≠
execution
```

This separation is one of the project's most important principles.

---

# 8. What "Compromised" Means

"Compromised" is not a Boolean for this project.

The system uses **compromise scope** and **trust degradation**.

## C0 — No Established Compromise

```text
No compromise satisfying project detection criteria
has currently been established.
```

This does **not** mean the machine is mathematically proven secure.

It means:

```text
No established compromise hypothesis.
```

## C1 — Workload / Process Compromise

Examples:

```text
malicious process
unexpected shell
unauthorized code execution
credential misuse
unexpected child process
suspicious network behavior
```

This is a major runtime-telemetry target, but not the novel part of the project.

## C2 — Container / Isolation-Boundary Compromise

Examples:

```text
escape attempt
unexpected namespace interaction
abnormal capability use
unexpected host interaction
privileged workload behavior
```

## C3 — Security-Agent / Evidence-Pipeline Compromise

Examples:

```text
collector manipulated
evidence suppressed
event stream disrupted
metadata altered
false evidence generated
monitor state manipulated
```

This is a **primary research scenario**.

## C4 — Host / High-Privilege Compromise

Examples:

```text
privilege escalation
host administration compromise
security-agent interference
local policy manipulation
telemetry-path interference
```

At this level, local self-observation becomes less trustworthy and independent external observations become more valuable.

## C5 — Kernel Trust-Boundary Compromise

If the kernel itself is compromised:

```text
local kernel telemetry
local BPF state
local enforcement
```

may no longer be trustworthy.

The base project does **not** claim complete detection or containment of arbitrary kernel compromise.

Instead:

```text
local trust decreases
+
external evidence becomes more important
+
future attestation mechanisms may provide additional trust anchors
```

## C6 — Hardware/Firmware/Hypervisor Compromise

Outside the base implementation.

Future mechanisms may include:

```text
TPM
measured boot
remote attestation
TEE/confidential computing
hardware-backed identity
```

These are future trust extensions, not minimum project capabilities.

---

# 9. Second Axis: Attacker Capability

Compromise scope alone is insufficient.

The threat model also describes attacker capabilities:

```text
observe
read
modify
inject
suppress
delay
reorder
replay
impersonate
steal keys
escalate
persist
collude
```

The system must reason about:

> **What can the attacker actually influence?**

not merely:

> **Which label did we assign to the machine?**

---

# 10. The Evidence Problem

The project distinguishes:

```text
RAW SIGNAL
    ↓
OBSERVATION
    ↓
NORMALIZED EVENT
    ↓
EVIDENCE
    ↓
CLAIM
    ↓
ASSESSMENT
    ↓
AUTHORIZATION
    ↓
ENFORCEMENT
```

These are different objects and semantic levels.

---

# 11. Raw Signal

Examples:

```text
eBPF hook fired
packet observed
process execution observed
authentication event
TPM measurement
Kubernetes API state
service protocol event
```

A raw signal has not yet been interpreted as malicious or benign.

---

# 12. Observation

An observation says:

> "This source reports that this event occurred."

Example:

```text
source = eBPF sensor S1
event  = process execution
subject = PID 4812
object = /tmp/x
time = T
```

It is source-relative.

It does **not** automatically mean:

```text
/tmp/x was malicious.
```

---

# 13. Normalized Event

Different sources may describe equivalent activity differently.

Examples:

```text
eBPF:
execve("/tmp/x")

audit:
SYSCALL execve

application:
child_process_started
```

They may be normalized into:

```text
PROCESS_EXECUTION
```

The original observation provenance must remain recoverable.

---

# 14. Evidence

For PROJECT-CODENAME:

> **Evidence is a provenance-preserving, cryptographically attributable representation of observations relevant to one or more security propositions.**

An evidence object should be able to answer:

```text
Who/what produced it?
Who/what was observed?
What was observed?
When?
Through which sensor path?
Under which workload/host context?
Which transformations occurred?
What protects the object cryptographically?
What freshness information exists?
What dependencies may affect its reliability?
```

This is conceptually compatible with the evidence/attestation separation in RFC 9334 (RATS Architecture), while applying it to runtime-security observations beyond hardware attestation.

---

# 15. Claim

A claim is an interpreted proposition about a target.

Example:

```text
CLAIM:
Node X may be compromised.
```

It should reference:

```text
supporting evidence
conflicting evidence
scope
confidence context
time
policy
```

A claim can change as new evidence arrives.

---

# 16. Assessment

Assessment asks:

> **Given all available evidence and its trust/dependence context, what is the current security hypothesis?**

Possible states:

```text
NORMAL
SUSPICIOUS
ASSESSMENT_PENDING
INSUFFICIENT_EVIDENCE
CONFLICTED
ACCEPTED_COMPROMISE
REJECTED_HYPOTHESIS
EXPIRED
```

Assessment may remain uncertain.

That is acceptable.

---

# 17. Authorization

Authorization asks:

> **Even if the target is likely compromised, what action is this system actually allowed to take?**

Example:

```text
Assessment:
Node X likely compromised.

Authorization:
Temporarily isolate managed workload X
for 300 seconds.
```

Assessment does not automatically create unlimited authority.

---

# 18. Enforcement

Enforcement means applying a bounded system action.

The base architecture must use:

```text
finite action types
registered targets
defined scopes
expiry
authorization checks
rollback where possible
```

It must avoid:

```text
arbitrary shell execution
arbitrary command strings
unrestricted root remediation
```

---

# 19. Why the System Is Distributed

Multiple computers add value only when they provide **meaningfully different observation or failure domains**.

The project does not fundamentally ask:

> "How can many machines vote on whether another machine is compromised?"

It asks:

> **How can a system combine observations from partially trustworthy and potentially correlated sources to assess compromise more safely than local-only or naïve source-counting approaches?**

---

# 20. Why Distribution Can Help

Consider target X.

Self-observation:

```text
X:
"No suspicious activity."
```

Meanwhile:

```text
Network observer:
Suspicious outbound behavior.

Service:
Protocol deviation.

Orchestrator:
Workload state anomaly.
```

The distributed system can compare:

```text
self-observed evidence
vs
external observations
```

without assuming every source is truthful.

---

# 21. Evidence Families

## 21.1 Self-observed evidence

```text
target observes itself
```

Examples:

```text
eBPF runtime telemetry
local audit/runtime evidence
local agent health
```

Strength:

```text
high detail
low latency
```

Weakness:

```text
depends partly on target trustworthiness
```

## 21.2 Externally observed evidence

```text
observer Y observes target X
```

Examples:

```text
network observation
service observation
peer observation
gateway observation
```

Strength:

```text
less dependent on X's local security stack
```

Weakness:

```text
partial view
possible shared dependencies
```

## 21.3 Control-plane evidence

Examples:

```text
Kubernetes state
identity-provider state
orchestration events
deployment state
policy state
```

These are not automatically independent.

## 21.4 Attested evidence

Examples:

```text
TPM evidence
measured boot
TEE claims
remote attestation
```

These can provide stronger evidence about specified platform properties, but do not automatically prove current runtime safety.

---

# 22. Meta-Evidence

The system also needs evidence **about the evidence pipeline**.

Examples:

```text
collector heartbeat
event sequence gaps
sensor restart
telemetry loss
unexpected BPF state
configuration changes
signature failures
peer communication failures
```

This matters because:

> **The absence of telemetry can itself be security-relevant.**

A missing event stream could mean:

```text
normal inactivity
crash
overload
network partition
sensor failure
intentional suppression
agent compromise
```

Therefore the system must not treat "no event received" as equivalent to "nothing happened."

---

# 23. Evidence Freshness

Evidence must distinguish:

```text
observation time
collection time
evidence creation time
receipt time
expiry time
```

A valid signature does not make old evidence current.

Freshness is a separate property.

RFC 9334 explicitly treats freshness as an architectural design issue and discusses timestamp, nonce, and epoch-based mechanisms.

The exact mechanism remains an implementation/research decision.

---

# 24. Evidence Provenance

The project should preserve a chain such as:

```text
RAW OBSERVATION
      ↓
NORMALIZATION
      ↓
EVIDENCE
      ↓
CORRELATION
      ↓
CLAIM
```

Transformations should remain referenceable.

A future implementation may record:

```text
input_hash
output_hash
component_id
component_version
transformation_type
timestamp
```

The exact implementation is downstream.

---

# 25. Cryptography: What It Does and Does Not Prove

Cryptography may establish:

```text
identity binding
integrity
authenticity
freshness context
replay resistance
accountability
```

depending on the mechanism and trust assumptions.

It does **not automatically establish**:

```text
semantic truth
sensor correctness
source honesty
independence
kernel integrity
absence of compromise
```

This distinction is non-negotiable.

---

# 26. Identity Is Layered

The system distinguishes:

```text
node identity
workload identity
component identity
key identity
authorization identity
```

Therefore:

```text
node identity ≠ key identity
key compromise ≠ node compromise
node compromise ≠ identity compromise
```

The identity infrastructure remains modular.

SPIFFE/SPIRE is an important production reference for workload identity and short-lived credentials, but it is not a mandatory BTech dependency.

---

# 27. Evidence Dependence and Diversity

The project must not equate:

```text
N reports
```

with:

```text
N independent observations
```

Potential dependence factors include:

```text
same causal root
same sensor
same host
same administrative domain
same infrastructure dependency
same collection path
same control-plane dependency
```

The useful research question is:

> **How much independent or diverse evidence actually supports a hypothesis under the current threat model?**

---

# 28. Independence Is Not a Binary Fact

We deliberately avoid claiming:

```text
independent = proven
```

Instead we use:

```text
dependence
diversity
shared failure domains
```

as measurable or estimable properties.

The supplied formal model proposes a pairwise dependence coefficient, clustering, and an effective independent evidence count `N_eff`. It explicitly labels factor weights and thresholds as project design choices and research hypotheses, and identifies Sybil-consistent collusion as a known limitation.

Therefore DOC-01 treats that model as:

```text
RESEARCH HYPOTHESIS / DOWNSTREAM MODEL
```

not:

```text
CORE ARCHITECTURAL FACT
```

---

# 29. The Formal Independence Model Is Not Yet Final

The candidate downstream model includes:

```text
pairwise dependence coefficient
↓
dependency clustering
↓
N_eff
↓
dependent-source fusion
↓
independent-cluster fusion
```

It also proposes initial factors such as:

```text
same causal root
same sensor
same host
same administrative domain
temporal proximity
```

These are not validated universal constants.

The model itself correctly identifies its weights, thresholds, fusion architecture, and action thresholds as provisional and subject to empirical calibration.

---

# 30. Important Limitation: Sybil / Colluding Identities

Suppose an attacker controls:

```text
Node A
Node B
Node C
```

with legitimately distinct enrolled identities.

They may fabricate apparently independent evidence.

Therefore:

```text
distinct identities
≠
independent trust domains
```

The base system does not claim to solve arbitrary Sybil compromise.

Potential future defenses include:

```text
historical behavior
attestation
administrative-domain analysis
hardware-backed identity
external trust anchors
```

---

# 31. Distributed Assessment Is Not Classical Consensus

### Consensus asks:

```text
What value should correct participants agree on?
```

### PROJECT-CODENAME asks:

```text
What security assessment is justified by
partially trustworthy and potentially correlated evidence?
```

The system can preserve:

```text
uncertainty
conflict
insufficient evidence
different local views
```

rather than forcing every observation into:

```text
YES / NO
```

Consensus may still be used later for **high-impact authorization**, but it is not the semantic foundation of evidence.

---

# 32. Assessment Plane vs Authority Plane

## Evidence / Assessment Plane

```text
observation
→ evidence
→ corroboration
→ dependence/diversity
→ assessment
```

Question:

> What do we believe?

## Authority Plane

```text
assessment
→ policy
→ authorization
→ bounded action
```

Question:

> What are we allowed to do?

This separation is one of the core architectural insights of the project.

---

# 33. Five Authority Levels

The project uses:

```text
OBSERVE
    ↓
ASSESS
    ↓
PROPOSE
    ↓
AUTHORIZE
    ↓
EXECUTE
```

A component may have multiple levels only when explicitly justified.

Preferred division:

```text
C/eBPF
  → observe

Rust security boundary
  → validate/protect

C++ analytical core
  → assess/propose

Rust authorization boundary
  → authorize

minimal enforcement component
  → execute
```

---

# 34. Core Language Division

## C

Used primarily for:

```text
eBPF kernel programs
low-level kernel-facing event collection
small BPF-side logic
```

## C++

Used primarily for:

```text
event normalization
evidence graph
correlation
dependence/diversity analysis
distributed assessment
state management
high-throughput analytical processing
experimental research algorithms
```

C++ is deliberately used in the analytical domain because the project is also a deep systems-programming and performance-engineering exercise.

## Rust

Used primarily for:

```text
privileged observation boundary
network-facing parsing/security gateway
identity
cryptographic operations
canonicalization
replay/freshness validation
security-sensitive IPC
authorization
minimal enforcement boundary
```

The reason is not that Rust is magically secure.

The reason is:

> **Security-sensitive boundaries benefit from stronger memory-safety and type-system guarantees, while process isolation and least privilege provide the actual security boundaries.**

A C++→Rust FFI call inside one process is not automatically a security boundary.

A separately isolated process with OS-enforced privileges and typed IPC is.

---

# 35. Why Distribution Is Used

Distribution has three legitimate purposes:

## Purpose 1 — Heterogeneous observation

```text
one target
+
external observers
```

## Purpose 2 — Resilient security decisions

```text
one compromised participant
≠
automatic global authority
```

## Purpose 3 — Cross-machine attack context

Examples:

```text
lateral movement
distributed workload anomalies
cross-host network relationships
identity misuse across services
```

Distribution is **not** included merely because distributed systems are interesting.

---

# 36. What Distribution Must Not Become

The system must not become:

```text
every node sends every raw event to every other node
```

Preferred:

```text
raw telemetry
    → mostly local

derived security evidence
    → selectively shared

high-value claims
    → correlated

authorization
    → targeted
```

---

# 37. Relationship to Existing Runtime-Security Tools

PROJECT-CODENAME should integrate with mature systems where useful rather than recreate them.

Potential relationships:

```text
eBPF runtime tools
       ↓
PROJECT-CODENAME
       ↓
distributed evidence / assessment / authority
```

Potential reference systems include:

```text
Tetragon
Falco
Tracee
KubeArmor
Cilium
Linux Audit
osquery
OpenTelemetry pipelines
```

The novelty review must determine exact overlaps and remaining gaps.

The project must never claim:

> "Existing tools only do local detection."

The actual research question concerns the **trust and distributed-assessment layer around runtime evidence**.

---

# 38. Research Gap We Are Actually Investigating

The project does not claim that any individual component below is new:

```text
eBPF telemetry
runtime detection
graphs
cryptography
trust scores
distributed systems
quorum
containment
```

The research question is the combination and measurable behavior of:

```text
runtime evidence
+
heterogeneous observation
+
provenance
+
evidence dependence/diversity
+
partially compromised evidence producers
+
separation of assessment from authority
+
bounded containment
```

The project is novel only to the extent that literature review and experiments establish a meaningful gap and measurable advantage.

---

# 39. Research Hypotheses

## H1 — Heterogeneous evidence

> Heterogeneous external evidence can improve compromise assessment when local security evidence is degraded or unreliable.

## H2 — Dependence-aware evidence

> Treating correlated reports as separate independent evidence causes greater false confidence than dependence-aware assessment.

## H3 — Distributed assessment

> Under selected partial-compromise scenarios, distributed heterogeneous evidence provides better security decisions than local-only or centralized baselines.

## H4 — Assessment/authority separation

> Separating evidence assessment from action authorization reduces unauthorized high-impact actions when analytical components or evidence producers are compromised.

## H5 — Bounded containment

> Reversible, time-bounded containment can reduce damage from incorrect security decisions while retaining useful defensive value.

## H6 — Partition resilience

> Local bounded security actions can preserve useful protection during distributed communication failure while restricting high-impact global authority.

## H7 — Security-plane compartmentalization

> Separating privileged observation, analytical processing, cryptographic authority, and enforcement reduces the blast radius of compromise compared with a monolithic privileged agent.

## H8 — Evidence diversity

> Source diversity and shared-dependency information can be more useful for safe distributed security decisions than raw source count.

---

# 40. Research Questions

## RQ-01 — Problem

> Under what compromise conditions does local runtime-security evidence become insufficient or unreliable for safe automated decision-making?

## RQ-02 — Evidence

> What information must an evidence object preserve to retain provenance, integrity, freshness, and useful semantic context?

## RQ-03 — Dependence

> How can a distributed system identify or estimate dependence among security observations without assuming source metadata is always truthful?

## RQ-04 — Distributed assessment

> When does heterogeneous distributed evidence materially improve compromise assessment over local or centralized alternatives?

## RQ-05 — Malicious participants

> How resilient is distributed assessment to compromised or colluding evidence producers?

## RQ-06 — Evidence vs authority

> Does explicit separation between security assessment and authorization reduce unsafe distributed containment?

## RQ-07 — Target validation

> How much does independent target-side authorization validation reduce the blast radius of malicious decision components?

## RQ-08 — Partition

> How should local security and distributed authority behave during network partition, delay, or message loss?

## RQ-09 — Evidence diversity

> Does evidence diversity provide more reliable security decisions than simple source counting?

## RQ-10 — Performance

> What CPU, memory, network, storage, and latency overhead does provenance-aware distributed runtime security introduce?

## RQ-11 — Identity

> How should node, workload, component, and authorization identities be separated so compromise of one identity does not automatically confer another's authority?

## RQ-12 — Cryptography

> What is the minimum cryptographic protection necessary to provide useful provenance, integrity, freshness, and replay resistance without excessive runtime cost?

## RQ-13 — Enforcement

> How should evidence confidence map to graduated, scoped, reversible enforcement authority?

## RQ-14 — Security-plane compromise

> Can the system continue to provide useful security when parts of its own observation, assessment, or authorization plane are compromised?

## RQ-15 — Cross-platform extension

> Which evidence, identity, and authorization abstractions can remain platform-neutral while preserving meaningful OS-specific semantics?

---

# 41. What the Project Can Defend

The project can reasonably aim to defend claims such as:

```text
A:
This system observes real kernel/runtime behavior.

B:
Evidence provenance and integrity are cryptographically protected
under defined trust assumptions.

C:
Different evidence sources are modeled separately.

D:
The system does not automatically treat signed evidence as truth
or authority.

E:
High-complexity analytical components do not directly receive
unrestricted enforcement authority.

F:
High-impact actions are bounded, scoped and independently validated.

G:
The system remains capable of local defensive behavior under
selected distributed failures.

H:
The proposed distributed evidence model has measurable behavior
that can be compared to established baselines.
```

These are engineering/design objectives and experimentally testable properties.

---

# 42. What the Project Must Not Claim

Unless future experiments establish otherwise, the project must not claim:

```text
"eBPF guarantees trustworthy telemetry."

"Cryptographic signatures prove an event was true."

"More peers guarantee more security."

"Three signed reports are three independent observations."

"Rust makes the system impossible to compromise."

"TPM proves a machine is currently uncompromised."

"The system detects arbitrary kernel compromise."

"The project is a Byzantine consensus protocol."

"The project replaces Tetragon/Falco/Cilium."

"The architecture is production-secure merely because the prototype works."
```

---

# 43. Threat Model Boundary

## Included

```text
workload compromise
container compromise
process compromise
security-agent compromise
evidence-pipeline compromise
malicious peer
false evidence
replay
tampering
delay
message loss
message duplication
network partition
key compromise
configuration compromise
BPF state/program manipulation under defined privilege
decision-engine compromise
enforcement-component compromise
correlated sensor failure
```

## Partially included

```text
host-root compromise
kernel trust-boundary compromise
orchestrator/control-plane compromise
```

The system may degrade trust and use external evidence, but does not claim complete detection/containment.

## Outside core

```text
firmware compromise
hardware compromise
physical attacks
arbitrary processor compromise
```

---

# 44. Core Security Invariants

### I1

Real kernel/runtime observation is required for the Linux-first implementation.

### I2

Signed evidence is not authorization.

### I3

Cryptographic authenticity is not semantic truth.

### I4

Evidence provenance is not evidence independence.

### I5

Authentication is not trust.

### I6

Trust is not authority.

### I7

Assessment is not execution.

### I8

No complex analytical component receives unrestricted privileged execution authority.

### I9

AI/ML is not required by the core system.

### I10

Higher-impact actions require stronger authorization than lower-impact actions.

### I11

Distributed unavailability must not automatically imply compromise.

### I12

Automatic enforcement must be bounded and preferably reversible.

### I13

Target identity and action scope must be independently validated before high-impact enforcement.

### I14

A compromised component must not automatically inherit another component's authority.

### I15

The project does not claim to solve arbitrary kernel/hardware compromise.

### I16

Every security claim must ultimately be experimentally validated.

---

# 45. Security Zones

The system uses four conceptual zones.

```text
ZONE 0
Linux kernel / eBPF verifier / kernel trust boundary

ZONE 1
Minimal privileged observation/BPF-control boundary

ZONE 2
Complex processing and distributed assessment

ZONE 3
Independent authorization and bounded enforcement
```

The actual implementation may further subdivide these zones.

---

# 46. Authority Model

The project adopts:

```text
OBSERVE
    ↓
ASSESS
    ↓
PROPOSE
    ↓
AUTHORIZE
    ↓
EXECUTE
```

A component may have multiple levels only when explicitly justified.

---

# 47. Enforcement Philosophy

Automatic actions must be:

```text
predefined
typed
scoped
target-limited
time-bounded
auditable
reversible where practical
```

The project should never use:

```text
execute arbitrary command
```

as a general enforcement abstraction.

---

# 48. Enforcement Classes

## E0 — Observation only

```text
log
alert
increase monitoring
```

## E1 — Low-impact reversible action

```text
temporary flow restriction
additional tracing
temporary project-managed workload restriction
```

## E2 — Workload containment

```text
isolate managed workload
terminate managed workload
remove workload from service
```

## E3 — Node/project-level containment

```text
remove node from project participation
restrict project traffic
node quarantine
```

## E4 — Host-wide action

```text
host-wide security changes
```

Base autonomous system:

```text
not automatically enabled
```

## E5 — Kernel/destructive actions

```text
outside automatic core authorization
```

---

# 49. Failure and Partition Philosophy

Different failures have different meanings.

```text
collector failure
    ≠
host compromise

network partition
    ≠
peer compromise

missing telemetry
    ≠
benign behavior

stale evidence
    ≠
false evidence

contradictory evidence
    ≠
system failure
```

The system must preserve these distinctions.

---

# 50. Local Security During Partition

During distributed failure:

```text
local observation
        ↓
local assessment
        ↓
bounded local action
```

may continue.

But:

```text
high-impact distributed authority
```

should become more restrictive when the required corroboration or authorization is unavailable.

This allows:

```text
local protection
without
unbounded global authority
```

---

# 51. Research vs Production Position

The project deliberately has two parallel objectives.

## Research objective

Discover whether:

```text
heterogeneous evidence
+
provenance
+
dependence/diversity analysis
+
distributed assessment
```

actually improves security decisions.

## Engineering objective

Develop an architecture where:

```text
observation
assessment
identity
authorization
enforcement
```

are independently compartmentalized and experimentally validated.

Research may show that proposed mechanisms should be simplified or removed.

That is an acceptable outcome.

---

# 52. BTech Scope

A strong BTech-complete system should include:

```text
✓ Linux multi-node testbed
✓ real C/eBPF telemetry
✓ Rust security/evidence boundary
✓ C++ analytical core
✓ cryptographic node/component identity
✓ signed/attributed evidence
✓ evidence provenance
✓ basic evidence graph
✓ basic external observation
✓ basic dependence/diversity representation
✓ local + distributed assessment
✓ basic trust degradation
✓ capability-style authorization
✓ target-side validation
✓ bounded real containment
✓ audit reconstruction
✓ controlled attack scenarios
✓ basic performance measurements
```

It does not require:

```text
advanced TPM deployment
full remote attestation
general Byzantine consensus
AI/ML
SmartNIC/DPU
arbitrary kernel compromise defense
large-scale federation
```

---

# 53. MTech Scope

MTech-level expansion may include:

```text
richer evidence graph
formal dependence model
contradiction handling
dynamic trust
malicious peers
collusion
partition experiments
advanced authorization
TPM/attestation
Kubernetes
stronger isolation
performance/scalability analysis
cross-platform abstraction
```

---

# 54. Research-Paper Scope

A paper requires:

```text
precise question
prior-art review
hypothesis
baseline
controlled experiment
adversarial experiment
statistical analysis
threats to validity
reproducibility
limitations
```

A successful live demonstration alone is not a research contribution.

---

# 55. Production-Oriented Scope

Production-oriented maturity adds:

```text
key lifecycle
identity lifecycle
release signing
SBOM
dependency controls
fuzzing
sanitizers
seccomp
Landlock
least privilege
resource limits
upgrade/rollback
long-duration reliability
observability
incident response
operational runbooks
compatibility matrix
security review
```

---

# 56. Maturity Path

```text
LEVEL 0
Development foundation
        ↓
LEVEL 1
Local runtime vertical slice
        ↓
LEVEL 2
Evidence + identity
        ↓
LEVEL 3
Distributed evidence + bounded authorization
        ↓
LEVEL 4
Research-evaluated system
        ↓
LEVEL 5
Production-oriented prototype
        ↓
LEVEL 6
Production deployment readiness
```

The project must not claim Level 6 merely because a Level-3 prototype works.

---

# 57. Version Evolution

The original seven-version design remains useful, but the meaning of the versions is now clarified.

## V1 — Local runtime-security foundation

```text
eBPF
→ local observation
→ local evidence
→ local detection
```

Purpose:

```text
prove real runtime visibility
```

## V2 — Distributed evidence foundation

V2 introduces:

```text
multiple nodes
authenticated evidence exchange
provenance
basic trust
```

Core question:

> Can useful security evidence be exchanged between partially trusted nodes?

V2 is the **base lineage** for the current project.

## V3 — Evidence fabric / correlation

Selected V3 elements are integrated into the current core:

```text
evidence graph
cross-event correlation
evidence provenance
dependence/diversity assessment
external observations
```

Remaining advanced V3 work is deferred.

## V4 — Authority / capability layer

Selected V4 elements are integrated:

```text
bounded capability-style authorization
target-side authorization validation
action scoping
expiry
replay protection
graduated enforcement
```

Remaining advanced V4 capabilities are deferred.

## V5 — Security-plane self-protection

V5 remains an enhancement/research branch:

```text
security-agent integrity
BPF artifact integrity
agent compromise detection
TPM/remote attestation
security-plane recovery
advanced key protection
hardware roots of trust
```

## V6 — Distributed scheduling research branch

Separate from the security core:

```text
eBPF/sched_ext
distributed workload scheduling
```

Future research only.

## V7 — Programmable network hardware branch

Separate from the security core:

```text
eBPF/XDP
SmartNIC
DPU
programmable network dataplane
```

Future research only.

---

# 58. AI/ML Position

AI/ML is deliberately outside the trusted core.

The core must function without:

```text
LLM
machine-learning classifier
neural anomaly detector
generative model
```

Potential future useful applications:

```text
anomaly ranking
evidence prioritization
cluster discovery
attack-path hypothesis ranking
investigation assistance
risk estimation
```

AI may return:

```text
rank
score
cluster
hypothesis
```

It may not bypass:

```text
evidence validation
policy
authorization
enforcement boundaries
```

AI is admitted only if it produces measurable improvement.

---

# 59. Platform Strategy

The architecture is:

```text
platform-extensible
Linux-first
```

The initial implementation targets Linux because eBPF, LSM, cgroups, namespaces, capabilities and related kernel facilities provide the strongest common foundation for the project's initial scope.

The logical evidence/identity/authorization model should remain platform-neutral as far as practical.

Future adapters may include:

```text
Windows
macOS
other Unix-like environments
edge systems
```

The project must never imply identical observability or enforcement semantics across operating systems.

---

# 60. Container/Kubernetes Position

Containers and Kubernetes are important environments but not fundamental prerequisites.

The progression is:

```text
Linux host
    ↓
containers
    ↓
Kubernetes
```

Kubernetes metadata enriches evidence rather than defining the security model.

---

# 61. Why Not Blockchain

Blockchain is explicitly outside the core.

The project does not inherently require:

```text
global immutable ledger
cryptocurrency
global transaction ordering
```

The project needs:

```text
cryptographic provenance
selective evidence replication
identity
authorization
auditability
```

Blockchain can be a future comparative technology only if a specific research question proves that it provides a required property.

---

# 62. What Makes the Problem General

The underlying problem can occur wherever:

```text
distributed infrastructure
+
runtime security
+
partial trust
+
privileged observation
+
automated response
```

meet.

Potential environments include:

```text
cloud
Kubernetes
distributed services
edge
enterprise Linux
industrial environments
multi-host security
```

The implementation remains Linux-first.

---

# 63. What Makes the Problem Niche

The narrow research focus is:

> **provenance-aware distributed runtime compromise assessment under partially unreliable and potentially correlated security evidence, followed by bounded authority and independently validated containment.**

That is narrower than "distributed cybersecurity."

The narrowness is useful because it creates a researchable problem.

---

# 64. Prior-Art Position

The project must explicitly acknowledge existing work in:

```text
eBPF runtime security
collaborative IDS
distributed IDS
trust-aware security
graph-based detection
remote attestation
Byzantine/distributed agreement
cryptographic provenance
runtime enforcement
```

It must not claim originality merely from combining familiar technologies.

The novelty question is:

> **Does the particular evidence/assessment/authority model provide measurable benefits over existing approaches under a clearly defined threat model?**

That is what the experiments must establish.

---

# 65. Main Experimental Baselines

At minimum:

```text
B0 — Local-only

B1 — Centralized analysis

B2 — Naïve distributed source counting/quorum

B3 — Trust-aware assessment

T1 — PROJECT-CODENAME dependence/diversity-aware assessment
```

B0/B1 are controls.

B2 determines whether distribution alone is enough.

B3 tests whether explicit trust explains any benefit.

T1 tests the project's candidate contribution.

---

# 66. Main Experimental Scenarios

```text
D1 — honest system
D2 — ordinary workload compromise
D3 — local telemetry suppression
D4 — false accusation
D5 — malicious peer
D6 — collusion
D7 — correlated honest sensor failure
D8 — network partition
D9 — delayed evidence
D10 — replay
D11 — evidence flooding
D12 — split-brain assessment
D13 — compromised analytical component
D14 — compromised enforcement component
D15 — key compromise
D16 — BPF-state/program manipulation under defined privilege
```

---

# 67. Core Metrics

## Telemetry and Event Counters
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

## Security Metrics
```text
true positive rate
false positive rate
false negative rate
unsafe action rate
false-containment rate
malicious influence
replay acceptance rate
forged evidence acceptance rate
privilege boundary breach attempts / successes
```

## Latency Breakdown Metrics
```text
event_ingestion_latency
normalization_latency
evidence_generation_latency
signature_latency
verification_latency
propagation_latency
correlation_latency
decision_latency
authorization_latency
enforcement_latency
end_to_end_response_latency
```

## Resource and Overhead Metrics
```text
CPU overhead (%)
memory footprint (RSS / heap)
network bandwidth (KB/s per node)
eBPF map memory usage
ring-buffer drop count / pressure
queue depth
storage / audit growth rate
```

---

# 68. Most Important Composite Metrics

## Unsafe Authority Rate

```text
high-impact actions executed without sufficient authority
-----------------------------------------------------------
total high-impact action attempts
```

Target:

```text
as close to zero as the defined threat model permits
```

## Malicious Influence

Measure:

```text
how much a compromised evidence producer changes security decisions
```

This directly tests the distributed research question.

## Effective Evidence Diversity

The candidate formal model introduces:

```text
N_eff
```

as an effective number of independent evidence lines.

This remains a **research variable**, not a proven universal metric.

---

# 69. Research Contribution Candidates and Paper Portfolio

The project is structured to support focused research publications rather than a single monolithic paper:

## Paper Candidate A — Evidence Independence
- **Title Direction:** *Evidence Independence in Distributed Runtime Security Decisions*
- **Core Question:** Does evidence diversity and independence analysis outperform raw peer-count quorum when participants or evidence sources are correlated or compromised?
- **Hypothesis:** Evidence-independence analysis significantly reduces unsafe automated containment decisions compared to 2/3 or 3/5 quorum voting under correlated attack reports.

## Paper Candidate B — Bounded Security Authorization
- **Title Direction:** *From Runtime Evidence to Bounded Distributed Security Authority*
- **Core Contribution:** Formalizing and evaluating the transition: *Evidence $\rightarrow$ Validated Decision $\rightarrow$ Narrow Capability $\rightarrow$ Target-Side Revalidation $\rightarrow$ Bounded Action*.
- **Hypothesis:** Separating evidence collection from cryptographically verifiable, target-scoped authorization capabilities prevents compromised analytical components from exercising root or unrestricted containment authority.

## Paper Candidate C — Malicious Participant Resilience
- **Title Direction:** *Runtime Security Decisions Under Malicious and Colluding Participants*
- **Core Question:** What blast radius and decision distortion can an adversary achieve by controlling $k$ security agents in an $N$-node cluster?
- **Hypothesis:** Multi-source heterogeneous evidence (combining host telemetry with external observation and meta-evidence) bounds the malicious influence of compromised peers even when they generate structurally valid signed assertions.

## Paper Candidate D — Partition-Aware Defensive Security
- **Title Direction:** *Local Containment Under Distributed Security Mesh Partitions*
- **Core Question:** How should defensive security authority degrade safely when distributed nodes are partitioned or experience severe message loss?
- **Hypothesis:** Maintaining autonomous local containment for low-blast-radius actions while restricting high-impact cluster-wide capabilities preserves defense-in-depth during network outages without risking cluster-wide false containment.

## Paper Candidate E — Performance Cost of Provenance-Aware Security
- **Title Direction:** *The Cost of Provenance-Aware Distributed Runtime Security with eBPF*
- **Core Question:** What is the CPU, memory, bandwidth, and latency price of richer security reasoning and cryptographic provenance?
- **Hypothesis:** A compartmentalized C/Rust/C++ pipeline achieves sub-millisecond local ingestion and low-millisecond distributed correlation with under 3% host CPU overhead.

---

# 70. Project Success Criteria

The project succeeds academically if it demonstrates:

```text
a real problem
+
a defensible threat model
+
a precise hypothesis
+
meaningful baselines
+
measured improvement
+
acceptable overhead
+
reproducible experiments
```

It succeeds engineering-wise if:

```text
components are isolated
+
privileges are minimal
+
evidence is attributable
+
authorization is bounded
+
failures degrade safely
+
the system can recover
```

It succeeds as a production-oriented prototype if:

```text
security
+
performance
+
reliability
+
operability
+
upgradeability
```

are all acceptable.

---

# 71. What Failure Would Mean

The project must remain capable of discovering that:

```text
distributed assessment provides little benefit
```

or:

```text
dependence modeling is too expensive
```

or:

```text
external evidence is insufficient
```

or:

```text
the project has no meaningful advantage over existing tools
```

or:

```text
containment is too dangerous to automate
```

These are valuable research outcomes, not reasons to alter the evaluation.

---

# 72. Current Core Scope — LOCKED

The active implementation is:

```text
V2
+
selected V3
+
selected V4
```

Specifically:

```text
REAL eBPF observation
+
provenance-aware evidence
+
cryptographic identity/integrity
+
local and external evidence
+
evidence graph
+
dependence/diversity representation
+
distributed compromise assessment
+
trust degradation
+
capability-style authorization
+
target-side validation
+
bounded containment
+
failure/partition handling
+
auditability
```

---

# 73. Explicitly Deferred

## Remaining V3

```text
advanced evidence federation
large-scale graph federation
privacy-preserving evidence exchange
advanced distributed evidence storage
```

## Remaining V4

```text
advanced capability delegation
revocation algebra
threshold/aggregate authorization
multi-domain authority
formal capability algebra
```

## V5

```text
security-plane self-protection
advanced attestation
security-agent integrity
hardware roots of trust
```

## AI

```text
optional future enhancement
```

## V6

```text
future scheduling research
```

## V7

```text
future programmable-network research
```

---

# 74. Core Repository Ownership Principle

Every project-owned source file will carry:

```text
PROJECT-CODENAME
PROJECT_OWNER
PROJECT_MARK
FILE_ID
COMPONENT_ID
PROVENANCE_ID
```

DOC-00 controls the exact ownership/provenance conventions.

Ownership headers do not by themselves constitute a complete legal guarantee of copyright ownership.

---

# 75. Core Development Principle

The project is built vertically.

Preferred:

```text
one real event
→ one real evidence object
→ one real peer exchange
→ one real assessment
→ one real authorization
→ one real bounded action
→ one real verification
```

Then expand.

Not:

```text
build everything separately
→ integrate at the end
```

This is consistent with the project's vertical-slice development strategy.

---

# 76. Validation Discipline

All major claims must be classified as:

```text
ESTABLISHED FACT
PRIOR ART
PROJECT DESIGN CHOICE
RESEARCH HYPOTHESIS
OPEN QUESTION
EXPERIMENTAL RESULT
```

A document must not silently transform:

```text
hypothesis → fact
design choice → security guarantee
prototype result → production claim
```

The formal evidence-independence document follows this discipline explicitly and should be retained downstream.

---

# 77. What This Document Does Not Freeze

The following remain intentionally open:

```text
final project name
final license
exact cryptographic algorithm
exact wire format
exact database
exact evidence-dependence weights
exact subjective-logic fusion algorithm
exact contradiction algorithm
exact quorum threshold
exact kernel hook set
exact TPM implementation
exact AI architecture
exact cross-platform implementations
```

These decisions must follow implementation and validation evidence.

---

# 78. Relationship to Other Documents

## DOC-00 — Ownership / Provenance

Controls:

```text
ownership
authorship
provenance
source-file marking
licensing/provenance process
```

## DOC-01 — This document

Controls:

```text
project identity
problem
scope
core architecture direction
research direction
maturity boundaries
```

## DOC-02 — Architecture

Controls:

```text
component architecture
trust zones
IPC
C/C++/Rust implementation boundaries
runtime data flow
```

## DOC-03 — Implementation / Research

Controls:

```text
implementation order
experiments
metrics
maturity progression
research execution
enhancement gates
```

## Evidence-independence formal model

`05_Evidence_Independence_Formal_Model.md` is a **technical child/reference document** for the independence engine. It refines a declared milestone but must not silently override DOC-01's strategic scope. Its own compliance statement recognizes that downstream role.

---

# 79. Final Source-of-Truth Summary

PROJECT-CODENAME is:

```text
Linux-first
platform-extensible
distributed
runtime-security oriented
eBPF-based at the observation layer
C/C++/Rust hybrid
cryptographically attributable
provenance-aware
dependence/diversity-aware
trust-aware
authority-separated
bounded in enforcement
research-driven
production-oriented
```

Its core problem is:

> **How can distributed infrastructure make safer security assessments when some of the systems producing, transporting, or interpreting security evidence may themselves be unreliable or compromised?**

Its central design response is:

```text
DIVERSE OBSERVATION
        +
PROVENANCE
        +
CRYPTOGRAPHIC IDENTITY
        +
DEPENDENCE / DIVERSITY ANALYSIS
        +
DISTRIBUTED ASSESSMENT
        +
SEPARATED AUTHORITY
        +
BOUNDED ENFORCEMENT
```

Its central security philosophy is:

```text
Evidence is not truth.
Evidence is not authority.
Assessment is not execution.
Authentication is not trust.
Distribution is not consensus.
Encryption is not availability.
Rust is not isolation by itself.
eBPF is not an absolute trust root.
```

Its central research philosophy is:

```text
HYPOTHESIZE
    ↓
BUILD
    ↓
ATTACK
    ↓
MEASURE
    ↓
COMPARE
    ↓
REVISE
```

---

# 80. Current Status

**DOC-01 Version 2 is the proposed strategic source of truth for the next stage of the project.**

It supersedes the previous DOC-01 conceptually where the two conflict, especially regarding:

```text
compromise definition
distributed voting
evidence independence
assessment vs authority
cryptographic guarantees
enforcement guarantees
research novelty
```

It does not invalidate DOC-00.

DOC-02 and DOC-03 must be reconciled with this version before implementation begins.

---

# 81. Research Anchors and Formal Academic References

### Official Kernel & Standards References

1. **Linux Kernel — BPF Documentation**  
   https://docs.kernel.org/bpf/  
   Normative reference for BPF instruction set, verifier rules, map types, and kernel attachment points.

2. **RFC 9334 — Remote ATtestation procedureS (RATS) Architecture**  
   https://www.rfc-editor.org/rfc/rfc9334.html  
   Normative conceptual framework for separating Evidence, Attestation Verification, Appraisal Policy, and Relying Parties, including freshness and trust anchor handling.

3. **Linux Kernel — BPF Program Signing**  
   https://docs.kernel.org/next/bpf/signing.html  
   Reference for origin authentication of kernel BPF bytecode and the distinction between signature verification and execution safety.

### Collaborative & Distributed Intrusion Detection Prior Art

4. **Zhou, Leckie, Karunasekera et al. (2010)**  
   *“A survey of coordinated attacks and collaborative intrusion detection,”* *Computers & Security*, 29(1), pp. 124–140.  
   DOI: [10.1016/j.cose.2009.06.008](https://doi.org/10.1016/j.cose.2009.06.008)  
   Establishes that coordinated attacks generate fragmented multi-domain evidence requiring alert correlation.

5. **Li, Meng, Kwok (2022)**  
   *“Surveying Trust-based Collaborative Intrusion Detection: State-of-the-Art, Challenges and Future Directions,”* *IEEE Communications Surveys & Tutorials*, 24(2), pp. 865–905.  
   DOI: [10.1109/COMST.2021.3139052](https://doi.org/10.1109/COMST.2021.3139052)  
   Reviews detector trust metrics, insider threats, and challenge-response validation in distributed IDS topologies.

6. **Duan, Levitt, Meling, Peisert (2014)**  
   *“ByzID: Byzantine Fault Tolerance from Intrusion Detection,”* *2014 IEEE 33rd International Symposium on Reliable Distributed Systems (SRDS)*, pp. 251–260.  
   DOI: [10.1109/SRDS.2014.28](https://doi.org/10.1109/SRDS.2014.28)  
   Demonstrates the foundational connection between intrusion detection signals and Byzantine fault-tolerant state agreement.

### eBPF Systems Research & Dataplane Acceleration

7. **Zhou et al. (2024)**  
   *“DINT: Fast In-Kernel Distributed Transactions with eBPF,”* *USENIX NSDI 2024*.  
   Demonstrates using eBPF for programmable in-kernel coordination across distributed systems.

8. **Chen et al. (2025)**  
   *“eTran: Extensible Kernel Transport with eBPF,”* *USENIX NSDI 2025*.  
   Demonstrates kernel transport layer programmability and runtime safety boundaries.

9. **Zhong et al. (2022)**  
   *“XRP: In-Kernel Storage Functions with eBPF,”* *USENIX OSDI 2022 (Best Paper Award)*.  
   Demonstrates offloading latency-sensitive logic into the kernel via safe eBPF execution.

10. **Zhang et al. (2026)**  
    *“Virtualizing eBPF with Late-Binding,”* *USENIX OSDI 2026*.  
    Recent research addressing multi-tenant eBPF isolation and dynamic sandbox boundaries.

11. **Gbadamosi et al. (2024)**  
    *“The eBPF Runtime in the Linux Kernel,”* *arXiv:2410.00026*.  
    Comprehensive survey of eBPF verifier architecture and runtime guarantees.

### Runtime Security Systems

- **Cilium Tetragon** — https://github.com/cilium/tetragon (Production eBPF security observability and runtime enforcement)
- **Falco** — https://falco.org/ (Cloud-native runtime security)
- **Tracee** — https://aquasecurity.github.io/tracee/ (eBPF-based security tracing)
- **KubeArmor** — https://kubearmor.io/ (LSM-based container runtime security)
- **Cilium** — https://github.com/cilium/cilium (eBPF networking, security, and observability)

### Evidence Dependence & Fusion Candidates

The project-specific formal model (`05_Evidence_Independence_Formal_Model.md`) remains a downstream technical specification candidate and cites causal-network/d-separation work, reliability common-cause modeling, and subjective-logic fusion literature. Those sources motivate candidate mechanisms; they do not prove that PROJECT-CODENAME's specific dependence model is correct.

---

# 82. Document End

**PROJECT-CODENAME — DOC-01 v2.0.0**  
**Status: Strategic Source of Truth — Proposed Final Foundation**
