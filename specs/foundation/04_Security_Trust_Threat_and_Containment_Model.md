# PROJECT-CODENAME
## Security, Trust, Threat, Compromise, and Containment Model

**Document ID:** DOC-04  
**Status:** Foundational Security Source of Truth — Version 1  
**Technical Codename:** `PROJECT-CODENAME`  
**Date:** 2026-08-26  

**Depends on:** DOC-00, DOC-01 v2, DOC-02 v2, DOC-03 v2  
**Purpose:** Define the security model that all implementation and research decisions must preserve.

---

# 0. Security Objective

PROJECT-CODENAME is not designed around the assumption:

```text
Every component is trustworthy.
```

It is designed around:

```text
Some components may fail.
Some evidence may be unreliable.
Some peers may be malicious.
Some communication may fail.
Some security components may themselves be compromised.
```

The principal security objective is:

> **Compromise should be non-transitive wherever practical: compromising one component should not automatically grant the attacker the authority, credentials, or execution capability of unrelated components.**

The objective is bounded blast radius, not an absolute guarantee against kernel/hardware compromise.

## 0.1 Security Model Taxonomy & Concept Disambiguation

To ensure rigorous conceptual separation across all specifications, experiments, and threat analysis:

- **Threat Class (`T1`–`T11`):** An abstract model of adversary capabilities, vantage points, and assumed access levels (e.g., `T4` = BPF-state/program attacker). Threat classes define *what the adversary can attempt*.
- **Security Property (`P1`–`P14`):** An architectural invariant or system guarantee that must be preserved even under active threat conditions (e.g., `P7` = authority separation). Properties define *what the system guarantees*.
- **Attack Scenario / Experiment (`ATK-01`–`ATK-16`):** A concrete, reproducible experimental procedure executed against the test harness (defined in DOC-03 §12) to measure baseline vs. target performance. Scenarios define *how we empirically test the system*.
- **Test Case / Validation Check (`TEST-B01`–`TEST-B05` / `VAL-01`–`VAL-06`):** Specific unit, integration, or structural verification assertions that validate code-level isolation and boundary enforcement (defined in DOC-02 §32).

---

# 1. Security Properties

The system aims for:

```text
P1  evidence provenance
P2  evidence integrity
P3  source identity
P4  freshness / replay resistance
P5  evidence dependence awareness
P6  trust degradation
P7  authority separation
P8  bounded enforcement
P9  target-side validation
P10 local protection during partition
P11 component-failure containment
P12 auditability
P13 least privilege
P14 resource boundedness
```

---

# 2. Trust Model

Every source has distinct dimensions:

```text
observation confidence
communication integrity
identity validity
decision influence
execution authority
```

One compromised property does not automatically invalidate every other property.

Example:

```text
Node X runtime compromised
but
identity credential still valid
```

Result:

```text
identity = authenticated
runtime trust = degraded
execution authority = restricted
```

---

# 3. Security Domains

## D0 — Platform

```text
hardware
firmware
hypervisor
Linux kernel
BPF verifier
```

Base assumption:

```text
trusted enough to operate
```

Not proven invulnerable.

## D1 — Privileged observation

```text
BPF lifecycle
kernel-facing event access
```

## D2 — Analytical processing

```text
C++ correlation
evidence graph
assessment
```

## D3 — Cryptographic/identity services

```text
key operations
identity validation
```

## D4 — Authorization

```text
policy
capability validation
```

## D5 — Enforcement

```text
minimal typed actions
```

Domains should be separate processes where practical.

---

# 4. Threat Classes

## T1 — Workload attacker

Can:

```text
execute code
spawn processes
access available data
open network connections
attempt escalation
```

Expected defenses:

```text
eBPF runtime observation
local policy
external observation
bounded containment
```

---

## T2 — Container/isolation attacker

Can attempt:

```text
namespace abuse
capability abuse
container escape
host interaction
```

Defenses:

```text
host-level observation
container context
least privilege
external evidence
```

---

## T3 — Security-agent attacker

Can attempt:

```text
suppress evidence
alter events
reorder data
fabricate claims
steal credentials
modify agent configuration
```

Defense:

```text
external observers
meta-evidence
identity/provenance
trust degradation
authority separation
```

---

## T4 — BPF-state/program attacker

Under sufficiently strong privileges may attempt:

```text
program manipulation
map/state manipulation
policy manipulation
telemetry suppression
```

The exact feasibility is configuration-dependent and must be experimentally established.

Defense candidates:

```text
artifact identity
load authorization
program hashing/signing
attestation
independent observation
BPF lifecycle audit
```

---

## T5 — Host/high-privilege attacker

May influence:

```text
user-space components
configuration
credentials
network
security agent
```

Response:

```text
reduce local evidence confidence
seek external evidence
restrict authority
```

---

## T6 — Kernel attacker

If kernel trust is lost:

```text
local observation cannot be assumed fully trustworthy
```

Base system does not claim complete kernel compromise detection.

Future:

```text
attestation
external witnesses
hardware trust anchors
```

---

## T7 — Identity/key attacker

Can attempt:

```text
credential theft
key theft
impersonation
forged evidence
forged authorization
```

Defenses:

```text
short-lived credentials
rotation
revocation
separate authority identities
key isolation
```

---

## T8 — Network attacker

Can:

```text
drop
delay
replay
reorder
partition
flood
```

Cryptography can help with:

```text
integrity
authentication
confidentiality
replay detection
```

but cannot guarantee availability.

---

## T9 — Malicious peer

Can:

```text
fabricate evidence
withhold evidence
send contradictory evidence
accuse targets
collude
```

Defense:

```text
source trust
provenance
dependence/diversity
bounded influence
multiple observation domains
```

---

## T10 — Decision-engine attacker

Can:

```text
produce malicious assessments
fabricate correlations
send dangerous proposals
```

Must not automatically gain:

```text
execution authority
```

---

## T11 — Enforcement attacker

Can attempt:

```text
invoke out-of-policy action
change target
extend scope
remove expiry
repeat action
```

Defense:

```text
finite action enum
target allowlist/enrollment
scope checks
TTL
nonce/idempotency
independent policy validation
```

---

## T12 — Control-plane attacker

Can manipulate:

```text
orchestrator state
identity metadata
deployment metadata
policy state
```

Control-plane evidence is therefore one evidence family, not automatically an independent witness.

---

# 5. Compromise Taxonomy

```text
C0 normal/no established compromise
C1 workload/process compromise
C2 container/isolation compromise
C3 security-agent/evidence-pipeline compromise
C4 host/high-privilege compromise
C5 kernel trust-boundary compromise
C6 hardware/firmware/hypervisor compromise
```

Compromise scope is separate from attacker capability.

---

# 6. Attacker Capability Model

Capabilities are:

```text
read
observe
modify
inject
suppress
delay
reorder
replay
impersonate
steal-key
escalate
persist
collude
```

Threat analysis combines:

```text
compromise scope
+
capability set
```

---

# 7. Evidence Trust States

Evidence may be:

```text
AUTHENTIC
AUTHENTIC_STALE
AUTHENTIC_CONFLICTED
AUTHENTIC_LOW_TRUST
AUTHENTIC_ACCEPTABLE
INVALID
REVOKED_SOURCE
UNKNOWN_SOURCE
```

This avoids:

```text
signature valid → automatically trusted
```

---

# 8. Identity States

Identity may be:

```text
VALID
EXPIRING
SUSPECTED
REVOKED
UNAVAILABLE
UNKNOWN
```

Key validity and runtime trust remain separate.

---

# 9. Authority Levels

```text
L0 Observe
L1 Report
L2 Influence assessment
L3 Propose
L4 Co-authorize
L5 Execute bounded action
```

The system should not allow a component to obtain a higher level simply because it controls a lower-level output.

---

# 10. Five Separation Rules

## Rule S1

Observation does not grant assessment authority.

## Rule S2

Evidence does not grant authorization authority.

## Rule S3

Assessment does not grant execution authority.

## Rule S4

Authentication does not grant trust.

## Rule S5

Trust does not grant unrestricted authority.

---

# 11. Privilege Model

Every process gets only required capabilities.

The analytical process should not automatically receive:

```textBPF loading
raw kernel administration
long-term private keys
arbitrary command execution
```

Potential Linux containment mechanisms:

```text
users/groups
capabilities
seccomp
Landlock
namespaces
cgroups
filesystem permissions
```

Exact capability sets are implementation decisions validated experimentally.

---

# 12. Privileged BPF Boundary

BPF loading and management are separated from the long-running analytical process.

The privileged component should:

```text
validate approved artifacts
load
attach
monitor
report lifecycle
```

and avoid:

```text
network analytics
graph reasoning
arbitrary remediation
```

---

# 13. Analytical Process Containment

The C++ assessment process should be:

```text
unprivileged
resource-bounded
IPC restricted
filesystem restricted
network restricted
```

Where feasible:

```text
seccomp
Landlock
cgroups
namespace isolation
```

The exact sandbox policy must be tested because over-restrictive policies can break legitimate functionality.

---

# 14. Enforcement Boundary

The enforcer should have:

```text
minimal capabilities
no public network listener
finite action list
registered target model
short-lived authorizations
strict schema validation
audit
```

It should not be a general-purpose administrative daemon.

---

# 15. Enforcement Action Safety

Each action has:

```text
action_type
target
scope
issuer
policy_version
evidence_refs
issued_at
expiry
nonce
```

Checks:

```text
issuer valid?
evidence references acceptable?
target valid?
action type allowed?
scope allowed?
policy compatible?
unexpired?
nonce unused?
action not already completed?
```

Only then execute.

The system's mandatory six action checks remain: proposer authority, valid evidence references, target scope verification, policy compatibility, sufficient authorization capability, and replay/idempotency freshness.

---

# 16. Enforcement Safety Classes

```text
E0 observe
E1 low-impact reversible
E2 managed workload containment
E3 node/project containment
E4 host-wide action
E5 destructive/kernel-level action
```

Default automatic authorization should favor:

```text
E0–E2
```

E3 requires stronger policy and evidence.

E4 is not part of the default autonomous core.

E5 is outside automatic core authority.

---

# 17. Failure Semantics

## Collector failure

```text
local observation degraded
→ mark sensor degraded
→ avoid assuming normality
```

## Assessment failure

```text
retain local operation
block new high-impact actions unless already authorized under safe policy
```

## Authorization failure

```text
deny new high-impact action
```

## Enforcer failure

```text
action unavailable
do not fallback to arbitrary command execution
```

## Network partition

```text
local security continues
high-impact distributed authority narrows
```

---

# 18. Safe Degradation

Resource pressure should cause:

```text
full telemetry
→ reduced telemetry
→ aggregated telemetry
→ critical events only
→ degraded observation
```

Never:

```text
resource pressure
→ unbounded queue
→ disk exhaustion
→ host failure
```

---

# 19. Compromise Response Matrix

| Compromise | Expected authority change |
|---|---|
| workload | target workload may be restricted |
| container | container authority reduced |
| collector | source evidence trust reduced |
| evidence service | local evidence trust reduced |
| network gateway | network claims quarantined; no direct enforcement |
| C++ assessment | proposals treated as untrusted until independent authorization |
| crypto/key service | identity/key revoked or rotated |
| authorization service | high-impact actions disabled or degraded |
| enforcer | privileged operation isolated/revoked |
| one peer | peer influence reduced/revoked |
| multiple peers | distributed authority thresholds increase |
| kernel | local trust substantially degraded; core claim boundary reached |

---

# 20. Whole-Project Compromise Goal

Suppose:

```text
all PROJECT-CODENAME userspace components
```

are compromised.

The target property is:

```text
No automatic transition to unrestricted kernel/host authority.
```

This requires the authority simply not to exist in a form that one compromised complex component can directly exercise.

Absolute kernel safety is not claimed.

---

# 21. Security Invariants

```text
INV-01:
Signed evidence is not action authority.

INV-02:
Valid identity does not imply current runtime trust.

INV-03:
A peer cannot directly force high-impact action.

INV-04:
The C++ analytical core cannot directly execute privileged action.

INV-05:
The network gateway cannot directly authorize action.

INV-06:
Long-term private keys are not held by the analytical core.

INV-07:
High-impact actions require target-side validation.

INV-08:
Expired authorizations are rejected.

INV-09:
Autonomous actions are bounded in scope and duration.

INV-10:
Network partition does not silently disable local protection.

INV-11:
Loss of evidence does not automatically become evidence of normality.

INV-12:
A compromised component cannot automatically inherit unrelated authority.

INV-13:
AI cannot bypass deterministic policy and authorization.

INV-14:
Kernel/hardware compromise is an explicit trust boundary, not a hidden assumption.
```

---

# 22. Threat-Driven Research Experiments

The security model must be experimentally attacked.

Minimum scenarios:

```text
S1 application compromise
S2 container compromise
S3 collector compromise
S4 BPF state/program manipulation under documented privileges
S5 malicious peer
S6 colluding peers
S7 stolen key
S8 replay
S9 network partition
S10 C++ assessment compromise
S11 authorization compromise
S12 enforcement compromise
S13 shared sensor failure
S14 total userspace project compromise
```

For each:

```text
What can attacker do?
What evidence remains?
What authority remains?
What action can still be caused?
What is the maximum blast radius?
```

---

# 23. Security Success Criteria

The architecture is successful if experiments demonstrate:

```text
compromise of ordinary processing components
does not directly produce privileged host control

invalid/expired/replayed authorization is rejected

malicious proposals cannot automatically become actions

partition does not automatically disable local protection

correlated evidence is not blindly counted as independent

component failure produces bounded degradation

resource exhaustion is bounded

audit can reconstruct security-significant decisions
```

---

# 24. Security Limitations

The project explicitly does not promise:

```text
perfect malware detection
perfect evidence truth
complete kernel compromise detection
complete hardware compromise detection
perfect Byzantine tolerance
absolute protection from a fully compromised host
perfect independence inference
```

These are boundaries of the claim, not weaknesses hidden from reviewers.

---

# 25. Relationship to Attestation

Attestation is an enhancement.

Conceptually:

```text
runtime evidence
+
external observation
+
attestation
```

may be stronger than any one source.

Attestation should answer bounded questions such as:

```text
Is expected software/configuration measured?
Is the attesting environment in an expected state?
Is the key protected?
```

It should not automatically be interpreted as:

```text
Host is currently safe.
```

---

# 26. Relationship to the Formal Evidence-Independence Model

The formal child specification may define:

```text
dependence coefficients
clustering
N_eff
fusion
action thresholds
```

But it must remain explicitly:

```text
provisional
calibrated through experiments
limited by structural observability
```

Known limitation:

```text
coordinated Sybil identities can fabricate apparently diverse evidence
```

This limitation must remain visible.

---

# 27. Security Review Checklist

Before a production-oriented release:

```text
[ ] process boundaries reviewed
[ ] capability sets reviewed
[ ] seccomp profiles reviewed
[ ] Landlock rules reviewed
[ ] filesystem permissions reviewed
[ ] key storage reviewed
[ ] identity lifecycle reviewed
[ ] authorization flows reviewed
[ ] replay protection reviewed
[ ] action allowlist reviewed
[ ] target enrollment reviewed
[ ] rollback reviewed
[ ] resource budgets tested
[ ] network failure tested
[ ] component compromise tested
[ ] BPF lifecycle tested
[ ] dependency/supply-chain security checked
```

---

# 28. Final Security Principle

> **The system should not depend on every component being trustworthy. It should depend on every component having as little authority as possible, and on high-impact authority being mediated by independent, bounded, auditable security boundaries.**
