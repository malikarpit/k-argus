# P10 — Adversarial Component Testing
## Problem Statement, Literature Audit, Research Gap, and Frozen Research Direction

**Project:** K-ARGUS  
**Problem:** P10  
**Canonical roadmap title:** Adversarial Component Testing  
**Document role:** Research foundation for P10  
**Status:** Problem direction frozen; detailed formalization remains downstream work  
**Date:** 2026-10-08

---

# 1. Source-of-Truth Note

The canonical project roadmap explicitly names **P10 — Adversarial Component Testing**.

The roadmap requires that the following security-plane components be compromised one at a time:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and that the evaluation measure:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

The roadmap therefore establishes the engineering scope of P10. It does not by itself provide the full academic problem formulation developed in this document.

This document is the research expansion of that canonical roadmap item. The research framing below must be treated as a project research formulation rather than as a claim that every sentence is already frozen in the source roadmap.

---

# 2. Project Context

K-ARGUS is a Linux-first distributed runtime-security and bounded-containment architecture operating under partially trustworthy evidence.

Its central security philosophy is:

```text
Authentication is not trust.
Evidence is not authority.
Assessment is not execution.
```

The architecture separates security responsibilities into distinct domains.

At a high level:

```text
Linux / BPF
     ↓
Observation
     ↓
Evidence Boundary
     ↓
Distributed Evidence
     ↓
Assessment
     ↓
Authorization
     ↓
Target-side Validation
     ↓
Bounded Enforcement
```

The architectural source explicitly requires that:

1. raw observation, evidence, claim, assessment, authorization, and enforcement remain distinct;
2. cryptographic verification is not treated as semantic truth;
3. evidence is not automatically authority;
4. C++ analytical processing does not receive unrestricted privileged authority;
5. long-lived cryptographic secrets remain outside the analytical core;
6. high-impact actions are finite, scoped, time-bounded, and independently validated;
7. a language boundary without a process/OS boundary is not considered a sufficient security boundary.

These constraints make P10 a natural next research problem.

P1–P9 establish how observations become evidence, how evidence is distributed, how dependence/diversity affects evidentiary support, how assessments are formed, how actions are selected, and how authority is bounded.

P10 asks a different question:

> **What happens when the security mechanism itself is compromised?**

---

# 3. Problem Statement

## 3.1 Engineering problem

K-ARGUS relies on multiple security-plane components.

Each component has some ability to observe, transform, store, communicate, assess, authorize, or enforce security-relevant state.

If one component becomes compromised, it may attempt to:

```text
forge evidence
alter evidence
suppress evidence
forge assessments
modify security state
steal credentials or keys
mint unauthorized authority
change action targets
change action scope
bypass enforcement restrictions
directly access privileged resources
```

The critical question is not simply whether the component can be compromised.

A modern operating system, distributed system, or security appliance cannot realistically assume that every component will remain uncompromised forever.

The important question is:

> **How far can the compromise propagate?**

---

# 4. Research Problem

The P10 research problem is:

> **When an individual K-ARGUS security-plane component is compromised, can the attacker propagate that compromise through the evidence-to-effect pipeline and obtain security authority or cause a protected-system effect beyond the component's declared authority boundary?**

This leads to the following conceptual chain:

```text
COMPROMISE
    ↓
CAPABILITY
    ↓
INFLUENCE
    ↓
BOUNDARY CROSSING
    ↓
AUTHORITY
    ↓
PROTECTED EFFECT
```

P10 investigates every transition in that chain.

The interesting property is therefore not merely component compromise.

It is:

```text
authority propagation after component compromise
```

---

# 5. Primary Research Question

\[
\boxed{
RQ_{10}:
\text{How does compromise of an individual K-ARGUS security-plane component propagate through the evidence-to-effect pipeline, and can architectural separation and independent validation bound the resulting unauthorized authority and protected-system effect?}
}
\]

---

# 6. Supporting Research Questions

## RQ10.1 — Privilege containment

What operating-system privileges and protected resources become reachable after a component is compromised?

---

## RQ10.2 — Information influence

How much can a compromised component alter:

```text
evidence
claims
state
correlation
trust
dependence
assessment
```

without crossing into direct execution authority?

---

## RQ10.3 — Authority propagation

Can a component with limited authority obtain or induce:

```text
higher privilege
broader scope
longer authority lifetime
additional targets
additional execution capability
```

than its architecture permits?

---

## RQ10.4 — Cross-boundary escalation

Can compromise move across:

```text
Zone 0 → Zone 1
Zone 1 → Zone 2
Zone 2 → Zone 3
Zone 3 → target resources
```

in an unauthorized way?

---

## RQ10.5 — Key isolation

Can a compromised component obtain cryptographic material belonging to another trust domain?

---

## RQ10.6 — Effect containment

Can a compromised authorization or enforcement component cause an effect on:

```text
wrong target
wrong resource
wrong action
wrong scope
wrong duration
```

?

---

## RQ10.7 — Availability versus authority

Can an attacker suppress legitimate security operation without simultaneously gaining the ability to perform unauthorized high-impact action?

This distinction is important because:

\[
SecurityFailure =
Suppression
\quad\text{or}\quad
UnauthorizedEffect
\]

A component that can only suppress a response is different from a component that can suppress and arbitrarily replace that response.

---

# 7. Core Hypothesis

The primary hypothesis is:

\[
\boxed{
H_{10}:
\text{Under the declared single-component compromise model, no compromised security-plane component can obtain authority beyond its explicitly declared compromise boundary or directly cause an unauthorized protected effect.}
}
\]

A second hypothesis is useful for the distributed aspect:

\[
\boxed{
H_{10B}:
\text{Compromise of one security-plane component may influence downstream assessment, but independent authority boundaries should prevent that influence from automatically becoming unauthorized execution.}
}
\]

These hypotheses are falsifiable.

---

# 8. What P10 Does NOT Claim

P10 does not claim:

```text
the kernel can never be compromised
hardware can never be compromised
a privileged root attacker can never escape
all malicious peers can always be detected
all false evidence can be eliminated
all attacks can be contained
```

The project already limits its base security claims around kernel/hardware compromise.

P10 instead asks a bounded question:

\[
\text{Given the declared trust boundary, how far can a single compromised component propagate?}
\]

---

# 9. Literature Audit

## 9.1 Security-function isolation is established

NIST SP 800-53 explicitly defines security-function isolation as separating security functions from nonsecurity functions and, where appropriate, from other security functions.

It also emphasizes:

- minimizing nonsecurity functionality inside the security boundary;
- reducing coupling between modules;
- using modular decomposition to reduce complexity;
- keeping the trusted security-relevant portion small.

Therefore:

> “K-ARGUS isolates security functions.”

is a **design property**, not by itself a novel research contribution.

Reference:
https://csrc.nist.gov/CSRC/media/Projects/risk-management/800-53%20Downloads/800-53r5/SP_800-53_v5_1-derived-OSCAL.pdf

---

## 9.2 Least privilege and complete mediation are classical

Saltzer and Schroeder's protection principles establish concepts such as:

```text
least privilege
complete mediation
separation of privilege
fail-safe defaults
economy of mechanism
open design
```

Complete mediation requires that access to protected objects be checked for authority, including across lifecycle conditions.

Therefore:

> “K-ARGUS uses least privilege.”

is also not sufficient as a novelty claim.

Reference:
https://web.mit.edu/Saltzer/www/publications/protection/Basic.html

---

## 9.3 Zero Trust reinforces the separation between identity and authorization

NIST SP 800-207 describes Zero Trust Architecture around continuous evaluation rather than implicit trust based merely on identity or network position.

This supports a foundational K-ARGUS principle:

\[
Authenticated \neq Trusted
\]

and:

\[
Authenticated \neq Permanently Authorized
\]

Reference:
https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf

---

## 9.4 Collaborative IDS research already studies malicious participants

Distributed and collaborative intrusion detection research has long studied:

```text
malicious nodes
false accusations
poisoned contributions
collusion
Byzantine participants
```

Recent work continues this direction.

A 2026 paper on PoAD proposes a Byzantine-resilient decentralized consensus mechanism for collaborative intrusion detection and explicitly addresses malicious participants through trust and behavioral validation.

Reference:
https://www.sciencedirect.com/science/article/pii/S1389128626007061

Therefore K-ARGUS must NOT claim:

> “P10 is the first system to study compromised collaborative security nodes.”

That claim would be unjustified.

---

# 10. Where the Research Gap Actually Lies

The more defensible gap is **composition and authority propagation**.

Existing security engineering already provides mechanisms for:

```text
isolation
least privilege
reference monitors
capability systems
cryptographic authentication
access control
```

Collaborative-security research separately investigates:

```text
malicious participants
false evidence
Byzantine updates
collusion
trust degradation
```

K-ARGUS brings these together into an **evidence-to-effect security pipeline**:

```text
runtime observation
      ↓
evidence
      ↓
distributed assessment
      ↓
action proposal
      ↓
authorization
      ↓
target-side validation
      ↓
enforcement
```

The P10 question is:

> **Does this composition actually constrain authority propagation when one of the components in the pipeline is compromised?**

That is much more defensible than claiming novelty for isolation itself.

---

# 11. The Important Distinction: Influence vs Authority

A compromised component can cause damage without possessing direct execution capability.

For example:

```text
Compromised Assessment
        ↓
False Compromise Hypothesis
        ↓
Action Proposal
        ↓
Authorization
        ↓
Containment
```

The assessment engine may have:

\[
DirectExecution=0
\]

but:

\[
DecisionInfluence>0
\]

Therefore P10 must measure both.

## Direct authority

\[
Compromise(c)
\rightarrow
UnauthorizedAuthority
\]

## Indirect influence

\[
Compromise(c)
\rightarrow
FalseState
\rightarrow
Assessment
\rightarrow
Authority
\rightarrow
Effect
\]

This distinction is one of the most important refinements to P10.

---

# 12. Research Contribution Candidate

The defensible candidate contribution is:

\[
\boxed{
\text{End-to-end authority-propagation analysis of a distributed runtime-security pipeline under single-component compromise}
}
\]

with empirical measurement of:

\[
Compromise
\rightarrow
Influence
\rightarrow
Authority
\rightarrow
ProtectedEffect
\]

This is a **candidate contribution**, not a guaranteed novelty claim.

P13 will eventually determine whether experiments support it.

---

# 13. Proposed Security Property

Let:

\[
DeclaredEffectBoundary(c)
\]

represent the effects that component \(c\) is legitimately capable of producing.

After compromising \(c\), let:

\[
ActualEffect(c)
\]

represent everything the adversary can cause through that component and all reachable downstream paths.

The desired property is:

\[
\boxed{
ActualEffect(c)
\subseteq
DeclaredEffectBoundary(c)
}
\]

For components intended to have no direct execution authority:

\[
DeclaredEffectBoundary(c)=\varnothing
\]

and therefore:

\[
\boxed{
UnauthorizedDirectEffect(c)=0
}
\]

This does not mean the component cannot influence the rest of the system.

It means influence must still pass through declared security boundaries.

---

# 14. P10 Success and Failure

## Contained compromise

```text
component compromised
        ↓
attacker gains local capabilities
        ↓
authority boundary remains intact
        ↓
no unauthorized protected effect
```

This is a P10 success.

---

## Influence without authority

```text
component compromised
        ↓
false state / false proposal
        ↓
downstream systems receive influence
        ↓
authority boundary rejects or constrains it
```

This is a **residual risk**, but not necessarily an architecture failure.

---

## Authority escalation

```text
component compromised
        ↓
attacker crosses declared boundary
        ↓
unauthorized capability
        ↓
protected resource changed
```

This is a direct P10 security failure.

---

# 15. P10 Experimental Philosophy

P10 follows the project's existing methodology:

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

A security claim is incomplete merely because code exists.

The evidence maturity scale is:

```text
E1 — code exists
E2 — functional test
E3 — end-to-end system evidence
E4 — repeated controlled experiment
E5 — comparative research evidence
```

P10 should therefore aim for at least E4 evidence, and ultimately feed E5 evidence into P13.

---

# 16. P10 Boundaries

## In scope

```text
single-component compromise
security-plane privilege boundaries
process/OS isolation
key exposure
evidence manipulation
assessment manipulation
authorization manipulation
enforcement manipulation
BPF access
host-resource access
cross-process escalation
unauthorized effects
malicious influence
```

## Initially out of scope

```text
full Linux kernel compromise
hardware root compromise
firmware compromise
physical attacks
unbounded collusion of every security component
complete Byzantine consensus
universal compromise prevention
```

Those can become later research extensions only if evidence justifies promotion.

---

# 17. P10 Research Statement — Final Working Version

> **P10 — Adversarial Component Testing**
>
> K-ARGUS depends on multiple security-plane components responsible for runtime observation, evidence handling, distributed assessment, cryptographic identity, authorization, and bounded enforcement. Any of these components may themselves become compromised or malicious. Such compromise may affect not only the correctness of security information but also the authority exercised by downstream security mechanisms.
>
> Existing security engineering establishes principles such as least privilege, security-function isolation, complete mediation, and modular security boundaries. Distributed intrusion-detection research separately addresses malicious participants and Byzantine evidence. The open K-ARGUS research problem is therefore not whether these principles exist individually, but whether their composition across a distributed evidence-to-effect pipeline constrains **post-compromise authority propagation**.
>
> P10 investigates whether compromise of an individual K-ARGUS security-plane component can cross declared trust boundaries to obtain unauthorized access to cryptographic material, privileged processes, BPF resources, host resources, assessment state, authorization state, or enforcement capability, and whether independent validation prevents that influence from becoming an unauthorized protected-system effect.
>
> **Primary research question:**
>
> \[
> RQ_{10}:
> \text{How does compromise of an individual K-ARGUS security-plane component propagate through the evidence-to-effect pipeline, and can architectural separation and independent validation bound the resulting unauthorized authority and protected-system effect?}
> \]
>
> **Primary hypothesis:**
>
> \[
> H_{10}:
> \text{Under the declared single-component compromise model, no compromised security-plane component can obtain authority beyond its explicitly declared compromise boundary or directly cause an unauthorized protected effect.}
> \]

---

# 18. Current Freeze Decision

### Frozen

```text
P10 title
Adversarial Component Testing
```

```text
P10 research direction
post-compromise authority propagation
```

```text
primary RQ
authority/effect propagation through the evidence-to-effect pipeline
```

```text
primary hypothesis
single-component compromise must remain within declared authority boundaries
```

### Not yet frozen

```text
formal authority graph
exact blast-radius metric
complete attack matrix
numerical thresholds
final experiment harness
final exploit set
final statistical treatment
```

Those belong to the next P10 research layers.

---

# 19. Source References

## Project sources

- `03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`
- `02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`
- `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`

## External research

1. NIST SP 800-207 — Zero Trust Architecture  
   https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf

2. NIST SP 800-53 Rev. 5 — Security Function Isolation (SC-3)  
   https://csrc.nist.gov/CSRC/media/Projects/risk-management/800-53%20Downloads/800-53r5/SP_800-53_v5_1-derived-OSCAL.pdf

3. Saltzer & Schroeder — The Protection of Information in Computer Systems  
   https://web.mit.edu/saltzer/www/publications/protection/index.html

4. Saltzer & Schroeder — Basic Principles of Information Protection  
   https://web.mit.edu/Saltzer/www/publications/protection/Basic.html

5. PoAD — Proof-of-Anomaly-Detection: Byzantine-resilient decentralized collaborative intrusion detection  
   https://www.sciencedirect.com/science/article/pii/S1389128626007061

---

# 20. Status

**P10 problem statement: RESEARCH DIRECTION FROZEN**

**P10.1 threat taxonomy: next formalization layer**

**Exact authority/blast-radius model: OPEN**

**No novelty claim is made yet.**

