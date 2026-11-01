# 07 — Security and trust

[Reading guide](README.md) · **Level: Intermediate** · **Scope: required security behavior**

The design assumes an authenticated component can still make a false statement or be compromised. The response is to constrain what each component is allowed to cause.

## A signed lie remains possible

Suppose a peer signs a report claiming that our workload is malicious. A valid signature identifies an accountable source and protects the signed bytes. The receiver still has to preserve the report's provenance, validate it, and assess its relevance. The signature cannot turn the remote report into a local kernel observation or execution authority.

This is the practical meaning of remote provenance non-escalation, `INV-E04`.

## The target has the final admission check

Before a privileged action, the target must establish all required conditions, including:

- The signature belongs to an allowed issuer.
- The capability names this target and the permitted action and scope.
- The lease is still valid and the nonce has not already been spent.
- Local policy, current conditions, safety constraints, and blast-radius limits permit the action.

These checks happen immediately before execution. A valid capability is necessary but is not sufficient to force a target to act. The complete checks and order belong to the canonical authorization contract.

## Keep the response bounded

A temporary, reversible restriction is easier to recover from than an irreversible action. ADR-0024 prioritizes reversible containment such as cgroup freezing where applicable. Freezing can still disrupt dependent services, so reversibility does not remove consequence evaluation or target admission.

The analytical component emits a typed proposal. The enforcement boundary accepts only its finite action catalogue. It must not become an arbitrary privileged command runner.

## How the design addresses common failures

| Failure or attack | Required protection |
|---|---|
| A report is altered after signing | Signature/integrity checks reject the modified statement |
| A valid old message is resent | Freshness and replay controls enforce their contract |
| A peer claims local observation authority | Remote provenance remains remote; it grants no local action authority |
| Analysis is compromised | Separate authorization and target admission still constrain effects |
| One report is copied many times | Derivation and independence reasoning prevent counting copies as independent support |
| The network is partitioned | Uncertainty cannot expand high-impact authority |

This table describes obligations. Testing whether each protection holds requires negative cases and an independent effect oracle.

## Admission as a decision tree

![Target admission decision tree with rejected signature, scope, expiry, nonce, and unsafe local context branches](diagrams/target-admission.svg)

This diagram groups the required questions for learning. It does not prescribe an implementation order or exhaustive validator algorithm. A rejection branch means that this request cannot proceed as a newly permitted action. Existing containment and uncertain effects still follow their separate recovery contract.

## Threats and assumptions

| What could be wrong? | Why ordinary authentication is insufficient | Additional obligation |
|---|---|---|
| The sender lies | The legitimate key signed false content | Keep provenance, uncertainty, and independent support explicit |
| The peer was compromised | Its transport identity can still be valid | Limit the authority granted to incoming evidence |
| The analyst is exploited | Complex input can corrupt reasoning | Separate issuer and target admission; deny privileged self-authorization |
| The operation target changed | A once-valid name can refer to a different instance | Rebind to the exact allowed target and current context |
| Policy or revocation advanced | Old bytes can still verify cryptographically | Check relevant current authorization context |
| The host or kernel is compromised | Local observations and controls may no longer satisfy assumptions | State the threat-model limit; do not claim software defeats every platform compromise |

The project aims to contain the impact of a component compromise within stated assumptions. It cannot honestly promise that every attacker with every level of privilege is harmless. Read [limitations and boundaries](17-limitations-and-open-questions.md) before making a broad security claim.

## Safety is a constraint, not a score to trade away

An apparently effective response may damage availability. For example, freezing a worker that holds a resource can block dependents. The system must consider those effects under the defined model and enforce non-compensatory safety requirements. A high security score does not buy permission to violate a protected invariant.

A minimal-impact response can still be wrong. “Reversible” means there is an intended recovery path, not that the action has zero cost or that undo can be assumed successful. An undo sequence must retain its own bounds and observed result.

## Authority should stay narrow through transformations

Imagine an issuer grants a short restriction for workload W. An adapter must not interpret that as a host-wide isolation request. A relay must not lengthen the lease. A scheduler must not replace W with another resource that shares its name. Each transformation must preserve or attenuate the scope according to its contract; increasing authority needs its own explicit authorization.

These are the sorts of failures that [P9's composition view](14-how-the-reasoning-fits-together.md) addresses. They can occur even when each individual message is correctly signed and each component's unit tests pass.

## Questions a skeptical reviewer should ask

1. Can evidence or a proposal reach an actuator without both authorization and target admission?
2. Can a correctly signed false report grant authority or claim local provenance?
3. Can a replayed or expired capability work after a restart?
4. Can a scope/target change happen after signing or after consequence evaluation?
5. Does an independent oracle observe both allowed effects and the absence of denied effects?
6. Which compromise levels and environmental assumptions remain outside the claim?

Answering these questions requires explicit tests and evidence. The table of required protections is a specification aid; it is not an acceptance result.

**Teach it back:** “The system checks who spoke, what the statement means, what authority was granted, and whether the exact target can safely execute now. These checks answer different questions and are not interchangeable.”

**Sources:** [Problem 1 invariants](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), `INV-E01`–`INV-E07`; [authorization specification](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md); [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0020, ADR-0024; [invariant crosswalk](../requirements/invariants.md); [security foundation](../../specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md), threat classes and architectural limits.

**Next:** [Mesh and recovery](08-mesh-and-recovery.md).

<!-- learning-navigation:start -->
---

[Previous: 06](06-components.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 08](08-mesh-and-recovery.md)
<!-- learning-navigation:end -->
