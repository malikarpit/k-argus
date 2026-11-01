# 02 — Core concepts

[Reading guide](README.md) · **Level: Basic** · **Scope: intended design**

The main distinction is between information about the world and permission to change it.

## The vocabulary you need first

| Term | Plain meaning | In our example |
|---|---|---|
| Workload | A program or service being managed | The service attempting a connection |
| Node | A participating machine | The host running that service |
| Observation | Something a source reports observing | A connection attempt occurred |
| Evidence statement | A signed statement with source and context | The report plus its identity and timing information |
| Assessment | An interpretation of available evidence | The activity may indicate a compromise |
| Proposal | A suggested response | Temporarily restrict this workload |
| Capability | A signed permission with explicit limits | Allow a particular action on a named target for a short lease |
| Enforcement | Applying an allowed action | The target applies the permitted restriction |
| Audit result | A record of the outcome | The effect was confirmed, rejected, failed, or remains uncertain |

## Three distinctions to keep

**Authentication and trust:** Authentication helps establish who sent a message. It does not establish that the sender's statement is true.

**Evidence and authority:** Evidence supports reasoning. It cannot, by itself, authorize a privileged action.

**Assessment and execution:** An assessment interprets information. Execution changes the system and belongs behind a separate authority boundary.

## What signing gives us

A digital signature lets a receiver check a statement against an expected signing identity and detect changes to the signed bytes. That is useful provenance and integrity. It does not prove that the source observed the world correctly, that the report is fresh, or that acting on it is safe. Those questions require other checks.

## What “fail closed” means here

When a required admission check cannot establish permission, the system must not grant additional high-impact authority. It must use the specified safe behavior for that situation. Handling an already active restriction also requires explicit recovery policy and knowledge of its effects.

## Follow a sentence as its meaning changes

| Object | Example wording | What it cannot establish alone |
|---|---|---|
| Observation | “This source observed workload W attempt a connection.” | Whether W is compromised |
| Evidence statement | “Here is the signed, attributed record and its context.” | Truth, independence, or permission to act |
| Assessment | “Given these inputs, this hypothesis has this support and uncertainty.” | Privileged authority |
| Proposal | “Consider temporarily restricting W within this scope.” | Approval or a physical effect |
| Capability | “The issuer permits this bounded action on this target until its lease ends.” | The target's present local admission |
| Result | “The adapter attempted the action with this outcome.” | A verified effect unless the effect oracle supports it |

The wording matters. Replacing “reported” with “proved” or “proposed” with “authorized” silently strengthens a claim. Later components must preserve these distinctions even if they use a different schema or programming language.

## Four kinds of identity

The **source** is where a statement originated. The **sender** is the peer that delivered a message; a relay can make sender and origin different. The **subject** is the process or workload described by the statement. The **action target** is the resource a proposed response would affect. They may overlap, but the system must bind them explicitly instead of assuming they are identical.

A report from machine A about a process on machine B does not make A the owner of that process. A capability naming one process must not be rebound to a later process that happens to reuse the same PID. [Data flow](05-data-flow.md) develops the identity binding.

## Contract, schema, invariant, policy

| Word | What it governs | Example |
|---|---|---|
| Schema | How fields and types are represented | A versioned message has a bounded payload |
| Contract | What an interface promises and requires | The receiver checks a signature before admission |
| Invariant | A property that must remain true across allowed changes | A proposal carries zero execution authority |
| Policy | A rule governing an allowed decision or action | This workload may receive only this response class |
| Oracle | How a test checks the actual result | Independently observe that an unauthorized effect did not occur |

Passing schema validation does not prove the full semantic contract. A correctly typed message can still be stale, unauthorized, or contradictory. Likewise, a policy saying an action is allowed does not establish that an adapter applied it correctly.

## A lease, nonce, epoch, and clock solve different problems

A **lease** limits the time during which a permission can be used. A **nonce** contributes to uniqueness or freshness under its protocol. An **epoch** identifies a generation or continuity context. A **sequence number** orders or distinguishes work within a declared context. A **clock** measures time in a particular domain.

These fields are useful only with matching validation and persistence rules. A random value without a checked replay contract is not a replay defense. A stored expiry without a trustworthy clock interpretation is not complete freshness validation. Restarting a process must not reset security state in a way that lets spent or revoked permission become fresh again.

## A diagram of the signed statement boundary

![Evidence payload, signature, verifier, and independent truth and admission questions](diagrams/envelope-integrity.svg)

The envelope separates payload and signatures. A verifier checks bytes against an expected signing identity. Evidence assessment and action admission remain separate responsibilities. A valid signature cannot jump directly to the execution box.

## Common wording corrections

- Say “three deliveries of one original statement” when origin is shared; do not imply three independent observations.
- Say “the peer authenticated” when describing transport; do not imply its report was established as true.
- Say “the action was attempted” until the appropriate effect observation confirms more.
- Say “the target denied admission” when the target vetoes an otherwise signed capability.
- Say “the fixture passed in this environment” when that is the scope of the result.

**Check your understanding:** A valid signature answers an identity/integrity question. Which separate questions remain? Truth, freshness, relevance, and action permission. Which identity names the affected resource? The action target, which must be bound explicitly.

**Sources:** [foundation protocol](../../specs/foundation/06_Evidence_Event_and_Protocol_Specification.md), principles P-03–P-07 and sections 19–24; [Problem 1 invariants](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), section 7.

**Next:** [Architecture](03-architecture.md).

<!-- learning-navigation:start -->
---

[Previous: 01](01-summary.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 03](03-architecture.md)
<!-- learning-navigation:end -->
