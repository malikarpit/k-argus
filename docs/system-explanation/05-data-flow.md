# 05 — Data flow: what moves and what it means

[Reading guide](README.md) · **Level: Intermediate** · **Scope: conceptual contracts, not an exact wire schema**

The end-to-end chapter follows behavior over time. This chapter follows the information passed between responsibilities.

## The seven objects

| Stage | Object | Created by | Meaning and boundary |
|---|---|---|---|
| `O0` | Conceptual observation | Kernel observation layer | Volatile, local kernel observation |
| `O1` | Local normalized record | Observation consumer | Local userspace representation; not sent as mesh evidence |
| `O2` | Evidence statement | Evidence/signing boundary | Signed source-attributed statement; primary evidentiary mesh object |
| `O3` | Assessment or claim | Analytical engine | Interpretation; historical assessment records are append-only |
| `O4` | Action proposal | Analytical planner | Suggested response with zero execution authority |
| `O5` | Capability token | Authorization domain | Limited permission, subject to target admission |
| `O6` | Enforcement result | Target enforcement domain | Recorded result; actual effect still needs the appropriate oracle |

```text
Local observation: O0 → O1 → O2
Analytical reasoning: O2 → O3 → O4
Permission and effect: O4 → O5 → target admission → O6

Peer exchange: O2 → authenticated transport → receiver checks → admitted remote evidence
```

These are semantic stages. They do not imply one socket message per stage or one shared database. The mesh also carries control and other permitted message families; `O2` is not its only frame type.

## Information that must survive the journey

**Identity:** The process anchor combines host boot identity, cgroup identity, process birth time, host PID, and mount namespace. A PID alone can be reused and is insufficient to identify the same process over time.

**Provenance:** Keep the source, observation basis, authentication claim, and applicable attestation references explicit. Remote evidence retains its remote origin after validation.

**Time:** The operating contract binds five coordinates: event entry `t_e`, kernel observation `t_o`, broker receipt `t_r`, processing completion `t_p`, and validity expiration `t_v`. Clock domains and validation rules matter; numbers from different hosts cannot simply be treated as one shared monotonic clock. Freshness and replay checks need more than a wall-clock timestamp.

**Signed bytes:** A published statement keeps its original signed bytes. A correction creates a distinct object referring back to it. Transport or storage transformations must preserve the contract's signed identity.

## Three separate checks

| Check | Question |
|---|---|
| Transport authentication | Which peer is connected? |
| Statement validation | Are the envelope, signature, provenance, and freshness acceptable? |
| Action admission | Is this target permitted to perform this action now? |

Passing an earlier check does not skip the later ones. A delivery acknowledgement also does not establish completed analysis or an enforcement effect.

## Visual object lifecycle

![O0 through O6 lifecycle with a mesh branch at O2 and independent target admission](diagrams/data-lifecycle.svg)

The object labels describe semantic roles. A later object should refer to its supporting history while preserving the original statement. Reassessment adds a historical assessment; it does not rewrite the earlier evidence to make it say something stronger.

## The process anchor, explained field by field

| Coordinate | What it distinguishes | Mistake it helps avoid |
|---|---|---|
| Host boot identity | This boot of this host | Confusing reused numbers across restarts |
| cgroup identity | The managed execution group | Binding work to the wrong resource group |
| Process birth time | This lifetime of a process | Treating a reused PID as the original instance |
| Host PID | The host-visible process number | Ambiguity from local naming alone |
| Mount namespace | The process's filesystem namespace context | Assuming the same path means the same execution context |

![Five coordinates bind one process instance](diagrams/process-anchor.svg)

These fields must follow the canonical contracts, including their exact representation, origin, and validation. The diagram explains why five pieces are carried together. It is not a substitute for checking how a particular runtime obtains them.

## A conceptual evidence card

| Group | Example information to explain | Reader's question |
|---|---|---|
| Statement identity | An opaque statement ID and version | Which exact object are we discussing? |
| Subject binding | The anchored workload/process | What is this report about? |
| Provenance | Origin, observation basis, authentication claim | Who observed or derived it, and how? |
| Occurrence | An attempted operation and its observed fields | What does the source actually report? |
| Time and continuity | Temporal coordinates and applicable epoch/sequence context | When was it observed and can it still be used? |
| Integrity | Signed payload and envelope signatures | Have the protected bytes changed? |
| Relationships | Typed lineage references and other declared links | Which prior objects support or produced this one? |

This is a teaching card, not a JSON or Protobuf schema. It deliberately contains no fabricated operational credentials or complete signed fixture. Consult the [source map](source-map.md) for the exact contract being implemented.

## What a bounded capability needs to express

The canonical authorization model describes a ten-part semantic capability. This table explains the roles; actual field types, encodings, additional bindings, and validation remain in the exact capability schema and PEP contract.

| Semantic part | Plain meaning | Why it matters |
|---|---|---|
| Capability ID | Which particular grant is being discussed | Correlate issuance, use, rejection, and audit |
| Issuer | Which authority granted it | A signature must be tied to an allowed authority context |
| Target | Which exact resource may be affected | Prevent use on a different process, workload, or host |
| Action | Which finite operation is permitted | A generic command cannot be substituted |
| Scope | How far that operation may reach | A workload-scoped permission must not become host-wide |
| Lease | When the permission is valid | Delay and restart cannot extend it implicitly |
| Nonce | The protocol-bound freshness/use context | Prevent repeated unauthorized use under the replay contract |
| Signature | The protected grant and issuer binding | Detect mutation or forgery of the signed operation |
| Blast-radius bound | The maximum permitted impact extent | Keep broader consequences within explicit limits |
| Undo saga | The declared bounded recovery/compensation path | Recovery has an owner and contract rather than an assumed reversal |

An **undo saga** is a controlled sequence of compensation/recovery steps. It is not a universal guarantee that every effect can be erased. Each step needs authority, bounded scope, and an observed outcome under the applicable contract.

The table helps you explain the grant without exposing a real one. It deliberately contains no usable token or secret. A complete target check may also bind epochs, presenter identity, an exact action digest, consequence-certificate references, and current policy context as required by the actual contract. Do not implement a validator using only this teaching table.

## Representation changes must preserve meaning

A message can move from kernel layout to typed record, from serialized bytes to a parsed object, or from one language to another. Each adapter has two responsibilities: reject what its contract cannot safely represent, and preserve the security meaning of what it accepts.

For example, changing a remote source marker into “local” is not harmless formatting. Dropping an expiry or dependency reference changes how downstream consumers may reason. Converting an uncertain claim into an unconditional Boolean strengthens the claim. The [cross-boundary semantics chapter](14-how-the-reasoning-fits-together.md) explains this problem through P9.

## What queues and logs mean in the flow

A queue holds pending work. A journal records a history needed for its owner's recovery or accounting. A checkpoint stores a recoverable snapshot under a declared consistency contract. An audit records attributable events and outcomes. These objects may reference the same evidence ID while representing different obligations.

Persisting a delivery request does not prove it was admitted. Persisting an admission does not prove its assessment was completed. A checkpoint is useful only with validated ownership, boundaries, and replay semantics. Sharing identifiers is not permission for trust zones to share mutable storage.

**Teach it back:** “The system carries an observation through several typed stages. Identity, provenance, freshness, and uncertainty must survive transformations. An analytical object becomes a privileged permission only through explicit authorization and target admission.”

**Sources:** [Problem 1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), sections 3–7; [protocol foundation](../../specs/foundation/06_Evidence_Event_and_Protocol_Specification.md), sections 24–26; [operating contract](../../AGENTS.md), sections 0.3, 4 (Problem 5), and 5.3; [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0004, ADR-0017; [Problem 5](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md), capability/recovery model; [Problem 9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md), sections 2–4.

**Next:** [Components](06-components.md).

<!-- learning-navigation:start -->
---

[Previous: 04](04-end-to-end-system.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 06](06-components.md)
<!-- learning-navigation:end -->
