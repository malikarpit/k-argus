# 08 — Mesh cooperation and recovery

[Reading guide](README.md) · **Level: Intermediate** · **Scope: intended distributed behavior**

A mesh lets machines exchange evidence while retaining local validation and local control. Sharing information does not create shared permission to act on every node.

## From node A to node B

1. Node A creates an evidence statement with its original source identity and signed bytes.
2. The transport authenticates the peers and carries a bounded message.
3. Node B applies the receiving contract, including applicable integrity, identity, freshness, replay, and resource checks.
4. Admitted remote evidence can contribute to B's analysis while retaining remote provenance.
5. Any action on B still requires authorization and B's independent target admission.

Relaying a statement must preserve its original meaning and signed identity. Receiving a copy through another route does not make it a new independent observation.

## Delivery is only one milestone

```text
Sent → Received → Admitted → Assessed → Proposed → Authorized → Applied → Effect confirmed
```

These are explanatory milestones, not a prescribed wire state machine. A receipt or acknowledgement proves only its documented milestone. It cannot stand in for completed assessment or confirmed containment.

## Failures worth understanding

| Situation | What the design must account for |
|---|---|
| Duplicate delivery | Detect replay/duplication without creating extra authority or support |
| Delayed or reordered messages | Check validity and preserve temporal/dependency semantics |
| Disconnected peer | Bound retained work; do not expand authority because information is missing |
| Receiver crash and restart | Recover validated history and security state consistently |
| Storage or queue exhaustion | Enforce limits and record rejected or unavailable work |
| Uncertain action outcome | Preserve uncertainty and reconcile with observed effects before unsafe follow-up |

## Persistence is not complete recovery

A durable queue can preserve a delivery attempt. Complete recovery may also require replay protection, evidence identity, admission history, assessment state, and action/audit state. Each belongs to its owning process and contract. One restored file does not prove that the whole security pipeline resumed consistently.

Repeated failures must not silently erase the original failure record. Recovery evidence should include the crash point, restored state, rejected stale work, and independently observed outcome.

## A relay must not become a new origin

![One original statement travels by two routes and remains one source of evidentiary support](diagrams/mesh-provenance.svg)

Suppose node A creates a statement, node B relays it, and node C receives both a direct and relayed copy. C may have two delivery histories. That does not create two independent original observations. Preserving the original signed identity, origin, and relevant freshness context is essential to avoid double-counting or provenance escalation.

## Three different “once” questions

| Question | What must be distinguished |
|---|---|
| Was this message delivered before? | Transport/delivery duplication |
| Was this evidence admitted before? | Semantic identity and receiving/replay history |
| Was this authorized action already used? | Target-side capability nonce, execution, and idempotency history |

One duplicate filter cannot be assumed to answer all three questions. The relevant owners and persistence rules must remain explicit. Delivery retries can be useful without making repeated authorization use acceptable.

## Recovery is a state transition with proof obligations

![Conceptual recovery states: running, interrupted, restoring, validated recovery, and unresolved hold](diagrams/recovery-state.svg)

This is a learning state model, not the implementation's exact state enum. It shows why “the process started again” is only an intermediate observation. The system still needs to validate retained work, rebuild the required state, reject obsolete authority, and account for effects that may have happened before the interruption.

## Crash windows explained with one request

Consider a request that was received just before power loss. Several situations are possible: the bytes were never durably stored; the evidence was admitted but not assessed; assessment completed but publication did not; authorization was issued but never used; or an effect occurred before the result was recorded.

Each situation needs its own recovery evidence. Blindly replaying everything could duplicate actions. Discarding everything could lose important history. Declaring everything complete could fabricate results. Durable receiving, replay protection, completion records, target execution history, and independent effect checks must agree within their contracts.

## Partitions do not settle truth

A partition means some peers cannot communicate. A local node may have stale, incomplete, or conflicting information. The absence of a newer report does not prove a workload safe, and a majority of reachable peers does not make a dependent report true. The design keeps explicit uncertainty and cannot expand high-impact authority because communication failed.

When links heal, delayed work still needs freshness, replay, and semantic validation. Reconnection is not permission to accept expired capabilities or erase conflicts. Recovery must account for what changed while the nodes were separated.

## Bounded retention is part of correctness

Keeping every pending message forever would eventually exhaust memory or storage. The system needs declared limits, retention/expiry behavior, and visible failures. Dropped, expired, or rejected work must not be confused with completed work. Performance and security meet at this boundary: an unbounded retry queue is both an availability risk and an obstacle to trustworthy results.

Use [performance and resources](18-performance-and-resources.md) for queue examples and [deployment and operations](15-deployment-and-operations.md) for the lifecycle view. The [worked example](12-worked-example.md) includes a crash-after-action branch.

**Check your understanding:** Does successful peer delivery prove that the target enforced a restriction? No. Admission, assessment, authorization, execution, and effect verification are separate milestones. Does a restart erase a spent nonce? It must not resurrect authority; the actual persistence/recovery contract needs to establish that behavior.

**Sources:** [roadmap](../../specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), ENG-06 and ENG-11; [distributed state specification](../../specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md); [failure and partition specification](../../specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md); [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0006, ADR-0008, ADR-0019, ADR-0020.

**Next:** [Advanced concepts](09-advanced-concepts.md).

<!-- learning-navigation:start -->
---

[Previous: 07](07-security-and-trust.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 09](09-advanced-concepts.md)
<!-- learning-navigation:end -->
