# 04 — The end-to-end system

[Reading guide](README.md) · **Level: Intermediate** · **Prerequisite:** chapters 01–03 · **Scope: illustrative design walkthrough**

Follow one workload from an observed occurrence to a recorded response. The process start and connection attempt are separate occurrences; relating them requires explicit identity and analytical support.

## Walkthrough

Keep this compact recap nearby: **O0** observation → **O1** local record → **O2** evidence → **O3** assessment → **O4** proposal → **O5** limited capability → **target admission** → **O6** enforcement result. Permission first appears at O5; an actual effect still needs its appropriate observation. The detailed [data-flow table](05-data-flow.md) is the reference version.

1. **Observe activity.** A Linux hook captures relevant process or connection information. The kernel observation belongs to stage `O0`.
2. **Build a local record.** The observation broker checks structure and bounds and forms a normalized local record, `O1`.
3. **Create evidence.** The evidence boundary binds source, identity, timing, and provenance, then constructs the signed statement, `O2`. The report describes the occurrence; it does not contain a verdict of maliciousness.
4. **Deliver and validate.** Evidence can enter local analysis or be exchanged with peers. Receiving paths independently check their applicable contract, identity, signature, freshness, and replay requirements. Raw `O0` and local `O1` objects are not mesh evidence objects.
5. **Assess the situation.** The analytical engine relates admitted evidence, keeps contradictory information visible, and produces an assessment, `O3`. Several reports copied from one origin must not become several independent confirmations.
6. **Consider a response.** The planner evaluates a bounded response and its possible effects on dependent workloads. A suggested response is an action proposal, `O4`, with no execution authority.
7. **Evaluate permission.** The authorization domain checks policy, scope, target, supporting references, and applicable constraints. A permitted request can produce a capability, `O5`, with a limited action and lifetime.
8. **Recheck at the target.** The target policy enforcement point checks the capability and current local conditions immediately before execution. A remote issuer cannot override the target's rejection.
9. **Apply and verify.** An admitted action uses a finite, scoped adapter. The system records the enforcement result, `O6`, and verifies the effect using an independent observation where required. An attempted action and a confirmed effect remain different outcomes.

## Why the path may stop

| Situation | Meaning |
|---|---|
| Evidence is malformed or stale | It does not pass the applicable receiving boundary |
| Assessment finds insufficient support | The system may retain information without proposing containment |
| Proposed response could harm dependencies | The proposal must be constrained or rejected under the safety rules |
| Policy denies the proposal | No valid capability is issued for it |
| Capability expires before use | The target rejects it |
| The target cannot establish a safe admission | No additional high-impact authority is granted |
| An action starts but its effect is unclear | The outcome remains partial or unknown and needs reconciliation |

## What the example establishes

It explains the intended chain of responsibilities and object types. It is not an executed demonstration. A complete test needs real process boundaries, the actual communication path, target admission, and an independent effect oracle. See [testing and proof](10-testing-and-proof.md).

## The same scenario as a conversation between components

![Sequence of observation, evidence, assessment, proposal, authorization, target check, and independent effect observation](diagrams/end-to-end-sequence.svg)

Read each row as an interaction and time moving downward. The capability arrives after authorization, and the target checks it before an operation. The final observation checks the effect rather than assuming a request completed successfully. This is a conceptual sequence; real implementations can queue or parallelize work while preserving the security boundaries.

## Decision diary for our fictional workload

| Step | Information now available | Question still open |
|---|---|---|
| A process-start event is captured | A source observed a start with a bound identity | Is this process relevant to the later connection? |
| A connection-attempt event is captured | A particular anchored workload attempted an operation | Was it allowed, successful, or suspicious in context? |
| Signed evidence is admitted | The statement passed its applicable receiving checks | Is its content reliable and sufficient for this hypothesis? |
| Evidence is related to other activity | Typed relationships and possible contradictions are available | Are support sources dependent, and what uncertainty remains? |
| A temporary response is proposed | A specific target, action, and consequence evaluation are available | Does policy permit this exact response? |
| A capability is issued | Limited issuer permission exists | Can the target safely admit this use now? |
| The adapter reports an attempt | An execution outcome has been recorded | Did the intended effect happen within scope? |
| An independent effect check completes | A scoped observation supports the actual result | Is follow-up or recovery required? |

This diary is useful when debugging a pipeline. Find the last independently established milestone, then investigate the next one. Do not jump from “messages were exchanged” to “the full response loop works.”

## What a safe “nothing happened” result means

There are several legitimate endings. The evidence might describe normal behavior. The analytical engine might preserve uncertainty. Policy might reject the action. The target might veto the capability. These outcomes are not interchangeable, but each can be the correct result under its contract.

There are also incorrect endings: work silently disappearing from a queue, a validly rejected report being treated as admitted later, or an adapter claiming success without performing the effect. The distinction depends on explicit outcomes and independent observations.

## A changed target while a proposal is in flight

Suppose the original process exits before a capability arrives. Later, the OS assigns the same numeric PID to a different process. A capability for the old instance must not authorize an operation on the new one. The process anchor and immediate target revalidation help bind the intended instance. This is why a PID is an identifier component rather than the complete identity.

Similarly, the workload's dependencies, policy epoch, or recovery status may change during delivery. Authorization performed earlier cannot establish every fact at execution time. The exact local admission contract determines what must be rechecked.

## What happens after a response

A response can need expiry, undo, reconciliation, or further observation. Those are controlled lifecycle steps, not a reason to erase the original event or invent a clean outcome. A completed restriction does not automatically prove the threat is gone. A service restarting does not prove the attacker's foothold was removed.

Follow the [worked example](12-worked-example.md) for explicit accepted, denied, and uncertain branches. Use [deployment and operations](15-deployment-and-operations.md) to understand the running process view and [the proof chapter](10-testing-and-proof.md) to decide which paths a test has demonstrated.

**Check your understanding:** At which stage does permission appear? At `O5`, following authorization. The target still has to admit its use. What does an `O6` record establish? Its recorded execution outcome, with stronger effect claims requiring the appropriate independent oracle.

**Sources:** [Problem 1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), section 3; [roadmap](../../specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), ENG-02–ENG-11; [authorization specification](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md); [safety composition](../../specs/core-problems/07_Problem_7_Master_Specification.md).

**Next:** [Data flow](05-data-flow.md).

<!-- learning-navigation:start -->
---

[Previous: 03](03-architecture.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 05](05-data-flow.md)
<!-- learning-navigation:end -->
