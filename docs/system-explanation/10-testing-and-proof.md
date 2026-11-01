# 10 — Testing, evidence, and what a result proves

[Reading guide](README.md) · **Level: Advanced** · **Scope: interpreting evidence, not a fresh system acceptance audit**

A good explanation says what the system is intended to do and separately identifies the evidence that demonstrates behavior. A diagram, specification, or passing source check cannot substitute for running the actual path.

## Five evidence levels

| Level | Meaning | Main limit |
|---|---|---|
| E1 | Implemented and builds | Building does not establish correct behavior |
| E2 | Functionally tested at local/component scope | Components may still be disconnected or fail in combination |
| E3 | End-to-end verified in a declared testbed | Applies to that path, revision, and environment |
| E4 | Controlled, repeated runs with recorded artifacts | Requires a frozen protocol and measurement discipline |
| E5 | Comparative research with valid baselines and oracles | Claims remain limited by assumptions and uncertainty |

These evidence levels differ from the containment action tiers E0–E5. Always name which scale you mean.

## Use an independent oracle

An oracle is how a test establishes the expected or actual result. For containment, “the enforcer logged success” is weaker than an independent check of the actual restricted behavior. For a denied capability, observe that the unauthorized effect did not occur as well as the rejection reason.

Test rejection and recovery alongside the valid path: malformed inputs, forged or revoked identities, stale/replayed work, resource pressure, contradictory ancestry, reordered delivery, restart, and out-of-scope actions.

## Read result labels literally

- **PASS:** the stated check passed for its declared scope.
- **FAIL:** the stated check ran and failed.
- **SKIPPED:** the suite explicitly skipped it; include the reason.
- **BLOCKED:** a required condition prevents the check or acceptance.
- **NOT_RUN:** no execution evidence was collected for that check.

A source scan can establish that a file or invariant token exists. It does not prove a formal theorem, active OS isolation, kernel behavior, or whole-system safety. Namespace-based mesh checks also need to be distinguished from independent-host qualification.

## Where to find status

Use the [release decision](../../RELEASE_DECISION.json), dated [project-state records](../project-state/), and their referenced raw evidence. Check the record's date, commit/source hashes, environment, commands, and stated exclusions before reusing a result.

On 30 October 2026, the inspected release-decision file records `RELEASE_BLOCKED` / `NO_GO`, with its own evaluation timestamp of 22 October 2026. This is a description of that recorded decision, not a new release adjudication. Historical checkpoint READMEs can lag ongoing work.

Creating this explanation folder does not close ADR-0018 holds, x86_64 qualification, or other runtime/release gates. It does not establish that every illustrated path currently operates end to end.

## A ladder of increasing claims

![Evidence ladder from source/build through component, end-to-end, repeated, and comparative evidence](diagrams/evidence-ladder.svg)

Moving upward requires new evidence. Combining many component passes does not automatically produce an end-to-end pass. Repeating an invalid experiment does not make it controlled research. Comparing different workloads does not establish a fair performance advantage.

## The test layers in practical terms

| Layer | Plain-language question | Example for this project |
|---|---|---|
| L0 — Static/format | Are required structures present and conventions checked? | Link/structure check; compiler or linter checks |
| L1 — Unit/domain | Does a small rule behave correctly? | One expiry decision or identity comparison |
| L2 — Property/fuzz | Does a property survive many difficult inputs? | Malformed envelopes and size boundaries |
| L3 — Component | Does a module work with real local dependencies? | Loader or receiving component |
| L4 — Integration | Does an actual boundary between components work? | Real local IPC/schema/key handoff |
| L5 — End to end | Does the declared real chain reach its intended result? | Observation to admitted effect in the stated testbed |
| L6 — Adversarial | Do malicious inputs fail to bypass a boundary? | Forged, replayed, or out-of-scope requests |
| L7 — Fault/recovery | Do interruptions preserve security meaning? | Crash/restart, partition, reordered delivery |
| L8 — Performance | Are costs measured under a declared workload? | Latency distribution, loss, CPU, resident memory |
| L9 — Deployment | Does the package work in a clean target environment? | Install, upgrade, rollback, isolation checks |

Evidence level and test layer describe different things. A unit test may be excellent at its scope while providing no evidence of a deployed kernel hook. A static invariant token check belongs to source integrity, not a completed formal proof.

## Design an experiment before interpreting the output

| Experiment part | Why it is needed |
|---|---|
| Question and acceptance condition | Defines exactly what success or failure means |
| Source/configuration identity | Ties the result to the code and settings used |
| Environment and architecture | Limits where the result can be applied |
| Input/workload and timing | Makes the conditions repeatable and prevents hidden changes |
| Independent oracle | Checks the actual expected or prohibited outcome |
| Negative cases and fault schedule | Exercises the boundary rather than only the happy path |
| Raw outputs and artifact hashes | Preserve evidence for inspection and reruns |
| Analysis and exclusions | Keep the conclusion within the observed scope |

For example, to test an expired capability, define the clock context, token expiry, exact target, requested action, and independent absence-of-effect check. A log saying “expired” is useful, but a bypass that still performs the effect would invalidate the intended conclusion.

## Historical evidence has a revision boundary

A source fix changes what code a prior result applies to. A new source hash alone also cannot establish that a cached native test binary was rebuilt. Native test validation needs a trustworthy build/execution chain. Record the relevant build context and confirm the intended test actually ran before claiming the changed behavior passed.

Likewise, an ARM-based host result is not x86_64 qualification. Ten local network namespaces can test many transport behaviors while sharing one host/kernel; they do not establish independence of ten physical hosts. These are useful scoped tests whose limits must remain explicit.

## Reader checks versus engineering checks

This handbook itself can be checked for links, diagrams, table structure, accessibility, local-only resources, and reader comprehension. Passing those checks establishes documentation quality within that scope. It does not promote the illustrated architecture to E3 or close runtime/security/performance gates.

See [limitations](17-limitations-and-open-questions.md) for a language guide to honest claims and [performance](18-performance-and-resources.md) for measurement pitfalls.

## Questions to ask about any claimed success

1. What exact behavior was tested, and with which independent oracle?
2. Which source revision, configuration, and environment were used?
3. Were real boundaries exercised or were they replaced with fixtures?
4. Which negative cases, resource limits, and recovery paths were included?
5. Where are the raw outputs, exclusions, and remaining blockers?

**Sources:** [operating contract](../../AGENTS.md), sections 6–8; [quality and testing blueprint](../../specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md); [traceability and done](../../specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md); [verification scope](../project-state/verification-scope.md).

**Next:** [Glossary and FAQ](11-glossary-and-faq.md), or use the [source map](source-map.md) for a deeper topic.

<!-- learning-navigation:start -->
---

[Previous: 09](09-advanced-concepts.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 11](11-glossary-and-faq.md)
<!-- learning-navigation:end -->
