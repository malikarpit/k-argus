# 16 — Explain the project to somebody else

[Home](README.md) · **Level: any, after the core chapters** · **Scope: presentation and self-study artifact**

The aim is understanding you can transfer. You should be able to choose the right level of detail, follow a concrete example, answer challenges, and keep design claims separate from validation evidence.

## The 30-second explanation

“K-ARGUS is a Linux-first security system designed to reason about activity on one or more machines and apply carefully bounded responses. It separates observations, evidence, analysis, permission, and target execution so a suspicious report cannot directly become a privileged action. The target checks permission and local safety immediately before acting, and the result needs independent verification.”

Then add the evidence boundary: “That describes the intended architecture; the current readiness claim depends on the recorded tests and open gates.”

## The two-minute explanation

“Imagine a service starts a process that attempts an unexpected connection. A kernel observation captures relevant activity, and the observation boundary forms source-attributed signed evidence. Signing helps establish origin and integrity, but the source can still be wrong, and duplicate reports can come from one original observation.

“The analytical core relates the evidence, its dependencies, and uncertainty. It may assess a threat and propose a response, but it has zero actuation authority. Before requesting a response, the design considers how that response could affect dependent workloads, queues, or retries.

“A separate authorization domain may issue a narrow, short-lived capability under policy. The target then independently checks the exact permission, target, scope, freshness, replay context, and local safety before any operation. An effect observation and audit record account for what actually happened. Network partitions and restarts must not create new authority or resurrect expired grants.”

## A ten-minute presentation outline

| Segment | What to explain | Visual or example | Question to ask your listener |
|---|---|---|---|
| 1 — Purpose | Acting on incomplete/false reports can harm healthy services | [Summary](01-summary.md) | Why is a report not enough to trigger an action? |
| 2 — Vocabulary | Observation, evidence, assessment, proposal, capability, effect | [Concept table](02-core-concepts.md) | Which item first contains permission? |
| 3 — Architecture | Four zones and distinct target admission | [Trust zones](diagrams/trust-zones.svg) | Can analysis authorize itself? |
| 4 — One event | Walk through the worker example | [Sequence](diagrams/end-to-end-sequence.svg) | Where could the path legitimately stop? |
| 5 — Distributed concerns | Copies, remote provenance, partition, restart | [Mesh provenance](diagrams/mesh-provenance.svg) | Are two relay paths two observations? |
| 6 — Consequences | A reversible freeze can still disrupt dependents | [Dependency graph](diagrams/dependency-impact.svg) | What might happen to queued jobs? |
| 7 — Proof | Test levels, independent effects, open gates | [Evidence ladder](diagrams/evidence-ladder.svg) | What did a component pass actually demonstrate? |

The segment times are presentation planning, not project completion estimates. Adjust them to your audience's knowledge.

## A deeper discussion route

For 30–45 minutes, add [the P1–P13 atlas](13-research-problem-atlas.md), [state and reasoning](14-how-the-reasoning-fits-together.md), [deployment](15-deployment-and-operations.md), and [performance](18-performance-and-resources.md). Show the corresponding diagram first, explain its meaning in ordinary language, then introduce exact terms. Put formulas after the reason they are needed.

The distinction between action selection and policy adaptation is a good advanced example. P4 chooses a response under the current policy; P8 proposes how policy might change under gates. Neither lets a learning result bypass target authority.

## Tailor the explanation to the listener

| Audience | Start with | Add when useful | Preserve in every version |
|---|---|---|---|
| No technical background | Reports can be wrong; acting can cause harm | Sensor/analyst/permission/target analogy | Evidence is not authority |
| Software developer | Object lifecycle and process boundaries | Schemas, IPC, replay/recovery ownership | Code organization does not prove isolation |
| Security engineer | Threat assumptions and authority boundaries | Forged/signed-false inputs, scope binding, effect oracles | A signature does not establish truth |
| Distributed-systems reader | Message milestones and continuity | Reorder, partition, replay, durable completion | Delivery is not execution |
| Research reviewer | Question, baseline, protocol, oracle, validity envelope | P10–P13, uncertainty, reproducibility | A result cannot exceed its evidence scope |
| Operator | Readiness, failures, current policy, effects | Runbooks, lifecycle, counters, reconciliation | Startup does not establish validated recovery |

## Questions you should be ready to answer

**Why not use a majority vote?** Peer counts can repeat shared or compromised sources. The accepted design assesses scoped independence and rejects voting on truth as a substitute for evidence reasoning.

**Why sign evidence if signatures do not prove truth?** Identity and integrity still matter. They make the statement attributable and protect its signed bytes while other checks evaluate validity, context, and use.

**Why do target checks repeat issuer checks?** The target's state can change while a grant is in flight, and the target must retain local sovereignty. Necessary issuer permission is not sufficient to force execution.

**Why model the consequences of stopping a suspicious service?** The response may disrupt healthy dependents, amplify retries, or violate availability constraints. Continued threat risk also matters, but cannot waive protected constraints.

**What is novel or better than another product?** Describe the project's research hypotheses and architecture, then refer to the prior-art/comparability and P13 evidence. Do not invent comparative results or turn an architectural aspiration into a measured superiority claim.

**Does the current source implement all of this?** The handbook explains intended design. Read current source and dated acceptance evidence for each path; the [proof chapter](10-testing-and-proof.md) and [limitations](17-limitations-and-open-questions.md) explain that boundary.

## Self-assessment rubric

| Skill | Ready when you can do this without reading a script |
|---|---|
| Purpose | Describe the unreliable-report and unsafe-response problem |
| Vocabulary | Distinguish all O0–O6 roles in an example |
| Architecture | Identify who observes, analyzes, authorizes, admits, and verifies |
| Security | Explain a signed lie, replay, wrong target, and local veto |
| Distribution | Separate delivery, admission, analysis, execution, and effect |
| Consequences | Name one dependency and one inaction risk |
| Recovery | Explain why process restart cannot resurrect spent permission |
| Evidence | Identify the oracle, environment, revision, and exclusions for a claim |

If one row is difficult, follow its linked chapter before adding more advanced terminology. Your explanation is stronger when you can answer a simple counterexample than when you can recite many acronyms.

## Reusable whiteboard exercise

Draw seven boxes: observation, record, evidence, assessment, proposal, capability, result. Add a target-admission gate between capability and result. Add a peer arrow only through the appropriate receiving boundary. Mark which boxes carry information and where permission first appears. Then ask what happens if the capability expires during delivery or the process identity changes.

Finish by asking the listener to explain the example back in their own words. Correct any substitution of report for truth, proposal for permission, delivery for completion, or startup for recovery.

**Sources:** This page synthesizes the linked chapters; exact contracts are in [the source map](source-map.md). The writing/teaching approach and its public primary sources are recorded in [the writing guide](writing-guide.md).

**Next:** [Limitations and open questions](17-limitations-and-open-questions.md).

<!-- learning-navigation:start -->
---

[Previous: 15](15-deployment-and-operations.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 17](17-limitations-and-open-questions.md)
<!-- learning-navigation:end -->
