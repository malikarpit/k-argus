# 13 — The P1–P13 problem atlas

[Home](README.md) · **Level: intermediate to advanced** · **Prerequisites:** [core concepts](02-core-concepts.md), [end-to-end flow](04-end-to-end-system.md) · **Scope: conceptual map of specifications, not implementation completion**

The numbered problems divide one large question into smaller ones: how can a system reason and act on partially untrusted information without granting unjustified authority or causing unsafe effects? A frozen specification defines the problem and required properties. It does not prove its implementation is complete.

## The complete map in everyday language

| Problem | The question | Why it cannot be skipped |
|---|---|---|
| P1 — Evidence semantics | What exactly does a statement mean? | Later reasoning needs a stable meaning and provenance |
| P2 — Scoped independence | How much separate support is available? | Copies and correlated reports can manufacture apparent support |
| P3 — Dependency projection | How do relationships become usable metrics without losing meaning? | Information overlap and common failure risk are different |
| P4 — Consequence evaluation | What could a proposed action cause? | Stopping a threat can also disrupt dependencies |
| P5 — Capability authorization | Who may permit which bounded action, and how is use checked? | A recommendation must not become unchecked authority |
| P6 — Distributed state | How do nodes preserve identity, conflict, freshness, and history? | Networks reorder, duplicate, partition, and recover |
| P7 — Safety composition | How do the local protections fit into a safe end-to-end path? | Correct-looking components can still compose unsafely |
| P8 — Safe adaptation | How may policy evolve against an adapting adversary? | Learning can be poisoned or destabilize behavior |
| P9 — Global semantics | Does security meaning survive every transformation? | Dropped context can silently strengthen authority or certainty |
| P10 — Adversarial testing | What happens when a component or input is malicious? | Happy-path tests do not establish security boundaries |
| P11 — Fault testing | What happens during delays, partitions, crashes, and exhaustion? | Failure cannot be allowed to expand authority |
| P12 — Performance | Can the system meet resource and latency constraints? | An overloaded security path can become an availability risk |
| P13 — Research evaluation | Which claims are supported by reproducible comparative evidence? | Results need fair baselines, oracles, and honest uncertainty |

![Problem map separating semantic and safety specifications P1-P9 from empirical validation P10-P13](diagrams/problem-atlas.svg)

The map groups responsibilities. It is not a runtime call graph, and it does not mean the research problems are separate daemons. Several problems constrain the same boundary from different angles.

## P1: define evidence before using it

An evidence statement records an attributed observation or declared basis. It is distinct from an assessment, proposal, or capability. Its origin, signed identity, and historical bytes must stay explicit. Corrections add history rather than silently rewriting the original statement.

The practical example is the connection report: the source reports an attempted operation. It does not embed “therefore malicious” or “therefore freeze it” into the evidence object. Remote origin must not become local observation authority through receiving or relaying.

Read [Problem 1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), especially sections 3 and 7; return to [data flow](05-data-flow.md) for a readable object map.

## P2: assess independent support within a scope

Independence is not a permanent badge on a sensor. It is assessed for a hypothesis and declared context. Evidence can share lineage, measurement mechanisms, inputs, trust boundaries, or failure risks. Missing knowledge is not proof of independence.

The qualitative assurance layer governs the meaning; quantitative effective support is derived beneath it. This is why counting matching peers or copying a statistical correlation method without its semantic assumptions is insufficient.

Read [Problem 2](../../specs/core-problems/02_Problem_2_Independence_Definition.md) and [advanced concepts](09-advanced-concepts.md). The ADR-0018 rules and holds remain in force.

## P3: project relationships without mixing different risks

Two reports can repeat the same information while being stored on different hosts. Conversely, two distinct observations can share one compromised host. Informational redundancy and common failure/compromise coupling need distinct treatment. P3 also carries uncertainty about those relationships into the usable representation.

Think of P3 as a disciplined bridge from relationship facts to the metrics downstream reasoning needs. The bridge must not invent certainty when an edge is missing or collapse a directional information question into an unrelated symmetric one.

Read [Problem 3](../../specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md), then [how reasoning fits together](14-how-the-reasoning-fits-together.md).

## P4: evaluate intervention, including inaction

A proposed response changes a live system. Freezing the worker can affect queues, retries, capacity, and dependents. A proper intervention model changes the relevant mechanisms and follows their effects; deleting a graph node is not equivalent.

Doing nothing is also a path with possible harm. The model must represent both response costs and continued-threat risk without treating safety as a penalty that can be bought away by a higher score. Consequence results depend on model context and uncertainty.

Read [Problem 4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md), [the worked example](12-worked-example.md), and [performance/resources](18-performance-and-resources.md).

## P5: turn only permitted proposals into constrained authority

A proposal carries zero execution authority. A capability binds a particular permitted operation to its target, scope, lease, replay context, and constraints under the exact contract. The target independently checks use immediately before execution.

The problem also includes recovery and undo obligations. An expired grant cannot be revived because a queue was restored. A broader action cannot be substituted under a narrower approval. An already attempted effect needs its own outcome and reconciliation history.

Read [Problem 5](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) and [security/trust](07-security-and-trust.md).

## P6: maintain distributed state without erasing conflict

Nodes can disagree, disconnect, and receive work in different orders. P6 distinguishes physical, epistemic, normative, and intentional planes, preserves contradictory support, and keeps identity/freshness context explicit. Last-write-wins does not settle truth merely because one message arrived later.

A durable message is only one part of state. Rebuilding admissible, current security meaning after interruption requires coordinated validation of the relevant histories under their owners.

Read [Problem 6](../../specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md), [mesh/recovery](08-mesh-and-recovery.md), and the four-plane section of [reasoning](14-how-the-reasoning-fits-together.md).

## P7: compose safety across the chain

It is possible for a sender to satisfy one local rule while a receiver interprets its output too strongly. Safety composition asks how assumptions and guarantees fit together so the whole chain preserves its protected properties. Target sovereignty remains essential: a remote decision cannot override a valid local veto.

The formal supporting machinery is more detailed than an architectural drawing. Read it when you need the exact composition assumptions, proof bases, and invariant obligations. An explanatory diagram does not discharge them.

Read [Problem 7 master](../../specs/core-problems/07_Problem_7_Master_Specification.md) and [Problem 7 detailed specification](../../specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md).

## P8: allow learning without handing it unrestricted control

Attackers adapt, so a fixed policy may become less effective. But changing a policy can introduce new risks or be influenced by poisoned feedback. P8 separates candidate adaptation from active policy and places safety constraints before optimization.

Dwell times, hysteresis, influence control, and bounded evaluation help constrain changes. They do not make an inferred adversary strategy certain. A candidate cannot become the active champion merely because it produced a promising score.

Read [Problem 8](../../specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md), especially the P4/P8 distinction and policy-update safety gate.

## P9: preserve meaning through every representation

If a downstream adapter drops an expiry, changes the target, hides untrusted provenance, or converts uncertainty into certainty, the final operation may be unsafe even with valid signatures. P9 asks whether identity, scope, authority, uncertainty, freshness, policy lineage, and effect binding remain continuous through the loop.

A “service started” event must not become “threat eradicated.” A model evaluation must not become a universal safety theorem. A candidate policy must not become active by implication. These are semantic errors, not merely formatting defects.

Read [Problem 9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md), sections 2–4, and [limitations](17-limitations-and-open-questions.md).

## P10–P13: turn claims into experiments

| Campaign | Main emphasis | A representative question |
|---|---|---|
| [P10](../../specs/core-problems/10_Problem_10_Adversarial_Component_Testing.md) | Adversarial components and inputs | Can a compromised analytical source bypass target authority? |
| [P11](../../specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md) | Faults, partitions, restart, exhaustion | Is obsolete permission still rejected after interruption? |
| [P12](../../specs/core-problems/12_Problem_12_Performance_and_Scalability.md) | Cost, latency, throughput, growth | Are budgets met under a declared realistic workload and loss rate? |
| [P13](../../specs/core-problems/13_Problem_13_Empirical_Research_Evaluation.md) | Reproducibility, comparisons, falsification | Does the claimed advantage survive valid baselines and independent reruns? |

The campaign specifications define what evidence should be collected. A completed specification package is not a completed campaign. Actual runs need source/environment identity, raw artifacts, validity checks, independent oracles, analysis, and bounded claims.

## Use the map in conversation

For “what happened?”, start with P1. For “how much support?”, P2–P3. For “what could the response break?”, P4. For “who may do it?”, P5 and P7. For “what if nodes disagree or restart?”, P6. For “what if the attacker learns?”, P8. For “did meaning survive the whole loop?”, P9. For “how do we demonstrate it?”, P10–P13.

**Check your understanding:** Which problem makes peer voting insufficient? P2's scoped support model and the accepted rejection of voting on truth. Which problem checks whether a transformed proposal silently gains authority? P9, together with P5/P7's authority and safety contracts.

**Next:** [How the reasoning fits together](14-how-the-reasoning-fits-together.md). Exact names, versions, and specification status are in the [core-problem registry](../../specs/core-problems/README.md).

<!-- learning-navigation:start -->
---

[Previous: 12](12-worked-example.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 14](14-how-the-reasoning-fits-together.md)
<!-- learning-navigation:end -->
