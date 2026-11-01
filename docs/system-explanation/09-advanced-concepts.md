# 09 — Advanced concepts without starting with equations

[Reading guide](README.md) · **Level: Advanced** · **Prerequisite:** chapters 04–08 · **Scope: conceptual introduction**

These ideas explain why the system does more than collect alerts. Read the plain explanation first, then use the linked specification when you need exact definitions.

## Graphs: relationships matter

A graph represents things and their relationships. A process, service, or evidence statement may be connected to other objects through typed relationships. The type matters: deriving one report from another does not establish that the reported physical event caused a second event.

A directed acyclic graph, or DAG, allows dependencies to be evaluated in an order without cycles. The design uses explicit graph semantics; a convenient arrow in a drawing is not enough to justify a causal conclusion.

Read more: [Problem 3: dependency metric projection](../../specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) and [Problem 4: consequence evaluation](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md).

## Independence: ten copies are not ten confirmations

If ten reports repeat one original observation, there is less independent support than ten separate observations might suggest. The effective evidence quantity, `N_eff`, reasons about support under dependence. Independence is scoped to a particular hypothesis, target, context, and time window. Two reports useful for one question may not be independent for another.

The accepted approach combines qualitative semantic assurance with quantitative reasoning. The exact mathematical definitions and admissibility rules remain essential; this analogy is not an implementation formula. ADR-0018's proof and qualification holds remain governed by their existing records.

Read more: [Problem 2: scoped independence](../../specs/core-problems/02_Problem_2_Independence_Definition.md) and [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0018 and ADR-0021.

## Counterfactual evaluation: consider the response before applying it

Ask: “If we freeze this workload, what could happen to the service that depends on it?” The model must represent the intervention and the consequences it can propagate. Simply deleting a node from a graph may hide queues, retries, or cascading failures.

The result can support a consequence certificate explaining the predicted effects and constraints. A prediction remains model-dependent; it neither guarantees the actual outcome nor grants execution authority.

Read more: [Problem 4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) and [process/dependency pipeline](../../specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md).

## Contradictions: retain disagreement

Two sources may disagree about a workload. The state model keeps contradictory support explicit instead of silently letting the latest message erase the earlier one. A newer timestamp alone does not resolve truth. Physical state, knowledge, policy, and intent are distinct planes.

Read more: [Problem 6](../../specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) and ADR-0019 in the [decision register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md).

## Reconciliation: compare intended and observed state

An intended restriction may differ from what the kernel currently enforces. Reconciliation compares the desired state with observed state and identifies drift. Any corrective action must still respect its authority and safety contract.

Read more: [architectural enhancements](../../specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md) and ADR-0014.

## Performance: measure the whole path

The roadmap keeps an end-to-end containment latency target of at most 10 ms. Host resident memory at most 32 MB and nominal CPU overhead at most 0.5% are P12 measurement targets; any accepted variance must fall within a band declared before the campaign under ADR-0027, not universal cgroup or CPU-quota caps. Per-service resource guardrails and safety outcomes still apply. These figures are requirements, not measurements from this documentation task. Stage-level speed alone cannot prove the complete path meets its budget; queues, transport, workload, and timing methodology matter.

Read more: [roadmap budgets](../../specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), sections 1.4–1.5; [Problem 12](../../specs/core-problems/12_Problem_12_Performance_and_Scalability.md); [resource decision ADR-0027](../../specs/engineering-blueprint/03_DECISION_REGISTER.md).

## Picture dependence before calculating it

![Three copied reports share an original source while another observation has a separate lineage](diagrams/support-lineage.svg)

The arrows in this picture are derivation links, not proof of physical cause. A report produced by copying a prior statement remains dependent on that statement. Sharing a host or administrative boundary is a separate shared-risk question. The project keeps informational redundancy and common failure risk distinct.

## A small, explicitly assumed mathematical example

Problem 2 describes an equal-weight support expression:

```text
N_eff = N² / (N + 2 × sum of pairwise redundancy values)
```

For two equally weighted items with a validated pairwise redundancy value of 0.5, the expression gives `4 / (2 + 1) = 4/3`, or about 1.33 effective support. If the pair is fully redundant under that model, it gives 1; if it is fully nonredundant under the model, it gives 2.

| Assumed pairwise redundancy | Arithmetic for two equal weights | Effective support |
|---|---|---|
| 0 | 4 / 2 | 2 |
| 0.5 | 4 / 3 | Approximately 1.33 |
| 1 | 4 / 4 | 1 |

These are arithmetic examples under stated matrix/weight assumptions, not measured source trust or containment thresholds. Choosing a value because it produces a convenient answer would defeat the semantic assurance model. The weighted formulation, sparse/missing-data behavior, numerical edge cases, and qualification obligations remain in the canonical specifications.

The redundancy matrix is not automatically a statistical covariance matrix. ADR-0018 rejects forcing it through a PSD/Higham projection that would alter the intended semantic relations. Understanding that rule does not by itself close the project's proof or runtime qualification holds.

## How uncertainty and contradiction differ

Uncertainty means the available information does not settle a question sufficiently. Contradiction means information supports incompatible claims. A missing report is not the same as a report contradicting another source. Duplicate reports are a third issue: they may increase traffic without adding independent support.

The following examples separate the questions:

| Situation | Main issue | What must stay visible |
|---|---|---|
| No reliable current observation of a workload | Missingness/uncertainty | The absence of support |
| Two sources disagree about its state | Contradiction | Both claims and their provenance |
| One report arrives by three relay routes | Duplication/dependence | Shared original identity and lineage |
| Two sensors share one compromised host | Shared failure risk | Their common risk context |

## From current action to future policy

Choosing a response under the current policy is different from changing the policy itself. P4 asks what action may be appropriate now; P8 asks how the defender's policy may safely evolve across an adaptive interaction. A candidate policy remains a candidate until its gate and required evaluation permit promotion.

![Candidate policy passes a safety gate before possible promotion to active policy](diagrams/policy-adaptation.svg)

Dwell-time and hysteresis rules limit rapid switching or flapping. They do not establish that an adversary's true strategy has been identified. Learning remains constrained by stable invariants; a reward improvement cannot waive the authority or safety boundary.

## How the advanced pieces connect

An evidence model defines what the statements mean. Independence and relationship models determine how support and dependencies can be used. Consequence evaluation reasons about proposed interventions. Capability authorization and target checks constrain effects. Distributed state, recovery, and composition rules preserve the meaning across the loop. Research campaigns test the resulting claims under declared conditions.

Use [the P1–P13 atlas](13-research-problem-atlas.md) for the overall map and [how the reasoning fits together](14-how-the-reasoning-fits-together.md) for a deeper explanation of state, graphs, safe adaptation, and semantic continuity.

**Check your understanding:** Why might ten matching reports provide little additional support? They may all derive from the same original observation. Does a computed `N_eff` by itself authorize an action? No; semantic qualification, consequence/safety rules, authorization, and target admission remain separate obligations.

**Next:** [Testing and proof](10-testing-and-proof.md).

<!-- learning-navigation:start -->
---

[Previous: 08](08-mesh-and-recovery.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 10](10-testing-and-proof.md)
<!-- learning-navigation:end -->
