# 14 — How state, graphs, consequences, and adaptation fit together

[Home](README.md) · **Level: advanced, explained step by step** · **Prerequisites:** [advanced concepts](09-advanced-concepts.md), [problem atlas](13-research-problem-atlas.md) · **Scope: intended semantic architecture**

This chapter connects the difficult ideas without making you read all the mathematical notation first. It explains their roles and points to the exact definitions when a formula or proof matters.

## Start with four different kinds of state

| Plane | Everyday question | Example | A dangerous substitution |
|---|---|---|---|
| Physical | What is actually happening? | The workload is running or restricted according to an observation | Treating desired state as a confirmed effect |
| Epistemic | What do we know or believe, and from which evidence? | The evidence supports a hypothesis with uncertainty | Treating agreement as truth |
| Normative | What is allowed or required? | Policy permits only bounded actions under conditions | Treating a proposal as permission |
| Intentional | What is planned or requested? | A particular restriction has been proposed | Treating a queued request as completed execution |

![Four planes keep actual state, knowledge, rules, and intent separate](diagrams/four-state-planes.svg)

The same workload can appear in every plane. Its desired restriction, permitted restriction, and observed restriction can differ. That difference is information to reconcile, not an inconvenience to overwrite.

## Contradiction does not require erasing a source

Suppose one source reports the worker running while another reports it stopped. They could refer to different moments, process instances, observation scopes, or one could be wrong. A latest timestamp does not settle all of those questions.

The design's paraconsistent approach keeps conflicting support explicit instead of allowing contradiction to make every conclusion valid or silently overwriting history. The receiver and state model still apply identity, freshness, and provenance checks. “Keep conflict” does not mean “accept every input.”

## Graphs need typed relationships

| Relationship | What it can describe | What must not be inferred automatically |
|---|---|---|
| Evidence derivation | Statement B was produced from A | A caused the physical event reported by B |
| Process lineage | One process is related to a parent under the observed contract | Every later action is caused by the parent |
| Service dependence | Worker relies on storage to complete jobs | Compromise necessarily propagated along that edge |
| Information overlap | Reports share measurement or input basis | Their common failure risk has the same value |
| Influence | One source can affect another decision or policy update | Independent corroboration |
| Assurance support | A claim depends on supporting evidence/proof | The claim remains valid if that support is invalidated |

A DAG gives an ordered structure for dependency evaluation where its semantics require acyclicity. Real operational relationships can include feedback, retries, and mutual dependencies. The canonical graph model determines how those are represented and bounded; the handbook does not solve cycles by pretending they do not exist.

## From relations to a conservative assessment

An assessment should know which hypothesis it concerns, which target/context/time window it applies to, which evidence was admitted, which dependencies affect its support, and what uncertainty remains. P2/P3 govern the independence and projection questions. A report count alone is not enough.

Missing relationship information needs explicit treatment. Treating “not known to share a source” as “proven independent” can inflate support. Shared failure domains can also matter even when observations have different origins. Exact conservative bounds and admissibility come from the specifications, not a hand-picked score.

## Counterfactuals: change a mechanism, then follow the result

The question “what if the worker is frozen?” concerns an intervention. The model should change the relevant execution mechanism and evaluate how consequences propagate. Jobs can remain in a queue, requests can time out, retries can add load, and dependent services can lose capacity.

Simply removing the worker's node from a picture can hide those effects. A counterfactual model must bind the proposed action, target, model version, input state, uncertainty, and relevant constraints. A consequence certificate describes what was evaluated under that context. It cannot guarantee that an imperfect model predicted every real-world effect.

The inaction trajectory also matters. If a threat remains active while the system refuses an unsafe action, that risk must be represented. “Safe hold” is a bounded behavior under uncertainty, not proof that the attacker is neutralized.

## A hard constraint cannot be compensated by a high reward

A scoring function might prefer an action because its predicted security benefit is large. The project still requires protected safety and authority invariants. A high score must not cancel a forbidden blast radius or target mismatch. The safe action space is constrained before optimization is allowed to choose among admissible candidates.

This distinction is important when explaining machine learning or game-theoretic language in the project. Such techniques may help choose or evaluate candidates, but they do not grant privileged authority or waive the target's veto.

## Current action selection versus policy adaptation

P4 evaluates an action under the current policy and state. P8 considers changes to the policy across time as an adversary may adapt. The policy change is itself a controlled transition with lineage, evaluation, safety, and authority obligations.

| State of a policy/model | Meaning | Authority implication |
|---|---|---|
| Proposed candidate | A possible change exists | No automatic active-policy authority |
| Shadow/evaluation subject | Results are being collected within an evaluation envelope | Test results do not silently promote it |
| Accepted/promoted under contract | Required gates permit active use in a defined scope | Still bounded by stable invariants and target checks |
| Withdrawn or superseded | Context or policy lineage has changed | Historical results do not grant current use |

Dwell time means a policy cannot be changed arbitrarily fast under the declared rule. Hysteresis helps avoid rapidly reversing decisions near a threshold. Both support stability; neither proves the opponent's strategy is identifiable or benign.

## Semantic continuity: the same constraint must mean the same thing later

Imagine the capability says “workload W, action A, scope S, lease L.” If an adapter changes W, widens S, ignores L, or mutates A, the executed operation is no longer the evaluated and authorized one. Validating the original signature does not validate the mutation.

| Transformation error | What is lost or strengthened | Correct explanation |
|---|---|---|
| Remote statement becomes “local observation” | Provenance and source authority | Receiving preserves remote provenance |
| Uncertain assessment becomes “confirmed compromise” | Epistemic uncertainty | Preserve the qualified claim |
| Candidate model becomes active | Promotion/lineage status | Promotion needs explicit gates |
| Restored service becomes “threat resolved” | Recovery/effect distinction | Startup proves only startup |
| Scoped grant becomes host-wide request | Authority/scope bound | New authority cannot be implied by an adapter |
| Comparative improvement becomes a safety theorem | Evaluation envelope and proof scope | Retain assumptions, baselines, and uncertainty |

P9 treats these as global security semantics problems. It asks whether every transformation has an appropriate witness and whether invalidation propagates to dependent claims. An implementation can have many correct local checks while still losing a vital field between them.

## How to describe the analytical core accurately

Say: “The analytical domain relates admitted evidence, models state and dependencies, assesses scoped hypotheses, and evaluates proposed responses under declared uncertainty and safety constraints.” Then add: “It emits proposals with zero actuation authority; authorization and target admission remain separate.”

Avoid saying that the graph discovers certain truth, that `N_eff` is a universal trust score, or that learning automatically produces a safe policy. Those claims exceed the intended model and its evidence.

**Check your understanding:** Which plane contains a desired restriction? Intentional. Which plane records whether it is permitted? Normative. Which plane needs an effect observation? Physical. Which plane preserves what evidence supports the hypothesis? Epistemic.

**Sources:** [P2](../../specs/core-problems/02_Problem_2_Independence_Definition.md), sections 3–5; [P3](../../specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md); [P4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md); [P6](../../specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md); [P8](../../specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md), sections 1.1 and 4; [P9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md), sections 2–4; [process/dependency foundation](../../specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md).

**Next:** [Deployment and operations](15-deployment-and-operations.md), or [performance](18-performance-and-resources.md) for queues and cost.

<!-- learning-navigation:start -->
---

[Previous: 13](13-research-problem-atlas.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 15](15-deployment-and-operations.md)
<!-- learning-navigation:end -->
