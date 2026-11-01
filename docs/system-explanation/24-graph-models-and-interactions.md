# 24 — The graph models and how they interact

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** a diagram or symbol says “graph” without explaining its meaning · **Prerequisites:** [architecture](03-architecture.md), [reasoning](14-how-the-reasoning-fits-together.md) · **Scope: specification map, not a runtime call graph**

A graph is a set of nodes and relationships. Its meaning comes from the types of those nodes and edges. The project has several graph families because “depends on,” “was derived from,” “may influence,” and “is allowed to transition to” are different statements.

## The state-first architectural tri-graph

Accepted ADR-0022 names an **Asset Graph**, **Trust Graph**, and **Causal/Dependency Graph**. This architectural vocabulary takes precedence over historical summaries using different informal triads.

| View | Example nodes | Example relationship | What it cannot establish alone |
|---|---|---|---|
| Asset | Workload, host, process, socket | A resource belongs to or runs within a managed context | Trustworthiness or action permission |
| Trust | Workload identity, issuer, credential context | An identity is issued/verified under a declared trust root | Truth of a signed observation |
| Causal/dependency | Services, resources, typed mechanisms | A worker depends on storage under a declared operational model | Certain compromise propagation from reachability alone |

![Architectural state views link to distinct reasoning, policy, influence, and assurance structures](diagrams/graph-families.svg)

The map groups semantic responsibilities. It does not declare a shared mutable database, one universal node schema, or one physical process owning all these structures.

## P7's three support-related graphs are a different triad

| P7 graph | Edge question | Why it stays distinct |
|---|---|---|
| Derivation | Which rule and inputs produced this claim? | Preserves historical reasoning |
| Material dependency | Which basis objects must remain valid for current use? | Drives invalidation and revalidation |
| Incompatibility | Which assumption combinations cannot coexist under the model? | Excludes genuinely impossible environments without deleting all disagreement |

These are not interchangeable with asset/trust/dependency views. A report copied from another has derivation lineage. Two reports sharing a host can have common failure risk without being copies. Two opposed claims can coexist as conflict without making their environments logically impossible. [ATMS support](21-atms-support-and-proof-bases.md) develops these distinctions.

## The policy-transition graph `G_pi`

P8 section 17.7 defines vertices as validated policies and edges as individually safe, authorized transition contracts. Runtime adaptation must stay within the permitted outgoing neighborhood unless a new policy is synthesized and admitted through its full pipeline.

A transition back to a previous policy can be legitimate under its contract, so this policy graph is not automatically a DAG. Dwell time, hysteresis, epochs, and transition safety still constrain use of an edge. An edge is not a blanket action capability for every workload.

P8 also uses similar notation for a policy candidate generator in another section. Always read the local definition: a function producing candidates is not the same object as a graph of validated transitions.

## The influence graph `G_I`

P8's influence graph specifies which node may influence which state classes at another node. Its directed edges carry typed semantic permission. Being able to communicate is different from being permitted to change a peer's policy or belief state.

| Graph question | Example |
|---|---|
| Network connectivity | A can deliver a message to B |
| Permitted influence | A's admitted inputs may influence a specified state class at B |
| Evidence dependence | A and B's reports share an original measurement |
| Common failure | A and B share a compromised host or trust root |

Conflating these questions can turn connectivity into authority or apparent agreement into independent support. Influence permissions do not replace receiving validation, P2/P3 reasoning, or target admission.

## The living assurance DAG `G_A`

P9 section 13.2 uses `G_A` for a graph whose nodes include claims, assumptions, proofs, tests, counterexamples, coverage, evidence, risk, and decisions. Edges express typed justificatory dependencies. If a supporting assumption or artifact changes, dependent current claims need appropriate invalidation/revalidation.

An assurance DAG preserves why a claim is supported, including the type of evidence. Ten thousand empirical passes cannot silently become a formal theorem. A structural source check cannot become an operational containment result.

P4 also uses `G_A` for an action's structural subgraph slice. The identical symbol does not mean the action slice and the assurance DAG are the same graph. Qualify the name as “P4 action slice” or “P9 assurance DAG” in explanations.

## One workload across the graph families

In the fictional worker example, the asset view binds the worker instance. The trust view binds the evidence source and issuer contexts. The dependency view models what a restriction could affect. The derivation view records how the assessment followed from admitted inputs. Material dependencies identify what must remain valid. The policy-transition graph constrains changes to future decision rules. The influence graph constrains what peer information may affect. The assurance DAG links the resulting claims to their actual proof or execution evidence.

These relationships can share references, but shared IDs must not erase ownership, type, scope, or authority boundaries. Each transformation needs the relevant semantic contract.

## Cycles, slicing, and ordering

Evidence/provenance derivation must obey its acyclicity rules. Operational services can have feedback and retries, which the consequence model must represent rather than delete to make a drawing convenient. Proof reasoning has separately declared inductive/coinductive modes; those modes cannot create factual evidence through circular citation.

A **slice** is a relevant subgraph selected for a question. A sound consequence slice must not omit a path that could materially change the predicted result. A cone of influence for proof revalidation must track the relevant premises. A small picture is helpful only if its omissions do not change the claim.

## How to explain a graph precisely

Name the owning specification, node type, edge type/direction, temporal scope, identity binding, allowed cycles, and update/invalidation rules. State whether it is a conceptual illustration, source navigation graph, current runtime structure, or formal proof object. Then show one counterexample to a naive interpretation.

The local Graphify graph serves source navigation. Its AST edge is not evidence of a kernel effect, admissible causal inference, active policy transition, or a discharged proof obligation.

**Check your understanding:** Does `A -> B` establish physical causation? Only if that exact edge semantics and its supporting evidence establish the claim. Does a policy-transition cycle permit a provenance cycle? No; they are different graphs with different contracts.

**Sources:** [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0014 and ADR-0022; [P4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md), temporal property graph, feedback, and action slicing; [P7 detailed](../../specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md), section 2.8.3; [P8](../../specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md), sections 13.5, 17.7, 29.5; [P9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md), section 13.2.

<!-- learning-navigation:start -->
---

[Previous: 23](23-strategic-adversary-adaptation.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 25](25-kernel-fast-paths.md)
<!-- learning-navigation:end -->
