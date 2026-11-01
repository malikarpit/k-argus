# 21 — ATMS support labels and minimal proof bases

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** a conclusion has several justifications or somebody asks what a proof depends on · **Prerequisites:** [four state planes](14-how-the-reasoning-fits-together.md), [testing/proof](10-testing-and-proof.md) · **Scope: P7 semantic/proof explanation**

Assumption-Based Truth Maintenance Systems, or **ATMS**, track which assumptions support which conclusions. The adapted project model separates historical derivation, current admissibility, contradiction, and proof acceptance. Knowing that a conclusion has support does not mean it has action authority.

## Begin with two routes to one claim

Suppose a claim q has two illustrative supporting environments: `{a,b}` and `{c}`. Each symbol stands for a complete structured basis item, not just a Boolean bit. Revoking a makes the first route unusable. The second route can remain usable if c and its other required context remain valid.

![Alternative support environments contribute to a claim while an independent opposing derivation remains visible](diagrams/atms-support.svg)

The arrows describe justification, not physical causation. The diagram does not establish that the sources are evidentially independent. P2/P3 evaluate that separate question.

## A basis item carries context

| Field | What it binds |
|---|---|
| ID and kind | The evidence, policy, model, target, or other basis object |
| Scope | The hypothesis/environment/target in which it may be used |
| Generation | The relevant incarnation or epoch |
| Validity | The conditions and time interval under which it remains usable |
| Lineage | Its origin and dependency history |
| Role | How it participates in the derivation |

Omitting policy/model lineage can make an old derivation appear usable under a new policy. Omitting process generation can attach evidence to a different instance. An environment is not complete simply because every displayed evidence ID is present.

## Support and admissibility answer different questions

P7 writes a derivation operation `D_C` and an admissibility operation `A_C`, with contextual justification composed as `J_C = A_C o D_C`. In plain language: first identify what follows under a derivation and its complete material dependencies; then decide which derivations are usable in the present context.

The eight admissibility predicates cover authorized mechanism, freshness, scope, identity, policy, model, material dependence, and policy-bound conflict handling. The authorization of an inference mechanism is not an action capability. P5 authorization and target admission still stand between a proposal and an effect.

| Historical fact | Current question |
|---|---|
| Derivation d was produced using basis E | Is E still usable in this context? |
| A model version supported the result | Is that version valid within its evaluation envelope now? |
| An evidence signature verified | Is the evidence admissible, fresh, scoped, and appropriately supported now? |
| A support path once existed | Does another admissible path survive invalidation? |

Invalidating current usability must not erase the historical derivation. This is essential for explaining earlier decisions without pretending their assumptions were always current.

## Minimal support labels are antichains

A support label `L_C(q)` contains subset-minimal supporting environments. “Subset-minimal” means no member contains another sufficient member as a proper subset. An **antichain** is a collection whose members do not strictly contain one another.

For the illustrative candidate environments `{a,b}`, `{a,b,c}`, and `{d}`, the label can omit `{a,b,c}` if `{a,b}` is already sufficient under the same complete context. The label retains `{a,b}` and `{d}`. That simplification must not discard a material dependency merely because it was not recorded in the candidate.

Minimality here is defined against the appropriate support semantics. Being minimal among only the environments discovered so far is not automatically certification of globally minimal support.

## Bounded enumeration and sound partiality

Complete support enumeration can be combinatorial. The canonical model distinguishes a complete label from a sound partial subset and from compute-limited unknown. An empty partial discovery is not proof that support is absent.

```text
Pin claim q, context C, basis generations, and compute budget B.
Discover candidate derivations with complete material dependencies.
Check well-foundedness and exclude genuinely incompatible environments.
Certify the soundness and required minimality of reported environments.
Track whether enumeration/minimality/completeness was established.
Apply current admissibility separately to q and its opposite claim.
If required certification cannot finish, return the qualified unknown status.
Keep the historical derivations and remaining dependencies visible.
```

This is educational pseudocode. It intentionally does not treat pruning observed supersets as a complete minimality proof. It does not authorize an action or override the assessment stage's actual resource ceiling.

For `k` candidate environments represented as sets of at most `b` basis items, naive pairwise containment checks take about `O(k² b)` with the stated simple representation. Discovering k can itself be exponential, and proving completeness/minimality may dominate. These are illustrative cost models, not a performance claim for the project.

## Contradiction is not automatically an impossible environment

An environment asserting that one target has two mutually exclusive generations under the same identity/context may be incompatible. Two separately grounded reports supporting q and not-q can instead be a real conflict worth preserving. Treating all disagreements as “nogoods” could let a false source erase a legitimate alarm.

| Admissible support for q | Admissible support for not-q | Reading |
|---|---|---|
| No | No | Unknown at this support/completeness scope; absence is not proof of normality |
| Yes | No | Supported without the displayed opposing support; still not action authority |
| No | Yes | Opposing proposition has explicit support; do not manufacture it from silence |
| Yes | Yes | Conflict remains explicit; apply the canonical conservative action rules |

The table is a semantic projection. It is not a universal policy saying that one bit pair directly mints a capability.

## Minimal proof bases are a related but different object

P7 distinguishes the mathematical judgment `Gamma proves_K I` from a runtime claim derivation. A proof basis for invariant I is subset-minimal when it is sufficient and removing any retained premise makes it no longer sufficient under the fixed proof context.

```text
Sufficiency: B proves_K I
Minimality: for every retained b, B without b does not prove_K I
```

Subset-minimal does not mean smallest cardinality among every possible sufficient basis. Two bases of sizes two and three can both be subset-minimal if neither contains a removable premise. The canonical contract rejects substituting global cardinality optimization for the required semantic slicing.

An explanatory deletion procedure keeps the context fixed, removes a premise only when sufficiency is established, and finally checks the retained basis and each one-premise removal. If the proof oracle answers `UNKNOWN`, that is not a certified failure of entailment. Label the minimality result accordingly. Under a sound fixed monotone proof oracle, linear-many oracle calls can support such deletion/checking; the cost of each proof query is separate and can be large.

## Circularity has a boundary

A and B cannot create factual evidence merely by citing one another. The canonical model separates forbidden cycles in evidence/provenance from explicitly justified inductive or coinductive contract reasoning. A proof technique for an ongoing reactive system does not license inventing a runtime observation through circular references.

## Negative cases to understand

Test invalidating one path while another survives; stale policy/model/target generations; opposing support without deletion; incomplete enumeration that returns no certified support; and proof-oracle `UNKNOWN` during minimality checking. Check that history survives and that no support/proof result bypasses capability and target checks.

**Sources:** [P7 detailed](../../specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md), sections 2.2, 2.8.2–2.8.13, 2.11; [P7 master](../../specs/core-problems/07_Problem_7_Master_Specification.md), sections 11–12; [P2](../../specs/core-problems/02_Problem_2_Independence_Definition.md), semantic assurance versus support quantity.

<!-- learning-navigation:start -->
---

[Previous: 20](20-algorithm-contracts-and-procedures.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 22](22-crhc-and-safety-shields.md)
<!-- learning-navigation:end -->
