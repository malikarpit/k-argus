# 22 — CRHC, consequence evaluation, and the three safety shields

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** you need the detailed response-selection story · **Prerequisites:** [worked example](12-worked-example.md), [reasoning](14-how-the-reasoning-fits-together.md) · **Scope: P4/P5/P7 design explanation, not an executable controller**

**Closed-Loop Receding-Horizon Containment (CRHC)** means repeatedly evaluating a bounded future response, allowing only the current permitted action under its contracts, observing the result, and reassessing. A prediction made once is not permanent permission to continue a long plan while the world changes.

## Separate the decisions in one control cycle

| Decision | Its question | What it does not grant |
|---|---|---|
| Consequence evaluation | What could this intervention and inaction cause? | Permission to execute |
| Safety eligibility | Does the action satisfy the required hard/robust constraints? | A capability or target veto override |
| Ranking | Which already admissible candidate best satisfies the declared priorities? | The right to reintroduce a vetoed candidate |
| Authorization | May this exact bounded proposal receive a grant? | Forced target admission |
| Target admission | May the grant be used here, now, under local conditions? | A wider or later unbounded operation |
| Reassessment | What actually happened, and which assumptions remain valid? | Permission to rewrite the historical result |

![Three safety gates screen candidates before a recommendation proceeds to independent authorization and target admission](diagrams/safety-gates.svg)

The diagram expresses responsibility and dependencies. It is not a complete implementation ordering or a direct command path from an optimizer to the kernel.

## First model the intervention correctly

P4 uses a dynamic state comprising graph, observations/state variables, constraints/context, model parameters, and policy. Its structural causal model represents how an action changes a mechanism. For example, a freeze changes a workload's execution capacity; queued requests do not disappear just because a diagram removes its node.

An action evaluation needs a sound consequential slice, horizon, model/parameter context, uncertainty, target binding, and current constraints. A consequence certificate carries the evaluated action and context with the conservative results. Reusing a certificate after the target, topology, policy, or model context changes needs the exact cache-validity contract.

The inaction path also needs evaluation. Refusing an unsafe response does not prove an attacker was stopped. Continued risk must remain visible without turning it into permission to violate protected constraints.

## Gate 1: hard deterministic shield

This gate asks whether an action is structurally and operationally admissible under deterministic constraints: allowed tier, dependency/control-plane constraints, blast-radius bounds, and the relevant safety invariants. A hard veto is not a bad score that the optimizer can offset.

A bounded graph traversal can be `O(V+E)` for a particular structural check. That is not a universal complexity bound for the whole shield, every external oracle, or all candidate actions. A constraint label such as a replica/availability condition must not be interpreted as permission for evidentiary majority voting; ADR-0021 still rejects voting on truth.

## Gate 2: robust probabilistic shield

An ordinary prediction may consider one fitted model. A robust constraint considers an admissible family of models or probability distributions, represented in P4 by `P_A`. Its safety question includes a worst-case probability of a service-level breach, a contracted tail-loss constraint, and an uncertainty limit.

```text
For every admissible distribution P in the declared family P_A:
    the probability of the protected breach must stay within its limit.
The contracted robust tail-loss and uncertainty constraints must also hold.
```

This is the plain-language meaning of a supremum/worst-case bound. It is not a claim that a finite Monte Carlo sample proves every distribution safe. The family's coverage and the consequence/model bounds must themselves be valid. If the true relevant behavior lies outside the assumed family, the guarantee cannot be extended to it by wording alone.

The risk thresholds, tail convention, tolerances, and uncertainty limits come from the accepted policy/specification. This appendix does not add new numerical defaults.

## Gate 3: constrained multi-objective ranking

Only survivors of the earlier gates are ranked. P4 uses a Pareto frontier and **Lexicographic Multi-Objective Reinforcement Learning (LMORL) principles**, including reference-point/priority reasoning. The name does not require every deployment to contain a particular trained neural policy or an already-qualified learning engine.

| Ranking idea | Plain-language meaning |
|---|---|
| Conservative objectives | Compare lower-bound benefits and upper-bound harms where the contract requires them |
| Pareto filtering | Remove a candidate that is no better in any aligned objective and worse in at least one |
| Lexicographic priority | Apply declared priorities and tolerances in order rather than hiding every value in one arbitrary weighted sum |
| Reversibility/recovery | Prefer the contracted recovery/impact properties among appropriately qualified candidates |
| Remaining operational criteria | Use the specified availability, latency, overhead, and uncertainty tie-breaking rules |

The [algorithm reference](20-algorithm-contracts-and-procedures.md) gives a small dominance example. The canonical six-dimensional objective vector and priority/tolerance rules remain in P4 section 11.4. An attractive nominal benefit does not rescue an action rejected by a safety constraint.

## If no action survives

An empty safe set is an explicit result, not an exception that authorizes the “least bad” prohibited action. P4 discusses bounded information-gathering and escalation paths. A probe is itself an action with applicable authority, impact, timing, and safety requirements; the planner does not acquire direct execution rights by calling it a probe.

Keep the reason visible: unsupported model coverage, excessive consequence risk, invalid target/context, unavailable proof, or an actual policy veto are different explanations. A human escalation should preserve that information.

## Educational control-cycle pseudocode

```text
Pin the current state, target, policy, model, and validity context.
Construct bounded candidates, including the relevant inaction comparison.
Apply required deterministic constraints.
For each surviving candidate within the compute budget:
    Evaluate a sound consequence slice and uncertainty bounds.
    Retain only candidates whose robust constraints are established.
If no candidate is admissible:
    Return the contracted qualified hold/probe/escalation proposal.
Otherwise:
    Apply the declared Pareto and priority rules.
    Emit an O4 proposal bound to its evaluated context, not authority.
Outside the analytical process:
    Authorization and target admission independently govern any effect.
Use the observed result and remaining uncertainty in the next cycle.
```

All statuses must distinguish invalid, vetoed, incomplete, expired, unknown, and recommended results. Compute exhaustion cannot be converted into a fabricated risk bound or approval.

## Why a receding horizon helps, and what it cannot solve

The controller revisits current conditions instead of treating a long prediction as timeless. Its next evaluation can discover drift, changed dependencies, a partial effect, or new evidence. But re-evaluating does not make an inaccurate model accurate, fix missing observations, or remove authorization requirements.

If an effect is unknown after a crash, the next cycle must reconcile the actual state and history. Blindly reissuing the last action can duplicate an effect or use obsolete permission. Undo/recovery paths require their own bounded contracts and observations.

## Complexity and validation boundaries

For `m` candidates, a traversal-only screen might cost `O(m(V+E))`, while naive Pareto filtering over `d` objectives costs `O(m²d)`. These illustrative costs exclude simulation, robust optimization, proof lookup, signatures, receiving, IPC, and effect observation. Exact solver behavior depends on horizon, model family, graph structure, and stopping rules. They are not measured compliance with the 5 ms assessment or 10 ms end-to-end targets.

Useful negative tests include: a high-benefit action that fails a hard constraint; a nominally safe action with an unacceptable robust bound; a missing model/coverage witness; an empty safe set; a changed process incarnation after evaluation; a stale certificate; a target veto after issuer approval; and an unknown effect after restart. The oracle must check both the recorded decision and the actual permitted/prohibited effect at its declared scope.

**Sources:** [P4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md), sections 4.3, 8.8, 11.4–11.5, 15.4, and P4.4; [P5](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md), capability/recovery contracts; [P7 master](../../specs/core-problems/07_Problem_7_Master_Specification.md); [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0020, ADR-0021, ADR-0023, ADR-0024.

<!-- learning-navigation:start -->
---

[Previous: 21](21-atms-support-and-proof-bases.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 23](23-strategic-adversary-adaptation.md)
<!-- learning-navigation:end -->
