# 23 — Strategic adversaries, CPOSG, Stackelberg reasoning, and safe adaptation

[Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · **Read when:** somebody asks how the project handles an attacker who adapts · **Prerequisites:** [advanced concepts](09-advanced-concepts.md), [reasoning](14-how-the-reasoning-fits-together.md) · **Scope: P8's semantic model and bounded policy transitions**

A fixed attack distribution is a convenient experimental assumption. A strategic adversary can instead react to the defender: changing timing, probing what is observed, or influencing the information used by a policy update. P8 models that interaction while keeping stable safety and authority constraints above optimization.

## P4 selects an action; P8 considers a policy change

A **policy** maps a declared situation/history to allowed choices under its contracts. P4 evaluates a current action under the current policy. P8 proposes changes to the policy across interactions. Neither question can be collapsed into “maximize the next alert score.”

| Question | Current-action view | Strategic-adaptation view |
|---|---|---|
| What changes? | A bounded proposed intervention | The rule governing future choices |
| What is uncertain? | Current state and response consequences | Also the adversary's strategy, reaction, and intent |
| What feedback is used? | New observations and effect outcomes | History, evaluation evidence, influence/poisoning context |
| What stays protected? | Safety, scoped permission, local target checks | Those same invariants through policy evolution |

## CPOSG in plain language

P8 defines a **Constrained Partially Observable Stochastic Game (CPOSG)**. “Game” means interacting decision-makers with objectives, not a toy simulation. “Partially observable” means neither side sees the entire real state. “Stochastic” represents uncertain transitions/observations. “Constrained” means the defender cannot choose outside protected safety and authority conditions merely because a reward improves.

| Model part | Meaning in the specification |
|---|---|
| State `S` | Distributed physical/operational security situation |
| Attacker type/strategy space `Theta_A` | Possible adversary objectives and behavioral policies |
| Defender/attacker actions | Monitoring/containment choices and adversarial choices within the model |
| Observation spaces | What each side can observe, including indirect consequences |
| Transition model `T` | How state can change after the interaction |
| Observation models `Z_D`, `Z_A` | How state/actions can produce each side's observations |
| Utilities/objectives | What the defender and adversary prefer under the model |
| Hard P7 constraints | Stable semantic/safety obligations that optimization cannot trade away |

The tuple defines an environment. It does not mandate one optimizer, prove the adversary's true strategy has been identified, or establish a globally optimal implemented solution.

## What Stackelberg reasoning adds

In the leader/follower view discussed by P8 and ADR-0026, the defender considers that an adversary can respond to an observable policy choice. A good short-term response might become predictable, or a policy update might invite a different attack pattern. The analysis therefore considers possible reactions rather than assuming the threat distribution remains fixed.

This is a modeling perspective with assumptions about information, feasible actions, and response behavior. Saying “Stackelberg” does not prove a usable equilibrium exists, can be computed within the runtime budget, or applies to the actual attacker. P8 also distinguishes world-state uncertainty from uncertainty about adversary strategy.

## A fictional example

Suppose a defender changes monitoring behavior after a particular pattern. An adversary might change its timing, use a different observable route, or generate misleading activity to influence the next update. The defender should keep several plausible explanations rather than equating one changed pattern with certainty about the adversary's intent.

The example is conceptual and unexecuted. It is not a red-team procedure, a recommended operational threshold, or evidence that the current product learns attacker intent.

## Candidate generation is not active-policy mutation

![Observed history informs candidate generation and bounded evaluation, followed by safety and authorized transition gates](diagrams/strategic-loop.svg)

P8's generator can suggest policy candidates from interaction history, adversary uncertainty, model context, and its allowed budget. The candidates then need evaluation and refinement/authority checks. A learning algorithm must not directly install active execution policy.

```text
Pin history, source lineage, model assumptions, and current policy context.
Maintain a qualified set of adversary/world-state hypotheses.
Generate bounded policy candidates without active-policy authority.
Evaluate candidate consequences and possible adversary reactions.
Require stable-invariant, coverage, and authority conditions.
Check that the current-to-candidate transition is permitted now.
Apply only an authorized admitted transition; retain rollback/hold context.
Observe outcomes and preserve failed/unknown evaluations for later review.
```

This is a semantic outline. The canonical contracts define proof, promotion, concurrency, timing, and distributed coordination. Evaluated candidates do not automatically become active because they outperform one baseline sample.

## Dwell time and hysteresis solve a stability problem

**Dwell time** imposes a minimum allowed residence/transition timing condition. **Hysteresis** uses separated transition conditions to avoid rapid back-and-forth switching near a boundary. Both help limit flapping, but neither removes the need for valid evidence or current safety.

| Situation | Why a naive update is unsafe | Required distinction |
|---|---|---|
| One noisy measurement crosses a threshold | It could flip policy repeatedly | Declared transition/timing contract |
| A candidate has better average reward | It may violate a rare hard constraint | Eligibility before optimization |
| A new model runs in shadow mode | Evaluation status can be mistaken for active status | Explicit candidate/promoted lineage |
| A peer broadcasts an update | Connectivity can be mistaken for influence permission | Typed influence scope and admission |
| A node recovers from interruption | Old transition authority can appear current | Epoch/continuity and recovery validation |

## Three nested policy sets

P8's validated policy-transition graph distinguishes all conceivable policies, the policies validated under their contracts, and those currently reachable by an allowed outgoing transition. A policy can be individually acceptable yet not currently reachable from the active policy without an authorized safe transition.

The allowed graph can contain controlled return transitions; it is not automatically the same acyclic structure used for evidence derivation. [The graph reference](24-graph-models-and-interactions.md) separates these meanings.

## Influence and poisoning are part of the model

Training or updating on reports does not wash away their origin. The influence graph grants typed influence over specified state classes; a transport edge is not blanket permission to modify another node's policy. Source dependence, shared failure risk, and feedback contamination remain relevant to distributed adaptation.

A compromised source can produce validly signed misleading inputs. Candidate evaluation therefore needs lineage, scope, calibration/coverage context, and policy-bound limits. Trusting an update because it came from the learning component would reproduce the authority-laundering problem the architecture is designed to constrain.

## Cost and validation limits

Searching policy candidates and modeling possible responses can be expensive. The CPOSG formulation does not imply a generally cheap exact solver. Runtime selection among already validated adjacent policies can be a different problem from synthesizing and qualifying a new policy. Keep those costs and proof obligations separate.

Useful tests include poisoned feedback, a candidate accidentally treated as active, forbidden transition edges, dwell-time violations, rapid oscillation, stale policy epochs, wrong influence scope, and an improvement claim outside its evaluation envelope. An independent oracle must observe active policy/allowed effects, not just a model's “recommended” output.

**Sources:** [P8](../../specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md), sections 1.1, 3.3–3.5, 4, 13.5, 17.7, and 29.5; [P7 master](../../specs/core-problems/07_Problem_7_Master_Specification.md); [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0026.

<!-- learning-navigation:start -->
---

[Previous: 22](22-crhc-and-safety-shields.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 24](24-graph-models-and-interactions.md)
<!-- learning-navigation:end -->
