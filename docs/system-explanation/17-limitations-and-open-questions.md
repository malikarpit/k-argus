# 17 — Limitations, assumptions, and honest claims

[Home](README.md) · **Level: all readers making claims about the project** · **Prerequisites:** [summary](01-summary.md), [testing and proof](10-testing-and-proof.md) · **Scope: claim discipline and design limits, not a fresh defect audit**

A detailed explanation should say where its knowledge ends. This page separates limitations of a model, incomplete evidence, measured risks, and actual defects so they are not confused.

## Four different reasons a claim may be limited

| Category | Meaning | What would resolve it? |
|---|---|---|
| Defect | Observed behavior violates a required contract | Reproduce, fix the responsible layer, and rerun regression/acceptance evidence |
| Missing proof | The relevant behavior has not been demonstrated at required scope | Execute a valid test or supply the required formal/acceptance evidence |
| Measured risk | A measurement shows a concerning cost or exposure | Evaluate under the approved budget and fix/mitigate without weakening safety |
| Environment-dependent gate | A required check needs a specific supported environment | Execute on that environment and retain the result's scope |

An unexecuted test is not automatically a defect. A real failing effect is not merely missing proof. A passing component check cannot close a separate release gate by implication.

## Assumptions belong beside guarantees

| Subject | Limitation to state |
|---|---|
| Kernel/platform | The threat model has explicit platform trust and compromise assumptions; do not promise immunity to arbitrary kernel compromise |
| Observation | A source reports only the events and fields its capture path can establish |
| Identity | An identity binding is useful only if its origin, representation, and validation follow the contract |
| Cryptography | Correct signatures do not prove the truth of a source's physical claim |
| Independence | A computed metric depends on semantic scope, admissible inputs, and uncertainty treatment |
| Consequence model | Predicted outcomes are limited by model validity and current context |
| Time | Clock domains, epochs, replay history, and expiry rules matter; timestamps alone are insufficient |
| Recovery | Recovering bytes is not enough to declare consistent security state or threat eradication |
| Performance | Results apply to the measured workload, architecture, configuration, pacing, and loss behavior |

## Safe hold is not “everything is safe”

When the system cannot establish required authority, it must not create additional high-impact permission. That does not mean the original threat disappeared. Continued attack risk and the cost of refusing an unsafe action must remain visible in consequence reasoning and operational handling.

Likewise, a reversible action can cause harm while active, and undo can have an uncertain result. The word “reversible” does not remove the need to evaluate dependencies, validate permission, observe effects, and record recovery outcomes.

## Terms that often overstate the evidence

| Overstatement | More defensible wording |
|---|---|
| “The whole system works” after one component test | “This component passed these cases in this environment.” |
| “The report is trustworthy because it is signed” | “The signature passed identity/integrity checks; content and use still require validation.” |
| “The mesh confirms the attack” after relayed agreement | “These messages arrived; lineage and scoped support still need assessment.” |
| “The action succeeded” after an API return | “The adapter reported success; this independent oracle observed this effect.” |
| “Recovered” after service startup | “The process restarted; these security-state checks did or did not complete.” |
| “Low overhead” after a small microbenchmark | “This scoped measurement recorded these costs under this workload.” |
| “Formally verified” after token/source scans | “The source consistency checks passed; theorem/runtime obligations remain separate.” |
| “Production ready” after documentation improvements | “The guides were improved; release readiness remains governed by acceptance records.” |

## What this handbook establishes

It provides a connected mental model, explanations, examples, diagrams, and links to the authoritative sources. Its examples are fictional unless an explicit executed record is linked. Its visual artifacts are explanatory views, not recovered runtime traces.

The handbook does not newly establish correct kernel loading, full process isolation, automatic mesh fanout, end-to-end containment, complete crash recovery, calibrated independence models, or resource-budget compliance. Those require current scope-matched evidence. This list describes proof boundaries, not a claim that each item is a newly diagnosed defect.

## Reading current status responsibly

The [release decision](../../RELEASE_DECISION.json) has its own evaluation timestamp and gate fields. [Project-state records](../project-state/) include dated checkpoints and ongoing repairs. Read their dates and source identities. A newer file's existence does not supersede a gate unless the proper decision/evidence explicitly does so.

The inspected decision recorded `RELEASE_BLOCKED` / `NO_GO` with evaluation timestamp 22 October 2026. The handbook's observation date is 30 October 2026. This describes the recorded file; it is not a new release adjudication. ADR-0018 holds and deferred x86_64 qualification must not be lifted by explanatory text or old test counts.

## How to record an unresolved question

One concrete source discrepancy is recorded in [the source map](source-map.md): P9 section 4.5 mentions Higham projection, while accepted ADR-0018 and P2 explicitly reject it. These explanations follow the accepted decision; the conflicting canonical prose is left for a separately scoped reconciliation. Finding the wording conflict does not establish a runtime defect or close an existing qualification hold.

Use a small ledger with: question, owning contract, type of limitation, exact required oracle, current evidence, and what would close it. Preserve failures and rejected runs. Avoid percentages of “overall completion” that combine implementation, proof, and release acceptance into one number.

For example, “Can an expired grant be used after restart?” is a concrete question. The contract and test must define expiry, continuity/replay state, crash point, target scope, and absence-of-effect oracle. “Recovery looks good” is not an equivalent question or result.

## A final check before presenting a claim

Ask yourself whether you could show the listener the exact source, contract, execution record, oracle, and exclusions. If you are explaining a design, say so. If you are quoting a historical result, retain its date and revision. If you do not know whether a path is active, keep that question open instead of allowing a diagram to answer it.

**Sources:** [security foundation](../../specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md); [architecture limitations](../../specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), section 27; [operating contract](../../AGENTS.md), sections 6–8; [traceability/done](../../specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md); [P9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md), semantic laundering and recovery claims.

**Next:** [Performance and resources](18-performance-and-resources.md), or practice an evidence-bounded presentation with [the teaching kit](16-explain-the-project.md).

<!-- learning-navigation:start -->
---

[Previous: 16](16-explain-the-project.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 18](18-performance-and-resources.md)
<!-- learning-navigation:end -->
