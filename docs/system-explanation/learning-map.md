# Learning map: from first principles to explaining the whole project

[Home](README.md) · **Scope: learning dependencies, not implementation dependencies**

This collection has several routes. Choose by what you want to understand, and return to the lookup pages when a term is unfamiliar. The core sequence starts with basic computer concepts and reaches the complete evidence-to-effect chain. Advanced routes add the formal problem map, reasoning, operations, and measurement.

![Learning path connecting prerequisites, core flow, deeper topics, and the teaching kit](diagrams/learning-path.svg)

## Route A: I have no technical background

| Read in this order | What you should be able to explain afterwards |
|---|---|
| [00 — Before you start](00-before-you-start.md) | Process, kernel, network, privilege, signature, and observation |
| [01 — Summary](01-summary.md) | The problem of acting on uncertain reports |
| [02 — Core concepts](02-core-concepts.md) | Evidence versus interpretation versus permission |
| [03 — Architecture](03-architecture.md) | The four zones and the target's final check |
| [04 — End-to-end system](04-end-to-end-system.md) | One event's journey, including reasons it may stop |
| [12 — Worked example](12-worked-example.md) | A complete story with accepted, denied, and uncertain endings |
| [16 — Teaching kit](16-explain-the-project.md) | A clear short explanation in your own words |

Keep [the glossary](11-glossary-and-faq.md) nearby. You do not need to memorize every acronym before understanding the story.

## Route B: I understand the story and want technical depth

Read [05 — Data flow](05-data-flow.md), [06 — Components](06-components.md), [07 — Security/trust](07-security-and-trust.md), and [08 — Mesh/recovery](08-mesh-and-recovery.md). Then read [09 — Advanced concepts](09-advanced-concepts.md), [13 — Problem atlas](13-research-problem-atlas.md), and [14 — Reasoning](14-how-the-reasoning-fits-together.md).

Your goal is to trace an object across a boundary without changing its meaning: identity remains bound, remote provenance stays remote, uncertainty stays qualified, and a proposal cannot become authority by interpretation.

## Route C: I need to operate or review the project

Read [10 — Testing/proof](10-testing-and-proof.md), [15 — Deployment/operations](15-deployment-and-operations.md), [17 — Limitations](17-limitations-and-open-questions.md), and [18 — Performance/resources](18-performance-and-resources.md). Follow the [source map](source-map.md) into the current contract and dated evidence for the exact question.

Your goal is to distinguish running from ready, receipt from completion, an attempted action from its observed effect, and a source/component result from system acceptance.

## Choose a route by the question

| I want to explain… | First page | Supporting artifact |
|---|---|---|
| What the project does | [Summary](01-summary.md) | [System context](diagrams/system-context.svg) |
| Why signatures are useful but insufficient | [Core concepts](02-core-concepts.md) | [Envelope/integrity](diagrams/envelope-integrity.svg) |
| What flows between components | [Data flow](05-data-flow.md) | [Object lifecycle](diagrams/data-lifecycle.svg) |
| Why the target can say no | [Security](07-security-and-trust.md) | [Admission decision tree](diagrams/target-admission.svg) |
| Why many copies are not many confirmations | [Advanced concepts](09-advanced-concepts.md) | [Support lineage](diagrams/support-lineage.svg) |
| Why restart is not full recovery | [Mesh/recovery](08-mesh-and-recovery.md) | [Recovery state model](diagrams/recovery-state.svg) |
| How P1–P13 fit together | [Problem atlas](13-research-problem-atlas.md) | [Problem map](diagrams/problem-atlas.svg) |
| Why a freeze can hurt other services | [Worked example](12-worked-example.md) | [Dependency impact](diagrams/dependency-impact.svg) |
| Why fast stages do not prove fast end to end | [Performance](18-performance-and-resources.md) | [Budget chart](diagrams/latency-budget.svg) |
| How strong a result actually is | [Testing](10-testing-and-proof.md) | [Evidence ladder](diagrams/evidence-ladder.svg) |

## Connect every topic to one example

Use the fictional worker in [chapter 12](12-worked-example.md). Ask what it observed, who signed the report, which hypothesis is assessed, which reports share an origin, which response is considered, what dependent work might suffer, who grants permission, and what the target checks. End by asking how the actual effect and recovery would be established.

This keeps advanced terms connected to something concrete. When you cannot place a term in the example, return to its plain-language definition before using it to explain the architecture.

## Five checkpoints before teaching others

1. Explain the purpose without relying on acronyms.
2. Follow O0–O6 while identifying where permission first appears.
3. Give one signed-lie, replay, wrong-target, and uncertain-effect example.
4. Describe the cost of both a response and inaction without waiving safety.
5. State the evidence scope and show where the exact source or execution record lives.

Use [the teaching kit](16-explain-the-project.md) to practice and [limitations](17-limitations-and-open-questions.md) to keep claims defensible.

## Optional route D: look up a mechanism when needed

The main guide ends at chapter 18. [Part II's reference index](19-optional-advanced-reference.md) and chapters 20–26 sit at the end of the handbook. They cover algorithm procedures, ATMS/proof bases, CRHC/safety gates, CPOSG/Stackelberg adaptation, graph families, kernel fast paths, and identity/key lifecycle. Each names its prerequisites and has examples, limits, and sources. You can use one independently without making the entire advanced part compulsory.

## Formats

The Markdown files are the editable source. [The offline handbook](index.html) provides chapter navigation, search, and interactive explanatory views. [The printable handbook](output/pdf/kargus-learning-handbook.pdf) provides a snapshot for reading or presenting without a Markdown viewer. The [diagram catalogue](diagrams/README.md) links individual SVGs and editable diagram sources.

Generated artifacts must be rebuilt after Markdown changes. The [writing guide](writing-guide.md) describes maintenance and validation. Neither generated pages nor a PDF supersedes the canonical specifications.
