# Understand K-ARGUS: basic to advanced

**Proprietary & confidential — local working documentation.** Created 30 October 2026.

This folder explains the system for people learning it, revisiting it, or discussing it together. It starts with basic computer concepts and follows one event all the way to permission, target checks, effects, and recovery. Later chapters explain the research problems, reasoning, operations, and performance in detail.

**Open [the offline visual handbook](index.html)** to browse the connected chapters, search the text, inspect diagrams, walk through O0–O6, and try the fictional admission example. All content and interactions run locally. You can also read the editable Markdown directly or use [the printable PDF](output/pdf/kargus-learning-handbook.pdf).

These are introductory explanations of the **intended architecture**, grounded in the linked project specifications. An example describes how the design is supposed to behave. It does not establish that the full runtime path has passed acceptance. See [testing and proof](10-testing-and-proof.md) for that distinction.

## Reading order

| Level | File | Question it answers |
|---|---|---|
| First principles | [00 — Before you start](00-before-you-start.md) | What are processes, kernels, networks, privilege, signatures, and evidence? |
| Basic | [01 — Summary](01-summary.md) | What is this project, and why does it exist? |
| Basic | [02 — Core concepts](02-core-concepts.md) | What do the main words mean? |
| Basic | [03 — Architecture](03-architecture.md) | What are the main parts and boundaries? |
| Intermediate | [04 — End-to-end system](04-end-to-end-system.md) | What happens from an observed event to an action result? |
| Intermediate | [05 — Data flow](05-data-flow.md) | What information moves, changes, and gets checked? |
| Intermediate | [06 — Components](06-components.md) | Which component owns each responsibility? |
| Intermediate | [07 — Security and trust](07-security-and-trust.md) | Why are evidence, decisions, and permissions separate? |
| Intermediate | [08 — Mesh and recovery](08-mesh-and-recovery.md) | How do nodes cooperate and handle failures? |
| Advanced | [09 — Advanced concepts](09-advanced-concepts.md) | What are graphs, independence, simulation, and reconciliation? |
| Advanced | [10 — Testing and proof](10-testing-and-proof.md) | How do we know what has actually been demonstrated? |
| Any level | [11 — Glossary and FAQ](11-glossary-and-faq.md) | Where can I look up an unfamiliar term or common question? |
| Intermediate | [12 — Worked example](12-worked-example.md) | How do all parts fit into one story, including rejected and uncertain endings? |
| Advanced | [13 — P1–P13 problem atlas](13-research-problem-atlas.md) | Why are the research/specification problems separated, and how do they connect? |
| Advanced | [14 — How reasoning fits together](14-how-the-reasoning-fits-together.md) | How do state, graphs, independence, consequences, adaptation, and global semantics connect? |
| Intermediate/advanced | [15 — Deployment and operations](15-deployment-and-operations.md) | How does the design become processes, privileges, readiness, and recovery? |
| Any level | [16 — Explain the project](16-explain-the-project.md) | How can I present it in 30 seconds, two minutes, or a detailed discussion? |
| Any level | [17 — Limitations and open questions](17-limitations-and-open-questions.md) | Which claims are justified, and what assumptions or proof gaps remain? |
| Advanced | [18 — Performance and resources](18-performance-and-resources.md) | What do budgets, queues, tail latency, memory, and CPU limits actually mean? |

If you are completely new, read 00–04 and the worked example, then practice with chapter 16. To understand interfaces, read 05–08. To assess technical claims, read 09–10 and 13–18. The glossary is a lookup page; you do not need to memorize it first. [The learning map](learning-map.md) gives routes and prerequisites for different goals.

## Part II — Optional advanced reference at the end

The main learning path ends at chapter 18. Chapters 19–26 are placed after the core guide and supporting pages in the HTML/PDF. Open them only when you need the deeper mechanism; they are not prerequisites for a first explanation.

| Reference | What to look up |
|---|---|
| [19 — Optional reference index](19-optional-advanced-reference.md) | Choose the topic and its prerequisites |
| [20 — Algorithm contracts and procedures](20-algorithm-contracts-and-procedures.md) | Pseudocode, worked arithmetic, complexity, and edge cases |
| [21 — ATMS and proof bases](21-atms-support-and-proof-bases.md) | Alternative support, invalidation, sound partiality, subset-minimal proof |
| [22 — CRHC and safety shields](22-crhc-and-safety-shields.md) | Consequence evaluation, robust gates, Pareto/LMORL ranking, reassessment |
| [23 — Strategic adaptation](23-strategic-adversary-adaptation.md) | CPOSG, Stackelberg reasoning, safe transitions, hysteresis |
| [24 — Graph models](24-graph-models-and-interactions.md) | Architectural tri-graph, proof/support graphs, policy, influence, assurance |
| [25 — Kernel fast paths](25-kernel-fast-paths.md) | eBPF/LSM, CO-RE, ring buffers, scoped zero-copy and hybrid ingestion |
| [26 — Identity lifecycle](26-identity-and-cryptographic-lifecycle.md) | DSSE, SVIDs, key custody, rotation, revocation, historical verification |

## How the files connect

Every chapter links back here, to the glossary and authoritative sources, and to its neighboring chapters. Topic links connect the same idea across different views. For example, process identity is introduced in the basics, explained in data flow, challenged in the worked example, and revisited in recovery and target admission.

![Learning dependencies connecting basic concepts, core pipeline, deeper topics, and teaching practice](diagrams/learning-path.svg)

The map shows learning dependencies, not a runtime call graph. Use the [diagram catalogue](diagrams/README.md) to choose a visual for a particular explanation.

## What the artifacts add

| Artifact | Best use | Evidence boundary |
|---|---|---|
| Concept and comparison tables | Keep similar terms or responsibilities distinct | Definitions and intended contracts |
| Context and trust-boundary diagrams | Understand the whole system before details | Conceptual architecture |
| Sequence and data-lifecycle diagrams | Follow behavior and object transformations | Illustrative flow |
| Decision tree and recovery states | Explain rejection, uncertainty, and interruptions | Teaching model, not an exact implementation enum |
| Dependency and provenance graphs | Explain response impact and copied reports | Fictional examples with explicit edge meanings |
| Budget and queue charts | Understand resource tradeoffs | Requirements or illustrative arithmetic, not measurements |
| Teaching kit and worked example | Practice explaining the project to others | Educational synthesis |
| Offline handbook and printable PDF | Navigate, search, review, and present | Generated snapshots of these guides |

## One example throughout

A managed workload starts a process and attempts an unexpected network connection. We follow how the system could observe it, create evidence, assess the situation, propose a bounded response, and independently check permission at the target. The scenario is illustrative; an unexpected connection alone does not establish maliciousness.

## Adding and maintaining explanations

- [Writing guide and online research](writing-guide.md): the approach, public sources, and rules for keeping explanations simple.
- [Explanation template](templates/explanation-template.md): a reusable starting point for another topic.
- [Source map](source-map.md): where the authoritative definitions, decisions, and dated evidence live.
- [Learning map](learning-map.md): routes from no background to a detailed explanation.
- [Diagram catalogue](diagrams/README.md): reusable visuals and their meanings.
- [Documentation verification record](output/verification.md): checks, exclusions, and the browser-review limitation for this edition.

Keep specifications and execution records in their existing locations. Link to them from this folder when readers need exact definitions or proof. This folder does not change architecture decisions, release gates, or runtime behavior.

Documentation task: `ENG-01-B01` documentation extension. Owner: developer documentation; trust zone: N/A. Acceptance: connected beginner-to-advanced explanations, worked examples, tables and local visual artifacts, usable navigation, valid links, reader comprehension, and explicit separation of design from demonstrated behavior. Related requirements: `REQ-OPS-001` and `REQ-REPRO-001`; no runtime acceptance is implied.
