# 19 — Optional advanced reference: open only when needed

[Home](README.md) · **Part II: optional reference** · **Prerequisite:** the relevant core chapter, not every preceding appendix · **Scope: specification-grounded explanations and illustrative algorithms**

The core learning guide ends at chapter 18. You can understand and explain the project's main architecture without reading this part. These later chapters are for questions such as “what does that algorithm actually do?”, “which assumptions does the formula need?”, and “what makes this mechanism different from a simple alert-and-block system?”

## Find the topic you need

| Open this reference | When you need it | Start with this core chapter |
|---|---|---|
| [20 — Algorithm contracts and worked procedures](20-algorithm-contracts-and-procedures.md) | Inputs, outputs, pseudocode, numerical examples, complexity, and negative cases | [09 — Advanced concepts](09-advanced-concepts.md) |
| [21 — ATMS support and minimal proof bases](21-atms-support-and-proof-bases.md) | How alternative justifications survive invalidation, and what “minimal proof” means | [14 — Reasoning](14-how-the-reasoning-fits-together.md) |
| [22 — CRHC and the safety shields](22-crhc-and-safety-shields.md) | How possible responses are screened, compared, rechecked, and reassessed | [12 — Worked example](12-worked-example.md) |
| [23 — Strategic adversary adaptation](23-strategic-adversary-adaptation.md) | Stackelberg reasoning, CPOSG, policy candidates, dwell time, and hysteresis | [14 — Reasoning](14-how-the-reasoning-fits-together.md) |
| [24 — The graph models and their interactions](24-graph-models-and-interactions.md) | What each graph's nodes/edges mean and why similar symbols can refer to different models | [03 — Architecture](03-architecture.md) |
| [25 — Kernel fast paths](25-kernel-fast-paths.md) | eBPF/LSM, CO-RE, ring buffers, zero-copy, cache alignment, and hybrid ingestion | [18 — Performance](18-performance-and-resources.md) |
| [26 — Identity and cryptographic lifecycle](26-identity-and-cryptographic-lifecycle.md) | DSSE, Ed25519/BLAKE3 roles, SVIDs, key custody, rotation, revocation, and historical verification | [07 — Security](07-security-and-trust.md) |

![Optional references connect to questions about algorithms, proof, response control, strategy, graph semantics, kernel paths, and identity](diagrams/advanced-reference-map.svg)

This map is a reference index, not another mandatory reading path. Choose a branch, then follow its source links if you need an exact implementation or proof contract.

## How to read an advanced chapter

Begin with “when to open this page” and the plain-language idea. Then inspect the input/output table and one worked example. Read the pseudocode or formula only after the example makes sense. Finish with the edge cases, validation obligations, and canonical source.

The pseudocode is deliberately educational. It does not claim to be a transcription of active implementation, a complete security validator, or permission to execute an operation. The exact fields, ordering, concurrency, recovery, and resource bounds belong to the owning contract and implementation.

## Three kinds of detail remain separate

| Kind | What it gives you | What it cannot establish |
|---|---|---|
| Semantic algorithm | Meaning of inputs, transformations, and results | That a particular source function implements it correctly |
| Complexity/derivation | Cost under stated representation and oracle assumptions, or a mathematical explanation | Measured runtime, formal acceptance, or budget compliance |
| Execution evidence | A scoped observation from a real run and oracle | Unmeasured environments or a broader universal guarantee |

For example, a topological sort can have linear graph-traversal cost while the overall assessment is dominated by expensive consequence evaluation or support enumeration. A correct formula can still be applied to inadmissible inputs. A valid signature can still protect a false statement.

## What makes these mechanisms distinctive together

The design combines explicit evidence meaning, scoped independence, dependency-aware consequence evaluation, bounded capability authority, independent target admission, distributed continuity, and safe policy evolution. The important property is how their contracts constrain one another. No individual acronym establishes superiority over another system or proves the whole composition.

Use [the teaching kit](16-explain-the-project.md) for presenting the big picture. Use [testing and proof](10-testing-and-proof.md) and [limitations](17-limitations-and-open-questions.md) before turning any advanced explanation into an implementation or readiness claim.

## Before implementing anything from this reference

Identify the owning batch and source contract, accepted ADRs, invariant mappings, current source revision, and independent oracle. Keep source/proof conflicts visible. In particular, the existing P9 Higham-projection wording conflict remains recorded in [the source map](source-map.md); the accepted ADR-0018/P2 rejection governs this handbook.

**Sources:** The topic chapters cite their exact canonical sections. General authority and evidence rules: [operating contract](../../AGENTS.md), sections 2 and 6–8; [traceability and done](../../specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md).

<!-- learning-navigation:start -->
---

[Previous: 18](18-performance-and-resources.md) · [Home](README.md) · [Optional reference index](19-optional-advanced-reference.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 20](20-algorithm-contracts-and-procedures.md)
<!-- learning-navigation:end -->
