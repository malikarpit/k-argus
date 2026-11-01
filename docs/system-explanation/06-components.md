# 06 — Components and responsibilities

[Reading guide](README.md) · **Level: Intermediate** · **Scope: ownership map, not a runtime wiring audit**

Use this page to find the part responsible for a topic. A directory existing does not establish that every intended responsibility is implemented or connected in a deployment.

## Main ownership map

| Component or location | Intended responsibility | Boundary to remember |
|---|---|---|
| [Kernel BPF](../../kernel/bpf/) | Linux observation and enforcement hooks, maps, and ring-buffer records | Small, bounded kernel programs |
| [kargus-obs](../../crates/kargus-obs/) | Observation ingestion, validation, normalization, evidence production and egress | Minimal kernel-facing privileges; no analytical self-authorization |
| [kargus-common](../../crates/kargus-common/) | Shared domain contracts and basic types | Shared types do not grant process privileges |
| [kargus-crypto](../../crates/kargus-crypto/) | Cryptographic envelope and verification responsibilities | Key custody follows process boundaries; a library is not an isolated key service |
| [kargus-mesh](../../crates/kargus-mesh/) | Peer transport, receiver validation, delivery and replay-related responsibilities | Authenticated remote reports retain remote provenance |
| [kargus-assess](../../services/kargus-assess/) | C++20 analytical core, evidence relationships, assessment and proposal generation | Unprivileged analysis; no actuation authority |
| [kargus-auth](../../crates/kargus-auth/) | Policy evaluation and bounded capability issuance | Authorization is independent of analytical proposals |
| [kargus-pep](../../crates/kargus-pep/) | Target policy enforcement point: local admission, scoped adapters and audit | Local veto and immediate pre-execution revalidation |
| [Service definitions](../../deploy/systemd/) | Intended process identities, isolation and lifecycle configuration | Installed and active settings need runtime verification |
| [Research recorder](../../tools/p13_recorder/) | Run records and reproducibility evidence | A recorded run still needs a valid oracle and adjudication |

## Reading code after learning the design

Start with the responsibility and its input/output contract. Then inspect the relevant entry point and checks. Follow rejection and recovery paths alongside the successful path. Check current source and tests before explaining a function as active runtime behavior.

For implementation call paths, use the local graph as navigation and verify its pointers against source. This chapter links ownership locations only; it does not assert particular calls or a complete transport chain.

## Why some older diagrams may differ

The repository contains historical plans and checkpoints. In particular, ADR-0002 governs the accepted C++20 analytical allocation. Follow accepted decisions first, then authoritative foundations and current contracts. Treat dated reports as evidence of their recorded scope and revision.

## An interface-oriented responsibility table

| Responsibility | Accepts conceptually | Produces conceptually | A failure to make visible |
|---|---|---|---|
| Kernel observation | A hooked OS occurrence | A bounded observation record | Lost observation or failed capture |
| Observation broker | Local raw records | Validated records and evidence | Invalid structure, identity, or temporal binding |
| Evidence boundary | An attributed statement and approved signing context | Protected evidence bytes/envelope | Signing or canonicalization failure |
| Mesh receiving | A peer message and local receiving context | Rejected work or admitted remote evidence | Unknown peer, replay, expired/oversized input |
| Analytical engine | Admitted evidence and scoped model state | Assessments, relationships, proposals | Contradiction, missing support, invalid model context |
| Authorization | A proposal, policy, and required supporting references | Denial or limited permission | Invalid target/scope or policy constraints |
| Target PEP | A capability and present local context | Denial or a bounded execution attempt | Expired lease, spent nonce, unsafe local state |
| Effect verification | A declared intended effect and independent observation | A scoped confirmation or unresolved result | Partial/unknown effect |

These are conceptual input/output roles. Actual message names, signatures, and wiring must be read from the current contract and implementation. In particular, the mesh gateway must not be treated as an automatic authority translator.

## A component handoff needs more than a matching type

Two pieces of code can compile against matching types yet disagree about semantics. A sender might mean “received” while a consumer assumes “assessed.” A producer might preserve an origin ID while a consumer counts the current sender as a fresh source. A wrapper might omit the policy generation used by an assessment.

When explaining a handoff, name the producer, consumer, transport, semantic contract, validation owner, failure result, and recovery owner. That makes the architecture understandable and gives tests a boundary to exercise.

## Where the responsibilities meet

![Responsibility handoffs between observation, evidence, mesh, analysis, authority, and target](diagrams/component-handoffs.svg)

The separate evidence and mesh branches show that local analytical input and remote exchange are related paths, not proof of one universal deployment topology. The bottom loop represents feedback for observation and reconciliation; it does not grant the analytical process direct kernel privileges.

## Common investigation starting points

| Symptom | First question | Responsible area to inspect |
|---|---|---|
| An expected occurrence is missing | Was it captured or dropped before broker ingestion? | Kernel/BPF and broker counters |
| Local evidence is not usable | Did normalization, signing, or admission reject it? | Observation and evidence contracts |
| Peer delivery succeeds but analysis is absent | Which exact delivery/admission/completion milestone was established? | Mesh receiver and analytical receiving path |
| A response is denied | Is denial at issuer policy or target admission? | Authorization or PEP |
| Restriction is reported but behavior continues | Which independent oracle checked the real effect? | Action adapter, kernel state, effect verification |
| Restart appears to recover work twice | Which state owns replay and durable completion? | The relevant persistence/recovery contract |

## What to read before changing a component

Read the accepted ADR, owning batch, input/output contracts, relevant invariant definitions, and negative-test requirements. Inspect current working state and avoid assuming a dated report matches the current source. A source graph helps find symbols, but actual code and scope-matched execution remain necessary.

This chapter is a navigation guide, so it does not prescribe a new service topology or implementation refactor. The [deployment chapter](15-deployment-and-operations.md) explains how these roles become actual processes; the [reasoning chapter](14-how-the-reasoning-fits-together.md) explains the semantic responsibilities within analysis.

**Check your understanding:** Where would you investigate a denied capability at execution time? Start with target admission in `kargus-pep`, then the capability contract and its issuer. Is a crate boundary alone a security boundary? No; active OS/process isolation and narrow interfaces also matter.

**Sources:** [operating contract](../../AGENTS.md), sections 2 and 5; [repository architecture](../../specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md); [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0002, ADR-0007, ADR-0008, ADR-0020.

**Next:** [Security and trust](07-security-and-trust.md).

<!-- learning-navigation:start -->
---

[Previous: 05](05-data-flow.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 07](07-security-and-trust.md)
<!-- learning-navigation:end -->
