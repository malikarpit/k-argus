# Sources and deeper reading

[Reading guide](README.md) · **Scope: navigation and authority, not acceptance evidence**

The explanations in this folder are a readable entry point. Accepted ADRs govern decisions they explicitly close, followed by authoritative foundations, engineering specifications, and the relevant formal definitions. Historical reports apply to their recorded revisions and scopes.

## Topic map

| Topic | Authoritative starting point |
|---|---|
| Project purpose and vision | [Foundation 01](../../specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) |
| Zones and component responsibilities | [Foundation 02](../../specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), sections 4–9 and 17–18 |
| Threats and containment | [Foundation 04](../../specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) |
| Event, evidence, and freshness contracts | [Foundation 06](../../specs/foundation/06_Evidence_Event_and_Protocol_Specification.md) |
| Process identity and dependency pipeline | [Process-linking foundation](../../specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md) |
| Seven object stages and evidence invariants | [Problem 1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), sections 3 and 7 |
| Scoped independence | [Problem 2](../../specs/core-problems/02_Problem_2_Independence_Definition.md) |
| Relationship/dependency metrics | [Problem 3](../../specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) |
| Consequence evaluation | [Problem 4](../../specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) |
| Capability authorization and recovery | [Problem 5](../../specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) |
| Distributed state and contradictions | [Problem 6](../../specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) |
| End-to-end safety and target sovereignty | [Problem 7 master](../../specs/core-problems/07_Problem_7_Master_Specification.md) |
| Adaptive policy | [Problem 8](../../specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md) |
| Cross-problem composition | [Problem 9](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md) |
| Adversarial, fault, performance, and research campaigns | [Core-problem registry](../../specs/core-problems/README.md), Problems 10–13 |
| Accepted architectural decisions | [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md) |
| Dependency-ordered implementation | [Engineering roadmap](../../specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) |
| Quality and test expectations | [Testing blueprint](../../specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md) |
| Requirement and completion criteria | [Traceability and done](../../specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md) |
| Canonical invariant names and mapping gaps | [Invariant crosswalk](../requirements/invariants.md) |

## Dated state and execution evidence

- [Release decision](../../RELEASE_DECISION.json): read its timestamp and evaluated/not-evaluated fields.
- [Project-state folder](../project-state/): dated execution records, blocker reports, and handoffs; distinguish historical snapshots from newer work.
- [Verification scope](../project-state/verification-scope.md): boundaries of the verification machinery.
- [Research recorder](../../tools/p13_recorder/): run recording and artifact mechanisms.

Use the chapter-level source lists for the definitions actually used in an explanation. This broader map also includes topics for future expansion; listing a source does not imply that every section was audited in this documentation task.

## This documentation task

`ENG-01-B01` documentation extension; owner: developer documentation; trust zone: N/A. Related confidentiality and evidence discipline: ADR-0016, `REQ-OPS-001`, `REQ-REPRO-001`. Runtime invariants are referenced as obligations, not newly verified here.

The source baseline was inspected on 30 October 2026 at HEAD `cbc4cc3bb11d0cef20e47eecd0252722616a857c` on `main`, with existing uncommitted work. HEAD alone does not identify that dirty source state. Authored changes for this documentation task are limited to files under this folder; they do not change release decisions or implementation. Other work changed unrelated source/test records during the expansion, so repository-wide verification is a dated working-tree observation rather than an immutable release result.

## How the learning chapters connect to the sources

| Learning area | Chapters | Main source boundary |
|---|---|---|
| Computer/security prerequisites | [00](00-before-you-start.md), [01](01-summary.md), [02](02-core-concepts.md) | Introductory terminology; project-specific claims follow foundation architecture/security |
| Architecture and ownership | [03](03-architecture.md), [06](06-components.md), [15](15-deployment-and-operations.md) | Accepted ADRs, architecture and process/privilege contracts |
| One occurrence through the loop | [04](04-end-to-end-system.md), [05](05-data-flow.md), [12](12-worked-example.md) | Canonical O0–O6 definitions and explicit illustrative scenarios |
| Trust, delivery, continuity | [07](07-security-and-trust.md), [08](08-mesh-and-recovery.md) | P1/P5/P6/P7/P9 and relevant transport/persistence ADRs |
| Analytical/research depth | [09](09-advanced-concepts.md), [13](13-research-problem-atlas.md), [14](14-how-the-reasoning-fits-together.md) | Current core-problem definitions; exact formulas/proofs remain canonical |
| Proof, limits, resources | [10](10-testing-and-proof.md), [17](17-limitations-and-open-questions.md), [18](18-performance-and-resources.md) | Testing standard, roadmap budgets, P10–P13, dated acceptance records |
| Lookup and presentation | [11](11-glossary-and-faq.md), [16](16-explain-the-project.md), [learning map](learning-map.md) | Synthesis of the linked chapters; no independent runtime claims |

## Selected implementation pointers inspected in this expansion

These pointers help connect concepts to implementation locations. They are not a comprehensive audit or proof of active runtime wiring:

- [PEP admission](../../crates/kargus-pep/src/admission.rs): signature/payload binding and target admission location.
- [Independence interfaces](../../services/kargus-assess/include/kargus/assess/independence.hpp): analytical representations and explicitly uncalibrated configuration context.
- [Consequence-certificate interfaces](../../services/kargus-assess/include/kargus/assess/consequence_certificate.hpp): target anchor and inaction-trajectory concepts.

Local Graphify supplied navigation pointers. Canonical definitions govern these explanations where comments, historical summaries, and implementation details differ. No inspected type, graph edge, or function presence is counted as formal, end-to-end, or release acceptance.

## Optional advanced references

The [Part II index](19-optional-advanced-reference.md) maps chapters 20–26 to their prerequisites. Their semantic grounding is P2/P3 for scoped support, P4 for consequence evaluation and safety gates, P7 for adapted ATMS/proof semantics, P8 for strategic policy transitions, P9 for assurance/composition, and accepted ADRs for architectural graph names, kernel mechanisms, and identity allocation.

These references contain educational pseudocode and complexity assumptions, not transcriptions or newly qualified implementations. The kernel and identity chapters additionally cite public primary documentation for [libbpf](https://docs.kernel.org/bpf/libbpf/libbpf_overview.html), [BPF ring buffers](https://docs.kernel.org/bpf/ringbuf.html), [BPF LSM](https://docs.kernel.org/bpf/prog_lsm.html), [DSSE](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md), and [SPIFFE](https://spiffe.io/docs/latest/spiffe-about/spiffe-concepts/). Only public generic documentation was accessed externally.

## Source use in the visual artifacts

The [diagram catalogue](diagrams/README.md) states each image's chapter and intended reading. Architecture/data diagrams are conceptual syntheses of the cited contracts. The dependency and admission examples are fictional teaching views. The latency chart visualizes roadmap targets; the queue chart visualizes declared arithmetic assumptions. None is a recovered runtime trace or measured performance chart.

The [writing guide](writing-guide.md) records public documentation research and plugin use. The [offline HTML](index.html) and [PDF](output/pdf/kargus-learning-handbook.pdf) are generated representations of these guides; the Markdown and canonical linked specifications remain the editable/source authorities.

## A source inconsistency to keep visible

During the documentation review on 30 October 2026, [P9 section 4.5](../../specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md) was found to describe a Higham-projected calculation in its derived-value witness example. [P2 section 4.3](../../specs/core-problems/02_Problem_2_Independence_Definition.md) and accepted ADR-0018 in the [decision register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md) explicitly reject that projection.

This handbook follows the accepted decision and P2's explicit semantic rule. The P9 wording remains a canonical-document reconciliation question; this documentation task does not edit it or infer that the mathematical/runtime qualification is complete. When following source links, retain this precedence and do not treat the conflicting example as an allowed algorithm.
