# 15 — From architecture to running processes

[Home](README.md) · **Level: intermediate to advanced** · **Prerequisites:** [architecture](03-architecture.md), [components](06-components.md), [mesh/recovery](08-mesh-and-recovery.md) · **Scope: conceptual operating model, not an installation or actuation runbook**

Architecture explains responsibilities. Deployment explains where they run, which identities and privileges they have, how they communicate, and how they start and recover. A diagram is incomplete until those questions have concrete answers in the declared testbed.

## A deployment view of one node

![Conceptual one-node deployment separates kernel observation, broker, analysis, authority, target enforcement, and remote transport](diagrams/deployment-view.svg)

This is an ownership/communication schematic. It does not certify the current installation, exact UID assignments, enabled hooks, or active sockets. The authoritative service definitions and current execution evidence are needed to answer those questions.

## What each process needs at startup

| Responsibility | Required context to establish | Why failure must be visible |
|---|---|---|
| Kernel lifecycle | Supported Linux environment, program/map lifecycle authority, applicable hooks | An unloaded or rejected program cannot observe/enforce its path |
| Broker | Correct record contract, inherited/approved kernel resources, bounded egress | Reading bytes with the wrong layout corrupts meaning |
| Evidence/signing | Approved identity/key context and canonicalization contract | A signing failure cannot be reported as created evidence |
| Mesh | Declared peer identities, transport and receiver policy, bounded queues | A connection alone does not establish admitted statements |
| Analysis | Unprivileged identity, input contract, model/policy context, state ownership | Running analysis with excess privilege breaks the intended boundary |
| Authorization | Approved issuer context and policy/reference validation | Issuer startup is not permission for every proposal |
| Target PEP | Local target bindings, allowed issuer context, replay/lease and action policy | Admission must not proceed with missing required controls |
| Recovery owners | Valid history/checkpoint context and reconciliation rules | Technical startup cannot silently declare validated recovery |

The precise order is deployment-specific. The rule is that missing prerequisites must produce a bounded, explicit state rather than a fabricated “ready” indication.

## Healthy has several meanings

| Statement | What it establishes | What remains open |
|---|---|---|
| “The process exists” | The OS has a running process | Correct configuration or useful work |
| “The service is ready” | Its declared readiness condition was met | End-to-end semantic correctness |
| “The peer connected” | A transport/session milestone | Statement admission and analysis completion |
| “The queue drained” | Pending-work accounting changed | Whether work completed, expired, or was rejected |
| “The action returned success” | An adapter reported an outcome | Independent effect confirmation |
| “The application restarted” | A workload lifecycle event happened | Threat eradication and security-state continuity |

Operational documentation should name the milestone rather than collapse all of them into a single green indicator.

## Logs and counters should explain the chain

A useful trace links an occurrence, its evidence identity, delivery/admission milestones, assessment, proposal, capability reference, target outcome, and effect observation. The exact fields follow the logging contract. Logs must avoid raw secrets and sensitive bearer material; a correlation identifier is not permission to expose a token.

![Milestone trace separates capture, evidence, delivery, admission, assessment, authorization, and effect](diagrams/observability-milestones.svg)

When the chain stops, identify the last established milestone and the explicit rejection/error after it. A count of received messages cannot establish a count of completed assessments. Drop and resource-limit counters are part of the explanation, not inconvenient numbers to hide.

## Kernel reality and intended state can diverge

Configuration can say a restriction should exist while an active map or cgroup does not reflect it. Reconciliation compares intended and observed state under its authority contract. It needs an independent observation of kernel/target state and a bounded correction path.

Automatic repair is still an action. It must not be used to bypass target admission, erase unknown outcomes, or widen a scope because an operational component wants the system to look healthy.

## Environments are different evidence scopes

| Environment | Useful for | Limitation to retain |
|---|---|---|
| Local portable development | Documentation, pure logic, some component checks | Does not exercise Linux verifier/hooks by itself |
| Linux namespace testbed | Repeatable local network/fault scenarios | Participants share a physical host/kernel unless otherwise stated |
| Isolated Linux VM | Kernel, process, systemd, and effect tests at its scope | The VM architecture/configuration bounds the result |
| Independent-host deployment | Actual cross-host operation and failure domains | Requires its own identities, timing, isolation, and measurements |
| Clean release testbed | Packaging, install, upgrade, rollback | Cannot inherit success from a dirty developer checkout |

Linux is the ground truth for Linux eBPF behavior. Passing a portable syntax or host-side harness check is useful but cannot establish Linux load/attach or effect behavior. Architecture-specific qualification must also match the target requirement.

## Where to go for actual operations

Use the current approved runbook and preflight for the intended environment. Relevant starting locations are [systemd definitions](../../deploy/systemd/), [getting-started documentation](../getting-started/quickstart.md), [operational fault/recovery runbook](../operational/RUNBOOK_OPERATIONAL_FAULT_AND_RECOVERY.md), and dated [project-state evidence](../project-state/). Check their date, prerequisites, and relation to current source before execution.

This chapter intentionally contains no commands that load kernel programs, modify cgroups, mint capabilities, or affect workloads. It teaches what an operator must understand before using a qualified runbook. It is not itself a claim that those procedures currently satisfy release acceptance.

## Check your understanding

**Question:** A service manager says every process is running. Does that establish the whole security loop works? **Answer:** No. Readiness, boundary validation, analysis completion, target admission, effects, recovery, and resources need their own scoped observations.

**Question:** Why are journals owned separately? **Answer:** Different trust/process boundaries have different responsibilities. Shared mutable storage would blur those boundaries; communication should stay narrow and typed.

**Sources:** [foundation architecture](../../specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), sections 4, 7–9, 17–18, 31; [operating contract](../../AGENTS.md), sections 5–7; [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0003, ADR-0006–ADR-0011, ADR-0014–ADR-0016.

**Next:** [Teaching kit](16-explain-the-project.md), [limitations](17-limitations-and-open-questions.md), or [performance](18-performance-and-resources.md).

<!-- learning-navigation:start -->
---

[Previous: 14](14-how-the-reasoning-fits-together.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 16](16-explain-the-project.md)
<!-- learning-navigation:end -->
