# 03 — Architecture: who does what

[Reading guide](README.md) · **Level: Basic** · **Scope: intended design**

The architecture divides observation, analysis, and authority into four trust zones. A trust zone describes a security responsibility and its permitted privileges.

## The four zones

| Zone | Main responsibility | Important boundary |
|---|---|---|
| 0 — Kernel | Observe relevant activity through Linux mechanisms such as eBPF hooks | Kernel programs must be small and bounded |
| 1 — Observation boundary | Receive records, validate them, and construct source-attributed evidence | Kernel-facing privileges must stay minimal |
| 2 — Analysis | Relate evidence, assess hypotheses, and produce proposals | Analysis has no actuation authority |
| 3 — Authorization and target enforcement | Evaluate permission and independently admit actions at the target | The target retains a local veto |

```mermaid
flowchart TD
    K["Zone 0: kernel observation"] -->|"local records"| B["Zone 1: observation and evidence boundary"]
    B -->|"evidence"| A["Zone 2: analysis and proposal"]
    P["Remote peer evidence"] -->|"receiver validation"| A
    A -->|"proposal; zero authority"| U["Zone 3: authorization"]
    U -->|"bounded capability"| T["Zone 3: target admission and enforcement"]
    T --> R["Effect verification and audit result"]
```

Read the diagram from top to bottom. Local activity becomes evidence, evidence is interpreted, a response may be proposed, and permission is checked separately. The remote-evidence arrow summarizes a receiving boundary; it is not a direct network socket into the analytical core.

## Zones and deployment are different views

A crate, class, or folder is a code organization choice. Security isolation also requires separate processes, appropriate operating-system identities, restricted permissions, and narrow inter-process communication. Drawing four boxes cannot prove that those controls are active on a running host.

Some supporting services, such as the mesh gateway, do not fit neatly into one box in this introductory picture. Their exact process and privilege allocation must follow accepted decisions and deployment contracts.

## Why use different languages?

ADR-0002 accepts a C++20 analytical core with Rust security boundaries. The analytical domain handles complex reasoning. The security boundaries constrain input, identity, and authority. The language choice does not itself prove the boundaries secure.

## Reading the trust boundaries more carefully

![Trust zones with separate evidence, proposal, capability, and effect boundaries](diagrams/trust-zones.svg)

Each crossing changes what the receiving component is allowed to assume. The broker receives observations, the analytical core receives admitted information, the authority receives a proposal, and the target receives a limited capability. Receiving an object does not transfer all privileges of the sender.

The target box is intentionally separate from the issuer even though both belong to Zone 3. They perform different checks. An issuer can approve a proposal under its policy, while the target rejects use because its local state changed, the lease expired, or the target/scope binding fails.

## Code organization versus running processes

| View | What it helps explain | What it cannot prove |
|---|---|---|
| Repository directories | Where a responsibility is implemented | Which processes are running |
| Crates and libraries | Compile-time code ownership and dependencies | Privilege isolation |
| Processes and UIDs | OS execution and access boundaries | Complete semantic validation |
| IPC endpoints | Which processes may exchange which messages | That every message was correctly interpreted |
| Kernel hooks/maps | Observation and enforcement mechanisms | Correct full-system integration |
| Testbed | A specific configured runtime environment | Other hosts, architectures, or deployment modes |

A library can be loaded into a privileged process. A separate process can still have excessive permissions. An apparently hardened service file can differ from the active installed settings. The architectural view, deployment view, and execution evidence must agree before claiming isolation.

## What happens to information at each boundary

The observation boundary constrains hostile or malformed input and preserves source identity. The network receiving boundary constrains external message sizes, identities, and freshness. The analytical boundary preserves uncertainty and the difference between evidence and judgment. The authorization boundary converts only permitted proposals into limited grants. The target boundary binds the exact action to the exact resource and current local conditions.

The **effect boundary** asks a final question: did the permitted change actually happen within its limits? Logging “success” in the same component that attempted the operation can be useful evidence, but an independent effect check is stronger for acceptance.

## What is intentionally absent from this simple picture

The picture leaves out many queues, journals, key lifecycle operations, startup paths, and research components so a first-time reader can see the main separation. That does not mean those mechanisms are optional. [Mesh and recovery](08-mesh-and-recovery.md), [deployment and operations](15-deployment-and-operations.md), and [performance](18-performance-and-resources.md) explain the additional views.

Do not interpret an arrow as proof that two components share a database or run inside one process. The project requires narrow typed communication and storage ownership across trust zones. Exact schemas and active deployment configuration must be checked separately.

## How to explain this diagram to another person

Start with the top box: “This is where activity becomes an observation.” Follow the evidence arrow: “This boundary packages and validates what was reported.” Move to analysis: “Here the system reasons and proposes.” End at authority and target: “Permission is issued separately and checked again where the effect would occur.” Then add the remote-evidence branch and explain that it contributes information without bypassing local checks.

**Check your understanding:** Which zone can suggest a response but cannot authorize itself? Zone 2. Why draw two boxes within Zone 3? Issuance and local target admission are distinct responsibilities.

**Sources:** [foundation architecture](../../specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), sections 4, 7–9, and 31; [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0002, ADR-0007, ADR-0020; [operating contract](../../AGENTS.md), sections 5.1–5.2.

**Next:** [End-to-end system](04-end-to-end-system.md).

<!-- learning-navigation:start -->
---

[Previous: 02](02-core-concepts.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 04](04-end-to-end-system.md)
<!-- learning-navigation:end -->
