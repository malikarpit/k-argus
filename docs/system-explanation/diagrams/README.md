# Diagram catalogue

[Home](../README.md) · [Learning map](../learning-map.md) · [Offline handbook](../index.html)

All diagrams are local, editable explanatory artifacts. They show intended responsibilities, fictional examples, specification targets, or explicitly assumed arithmetic. They are not runtime traces or acceptance results. Each chapter explains the edge meanings and limitations.

| Diagram | Form | Explanation | Editable source |
|---|---|---|---|
| [A learning path from first principles to teaching the project](learning-path.svg) | dependency graph | [Read the chapter](../learning-map.md) | [DOT source](learning-path.dot) |
| [K-ARGUS in its environment: intended responsibilities](system-context.svg) | context diagram | [Read the chapter](../01-summary.md) | [DOT source](system-context.dot) |
| [Trust zones and the distinct target admission boundary](trust-zones.svg) | trust-boundary diagram | [Read the chapter](../03-architecture.md) | [DOT source](trust-zones.dot) |
| [O0-O6 semantic lifecycle: information before authority](data-lifecycle.svg) | object lifecycle | [Read the chapter](../05-data-flow.md) | [DOT source](data-lifecycle.dot) |
| [Five coordinates identify a process instance](process-anchor.svg) | identity binding | [Read the chapter](../05-data-flow.md) | [DOT source](process-anchor.dot) |
| [Signing protects bytes; truth and authority remain separate](envelope-integrity.svg) | integrity boundary | [Read the chapter](../02-core-concepts.md) | [DOT source](envelope-integrity.dot) |
| [Conceptual component handoffs and separate authority](component-handoffs.svg) | responsibility graph | [Read the chapter](../06-components.md) | [DOT source](component-handoffs.dot) |
| [Grouped target-admission questions: conceptual decision tree](target-admission.svg) | decision tree | [Read the chapter](../07-security-and-trust.md) | [DOT source](target-admission.dot) |
| [Two delivery routes preserve one original statement](mesh-provenance.svg) | provenance graph | [Read the chapter](../08-mesh-and-recovery.md) | [DOT source](mesh-provenance.dot) |
| [Recovery requires validation beyond process startup](recovery-state.svg) | state-transition model | [Read the chapter](../08-mesh-and-recovery.md) | [DOT source](recovery-state.dot) |
| [Fictional service dependency: restricting one worker has consequences](dependency-impact.svg) | dependency graph | [Read the chapter](../12-worked-example.md) | [DOT source](dependency-impact.dot) |
| [Shared derivation is not independent corroboration](support-lineage.svg) | lineage graph | [Read the chapter](../09-advanced-concepts.md) | [DOT source](support-lineage.dot) |
| [Evidence strength increases only with new scoped proof](evidence-ladder.svg) | evidence ladder | [Read the chapter](../10-testing-and-proof.md) | [DOT source](evidence-ladder.dot) |
| [Candidate policy is gated before any active promotion](policy-adaptation.svg) | gated lifecycle | [Read the chapter](../14-how-the-reasoning-fits-together.md) | [DOT source](policy-adaptation.dot) |
| [Four planes prevent intent, permission, knowledge, and effect from collapsing](four-state-planes.svg) | state-plane map | [Read the chapter](../14-how-the-reasoning-fits-together.md) | [DOT source](four-state-planes.dot) |
| [Trace the last established milestone instead of assuming completion](observability-milestones.svg) | milestone flow | [Read the chapter](../15-deployment-and-operations.md) | [DOT source](observability-milestones.dot) |
| [Conceptual deployment responsibilities within one node](deployment-view.svg) | deployment schematic | [Read the chapter](../15-deployment-and-operations.md) | [DOT source](deployment-view.dot) |
| [Four maturity increments: implementation dependencies, not current status](roadmap.svg) | roadmap | [Read the chapter](../learning-map.md) | [DOT source](roadmap.dot) |
| [P1-P13 responsibility map: semantic safety plus empirical validation](problem-atlas.svg) | problem responsibility map | [Read the chapter](../13-research-problem-atlas.md) | [DOT source](problem-atlas.dot) |
| [Illustrative evidence-to-effect sequence](end-to-end-sequence.svg) | sequence diagram | [Read the chapter](../04-end-to-end-system.md) | [Diagram data](diagram-data.json) |
| [Specification stage ceilings: targets, not measurements](latency-budget.svg) | requirement budget chart | [Read the chapter](../18-performance-and-resources.md) | [Diagram data](diagram-data.json) |
| [Illustrative constant-rate queue: arrivals 1000/s, service 800/s](queue-growth.svg) | illustrative arithmetic chart | [Read the chapter](../18-performance-and-resources.md) | [Diagram data](diagram-data.json) |
| [Optional Part II: choose the mechanism you need](advanced-reference-map.svg) | optional advanced conceptual reference | [Read the chapter](../19-optional-advanced-reference.md) | [DOT source](advanced-reference-map.dot) |
| [A useful algorithm explanation binds assumptions, result meaning, and independent checks](algorithm-contract.svg) | optional advanced conceptual reference | [Read the chapter](../20-algorithm-contracts-and-procedures.md) | [DOT source](algorithm-contract.dot) |
| [Alternative supports and opposing claims remain distinct](atms-support.svg) | optional advanced conceptual reference | [Read the chapter](../21-atms-support-and-proof-bases.md) | [DOT source](atms-support.dot) |
| [Response eligibility and ranking remain separate from execution authority](safety-gates.svg) | optional advanced conceptual reference | [Read the chapter](../22-crhc-and-safety-shields.md) | [DOT source](safety-gates.dot) |
| [Policy adaptation is proposed, evaluated, and admitted under stable constraints](strategic-loop.svg) | optional advanced conceptual reference | [Read the chapter](../23-strategic-adversary-adaptation.md) | [DOT source](strategic-loop.dot) |
| [Graph families answer different questions and retain their own edge semantics](graph-families.svg) | optional advanced conceptual reference | [Read the chapter](../24-graph-models-and-interactions.md) | [DOT source](graph-families.dot) |
| [Bounded kernel observation feeds active draining and bounded idle waiting](kernel-ingestion.svg) | optional advanced conceptual reference | [Read the chapter](../25-kernel-fast-paths.md) | [DOT source](kernel-ingestion.dot) |
| [Approved key lifecycle and historical interpretation do not revive current permission](identity-lifecycle.svg) | optional advanced conceptual reference | [Read the chapter](../26-identity-and-cryptographic-lifecycle.md) | [DOT source](identity-lifecycle.dot) |

## How to read and reuse these visuals

A context diagram names the surrounding actors. A trust/deployment view names responsibility boundaries. A sequence shows the conceptual order of interactions. A lifecycle follows semantic object types. Decision and recovery diagrams show teaching branches rather than an exhaustive validator or implementation enum. Dependency/provenance graphs require their exact edge labels; derivation is not physical causation.

The budget chart uses roadmap requirements, not measured latencies. The queue chart uses fictional constant rates with no expiry/rejection. Read the numeric tables and assumptions in [the performance chapter](../18-performance-and-resources.md) before reusing either chart.

SVG files retain text and remain sharp when enlarged. DOT files are editable Graphviz sources. The three custom views use [diagram data](diagram-data.json) and the documented local renderer. PNG copies under `output/figures/` are generated solely for the printable handbook. Rebuild after changing a source; see [the tools guide](../tools/README.md).

Prefer a few relevant visuals in a presentation rather than showing the entire catalogue. Keep the source/assumption caption and proof limit attached. [The teaching kit](../16-explain-the-project.md) suggests a presentation sequence.
