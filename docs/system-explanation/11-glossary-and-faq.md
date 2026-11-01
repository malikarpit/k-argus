# 11 — Glossary and common questions

[Reading guide](README.md) · **Level: any** · **Scope: plain-language lookup**

## Glossary

| Term | Meaning in this guide |
|---|---|
| ADR | Architecture decision record: an accepted choice and its rationale |
| Anchor | Process identity bound to host boot, cgroup, birth time, PID, and namespace |
| Blast radius | The resources and dependencies an action could affect |
| Capability | Signed, scoped, time-limited permission; the target still revalidates it |
| cgroup | A Linux mechanism for grouping and controlling processes |
| cgroup freeze | Temporarily suspend a group's execution; dependencies can still be affected |
| Counterfactual | Reasoning about what could happen if a proposed action were applied |
| DAG | Directed acyclic graph: directed dependencies with no cycles |
| DSSE | Dead Simple Signing Envelope: an envelope separating payload and signatures |
| eBPF | A Linux facility for running verifier-checked programs at supported hooks |
| Evidence lineage | How one statement derives from another; not proof of physical causation |
| Freshness | Whether information remains acceptable for the current use and context |
| IPC | Inter-process communication: messages crossing process boundaries |
| Lease | The bounded period during which a permission can be valid |
| LSM | Linux Security Module framework, including security hooks |
| mTLS | Mutual TLS: both transport peers authenticate with certificates |
| `N_eff` | Effective evidence quantity under the scoped independence model |
| Nonce | A value used in freshness/replay controls under a defined protocol |
| Oracle | An independent basis for checking the expected or actual result |
| PEP | Policy enforcement point: the target-side admission and execution boundary |
| Provenance | Explicit information about a statement's origin and observation basis |
| Reconciliation | Comparing desired and observed state and handling their difference |
| Replay | Resubmission of previously used or old work; acceptance depends on the contract |
| Ring buffer | A bounded transport used to pass kernel observations to userspace |
| UDS | Unix domain socket: a local communication endpoint |
| `Phi_admit` / `Φ_admit` | The target's independent action-admission gate |

## Common questions

**Is this just an alert collector?** The intended design also relates evidence, evaluates potential responses, separates authorization, and verifies bounded effects. Whether a particular complete path is demonstrated depends on its evidence.

**Does every suspicious observation trigger containment?** No. Observation, assessment, proposal, permission, and admission are separate stages. The path can stop at each relevant check.

**Why not let analysis execute its recommendation?** Analysis handles complex and potentially hostile inputs. A separate authority boundary limits what a mistaken or compromised analytical component can cause.

**Can several peers vote a statement into truth?** The accepted design rejects majority voting as a substitute for evidence assessment. Duplicated or dependent reports must not manufacture independent support.

**Does a signature prove truth?** It supports identity and integrity checks. The source can still be mistaken or compromised.

**Does a successful mesh acknowledgement prove assessment completion?** Only if that precise acknowledgement contract establishes it. Transport receipt alone does not.

**Is the basic explanation enough to implement a boundary?** No. Read the canonical contract, accepted ADRs, invariant definitions, and required negative cases first.

**Where should I start?** Read [summary](01-summary.md), [concepts](02-core-concepts.md), [architecture](03-architecture.md), then the [end-to-end walkthrough](04-end-to-end-system.md).

## Additional terms you will meet in deeper discussions

| Term | Plain-language meaning | Continue reading |
|---|---|---|
| Actuator/adapter | The constrained mechanism that attempts a permitted effect | [Components](06-components.md) |
| Attestation | A protocol-bound statement about a subject and its measured state | [Data flow](05-data-flow.md) |
| Canonicalization | A specified way to obtain bytes whose signed meaning is unambiguous | [Data flow](05-data-flow.md) |
| Checkpoint | A snapshot usable for recovery under a declared consistency contract | [Mesh/recovery](08-mesh-and-recovery.md) |
| Conflict mass | Explicit representation of disagreement in the model | [Reasoning](14-how-the-reasoning-fits-together.md) |
| Consequence certificate | An object describing evaluated response consequences and their context | [Reasoning](14-how-the-reasoning-fits-together.md) |
| Counterexample | A case that demonstrates a claimed property does not hold | [Testing](10-testing-and-proof.md) |
| Drift | A difference between intended and observed state | [Operations](15-deployment-and-operations.md) |
| Epoch | A generation/continuity context used by a protocol | [Core concepts](02-core-concepts.md) |
| Fail closed | Do not grant additional authority when required admission cannot be established | [Security](07-security-and-trust.md) |
| Fixture | Controlled test data or a replacement dependency | [Testing](10-testing-and-proof.md) |
| Hysteresis | Different transition conditions that help prevent rapid back-and-forth switching | [Reasoning](14-how-the-reasoning-fits-together.md) |
| Idempotency | A defined repeated request does not cause additional unintended effects | [Recovery](08-mesh-and-recovery.md) |
| Invariant | A property that must stay true through allowed system transitions | [Problem atlas](13-research-problem-atlas.md) |
| Journal/WAL | A log used to recover or account for state transitions under a contract | [Recovery](08-mesh-and-recovery.md) |
| Namespace | An OS isolation/naming context; not a separate physical host | [Deployment](15-deployment-and-operations.md) |
| Partial/unknown effect | Available evidence cannot establish the complete operation result | [Worked example](12-worked-example.md) |
| Percentile | A position in a distribution, such as the 99th percentile latency | [Performance](18-performance-and-resources.md) |
| Provenance laundering | A transformation hides untrusted origins behind a stronger-looking output | [Reasoning](14-how-the-reasoning-fits-together.md) |
| Queue | A bounded or unbounded collection of work waiting to be processed | [Performance](18-performance-and-resources.md) |
| Replay window | A contract-defined history range used to accept or reject repeated work | [Recovery](08-mesh-and-recovery.md) |
| Residency/RSS | Memory currently resident for a process or defined aggregate | [Performance](18-performance-and-resources.md) |
| Revocation | Withdrawal of previously usable authority or identity status | [Security](07-security-and-trust.md) |
| Safe hold | A contract-defined conservative state under uncertainty | [Limitations](17-limitations-and-open-questions.md) |
| Semantic continuity | Preserving security meaning across representations and boundaries | [Reasoning](14-how-the-reasoning-fits-together.md) |
| Shadow evaluation | Evaluate a candidate without granting it active policy authority | [Reasoning](14-how-the-reasoning-fits-together.md) |
| Threat hypothesis | A specific proposition being assessed in a declared context | [Advanced concepts](09-advanced-concepts.md) |

## Words that look similar but are different

| Pair | Distinction |
|---|---|
| Source / sender | Origin of the statement / peer currently delivering it |
| Subject / action target | What a report describes / what an action would affect |
| Integrity / truth | Protected bytes have not changed / the reported proposition is correct |
| Freshness / wall-clock recency | Validity under the protocol / a recent-looking timestamp |
| Duplicate / contradiction | Repeated same information / incompatible information |
| Correlated support / common failure | Redundant information / shared compromise or failure risk |
| Permission / effect | The operation is allowed under a grant / the operation actually happened |
| Recovery / eradication | Security state was restored under contract / the threat is gone |
| Test layer / evidence level | What kind of check ran / strength and scope of the supported claim |
| Containment E-tier / evidence E-level | Action impact classification / maturity of validation evidence |

## More questions people ask

**Why keep uncertainty if the system must make decisions?** A decision must respect the information actually available. Discarding uncertainty can manufacture confidence and allow an unjustified response. The design can constrain a response or retain a conservative state while keeping the unresolved question visible.

**Does denying an action mean doing nothing is safe?** No. The threat can remain active. An unsafe or unauthorized response cannot be justified by pretending inaction has no risk, and risk from inaction cannot waive protected constraints. See the consequence discussion in [reasoning](14-how-the-reasoning-fits-together.md).

**Why not keep all evidence forever?** Unbounded retention violates resource limits and can cause exhaustion. Retention, expiry, and recovery rules must preserve the required history within declared bounds and make lost/rejected work visible.

**Why are there so many specifications?** Different problems need precise definitions: evidence meaning, independence, consequences, authority, distributed state, composition, and empirical validation. The [problem atlas](13-research-problem-atlas.md) maps those documents to everyday questions.

**Can this guide replace those specifications?** It gives you the mental model and examples needed to understand them. Implementing or qualifying a boundary still requires exact contracts, invariant definitions, tests, and scope-matched evidence.

**How do I explain this to a nontechnical person?** Begin with the problem of acting on unreliable reports, then describe observation, analysis, permission, and the target's final check. Use the scripts in [the teaching kit](16-explain-the-project.md).

**Sources:** [Problem 1](../../specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md); [ADR register](../../specs/engineering-blueprint/03_DECISION_REGISTER.md), ADR-0017–ADR-0024; [operating contract](../../AGENTS.md), sections 0 and 6; [problem atlas](13-research-problem-atlas.md) for topic-specific canonical links.

<!-- learning-navigation:start -->
---

[Previous: 10](10-testing-and-proof.md) · [Home](README.md) · [Learning map](learning-map.md) · [Glossary](11-glossary-and-faq.md) · [Sources](source-map.md) · [Diagrams](diagrams/README.md) · [Next: 12](12-worked-example.md)
<!-- learning-navigation:end -->
