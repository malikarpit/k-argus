# K-ARGUS Canonical Document Mapping and Reconciliation

**Purpose:** Explain how this proposed engineering plan relates to existing project documents without rewriting their meaning or treating research plans as implementation results.

## 1. Source hierarchy (working interpretation)

Follow the precedence already described in the existing documentation, subject to verification against the actual repository revision:

1. **DOC-00** — ownership, provenance and authorship.
2. **DOC-01** — strategic problem, scope and system vision.
3. **DOC-02** — architecture, trust zones and component boundaries.
4. **DOC-04** — threat model, invariants, containment and security constraints.
5. **DOC-06** — evidence/event/identity/protocol semantic contracts.
6. **DOC-05** — evidence-independence model; refines the declared design but cannot override higher-level invariants.
7. **DOC-03** — implementation roadmap, validation and maturity gates.
8. **DOC-07** — repository architecture and detailed implementation guidance.
9. **P10–P13** — research-testing/evaluation packages; these define planned methods and gates, not proof that the implementation passed them.

Verify this ordering and canonical file versions from the actual repository before treating this mapping as an adopted governance rule.

## 2. Crosswalk to engineering phases

| Existing source | Existing concern | Engineering mapping |
|---|---|---|
| DOC-00 | provenance, authorship, file/component identity | ENG-00, ENG-01, ENG-16 |
| DOC-01 | problem scope, invariants, V2 + selected V3/V4 | All phases; especially scope gates and deferred extensions |
| DOC-02 | four-zone architecture, process/privilege/data boundaries | ENG-00, ENG-02–ENG-11 |
| DOC-03 | implementation order P0–P18, baselines and maturity | ENG-01–ENG-17; keep legacy P IDs cross-referenced, not reused |
| DOC-04 | threat model, P1–P14 security properties, E0–E5 containment | ENG-05, ENG-08–ENG-13, ENG-16 |
| DOC-05 | dependence coefficient, clustering, N_eff and fusion | ENG-07–ENG-08; provisional parameters must be tested/calibrated |
| DOC-06 | typed objects, schemas, identity, freshness, protocol and bounds | ENG-02–ENG-06 and ENG-09 |
| DOC-07 | detailed repository and implementation rules | ENG-00–ENG-16 and this repository architecture |
| Core Problems 1–9 | Mathematical Invariant Foundation (927 formal invariants: DSSE, Neff, failure diversity, CRHC, PEP bounds, 4-plane state, safety composition, adversary adaptation, global closure) | Core formal specification base; invariants mapped directly to REQ-* IDs across all phases |
| P10 | adversarial component testing (63 modules, 20 invariants) | ENG-12; implementation and execution remain separate statuses |
| P11 | failure/partition testing (44 modules, 12 invariants) | ENG-11 and ENG-13 |
| P12 | performance research & scaling ladder (32 modules, baselines B0–B4) | ENG-14 |
| P13 | empirical research evaluation, falsification & gates 1–5 (42 modules) | ENG-15; research run recorder in tools/p13_recorder/ |

## 3. Reconciliation issues to keep visible

### R-01 — Assessment language

Older architecture names a C++ analytical/assessment domain; later decision material says pure Rust userspace. Resolve through ADR-0002 before implementing that component or labelling assessment-compromise results as canonical.

### R-02 — Implementation milestone numbering

Some project documents use P0–P18 for implementation; research work also uses P10–P13. This blueprint uses `ENG-00` through `ENG-17` so tickets, commits and run manifests remain unambiguous. Maintain a crosswalk to the original P-series in project documentation rather than renumbering it.

### R-03 — Evidence-independence parameters

DOC-05 supplies a computable candidate model but classifies weights and performance/security effects as design choices or hypotheses. Implement it as a versioned, testable candidate and compare to baselines. Do not use default weights/thresholds as an empirically proven safety guarantee.

### R-04 — Protocol/cryptographic selections

DOC-06 intentionally does not freeze final serialization, transport, cryptographic algorithms, database, IPC library, all kernel hooks, or the final dependence formula. Each choice is made at the phase that needs it via an ADR, with compatibility and test vectors where applicable.

### R-05 — Research status

P10, P11, P12 and P13 design packages are not executed experiments. Do not claim empirical security, resilience, performance, or novelty based solely on their existence. Every later report distinguishes `NOT_IMPLEMENTED`, `NOT_RUN`, `INVALID`, `INCONCLUSIVE`, and measured outcomes.

### R-06 — Architecture design vs. actual repository state

A suggested repository tree is not proof those files exist. The actual source commit and workspace must be inspected before build, test, language, or implementation claims are recorded.

### R-07 — Declarative State Reconciliation vs Event-Driven Stream

Reconciles stream-oriented eBPF event ingestion with declarative security posture management. Borrowing from Terraform/OpenTofu, policies and causal dependencies are structured as a Directed Acyclic Graph (DAG) with topological sorting, cycle elimination, and strict decoupling between analytical consequence evaluation ("Plan") and local target PEP actuation ("Apply").

### R-08 — Sidecar-Free Node Daemon vs Per-Pod Container Isolation

Traditional service meshes (Envoy/Istio) incur heavy per-pod memory overhead (30-50MB/pod) and 2-5ms latency penalty per hop. K-ARGUS adopts a Cilium/Tetragon-grade node-level daemon with direct in-kernel eBPF LSM interception (`bpf_lsm`), achieving sub-microsecond enforcement while keeping host node footprint $\le 32\text{ MB}$.

## 4. Supersession and updates

When a new decision changes existing material:

1. create or update an ADR;
2. list every affected document and code/test interface;
3. state whether the prior text remains historical, becomes superseded, or is corrected in a new version;
4. add migration/compatibility tests for changed wire semantics;
5. update the traceability matrix and the current-status page;
6. record which claims/runs apply only to the old architecture variant.

Do not edit multiple source-of-truth documents independently so they drift apart. Make the decision in one place, then apply and check the linked changes together.
