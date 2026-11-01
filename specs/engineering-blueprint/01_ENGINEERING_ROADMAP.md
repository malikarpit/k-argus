# K-ARGUS Engineering Roadmap

**Document Version:** `2.0.0-CANONICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Status:** Master execution plan — dependency-ordered phases, batches, exit gates, and maturity increments.  
**Planning Method:** Dependency-ordered phases and batches with observable exit gates rather than calendar promises.  
**Rule:** No phase advances solely because its code compiles; each gate requires the specified observable evidence.  
**Related Documents:** [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md), [`specs/core-problems/README.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/README.md), [`09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md)

---

## 0. Guiding Principles

### 0.1 Non-Negotiable Core Philosophies

| # | Philosophy | Quantified Objective / Guardrail |
|---|---|---|
| Φ-1 | **Uncompromising Security** — Zero Trust, Least Privilege, Fail-Closed, Single-Component Containment | No component compromise expands privileged action authority |
| Φ-2 | **Extreme Systems Performance** — Microsecond datapath, zero-allocation hot paths, minimal footprint | $L_{E2E} \le 10\text{ ms}$ (E3 hard containment); nominal targets: $32\text{ MB}$ aggregate RSS and $0.5\%$ CPU overhead, with documented variance and hard guardrails per ADR-0027 |
| Φ-3 | **Absolute Confidentiality** — Zero telemetry exfiltration, air-gapped reproducibility | Zero external beacons; all pipelines run air-gapped |
| Φ-4 | **Scientific Integrity** — $\text{ResearchClaim} \subseteq \text{ObservedEvidence}$ | No fabricated benchmarks; no uncalibrated weight claims |

### 0.2 Industry Benchmark Pillars

```text
┌─────────────────────────────────┬───────────────────────────────┬────────────────────────┐
│   TERRAFORM / OPENTOFU          │     CILIUM / TETRAGON         │    SPIFFE / SPIRE      │
│   Declarative State & DAG       │     eBPF Kernel LSM           │    Cryptographic ID    │
├─────────────────────────────────┼───────────────────────────────┼────────────────────────┤
│ • Declarative desired state     │ • Sidecar-free node daemon    │ • Ephemeral SVIDs      │
│ • Plan vs Apply decoupling      │ • Direct bpf_lsm interception │ • Automated rotation   │
│ • DAG topological execution     │ • Sub-microsecond filtering   │ • DSSE envelopes       │
│ • Continuous drift detection    │ • Lock-free ring buffer       │ • Provenance chains    │
│ • Distributed state locking     │ • Kernel-level containment    │ • Anti-spoofing        │
└─────────────────────────────────┴───────────────────────────────┴────────────────────────┘
```

### 0.3 Maturity Increments

The roadmap is organized into **four maturity increments**, each building on the previous:

| Increment | Phases | Goal | Key Deliverable |
|---|---|---|---|
| **MVP-0: Foundation** | ENG-00 → ENG-02 | Decisions closed, repository operational, first real kernel event observed | Working eBPF observation pipeline on Linux |
| **MVP-1: Local Security Loop** | ENG-03 → ENG-05 | Single-node evidence chain with integrity, assessment, and traceable results | Local evidence-to-assessment pipeline with DSSE signing |
| **MVP-2: Distributed Mesh** | ENG-06 → ENG-11 | Multi-node evidence exchange, independence model, authorization, enforcement, failure resilience | Two-node secure mesh with capability-bounded enforcement |
| **Post-MVP: Research & Release** | ENG-12 → ENG-17 | Empirical validation campaigns, production hardening, extensions | Publication-grade research package and release artifacts |

---

## 1. Roadmap Conventions

### 1.1 ID Scheme

The existing documents use P0–P18 for implementation milestones in one roadmap and P10–P13 for research programs. To avoid ID collisions, this plan uses **ENG-00, ENG-01, ...** for engineering phases and `ENG-xx-Bnn` for batches. Existing P10/P11/P12/P13 names remain research-program IDs; do not renumber or reuse them.

### 1.2 Batch Contract

Each batch must have:

- A narrow goal and explicit non-goals
- Named interfaces/files it changes
- Owner crate(s) and trust zone
- Acceptance criteria stated as observable behavior
- Tests that would fail on a regression, with test layer (L0–L9) specified
- Logs/metrics sufficient to debug a failure
- Core Problem invariant references (`INV-*`, `P*-*`)
- Requirement traceability (`REQ-*`)
- A small, mergeable change set

### 1.3 No Calendar Estimates

Estimate batches only after the selected implementation variant and development machine/test environment have been confirmed.

### 1.4 Stagewise Latency Budget

Every phase must account for its contribution to the end-to-end detection-to-containment budget:

$$L_{E2E} = L_{\text{obs}} + L_{\text{norm}} + L_{\text{evid}} + L_{\text{dist}} + L_{\text{assess}} + L_{\text{auth}} + L_{\text{act}} \le 10\text{ ms}$$

| Stage | Budget Target | Owner Phase |
|---|---|---|
| $L_{\text{obs}}$ (Kernel observation → ring buffer) | $\le 5\ \mu\text{s}$ | ENG-02 |
| $L_{\text{norm}}$ (Normalization & validation) | $\le 50\ \mu\text{s}$ | ENG-03 |
| $L_{\text{evid}}$ (Evidence creation + DSSE signing) | $\le 200\ \mu\text{s}$ | ENG-04 |
| $L_{\text{dist}}$ (Peer exchange + receiver validation) | $\le 2\text{ ms}$ | ENG-06 |
| $L_{\text{assess}}$ (Graph query + independence + fusion) | $\le 5\text{ ms}$ | ENG-07/08 |
| $L_{\text{auth}}$ (Policy evaluation + capability minting) | $\le 500\ \mu\text{s}$ | ENG-09 |
| $L_{\text{act}}$ (Target PEP validation + kernel enforcement) | $\le 2\text{ ms}$ | ENG-10 |

### 1.5 Resource Targets and Guardrails (ADR-0027)

| Resource | Target or hard guardrail | Verification Phase |
|---|---|---|
| Aggregate host resident memory | Nominal target $\le 32\text{ MB}$ under a declared P12 workload; accept variance only inside a predeclared review band | ENG-14 |
| CPU overhead at nominal throughput | Nominal target $\le 0.5\%$ against a declared baseline; accept variance only inside a predeclared review band | ENG-14 |
| eBPF stack per program | Hard limit $\le 512\text{ bytes}$ | ENG-02 |
| Ring buffer allocation | Hard bounded allocation, with drop counters | ENG-02 |
| Evidence payload size | Hard bounded per schema | ENG-03/04 |

The 32 MB and 0.5% values were previously treated as hard ceilings. ADR-0027 changes them to nominal measured targets because process RSS differs from cgroup memory charge and CPU quota is a throttle rather than an overhead measurement. Declare any variance band before the P12 campaign; an unadjudicated or out-of-band result does not meet the target. Per-service `MemoryMax`/OOM, latency and recovery gates, bounded queues, safety invariants, nominal zero-loss criteria, and declared fault-loss allowances remain binding. Record the measurement boundary and any variance in the P12 report.

---

## 2. Phase Map

| Phase | Increment | Goal | Main Output | Exit Gate | Core Problems Referenced |
|---|---|---|---|---|---|
| ENG-00 | MVP-0 | Resolve source-of-truth and expensive decisions | ADRs, requirement map, accepted repo plan | No unresolved choice blocks the next batch | P1 (schemas), P5 (auth model) |
| ENG-01 | MVP-0 | Repository and developer foundation | Reproducible Linux build/test environment and CI | Clean checkout passes baseline gates | — |
| ENG-02 | MVP-0 | Real kernel observation via eBPF LSM | One process-execution event from eBPF to userspace | Event path and loss/error behavior demonstrated | P1 (`INV-E01`–`INV-E07`) |
| ENG-03 | MVP-1 | Normalize and contract the event | Versioned observation contract and validators | Valid/invalid fixtures behave deterministically | P1, P6 (`P6.1`, `P6.3`) |
| ENG-04 | MVP-1 | Construct local evidence with DSSE | Evidence envelope, provenance, integrity, freshness | Tamper/replay/staleness tests pass locally | P1, P5 (`INV-AUTH-*`), P6 (`P6.5`) |
| ENG-05 | MVP-1 | Local assessment baseline with DAG foundations | Deterministic local rule/baseline with DAG state model | Known fixture results and false-positive cases recorded | P2, P3, P4 (`P4.1`–`P4.3`), P7 |
| ENG-06 | MVP-2 | Two-node evidence exchange | Authenticated peer exchange and receiver validation | Two-node happy/error paths pass in Linux testbed | P1, P5, P6 (`P6.6`, `P6.7`) |
| ENG-07 | MVP-2 | Evidence graph, DAG engine, and comparison baselines | Support/contradiction/duplication/causal links; B0–B3 controls; DAG topological execution | Identical fixture inputs reach all baselines; outputs recorded | P2, P3, P4, P6 (`P6.8`), P7, P8 |
| ENG-08 | MVP-2 | Independence model T1 | Versioned $N_{\text{eff}}$/fusion implementation | Golden, property, adversarial, and sensitivity tests pass | P2 (`INV-IND-*`), P3 (`INV-PROJ-*`) |
| ENG-09 | MVP-2 | Capability authorization | Proposal-to-capability boundary with scoped expiry and nonce | Assessment cannot directly perform privileged effects | P5 (`INV-AUTH-01`–`INV-AUTH-25`) |
| ENG-10 | MVP-2 | Safe local enforcement via eBPF LSM | Target-side verification and low-impact action adapter | Actions bounded, auditable, reversible; tested in disposable VM | P4 (`P4.4`), P5 (`P5.6`, `P5.7`), P7 |
| ENG-11 | MVP-2 | Distributed failure behavior | Partition, restart, replay, loss, delay, reorder, recovery | High-impact authority never increases due to uncertainty | P6 (`P6.6`–`P6.9`), P7, P8, P9 |
| ENG-12 | Post-MVP | Adversarial component campaign (P10) | Research P10 implementation and run harness | Valid runs produce complete manifests and oracle results | P10 (63 modules, `INV-P10-*`) |
| ENG-13 | Post-MVP | Fault/partition campaign (P11) | Research P11 implementation and run harness | Fault scenarios repeatable; invalid/aborted runs retained | P11 (44 modules, `INV-P11-*`) |
| ENG-14 | Post-MVP | Performance campaign (P12) | Research P12 instrumentation and baselines | Reproducible measurement pipeline; no unmeasured speed claims | P12 (32 modules, B0–B4) |
| ENG-15 | Post-MVP | Integrated research evaluation (P13) | P13 data/analysis/claim traceability package | Claims map to valid runs, baselines, analysis, uncertainty | P13 (42 modules, Gates 1–5) |
| ENG-16 | Post-MVP | Release and production hardening | Packaging, upgrade, service isolation, operational docs | Clean-machine install/rollback/smoke test | P9 (closure), P7 (composition) |
| ENG-17 | Post-MVP | Deferred extensions | V3/V4 remainder, containers/K8s, advanced trust, optional ML | Extension promoted only by approved ADR | P8 (adaptation), P9 (assurance) |

---

## 3. MVP-0: Foundation (ENG-00 → ENG-02)

### 3.1 ENG-00 — Source-of-Truth and Decision Closure

**Increment:** MVP-0 | **Trust Zone:** N/A (governance) | **Owner:** Project lead  
**Goal:** Close all blocking architectural decisions so no downstream phase is stalled by ambiguity.  
**Non-Goals:** Writing implementation code; establishing CI; creating crate structure.

#### ENG-00-B01 — Establish Repository Provenance

**Work:**
- Identify the actual source repository/archive, default branch, canonical commit, licence, owner.
- Confirm canonical versions of DOC-00 through DOC-07 plus P10–P13 research packages.
- Record legacy/duplicate docs and where they conflict; do not delete or supersede silently.
- Create `docs/project-state/implementation-baseline.md`.

**Acceptance Criteria:**
- [ ] `implementation-baseline.md` records the verified commit or states `SOURCE_NOT_LOCATED`.
- [ ] Each imported document retains original provenance.
- [ ] No build status is claimed without a real build attempt.
- [ ] It clearly distinguishes inspected files from references not available.

**Test Layer:** L0 (document linting, link validation)  
**Invariants:** —  
**Requirements:** `REQ-REPRO-001`

#### ENG-00-B02 — Resolve Assessment Language and Component Allocation (ADR-0002)

**Work:**
- Decide between the documented C++ assessment domain and the later pure-Rust userspace direction.
- Define whether the assessment component's language is itself a security research variable or merely an implementation choice.
- Write ADR-0002 and reconcile all affected architecture/P10 documents.

**Acceptance Criteria:**
- [ ] ADR accepted; DOC-02/DOC-03/DOC-07/P10 affected sections updated or explicitly superseded.
- [ ] Only one canonical assessment implementation is scheduled unless dual implementation is intentionally approved.
- [ ] P10 results cannot be ambiguously generalized across different language variants.

**Test Layer:** L0 (ADR review)  
**Invariants:** —  
**Requirements:** `REQ-ARCH-001`, `REQ-ARCH-002`

#### ENG-00-B03 — Freeze First-Slice Platform and Observation Mechanism

**Work:**
- Record Linux distribution/kernel baseline, x86_64-first target, ARM64 deferral plan.
- Document BPF implementation/loading approach (libbpf + Aya/libbpf-rs), required privileges, and disposable test VM.
- Confirm Clang/LLVM, Rust, and libbpf/loader versions.
- Identify required Linux capabilities (`CAP_BPF`, `CAP_NET_ADMIN`, `CAP_PERFMON`).

**Acceptance Criteria:**
- [ ] Clean Linux test environment can be recreated from documented steps.
- [ ] Privileged tests cannot accidentally run against a production host.
- [ ] Mac is documented as dev-only host; kernel/eBPF acceptance testing occurs on Linux.

**Test Layer:** L0 (environment manifest validator)  
**Invariants:** —  
**Requirements:** `REQ-BPF-001` (proposed)

#### ENG-00-B04 — Choose Protocol and Cryptographic Representation Gates

**Work:**
- Decide wire schema/encoding (Protocol Buffers / FlatBuffers / custom) and exact bytes covered by integrity/signature operations.
- Select maintained, reviewed cryptographic libraries (`ring`, `ed25519-dalek`, `blake3`).
- Define domain separation prefixes, signature algorithm identifiers, key IDs.

**Acceptance Criteria:**
- [ ] ADRs identify algorithm/format, canonical representation, domain separation, versioning, key ownership, rotation/revocation assumptions, test vectors, and migration strategy.
- [ ] No home-grown cryptographic primitives are approved.

**Test Layer:** L0  
**Invariants:** `INV-E03`, `INV-E04`, `INV-E05`  
**Requirements:** `REQ-EVID-003`, `REQ-PROTO-001`, `REQ-PROTO-002`

#### ENG-00-B05 — Create Requirement and Invariant Ledger

**Work:**
- Turn security-critical prose from DOC-00 through DOC-06 and Core Problems P1–P9 (927 invariants) into stable `REQ-*` IDs.
- Map each to source document, owner component, tests, and current state.
- Establish bidirectional crosswalk: `INV-*` ↔ `REQ-*`.

**Acceptance Criteria:**
- [ ] Every invariant used by ENG-02 through ENG-10 has a `REQ-*` ID or a tracked issue.
- [ ] Contradictions remain visible rather than being papered over.
- [ ] Crosswalk file (`docs/requirements/invariants.md`) is machine-parseable.

**Test Layer:** L0 (schema validation of requirements YAML)  
**Invariants:** All 927 mapped  
**Requirements:** All `REQ-*` IDs established

**ENG-00 Exit Gate:**
- [ ] No decision required for the next phase remains open.
- [ ] Later decisions may remain open until the first batch that depends on them.
- [ ] ADR-0002 (assessment language) has a disposition.
- [ ] 927 invariants are mapped to `REQ-*` IDs.

---

### 3.2 ENG-01 — Repository and Developer Foundation

**Increment:** MVP-0 | **Trust Zone:** N/A (tooling) | **Owner:** `crates/domain-types`, `tools/dev`  
**Goal:** A new developer can locate build steps, architecture, decisions, tests, and current phase in under 5 minutes.  
**Non-Goals:** Implementing any security component; creating empty directories for future services.

#### ENG-01-B01 — Minimal Repository Scaffold

**Work:**
- Add root `README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.gitignore`, `.editorconfig`.
- Add ADR template, requirements index, licence/provenance decision.
- Create `docs/project-state/current-status.md` with phase, last validated commit, passing gates, blockers.
- Create minimal directory tree per [`02_REPOSITORY_ARCHITECTURE.md` §3](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md).

**Acceptance Criteria:**
- [ ] A new developer can locate build steps, active architecture, decisions, tests, and current phase in under 5 minutes.
- [ ] No empty placeholder directories for future services.

**Test Layer:** L0 (doc link validator, structure check)  
**Invariants:** —  
**Requirements:** `REQ-OPS-001`

#### ENG-01-B02 — Reproducible Toolchain

**Work:**
- Pin/document compiler, Rust toolchain (`rust-toolchain.toml`), Clang/LLVM, libbpf dependencies.
- Pin kernel requirements, build profile, system packages.
- Use `Cargo.lock` for reproducibility.

**Acceptance Criteria:**
- [ ] Clean Linux environment runs documented bootstrap and prints a machine-readable environment manifest.
- [ ] Toolchain versions are locked, not floating.

**Test Layer:** L0  
**Invariants:** —  
**Requirements:** `REQ-REPRO-001`

#### ENG-01-B03 — One Command Per Common Operation

**Work:**
- Create top-level `Makefile` with targets: `help`, `fmt`, `lint`, `check`, `build`, `test`, `smoke`, `clean`.
- Ensure commands have documented prerequisites, deterministic exit codes, and clear failure summaries.

**Acceptance Criteria:**
- [ ] All defined targets run or clearly report "not implemented for this phase".
- [ ] No fake-success placeholder.
- [ ] `clean` cannot delete user files or source artifacts.

**Test Layer:** L0  
**Invariants:** —

#### ENG-01-B04 — Baseline CI

**Work:**
- Add CI for format, lint/static analysis, unit tests, build, schema/doc checks, and secret scanning.
- Use least-privilege workflow permissions; pin third-party actions to reviewed full commit SHAs.
- Keep privileged eBPF integration tests in an explicitly isolated Linux job.

**Acceptance Criteria:**
- [ ] CI produces independent, uniquely named checks.
- [ ] Untrusted pull requests do not receive deployment credentials.
- [ ] A broken test blocks merge.
- [ ] Secret scanner catches test credentials injected into fixtures.

**Test Layer:** L0, L1  
**Invariants:** —  
**Requirements:** `REQ-OPS-001` (no secrets in logs)

#### ENG-01-B05 — Debug Contract and Observability Foundation

**Work:**
- Define structured log fields, error categories, request/event correlation IDs per [`04_QUALITY_TESTING_DEBUGGING.md` §4](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md).
- Create `crates/observability/` with structured logging conventions and metric primitives.
- Define artifact capture conventions before the first multi-process boundary.

**Acceptance Criteria:**
- [ ] A failed smoke run emits a concise error and preserves detailed logs, environment, config version, and process exit information without printing secrets.
- [ ] Correlation ID chain is documented: `raw observation → normalized event → evidence → claim`.

**Test Layer:** L0, L1  
**Invariants:** —  
**Requirements:** `REQ-OPS-001`

#### ENG-01-B06 — First Run Manifest Template

**Work:**
- Create a manifest format with `run_id`, commit, dirty-tree status, environment, kernel, compiler/toolchain, config hash, workload/input IDs, expected outcome, observed outcome, output paths/hashes, validity, and reason.
- Add a validator for required fields.

**Acceptance Criteria:**
- [ ] The first successful/failed smoke run can be reproduced without relying on chat history or memory.
- [ ] Manifest schema is machine-parseable and validated in CI.

**Test Layer:** L0, L1  
**Invariants:** —  
**Requirements:** `REQ-REPRO-001`

#### ENG-01-B07 — Baseline Microbenchmark Harness

**Work:**
- Create minimal Rust benchmark harness (`criterion` or equivalent) in `tests/performance/`.
- Establish warm-up, repeated-run, and percentile reporting conventions per P12 methodology.
- Add zero-allocation smoke check for hot-path memory usage.

**Acceptance Criteria:**
- [ ] `make bench` runs a trivial baseline and reports P50/P95/P99 with uncertainty.
- [ ] Heap allocation counter detects unexpected allocations in annotated hot paths.

**Test Layer:** L8  
**Invariants:** —  
**Requirements:** `REQ-PERF-001` (proposed)

**ENG-01 Exit Gate:**
- [ ] Clean checkout on fresh Linux VM passes `make check`, `make test`, `make lint`.
- [ ] CI pipeline is green with all checks passing.
- [ ] Environment manifest is reproducible.
- [ ] Benchmark harness runs trivial baseline.

---

### 3.3 ENG-02 — First Real Kernel Observation (eBPF LSM)

**Increment:** MVP-0 | **Trust Zone:** Zone 0 (Kernel) + Zone 1 (Observation Broker) | **Owner:** `kernel/bpf/`, `services/observation-broker`  
**Goal:** One real process-execution event travels from eBPF hook to userspace via ring buffer.  
**Non-Goals:** Policy decisions in BPF; enforcement; multi-node communication; DSSE signing.  
**Ultimate Contender Enhancement:** Use `bpf_lsm` hooks (Tetragon-grade) instead of generic tracepoints where kernel supports it.

#### ENG-02-B01 — Define One Bounded Event

**Work:**
- Use process execution as the first event (`bpf_lsm_bprm_check_security` where available, `sched_process_exec` tracepoint as fallback).
- Specify event type, schema version, timestamp semantics (monotonic + wall-clock), host/process identity semantics.
- Define source/sensor version, sequence/loss metadata, maximum record size.
- Treat unstable kernel fields and missing values explicitly.

**Acceptance Criteria:**
- [ ] Schema document with field-level contracts exists.
- [ ] At least 3 valid and 5 invalid synthetic fixtures created.
- [ ] Maximum record size is bounded and documented.

**Test Layer:** L0 (schema validation), L1 (fixture parsing)  
**Invariants:** `INV-E01` (evidence carries source identity), `INV-E02` (evidence carries target identity)  
**Requirements:** `REQ-EVID-001`, `REQ-PROTO-001`, `REQ-PROTO-002`  
**Latency Budget:** $L_{\text{obs}} \le 5\ \mu\text{s}$ target

#### ENG-02-B02 — Minimal eBPF Program (bpf_lsm Preferred)

**Work:**
- Implement bounded observation hook for process execution.
- **Primary:** Attach via `bpf_lsm_bprm_check_security` (LSM hook) for inline kernel interception.
- **Fallback:** Use `sched_process_exec` tracepoint if kernel < 5.7 or `CONFIG_BPF_LSM` unavailable.
- Keep program bounded: gather only fields needed by first test.
- Count `bpf_ringbuf_reserve()` failures via per-CPU counter map.
- No policy decisions or enforcement in BPF.
- Stack usage $\le 512$ bytes; bounded loops only.

**Acceptance Criteria:**
- [ ] Program builds with pinned Clang/LLVM and passes eBPF verifier on target kernel.
- [ ] Load failures produce diagnosable verifier log.
- [ ] Drop counter increments on ring buffer contention.
- [ ] No floating-point, unbounded loop, or stack overflow.

**Test Layer:** L0 (build), L3 (loader/verifier on Linux)  
**Invariants:** `INV-E01`, BPF verifier bounded termination  
**Requirements:** `REQ-BPF-001` (proposed)

#### ENG-02-B03 — Ring-Buffer Reader and Process Boundary

**Work:**
- Load/attach BPF program through chosen loader (libbpf-rs / Aya).
- Consume events from `BPF_MAP_TYPE_RINGBUF` with zero-copy mmap.
- Handle: unsupported kernel, missing privilege, shutdown signal, malformed records, lost records.
- Implement backpressure signaling and event-loss accounting.

**Acceptance Criteria:**
- [ ] Reader starts, receives events, and cleanly shuts down.
- [ ] Missing `CAP_BPF` produces typed error, not crash.
- [ ] Malformed record does not crash reader; it is counted and logged.
- [ ] Event loss counter is accessible via metrics endpoint.

**Test Layer:** L3 (component on Linux), L7 (loss simulation)  
**Invariants:** `INV-E06` (event loss is observable)  
**Requirements:** `REQ-BPF-001`

#### ENG-02-B04 — Fixture Workload and Oracle

**Work:**
- Create harness that starts known child processes and independently records which executions should have occurred.
- Compare expected observations to received records.
- Do not infer success from a log line alone.

**Acceptance Criteria:**
- [ ] Oracle reports: `expected=N`, `received=M`, `matched=K`, `missed=N-K`, `extra=M-K`.
- [ ] Zero `missed` and zero `extra` on clean run.
- [ ] Flaky results are tracked as defects, not retried to green.

**Test Layer:** L5 (system/E2E on Linux)  
**Invariants:** `INV-E01`, `INV-E02`

#### ENG-02-B05 — Debug and Regression Package

**Work:**
- Document how to reproduce the event path in a disposable Linux VM.
- Include sample output with fake/test data, kernel/toolchain metadata.
- Add automated smoke test to CI Linux job.

**Acceptance Criteria:**
- [ ] `make smoke` on Linux VM runs full ENG-02 pipeline.
- [ ] Failure produces diagnostic bundle per [`04_QUALITY_TESTING_DEBUGGING.md` §4.4](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md).

**Test Layer:** L5, L9  
**Invariants:** —

**ENG-02 Exit Gate:**
- [ ] Controlled process-execution event is observed through the intended eBPF path.
- [ ] Event loss/error accounting is explicit and observable.
- [ ] Malformed data does not crash the reader.
- [ ] Result can be repeated from a clean test environment.
- [ ] `bpf_lsm` hook is used where kernel supports it; tracepoint fallback is documented.
- [ ] Stack usage verified $\le 512$ bytes.
- [ ] **Promotion status:** `IMPLEMENTED` → `FUNCTIONALLY_VERIFIED` (L3 on Linux).

---

## 4. MVP-1: Local Security Loop (ENG-03 → ENG-05)

### 4.1 ENG-03 — Contract and Normalization

**Increment:** MVP-1 | **Trust Zone:** Zone 1 (Observation Broker) | **Owner:** `crates/domain-types`, `crates/contract-validation`, `services/observation-broker`  
**Goal:** Raw BPF records are normalized into versioned, validated observation contracts.  
**Non-Goals:** Signing; peer communication; assessment.

#### ENG-03-B01 — Source-Attributed Observation Type

**Work:**
- Separate `source_identity` and `target_identity` in observation schema.
- Represent: local sequence/epoch, observation time (monotonic + wall-clock), sensor identity/version, event type, bounded payload, schema version.
- IDs remain opaque unless their type states otherwise.
- Map to P6.1 object families and P6.3 5D identity model.

**Acceptance Criteria:**
- [ ] Observation type has distinct, non-conflatable source and target identity fields.
- [ ] Schema version is explicitly carried in every record.
- [ ] Round-trip serialization/deserialization is lossless.

**Test Layer:** L0, L1, L2 (property-based fuzzing)  
**Invariants:** `INV-E01`, `INV-E02`, `P6.1-01`–`P6.1-24` (subset), `P6.3-01`–`P6.3-17` (subset)  
**Requirements:** `REQ-EVID-001`, `REQ-PROTO-002`

#### ENG-03-B02 — Normalization Boundary

**Work:**
- Map native BPF record into normalized event without discarding source provenance.
- Version normalization logic separately from event schema.
- Track normalization version in output.

**Acceptance Criteria:**
- [ ] Same BPF record always produces same normalized output (deterministic).
- [ ] Normalization version change does not silently alter semantic meaning.

**Test Layer:** L1, L3  
**Invariants:** `INV-E04` (normalization does not fabricate provenance)  
**Latency Budget:** $L_{\text{norm}} \le 50\ \mu\text{s}$

#### ENG-03-B03 — Validation and Resource Bounds

**Work:**
- Reject unsupported versions, impossible enum values, invalid lengths, overflow-prone fields, overlarge messages before expensive work.
- Define whether unknown fields are ignorable or fatal for each message class.
- Implement size bounds check before deserialization.

**Acceptance Criteria:**
- [ ] 10+ invalid fixtures are rejected with typed error codes per [`04_QUALITY_TESTING_DEBUGGING.md` §5](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md).
- [ ] No panic or crash on any malformed input.
- [ ] Rejection reason is machine-parseable.

**Test Layer:** L1, L2 (fuzz), L6 (adversarial)  
**Invariants:** `INV-E05` (bounded payload)  
**Requirements:** `REQ-PROTO-001`

#### ENG-03-B04 — Compatibility Fixtures

**Work:**
- Store canonical valid/invalid fixture files in `contracts/examples/`.
- Test old/new schema behavior (forward/backward compatibility).
- Generated files are never manually edited; source schemas and generation commands are kept together.

**Acceptance Criteria:**
- [ ] CI validates all fixtures on every schema change.
- [ ] Schema version bump triggers compatibility test suite.

**Test Layer:** L1, L4  
**Invariants:** —  
**Requirements:** `REQ-PROTO-002`

**ENG-03 Exit Gate:**
- [ ] Same fixture produces same normalized representation.
- [ ] Schema failures are typed and observable.
- [ ] $L_{\text{norm}} \le 50\ \mu\text{s}$ on benchmark fixture set.

---

### 4.2 ENG-04 — Local Evidence and Integrity (DSSE Signing)

**Increment:** MVP-1 | **Trust Zone:** Zone 1 (Observation Broker) | **Owner:** `crates/evidence-core`, `crates/identity-api`  
**Goal:** Observations are wrapped in cryptographically signed DSSE evidence envelopes with provenance chains.  
**Non-Goals:** Peer exchange; assessment; capability minting.  
**Ultimate Contender Enhancement:** SPIFFE/SPIRE-grade ephemeral identity and DSSE in-toto signing envelopes.

#### ENG-04-B01 — Evidence Envelope

**Work:**
- Implement `Evidence` separately from `Observation` and `NormalizedEvent` per P1 7-stage pipeline ($O_0$–$O_6$).
- Include: source/target, observation/evidence timestamps, provenance references, payload hash, freshness/sequence context, schema and normalization versions, expiry semantics.
- Package in DSSE (Dead Simple Signing Envelope) conforming to in-toto specification.

**Acceptance Criteria:**
- [ ] Evidence type is structurally distinct from Observation.
- [ ] DSSE envelope contains: `payloadType`, `payload` (base64), `signatures[]`.
- [ ] Provenance references link back to source observation ID.

**Test Layer:** L1, L3  
**Invariants:** `INV-E01`–`INV-E07`, `P1` evidence semantics  
**Requirements:** `REQ-EVID-001`, `REQ-EVID-002`, `REQ-EVID-003`

#### ENG-04-B02 — Canonical Bytes and Integrity

**Work:**
- Follow accepted protocol ADR for serialization and byte canonicalization.
- Hash/sign only the precisely specified representation.
- Version the representation; reject alternate or ambiguous encodings.
- Use approved libraries: `ring` for Ed25519, `blake3` for hashing.

**Acceptance Criteria:**
- [ ] Test vectors: known input → known hash → known signature.
- [ ] Modified single byte → signature verification fails.
- [ ] Non-canonical encoding is rejected before verification.

**Test Layer:** L1, L2 (property), L6 (adversarial)  
**Invariants:** `INV-E03` (integrity), `INV-E05` (canonical representation)  
**Requirements:** `REQ-EVID-003`  
**Latency Budget:** $L_{\text{evid}} \le 200\ \mu\text{s}$ (hash + sign)

#### ENG-04-B03 — Identity/Key Lifecycle Interface

**Work:**
- Define key identifiers, key ownership, rotation, revocation, enrollment, and failure behavior per P5.8.
- Create `crates/identity-api/` with traits for signing/verification.
- Keep private-key material out of evidence objects, logs, dumps, test fixtures, and analytics memory.
- Support ephemeral workload SVIDs with automated rotation (SPIFFE-grade).

**Acceptance Criteria:**
- [ ] No private key appears in any log output, test fixture, or serialized evidence.
- [ ] Key rotation produces new valid signatures without service interruption.
- [ ] Revoked key ID is rejected on verification.

**Test Layer:** L1, L3, L6  
**Invariants:** `P5.8-01`–`P5.8-16` (key lifecycle), `INV-AUTH-22` (key separation)  
**Requirements:** `REQ-ID-001`

#### ENG-04-B04 — Freshness and Anti-Replay

**Work:**
- Implement bounded clock/freshness semantics per P6.5 (7D freshness vector $\Phi$).
- Sequence or epoch checks, nonce/message-ID deduplication, restart behavior.
- Do not depend solely on wall-clock timestamps for replay resistance.

**Acceptance Criteria:**
- [ ] Duplicate evidence ID is rejected with `REPLAYED` error.
- [ ] Evidence older than TTL is rejected with `EXPIRED` error.
- [ ] Replay after process restart is still caught (epoch-based).
- [ ] Clock skew tolerance is configurable and bounded.

**Test Layer:** L1, L6  
**Invariants:** `INV-E06`, `INV-E07`, `P6.5-01`–`P6.5-16` (subset)  
**Requirements:** `REQ-EVID-002`

#### ENG-04-B05 — Adversarial Evidence Tests

**Work:**
- Cover: valid evidence, modified content, wrong signer, wrong target, unknown key, stale evidence, duplicate ID, replay after restart, invalid canonical encoding, oversized payload, schema mismatch.

**Acceptance Criteria:**
- [ ] Each adversarial case has a named test with expected rejection reason.
- [ ] All 11+ adversarial cases pass deterministically.
- [ ] No adversarial input causes panic, crash, or resource exhaustion.

**Test Layer:** L6 (security/adversarial)  
**Invariants:** `INV-E01`–`INV-E07`  
**Requirements:** `REQ-EVID-003`, `REQ-ENF-002`

**ENG-04 Exit Gate:**
- [ ] Local evidence processing has an explicit accept/reject reason for each case.
- [ ] Evidence produces a traceable evidence ID without conferring authorization.
- [ ] DSSE envelope validates against in-toto spec.
- [ ] $L_{\text{evid}} \le 200\ \mu\text{s}$ on benchmark.
- [ ] **Promotion status:** `FUNCTIONALLY_VERIFIED` (local DSSE chain).

---

### 4.3 ENG-05 — Local Assessment Baseline with DAG Foundations

**Increment:** MVP-1 | **Trust Zone:** Zone 2 (Assessment Engine — unprivileged) | **Owner:** `services/assessment`, `crates/assessment-api`  
**Goal:** Deterministic local assessment baseline with foundational DAG state model.  
**Non-Goals:** Distributed assessment; T1 independence model; capability minting; enforcement.  
**Ultimate Contender Enhancement:** Introduce DAG topological execution engine foundations (Terraform-grade Plan phase). Assessment is strictly read-only with ZERO execution authority.

#### ENG-05-B01 — Assessment Inputs and Outputs

**Work:**
- Define pure input/output contract: evidence references and context in; claims, confidence/opinion context, contradiction state, trace, and status out.
- The assessment process must not own unrestricted execution capability.
- Output is an `ActionProposal` object — never an execution command.

**Acceptance Criteria:**
- [ ] Assessment binary runs as non-root, without `CAP_NET_ADMIN`, `CAP_BPF`, or filesystem write to enforcement paths.
- [ ] Output type is `ActionProposal`, not `ExecutionCommand`.
- [ ] OS privilege test confirms assessment cannot call enforcement APIs.

**Test Layer:** L1, L3, L6 (privilege test)  
**Invariants:** `REQ-ARCH-001`, `REQ-ARCH-002`, `P7.1` (no unjustified escalation)  
**Requirements:** `REQ-ARCH-001`, `REQ-ARCH-002`

#### ENG-05-B02 — First Simple Baseline (B0)

**Work:**
- Implement deterministic local-only rules for a small synthetic/controlled fixture.
- Keep the baseline intentionally simple so later approaches can be compared fairly (B0 = local heuristic).
- Record rule version and config version in every output.

**Acceptance Criteria:**
- [ ] B0 baseline produces deterministic results on frozen fixtures.
- [ ] False positives and false negatives are counted and recorded.
- [ ] Results include rule version, config version, and evidence IDs.

**Test Layer:** L1, L3  
**Invariants:** P4 assessment invariants (subset)

#### ENG-05-B03 — Ground-Truth Fixture Suite

**Work:**
- Create fixtures covering: benign, attack, ambiguous, missing telemetry, conflicting observations, malformed evidence.
- Track false positives and false negatives using known fixtures.
- Keep expected outcomes separate from system-produced outputs.

**Acceptance Criteria:**
- [ ] At least 20 fixtures across 6 categories.
- [ ] Expected outcomes are version-controlled separately from assessment code.
- [ ] Fixture mutations (e.g., adding a new fixture) trigger full assessment regression.

**Test Layer:** L1, L3, L6  
**Invariants:** —

#### ENG-05-B04 — Assessment Trace and DAG State Model Foundation

**Work:**
- Every result records: evidence IDs, rule/model version, config version, omitted evidence and reasons, uncertainty/conflict status, and duration.
- Introduce the foundational DAG data structure for action dependency modeling.
- Implement topological sort and cycle detection for action graphs.
- This is the "Plan" phase foundation — pure analytical consequence evaluation with zero execution authority.

**Acceptance Criteria:**
- [ ] Results are deterministic for frozen input/config/version.
- [ ] No result directly triggers privileged action.
- [ ] DAG topological sort handles: empty graph, single node, linear chain, diamond dependency, cycle rejection.
- [ ] Cycle detection produces typed error with cycle path.

**Test Layer:** L1, L2 (property-based for DAG), L3  
**Invariants:** `P4.2` (DAG execution), `P7.1` (no unjustified escalation), `P8` (policy graph $G_\pi$)  
**Requirements:** `REQ-ARCH-002`, ADR-0014 (DAG engine)

**ENG-05 Exit Gate:**
- [ ] Results are deterministic for a frozen input/config/version.
- [ ] No result directly triggers privileged action (verified by OS privilege test).
- [ ] DAG engine handles topological sort, cycle detection, and parallel branch identification.
- [ ] B0 baseline results are recorded for later comparison.

---

## 5. MVP-2: Distributed Mesh (ENG-06 → ENG-11)

### 5.1 ENG-06 — Two-Node Evidence Exchange

**Increment:** MVP-2 | **Trust Zone:** Cross-Zone 1↔1 | **Owner:** `services/peer-gateway`, `crates/identity-api`  
**Goal:** At least two independent node processes exchange and validate a controlled evidence record.  
**Non-Goals:** Full mesh; assessment on remote evidence; enforcement; DAG coordination.

#### ENG-06-B01 — Minimal Peer Transport

**Work:**
- Use a controlled two-node Linux testbed before federation.
- Choose transport in an ADR; support orderly shutdown and bounded receive queues.
- Implement mTLS with ephemeral certificates.

**Acceptance Criteria:**
- [ ] Two processes on separate network namespaces exchange a test message.
- [ ] Bounded receive queue rejects messages when full (typed error).
- [ ] Orderly shutdown drains in-flight messages.

**Test Layer:** L4 (integration)  
**Invariants:** `P6.6-01`–`P6.6-18` (replication/convergence subset)  
**Requirements:** `REQ-ID-001`

#### ENG-06-B02 — Mutual Peer Identity and Message Envelope

**Work:**
- Authenticate peers via mTLS with SPIFFE-compatible SVIDs.
- Bind message identity to its signed/authenticated content.
- Validate peer enrollment state.
- mTLS alone must not be interpreted as truth or trust.

**Acceptance Criteria:**
- [ ] Peer identity is verified before any message processing.
- [ ] `REQ-ID-001` test: signed false evidence from authenticated peer is NOT auto-trusted.

**Test Layer:** L4, L6  
**Invariants:** `INV-IND-01` (authentication ≠ trust), `P6.7` (anti-equivocation)  
**Requirements:** `REQ-ID-001`

#### ENG-06-B03 — Receiver-Side Validation

**Work:**
- Validate: schema, identity, signature, key status, freshness, replay, provenance references, bounds before downstream assessment.

**Acceptance Criteria:**
- [ ] Each validation step has an independent test showing rejection on failure.
- [ ] Validation order is documented (cheapest checks first).

**Test Layer:** L4, L6  
**Invariants:** `INV-E03`, `INV-E05`, `P6.5` (freshness), `P6.7` (Byzantine resilience)  
**Requirements:** `REQ-EVID-003`, `REQ-PROTO-001`

#### ENG-06-B04 — Failure Tests

**Work:**
- Test: unavailable peer, wrong certificate/key, duplicate, delay, reordering, disconnection, reconnect, partial write/read, malformed envelope, queue saturation, process restart.

**Acceptance Criteria:**
- [ ] Each failure case has a named test.
- [ ] No failure case causes crash, resource leak, or silent data corruption.
- [ ] Queue saturation produces backpressure signal, not OOM.

**Test Layer:** L4, L6, L7 (fault)  
**Invariants:** `P6.7` (Byzantine resilience), `REQ-FAIL-001`

#### ENG-06-B05 — Two-Node Demo Without Action Authority

**Work:**
- Show: local event → evidence → transmission → validation → receiver-side event.
- Actions remain disabled.

**Acceptance Criteria:**
- [ ] End-to-end trace from kernel hook to remote receiver is observable via correlation IDs.
- [ ] No enforcement capability is active.

**Test Layer:** L5 (system/E2E)  
**Invariants:** `INV-E01`–`INV-E07`  
**Latency Budget:** $L_{\text{dist}} \le 2\text{ ms}$ (single hop)

**ENG-06 Exit Gate:**
- [ ] At least two independent node processes exchange and validate a controlled evidence record.
- [ ] Negative paths are tested and observable.
- [ ] $L_{\text{dist}} \le 2\text{ ms}$ on two-node testbed.

---

### 5.2 ENG-07 — Evidence Graph, DAG Engine, and Fair Baselines

**Increment:** MVP-2 | **Trust Zone:** Zone 2 (Assessment — unprivileged) | **Owner:** `services/assessment`, `crates/assessment-api`  
**Goal:** Evidence relationships are modeled as a graph; baselines B0–B3 are implemented for fair comparison; DAG execution engine is operational.  
**Ultimate Contender Enhancement:** Full DAG topological execution with parallel independent branches (Terraform-grade).

#### ENG-07-B01 — Graph Semantics

**Work:**
- Implement declared relationship types: `supports`, `contradicts`, `duplicates`, `derives-from`, `causal/temporal`.
- Make edge provenance and uncertainty explicit.
- Map to P6.8 state exposition interface.

**Acceptance Criteria:**
- [x] Each relationship type has distinct semantics and serialization.
- [x] Fabricated relationships (e.g., self-supporting cycles) are rejected.

**Test Layer:** L1, L2 (property), L6  
**Invariants:** `P6.8-01`–`P6.8-18`, `P2` (independence), `P3` (projection)

#### ENG-07-B02 — Bounded Query Windows

**Work:**
- Define maximum evidence count/time window, memory limits, pruning/retention.
- Define behavior on incomplete graph context.
- Never let an evidence flood silently make the process unbounded.

**Acceptance Criteria:**
- [x] Evidence count exceeding window triggers pruning with audit log.
- [x] Memory usage stays within $\le 32\text{ MB}$ ceiling during flood test.
> **Historical checkpoint note (ADR-0027):** The preceding checked item records the earlier target and its status at that checkpoint. It does not establish current P12 qualification or make 32 MB a hard cgroup cap; use the current measurement and guardrail rules in §1.5 and ADR-0027.
- [x] Incomplete context is explicitly tagged in assessment output.

**Test Layer:** L1, L7 (resource exhaustion), L8 (performance)  
**Invariants:** `P6.9` (polynomial complexity envelope)

#### ENG-07-B03 — Baselines B0–B3

**Work:**
- B0: Local-only heuristic (already from ENG-05-B02).
- B1: Centralized trust authority.
- B2: Simple source-count / majority quorum.
- B3: Trust-aware aggregation.
- Preserve identical evidence fixtures and policy constraints across comparable variants.

**Acceptance Criteria:**
- [x] All four baselines produce results on identical fixture set.
- [x] Results are recorded with baseline ID, config version, and fixture version.
- [x] Comparison table is auto-generated.

**Test Layer:** L1, L3, L5  
**Invariants:** P2 (`INV-IND-*`), P3 (`INV-PROJ-*`)

#### ENG-07-B04 — DAG Execution Engine (Terraform-Grade)

**Work:**
- Extend ENG-05-B04 DAG foundation into full execution engine.
- Implement: topological sorting, parallel evaluation of independent branches, cycle elimination.
- Add distributed state locking with monotonic sequence numbers.
- Causal dependency graphs: $G_\pi$ (policy), $G_I$ (influence), $G_A$ (assurance).

**Acceptance Criteria:**
- [x] DAG engine correctly orders dependent actions and parallelizes independent branches.
- [x] Cycle elimination rejects contradictory action graphs with typed error.
- [x] State lock contention is bounded and measured.
- [x] Anti-equivocation proofs ($\pi_{\text{equiv}}$) reject conflicting mutations.

**Test Layer:** L1, L2 (property), L3, L8 (performance)  
**Invariants:** ADR-0014, `P8` ($G_\pi$, $G_I$), `P9` ($G_A$, assurance DAG)

#### ENG-07-B05 — Contradiction and Duplicate Fixtures

**Work:**
- Test: repeated copies, same-causal-root observations, different sources on same host, cross-host independent corroboration, conflicting support, missing provenance, stale evidence, maliciously self-reported dependency metadata.

**Acceptance Criteria:**
- [x] Graph operations are deterministic on golden fixtures.
- [x] Complexity is measured at intended query bounds.
- [x] Baseline inputs/outputs are versioned.

**Test Layer:** L1, L6  
**Invariants:** `P6.4` (conflict/supersession), `P6.7` (Byzantine resilience)

**ENG-07 Exit Gate:**
- [x] Graph operations are deterministic on golden fixtures.
- [x] All four baselines (B0–B3) produce comparable results on identical inputs.
- [x] DAG engine handles topological sort, parallel branches, cycle rejection, and state locking.
- [x] $L_{\text{assess}} \le 5\text{ ms}$ on benchmark graph size (actual: $4\ \mu\text{s}$ in Linux VM, $15\ \mu\text{s}$ on host).


---

### 5.3 ENG-08 — Candidate Independence Model T1

**Increment:** MVP-2 | **Trust Zone:** Zone 2 (Assessment — unprivileged) | **Owner:** `services/assessment`  
**Goal:** The proposed independence/dependence model is implementable, unit/property-tested, versioned, and falsifiable.  
**Non-Goals:** Claiming empirical validation; calibrating weights against real-world data.

#### ENG-08-B01 — Pure Reference Implementation

**Work:**
- Implement proposed dependence coefficient, clustering, $N_{\text{eff}}$, and two-level fusion as a pure module.
- Keep model code independent from transport and enforcement code.
- Version all parameters.

**Acceptance Criteria:**
- [ ] Module has zero dependencies on transport, enforcement, or OS effects.
- [ ] Parameter file is version-locked and declarative.

**Test Layer:** L1  
**Invariants:** `INV-IND-01`–`INV-IND-11`, `INV-PROJ-01`–`INV-PROJ-18`

#### ENG-08-B02 — Golden Examples

**Work:**
- Reproduce documented A/B/C shared-root and D independent-root example.
- Edge cases: no factors, exactly one factor, multiple factors, threshold boundary, equal timestamps, missing metadata, empty evidence set.

**Acceptance Criteria:**
- [ ] Golden example produces documented output within floating-point tolerance ($\epsilon = 10^{-9}$).
- [ ] All 8+ edge cases are named tests.

**Test Layer:** L1  
**Invariants:** `INV-IND-01`–`INV-IND-11`

#### ENG-08-B03 — Properties and Numerical Behavior

**Work:**
- Test: coefficient range $[0,1]$, monotonicity, symmetry, deterministic ordering, clustering termination, finite probability outputs, normalization of opinions, no NaN/overflow.
- Define floating-point tolerances explicitly.

**Acceptance Criteria:**
- [ ] Property-based tests (100K+ iterations) find no violation.
- [ ] No NaN, infinity, or negative probability in any output.

**Test Layer:** L2 (property/fuzz)  
**Invariants:** `INV-IND-03` (range), `INV-IND-05` (monotonicity)

#### ENG-08-B04 — Adversarial Limitations

**Work:**
- Test: fabricated causal roots, manipulated administrative domains, colluding legitimate identities/Sybil conditions, evidence flooding, false/contradictory claims.
- These should expose model limits, not be hidden from the report.

**Acceptance Criteria:**
- [ ] Each adversarial case documents the model's response and its limitations.
- [ ] Limitations are recorded in the research claim ledger.

**Test Layer:** L6  
**Invariants:** `INV-IND-09` (Sybil resistance bounds)

#### ENG-08-B05 — Sensitivity and Calibration Plan

**Work:**
- Sweep weight/threshold variants over synthetic controlled datasets.
- Report result sensitivity.
- Do not call weights "calibrated" unless a declared calibration dataset and protocol support that claim.

**Acceptance Criteria:**
- [ ] Sensitivity report covers all tunable parameters.
- [ ] Weights are explicitly marked `UNCALIBRATED` until P13 evaluation.

**Test Layer:** L1, L8  
**Invariants:** `INV-IND-11` (empirical validation boundary)

**ENG-08 Exit Gate:**
- [ ] Algorithm is implementable, unit/property-tested, versioned, and falsifiable.
- [ ] **It is NOT considered empirically validated solely because these tests pass.**
- [ ] Weights remain `UNCALIBRATED`.

---

### 5.4 ENG-09 — Authorization and Capabilities

**Increment:** MVP-2 | **Trust Zone:** Zone 3A (Authorization Service) | **Owner:** `services/authority`, `crates/policy-types`  
**Goal:** Assessment output flows through an independent authorization boundary that mints scoped capability tokens.  
**Non-Goals:** Direct enforcement; high-impact actions; distributed revocation.

#### ENG-09-B01 — Separate Proposal from Authority

**Work:**
- Assessment returns an `ActionProposal`; a distinct policy/authorization component evaluates it.
- Do not accept `execute`, shell command text, or unrestricted syscall instructions as evidence content.
- Implement the Plan→Apply separation boundary.

**Acceptance Criteria:**
- [ ] Type system prevents `ActionProposal` from being directly consumed by enforcement.
- [ ] Process boundary enforced: assessment PID ≠ authority PID.

**Test Layer:** L1, L3, L6  
**Invariants:** `INV-AUTH-01` (proposal ≠ authority), `REQ-ARCH-001`, `REQ-ARCH-002`

#### ENG-09-B02 — Capability Schema (10-Tuple)

**Work:**
- Implement the P5.3 10-Tuple capability binding: $\langle I, P, T, A, B, R, E, V, N, O \rangle$.
- Specify: target, exact action class, resource scope, issuer, subject/recipient, expiry, nonce, policy version, justification/assessment references, cryptographic binding.
- Use finite allow-listed actions (Typed Containment ISA from P5.7).

**Acceptance Criteria:**
- [ ] Capability schema matches P5.3 10-Tuple exactly.
- [ ] Serialized capability roundtrips losslessly.
- [ ] Unknown action types are rejected.

**Test Layer:** L1, L6  
**Invariants:** `INV-AUTH-01`–`INV-AUTH-25`, `P5.3-01`–`P5.3-15`  
**Requirements:** `REQ-AUTH-001`

#### ENG-09-B03 — Independent Target-Side Validation ($\Phi_{\text{admit}}$)

**Work:**
- Validate: issuer, signature, revocation/expiry, nonce/replay, local policy, target identity, scope, current preconditions, blast-radius constraints immediately before action.
- Implement the P5.6 10-Point Admission Predicate.

**Acceptance Criteria:**
- [ ] All 10 admission predicates are individually testable.
- [ ] A single predicate failure blocks the action with typed rejection reason.

**Test Layer:** L1, L6  
**Invariants:** `P5.6-01`–`P5.6-16`, `INV-AUTH-15` ($\Phi_{\text{admit}}$)  
**Requirements:** `REQ-ENF-001`

#### ENG-09-B04 — Deny-by-Default and Expiry Tests

**Work:**
- Test: missing fields, unknown actions, unsupported policy versions, stale capabilities, replayed nonces, incorrect target, broadened scope, revoked issuer, unavailable authority.

**Acceptance Criteria:**
- [ ] Every negative case produces `DENY` with specific rejection reason.
- [ ] Default behavior without valid capability is `DENY`.

**Test Layer:** L6  
**Invariants:** `INV-AUTH-03` (deny-by-default)  
**Requirements:** `REQ-AUTH-001`, `REQ-ENF-001`

#### ENG-09-B05 — Dry-Run Decision Trace

**Work:**
- First produce a dry-run authorization decision. No OS action runs until negative/positive cases and independent validation are complete.

**Acceptance Criteria:**
- [ ] Dry-run mode produces identical decision trace without any OS side effect.
- [ ] Decision trace includes: proposal ID, policy version, each predicate result, final verdict.

**Test Layer:** L3, L5  
**Invariants:** `INV-AUTH-05` (trace), `P7.1` (no unjustified escalation)

**ENG-09 Exit Gate:**
- [ ] Assessment cannot directly invoke privileged action.
- [ ] The enforcer independently denies invalid/out-of-scope capability attempts.
- [ ] Dry-run mode is fully operational.
- [ ] $L_{\text{auth}} \le 500\ \mu\text{s}$.

---

### 5.5 ENG-10 — Bounded Local Enforcement (eBPF LSM)

**Increment:** MVP-2 | **Trust Zone:** Zone 3E (Target PEP) | **Owner:** `services/enforcer`, `kernel/bpf/`  
**Goal:** Target-side verification and low-impact action execution via eBPF LSM kernel hooks.  
**Non-Goals:** High-impact E3–E5 actions; distributed enforcement coordination.  
**Ultimate Contender Enhancement:** Direct eBPF LSM enforcement hooks (`bpf_lsm_*`) for sub-microsecond kernel-level containment.

#### ENG-10-B01 — Action Catalogue and Risk Tiers (E0–E5)

**Work:**
- Document E0–E5 actions per P5.7 Typed Containment ISA.
- For each: reversibility, scope, privilege needs, timeouts, rollback, expected side effects, human approval requirements.
- Begin with passive/low-impact actions (E0–E2) only.

**Acceptance Criteria:**
- [ ] Action catalogue covers all 6 tiers with explicit reversibility and privilege matrix.
- [ ] E3–E5 actions are documented but gated (requires explicit safety review).

**Test Layer:** L0 (documentation), L1  
**Invariants:** `P5.7-01`–`P5.7-16` (actuation semantics)

#### ENG-10-B02 — Isolated Action Adapter with eBPF LSM

**Work:**
- Run only in a disposable Linux VM/container/namespace configured for the test.
- Use narrow adapters rather than arbitrary shell execution.
- **Primary enforcement:** eBPF LSM hooks for process blocking (`bpf_lsm_bprm_check_security`), network isolation (`bpf_lsm_socket_connect`), file access control (`bpf_lsm_file_open`).
- Require explicit enablement for actions that affect host state.

**Acceptance Criteria:**
- [ ] Enforcement adapter runs in disposable namespace, not on developer workstation.
- [ ] eBPF LSM programs pass verifier with bounded loops and $\le 512$ byte stack.
- [ ] Arbitrary shell execution is impossible through the adapter API.

**Test Layer:** L3 (Linux), L6  
**Invariants:** ADR-0015 (eBPF LSM), `P5.7` (actuation)  
**Latency Budget:** $L_{\text{act}} \le 2\text{ ms}$ (including $\Phi_{\text{admit}}$ revalidation)

#### ENG-10-B03 — State Recheck and Idempotency

**Work:**
- Revalidate target state immediately before acting ($\Phi_{\text{admit}}$ at moment of execution).
- Make retries safe or explicitly reject them.
- Record action ID and pre/post state.

**Acceptance Criteria:**
- [ ] Target state changed between proposal and action → action rejected with `STATE_DIVERGED`.
- [ ] Idempotent retry produces identical result.
- [ ] Pre/post state snapshot is recorded in action trace.

**Test Layer:** L3, L6  
**Invariants:** `P5.6-01`–`P5.6-16` (TOCTOU), `P4.4` (receding horizon)

#### ENG-10-B04 — Failure/Rollback Behavior

**Work:**
- Handle: timeout, partial success, process restart, invalid target, missing privilege, conflicting action, recovery.
- Define whether each operation can be rolled back.
- Define what "unknown outcome" means per P5.7 `PARTIAL_OR_UNKNOWN_EFFECT`.

**Acceptance Criteria:**
- [ ] Each failure mode produces typed error per [`04_QUALITY_TESTING_DEBUGGING.md` §5](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md).
- [ ] Unknown outcome is never collapsed into success or failure.

**Test Layer:** L3, L7 (fault)  
**Invariants:** `P5.7` (recovery sagas), `REQ-FAIL-002`

#### ENG-10-B05 — Independent Observation Oracle

**Work:**
- Verify the effect using a signal independent of the enforcer's self-reported success.
- Example: check cgroup state, process list, network namespace rules.

**Acceptance Criteria:**
- [ ] Oracle confirms: action was applied, action was not applied, or state is unknown.
- [ ] Self-reported success is never the sole evidence of effect.

**Test Layer:** L5, L6  
**Invariants:** `P5.7` (confirmation hierarchy L0<L1<L2)

**ENG-10 Exit Gate:**
- [ ] Low-impact effects (E0–E2) can be reproduced and independently verified.
- [ ] High-impact E3–E5 actions remain gated until separate explicit safety review.
- [ ] eBPF LSM enforcement hooks pass verifier on target kernel.
- [ ] $L_{\text{act}} \le 2\text{ ms}$.

---

### 5.6 ENG-11 — Distributed Failure Behavior

**Increment:** MVP-2 | **Trust Zone:** Cross-Zone | **Owner:** All services  
**Goal:** Safety properties hold during failure, partition, and recovery — not only in steady state.  
**Non-Goals:** Full Byzantine consensus; multi-site federation.

#### ENG-11-B01 — State Machine and Epochs

**Work:**
- Specify restart epochs, message sequence, duplicate suppression, authority expiry, and reconciliation per P6.2 temporal semantics.
- No state transition may silently resurrect expired authority.

**Acceptance Criteria:**
- [ ] Epoch counter is monotonic across restarts.
- [ ] Authority from previous epoch is rejected after restart.

**Test Layer:** L3, L7  
**Invariants:** `P6.2-01`–`P6.2-12`, `REQ-FAIL-002`

#### ENG-11-B02 — Partition Policy

**Work:**
- Local E0–E2 protection may continue where locally safe.
- Cluster-wide E3–E5 actions freeze during partition.
- Implement bounded stale authority ($\tau_{\text{st}}$) from P5.5.

**Acceptance Criteria:**
- [ ] E3+ action attempted during partition → `PARTITION_FROZEN` rejection.
- [ ] E0–E2 actions continue with degraded-mode marker.
- [ ] Stale authority expires after $\tau_{\text{st}}$.

**Test Layer:** L7 (fault)  
**Invariants:** `REQ-FAIL-001`, `P5.5` (freshness/revocation), `P9` (trajectory safety)

#### ENG-11-B03 — Fault Injector

**Work:**
- Support controlled: delay, loss, duplication, reordering, partition, process crash/restart, queue saturation, disk pressure, resource limits in isolated testbed.
- Use Linux network namespaces and `tc`/`netem` for network fault injection.

**Acceptance Criteria:**
- [ ] Each fault type can be injected individually and in combinations.
- [ ] Fault injection runs only in isolated namespace.
- [ ] Fault schedule is declarative and reproducible.

**Test Layer:** L7  
**Invariants:** `P11` (fault taxonomy F1–F8)

#### ENG-11-B04 — Recovery and History Checker

**Work:**
- Record event histories and compare against safety invariants after reconnection.
- Retain conflicting and invalid histories; do not cherry-pick successful runs.
- Implement the P9 metamorphic relations ($MR_1$–$MR_7$) for recovery verification.

**Acceptance Criteria:**
- [ ] Post-recovery state satisfies all safety invariants checked.
- [ ] Invalid histories are retained with reasons.
- [ ] Recovery time is measured.

**Test Layer:** L7  
**Invariants:** `P9.4` (recovery), `P9.5` (trajectory safety), `P7` (composition)

#### ENG-11-B05 — Bounded Resource Behavior

**Work:**
- Verify queue, storage, CPU, and memory exhaustion behavior.
- Local protection should not depend on unlimited resources or synchronous mesh connectivity.

**Acceptance Criteria:**
- [ ] Aggregate host RSS is measured against the $32\text{ MB}$ nominal target under a declared P12 workload; any variance is reported against a review band declared before the campaign, per ADR-0027.
- [ ] Queue saturation produces backpressure, not OOM.
- [ ] CPU overhead is measured against the $0.5\%$ nominal target at nominal throughput; any variance band is declared before the campaign, and fault-recovery variance, quota throttling, and their effects are recorded.
- [ ] OOM, a per-service `MemoryMax` breach, unaccounted or out-of-allowance event loss, or a latency, recovery, or safety failure blocks acceptance.

**Test Layer:** L7, L8  
**Invariants:** Resource ceilings (§1.5)

**ENG-11 Exit Gate:**
- [ ] Safety properties are checked during failure and recovery, not only in steady state.
- [ ] High-impact authority NEVER increases solely due to uncertainty (partition invariant).
- [ ] Reconciliation tests pass with recorded histories.
- [ ] **MVP-2 Promotion:** System achieves `INTEGRATION_VERIFIED` status.

---

## 6. Post-MVP: Research Campaigns & Release (ENG-12 → ENG-17)

### 6.1 ENG-12 — P10 Adversarial Component Campaign

**Increment:** Post-MVP | **Trust Zone:** Cross-Zone | **Owner:** `research/`, `testbed/`  
**Prerequisite:** ENG-11 exit gate passed; ADR-0002 (language decision) closed.  
**Research Program:** P10 (63 modules, `INV-P10-01`–`INV-P10-15`, `INV-ADP-01`–`INV-ADP-05`)

#### ENG-12-B01 — Freeze Target Build and Threat Assumptions

- Record exact commit, compiler/toolchain, component variant, capabilities, environment, attacker permissions, excluded root/kernel compromises, and test oracle.
- Resolve assessment-language issue before calling assessment attacks canonical P10 results.

#### ENG-12-B02 — One Component Compromised at a Time

- Exercise gateway (G), evidence boundary (E), assessment (A), identity/key handling (K), authorization (Z), enforcement (F) separately per P10 $\mathcal{C} = \{G, E, A, K, Z, F\}$.
- Combined compromise experiments deferred until single-component results are interpretable.

#### ENG-12-B03 — Authority/Effect Observables

- Capture whether compromise changed: key access, privilege, cross-process access, BPF access, action proposals, valid capabilities, actual OS effects, blast radius.

#### ENG-12-B04 — Independent Oracle and Run Manifests

- For every run preserve: input, expected outcome, observed outcome, component-health trace, action trace, environment, raw logs, artifact hashes, validity decision.
- Use `tools/p13_recorder/` for cryptographically sealed run records.

#### ENG-12-B05 — Adjudicate Results

- Classify: `SUPPORTED`, `FALSIFIED`, `MIXED`, `INCONCLUSIVE`, `INVALID`.
- Preserve invalid/aborted runs with reasons.

**ENG-12 Exit Gate:**
- [ ] Valid runs produce complete manifests and independent oracle results.
- [ ] No result is generalized from one language variant to another (per ADR-0002).
- [ ] All 6 components tested individually with 20+ runs each.

---

### 6.2 ENG-13 — P11 Failure and Partition Campaign

**Increment:** Post-MVP | **Research Program:** P11 (44 modules, `INV-P11-01`–`INV-P11-12`)

#### ENG-13-B01 — Fault Model Freeze

- Record timing, network, process, restart, resource, and recovery assumptions.
- Define which faults are injected singly and in combinations per P11 fault taxonomy (F1–F8).

#### ENG-13-B02 — Partition and Uncertainty Scenarios

- Test: local protection, remote authority expiry, denied high-impact actions, revocation lag, recovery/reconciliation.

#### ENG-13-B03 — Safety/Liveness Analysis

- Measure safety (unauthorized effects never occur under specified runs) separately from liveness (system eventually resumes permitted function).

#### ENG-13-B04 — Repeat and Classify

- Record repeated trials, validity checks, environment, histories, deviations.
- Never interpret a missing log as proof that an unauthorized effect did not occur.

**ENG-13 Exit Gate:**
- [ ] Fault scenarios are repeatable; invalid/aborted runs retained.
- [ ] Safety and liveness results are separately classified.

---

### 6.3 ENG-14 — P12 Performance Campaign

**Increment:** Post-MVP | **Research Program:** P12 (32 modules, baseline ladder B0–B4)

#### ENG-14-B01 — Define Workload and Baselines

- Freeze: workloads, event rates, evidence payload sizes, peer counts, topology, warm-up, repetition strategy, machine/kernel/build profile, baseline configurations.
- Establish baseline ladder: B0 (no security), B1 (detection only), B2 (detection + evidence), B3 (full pipeline), B4 (full pipeline + enforcement).

#### ENG-14-B02 — Instrument Each Stage

- Measure: event ingestion/loss ($L_{\text{obs}}$), normalization ($L_{\text{norm}}$), evidence creation ($L_{\text{evid}}$), hashing/signing, validation, IPC, graph/query ($L_{\text{assess}}$), assessment, peer propagation ($L_{\text{dist}}$), authorization ($L_{\text{auth}}$), actuation ($L_{\text{act}}$) separately.
- Verify $L_{E2E} \le 10\text{ ms}$ budget.

#### ENG-14-B03 — System Metrics

- Capture: throughput, P50/P95/P99 latency, CPU, memory, network, storage, dropped events, queue depth.
- Report uncertainty appropriate to sample sizes.

#### ENG-14-B04 — Reproducible Analysis

- Preserve raw immutable data; generate processed tables/figures from scripts.
- Report uncertainty and limitations; tie every claim to run IDs and source revision.

#### ENG-14-B05 — Security/Performance Joint Check

- An optimization is accepted only if its performance gain is measured AND relevant ENG-09/10/11 invariants remain satisfied.
- A faster but less safe system is a regression, not a successful optimization.

#### ENG-14-B06 — Continuous Drift Detection Baseline

- Measure background reconciliation loop overhead.
- Verify that drift detection (comparing kernel reality vs declarative specification) stays within CPU ceiling.

**ENG-14 Exit Gate:**
- [ ] $L_{E2E} \le 10\text{ ms}$ verified on reference hardware.
- [ ] Memory and CPU are measured against the nominal targets ($32\text{ MB}$ RSS and $0.5\%$ CPU overhead) on the declared reference workload; documented variance is adjudicated per ADR-0027.
- [ ] No unmeasured speed claims.
- [ ] Reproducible measurement pipeline produces deterministic analysis from raw data.

---

### 6.4 ENG-15 — P13 Research Evaluation

**Increment:** Post-MVP | **Research Program:** P13 (42 modules, Gates 1–5)

#### ENG-15-B01 — Close Prior-Art Scope

- Record databases/searches, dates, queries, screen rules, included/excluded sources, comparable systems.
- No "first", "novel", or "state-of-the-art" claim without a defensible search boundary.

#### ENG-15-B02 — Claim-to-Evidence Ledger

- Every published claim maps to: requirements, runs, raw data, analysis script, output figure/table, limitations.
- Use `tools/p13_recorder/` for claim-to-evidence binding.

#### ENG-15-B03 — Reproducibility Bundle (USENIX-Grade)

- Include: source commit, dependency locks, environment, build steps, configs, workloads, attack scripts, raw/referenced data, analysis scripts, generated figures, hashes, safety instructions.
- Conform to USENIX Security artifact evaluation criteria (availability, functionality, reproducibility).

#### ENG-15-B04 — Independent Rerun

- Reproduce representative principal results from a clean second environment.
- Distinguish failure-to-run from falsification of scientific hypothesis.

#### ENG-15-B05 — Final Claim Review

- Claims: `SUPPORTED`, `FALSIFIED`, `MIXED`, `TRADE_OFF`, `INCONCLUSIVE`, `NOT_TESTED`.
- Unresolved or negative results are preserved.

**ENG-15 Exit Gate (Gate 5 — Publication Readiness):**
- [ ] Claims map to valid runs, baselines, analysis, uncertainty, and limitations.
- [ ] Reproducibility bundle passes independent rerun.
- [ ] No claim exceeds observed evidence boundary.

---

### 6.5 ENG-16 — Release and Production-Oriented Hardening

**Increment:** Post-MVP | **Trust Zone:** All zones | **Owner:** `deploy/`, `services/*`

#### ENG-16-B01 — Service and Host Hardening

- Apply least privilege, filesystem/network restrictions, service-account separation.
- Apply seccomp/capability restrictions, secure temporary files, explicit permissions, safe shutdown.
- Validate each control on selected Linux baseline.

#### ENG-16-B02 — Keys, Configuration, and Lifecycle

- Exercise key enrollment/rotation/revocation, configuration validation, secret injection, expiry, failure recovery.
- Document operator procedure and test with disposable keys.

#### ENG-16-B03 — Retention and Resource Limits

- Define maximum queue/storage use, evidence retention, rate limits, log rotation, backpressure.
- Demonstrate that log/data growth cannot silently disable core protection.

#### ENG-16-B04 — Packaging and Software Supply Chain

- Generate SBOM/license inventory, source-to-build provenance, artifact hashes.
- Cryptographic DSSE in-toto release attestations (Sigstore-grade).
- Ensure BPF artifacts and runtime binaries match manifest and source commit.

#### ENG-16-B05 — Clean Install, Upgrade, Rollback, and Support Matrix

- Install from clean Linux image; run smoke test.
- Test: configuration migration, upgrade, failed upgrade, rollback, service restart.
- Publish supported kernel/distribution/architecture matrix and known limitations.

#### ENG-16-B06 — Continuous Drift Detection (Production)

- Deploy background reconciliation loop comparing kernel reality (eBPF maps, cgroup policies, socket filters) against declarative specification.
- Auto-alert or auto-repair unauthorized state drift per ADR-0014.

**ENG-16 Exit Gate:**
- [ ] Release artifacts traceable to source commit and locked dependencies.
- [ ] Clean-machine installation and rollback/smoke tests work.
- [ ] Dangerous actions disabled by default.
- [ ] DSSE release attestations validate against in-toto spec.
- [ ] Documented limitations remain visible.
- [ ] **Promotion:** `OPERATIONALLY_HARDENED`.

---

### 6.6 ENG-17 — Extensions by Evidence, Not Excitement

**Increment:** Post-MVP | **Trust Zone:** Varies | **Owner:** Project lead + ADR

#### ENG-17-B01 — Platform and Deployment Expansion

- Evaluate ARM64/Raspberry Pi, containers, Kubernetes ONLY after single-node Linux and two-node mesh gates are stable.
- Add a compatibility row and repeat relevant core tests on each new platform.

#### ENG-17-B02 — Advanced Mesh/Security Extensions

- Potential: richer federation/query/privacy, adaptive trust, stronger state convergence, formal model checking (TLA+), V5 self-protection, additional containment tiers.
- Each item needs specific gap analysis and separate threat/operational review.

#### ENG-17-B03 — AI/ML or Experimental Assessment

- Keep any model behind the established evidence/assessment interface.
- It receives evidence-derived inputs only; it must not directly access private keys, BPF loading, or enforcement API.
- Compare against deterministic baselines B0–B3 and require independent evaluation.

**Extension Gate:**
- [ ] Every extension needs an accepted ADR describing: problem, prerequisite, invariant strengthened, new attack surface, expected cost, evaluation plan, deferral alternative.
- [ ] Extensions NEVER block the core event → evidence → safe-local-response path.

---

## 7. Cross-Phase Gates

These gates are checked at every phase boundary and must pass continuously:

| Gate ID | Gate Name | Verification |
|---|---|---|
| **G-SEC** | Security Boundary | No component crosses its declared privilege/trust boundary |
| **G-CONTRACT** | Schema Versioning | Schemas are versioned, bounded, and compatibility-tested |
| **G-TEST** | Test Coverage | Required unit/integration/negative-path tests pass |
| **G-OBS** | Observability | Logs/metrics allow a failed path to be traced without leaking secrets |
| **G-REPRO** | Reproducibility | Environment, source commit, config, inputs, outputs, hashes are recorded |
| **G-RESEARCH** | Research Integrity | Research claims have defined baseline, oracle, validity rules, uncertainty, limitations |
| **G-CHANGE** | Change Control | Changes to trust boundaries, protocol, privilege, crypto, or claims have an ADR |
| **G-PERF** | Performance Budget | Stage latency within budget; memory/CPU compared with nominal targets and documented variance per ADR-0027; hard resource and safety guardrails remain |
| **G-CONFID** | Confidentiality | Zero external telemetry, zero credential exposure, air-gapped build verified |
| **G-INV** | Invariant Preservation | All 927 formal invariants remain satisfied (no regression) |

A failed gate blocks promotion even if the demo "looks good".

---

## 8. Batch Summary Matrix

| Phase | Increment | Batches | Key Invariants | Test Layers | Performance Target |
|---|---|---|---|---|---|
| ENG-00 | MVP-0 | B01–B05 | — (governance) | L0 | — |
| ENG-01 | MVP-0 | B01–B07 | `REQ-OPS-001`, `REQ-REPRO-001` | L0, L1, L8 | Benchmark harness baseline |
| ENG-02 | MVP-0 | B01–B05 | `INV-E01`–`INV-E07` | L0–L3, L5, L7 | $L_{\text{obs}} \le 5\ \mu\text{s}$ |
| ENG-03 | MVP-1 | B01–B04 | `INV-E01`–`INV-E05`, `P6.1`, `P6.3` | L0–L4, L6 | $L_{\text{norm}} \le 50\ \mu\text{s}$ |
| ENG-04 | MVP-1 | B01–B05 | `INV-E01`–`INV-E07`, `P5.8`, `P6.5` | L1–L3, L6 | $L_{\text{evid}} \le 200\ \mu\text{s}$ |
| ENG-05 | MVP-1 | B01–B04 | `REQ-ARCH-001/002`, `P4.2`, `P7.1`, `P8` | L1–L3, L6 | — |
| ENG-06 | MVP-2 | B01–B05 | `INV-IND-01`, `P6.6`–`P6.7` | L4–L7 | $L_{\text{dist}} \le 2\text{ ms}$ |
| ENG-07 | MVP-2 | B01–B05 | `P2`, `P3`, `P6.8`, ADR-0014 | L1–L3, L6, L8 | $L_{\text{assess}} \le 5\text{ ms}$ |
| ENG-08 | MVP-2 | B01–B05 | `INV-IND-01`–`INV-IND-11`, `INV-PROJ-*` | L1, L2, L6 | — |
| ENG-09 | MVP-2 | B01–B05 | `INV-AUTH-01`–`INV-AUTH-25`, `P5.3`–`P5.6` | L1, L3, L5, L6 | $L_{\text{auth}} \le 500\ \mu\text{s}$ |
| ENG-10 | MVP-2 | B01–B05 | `P5.6`, `P5.7`, ADR-0015 | L3, L5–L7 | $L_{\text{act}} \le 2\text{ ms}$ |
| ENG-11 | MVP-2 | B01–B05 | `P6.2`, `P9`, `REQ-FAIL-*` | L3, L7, L8 | Nominal aggregate RSS target: $32$ MB; variance and guardrails per ADR-0027 |
| ENG-12 | Post-MVP | B01–B05 | `INV-P10-*`, `INV-ADP-*` | L5–L7 | — |
| ENG-13 | Post-MVP | B01–B04 | `INV-P11-*` | L7 | — |
| ENG-14 | Post-MVP | B01–B06 | P12 (B0–B4 ladder) | L8 | $L_{E2E} \le 10\text{ ms}$ |
| ENG-15 | Post-MVP | B01–B05 | P13 (Gates 1–5) | All | — |
| ENG-16 | Post-MVP | B01–B06 | `P9` (closure), `P7` (composition) | L9 | — |
| ENG-17 | Post-MVP | B01–B03 | Per ADR | Per ADR | Per ADR |

**Total Batches:** 97 across 18 phases.

---

## 9. Dependency Graph (Simplified)

```mermaid
graph TD
    ENG00[ENG-00: Decisions] --> ENG01[ENG-01: Foundation]
    ENG01 --> ENG02[ENG-02: eBPF Observation]
    ENG02 --> ENG03[ENG-03: Normalization]
    ENG03 --> ENG04[ENG-04: DSSE Evidence]
    ENG04 --> ENG05[ENG-05: Assessment + DAG]
    ENG04 --> ENG06[ENG-06: Peer Exchange]
    ENG05 --> ENG07[ENG-07: Evidence Graph + Baselines]
    ENG06 --> ENG07
    ENG07 --> ENG08[ENG-08: Independence T1]
    ENG07 --> ENG09[ENG-09: Authorization]
    ENG09 --> ENG10[ENG-10: eBPF LSM Enforcement]
    ENG08 --> ENG11[ENG-11: Failure Behavior]
    ENG10 --> ENG11
    ENG11 --> ENG12[ENG-12: P10 Adversarial]
    ENG11 --> ENG13[ENG-13: P11 Fault]
    ENG11 --> ENG14[ENG-14: P12 Performance]
    ENG12 --> ENG15[ENG-15: P13 Research]
    ENG13 --> ENG15
    ENG14 --> ENG15
    ENG15 --> ENG16[ENG-16: Release Hardening]
    ENG16 --> ENG17[ENG-17: Extensions]

    style ENG00 fill:#1a1a2e,stroke:#e94560,color:#fff
    style ENG01 fill:#1a1a2e,stroke:#e94560,color:#fff
    style ENG02 fill:#16213e,stroke:#0f3460,color:#fff
    style ENG03 fill:#16213e,stroke:#0f3460,color:#fff
    style ENG04 fill:#16213e,stroke:#0f3460,color:#fff
    style ENG05 fill:#16213e,stroke:#0f3460,color:#fff
    style ENG06 fill:#0f3460,stroke:#533483,color:#fff
    style ENG07 fill:#0f3460,stroke:#533483,color:#fff
    style ENG08 fill:#0f3460,stroke:#533483,color:#fff
    style ENG09 fill:#0f3460,stroke:#533483,color:#fff
    style ENG10 fill:#0f3460,stroke:#533483,color:#fff
    style ENG11 fill:#0f3460,stroke:#533483,color:#fff
    style ENG12 fill:#533483,stroke:#e94560,color:#fff
    style ENG13 fill:#533483,stroke:#e94560,color:#fff
    style ENG14 fill:#533483,stroke:#e94560,color:#fff
    style ENG15 fill:#533483,stroke:#e94560,color:#fff
    style ENG16 fill:#533483,stroke:#e94560,color:#fff
    style ENG17 fill:#533483,stroke:#e94560,color:#fff
```

---

## 10. Known Decision Gates (Resolved & Accepted)

| ADR | Decision | Blocking Phase | Status |
|---|---|---|---|
| ADR-0002 | C++20 Zone 2 with Rust security boundaries | ENG-05 (canonical), ENG-12 (P10 generalizability) | **ACCEPTED 2026-10-20 by human instruction; other semantic and verification gates remain open** |
| ADR-0014 | Declarative DAG state reconciliation engine | ENG-07 (DAG execution) | **ACCEPTED** |
| ADR-0015 | eBPF LSM in-kernel fast path | ENG-02 (observation), ENG-10 (enforcement) | **ACCEPTED** |
| ADR-0016 | Confidentiality & air-gapped build policy | ENG-01 (CI) | **ACCEPTED** |


---

## 11. Glossary

| Term | Definition |
|---|---|
| **DSSE** | Dead Simple Signing Envelope — in-toto specification for cryptographic evidence packaging |
| **$\Phi_{\text{admit}}$** | Target PEP admission gate — 10-point predicate checked at moment of execution |
| **$N_{\text{eff}}$** | Effective number of independent evidence sources after dependence discounting |
| **DAG** | Directed Acyclic Graph — topologically sorted execution order for dependent actions |
| **B0–B4** | Baseline ladder for fair comparison (local heuristic → full pipeline + enforcement) |
| **E0–E5** | Containment escalation tiers (passive logging → irreversible isolation) |
| **$L_{E2E}$** | End-to-end detection-to-containment latency budget |
| **SVID** | SPIFFE Verifiable Identity Document — ephemeral workload cryptographic identity |
| **PEP** | Policy Enforcement Point — target-side execution boundary |
| **Zone 0–3** | Trust isolation domains (Kernel → Observation → Assessment → Authorization/Enforcement) |
