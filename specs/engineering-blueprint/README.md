# K-ARGUS Engineering Blueprint

**Purpose:** Turn the existing K-ARGUS architecture and research specifications into a buildable, testable, debuggable, high-performance Linux-first system without silently resolving open design decisions.

**Plan version:** `0.2.0-ULTIMATE-CONTENDER`  
**License & Status:** Apache-2.0 — Public Open-Source Documentation  
**Created:** 2026-10-09  
**Status:** Canonical Engineering Plan & Competitive Enhancement Architecture  
**Working project name:** K-ARGUS

---

## Executive Positioning: The Ultimate Final Contender

Project K-ARGUS is architected to be the definitive, industry-grade final contender in zero-trust distributed security and adaptive policy enforcement. It combines the rigorous design principles of leading systems:

1. **Terraform / OpenTofu-Grade Declarative Reconciliation & DAG Execution:**
   - Desired state modeled declaratively; runtime continuously reconciles observed state $\mathcal{S}_t$ toward invariant safe targets $\mathcal{T}_{\text{safe}}$.
   - Directed Acyclic Graph (DAG) causal dependency projection ($G_\pi, G_I, G_A$) with cycle elimination and parallel evaluation of independent graph branches.
   - Strict structural decoupling of **"Plan"** (pure analytical consequence simulation) from **"Apply"** (privileged local enforcement).
   - Distributed state locking preventing split-brain race conditions during policy adaptation.
2. **Cilium / Tetragon-Grade In-Kernel eBPF LSM Interception:**
   - Sidecar-free node daemon architecture eliminating per-container proxy latency and memory hops.
   - Direct kernel LSM hook integration (`bpf_lsm`) for zero-overhead syscall interception and hot-path packet drops.
3. **SPIFFE / SPIRE & Sigstore-Grade Cryptographic Workload Identity:**
   - Ephemeral, hardware-rooted workload SVIDs with zero-downtime automated rotation.
   - DSSE cryptographic envelopes ensuring immutable provenance and tamper-evident audit trails.

---

## Twin Core Engineering Philosophies

### 1. Uncompromising Security (Zero Trust, Least Privilege, Fail-Closed)
- **Four-Zone Separation:** Strict boundary isolation across Zone 0 (Kernel/eBPF), Zone 1 (Observation Broker), Zone 2 (Analytical Assessment), and Zone 3 (Authorization & Target PEP).
- **Non-Compensatory Safety Invariant:** Security gains never waive availability or physical safety constraints.
- **Target-Side Independent Admission Gate ($\Phi_{\text{admit}}$):** Target PEPs independently validate capabilities locally immediately prior to actuation.
- **Fail-Closed Under Uncertainty:** Partitions, missing peers, or Byzantine attacks trigger conservative confinement or `SAFE_HOLD` ($E_0$); uncertainty never expands authority.

### 2. Extreme Systems Performance (Microsecond Datapath & Scalability)
- **Performance as a Security Invariant:** Microsecond latency prevents algorithmic DoS and timing side-channel exploits.
- **Stagewise Latency Budget:** $L_{E2E} = L_{\text{obs}} + L_{\text{dist}} + L_{\text{assess}} + L_{\text{auth}} + L_{\text{act}} \le 10\text{ ms}$ for $E3$ containment.
- **Resource Footprint:** Host node memory $\le 32\text{ MB}$; CPU overhead $\le 0.5\%$ at nominal throughput.
- **Zero-Copy & Lock-Free Concurrency:** Lock-free ring buffers, cache-aligned data structures, static arena pre-allocation in hot loops, and zero dynamic heap allocation in event paths.

---

## Start Here (Blueprint Navigation)

1. [01 — Engineering Roadmap](01_ENGINEERING_ROADMAP.md): Phases, batches, dependencies, and exit gates (ENG-00 to ENG-17).
2. [02 — Repository Architecture](02_REPOSITORY_ARCHITECTURE.md): Proposed target tree, crate boundaries, and inward dependency rules.
3. [03 — Decision Register](03_DECISION_REGISTER.md): ADR register and change-control policy (ADR-0001 to ADR-0016).
4. [04 — Quality, Testing, and Debugging](04_QUALITY_TESTING_DEBUGGING.md): Standards, test layers L0–L9, and evidence levels E1–E5.
5. [05 — Requirements Traceability and Definition of Done](05_TRACEABILITY_AND_DONE.md): Connecting requirements, invariants, code, and tests.
6. [06 — Initial Backlog](06_INITIAL_BACKLOG.md): Concrete batch tasks from first merge through first real event.
7. [07 — Canonical Document Mapping](07_CANONICAL_DOCUMENT_MAPPING.md): Reconciliation crosswalk with canonical docs and 13 core problems.
8. [08 — Repository Workflow and Release](08_REPO_WORKFLOW_AND_RELEASE.md): CI/CD, release policy, and review rules.
9. [09 — Ultimate Contender Architectural Enhancements](09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md): Deep-dive specification on declarative DAGs, eBPF LSM fast paths, and drift detection.
10. [10 — MVP Showcase Execution Roadmap](10_MVP_SHOWCASE_EXECUTION_ROADMAP.md): Dedicated 8-week minute execution map and live demonstration runbook for the 3-engineer team (Phases ENG-01 through ENG-11).
11. [11 — Canonical Technology Stack & Architecture Map](11_CANONICAL_TECH_STACK_AND_ARCHITECTURE_MAP.md): Definitive breakdown of all languages, frameworks, kernel APIs, and crates mapped to project directories.
12. [12 — Engineering Team Work Allocation](12_ENGINEERING_TEAM_WORK_ALLOCATION.md): Pod-based specialization and task allocation matrix across engineers.
13. [13 — Two-Week MVP Execution & C++ Mastery Plan](13_TWO_WEEK_MVP_EXECUTION_AND_CPP_MASTERY_PLAN.md): Completed Days 1–14 execution plan through ENG-14.
14. [14 — Weeks 3 & 4 Execution Roadmap](14_WEEKS_3_AND_4_EXECUTION_ROADMAP.md): Operational Day-by-Day schedule (Days 14–28) for Phase ENG-15 (Problem 13 Capstone) and Phase ENG-16 (Production Hardening, Kernel XDP, and Debian/RPM Release).
15. [Days 01–14 Sprint Archive](days-01-to-14/README.md): Completed Days 1–14 deep research reports, technical work reports, and implementation plans.
16. [Days 14–28 Operational Directory](days-14-to-28/README.md): Active Days 14–28 condition-gated execution directories and daily deliverables.

---

## Project Doctrine Retained

- **Authentication is not trust.**
- **Evidence is not authority.**
- **Assessment is not execution.**
- **A compromised analytic component must not automatically gain privileged action authority.**
- **A target validates an action locally before it executes.**
- **Failure and partition uncertainty must not expand high-impact authority.**
- **A written algorithm, passing unit test, working demo, and research result are different evidence levels.**
- **No performance, resilience, security, or novelty result is claimed until it has actually been measured or established by the stated method.**

---

## Status Labels

- **LOCKED FROM SOURCE** — Explicit project requirement/invariant already stated in the authoritative source set.
- **RECOMMENDATION** — Engineering choice proposed by this blueprint; adopt or reject through an ADR.
- **OPEN DECISION** — Conflicting, incomplete, or intentionally deferred choice. Do not silently assume it is settled.
- **VALIDATED** — Supported by a recorded execution/test and its artifacts. A design document alone never earns this label.

---

## Engineering Success Criterion

The first milestone is not a bloated monorepo or an unverified prototype. It is a reproducible, low-rate, controlled Linux process-execution event passing through the intended kernel/userspace boundary via eBPF ring buffer, with a versioned record, bounded parsing, explicit loss/error accounting, and automated regression tests. Every subsequent capability builds upon that real path without compromising project trust boundaries or performance budgets.
