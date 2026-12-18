# K-ARGUS Documentation

Welcome to the engineering documentation for **K-ARGUS** (*Knowledge-Centric Autonomous Resilient Governance & Unified Security*), a four-zone Linux eBPF LSM runtime security and capability-bounded containment mesh.

---

## Core Guides

- [Architecture Overview](architecture/overview.md) — Four-zone trust separation, IPC boundaries, and core security invariants.
- [Getting Started & Build Guide](getting-started/quickstart.md) — Prerequisites, Rust/C++20/Python/Node builds, and local verification suites.
- [macOS Developer Guide](getting-started/macos-developer-guide.md) — Portable userspace builds, unit tests, and Linux VM workflow on Apple Silicon.
- [Production Deployment](deployment/systemd.md) — Hardened `systemd` units, seccomp profiles, and least-privilege zone isolation.
- [Operational Fault & Recovery Runbook](operational/RUNBOOK_OPERATIONAL_FAULT_AND_RECOVERY.md) — Incident triage, fail-closed guarantees, and recovery procedures.
- [Protocol & Wire Contracts Reference](reference/protocols.md) — Protobuf v3 schemas (`proto/kargus/v1/`), DSSE envelopes, 5-tuple process anchors, and capability tokens.

---

## Requirements & Contracts (`docs/requirements/`)

- [System Invariants](requirements/invariants.md)
- [Modality Specification & Budgets](requirements/modality-specification-and-budgets.md)
- [Observation Loss Accounting](requirements/observation-loss-accounting.md)
- [Mesh Assessor Ingress v2](requirements/mesh-assessor-ingress-v2.md)
- [Mesh Replay & Recovery v2](requirements/mesh-replay-recovery-v2.md)
- [Local v1 Rejection Semantics](requirements/local-v1-rejection.md)
- [B0 Rule Contract](requirements/b0-rule-contract.md)
- [Release Scope & Actions](requirements/release-scope-and-actions.md)

---

## Engineering Deep Dives (`docs/solutions/`)

- [01 — UDS Peer Authentication & DoS Hardening](solutions/01_UDS_PEER_AUTHENTICATION_AND_DOS_HARDENING.md)
- [02 — Secure Key Management & Fail-Closed BPF](solutions/02_SECURE_KEY_MANAGEMENT_AND_FAIL_CLOSED_BPF.md)
- [03 — Latency Budget Calibration](solutions/03_LATENCY_BUDGET_CALIBRATION.md)
- [04 — Cgroup Mock & Epoll Regular-File Handling](solutions/04_CGROUP_MOCK_AND_EPOLL_REGULAR_FILE_HANDLING.md)
- [05 — Standalone Daemons Wiring](solutions/05_STANDALONE_DAEMONS_WIRING.md)

---

## Verification & Research Reports (`docs/reports/`)

- [Independent Verification Report](INDEPENDENT_VERIFICATION_REPORT.md)
- [Deep Production Verification & Vulnerability Report](reports/DEEP_PRODUCTION_VERIFICATION_AND_VULNERABILITY_REPORT.md)
- [Production Freshness & Kernel Trust Report](reports/PRODUCTION_FRESHNESS_AND_KERNEL_TRUST_REPORT.md)
- [Real Vertical Slice & Distributed Pipeline Report](reports/REAL_VERTICAL_SLICE_AND_DISTRIBUTED_PIPELINE_REPORT.md)
- [ENG-15 Empirical Research Evaluation Report](reports/ENG15_RESEARCH_EVALUATION_REPORT.md)
- [Prior Art & Comparability Ledger](reports/PRIOR_ART_AND_COMPARABILITY_LEDGER.md)
- [External Comparator Fairness Worksheet](reports/EXTERNAL_COMPARATOR_FAIRNESS_WORKSHEET.md)

---

## Formal Specifications & ADRs (`specs/`)

- [Foundation Index](../specs/foundation/DOCS_INDEX.md) — Threat model, evidence independence formal model, and event protocol specs.
- [Core Formal Problems (P1–P13)](../specs/core-problems/README.md) — Formal mathematical invariants and falsification criteria.
- [Architecture Decision Register (ADR-0001 to ADR-0027)](../specs/engineering-blueprint/03_DECISION_REGISTER.md)
- [Repository Architecture](../specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md) & [Canonical Tech Stack](../specs/engineering-blueprint/11_CANONICAL_TECH_STACK_AND_ARCHITECTURE_MAP.md)
- [Visual Operator Console Docs](../Display_unit/docs/ARCHITECTURE.md) — Offline-safe operator console architecture, contract mapping, and verification.
