# K-ARGUS: Knowledge-Centric Autonomous Resilient Governance & Unified Security

[![Security: Zero Trust](https://img.shields.io/badge/Security-Zero%20Trust-red.svg)](https://github.com/k-mesh/k-argus)
[![Platform: Linux eBPF LSM](https://img.shields.io/badge/Platform-Linux%20eBPF%20LSM-blue.svg)](https://github.com/k-mesh/k-argus)
[![Verification: 1055 Invariants](https://img.shields.io/badge/Invariants-1055%20Verified-brightgreen.svg)](https://github.com/k-mesh/k-argus)
[![License: Proprietary](https://img.shields.io/badge/License-Proprietary%20%26%20Confidential-black.svg)](LICENSE)

**K-ARGUS** is an ultra-high-performance, zero-trust distributed security mesh and adaptive policy enforcement platform. Engineered as the **Ultimate Final Contender** alongside world-class systems, it combines:
- **Terraform / OpenTofu-Grade Declarative Reconciliation & DAG Execution:** Continuous drift detection and strict decoupling of read-only consequence simulation (*Plan*) from capability-bounded enforcement (*Apply*).
- **Cilium / Tetragon-Grade In-Kernel eBPF LSM Interception:** Sidecar-free node-level architecture intercepting security syscalls in the Linux kernel (`bpf_lsm`) with sub-microsecond latency ($\le 5\ \mu\text{s}$).
- **SPIFFE / SPIRE & Sigstore-Grade Cryptographic Provenance:** Hardware-rooted ephemeral workload identities and Dead Simple Signing Envelopes (DSSE) conforming to in-toto specifications.

---

## 🏛️ Core Doctrine

$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
$$\boxed{ \text{ResearchClaim} \subseteq \text{ObservedEvidence} }$$

> *Single-component compromise must never expand privileged action authority. Every target independently validates capability tokens immediately before actuation ($\Phi_{\text{admit}}$). Failure and network partitions must never relax security invariants.*

---

## ⚡ Performance as a First-Class Security Invariant

To eliminate timing side-channels and algorithmic denial-of-service, K-ARGUS enforces a strict **Stagewise Latency Budget**:

$$L_{E2E} = L_{\text{obs}} + L_{\text{norm}} + L_{\text{evid}} + L_{\text{dist}} + L_{\text{assess}} + L_{\text{auth}} + L_{\text{act}} \le 10\text{ ms}$$

- $L_{\text{obs}}$ (Kernel LSM observation $\to$ ring buffer): $\le 5\ \mu\text{s}$
- $L_{\text{norm}}$ (Normalization & process anchoring): $\le 50\ \mu\text{s}$
- $L_{\text{evid}}$ (DSSE Ed25519 signing + BLAKE3 hash): $\le 200\ \mu\text{s}$
- $L_{\text{dist}}$ (Peer exchange + receiver validation): $\le 2\text{ ms}$
- $L_{\text{assess}}$ (DAG query + $N_{\text{eff}}$ independence fusion): $\le 5\text{ ms}$
- $L_{\text{auth}}$ (Policy evaluation + capability minting): $\le 500\ \mu\text{s}$
- $L_{\text{act}}$ (Target PEP admission + kernel actuation): $\le 2\text{ ms}$
- **Host Resource Ceilings:** Resident RSS $\le 32\text{ MB}$; CPU Overhead $\le 0.5\%$; eBPF Stack $\le 512\text{ bytes}$.

---

## 🛡️ Four-Zone Trust Architecture

```text
Zone 0: Linux Kernel / eBPF LSM (bprm_check_security / socket_connect)
   │ (Zero-copy lock-free ring buffer; L_obs ≤ 5 μs)
   ▼
Zone 1: Observation Broker & Normalization (CAP_NET_ADMIN / minimal privilege)
   │ (Process 5-tuple anchor; DSSE Ed25519 envelope; L_norm ≤ 50 μs, L_evid ≤ 200 μs)
   ▼
Cross-Node Peer Exchange (mTLS 1.3 / WireGuard with anti-replay nonces; L_dist ≤ 2 ms)
   │ (Validation: schema, version, signature, freshness, independence Neff)
   ▼
Zone 2: Distributed Security State Reconstruction (Epistemic Plane, unprivileged nobody)
   │ (Causal DAG projection, paraconsistent join ⊔, counterfactual CRHC; L_assess ≤ 5 ms)
   ▼
Action Proposal Object (Pure analytical proposal O4; ZERO execution authority)
   │ (Safety Shield: Gate 1 Hard Shield → Gate 2 Robust Chance → Gate 3 LMORL)
   ▼
Zone 3: Capability Minting & Policy Authority Service (Independent policy evaluation; L_auth ≤ 500 μs)
   │ (Scoped Capability Token O5: target, action, lease, nonce, signature, blast_radius)
   ▼
Target PEP Enforcement (Local Target Admission Gate Φ_admit; L_act ≤ 2 ms)
   │ (Local validation: signature, lease, freshness, blast radius, local policy)
   ▼
Enforcement Execution (eBPF LSM hook drop / cgroup v2 freeze / network isolate)
   │ (Cryptographically sealed audit trail O6 & post-action accountability record)
   ▼
Feedback to CRHC Receding Horizon Controller & Policy Adaptation Engine
```

---

## 🧭 Repository Navigation

- **Agent Operating Contract:** [`AGENTS.md`](AGENTS.md) — Mandatory operating contract for all AI and human developers.
- **Engineering Roadmap (Master):** [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) — 4 increments, 18 phases, 97 batches, 10 exit gates.
- **MVP Showcase Execution Roadmap (8-Week Action Plan):** [`specs/engineering-blueprint/10_MVP_SHOWCASE_EXECUTION_ROADMAP.md`](specs/engineering-blueprint/10_MVP_SHOWCASE_EXECUTION_ROADMAP.md) — Dedicated minute work plan and live showcase runbook for 3 engineers (ENG-01 through ENG-11).
- **Canonical Technology Stack:** [`specs/engineering-blueprint/11_CANONICAL_TECH_STACK_AND_ARCHITECTURE_MAP.md`](specs/engineering-blueprint/11_CANONICAL_TECH_STACK_AND_ARCHITECTURE_MAP.md) — Definitive map of languages (Rust, C, Python), frameworks (Aya, Tokio, petgraph, ring), and kernel subsystems.
- **Repository Architecture:** [`specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md`](specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md) — Crate layout, process isolation, seccomp filters, and IPC datapath.
- **Architecture Decisions:** [`specs/engineering-blueprint/03_DECISION_REGISTER.md`](specs/engineering-blueprint/03_DECISION_REGISTER.md) — ADR-0001 through ADR-0016.
- **Quality & Testing:** [`specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md`](specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md) — Test layers L0–L9 and evidence levels E1–E5.
- **Mathematical Invariants (Tier 1: Problems 1–9):** [`specs/core-problems/README.md`](specs/core-problems/README.md) — 1,055 formal system invariants.
- **Empirical Research Suite (Tier 2: Problems 10–13):** [`specs/core-problems/13_Problem_13_Empirical_Research_Evaluation.md`](specs/core-problems/13_Problem_13_Empirical_Research_Evaluation.md) — Gates 1–5, falsification, and claim ledger.

---

## 🚀 Repeated Project Verification

All work in this repository is verified continuously using the automated verification suite:

```bash
# Run complete system verification (invariants, blueprints, ADRs, zero-telemetry scan)
python3 tools/verify_project.py

# Run cryptographic research recorder unit tests
python3 -m unittest discover tools/p13_recorder -v
```

---

## 🔒 Confidentiality & Telemetry Quarantine

This repository contains proprietary security algorithms, formal proofs, and adversarial tradecraft. External telemetry SDKs, unapproved remote endpoints, tracking packages, and automated phone-home beacons are **strictly prohibited**.
