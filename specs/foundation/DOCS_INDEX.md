# PROJECT-CODENAME — Master Documentation Index & Provenance Map

**Document ID:** DOC-INDEX  
**Status:** Active Master Reference  
**Last Updated:** 2026-08-26  
**Codename:** `PROJECT-CODENAME`  

---

## 1. Active Foundational Documents Suite

### 1.1 Primary Source-of-Truth Documents

| Document ID | Canonical File | Version | Status | Primary Purpose / Scope |
|---|---|---|---|---|
| **DOC-00** | [00_Project_Ownership_Provenance_and_Authorship.md](file:///Users/arpit/projects/k-mesh/specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md) | `0.1.0` | **Active** | Authorship, copyright/license metadata, File-ID/Component-ID conventions, software supply chain, and provenance levels P0–P5. |
| **DOC-01** | [01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md](file:///Users/arpit/projects/k-mesh/specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) | `2.0.0` | **Active Strategic Source of Truth** | Strategic master scope, 8-stage evidence pipeline, $C0$–$C6$ compromise matrix, research questions (RQ-01 to RQ-15), hypotheses (H1 to H8), paper portfolio, and V2+V3+V4 scope lock. |
| **DOC-02** | [02_System_Architecture_Trust_Model_and_Technical_Design_v2.md](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) | `2.0.0` | **Active Technical Source of Truth** | 4-zone trust model, C/eBPF + Rust + C++ language compartmentalization, IPC boundaries, BPF ring buffer, capability-style authorization, and target-side revalidation. |
| **DOC-03** | [03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) | `2.0.0` | **Active Execution Source of Truth** | Execution phases P0–P14, vertical-slice methodology, testbed matrix, adversarial attack scenarios (ATK-01 to ATK-16), baseline benchmarks (B0–B3 vs T1), and maturity progression gates. |
| **DOC-04** | [04_Security_Trust_Threat_and_Containment_Model.md](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) | `1.0.0` | **Active Security Source of Truth** | Non-transitive compromise objective, security properties P1–P14, failure domain isolation, trust degradation dimensions, and bounded containment levels E0–E5. |

### 1.2 Derived Technical Specifications

| Document ID | Canonical File | Version | Status | Primary Purpose / Scope |
|---|---|---|---|---|
| **DOC-05** | [05_Evidence_Independence_Formal_Model.md](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) | `0.1.0` | **Derived Implementation Spec** | Candidate/formal implementation model for evidence dependence, pairwise dependence coefficient $d(E_i, E_j)$, graph clustering, effective independent evidence count $N_{\text{eff}}$, and fusion algebra; parameters, weights, and effectiveness remain subject to empirical calibration. |

---

## 2. Document Hierarchy and Dependency Flow

```text
               ┌────────────────────────────────────────────────────────┐
               │                        DOC-00                          │
               │   Project Ownership, Provenance & Source Integrity     │
               └───────────────────────────┬────────────────────────────┘
                                           │ governs authorship & metadata
                                           ▼
               ┌────────────────────────────────────────────────────────┐
               │                        DOC-01 (v2.0.0)                 │
               │    Project Foundation, Problem Definition & Vision     │
               └───────────┬───────────────────────┬────────────────────┘
                           │                       │
           ┌───────────────┴───────────────┐       │ parent specification
           ▼                               ▼       ▼
┌──────────────────────────────────────┐       ┌──────────────────────────────────────┐
│                DOC-02 (v2.0.0)       │       │                DOC-04 (v1.0.0)       │
│ System Architecture & Trust Model    │       │ Security, Trust & Containment Model  │
└──────────────────┬───────────────────┘       └──────────────────┬───────────────────┘
                   │                                              │
                   ├───────────────────────┬──────────────────────┤
                   ▼                       ▼                      ▼
┌──────────────────────────────────────┐       ┌──────────────────────────────────────┐
│                DOC-03 (v2.0.0)       │       │                DOC-05 (v0.1.0)       │
│ Implementation Roadmap & Validation  │       │ Evidence Independence Formal Model   │
└──────────────────┬───────────────────┘       └──────────────────┬───────────────────┘
                   │                                              │
                   └───────────────────────┬──────────────────────┘
                                           │ downstream implementation
                                           ▼
               ┌────────────────────────────────────────────────────────┐
               │              Codebase, Tests & Experiments            │
               │ (ebpf/ [C], crates/ [Rust], cpp/ [C++], experiments/) │
               └────────────────────────────────────────────────────────┘
```

---

## 3. Archived & Superseded Documentation

These documents are strictly preserved in `specs/foundation/archive/superseded/` for historical provenance and authorship auditability in accordance with `DOC-00`. They **must not** be used as active specifications.

| Document | Original Role | Superseded By / Reason | Archived Location |
|---|---|---|---|
| `01_Master_Vision_Problem_and_Scope.md` | DOC-01 v0.1.0 Initial Draft | Superseded by DOC-01 v2.0.0 (`01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`) incorporating `VAL-01`–`VAL-06` validation findings. | [01_Master_Vision_Problem_and_Scope_v0.1.0.md](file:///Users/arpit/projects/k-mesh/specs/foundation/archive/superseded/01_Master_Vision_Problem_and_Scope_v0.1.0.md) |
| `02_System_Architecture_Trust_Model_and_Technical_Design.md` | DOC-02 v0.1.0 Initial Draft | Superseded by DOC-02 v2.0.0 (`02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`) aligned with DOC-01 v2 and DOC-04. | [02_System_Architecture_Trust_Model_and_Technical_Design_v0.1.0.md](file:///Users/arpit/projects/k-mesh/specs/foundation/archive/superseded/02_System_Architecture_Trust_Model_and_Technical_Design_v0.1.0.md) |
| `03_Implementation_Roadmap_Validation_Research_and_Enhancements.md` | DOC-03 v0.1.0 Initial Draft | Superseded by DOC-03 v2.0.0 (`03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`) aligned with the reconciled execution doctrine. | [03_Implementation_Roadmap_Validation_Research_and_Enhancements_v0.1.0.md](file:///Users/arpit/projects/k-mesh/specs/foundation/archive/superseded/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v0.1.0.md) |
| `specs/archaeology/era-1-kmeshshield/Initial docs/` | 25 exploratory specifications (DOC-01 to DOC-25) | Superseded by the consolidated DOC-00 through DOC-05 architecture suite. | [specs/archaeology/era-1-kmeshshield/Initial docs/](file:///Users/arpit/projects/k-mesh/Archives%20of%20initial%20thoughs/Initial%20docs) |
| `k-meshshield-complete-reference.md` & Overview | Early exploratory design notes | Consolidated into foundational documentation suite. | [specs/archaeology/era-1-kmeshshield/](file:///Users/arpit/projects/k-mesh/Archives%20of%20initial%20thoughs) |

---

## 4. Key Architectural Invariants Across All Docs

1. **Kernel Observation is Real:** Sensor observation is rooted in real Linux kernel eBPF probes.
2. **Evidence $\neq$ Truth:** Cryptographic signatures prove attribution and tamper-resistance, not factual honesty.
3. **Evidence $\neq$ Authority:** Valid security evidence does not grant automatic containment authority.
4. **Node Count $\neq$ Independence:** 3 correlated or forwarded alerts from 3 nodes do not equal 3 independent lines of evidence ($N_{\text{eff}} \le N$).
5. **No Monolithic Privileged Daemon:** Observation, analysis, networking, cryptography, and enforcement reside in separate, least-privilege processes across 4 distinct trust zones.
6. **Target-Side Revalidation is Mandatory:** The target node independently re-verifies target identity, action scope, expiry, nonce, and local policy before executing any containment action.
7. **Local Defense Survives Network Outages:** Partitioning the mesh restricts cluster-wide capabilities but preserves autonomous local observation and low-blast-radius containment.
8. **Vertical Slices First:** Systems are built end-to-end from one real event before expanding horizontally.
