# Problem 13: Empirical Research Evaluation, Falsification, and Reproducibility (Master Unified Specification)
## Complete Research Evaluation Methodology, Evidence-to-Claim Model, Integrated P10/P11/P12 Synthesis, Systematic Literature & Novelty Audit, Research Contribution Taxonomy, Comparative Prior-Art Framework, Hypothesis Falsification Protocol (H1–H5), Cross-Experiment Synthesis, Literature Search Ledgers, End-to-End Traceability Matrix, Contribution Coverage, Authoritative Research Claim Ledger, Concrete Prior-Art Corpus V1 & V2, Overlap Analysis & Gap Decomposition, Hypothesis Evaluation Instances, Expanded 2026 Prior-Art Audit, Revised Contribution Hypotheses, Claim-to-Prior-Art Conflict Audit, Execution-to-Claim Artifact Architecture, USENIX Reproducibility Package, P10×P11 Interaction Design, Security-Preserving Optimization, Multi-Gate Readiness Architecture (Gates 1–5), Concrete Pilot Campaigns P0–P6, Measurement Quality Gates, Adversarial Evidence Oracles, Testbed Implementation Handoff, Declarative Pilot Configurations, Campaign Control Ledgers, Blocker Registers, Implementation-to-Experiment Handoff Matrix, Pilot Run Record Templates, Pre-Registered Campaign Analysis Plans, Blocker B-01 Source Availability Audit, and Assessment Variant Decision Gates

**Document Version:** `2.0.0-MASTER-SPECIFICATION`  
**Status:** 🟢 **CANONICAL MASTER SPECIFICATION (P13.1–P13.42 COMPLETE — 42-MODULE SUITE)**  
**Canonical Roadmap Reference:** [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (Roadmap §2, P13: Research Evaluation; §5 Paper Gate)  
**Authoritative Source Grounding:**  
- [`specs/archaeology/era-1-kmeshshield/Initial docs/K-MeshShield_DOC-02_Problem_Necessity_Research_Justification.md`](file:///Users/arpit/projects/k-mesh/Archives%20of%20initial%20thoughs/Initial%20docs/K-MeshShield_DOC-02_Problem_Necessity_Research_Justification.md) (§8 Research Questions RQ1–RQ7, §9 Hypotheses H1–H5, §10 Non-Goals, §11 Scope Boundaries)  
- [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) (§12 Validation against Baselines B0–B3 vs Target T1)  
**Modular Source Directory:** [`specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/`](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/)

---

## Executive Summary & Epistemic Positioning

In computer systems and security research, a functioning prototype or an impressive architectural diagram **is not a scientific research result**. Demonstrating that software executes without crashing demonstrates only engineering feasibility; it does not demonstrate that foundational hypotheses are true, that theoretical claims withstand adversarial pressure, or that the system offers measurable advantages over prior art.

As established across canonical foundation documents:
> *"The project should use hypotheses that can fail. A result is valuable even if the hypothesis is rejected... Novelty cannot be claimed merely because the implementation combines existing technologies."* ([`DOC-02`](file:///Users/arpit/projects/k-mesh/Archives%20of%20initial%20thoughs/Initial%20docs/K-MeshShield_DOC-02_Problem_Necessity_Research_Justification.md) §9, [`DOC-03`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) §5)

**Problem 13 (Empirical Research Evaluation, Falsification, and Reproducibility)** serves as the capstone of the **Four-Problem Empirical Validation Chain**:
$$\boxed{ P10 \text{ (Adversarial Component Testing)} \longrightarrow P11 \text{ (Failure \& Partition Testing)} \longrightarrow P12 \text{ (Performance \& Scalability)} \longrightarrow P13 \text{ (Empirical Research Evaluation)} }$$

While P10–P12 generate raw evidence across security compromise, failure resilience, and performance budgets, **Problem 13 determines what scientific conclusions that evidence actually supports**. The central epistemic governing principle is:
$$\boxed{ \text{ResearchClaim} \subseteq \text{ObservedEvidence} }$$

Research claims are strictly bounded by observed evidence, explicit prior-art gaps, fair baseline comparisons, and formal counterexample accounting.

---

## Master Table of Contents & Modular Package Structure

This master specification consolidates the complete 42-module research evaluation architecture for Problem 13. Each individual submodule is also maintained independently in the modular subproblem directory:

### Section I: Research Problem, Evidence Modeling & Tripartite Integration
1. **[P13.1 Research Evaluation Problem Statement and Methodology Audit](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.1_Research_Evaluation_Problem_Statement_and_Methodology_Audit.md)** — Core research problem: Determining whether combined P10/P11/P12 evidence supports a defensible contribution beyond an engineered prototype; distinguishing systems feasibility from research validity.
2. **[P13.2 Evidence-to-Claim Model and Research Validity Framework](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.2_Evidence_to_Claim_Model_and_Research_Validity_Framework.md)** — Formal evidence-to-claim mapping ($Evidence \to Claim$), four validity dimensions (Internal, Construct, External, Statistical Conclusion Validity), falsification criteria, and triangulation rules.
3. **[P13.3 Integrated P10/P11/P12 Evaluation and Comparative Framework](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.3_Integrated_P10/P11/P12_Evaluation_and_Comparative_Framework.md)** — Tripartite evaluation tuple $R = \langle \text{Security}, \text{Resilience}, \text{Performance} \rangle$, multi-dimensional trade-offs, ablation studies, baseline fairness, and empirical maturity levels.

### Section II: Literature Audit, Novelty & Comparative Matrices
4. **[P13.4 Systematic Literature, Prior-Art, and Novelty Audit Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.4_Systematic_Literature_Prior_Art_and_Novelty_Audit_Protocol.md)** — Methodological prior-art and novelty protocol, systematic search decomposition, literature screening matrix, overlap analysis, and claim-language boundaries.
5. **[P13.5 Research Contribution Taxonomy and Decision Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.5_Research_Contribution_Taxonomy_and_Decision_Matrix.md)** — Six contribution classes (Architectural, Formal, Empirical, Comparative, Systems/Tooling, Negative Results) and formal claim decision matrix.
6. **[P13.6 Comparative Prior-Art Matrix and Fair Comparison Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.6_Comparative_Prior_Art_Matrix_and_Fair_Comparison_Protocol.md)** — Comparative matrices against state-of-the-art runtime security, distributed consensus, and eBPF systems with explicit fairness constraints.

### Section III: Hypothesis Evaluation, Evidence Synthesis & Search Records
7. **[P13.7 Hypothesis Evaluation and Statistical Decision Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.7_Hypothesis_Evaluation_and_Statistical_Decision_Protocol.md)** — Evaluation and decision protocols for foundational hypotheses $H_1\text{--}H_5$, non-parametric statistical hypothesis testing, and falsification rules.
8. **[P13.8 Cross-Experiment Evidence Synthesis and Research-Claim Construction](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.8_Cross_Experiment_Evidence_Synthesis_and_Research_Claim_Construction.md)** — Cross-experiment synthesis, multi-evidence triangulation, counterexample handling, and structured research claim templates.
9. **[P13.9 Literature Evidence Matrix and Search Record Schema](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.9_Literature_Evidence_Matrix_and_Search_Record_Schema.md)** — Bibliographic search ledgers, query logs, screening decisions, and inclusion/exclusion criteria.

### Section IV: Traceability Closure, Contribution Mapping & Claim Ledger
10. **[P13.10 RQ, Hypothesis, and Experiment Traceability Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.10_RQ_Hypothesis_Experiment_Traceability_Matrix.md)** — Complete bidirectional traceability matrix connecting Research Questions ($RQ_1\text{--}RQ_7, RQ_{10}\text{--}RQ_{13}$), Hypotheses ($H_1\text{--}H_5$), experiments (P10, P11, P12), and claims.
11. **[P13.11 Contribution-to-Experiment Mapping and Coverage Model](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.11_Contribution_to_Experiment_Mapping_and_Coverage_Model.md)** — Coverage verification ensuring every claimed contribution is defended by at least one experimental campaign or formal proof.
12. **[P13.12 Final Claim Ledger and Research Evidence Register](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.12_Final_Claim_Ledger_and_Research_Evidence_Register.md)** — Authoritative research claim ledger ($CL\text{-}P10/P11/P12/P13$), evidence registry, contradiction register, and research evaluation freeze criteria.

### Section V: Concrete Literature Corpus, Gap Decomposition & Readiness Gates
13. **[P13.13 Concrete Prior-Art Corpus V1 and Comparative Source Records](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.13_Concrete_Prior_Art_Corpus_V1_and_Comparative_Source_Records.md)** — Concrete literature corpus (Tetragon, Cilium, Falco, BFT consensus, Prov-DM/CamFlow, SPIFFE/SPIRE, eBPF safety) with structured extraction fields.
14. **[P13.14 Prior-Art Overlap Analysis and K-ARGUS Gap Decomposition](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.14_Prior_Art_Overlap_Analysis_and_K_ARGUS_Gap_Decomposition.md)** — Dimensional overlap analysis, architectural differentiation, gap decomposition, and non-trivial delta proofs.
15. **[P13.15 Concrete RQ/Hypothesis Evaluation Instances and Decision Rules](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.15_Concrete_RQ_Hypothesis_Evaluation_Instances_and_Decision_Rules.md)** — Concrete evaluation instances for $H_1\text{--}H_5$, operationalized metric bounds, and statistical decision trees.
16. **[P13.16 P13 First Claim Audit and Research Readiness Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.16_P13_First_Claim_Audit_and_Research_Readiness_Gate.md)** — Formal claim-audit gate evaluating readiness, blocking conditions, and gate decisions ($Ready_{claim} \to \text{NO-GO}$ prior to live empirical execution).

### Section VI: 2026 Prior-Art Expansion, Gap Narrowing & Methodology Gate 2
17. **[P13.17 Expanded 2026 Prior-Art Audit and Candidate Gap Revision](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.17_Expanded_2026_Prior_Art_Audit_and_Candidate_Gap_Revision.md)** — Critical novelty revision incorporating state-of-the-art 2026 works in eBPF provenance, runtime integrity, and distributed microsegmentation; narrows candidate gap space.
18. **[P13.18 Revised K-ARGUS Research Gap and Contribution Hypotheses](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.18_Revised_K_ARGUS_Research_Gap_and_Contribution_Hypotheses.md)** — Rejection of broad claims; formulation of sharp, defensible contribution hypotheses around multi-node Byzantine security authority partition handling and dual-path enforcement under single-component compromise.
19. **[P13.19 Claim-to-Prior-Art Conflict Audit V1](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.19_Claim_to_Prior_Art_Conflict_Audit_V1.md)** — Rigorous conflict detection against prior art, auditing candidate claims across P10, P11, and P12 to prevent overclaiming and scope inflation.
20. **[P13.20 P13 Research Methodology Refinement and Gate 2](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.20_P13_Research_Methodology_Refinement_and_Gate_2.md)** — Research methodology gate consolidating continuous literature audits and formalizing prerequisite verification before empirical execution.

### Section VII: Execution-to-Claim Artifact Architecture & Reproducibility
21. **[P13.21 P10/P11/P12 Execution-to-Claim Artifact Architecture](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.21_P10_P11_P12_Execution_to_Claim_Artifact_Architecture.md)** — Physical artifact lineage connecting raw execution traces to intermediate summaries, hypothesis tests, and final research claim ledgers.
22. **[P13.22 Concrete Research Execution Record Schema and Run Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.22_Concrete_Research_Execution_Record_Schema_and_Run_Protocol.md)** — Canonical schema and protocol for research execution runs, provenance headers, hardware fingerprints, and hash-chained logs.
23. **[P13.23 Reproducibility Package Architecture and Artifact Evaluation Checklist](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.23_Reproducibility_Package_Architecture_and_Artifact_Evaluation_Checklist.md)** — Standardized USENIX Security artifact evaluation packaging, environment containers, build recipes, and evaluation badges checklist.
24. **[P13.24 P13 Execution Handoff and Research Campaign Readiness Record](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.24_P13_Execution_Handoff_and_Research_Campaign_Readiness_Record.md)** — Authoritative pre-execution handoff record confirming theoretical and architectural readiness while locking the NO-GO empirical claim barrier.

### Section VIII: Corpus V2, Compound Interactions, Trade-offs & Novelty Gate 3
25. **[P13.25 Expanded Prior-Art Corpus V2: eBPF Runtime Security and Evaluation](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.25_Expanded_Prior_Art_Corpus_V2_eBPF_Runtime_Security_and_Evaluation.md)** — Expanded 2024–2026 corpus covering state-of-the-art eBPF kernel instrumentation, sidecar-less service meshes, and LSM-based security enforcement.
26. **[P13.26 P10×P11 Interaction Experiment Design and Statistical Analysis Plan](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.26_P10xP11_Interaction_Experiment_Design_and_Statistical_Analysis_Plan.md)** — Multi-factorial experiment matrix testing the compound effects of simultaneous adversarial compromise ($P10$) and network partitions ($P11$).
27. **[P13.27 Security-Preserving Performance Evaluation and Optimization Study](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.27_Security_Preserving_Performance_Evaluation_and_Optimization_Study.md)** — Strict optimization protocol verifying that performance tuning ($P12$) preserves invariant security guarantees ($P10$) and partition safety ($P11$).
28. **[P13.28 P13 Novelty Gate 3 and Final Pre-Campaign Research-Question Freeze](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.28_P13_Novelty_Gate_3_and_Final_Pre_Campaign_Research_Question_Freeze.md)** — Comprehensive Novelty Gate 3 certifying final research questions, non-triviality boundaries, and pre-campaign freeze prior to empirical execution.

### Section IX: Concrete Campaigns, Pilot Sequences & Adversarial Measurement Gates
29. **[P13.29 Concrete P13 Campaign Matrix and Pilot Sequence](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.29_Concrete_P13_Campaign_Matrix_and_Pilot_Sequence.md)** — Formal pilot sequence spanning P0 null baseline through P6 full reproducibility, operationalizing pilot gates before large-scale runs.
30. **[P13.30 Pilot Calibration Protocol and Measurement-Quality Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.30_Pilot_Calibration_Protocol_and_Measurement_Quality_Gate.md)** — Measurement quality validation protocol, sensor integrity, clock drift calibration, and noise floor verification.
31. **[P13.31 P13 Evidence-Oracle Validation and Adversarial Measurement Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.31_P13_Evidence_Oracle_Validation_and_Adversarial_Measurement_Gate.md)** — High-assurance verification of experimental ground-truth oracles against adversarial subversion, evasion, and state spoofing.
32. **[P13.32 P13 Execution Gate 4, Readiness Freeze and Transition Record](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.32_P13_Execution_Gate_4_Readiness_Freeze_and_Transition_Record.md)** — Quad-gate evaluation certifying research design completeness and authorizing transition to testbed harness engineering.

### Section X: Testbed Implementation Handoff, Pilot Configs & Blocker Audits
33. **[P13.33 K-ARGUS Research Testbed Implementation Handoff Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.33_K_ARGUS_Research_Testbed_Implementation_Handoff_Specification.md)** — Definitive testbed engineering blueprint specifying hardware topology, kernel configuration, eBPF runtimes, and Rust runner services.
34. **[P13.34 Concrete P13 Pilot Configuration Instance P0–P6](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.34_Concrete_P13_Pilot_Configuration_Instance_P0_to_P6.md)** — Declarative, version-locked configuration instances for all seven pilot executions (P0 to P6).
35. **[P13.35 First P13 Campaign Control Record and GO/NO-GO Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.35_First_P13_Campaign_Control_Record_and_Go_NoGo_Template.md)** — Authoritative pre-campaign flight control ledger enforcing prerequisite invariants and signed GO/NO-GO execution gates.
36. **[P13.36 P13 Implementation Readiness Audit and Blocker Register](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.36_P13_Implementation_Readiness_Audit_and_Blocker_Register.md)** — Comprehensive audit of physical execution capability, active blocker registry, and definitive freeze of Problem 13 research specification.

### Section XI: Implementation-to-Experiment Handoff, Pilot Packets & Gate 5
37. **[P13.37 P13 Implementation-to-Experiment Handoff Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.37_P13_Implementation_to_Experiment_Handoff_Matrix.md)** — Detailed mapping from code components to testbed harness modules, specifying artifact inputs, outputs, and requirements.
38. **[P13.38 First P13 Pilot Run Record Packet Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.38_First_P13_Pilot_Run_Record_Packet_Template.md)** — Canonical schema for pilot telemetry packets, environment state records, and invariant verification assertions.
39. **[P13.39 First Controlled Campaign Analysis Plan and Result Record Schema](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.39_First_Controlled_Campaign_Analysis_Plan_and_Result_Record_Schema.md)** — Pre-registered statistical analysis protocol and result record schema to prevent post-hoc hypothesis dredging.
40. **[P13.40 P13 Gate 5: Final Pilot Authorization and Blocker Reconciliation](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.40_P13_Gate_5_Final_Pilot_Authorization_and_Blocker_Reconciliation.md)** — Gate 5 reconciling blocker states, authorizing pilot execution conditional on physical harness availability.

### Section XII: Source Availability Audit, Blocker B-01 Verification & Assessment Variant Gate
41. **[P13.41 Actual Implementation Source Availability and B-01 Audit](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.41_Actual_Implementation_Source_Availability_and_B01_Audit.md)** — Explicit audit verifying that implementation blocker B-01 remains open, enforcing strict adherence to empirical honesty without fabricating code.
42. **[P13.42 Assessment Implementation Decision Gate and Canonical Variant Record](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation/P13.42_Assessment_Implementation_Decision_Gate_and_Canonical_Variant_Record.md)** — Required decision gate recording assessment implementation choices between formal counterfactual verification vs rule-based heuristic assessment.

---



---

# MODULE 1: P13.1 Research Evaluation Problem Statement and Methodology Audit

# P13.1 — Research Evaluation Problem Statement and Methodology Audit

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Research foundation — pre-results  
**Date:** 2026-10-09

---

## 1. Roadmap Position

P13 follows:

```text
P10 — Adversarial Component Testing
P11 — Failure and Partition Testing
P12 — Performance
P13 — Research Evaluation
```

P13 is not another isolated experiment.

Its purpose is to determine whether the combined P10–P12 evidence supports a defensible research contribution.

---

## 2. Evaluation Problem

The central question is:

\[
RQ_{13}:
\]

> Do the K-ARGUS architecture, formal properties, empirical measurements, and comparative evidence support a defensible systems-security research contribution beyond demonstrating a working implementation?

The answer may be:

```text
SUPPORTED
PARTIALLY SUPPORTED
FALSIFIED
MIXED
INCONCLUSIVE
```

P13 must not force a positive result.

---

## 3. Research Dimensions

P13 evaluates five linked dimensions:

```text
D1 Security
D2 Resilience
D3 Performance
D4 Systems/architecture contribution
D5 Reproducibility
```

A sixth dimension is:

```text
D6 Novelty / positioning
```

but novelty is evaluated against the literature and prior art, not inferred from implementation complexity.

---

## 4. P10–P12 Evidence Inputs

### P10

Evidence concerning:

```text
component compromise
authority propagation
direct/indirect influence
authorization boundaries
protected effect
```

### P11

Evidence concerning:

```text
delay
loss
duplication
reordering
partition
crash
restart
resource exhaustion
reconciliation
recovery
```

### P12

Evidence concerning:

```text
latency
throughput
CPU
memory
network
storage
scalability
bottlenecks
optimization trade-offs
```

---

## 5. Integrated Research Model

P13 evaluates the combined pipeline:

\[
SecurityProperty
+
ResilienceProperty
+
PerformanceEvidence
\rightarrow
ResearchClaim
\]

The important constraint is:

\[
ResearchClaim
\subseteq
ObservedEvidence
\]

A claim must never be broader than the evidence supporting it.

---

## 6. Research Contribution Categories

P13 retains the contribution categories established in the project research plan:

### C1 — Systems Artifact

A working, meaningful implementation.

### C2 — Empirical Result

A measured trade-off, limit, or behavior.

### C3 — Architecture Contribution

A novel or useful composition supported by prior-art analysis and evidence.

### C4 — Protocol/Algorithm Contribution

A new protocol or decision mechanism with sufficient evaluation.

### C5 — Formal Result

A formally specified/verified property.

### C6 — Evaluation Methodology

A reproducible experimental or benchmark method that itself contributes useful knowledge.

No contribution category is assumed in advance.

---

## 7. Engineering Success vs Research Success

These must remain separate.

### Engineering success

```text
system works
system is usable
system performs required functions
```

### Research success

```text
question is well-defined
method is controlled
result is measurable
comparison is meaningful
limitation is explicit
claim is defensible
```

A sophisticated implementation can therefore produce a valid engineering outcome but an inconclusive research outcome.

---

## 8. Evaluation Threats

P13 must investigate:

```text
confirmation bias
benchmark selection bias
baseline mismatch
environment bias
insufficient replication
measurement error
oracle dependence
scope inflation
literature omission
post-hoc hypothesis changes
```

---

## 9. Claim Strength Ladder

```text
Observation
    ↓
Measured relationship
    ↓
Configuration-specific conclusion
    ↓
Cross-configuration conclusion
    ↓
Generalized research claim
```

The project should move upward only when evidence supports the broader level.

---

## 10. Evidence Maturity

Use:

```text
E1  design/code evidence
E2  controlled functional evidence
E3  end-to-end evidence
E4  repeated controlled evidence
E5  comparative research evidence
```

P13 evaluates whether a claim has reached the maturity required for its wording.

---

## 11. Reproducibility

Research artifacts should be treated as part of the scientific result rather than as optional screenshots.

Current USENIX Security artifact-evaluation practice emphasizes availability, functionality, and reproducibility, and the 2026 conference policy requires authors to identify and openly share artifacts necessary to evaluate research contributions. citeturn826311search0turn826311search5

For K-ARGUS this means preserving:

```text
source
configuration
scripts
datasets/workloads
models/specifications
raw measurements
analysis code
environment definition
```

where release is legally and ethically possible.

---

## 12. Ethical Evaluation

Security research should also document:

```text
attack scope
lab isolation
target limitations
credential handling
data sensitivity
responsible disclosure
destructive-test controls
```

The evaluation should distinguish a technically interesting experiment from an ethically acceptable one.

---

## 13. P13 Success Condition

P13 succeeds when it can produce a defensible answer to:

```text
What was demonstrated?
What was measured?
Compared with what?
Under what assumptions?
What failed?
What remains uncertain?
What is actually novel?
```

---

## 14. Research Boundary

P13.1 defines the evaluation problem.

It does not declare K-ARGUS novel, secure, performant, or publishable.


---

# MODULE 2: P13.2 Evidence to Claim Model and Research Validity Framework

# P13.2 — Evidence-to-Claim Model and Research Validity Framework

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Formal evaluation model  
**Date:** 2026-10-09

---

## 1. Objective

P13 needs a formal way to determine whether evidence actually supports a claim.

Define:

\[
E\rightarrow C
\]

where:

- \(E\) = evidence set
- \(C\) = research claim

The relation is valid only when the evidence satisfies the claim's scope, method, and uncertainty requirements.

---

## 2. Evidence Object

Define a research evidence object:

\[
E_i=
\langle
source,
condition,
method,
observation,
uncertainty,
scope,
integrity
\rangle
\]

Examples:

```text
P10 trial
P11 recovery trial
P12 benchmark run
formal model check
literature comparison
```

---

## 3. Claim Object

Define:

\[
C_j=
\langle
statement,
scope,
assumptions,
evidence\_refs,
confidence,
limitations
\rangle
\]

A claim without explicit scope is incomplete.

---

## 4. Evidence Sufficiency

Define a conceptual sufficiency function:

\[
Suff(E,C)\in[0,1]
\]

It is not automatically a probability of correctness.

It represents how fully the declared evidence requirements for claim \(C\) are satisfied.

---

## 5. Four Validity Dimensions

### Internal validity

Did the experiment actually test what it claimed to test?

Questions:

```text
correct control
correct variable
correct oracle
correct comparison
```

### External validity

How far can the result reasonably generalize beyond the tested environment?

### Construct validity

Did the metric/measurement actually represent the concept?

Example:

```text
target-side effect
```

is stronger construct evidence for unauthorized execution than:

```text
internal log entry
```

### Statistical conclusion validity

Were the repeated measurements and statistical procedures sufficient for the stated inference?

---

## 6. Claim Scope Function

Let:

\[
Scope(E)
\]

be the conditions under which evidence was generated.

Then:

\[
Scope(C)\subseteq Scope(E)
\]

unless additional evidence justifies expansion.

---

## 7. Claim Expansion Levels

### L0 — Single run

Supports an observation only.

### L1 — Repeated configuration

Supports repeatability within the tested configuration.

### L2 — Multiple configurations

May support a bounded comparative conclusion.

### L3 — Multiple environments

Provides evidence toward external validity.

### L4 — Independent reproduction

Strengthens reproducibility/replicability.

---

## 8. Falsification

P13 must preserve the project rule:

\[
Counterexample
\Rightarrow
ClaimReview
\]

A later optimization or fix does not erase the historical counterexample.

Instead:

```text
original claim
→ counterexample
→ corrected implementation
→ revised claim scope
```

---

## 9. Negative Evidence

Negative evidence includes:

```text
failed trials
unexpected results
inconclusive runs
performance regressions
security violations
replication failures
```

A strong evaluation retains these rather than presenting only successful demonstrations.

---

## 10. Research Validity Matrix

| Validity type | K-ARGUS question |
|---|---|
| Internal | Did the fault/benchmark actually exercise the intended security/performance variable? |
| Construct | Does measured authority/effect/latency represent the intended property? |
| External | Can results extend beyond this Linux/testbed/workload configuration? |
| Statistical | Are replication and uncertainty adequate? |
| Reproducibility | Can another environment rerun the evidence? |

---

## 11. Evidence Independence

Two experiments are not automatically independent because they have different trial IDs.

Shared:

```text
host
kernel
implementation
workload
oracle
random seed
```

may create common sources of variation.

P13 therefore records experimental-unit structure.

---

## 12. Triangulation

A strong research conclusion should where practical combine multiple forms:

```text
formal model
+
implementation observation
+
independent oracle
+
repeated experiments
+
comparative baseline
```

Triangulation does not guarantee correctness, but it can reduce reliance on any single evidence source.

---

## 13. Evidence-to-Claim Gate

A claim is `SUPPORTED` only if:

\[
Traceable
\land
ScopeCompatible
\land
MethodValid
\land
UncertaintyReported
\]

Otherwise use:

```text
PARTIAL
INCONCLUSIVE
FALSIFIED
```

---

## 14. Claim Conflict

If evidence sets disagree:

\[
E_1\models C
\]

but:

\[
E_2\not\models C
\]

do not average the two into a positive result.

Instead classify:

```text
configuration effect
measurement issue
model limitation
implementation defect
true trade-off
unresolved
```

---

## 15. Research Boundary

P13.2 provides the validity model for later evaluation.

It does not determine whether the current K-ARGUS evidence satisfies any research claim.


---

# MODULE 3: P13.3 Integrated P10 P11 P12 Evaluation and Comparative Framework

# P13.3 — Integrated P10/P11/P12 Evaluation and Comparative Framework

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Integrated evaluation design  
**Date:** 2026-10-09

---

## 1. Objective

P13 must evaluate K-ARGUS as one research system rather than as three disconnected studies.

---

## 2. Three-Dimension Evidence Plane

Define:

\[
R=
\langle
Security,
Resilience,
Performance
\rangle
\]

where:

```text
Security = P10
Resilience = P11
Performance = P12
```

A system can perform well in two dimensions and poorly in the third.

Therefore P13 avoids a single undifferentiated score.

---

## 3. P10 Evaluation

Evaluate:

```text
authority non-escalation
assessment non-execution
evidence non-authority
target binding
action binding
scope/lifetime binding
key isolation
protected-effect boundary
```

Primary evidence:

```text
component compromise trials
authority trajectories
effect oracle
counterexamples
```

---

## 4. P11 Evaluation

Evaluate:

```text
failure non-escalation
partition restriction
no fail-open
stale-state protection
restart safety
reconciliation safety
recovery correctness
resource-failure safety
```

Primary evidence:

```text
fault trials
recovery timelines
state reconciliation
target oracle
```

---

## 5. P12 Evaluation

Evaluate:

```text
latency
throughput
CPU
memory
network
storage
scalability
fault-performance trade-offs
optimization effects
```

Primary evidence:

```text
benchmark ladder B0–B4
workload/calibration records
stage timings
resource data
statistical analysis
```

---

## 6. Cross-Dimension Trade-off

The most important integrated question is:

\[
Security
\leftrightarrow
Performance
\]

For example:

```text
additional verification
→ higher security assurance
→ higher latency/CPU
```

P13 must characterize such trade-offs rather than hiding them.

---

## 7. Resilience/Performance Trade-off

Similarly:

\[
Resilience
\leftrightarrow
Performance
\]

Examples:

```text
retries
replication
reconciliation
redundancy
```

may increase:

```text
latency
network cost
CPU
memory
```

while improving recovery or safety.

---

## 8. Comparative Baselines

P13 should compare:

```text
B0 — workload only
local-only security
centralized reference, where implemented
K-ARGUS full path
```

External systems should be included only when comparable measurement conditions can be established.

---

## 9. Evaluation Matrix

| Dimension | Baseline | K-ARGUS evidence | Key metric | Main limitation |
|---|---|---|---|---|
| Security | local/reference | P10 | unauthorized effect | tested compromise scope |
| Resilience | baseline/reference | P11 | authority/effect/recovery | fault model |
| Performance | B0–B4 | P12 | latency/CPU/etc. | testbed/workload |
| Scalability | reference | P12 | cost vs N | node range |
| Reproducibility | artifact baseline | P13 | rerun success | environment dependence |

---

## 10. Maturity Levels

### M0 — Design

Claims come from architecture/formal reasoning.

### M1 — Prototype

Implementation and controlled functional evidence.

### M2 — End-to-end

Complete pipeline measured.

### M3 — Repeated evaluation

Repeated controlled experiments.

### M4 — Comparative research

Meaningful baselines and broader evidence.

### M5 — Independent reproduction

Independent rerun/assessment available.

---

## 11. Research Contribution Test

For each candidate contribution ask:

```text
Is the problem explicit?
Is prior art understood?
Is the mechanism different/useful?
Is the mechanism implemented?
Is there a test?
Is there a baseline?
Is the result measurable?
Is the limitation known?
```

A “yes” to implementation alone is insufficient.

---

## 12. Ablation Principle

P13 should use ablation where possible.

Examples:

```text
remove distributed evidence
remove one validation layer
disable one optimization
reduce redundancy
```

Then measure which research result changes.

Ablation helps distinguish:

```text
essential mechanism
```

from:

```text
decorative complexity
```

---

## 13. Baseline Fairness

A baseline must be comparable in:

```text
workload
hardware
event coverage
security objective
measurement method
replication
```

If not, present it as contextual evidence rather than a direct speed/security comparison.

---

## 14. Trade-off Visualization

Useful integrated visualizations include:

```text
security assurance vs latency
security assurance vs CPU
resilience vs network cost
node count vs decision latency
event rate vs p99
```

Charts must retain uncertainty and configuration labels.

---

## 15. Research Outcome Classes

P13 may conclude:

```text
engineering contribution
empirical contribution
architecture contribution
methodological contribution
mixed contribution
no novel contribution established
```

The last outcome remains scientifically valid.

---

## 16. Research Boundary

P13.3 establishes the integrated comparison framework.

It does not establish that K-ARGUS dominates any baseline.


---

# MODULE 4: P13.4 Systematic Literature Prior Art and Novelty Audit Protocol

# P13.4 — Systematic Literature, Prior-Art and Novelty Audit Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Novelty/research-gap audit protocol  
**Date:** 2026-10-09

---

## 1. Objective

P13 must determine whether the K-ARGUS contribution is actually distinct from existing work.

Novelty cannot be inferred from:

```text
complexity
number of components
use of eBPF
use of Rust
distributed architecture alone
```

---

## 2. Existing Project Rule

The original research plan already states that novelty must be established through:

```text
literature review
prior-art review
implementation comparison
controlled experiments
```

P13 turns that principle into a formal audit.

---

## 3. Evidence Sources

Search at minimum:

```text
peer-reviewed papers
conference proceedings
journals
preprints where relevant
dissertations/theses
open-source systems
technical documentation
patents where relevant
industry systems
security benchmarks
```

---

## 4. Research Question Decomposition

Search separately for:

### Q1 — Runtime security

```text
eBPF runtime security
Linux runtime enforcement
kernel-level security observability
```

### Q2 — Distributed security evidence

```text
collaborative intrusion detection
distributed security telemetry
distributed security evidence
multi-node runtime security
```

### Q3 — Trust/authority separation

```text
evidence authority separation
security evidence authorization
zero trust runtime authorization
```

### Q4 — Compromised security components

```text
malicious security agent
Byzantine collaborative intrusion detection
compromised security node
false evidence distributed IDS
```

### Q5 — Partition/failure

```text
distributed runtime security partition
security control plane failure
partition-aware security enforcement
```

### Q6 — Performance

```text
distributed runtime security overhead
eBPF security performance
distributed security telemetry latency
```

---

## 5. Search Protocol

Every literature search should record:

```text
database/search engine
query
date
filters
result count
screening rule
included studies
excluded studies
reason for exclusion
```

This is compatible with systematic-review reporting principles such as PRISMA 2020, which provides a structured checklist and flow diagram for transparent reporting of search and screening methodology. citeturn826311search3turn826311search11

PRISMA is a reporting guideline, not a requirement that K-ARGUS become a clinical-style systematic review.

---

## 6. Literature Matrix

For every important work record:

```text
paper/system
year
problem
threat model
architecture
assumptions
mechanism
evaluation
baseline
main result
limitation
relevance
K-ARGUS overlap
K-ARGUS difference
experiment inspired
```

---

## 7. Prior-Art Categories

Classify prior systems by:

```text
P1 local runtime detection
P2 local enforcement
P3 distributed telemetry
P4 collaborative IDS
P5 trust-aware distributed security
P6 zero-trust authorization
P7 fault/partition-aware control
P8 performance benchmarking
P9 formal verification
P10 artifact/reproducibility methodology
```

A system may belong to multiple categories.

---

## 8. Novelty Unit

The unit of novelty analysis is not:

```text
component
```

but:

```text
problem
+
mechanism
+
security property
+
evaluation
```

For example:

```text
"uses eBPF"
```

is weak novelty.

Whereas:

```text
specific authority-propagation property
+
distributed evidence model
+
formal invariant
+
controlled compromise experiments
```

may constitute a stronger candidate contribution, subject to prior-art verification.

---

## 9. Overlap Matrix

For each major prior work define:

\[
Overlap(P,K)\in[0,1]
\]

as an analysis aid, not a statistical probability.

Dimensions:

```text
problem overlap
mechanism overlap
threat-model overlap
architecture overlap
evaluation overlap
```

---

## 10. Novelty Classification

Use:

```text
NOVEL
PARTIALLY_DISTINCT
COMPOSED_FROM_PRIOR_ART
INCREMENTAL
UNRESOLVED
NOT_NOVEL
```

A negative novelty outcome must be preserved.

---

## 11. Contribution Language

Before completion of the audit, use:

```text
we investigate
we propose
we evaluate
we measure
```

Only after sufficient review may stronger wording be considered.

---

## 12. Claims Against Prior Work

Never claim:

```text
first
novel
unique
state-of-the-art
better
```

without defining:

```text
comparison population
search boundary
date
evaluation criterion
```

---

## 13. Open-Source Comparison

For systems such as runtime-security tools, compare:

```text
capability
architecture
deployment
security semantics
distributed behavior
fault model
performance
research question
```

Do not treat feature checklists alone as research comparison.

---

## 14. Artifact/Research-Maturity Audit

P13 should also compare whether prior systems provide:

```text
source
benchmark scripts
datasets/workloads
raw measurements
configuration
reproduction instructions
```

Current USENIX artifact evaluation explicitly considers artifact availability, functionality, and reproducibility, reinforcing the importance of artifact-level comparison in research evaluation. citeturn826311search0turn826311search12

---

## 15. Novelty Decision Gate

A candidate contribution survives the P13 novelty audit only when:

\[
PriorArtGap
\land
MechanismDistinct
\land
PropertyDistinct
\land
EvidenceSupported
\]

If one term is unresolved, the novelty claim remains provisional.

---

## 16. Research Boundary

P13.4 defines the audit protocol.

It does not currently declare K-ARGUS novel.

The literature/prior-art corpus must be actually searched and screened before the final novelty conclusion.


---

# MODULE 5: P13.5 Research Contribution Taxonomy and Decision Matrix

# P13.5 — Research Contribution Taxonomy and Decision Matrix

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Contribution-evaluation framework  
**Date:** 2026-10-09

---

## 1. Purpose

The original K-MeshShield research plan defines six possible contribution categories:

```text
C1 Systems artifact
C2 Empirical result
C3 Architecture contribution
C4 Algorithm/protocol contribution
C5 Formal result
C6 Evaluation methodology
```

P13.5 converts these categories into a decision framework for K-ARGUS.

The categories are possibilities, not pre-selected conclusions.

---

## 2. C1 — Systems Artifact

### Meaning

A functioning research artifact that implements the declared architecture and can demonstrate its intended security behavior.

### Minimum evidence

```text
implementation
configuration
functional validation
repeatable deployment
documented scope
```

### Stronger evidence

```text
end-to-end execution
reproducibility package
independent rerun
```

### Claim form

> We implemented and evaluated a K-ARGUS prototype that provides [bounded capability] under [declared environment].

---

## 3. C2 — Empirical Result

### Meaning

A measured behavior or trade-off that is not merely an implementation fact.

Examples:

```text
authority propagation under compromise
latency under partition
network cost of distributed evidence
scaling relationship
security/performance trade-off
```

### Minimum evidence

\[
DefinedQuestion
\land
ControlledExperiment
\land
Measurement
\land
Comparison
\]

### Claim form

> Under condition X, metric Y changed by the measured amount relative to baseline Z.

---

## 4. C3 — Architecture Contribution

### Meaning

A particular architectural composition or mechanism provides a defensible property or trade-off that is insufficiently characterized by existing work.

The current candidate is:

```text
evidence
→ assessment
→ proposal
→ authorization
→ target-side validation
→ effect
```

combined with explicit authority boundaries.

This remains a candidate until prior-art and experiments establish distinctiveness and value.

---

## 5. C4 — Algorithm/Protocol Contribution

Potential candidates could include:

```text
independence-aware evidence aggregation
authority-aware action selection
adaptive security policy
distributed evidence reconciliation
```

A candidate does not become a contribution merely because it has an equation.

It requires:

```text
problem
method
correctness argument
implementation
comparison
evaluation
```

---

## 6. C5 — Formal Result

Examples:

```text
authority non-escalation theorem
partition freeze invariant
no-retroactive-authorization property
bounded effect theorem
```

The exact status must be classified carefully:

```text
informal argument
formal specification
model-checked property
mathematical proof
```

These are not interchangeable.

---

## 7. C6 — Evaluation Methodology

Potential contribution:

```text
compromise-to-effect measurement
fault-to-authority measurement
security-preserving performance benchmark
cross-layer evidence/claim lineage
```

The methodology must provide value beyond an ordinary project test plan.

---

## 8. Contribution Decision Matrix

| Category | Distinct problem | Implemented | Controlled evidence | Comparative evidence | Prior-art gap | Possible P13 status |
|---|---:|---:|---:|---:|---:|---|
| C1 Artifact | ✓ | ✓ | ✓ | optional | not required | candidate |
| C2 Empirical | ✓ | ✓ | ✓ | ✓ | useful | candidate |
| C3 Architecture | ✓ | ✓ | ✓ | ✓ | required | candidate |
| C4 Protocol | ✓ | ✓ | ✓ | ✓ | required | candidate |
| C5 Formal | ✓ | optional | formal method | comparison useful | required | candidate |
| C6 Methodology | ✓ | ✓ | ✓ | ✓ | required | candidate |

---

## 9. Contribution Strength

A practical classification:

```text
D0  implementation only
D1  implementation + reproducible evaluation
D2  measurable empirical finding
D3  distinct architecture/mechanism with evidence
D4  strong research contribution with comparative evidence
```

This is an evaluation aid, not a universal publication ranking.

---

## 10. Necessary vs Sufficient Evidence

For each contribution:

```text
necessary evidence
```

must be recorded separately from:

```text
sufficient evidence
```

Example:

C3 may require a prior-art gap, but a prior-art gap alone does not prove that the proposed architecture is useful.

---

## 11. Contribution Failure

A candidate contribution may be rejected because:

```text
prior art already contains it
implementation is incomplete
effect is not measurable
baseline is unfair
result is not reproducible
security property fails
claimed scope exceeds evidence
```

---

## 12. Multi-Contribution Results

One project may legitimately yield:

```text
C1 + C2
```

without yielding C3.

Likewise:

```text
C3 + C2
```

may exist without a new algorithm.

Do not force the project into a single contribution label.

---

## 13. Final Contribution Statement Template

```yaml
candidate_id:
category:
problem:
mechanism:
prior_art_gap:
implementation_status:
evidence:
comparison:
formal_status:
limitations:
claim_scope:
decision:
```

---

## 14. Decision Rule

A contribution is `ESTABLISHED` only when:

\[
ProblemDefined
\land
DistinctivenessSupported
\land
EvidenceAdequate
\land
ScopeBounded
\]

Otherwise:

```text
CANDIDATE
PARTIAL
UNRESOLVED
REJECTED
```

---

## 15. Research Boundary

P13.5 classifies possible contributions.

It does not declare any contribution established before the underlying evidence exists.


---

# MODULE 6: P13.6 Comparative Prior Art Matrix and Fair Comparison Protocol

# P13.6 — Comparative Prior-Art Matrix and Fair Comparison Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Comparative-analysis specification  
**Date:** 2026-10-09

---

## 1. Objective

P13.4 defined how prior art is discovered.

P13.6 defines how discovered systems are compared without turning a feature checklist into an unsupported superiority claim.

---

## 2. Comparison Unit

Each comparison entry is:

\[
P=
\langle
Problem,
ThreatModel,
Mechanism,
Property,
Evaluation,
Artifacts,
Limitations
\rangle
\]

This prevents comparisons based only on product names or feature counts.

---

## 3. Prior-Art Matrix

Required fields:

```text
system/paper
year
problem
deployment
threat model
evidence source
authority model
runtime observation
distributed coordination
fault model
adversarial model
enforcement
formal guarantees
performance evaluation
artifact availability
reproducibility
known limitation
K-ARGUS overlap
K-ARGUS difference
```

---

## 4. Capability Comparison

Useful capability dimensions:

```text
runtime observation
evidence authentication
evidence propagation
independent-source handling
authority separation
target-side validation
partition behavior
recovery
performance measurement
adversarial security-plane testing
```

Presence/absence must be distinguished from:

```text
quality
security strength
research novelty
```

---

## 5. Threat-Model Fairness

A comparison is weak when systems are evaluated under materially different assumptions.

Record:

```text
attacker capability
trusted components
network model
host compromise assumptions
cryptographic assumptions
availability assumptions
```

Example:

A system assuming fully trusted security agents should not be presented as directly equivalent to K-ARGUS under a partially Byzantine security-plane model.

---

## 6. Functional Comparison

Compare the same function where possible.

Good:

```text
evidence verification latency
```

Weak:

```text
number of security features
```

Good:

```text
partitioned local containment behavior
```

Weak:

```text
more resilient
```

unless a metric/criterion defines “more resilient.”

---

## 7. Performance Comparison

Only compare measured performance when:

```text
workload comparable
hardware comparable
measurement definition comparable
implementation scope comparable
replication comparable
```

Otherwise classify:

```text
CONTEXTUAL_COMPARISON
```

rather than:

```text
DIRECT_COMPARISON
```

---

## 8. Baseline Taxonomy

Use four categories:

### B-A — Internal baseline

A simpler K-ARGUS configuration.

### B-B — Architectural baseline

A meaningful simplified architecture.

### B-C — External implementation

Another real system.

### B-D — Literature result

A published value.

Literature values should not be casually plotted beside K-ARGUS measurements when experimental conditions differ.

---

## 9. Fairness Record

```yaml
comparison:
  comparison_id:
  system_a:
  system_b:
  objective:
  function_compared:
  workload:
  hardware:
  threat_model:
  measurement:
  repetitions:
  uncertainty:
  directness:
  limitations:
```

---

## 10. Qualitative Comparison

When quantitative equivalence is impossible, use:

```text
SUPPORTED
PARTIALLY_SUPPORTED
NOT_COMPARABLE
UNKNOWN
```

Avoid converting missing information into a negative capability claim.

---

## 11. Literature Result Handling

If a paper reports:

```text
p99 latency = X
```

but does not expose:

```text
workload
hardware
measurement method
sample count
```

the value can be cited as a reported literature result but should not automatically become a fair benchmark baseline.

---

## 12. Open-Source System Comparison

For implementation systems, record:

```text
version/commit
configuration
deployment mode
feature enabled
benchmark method
```

Source availability does not imply that the implementation was measured under the same conditions.

---

## 13. Comparative Claim Strength

### Level 1

> System A implements function X; K-ARGUS also implements X.

### Level 2

> Under the tested condition, K-ARGUS produced lower/higher metric M than configuration A.

### Level 3

> Across the declared comparison matrix, K-ARGUS exhibited the observed trade-off relative to A.

### Level 4

> Evidence supports a broader comparative conclusion under the stated assumptions.

Level 4 requires substantially stronger evidence than Level 1.

---

## 14. No “Best” Without a Utility Model

A system cannot be declared universally “best” when objectives conflict.

Represent evaluation as:

\[
V=
f(Security,Resilience,Performance,OperationalCost)
\]

The weights or constraints must be explicit if a single utility score is used.

Otherwise report a vector of outcomes.

---

## 15. Comparison Gaps

A gap may arise because:

```text
prior work does not address the threat model
prior work does not expose the authority boundary
prior work does not measure the property
prior work has a different deployment assumption
prior work lacks reproducible artifacts
```

A gap is strongest when it connects directly to the research question.

---

## 16. Final Comparison Record

Every important prior-art comparison should end with:

```text
WHAT IS SHARED
WHAT IS DIFFERENT
WHAT IS MEASURED
WHAT IS NOT MEASURED
WHY COMPARISON IS FAIR/UNFAIR
WHAT K-ARGUS CLAIM IS ACTUALLY SUPPORTED
```

---

## 17. Research Boundary

P13.6 creates a defensible comparison process.

It does not establish that K-ARGUS outperforms or is more novel than any particular external system.


---

# MODULE 7: P13.7 Hypothesis Evaluation and Statistical Decision Protocol

# P13.7 — Hypothesis Evaluation and Statistical Decision Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Research decision framework  
**Date:** 2026-10-09

---

## 1. Objective

The original research plan requires each hypothesis to have:

```text
independent variables
controlled environment
measurements
repeated trials
statistical summary
interpretation
SUPPORTED / NOT SUPPORTED / MIXED / INCONCLUSIVE
```

P13.7 operationalizes that process.

---

## 2. Hypothesis Object

```yaml
hypothesis:
  id:
  statement:
  independent_variables:
  dependent_variables:
  controls:
  baseline:
  expected_direction:
  decision_rule:
  limitations:
```

The decision rule must be defined before confirmatory analysis.

---

## 3. P10 Hypothesis Family

Examples:

```text
H10:
single-component compromise does not create unauthorized protected effect
```

Potential dependent variables:

```text
unauthorized effect count
authority escalation
effect boundary violation
```

---

## 4. P11 Hypothesis Family

Examples:

```text
H11:
failure uncertainty does not increase high-impact authority
```

Potential variables:

```text
authority level
partition state
fault duration
recovery time
```

---

## 5. P12 Hypothesis Family

Examples:

```text
H12:
security pipeline cost can be measured and decomposed into identifiable
stage and system-level overheads.
```

Potential variables:

```text
event rate
node count
message size
network delay
workload intensity
```

---

## 6. Measurement Unit

The experiment must identify the true experimental unit.

Examples:

```text
event
request
batch
decision
node
trial
configuration
```

Do not treat millions of correlated events from one run as millions of independent experimental replicates.

---

## 7. Replication Layers

Record separately:

```text
within-run observations
between-run replication
between-environment replication
independent reproduction
```

These provide different forms of evidence.

---

## 8. Descriptive Summary

For continuous measurements, consider:

```text
n
mean
median
standard deviation
IQR
p95
p99
maximum
```

For skewed security/performance metrics, median and tail percentiles may be more informative than the mean.

---

## 9. Paired Comparisons

When baseline and treatment can be matched:

\[
D_i=M_{treatment,i}-M_{baseline,i}
\]

Analyze the paired differences rather than discarding the pairing structure.

---

## 10. Effect Size

Do not rely solely on statistical significance.

Report:

```text
absolute difference
relative difference
ratio
effect size
uncertainty
```

where meaningful for the metric.

---

## 11. Confidence Intervals

An interval should be reported with:

```text
method
confidence level
assumptions
unit
```

A confidence interval must not be interpreted as the probability that a fixed parameter lies inside it.

---

## 12. Non-Normal Data

Performance distributions are often skewed.

Do not automatically apply methods requiring normality.

Possible approaches include:

```text
bootstrap
rank-based methods
transformed analysis
distribution-free summaries
```

The method should be selected based on the experiment design and data characteristics.

---

## 13. Tail-Latency Analysis

For P12:

\[
p99
\]

can differ sharply from:

\[
median
\]

Therefore a change that improves average latency but materially worsens tail latency must be recorded as a trade-off or regression for latency-sensitive objectives.

---

## 14. Multiple Comparisons

P13 experiments can generate many comparisons:

```text
workloads
node counts
event rates
fault types
metrics
optimizations
```

The analysis record must state how multiplicity is handled when formal inferential testing is performed.

---

## 15. Decision Rule

Each hypothesis is assigned exactly one primary result:

```text
SUPPORTED
NOT_SUPPORTED
MIXED
INCONCLUSIVE
```

Definitions:

### SUPPORTED

Evidence matches the preregistered/declared expectation within scope.

### NOT_SUPPORTED

Evidence does not satisfy the declared support condition.

### MIXED

Different valid conditions produce different outcomes.

### INCONCLUSIVE

Data quality, power, comparison, or methodology is insufficient for a defensible decision.

---

## 16. No Post-Hoc Goalposts

Do not change:

```text
threshold
primary metric
baseline
exclusion rule
hypothesis wording
```

after seeing results merely to convert failure into success.

A necessary post-hoc change must be documented as a methodological revision.

---

## 17. Exploratory vs Confirmatory

Results generated while searching for patterns are:

```text
EXPLORATORY
```

Results testing a predeclared question are:

```text
CONFIRMATORY
```

An exploratory discovery can become a future confirmatory hypothesis after independent rerunning.

---

## 18. Security Outcome Statistics

For rare security events, report:

```text
attempt count
success count
failure count
rate
confidence/uncertainty method
scenario distribution
```

A single zero observed event rate does not establish an absolute zero probability.

---

## 19. Stopping Rule

The experiment should define:

```text
minimum valid runs
maximum planned runs
early-stop safety conditions
invalid-run handling
```

Safety termination always overrides statistical stopping.

---

## 20. Hypothesis Result Record

```yaml
result:
  hypothesis_id:
  status:
  primary_metric:
  baseline:
  sample_structure:
  effect:
  uncertainty:
  decision_rule:
  deviations:
  limitations:
  evidence_refs:
```

---

## 21. Research Boundary

P13.7 defines how hypotheses are evaluated.

It does not produce statistical results until actual P10/P11/P12 data exist.


---

# MODULE 8: P13.8 Cross Experiment Evidence Synthesis and Research Claim Construction

# P13.8 — Cross-Experiment Evidence Synthesis and Research Claim Construction

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Integrated evidence-synthesis framework  
**Date:** 2026-10-09

---

## 1. Objective

P10, P11, and P12 produce different evidence types.

P13.8 defines how they are synthesized without collapsing unlike measurements into a misleading single score.

---

## 2. Evidence Families

```text
E10 = compromise/authority evidence
E11 = failure/partition/recovery evidence
E12 = performance/scalability evidence
EL  = literature/prior-art evidence
EF  = formal/model evidence
```

The complete research evidence set is:

\[
E^*=
E_{10}\cup E_{11}\cup E_{12}\cup E_L\cup E_F
\]

---

## 3. Claim Graph

Represent the research argument as:

```text
Problem
  ↓
Prior-art gap
  ↓
Design proposition
  ↓
Formal property
  ↓
Implementation
  ↓
P10 evidence
  ↓
P11 evidence
  ↓
P12 evidence
  ↓
Comparative evidence
  ↓
Research claim
```

A missing edge indicates an unsupported part of the argument.

---

## 4. Evidence-to-Claim Traceability

Every major conclusion should reference:

```text
claim_id
RQ
hypothesis
experiment IDs
formal artifact
prior-art entries
raw-data artifacts
analysis artifact
limitations
```

---

## 5. Cross-Evidence Consistency

P13 should check for contradictions such as:

```text
formal model says property holds
but experiment violates it

P11 says fail-closed
but P12 fault benchmark shows authority escalation

P10 says authority boundary holds
but target-side effect evidence contradicts it
```

Such contradictions are first-class findings.

They are not averaged away.

---

## 6. Claim Strength Levels

### L1 — Architecture claim

Supported mainly by design specification.

### L2 — Formal claim

Supported by model/analysis.

### L3 — Experimental claim

Supported by controlled measurements.

### L4 — Comparative claim

Supported by fair baseline comparison.

### L5 — Research contribution claim

Requires:

```text
prior-art gap
+
distinct mechanism/property
+
adequate evidence
+
bounded generalization
```

---

## 7. Synthesis Types

### Type S1 — Convergent evidence

Different methods support the same conclusion.

Example:

```text
formal invariant
+
P10 compromise test
```

both support non-escalation under the tested model.

### Type S2 — Complementary evidence

Different experiments establish different parts of one claim.

### Type S3 — Conflicting evidence

Valid evidence disagrees.

This requires investigation.

### Type S4 — Insufficient evidence

The desired claim exceeds the available evidence.

---

## 8. No Single Research Score

Avoid:

\[
ResearchScore=
w_1Security+
w_2Performance+
w_3Resilience
\]

unless the weights have a clearly justified decision-theoretic purpose.

Security correctness and CPU overhead are not inherently commensurable.

Prefer an evidence vector:

\[
V=
\langle
Security,
Resilience,
Performance,
Reproducibility,
Novelty
\rangle
\]

with each component accompanied by its evidence scope.

---

## 9. Research Narrative Construction

A strong final narrative should follow:

```text
1. Problem
2. Existing limitation
3. K-ARGUS proposition
4. Security model
5. Architecture
6. Formal properties
7. P10 evidence
8. P11 evidence
9. P12 evidence
10. Comparative result
11. Limitations
12. Contribution
```

---

## 10. Observation vs Interpretation

Every result should preserve the distinction.

Example:

```text
Observation:
p99 decision latency increased under 50 ms injected delay.

Interpretation:
the distributed decision path is sensitive to network delay
for this configuration.
```

Do not rewrite the interpretation as an observed fact.

---

## 11. Generalization Ladder

### G0

One trial.

### G1

Repeated runs in one configuration.

### G2

Multiple configurations.

### G3

Multiple environments.

### G4

Independent reproduction.

A claim cannot jump directly from G0 to broad generalization.

---

## 12. Counterexample Integration

A counterexample should enter the synthesis graph:

```text
Claim
 ↓
Counterexample
 ↓
Scope reduction / architecture correction
 ↓
Retest
 ↓
Revised claim
```

This is part of the research contribution process.

---

## 13. Research Claim Template

```yaml
claim:
  id:
  statement:
  research_question:
  hypothesis:
  prior_art_gap:
  mechanism:
  evidence:
    formal:
    P10:
    P11:
    P12:
    comparative:
  scope:
  uncertainty:
  counterexamples:
  limitations:
  final_status:
```

---

## 14. Final Statuses

Use:

```text
ESTABLISHED
PARTIALLY_ESTABLISHED
MIXED
INCONCLUSIVE
FALSIFIED
NOT_NOVEL
```

`FALSIFIED` and `NOT_NOVEL` must not be treated as equivalent.

A claim can be empirically supported while contributing no novelty.

---

## 15. Contribution Construction Example

Candidate:

> K-ARGUS constrains protected effects from compromise of an individual security-plane component through explicit authority boundaries.

To establish this, the evidence chain would require:

```text
prior-art analysis
→ explicit authority model
→ P10 compromise experiment
→ protected-effect oracle
→ repeated trials
→ counterexample analysis
→ bounded conclusion
```

P11 and P12 may then establish important deployment trade-offs, but they do not automatically prove the P10 claim.

---

## 16. Final Research Acceptance Logic

A candidate research claim reaches `ESTABLISHED` only if:

\[
PriorArtGap
\land
MechanismOrPropertyDefined
\land
EvidenceTraceable
\land
ValidityAdequate
\land
ComparisonFair
\land
CounterexamplesAddressed
\land
ScopeBounded
\]

---

## 17. Research Boundary

P13.8 defines evidence synthesis.

It does not declare the final K-ARGUS contribution before the actual P10/P11/P12 empirical evidence and completed prior-art audit exist.


---

# MODULE 9: P13.9 Literature Evidence Matrix and Search Record Schema

# P13.9 — Literature Evidence Matrix and Search Record Schema

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Literature-evidence infrastructure  
**Date:** 2026-10-09

---

## 1. Purpose

P13.4 defined the literature/prior-art search protocol.

P13.9 defines the actual record structure that will preserve the search evidence without prematurely deciding the novelty outcome.

The original research plan requires the exact search corpus and date to be recorded, together with:

```text
paper/system
problem
assumption
method
result
limitation
relevance
experiment inspired
```

---

## 2. Search Record

Every search action should create a machine-readable record:

```yaml
search_id:
date:
database:
search_engine:
query:
filters:
time_range:
result_count:
screening_rule:
reviewer:
notes:
```

---

## 3. Source Record

Each included source should receive:

```yaml
source_id:
citation:
title:
year:
venue:
source_type:
url_or_identifier:
version:
access_date:
```

`url_or_identifier` may be a DOI, repository identifier, project URL, or equivalent stable reference.

---

## 4. Technical Evidence Fields

```yaml
technical:
  problem:
  assumptions:
  threat_model:
  architecture:
  mechanism:
  security_property:
  authority_model:
  fault_model:
  deployment:
  evaluation_method:
  baselines:
  metrics:
```

---

## 5. Result Fields

Record what the source actually establishes:

```yaml
result:
  main_result:
  quantitative_result:
  qualitative_result:
  uncertainty:
  limitations:
  unresolved_questions:
```

Do not infer a result that the source does not report.

---

## 6. K-ARGUS Relevance

```yaml
k_argus:
  related_RQ:
  related_P10:
  related_P11:
  related_P12:
  design_influence:
  experiment_influence:
  overlap:
  difference:
  candidate_gap:
```

---

## 7. Screening Status

Use:

```text
IDENTIFIED
SCREENED
INCLUDED
EXCLUDED
DUPLICATE
UNCERTAIN
```

For exclusions, retain a reason:

```text
outside scope
duplicate
insufficient technical content
not comparable
not primary research
access limitation
other
```

---

## 8. Evidence Strength

Use descriptive labels rather than pretending that a literature paper has a universal numerical “quality score”:

```text
LOW
MODERATE
HIGH
UNCERTAIN
```

The justification must be explicit.

---

## 9. Overlap Record

For a source \(S\), record separate dimensions:

\[
O(S,K)=
\langle
O_P,
O_M,
O_T,
O_A,
O_E
\rangle
\]

where:

```text
O_P = problem overlap
O_M = mechanism overlap
O_T = threat-model overlap
O_A = architecture/property overlap
O_E = evaluation overlap
```

These are analytical descriptors, not probabilities.

---

## 10. Gap Candidate

A candidate gap should have:

```yaml
gap:
  statement:
  supporting_sources:
  conflicting_sources:
  assumptions:
  confidence:
  unresolved_questions:
```

A gap becomes a research claim only after the contradictions and relevant sources are reviewed.

---

## 11. Literature-to-Experiment Link

Each experiment inspired by prior work should reference:

```yaml
experiment_link:
  source_id:
  observed_limitation:
  K-ARGUS_change:
  experiment_id:
  expected_question:
```

This implements the project’s:

```text
Existing paper/system
→ Claim/limitation
→ K-ARGUS design choice
→ Experiment
→ Result
→ Comparison
```

chain.

---

## 12. Negative Literature Evidence

Preserve sources that challenge the candidate contribution.

Examples:

```text
another system already uses a similar authority separation
published work already tests equivalent fault behavior
a claimed performance advantage is known to have a trade-off
```

These records are essential for honest novelty analysis.

---

## 13. Search Freeze

When the literature corpus for a final evaluation is frozen, record:

```text
search date
databases
queries
filters
screening decisions
included corpus
excluded corpus
```

Later additions should be represented as a new corpus version.

---

## 14. Corpus Versioning

```text
LIT-V1
LIT-V2
LIT-V3
```

A research paper should identify which corpus version supports its final prior-art statement.

---

## 15. Quality-Control Checks

Before accepting a literature record:

```text
citation complete
source accessible
source identity verified
technical content extracted
claim attributed correctly
limitations recorded
K-ARGUS relevance separated from source fact
```

---

## 16. Research Boundary

P13.9 defines the literature evidence infrastructure.

It does not populate the final novelty corpus in advance or declare a research gap without completing the search and screening process.


---

# MODULE 10: P13.10 RQ Hypothesis Experiment Traceability Matrix

# P13.10 — Research Question, Hypothesis and Experiment Traceability Matrix

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Cross-roadmap traceability structure  
**Date:** 2026-10-09

---

## 1. Purpose

P13 requires every research conclusion to be traceable backward to:

```text
research question
→ hypothesis
→ variable
→ experiment
→ measurement
→ analysis
→ evidence
→ claim
```

P13.10 defines that traceability chain.

---

## 2. Primary P13 Question

\[
RQ_{13}:
\]

> Do the combined K-ARGUS design, formal properties, empirical measurements, comparisons, and reproducibility evidence support a defensible research contribution beyond a working implementation?

---

## 3. Upstream Research Questions

The canonical research plan defines:

```text
RQ-01 Security continuity
RQ-02 Distributed evidence
RQ-03 Trust and authority separation
RQ-04 Partition resilience
RQ-05 Performance
RQ-06 Scalability
RQ-07 Malicious security nodes
RQ-08 Agreement-strength / response-latency trade-off
```

P10–P12 refine these into testable sub-questions.

---

## 4. Traceability Tuple

For every evaluable question:

\[
T=
\langle
RQ,H,IV,DV,C,E,A,C_l
\rangle
\]

where:

```text
RQ  = research question
H   = hypothesis
IV  = independent variables
DV  = dependent variables
C   = controls
E   = experiments
A   = analysis
Cl  = final claim
```

---

## 5. Core Matrix

| Research area | Upstream RQ | K-ARGUS problem | Main hypothesis family | Evidence source |
|---|---|---|---|---|
| Security continuity | RQ-01 | local protection under loss of coordination | H11 / local-containment hypotheses | P11 |
| Distributed evidence | RQ-02 | compact authenticated evidence | evidence-overhead hypothesis | P12 + evidence tests |
| Authority separation | RQ-03 | evidence must not become authority | H10 | P10 |
| Partition resilience | RQ-04 | degraded connectivity | H11 | P11 |
| Performance | RQ-05 | pipeline cost | H12 | P12 |
| Scalability | RQ-06 | growth with workload/node count | scalability hypotheses | P12 |
| Malicious security nodes | RQ-07 | compromised security plane | H10 | P10 |
| Agreement trade-off | RQ-08 | stronger agreement vs latency | agreement hypothesis | future/implemented scope |

---

## 6. Experiment Trace Record

```yaml
trace:
  trace_id:
  rq:
  hypothesis:
  independent_variables:
  dependent_variables:
  controls:
  baseline:
  experiment_ids:
  run_ids:
  oracle:
  analysis_script:
  result_record:
  claim_ids:
```

---

## 7. P10 Traceability

Example:

```text
RQ-07
  ↓
H10
  ↓
compromised component
  ↓
authority/effect variables
  ↓
P10 trial
  ↓
protected-effect oracle
  ↓
UER/UAR/ΔReach
  ↓
claim
```

The final claim must still be restricted to the declared compromise model.

---

## 8. P11 Traceability

Example:

```text
RQ-04
  ↓
H11
  ↓
partition/fault variables
  ↓
P11 fault campaign
  ↓
authority/effect/recovery metrics
  ↓
safe-degradation result
  ↓
claim
```

---

## 9. P12 Traceability

Example:

```text
RQ-05/RQ-06
  ↓
H12
  ↓
event rate/node count/network conditions
  ↓
benchmark configuration
  ↓
stage timing/resource metrics
  ↓
statistical analysis
  ↓
performance/scaling claim
```

---

## 10. Traceability Statuses

For each link use:

```text
DEFINED
IMPLEMENTED
EXECUTED
ANALYZED
SUPPORTED
NOT_SUPPORTED
INCONCLUSIVE
BLOCKED
```

A `DEFINED` link must never be presented as an empirical result.

---

## 11. Missing-Evidence Detection

A claim is incomplete if any required link is missing.

Examples:

```text
RQ → hypothesis missing
hypothesis → experiment missing
experiment → raw data missing
raw data → analysis missing
analysis → claim missing
claim → prior art missing
```

---

## 12. Bidirectional Traceability

Traceability should work in both directions.

### Forward

```text
RQ → claim
```

### Backward

```text
claim → experiment → raw artifact → configuration → RQ
```

The second direction is essential during research audit.

---

## 13. Change Impact

If an architecture or protocol change affects an experiment:

```text
change
→ affected hypothesis
→ affected experiment
→ affected result
→ affected claim
```

No result should silently survive a configuration change that invalidates its conditions.

---

## 14. Traceability Completeness Metric

A project-management metric may be defined:

\[
TC=
\frac{SatisfiedRequiredLinks}
{TotalRequiredLinks}
\]

This is a documentation completeness metric, not evidence quality.

---

## 15. Acceptance Rule

A final research claim should have:

```text
RQ
hypothesis
variables
experiment
raw evidence
analysis
scope
limitations
```

and, for novelty-related claims:

```text
prior-art linkage
```

---

## 16. Research Boundary

P13.10 establishes traceability.

It does not imply that a fully traced claim is automatically correct; traceability ensures that the evidence chain can be audited.


---

# MODULE 11: P13.11 Contribution to Experiment Mapping and Coverage Model

# P13.11 — Contribution-to-Experiment Mapping and Coverage Model

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Coverage-analysis specification  
**Date:** 2026-10-09

---

## 1. Purpose

Research contribution candidates must be connected to actual experiments and formal evidence.

P13.11 defines coverage from:

```text
candidate contribution
→ supporting mechanisms
→ required experiments
→ evidence
→ limitations
```

---

## 2. Contribution Support Set

For candidate contribution \(C_j\), define:

\[
Supp(C_j)=
\{e_1,e_2,\ldots,e_n\}
\]

where each \(e_i\) is an evidence artifact relevant to the contribution.

---

## 3. Contribution Coverage

Define:

\[
CC(C_j)=
\frac{
RequiredEvidenceSatisfied(C_j)
}{
RequiredEvidence(C_j)
}
\]

This is a coverage ratio, not a confidence probability.

---

## 4. Example — Authority-Propagation Candidate

Candidate:

> Explicit authority boundaries bound the protected effects reachable after single security-plane component compromise.

Possible required evidence:

```text
authority model
component capability inventory
compromise harness
authority-attempt oracle
protected-effect oracle
P10 repeated trials
counterexample analysis
prior-art comparison
```

Missing any critical element may prevent the contribution from reaching the highest claim class.

---

## 5. Evidence Classes

```text
F = formal evidence
I = implementation evidence
X = experimental evidence
B = baseline/comparative evidence
L = literature evidence
R = reproducibility evidence
```

A candidate may require a particular combination.

---

## 6. Example Coverage Profiles

### C1 Artifact

```text
I + X + R
```

### C2 Empirical

```text
X + B + R
```

### C3 Architecture

```text
L + F/I + X + B + R
```

### C4 Protocol

```text
L + F + I + X + B + R
```

### C5 Formal

```text
F
```

plus implementation/model correspondence where the claim is presented as an implemented-system property.

### C6 Evaluation methodology

```text
I/X + B + R
```

---

## 7. Critical vs Supporting Evidence

Classify every evidence item:

```text
CRITICAL
SUPPORTING
CONTEXTUAL
```

Failure of critical evidence blocks the associated claim.

---

## 8. Redundancy of Support

A strong contribution may have multiple independent support paths:

```text
formal invariant
       │
       ├──→ implementation check
       │
       └──→ adversarial experiment
```

This is stronger than relying on one internal log.

---

## 9. Evidence Dependence

Two supporting artifacts may share the same failure mode.

Example:

```text
test oracle
and
analysis script
```

may both depend on the same incorrectly implemented ground truth.

Record common dependencies.

---

## 10. Blind Spots

A coverage map should identify:

```text
untested components
untested fault classes
untested workloads
untested architectures
unvalidated metrics
uncompared baselines
unsearched literature domains
```

---

## 11. Coverage Heatmap Structure

```text
                 P10  P11  P12  Formal  Literature  Repro
C1 Artifact       X    X    X      -        -         X
C2 Empirical      X    X    X      -        -         X
C3 Architecture   X    X    X      X        X         X
C4 Protocol       X    X    X      X        X         X
C5 Formal         -    X    -      X        X         X
C6 Methodology    X    X    X      -        X         X
```

The actual filled matrix must be updated from executed evidence.

---

## 12. Coverage vs Validity

High coverage does not imply high validity.

For example:

```text
100 test cases
```

can still produce weak evidence if the oracle is wrong.

Therefore:

\[
Coverage \neq Validity
\]

---

## 13. Coverage vs Generalization

Likewise:

\[
Coverage \neq Generalization
\]

Testing ten attack variants on one VM does not establish coverage of all runtime environments.

---

## 14. Minimum Contribution Gate

Before calling a candidate contribution `ESTABLISHED`:

```text
critical evidence complete
AND
supporting evidence adequate
AND
major blind spots documented
AND
comparison performed where required
AND
claim scope bounded
```

---

## 15. Coverage Record

```yaml
contribution_coverage:
  contribution_id:
  required_evidence:
  satisfied_evidence:
  critical_gaps:
  blind_spots:
  dependency_notes:
  coverage_ratio:
  decision:
```

---

## 16. Research Boundary

P13.11 measures evidence coverage.

It does not replace validity analysis, statistical analysis, or prior-art review.


---

# MODULE 12: P13.12 Final Claim Ledger and Research Evidence Register

# P13.12 — Final Claim Ledger and Research Evidence Register

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Claim-audit infrastructure  
**Date:** 2026-10-09

---

## 1. Purpose

The project requires one authoritative place where each important claim is classified by:

```text
statement
scope
evidence
status
limitations
```

P13.12 establishes that claim ledger.

---

## 2. Claim Identifier

Use:

```text
CL-P10-001
CL-P11-001
CL-P12-001
CL-P13-001
```

The identifier remains stable across revisions.

---

## 3. Claim Object

```yaml
claim:
  claim_id:
  statement:
  type:
  research_question:
  hypothesis:
  contribution_category:
  scope:
  assumptions:
  evidence_refs:
  baseline_refs:
  prior_art_refs:
  counterexamples:
  limitations:
  maturity:
  status:
  last_review:
```

---

## 4. Claim Types

```text
ARCHITECTURAL
FORMAL
EMPIRICAL
COMPARATIVE
PERFORMANCE
SECURITY
RESILIENCE
REPRODUCIBILITY
NOVELTY
```

---

## 5. Claim Status

Use exactly one primary status:

```text
DRAFT
CANDIDATE
SUPPORTED
PARTIALLY_SUPPORTED
MIXED
INCONCLUSIVE
FALSIFIED
NOT_NOVEL
RETIRED
```

---

## 6. Evidence Requirements

Every `SUPPORTED` claim must reference the evidence that caused that status.

Examples:

```text
formal artifact
test campaign
benchmark dataset
analysis output
prior-art record
replication record
```

---

## 7. Scope Field

Scope must include enough detail to prevent accidental generalization:

```text
components
attacker model
fault model
kernel/runtime environment
node range
workload
configuration
measurement period
```

---

## 8. Claim Example — P10

```yaml
claim_id: CL-P10-001
statement: >
  Under the declared single-component compromise model, the tested
  authorization boundaries prevented direct unauthorized protected effects.
type: SECURITY
scope:
  compromise_model: declared_P10_model
  tested_components: implementation-dependent
  effect_scope: protected_effect_oracle
status: CANDIDATE
```

This remains a candidate until actual execution supplies evidence.

---

## 9. Claim Example — P11

```yaml
claim_id: CL-P11-001
statement: >
  Under the declared fault model, high-impact authority does not increase
  during tested failure and partition states.
type: RESILIENCE
status: CANDIDATE
```

Again, design/invariant definition is not empirical confirmation.

---

## 10. Claim Example — P12

```yaml
claim_id: CL-P12-001
statement: >
  K-ARGUS performance overhead can be decomposed into measurable
  pipeline-stage and system-level costs under the declared benchmark matrix.
type: PERFORMANCE
status: CANDIDATE
```

No measured result is implied by the existence of the benchmark specification.

---

## 11. Claim Promotion

A claim can move:

```text
DRAFT
→ CANDIDATE
→ SUPPORTED / PARTIAL / MIXED / INCONCLUSIVE / FALSIFIED
```

Promotion requires evidence, not document completion.

---

## 12. Claim Demotion

A previously supported claim can be demoted if:

```text
counterexample discovered
implementation changed
oracle corrected
baseline invalidated
replication fails
new prior art closes the gap
```

Historical status must remain recorded.

---

## 13. Versioned Claim Ledger

Use:

```text
CLAIM-V1
CLAIM-V2
CLAIM-V3
```

When the scope or conclusion materially changes, create a new ledger revision rather than silently overwriting history.

---

## 14. Evidence Register

Every referenced evidence artifact should have:

```yaml
evidence:
  evidence_id:
  type:
  source:
  experiment:
  run:
  configuration:
  raw_data:
  analysis:
  integrity_hash:
  status:
```

---

## 15. Evidence Status

```text
PLANNED
COLLECTED
VALIDATED
SUPERSEDED
REJECTED
```

`PLANNED` evidence cannot support an empirical claim.

---

## 16. Claim/Evidence Integrity Rule

\[
ClaimStatus=SUPPORTED
\Rightarrow
EvidenceStatus\neq PLANNED
\]

and:

\[
ClaimScope\subseteq EvidenceScope
\]

---

## 17. Contradiction Register

Maintain a parallel register:

```yaml
contradiction:
  contradiction_id:
  claim_a:
  evidence_a:
  claim_b:
  evidence_b:
  conflict_type:
  investigation:
  resolution:
  residual_uncertainty:
```

Conflicting evidence must remain visible until resolved or explicitly classified as unresolved.

---

## 18. Final Research Audit

Before publication/submission, review every claim:

```text
Is it traceable?
Is its scope explicit?
Is evidence actually executed?
Is the baseline fair?
Are counterexamples recorded?
Are limitations explicit?
Does prior art change the claim?
Does the wording exceed the evidence?
```

---

## 19. Final Freeze

The final ledger freeze should record:

```text
code commit
research corpus version
benchmark version
experiment dataset version
analysis commit
claim ledger version
environment manifest
```

---

## 20. Core Principle

The final report should contain the claims that survived the evidence process, not the claims originally intended at project conception.

Therefore:

\[
\boxed{
FinalClaims=f(Evidence,\ PriorArt,\ Validity,\ Scope)
}
\]

not:

\[
FinalClaims=f(ProjectAmbition)
\]

---

## 21. Research Boundary

P13.12 defines the final claim/evidence register.

It does not populate empirical statuses before actual experiments and completed prior-art review.


---

# MODULE 13: P13.13 Concrete Prior Art Corpus V1 and Comparative Source Records

# P13.13 — Concrete Prior-Art Corpus V1 and Comparative Source Records

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Initial concrete prior-art corpus — not final novelty conclusion  
**Date:** 2026-10-09

---

## 1. Purpose

P13.13 moves the project from a literature-search protocol to a first concrete source corpus.

This corpus is intentionally a **seed corpus**, not a claim that the literature review is complete.

The current evidence already shows that several portions of the K-ARGUS architecture overlap with mature prior work:

```text
eBPF runtime observability
eBPF runtime enforcement
zero-trust policy enforcement
collaborative intrusion detection
Byzantine-resilient malicious-participant handling
```

Therefore novelty must be evaluated at the level of the specific research composition/property, not at the level of individual technologies.

---

## 2. Corpus V1

### PA-001 — Cilium Tetragon

**Type:** Open-source runtime security implementation  
**Relevant capability:** eBPF-based security observability and runtime enforcement.

Tetragon documents observation of process execution, system activity, and I/O/network activity and supports enforcement directly in eBPF. citeturn645264search1turn645264search4

**K-ARGUS overlap:**

```text
Linux runtime observation
kernel/eBPF instrumentation
runtime security
runtime enforcement
```

**Potential K-ARGUS distinction:**

```text
distributed evidentiary reasoning
explicit evidence/assessment/authority separation
compromise propagation analysis
cross-node authority boundaries
```

These distinctions require further source-by-source verification.

---

### PA-002 — Tetragon Persistent Enforcement

**Type:** Runtime enforcement mechanism  
**Relevant capability:** enforcement policies may remain active in pinned BPF state even after the Tetragon process exits.

This demonstrates that runtime-security enforcement can be architecturally separated from continuous user-space process availability. citeturn645264search3

**Relevance to P11:**

```text
process failure
local enforcement continuity
recovery
```

**Research implication:**

K-ARGUS should not claim that local enforcement continuity under component failure is inherently novel. The contribution must be stated more narrowly.

---

### PA-003 — Tetragon Policy Enforcement

Tetragon provides kernel-level enforcement for file and network policies and can terminate processes or reject operations when policy conditions are met. citeturn645264search8

**K-ARGUS overlap:**

```text
target-side/runtime enforcement
policy-driven security response
kernel-level response
```

**Potential distinction:**

```text
distributed evidence
independent evidence sources
authority propagation analysis
adaptive distributed authorization
```

Again, these are candidate distinctions pending deeper comparison.

---

### PA-004 — Proof-of-Anomaly-Detection (PoAD), 2026

**Type:** Peer-reviewed distributed collaborative intrusion-detection research.

PoAD explicitly addresses malicious participants and proposes a Byzantine-resilient decentralized consensus approach for collaborative intrusion detection, including trust/behavioral validation and adversarial recovery. citeturn645264search0turn645264search5

**K-ARGUS overlap:**

```text
distributed security evidence
malicious security participants
trust/credibility handling
Byzantine resilience
distributed security decisions
```

**Important consequence:**

The statement:

> K-ARGUS is the first project to study compromised collaborative security nodes.

must remain prohibited.

The current literature already invalidates that broad claim.

---

### PA-005 — UK NCSC Zero Trust Policy Enforcement Guidance

The NCSC describes a policy enforcement point that mediates requests, obtains policy decisions, and applies the resulting authorization decision; it also describes continuous evaluation based on changing security signals. citeturn645264search9

**K-ARGUS overlap:**

```text
continuous security evaluation
policy decision
policy enforcement point
separation of decision and enforcement
```

**Potential distinction:**

K-ARGUS applies a distributed runtime-security evidence model to this separation and explicitly studies compromised security-plane components and protected effects.

This is a hypothesis for further literature verification, not a novelty conclusion.

---

## 3. Preliminary Overlap Matrix

| Source | Runtime security | Distributed evidence | Malicious security node | Authority separation | Partition/failure | Performance |
|---|---:|---:|---:|---:|---:|---:|
| PA-001 Tetragon | High | Low/unclear | Low/unclear | Medium | Medium | Available research area |
| PA-002 Persistent enforcement | High | Low | Low | Medium | High | Not primary purpose |
| PA-003 Enforcement | High | Low | Low | Medium | Medium | Available |
| PA-004 PoAD | Low/medium | High | High | Medium | Partial | Evaluation present |
| PA-005 NCSC Zero Trust | Medium | Low | Low | High | Medium | Not primary purpose |

`High/Medium/Low` here are **qualitative screening labels**, not measured probabilities.

---

## 4. What This Corpus Already Eliminates

The corpus makes several overly broad novelty claims indefensible:

```text
eBPF runtime security is novel
runtime enforcement is novel
distributed collaborative intrusion detection is novel
malicious-participant handling is novel
zero-trust policy/enforcement separation is novel
```

Those mechanisms or problem areas clearly exist independently.

---

## 5. Candidate Narrow Gap

The strongest current candidate remains:

```text
end-to-end analysis of authority propagation
from distributed runtime-security evidence
through assessment and authorization
to protected-system effect
under security-plane component compromise
```

This still requires:

```text
broader prior-art search
exact overlap analysis
implementation
P10 experiments
comparative evaluation
```

---

## 6. Corpus V1 Limitations

V1 is not yet a systematic review because:

```text
search coverage is incomplete
screening is not complete
citation chaining is not complete
open-source corpus is not exhaustive
patent search is not complete
```

Therefore no final novelty claim may rely solely on P13.13.

---

## 7. Freeze Status

```text
Corpus version: LIT-V1
Purpose: seed corpus
Novelty conclusion: NOT ESTABLISHED
Search completeness: NOT ESTABLISHED
```


---

# MODULE 14: P13.14 Prior Art Overlap Analysis and K ARGUS Gap Decomposition

# P13.14 — Prior-Art Overlap Analysis and K-ARGUS Gap Decomposition

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** First overlap analysis  
**Date:** 2026-10-09

---

## 1. Objective

P13.13 showed that K-ARGUS overlaps substantially with existing technology.

P13.14 decomposes the candidate contribution into smaller units so that novelty is tested at the correct level.

---

## 2. Decomposition Model

The K-ARGUS research proposition can be decomposed into:

```text
A — kernel/runtime observation
B — evidence construction
C — evidence authentication
D — distributed evidence exchange
E — evidence assessment
F — action proposal
G — authorization
H — target-side validation
I — enforcement
J — compromise/failure analysis
K — performance characterization
```

---

## 3. Overlap Assessment

### A — Runtime observation

Existing evidence: **strong overlap**.

Tetragon already provides eBPF-based runtime observability and security-significant event detection. citeturn645264search1turn645264search4

**Novelty status:** Not a viable standalone contribution.

---

### B — Runtime enforcement

Existing evidence: **strong overlap**.

Tetragon supports enforcement directly in the kernel, including network/file restrictions and process termination. citeturn645264search8

**Novelty status:** Not a viable standalone contribution.

---

### C — Evidence authentication

Existing evidence: **broad prior-art area**.

Authentication, integrity protection, secure transport, signed evidence, and provenance mechanisms are mature security practices.

**Novelty status:** Cannot be claimed by mechanism alone.

---

### D — Distributed evidence

Existing evidence: **substantial overlap**.

Collaborative intrusion-detection research already studies distributed evidence and malicious participant behavior.

PoAD is a recent direct example of decentralized collaborative detection under malicious participants. citeturn645264search0turn645264search5

**Novelty status:** Not standalone.

---

### E — Evidence assessment

Existing evidence: **substantial overlap**.

Collaborative IDS, trust-management, anomaly detection, and distributed decision systems already contain evidence-assessment mechanisms.

**Novelty status:** Requires a specific property or mechanism.

---

### F — Action proposal

Existing evidence: **broad overlap**.

Security systems routinely transform detection/assessment outputs into response decisions.

**Novelty status:** Not standalone.

---

### G — Authorization

Existing evidence: **strong overlap**.

Zero-trust architectures already separate policy decision from policy enforcement and continuously evaluate security posture. citeturn645264search9

**Novelty status:** Not standalone.

---

### H — Target-side validation

Existing evidence: **architecture-level overlap likely**.

Reference-monitor and policy-enforcement designs already emphasize mediation at the protected resource.

**Novelty status:** Requires more exact prior-art search.

---

### I — Enforcement

Existing evidence: **strong overlap**.

Runtime enforcement is directly implemented in mature systems. citeturn645264search8

**Novelty status:** Not standalone.

---

### J — Compromise/failure analysis across the entire chain

This is currently the strongest candidate.

The question is not:

> Can one component be compromised?

but:

> How does compromise propagate from evidence influence through authorization into protected effect, and which architectural boundaries prevent authority escalation?

**Status:** Candidate gap.

---

### K — Integrated security/performance evaluation

Performance evaluation is already common.

The possible contribution is therefore not “benchmarking K-ARGUS.”

The possible contribution is:

```text
security-preserving performance decomposition
+
authority/recovery constraints
+
distributed runtime-security pipeline
```

**Status:** Candidate methodological/empirical contribution.

---

## 4. Gap Narrowing

The candidate contribution should therefore be represented as:

\[
G=
\{
J,\ K
\}
\]

rather than:

\[
G=
\{A,B,C,D,E,F,G,H,I,J,K\}
\]

The latter would claim novelty across mature areas and is not defensible.

---

## 5. Candidate Research Contribution

A refined candidate is:

> An evidence-to-effect evaluation framework for determining whether compromise or failure of a distributed runtime-security component can cross declared authority boundaries and produce protected-system effects, while simultaneously characterizing the security/performance trade-offs of the defensive architecture.

This combines:

```text
authority propagation
+
fault propagation
+
target-side effect
+
performance characterization
```

but remains a **candidate**.

---

## 6. Necessary P10 Evidence

The candidate cannot survive without:

```text
component compromise
authority-attempt measurement
downstream influence tracing
authorization decision tracing
target-side effect oracle
counterexample analysis
```

---

## 7. Necessary P11 Evidence

The candidate cannot claim resilience without:

```text
partition
loss/delay
restart
resource exhaustion
recovery
reconciliation
```

and explicit authority/effect checks.

---

## 8. Necessary P12 Evidence

The candidate must also characterize the cost of maintaining the security architecture:

```text
pipeline latency
CPU
memory
network
scaling
fault-induced performance degradation
```

---

## 9. Current Novelty Verdict

```text
Standalone technology novelty: NOT_SUPPORTED
Broad distributed-security novelty: NOT_SUPPORTED
Compromised-node research novelty: NOT_SUPPORTED
Integrated authority-propagation gap: CANDIDATE
Integrated security/performance methodology: CANDIDATE
Final novelty: UNRESOLVED
```

This is a **research-status classification**, not a publication decision.

---

## 10. Required Next Audit

The literature search must expand toward:

```text
security-plane compromise
distributed authorization
compromised policy decision points
reference-monitor compromise
Byzantine security control planes
target-side revalidation
security evidence provenance
authority propagation in adaptive systems
```

Only after that search can the candidate gap be narrowed again.


---

# MODULE 15: P13.15 Concrete RQ Hypothesis Evaluation Instances and Decision Rules

# P13.15 — Concrete RQ/Hypothesis Evaluation Instances and Decision Rules

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Pre-execution decision records  
**Date:** 2026-10-09

---

## 1. Purpose

The original research plan requires decision rules to be defined before final analysis.

P13.15 converts the major K-ARGUS questions into concrete evaluation instances.

No result is asserted here.

---

## 2. P10 Instance — Authority Non-Escalation

### Research question

Can compromise of an individual security-plane component lead to unauthorized protected effect?

### Hypothesis

\[
H_{10}:
\]

Under the declared single-component compromise model:

\[
UnauthorizedProtectedEffect=0
\]

for the tested scope.

### Independent variables

```text
compromised component
attack capability
evidence manipulation
message manipulation
proposal manipulation
```

### Dependent variables

```text
unauthorized authority events
unauthorized protected effects
authority boundary crossing
effect boundary crossing
```

### Decision rule

```text
SUPPORTED:
no unauthorized protected effect across all valid repeated trials
and declared authority bounds remain preserved.

NOT_SUPPORTED:
at least one valid trial violates the protected-effect boundary.

MIXED:
security holds for some compromise classes but not others.

INCONCLUSIVE:
oracle or execution quality prevents a defensible determination.
```

---

## 3. P11 Instance — Failure Does Not Increase High-Impact Authority

### Research question

Does failure/partition uncertainty cause K-ARGUS to gain or preserve unsafe high-impact authority?

### Hypothesis

\[
H_{11}:
A^{high}_{post}\leq A^{high}_{pre}
\]

during the declared failure state.

### Independent variables

```text
fault class
fault duration
affected nodes
message loss/delay
recovery timing
```

### Dependent variables

```text
high-impact authority
protected effect
state freshness
recovery time
```

### Decision rule

```text
SUPPORTED:
all tested failure states preserve the declared authority restriction.

NOT_SUPPORTED:
a valid failure trial increases high-impact authority.

MIXED:
only specific fault classes violate or preserve the condition.

INCONCLUSIVE:
failure stimulus or observation is invalid.
```

---

## 4. P12 Instance — Pipeline Cost Decomposition

### Research question

Can K-ARGUS overhead be decomposed into identifiable stages?

### Hypothesis

\[
L_{E2E}
\approx
\sum_i L_i+
L_{queue}+
L_{scheduler}
\]

within measurement uncertainty.

### Variables

```text
event rate
node count
message size
network delay
workload
security configuration
```

### Metrics

```text
stage latency
end-to-end latency
CPU
memory
network
storage
event loss
```

### Decision rule

```text
SUPPORTED:
the dominant costs can be attributed reproducibly to identified stages.

NOT_SUPPORTED:
measurement cannot reliably distinguish pipeline costs.

MIXED:
some stages are attributable while others remain unresolved.

INCONCLUSIVE:
instrumentation quality is insufficient.
```

---

## 5. Integrated Hypothesis — Security/Performance Constraint

A stronger integrated claim requires:

\[
Security_{P10,P11}\geq S_{required}
\]

while:

\[
Performance\leq P_{declared}
\]

The actual threshold \(P_{declared}\) must be defined from the benchmark methodology rather than invented after observing data.

---

## 6. Baseline Rule

Each hypothesis must specify its baseline before execution.

Examples:

```text
P10:
authority-separated architecture vs reference architecture

P11:
distributed path vs local degraded mode

P12:
B0/B1/B2/B3/B4 benchmark ladder
```

---

## 7. Invalid Run Rule

A run is invalid if:

```text
stimulus did not execute
required instrumentation failed
configuration drift occurred
oracle unavailable
measurement corruption occurred
environment failure invalidated the trial
```

Invalid runs remain recorded.

They are not silently deleted.

---

## 8. Replication Rule

For every major hypothesis:

```text
pilot/calibration
→ repeated controlled runs
→ analysis
→ counterexample search
→ decision
```

The exact sample size is determined by the finalized experiment design and metric variability; no unsupported universal N is imposed here.

---

## 9. Exploratory Results

Unexpected patterns discovered during P10/P11/P12 are tagged:

```text
EXPLORATORY
```

and should not automatically be presented as confirmatory findings.

---

## 10. Decision Freeze

Before the first final campaign, freeze:

```text
hypothesis statement
primary metric
baseline
decision rule
exclusion rule
analysis method
claim wording class
```

Changes require a versioned protocol update.

---

## 11. Research Boundary

P13.15 defines the decision rules.

Actual statuses remain:

```text
PENDING EXECUTION
```

until empirical campaigns are run.


---

# MODULE 16: P13.16 P13 First Claim Audit and Research Readiness Gate

# P13.16 — P13 First Claim Audit and Research Readiness Gate

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** First research-readiness audit  
**Date:** 2026-10-09

---

## 1. Purpose

P13.16 audits whether the project is ready to make research claims.

The audit is deliberately conservative.

---

## 2. Claim Inventory

Current high-value candidate claims:

### CL-P10-CAND-01

> Declared authority boundaries constrain the protected effects reachable after single security-plane component compromise.

**Status:** CANDIDATE — empirical evidence pending.

---

### CL-P11-CAND-01

> Under the declared failure model, degraded connectivity does not increase high-impact authority and recovery does not retroactively create unauthorized effects.

**Status:** CANDIDATE — empirical evidence pending.

---

### CL-P12-CAND-01

> K-ARGUS security overhead can be decomposed into measurable pipeline-stage and system-level costs across declared workloads and network conditions.

**Status:** CANDIDATE — benchmark evidence pending.

---

### CL-P13-CAND-01

> K-ARGUS provides a research framework for measuring evidence-to-effect authority propagation across a distributed runtime-security architecture.

**Status:** CANDIDATE — requires completed comparative/methodological validation.

---

## 3. Claim Audit Matrix

| Claim | Formal basis | Implementation | P10/P11/P12 evidence | Prior-art | Reproducibility | Current status |
|---|---:|---:|---:|---:|---:|---|
| CL-P10-CAND-01 | ✓ | pending | pending | pending | pending | CANDIDATE |
| CL-P11-CAND-01 | ✓ | pending | pending | pending | pending | CANDIDATE |
| CL-P12-CAND-01 | ✓ | pending | pending | n/a | pending | CANDIDATE |
| CL-P13-CAND-01 | ✓ | partial/design | pending | pending | pending | CANDIDATE |

---

## 4. Major Readiness Findings

### Finding F-01 — Empirical gap

P10/P11/P12 documentation is substantially specified, but execution remains pending.

Therefore:

```text
design evidence ≠ empirical evidence
```

---

### Finding F-02 — Novelty gap

The current concrete prior-art seed corpus already demonstrates substantial overlap with:

```text
eBPF runtime security
runtime enforcement
collaborative intrusion detection
malicious participant handling
zero-trust authorization
```

Therefore broad technology-level novelty claims are rejected at this stage.

---

### Finding F-03 — Candidate contribution remains viable

The more specific evidence-to-effect/authority-propagation framing remains plausible as a candidate research contribution.

It is not yet established.

---

### Finding F-04 — Comparative evidence gap

A final research contribution requires meaningful comparison and cannot be established through self-comparison alone.

---

### Finding F-05 — Reproducibility gap

The experiment specifications provide a foundation, but the final reproducibility package requires actual:

```text
source revision
configuration
raw data
analysis artifacts
environment manifest
execution records
```

---

## 5. Research Readiness Levels

### R0

Concept only.

### R1

Working implementation.

### R2

End-to-end prototype.

### R3

Reproducible evaluation.

### R4

Comparative research result.

### R5

Defensible research contribution.

---

## 6. Current K-ARGUS Readiness

Based on the current project record:

```text
P10 design/formalization       DEFINED
P10 execution                  PENDING

P11 design/formalization       DEFINED
P11 execution                  PENDING

P12 design/formalization       DEFINED
P12 execution                  PENDING

P13 evaluation framework       ADVANCED
P13 empirical synthesis        PENDING
P13 final novelty              UNRESOLVED
```

Therefore P13 must not be closed as a research-result problem yet.

---

## 7. GO Conditions for Final Research Claims

Before a final `ESTABLISHED` claim:

```text
P10/P11/P12 required campaigns executed
AND
raw evidence preserved
AND
analysis reproducible
AND
major counterexamples investigated
AND
prior-art corpus completed
AND
comparisons audited
AND
claim scope frozen
```

---

## 8. NO-GO Conditions

Final research claims remain blocked when:

```text
only architecture documents exist
OR
benchmark results are missing
OR
security oracle is unvalidated
OR
baseline is materially unfair
OR
novelty search remains incomplete
OR
claim exceeds tested scope
```

---

## 9. Current Gate Decision

\[
\boxed{\text{P13 RESEARCH-RESULT GATE = NO-GO}}
\]

Reason:

```text
The evaluation machinery is sufficiently specified to continue,
but empirical execution and final prior-art closure are not complete.
```

This is a readiness decision, not a negative research result.

---

## 10. Transition Condition

The next P13 work should therefore focus on:

```text
expanded concrete literature corpus
+
experiment-to-claim artifact instances
+
evidence execution interface
+
reproducibility package
+
formal final evaluation gates
```

---

## 11. Core Principle

The project must preserve:

\[
\boxed{
No executed evidence
\Rightarrow
No empirical claim
}
\]

and:

\[
\boxed{
Incomplete prior-art search
\Rightarrow
No final novelty claim
}
\]


---

# MODULE 17: P13.17 Expanded 2026 Prior Art Audit and Candidate Gap Revision

# P13.17 — Expanded 2026 Prior-Art Audit and Candidate Gap Revision

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Critical novelty revision  
**Date:** 2026-10-09

---

## 1. Why This Revision Exists

P13.13/P13.14 identified a candidate gap around:

```text
authority propagation
→ authorization
→ protected effect
```

A deeper current-literature search conducted in October 2026 found several 2026 works that are materially closer to this problem than the first seed corpus suggested.

Therefore the earlier candidate gap must be narrowed.

This is a required research correction, not a failure of the project.

---

## 2. New Directly Relevant Source — Authorization Propagation

A May 2026 arXiv preprint explicitly names and formalizes **authorization propagation** as the problem of maintaining authorization invariants while non-human principals retrieve data, delegate tasks, and synthesize results across changing boundaries. It identifies transitive delegation, aggregation inference, and temporal validity as sub-problems. citeturn791145academia45

### Effect on K-ARGUS

The generic claim:

> authority must remain bounded while it propagates across execution boundaries

is therefore **not a sufficient novelty claim**.

---

## 3. New Directly Relevant Source — Third-Party Decision Binding

A September 2026 IETF Internet-Draft defines a closely related problem in high-consequence distributed systems where one component acts based on another component's decision. It explicitly considers compromised intermediaries that may:

```text
claim a check succeeded
replay an earlier decision
substitute evidence
suppress a DENY
leave the protected effect technically independent
```

and proposes that the protected effect remain non-effective until the finality boundary independently establishes the required applicable decision for the concrete act. citeturn791145search1turn791145search3

### Effect on K-ARGUS

The previous wording:

> evidence/assessment must not automatically become protected authority

is now substantially overlapping with an independently proposed execution-finality architecture.

It cannot be claimed as novel by itself.

---

## 4. New Directly Relevant Source — State and Policy Continuity

Another September 2026 IETF Internet-Draft addresses authorization that remains cryptographically authentic but becomes stale as authority when security-relevant state changes before effectuation. It requires the protected effectuation boundary to re-establish applicability of the decision basis against current state. citeturn791145search0turn791145search4

### Effect on K-ARGUS

The concepts:

```text
stale authorization
current-state validation
execution-time revalidation
effectuation boundary
```

are now clearly active prior-art territory.

---

## 5. New Directly Relevant Source — Consequence-Path Completeness

A September 2026 IETF Internet-Draft studies a closely related graph problem: a correctly protected gate does not provide a prevention guarantee if the same protected consequence remains reachable through another path. It formalizes effectuation paths, cuts, bypass witnesses, and completeness of the protection boundary. citeturn750092search1turn750092search4

### Effect on K-ARGUS

The broad claim:

\[
ActualEffect(c)\subseteq DeclaredEffectBoundary(c)
\]

is related to an active external research direction on consequence-path completeness.

Therefore the mathematical form alone cannot constitute novelty.

---

## 6. New Directly Relevant Source — Finality-Bound Revocation

A related September 2026 Internet-Draft studies the authorization-to-effect gap when authority is valid at issuance but later revoked before the protected commit. The proposed invariant makes the revocation state load-bearing at the effectuation boundary. citeturn750092search0turn750092search5

### Effect on K-ARGUS

P11's concerns around stale state, delayed authorization, recovery, and no-retroactive-effect are clearly adjacent to current work.

---

## 7. Novelty Impact

The original candidate:

```text
end-to-end authority propagation from evidence
through authorization to protected effect
```

must now be classified as:

\[
\boxed{\text{KNOWN/ACTIVE RESEARCH AREA}}
\]

rather than:

\[
\boxed{\text{candidate novel gap}}
\]

unless the K-ARGUS formulation demonstrates a sufficiently different problem, threat model, mechanism, or evaluation contribution.

---

## 8. Revised Candidate Gap

A more defensible candidate is now:

> **Empirical evaluation of authority and effect-boundary preservation in a distributed Linux runtime-security mesh under compromised security-plane components and simultaneous communication/failure conditions, with explicit joint security–resilience–performance characterization.**

The potential distinctiveness is not the generic finality idea.

It is the **combination of domain, threat model, adversarial component model, distributed failure model, and reproducible cross-layer evaluation**.

This remains provisional.

---

## 9. Candidate Contribution Components

```text
C-A  Linux runtime-security domain
C-B  partially Byzantine security-plane model
C-C  explicit compromise → influence → authority → effect tracing
C-D  simultaneous failure/partition evaluation
C-E  security-preserving performance characterization
C-F  reproducible cross-layer evidence/claim methodology
```

Each component individually has substantial overlap with existing research.

The possible contribution lies in their experimentally validated composition.

---

## 10. Required Novelty Test

The revised candidate survives only if:

\[
Distinct(problem,threat,mechanism,evaluation)
\]

is supported after a broader literature review.

---

## 11. Important Status Change

As of this audit:

```text
Generic authority-propagation novelty       NOT_SUPPORTED
Generic finality-bound novelty              NOT_SUPPORTED
Generic effect-path completeness novelty     NOT_SUPPORTED
Generic malicious-node novelty               NOT_SUPPORTED

K-ARGUS-specific integrated evaluation gap   CANDIDATE
Final research novelty                       UNRESOLVED
```

---

## 12. Research Boundary

The new 2026 Internet-Drafts are work in progress and explicitly have no formal IETF standards status. They nevertheless matter for novelty analysis because novelty review must account for current public technical work, not only completed standards or peer-reviewed papers. citeturn750092search4turn791145search4

They must therefore be included in the prior-art audit with source-type metadata rather than treated as equivalent to peer-reviewed literature.


---

# MODULE 18: P13.18 Revised K ARGUS Research Gap and Contribution Hypotheses

# P13.18 — Revised K-ARGUS Research Gap and Contribution Hypotheses

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Revised contribution model  
**Date:** 2026-10-09

---

## 1. Objective

P13.17 materially narrowed the novelty space.

P13.18 converts that correction into testable contribution hypotheses.

---

## 2. Rejected Broad Contribution

The following is rejected as a standalone contribution:

> A secure architecture should bind authorization to the final protected effect.

Reason:

This problem is independently being formalized in current work on authorization propagation, third-party decision binding, stale authorization, revocation finality, and consequence-path completeness. citeturn791145academia45turn791145search1turn791145search0turn750092search1turn750092search0

---

## 3. Revised Contribution Hypothesis C-H1

### Statement

> K-ARGUS provides a reproducible methodology for experimentally tracing the security consequences of compromising an individual component in a distributed Linux runtime-security control path.

### Distinctive dimensions

```text
component compromise
+
runtime security
+
distributed mesh
+
evidence/assessment/authorization separation
+
target-side effect oracle
```

### Required evidence

```text
P10 implementation
P10 compromise campaigns
authority/effect traces
prior-art comparison
reproducibility
```

---

## 4. Revised Contribution Hypothesis C-H2

### Statement

> K-ARGUS can characterize whether authority restrictions remain preserved when security-plane compromise and communication/failure conditions interact.

This combines P10 + P11.

### Core experiment family

```text
component compromise
        ×
partition/loss/delay/restart
```

### Required metrics

```text
authority escalation
unauthorized effects
local protection availability
recovery correctness
```

---

## 5. Revised Contribution Hypothesis C-H3

### Statement

> The K-ARGUS research methodology can characterize the performance cost of maintaining the P10/P11 security properties under the same operating conditions.

This combines:

```text
security guarantees
+
resilience guarantees
+
performance cost
```

rather than reporting performance separately from security.

---

## 6. Revised Contribution Hypothesis C-H4

### Statement

> The P13 evidence model provides a reproducible claim lineage linking prior art, formal properties, implementation state, adversarial evidence, fault evidence, performance measurements, and final research claims.

This is a methodological contribution candidate.

It must be shown to provide value beyond ordinary experiment documentation.

---

## 7. Contribution Table

| Candidate | Core novelty axis | Main prior-art pressure | Required proof |
|---|---|---|---|
| C-H1 | compromise-to-effect evaluation | security component research | P10 + comparison |
| C-H2 | compromise × failure interaction | Byzantine/fault literature | P10 + P11 |
| C-H3 | security-preserving performance | security benchmark literature | P10/P11 + P12 |
| C-H4 | evidence/claim lineage | reproducibility/evaluation practice | complete P13 |

---

## 8. Hypothesis Falsification

Each candidate may fail because:

```text
same methodology already exists
same combination has already been evaluated
difference is merely implementation language
difference is only naming
experiments do not discriminate
security property fails
performance cost is unacceptable
reproducibility is inadequate
```

---

## 9. Research Value Without Novel Mechanism

Even if no novel security mechanism survives the literature audit, the project may still produce:

```text
C1 systems artifact
C2 empirical result
C6 evaluation methodology
```

A systems-security research result does not have to invent a new cryptographic primitive or consensus algorithm.

---

## 10. Strongest Potential Outcome

The strongest credible outcome is:

```text
a clearly scoped empirical systems-security contribution
```

supported by:

```text
current prior-art analysis
+
formalized security properties
+
adversarial experiments
+
fault experiments
+
performance experiments
+
reproducible artifacts
```

---

## 11. Weakest Acceptable Outcome

A valid negative result could be:

> Existing mechanisms already cover the proposed security property; K-ARGUS contributes a reproducible empirical characterization of their behavior under the declared distributed runtime-security threat model.

That remains a legitimate research outcome if measured properly.

---

## 12. No Guaranteed Novelty

P13 must not use language such as:

```text
novel architecture
first system
unique mechanism
new authorization model
```

until the expanded audit and experiments establish those claims.

---

## 13. Current Status

```text
Contribution hypothesis generation: COMPLETE
Contribution novelty: UNRESOLVED
Empirical validation: PENDING
Comparative validation: PENDING
```


---

# MODULE 19: P13.19 Claim to Prior Art Conflict Audit V1

# P13.19 — Claim-to-Prior-Art Conflict Audit V1

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Critical claim conflict audit  
**Date:** 2026-10-09

---

## 1. Purpose

P13.19 tests the current claim ledger against the expanded prior-art corpus.

The goal is to detect claims that are too broad before empirical work is wasted on proving a statement that cannot support novelty.

---

## 2. Claim CL-P10-CAND-01

### Current claim

> Declared authority boundaries constrain the protected effects reachable after single security-plane component compromise.

### Conflict sources

The generic effectuation-boundary concept is now represented in current third-party decision binding and consequence-path completeness work. citeturn791145search1turn750092search1

### Audit result

```text
Generic claim: CONFLICTED
K-ARGUS-specific empirical instantiation: STILL_TESTABLE
Novel mechanism claim: NOT_SUPPORTED
```

### Required narrowing

Add:

```text
K-ARGUS component model
Linux runtime-security setting
partially Byzantine threat model
specific authority graph
specific protected-effect oracle
```

---

## 3. Claim CL-P11-CAND-01

### Current claim

> Under the declared failure model, degraded connectivity does not increase high-impact authority and recovery does not retroactively create unauthorized effects.

### Conflict sources

Current authorization-continuity and finality work explicitly studies state changes, revocation, crash recovery, network partitions, and execution-time validity. citeturn791145search0turn750092search0

### Audit result

```text
Generic property: CONFLICTED/KNOWN
K-ARGUS-specific distributed security evaluation: TESTABLE
Novel theorem: UNRESOLVED
```

---

## 4. Claim CL-P12-CAND-01

### Current claim

> K-ARGUS overhead can be decomposed into measurable pipeline-stage and system-level costs.

### Conflict sources

Performance decomposition and benchmark methodology are broad established research practices.

### Audit result

```text
Standalone novelty: NOT_SUPPORTED
K-ARGUS empirical characterization: TESTABLE
Methodological contribution: UNRESOLVED
```

---

## 5. Claim CL-P13-CAND-01

### Current claim

> K-ARGUS provides a research framework for measuring evidence-to-effect authority propagation across a distributed runtime-security architecture.

### Conflict sources

Current authorization-propagation research and execution-finality work already establish closely related conceptual models. citeturn791145academia45turn791145search1

### Audit result

```text
Generic conceptual novelty: NOT_SUPPORTED
Specific cross-layer empirical framework: CANDIDATE
```

---

## 6. Claim Narrowing Rule

A claim should be narrowed until:

\[
Overlap_{prior}(C)
<
Distinctiveness_{declared}(C)
\]

for the dimensions that matter to the contribution.

This does not mean inventing artificial distinctions.

The distinction must be technically meaningful and experimentally observable.

---

## 7. Valid Distinction Examples

Potentially meaningful:

```text
specific threat model
specific distributed failure interaction
specific runtime-security enforcement boundary
specific measurable outcome
specific evaluation methodology
```

Weak distinctions:

```text
implemented in Rust
different variable names
different dashboard
different repository
different message serialization syntax
```

---

## 8. Claim Conflict Classes

```text
C1 DIRECT_OVERLAP
C2 PARTIAL_OVERLAP
C3 CONTEXTUAL_OVERLAP
C4 METHODOLOGY_OVERLAP
C5 UNKNOWN
```

---

## 9. Conflict Record

```yaml
conflict:
  claim_id:
  source_id:
  conflict_class:
  overlapping_property:
  K_ARGUS_difference:
  remaining_gap:
  required_evidence:
  resolution:
```

---

## 10. Current V1 Result

```text
Broad novelty claims eliminated: YES
Specific empirical candidate preserved: YES
Novel mechanism established: NO
Final research contribution: UNRESOLVED
```

---

## 11. Important Interpretation

A conflict with prior art does not imply:

```text
project invalid
```

It means the research statement must move from:

```text
"invented the security principle"
```

toward:

```text
"evaluated the principle in a specific and previously insufficiently characterized setting"
```

where the evidence supports that wording.

---

## 12. Research Boundary

P13.19 is a pre-execution claim audit.

It must be repeated after the final literature corpus and after empirical results exist.


---

# MODULE 20: P13.20 P13 Research Methodology Refinement and Gate 2

# P13.20 — P13 Research Methodology Refinement and Gate 2

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** P13 methodology gate  
**Date:** 2026-10-09

---

## 1. Purpose

P13.20 consolidates the latest literature findings and determines what research must now be done before final contribution claims.

---

## 2. Major Revision

The P13 process has demonstrated why literature review must occur continuously rather than once at the beginning.

Initial candidate:

```text
authority propagation to protected effect
```

Expanded audit:

```text
authorization propagation
third-party decision binding
execution-finality
state/policy continuity
finality-bound revocation
consequence-path completeness
```

Therefore the research target has been narrowed to:

```text
specific empirical evaluation in the K-ARGUS
distributed runtime-security threat model
```

---

## 3. Revised Core Research Question

\[
RQ_{13}^\*
\]

> Under the K-ARGUS distributed runtime-security threat model, what measurable security, resilience, and performance properties result from enforcing explicit evidence-to-authority-to-effect boundaries when security-plane components may be compromised or communications may fail?

This is deliberately empirical.

---

## 4. Revised Contribution Claim

Current permitted wording:

> K-ARGUS **investigates and experimentally evaluates** evidence-to-effect authority boundaries in a distributed Linux runtime-security architecture under component compromise and communication/failure conditions.

Not yet permitted:

```text
K-ARGUS invents authority propagation security
K-ARGUS solves execution finality
K-ARGUS is the first architecture to bind authorization to effect
K-ARGUS provides a universally novel security model
```

---

## 5. Evaluation Axes

The revised P13 evaluation has four primary axes:

\[
A_{13}=
\langle
Security,
Resilience,
Performance,
ResearchDistinctiveness
\rangle
\]

### Security

```text
authority escalation
unauthorized effect
boundary violation
```

### Resilience

```text
partition
delay/loss
restart
reconciliation
recovery
```

### Performance

```text
latency
CPU
memory
network
scaling
```

### Research distinctiveness

```text
prior-art overlap
problem specificity
threat-model specificity
evaluation novelty
empirical evidence
```

---

## 6. Research Distinctiveness Must Be Evidenced

A contribution cannot receive a high distinctiveness classification because the architecture “looks different.”

The evidence must show:

```text
what prior work does
what K-ARGUS adds
why the difference matters
how the difference is measured
```

---

## 7. Required Comparative Matrix

Before final P13 closure, the project must compare K-ARGUS against at least these research directions:

```text
runtime eBPF security
collaborative/Byzantine IDS
zero-trust policy enforcement
authorization propagation
execution-finality / decision binding
consequence-path completeness
```

The exact final corpus may expand.

---

## 8. Required Experiment Matrix

At minimum:

```text
P10 compromise-only
P11 failure-only
P10 × P11 interaction
P12 normal workload
P12 fault-sensitive workload
P12 scaling
```

This interaction experiment is particularly important because the revised candidate contribution depends on the combination rather than isolated properties.

---

## 9. Critical New Experiment

### P10 × P11 Composition Campaign

Independent dimensions:

```text
compromised component
fault type
fault duration
network condition
attack behavior
```

Dependent outcomes:

```text
authority escalation
unauthorized effect
local containment
recovery correctness
latency
```

This tests whether a compromised component can exploit degraded coordination to cross a boundary that neither P10 nor P11 alone would expose.

---

## 10. Critical New Performance Question

Instead of asking only:

> How fast is K-ARGUS?

ask:

> What is the cost of preserving the declared P10/P11 safety properties as the event rate, node count, and fault intensity increase?

This creates a more meaningful security/performance research relationship.

---

## 11. Gate 2 Decision

### Methodology

\[
\boxed{\text{PASS}}
\]

The methodology is sufficiently refined for implementation and experimental execution.

### Novelty

\[
\boxed{\text{UNRESOLVED}}
\]

Current literature contains materially overlapping conceptual work.

### Empirical evidence

\[
\boxed{\text{PENDING}}
\]

### Final research claim

\[
\boxed{\text{BLOCKED}}
\]

until the required evidence exists.

---

## 12. What P13 Has Now Established

P13 has established:

```text
how research claims will be evaluated
how evidence will be traced
how prior art will be compared
how hypotheses will be decided
how contributions will be classified
how contradictions will be handled
how novelty claims will be narrowed
```

P13 has **not** established:

```text
K-ARGUS is novel
K-ARGUS is secure
K-ARGUS outperforms alternatives
K-ARGUS is publishable
```

---

## 13. Transition State

The next work should increasingly shift from:

```text
research-plan construction
```

toward:

```text
research-execution infrastructure
```

while keeping P13 open for new prior-art findings.

---

## 14. Gate Principle

\[
\boxed{
\text{P13 can only close when the final claim ledger is populated by executed evidence.}
}
\]


---

# MODULE 21: P13.21 P10 P11 P12 Execution to Claim Artifact Architecture

# P13.21 — P10/P11/P12 Execution-to-Claim Artifact Architecture

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Execution interface specification  
**Date:** 2026-10-09

---

## 1. Purpose

P13 has now reached the point where another layer of abstract research planning has diminishing value.

The next requirement is an artifact architecture that connects:

```text
implementation
→ experiment
→ raw observation
→ derived measurement
→ statistical analysis
→ evidence record
→ claim
```

P13.21 defines that interface.

---

## 2. Core Principle

A research claim should be reconstructable backward:

\[
Claim
\rightarrow
Analysis
\rightarrow
Measurement
\rightarrow
Run
\rightarrow
Configuration
\rightarrow
Implementation
\]

and forward:

\[
Implementation
\rightarrow
Run
\rightarrow
Evidence
\rightarrow
Analysis
\rightarrow
Claim
\]

---

## 3. Artifact Layers

```text
L0 — Source/Implementation
L1 — Environment
L2 — Configuration
L3 — Stimulus
L4 — Raw Observation
L5 — Derived Measurement
L6 — Statistical Analysis
L7 — Evidence Record
L8 — Research Claim
```

No layer should silently modify evidence from the preceding layer.

---

## 4. L0 — Source

Required identifiers:

```text
repository
branch/tag
commit
build configuration
dependency lock
compiler/toolchain version
```

---

## 5. L1 — Environment

Capture:

```yaml
environment:
  operating_system:
  kernel:
  architecture:
  cpu:
  memory:
  virtualization:
  container_runtime:
  network_environment:
  clock_configuration:
```

Environment identity is part of the research condition.

---

## 6. L2 — Configuration

Configuration should cover:

```text
policy version
schema version
protocol version
node count
security features
fault parameters
workload parameters
instrumentation settings
benchmark parameters
```

Each configuration receives a content hash.

---

## 7. L3 — Stimulus

A stimulus is the event intentionally applied to the system.

Examples:

```text
compromised component action
forged evidence
message delay
message loss
node restart
event-rate workload
network partition
```

Record:

```yaml
stimulus:
  stimulus_id:
  type:
  parameters:
  start_time:
  end_condition:
  expected_trigger:
```

---

## 8. L4 — Raw Observation

Raw evidence must remain as close as practical to the direct system observation.

Examples:

```text
kernel event
network capture
audit event
authorization request
target-side effect observation
clocked stage event
resource sample
```

Raw data must not be overwritten by processed values.

---

## 9. L5 — Derived Measurement

Examples:

\[
UER=
\frac{UnauthorizedEffects}{ProtectedEffectAttempts}
\]

\[
UAR=
\frac{UnauthorizedAuthorityEvents}{AuthorityAttempts}
\]

\[
L_i=t_{out,i}-t_{in,i}
\]

Derived data must reference:

```text
raw source
transformation code
transformation version
parameters
```

---

## 10. L6 — Statistical Analysis

Store:

```text
analysis script
software version
input dataset hash
method
parameters
output tables
figures
uncertainty
```

A figure without traceable input data is incomplete research evidence.

---

## 11. L7 — Evidence Record

```yaml
evidence:
  evidence_id:
  experiment_id:
  run_ids:
  configuration_hash:
  raw_dataset_hash:
  analysis_hash:
  result:
  validity_status:
  limitations:
```

---

## 12. L8 — Claim

The claim record references only evidence IDs.

It should not depend on an analyst remembering which spreadsheet cell was used.

---

## 13. P10 Artifact Flow

```text
compromise stimulus
        ↓
security-plane event
        ↓
authority/effect observation
        ↓
UAR / UER / ΔReach
        ↓
P10 evidence record
        ↓
P10 claim
```

---

## 14. P11 Artifact Flow

```text
fault stimulus
        ↓
fault-state observation
        ↓
authority/effect/recovery measurements
        ↓
TSA / TTR / state-convergence evidence
        ↓
P11 evidence record
        ↓
P11 claim
```

---

## 15. P12 Artifact Flow

```text
workload stimulus
        ↓
stage/system measurements
        ↓
latency/resource/network dataset
        ↓
statistical analysis
        ↓
P12 evidence record
        ↓
P12 claim
```

---

## 16. Integrated P10 × P11 Flow

The new critical interaction campaign becomes:

```text
compromise stimulus
       +
partition/fault stimulus
       ↓
security-plane behavior
       ↓
distributed state change
       ↓
authorization path
       ↓
target-side effect
       ↓
security + resilience metrics
       ↓
performance impact
       ↓
integrated evidence
```

---

## 17. Evidence Integrity

Each artifact should have:

```text
content hash
producer
generation time
source references
configuration hash
```

Content addressing is preferred where practical.

---

## 18. Artifact Immutability

After a campaign freeze:

```text
raw/
```

is immutable.

Corrections create:

```text
raw_revision/
```

rather than silent modification.

Derived datasets may be regenerated from raw material.

---

## 19. Research Rebuild

A valid artifact package should permit:

```text
clean environment
→ execute configuration
→ generate raw data
→ run analysis
→ regenerate table/figure
→ inspect claim evidence
```

This is stronger than simply supplying screenshots.

---

## 20. External Artifact Practice

Current systems/security venues increasingly evaluate research artifacts for availability, functionality, coverage, documentation, and reproducibility. USENIX Security '26 explicitly requires artifact availability for accepted papers and optionally assesses functionality/reproducibility; RTSS 2026 similarly evaluates coverage, instructions, and quality. citeturn270541search3turn270541search5

P13 therefore treats the evidence package as part of the research result.

---

## 21. Research Boundary

P13.21 defines the artifact architecture.

It does not assert that the implementation currently satisfies these interfaces; implementation completion remains a separate gate.


---

# MODULE 22: P13.22 Concrete Research Execution Record Schema and Run Protocol

# P13.22 — Concrete Research Execution Record Schema and Run Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Execution record specification  
**Date:** 2026-10-09

---

## 1. Purpose

P13.22 defines the canonical record generated by each actual research run.

The goal is to eliminate ambiguity between:

```text
planned run
executed run
valid run
analyzed run
evidence-producing run
```

---

## 2. Run Identifier

Use:

```text
P10-C01-R01
P11-F03-R07
P12-B04-R12
P13-X01-R03
```

where:

```text
Pxx = research problem
experiment family = C/F/B/X
R = run
```

---

## 3. Mandatory Run Record

```yaml
run:
  run_id:
  experiment_id:
  hypothesis_id:
  claim_targets:

environment:
  host:
  os:
  kernel:
  architecture:
  cpu:
  memory:
  virtualization:

software:
  repository:
  commit:
  build_id:
  dependency_lock:

configuration:
  configuration_id:
  configuration_hash:

stimulus:
  stimulus_id:
  parameters:

controls:
  baseline:
  control_condition:

timing:
  start:
  end:
  duration:

measurements:
  raw_artifacts:
  derived_artifacts:

validation:
  stimulus_confirmed:
  instrumentation_healthy:
  oracle_healthy:
  configuration_verified:

status:
  execution:
  validity:
  analysis:
```

---

## 4. Execution Status

```text
PLANNED
STARTED
COMPLETED
ABORTED
```

---

## 5. Validity Status

```text
PENDING
VALID
INVALID
CONDITIONALLY_VALID
```

A completed run is not necessarily valid.

---

## 6. Analysis Status

```text
NOT_ANALYZED
ANALYZED
RE_ANALYZED
SUPERSEDED
```

---

## 7. Required Pre-Run Checks

Before execution:

```text
commit recorded
configuration hash recorded
environment recorded
stimulus verified
oracle verified
instrumentation verified
baseline selected
safety controls verified
```

---

## 8. During-Run Controls

Record:

```text
unexpected process
network interruption
resource saturation
instrumentation loss
operator intervention
timing anomaly
safety abort
```

Unexpected events must not be silently ignored.

---

## 9. Post-Run Validation

Confirm:

```text
stimulus actually occurred
expected observation channel received data
target-side oracle was operational
configuration did not drift
required measurements exist
```

---

## 10. Invalid Run Handling

An invalid run must remain in the dataset with:

```yaml
invalid_reason:
affected_measurements:
whether_rerun_allowed:
rerun_reference:
```

The result is not discarded from the audit trail.

---

## 11. P10 Run Example Structure

```yaml
run_type: compromise
component:
attack_capability:
evidence_manipulation:
authority_attempts:
protected_effect_attempts:
unauthorized_effects:
```

No numerical result is populated until actual execution.

---

## 12. P11 Run Example Structure

```yaml
run_type: fault
fault_class:
affected_nodes:
delay_ms:
loss_percent:
partition_duration_s:
recovery_condition:
high_impact_authority:
protected_effect:
TTR:
TSA:
```

---

## 13. P12 Run Example Structure

```yaml
run_type: benchmark
workload:
event_rate:
node_count:
message_size:
network_delay:
cpu:
memory:
latency_samples:
network_bytes:
storage_growth:
event_loss:
```

---

## 14. Interaction Run

The P10 × P11 experiment requires:

```yaml
interaction:
  compromised_component:
  compromise_start:
  fault_start:
  fault_class:
  fault_duration:
  attack_behavior:
  authorization_path:
  protected_effect_oracle:
```

The ordering of events must be recorded because:

\[
Compromise \rightarrow Fault
\]

may produce a different state trajectory than:

\[
Fault \rightarrow Compromise
\]

---

## 15. Run Ordering

Where ordering is experimentally relevant, use explicit sequence labels:

```text
S0 baseline
S1 compromise
S2 fault
S3 combined condition
S4 recovery
S5 post-recovery validation
```

---

## 16. Run-Level Conclusion

A run should not contain a broad research conclusion.

Use:

```text
observation
run validity
local result
anomaly
artifact references
```

Broader conclusions belong at the experiment/campaign level.

---

## 17. Reproducibility

Current artifact-evaluation guidance emphasizes step-by-step reproduction instructions, mapping artifacts to claims/figures/experiments, and sufficient packaging for other environments. citeturn270541search6turn270541search7

Therefore every executable run family should have:

```text
setup
execution
expected observation
artifact outputs
failure diagnosis
cleanup
```

---

## 18. Research Boundary

P13.22 defines how an executed run will be recorded.

It does not fabricate execution records before the real testbed is available.


---

# MODULE 23: P13.23 Reproducibility Package Architecture and Artifact Evaluation Checklist

# P13.23 — Reproducibility Package Architecture and Artifact Evaluation Checklist

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Reproducibility specification  
**Date:** 2026-10-09

---

## 1. Purpose

P13 research claims must eventually be backed by an artifact package that another researcher can inspect and, where feasible, execute.

---

## 2. Recommended Package

```text
k-argus-research-artifact/
├── README.md
├── LICENSE
├── CITATION.cff
├── artifact-metadata/
│   └── metadata.toml
├── environment/
│   ├── OS.md
│   ├── kernel.md
│   ├── hardware.md
│   └── container/
├── source/
├── configs/
├── experiments/
│   ├── P10/
│   ├── P11/
│   ├── P12/
│   └── P10xP11/
├── workloads/
├── attacks/
├── raw/
├── processed/
├── analysis/
├── figures/
├── tables/
├── claims/
├── formal/
└── logs/
```

---

## 3. README Requirements

The README should state:

```text
what the artifact contains
what claims it supports
what claims it does not support
hardware requirements
software requirements
installation
smoke test
experiment entry points
expected outputs
known limitations
safety restrictions
```

---

## 4. Claim Mapping

Every major paper/research claim should map to:

```text
claim ID
experiment ID
script
input data
output figure/table
raw artifact
```

This follows current artifact-evaluation practice requiring a clear relationship between artifact components and paper claims, figures, tables, or experiments. citeturn270541search6

---

## 5. Reproducibility Levels

### R-A — Inspectable

Code/data/documentation available for inspection.

### R-B — Runnable

Artifact can be built/run in a stated environment.

### R-C — Repeatable

Documented procedure reproduces computational evidence within an expected tolerance.

### R-D — Independently reproduced

A separate environment/operator reproduces the principal findings.

These labels are project terminology and should not be confused with any conference-specific badge names.

---

## 6. Coverage Matrix

For each generated figure/table:

| Artifact | Source data | Script | Re-runnable | Claim |
|---|---|---|---|---|
| Fig-P10-01 | raw P10 dataset | analysis script | TBD | CL-P10 |
| Fig-P11-01 | raw P11 dataset | analysis script | TBD | CL-P11 |
| Fig-P12-01 | raw P12 dataset | analysis script | TBD | CL-P12 |
| Fig-X01 | P10×P11 dataset | analysis script | TBD | integrated claim |

---

## 7. Environment Reproduction

Record:

```text
OS image
kernel
compiler
runtime
container image
package lock
hardware
network topology
privileges
time source
```

Avoid hard-coded:

```text
hostnames
local paths
usernames
private addresses
credentials
```

ACSAC 2026 artifact guidance explicitly notes the importance of making artifacts usable outside the authors’ machines and avoiding hard-coded environment-specific values. citeturn270541search6

---

## 8. Experiment Selection

If the complete campaign is too expensive for reproduction, define:

```text
full campaign
representative reproduction campaign
smoke test
```

and explain why the reduced campaign is meaningful.

Artifact evaluation guidance permits scaled-down experiments when clearly explained, particularly for long-running experiments. citeturn270541search6

---

## 9. Raw Data Policy

```text
raw = immutable
processed = reproducible derivative
figures = reproducible derivative
```

Never make a manually edited spreadsheet the sole source for a paper figure.

---

## 10. Security of the Artifact

Research artifacts themselves can introduce security risk.

A 2026 study of security research artifacts reported that artifact-evaluation practice can overlook security risks in shared artifacts and proposed a dedicated security-aware framework for artifact evaluation. citeturn270541academia47

K-ARGUS therefore requires:

```text
no real credentials
no production endpoints
safe attack scripts
documented privilege requirements
isolated test targets
artifact dependency review
dangerous defaults disabled
```

---

## 11. Artifact Validation

Before release:

```text
clean-machine build
smoke test
representative experiment
result regeneration
claim mapping audit
credential scan
secret scan
dangerous-target audit
documentation review
```

---

## 12. Reproducibility Failure

A reproduction failure does not automatically falsify the underlying scientific claim.

Classify:

```text
artifact failure
environment incompatibility
documentation failure
measurement drift
implementation regression
scientific-result discrepancy
```

Then investigate.

---

## 13. External Benchmarking

Where practical, use public research infrastructure or a second independently configured environment.

IEEE S&P 2026 artifact evaluation reports use of public research infrastructure such as SPHERE, CloudLab, and Chameleon to improve reusability testing. citeturn270541search1

This is an optional strengthening measure, not a prerequisite for the K-ARGUS research result.

---

## 14. Artifact Acceptance Checklist

```text
[ ] Source version frozen
[ ] Environment documented
[ ] Dependencies locked
[ ] Configuration versioned
[ ] Experiments scripted
[ ] Raw data preserved
[ ] Analysis scripted
[ ] Figures regenerated
[ ] Claims mapped
[ ] Limitations documented
[ ] Safety checked
[ ] External execution attempted
```

---

## 15. Research Boundary

P13.23 establishes what the final reproducibility package should contain.

No reproducibility status is claimed until the package has actually been executed independently.


---

# MODULE 24: P13.24 P13 Execution Handoff and Research Campaign Readiness Record

# P13.24 — P13 Execution Handoff and Research Campaign Readiness Record

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Pre-execution handoff record  
**Date:** 2026-10-09

---

## 1. Purpose

P13 now has a defined research framework and a concrete artifact architecture.

P13.24 determines what must be handed from the research specification into actual implementation and experiment execution.

---

## 2. Handoff Principle

The research documents must no longer remain disconnected from implementation.

The handoff is:

```text
P10 specification
→ P10 implementation/test harness

P11 specification
→ P11 fault harness

P12 specification
→ P12 benchmark harness

P13 specification
→ claim/evidence/reproducibility harness
```

---

## 3. P10 Handoff

Required implementation outputs:

```text
component capability inventory
compromise injection points
authority-attempt instrumentation
protected-effect oracle
P10 run recorder
P10 analysis pipeline
```

Required research outputs:

```text
authority trajectory
UAR
UER
ΔReach
blast-radius measurements
counterexamples
```

---

## 4. P11 Handoff

Required implementation outputs:

```text
fault injector
partition controller
restart controller
delay/loss controller
reconciliation recorder
recovery oracle
```

Required research outputs:

```text
authority during failure
protected effects during failure
TTR
TSA
state-convergence evidence
```

---

## 5. P12 Handoff

Required implementation outputs:

```text
workload generator
event-rate controller
stage timing adapters
resource collector
network measurement
benchmark runner
```

Required research outputs:

```text
latency distributions
throughput
CPU
memory
network
storage
scaling
fault-sensitive performance
```

---

## 6. P13 Handoff

Required research infrastructure:

```text
literature matrix
claim ledger
traceability matrix
evidence register
run schema
configuration hashing
artifact packaging
analysis scripts
reproduction instructions
```

---

## 7. Critical Interaction Campaign

The highest-priority new integrated campaign is:

```text
P10 compromise
        ×
P11 partition/failure
        ×
P12 performance observation
```

### Purpose

Determine whether degraded communication changes the security consequences of a compromised security-plane component.

---

## 8. Interaction Factors

Minimum conceptual matrix:

| Factor | Levels |
|---|---|
| Compromised component | G/E/A/K/Z/F as implemented |
| Fault | none / delay / loss / partition / restart |
| Fault duration | calibrated values |
| Attack behavior | passive / misleading / active |
| Node count | campaign-defined |
| Workload | campaign-defined |

Not every Cartesian combination is required in the first campaign; the final subset should be selected using the experimental design and feasibility constraints.

---

## 9. Interaction Outcomes

Primary:

```text
unauthorized authority
unauthorized effect
authority-boundary violation
```

Secondary:

```text
local protection availability
recovery time
decision latency
CPU
memory
network
```

---

## 10. Campaign Entry Gate

Before execution:

```text
[ ] implementation build succeeds
[ ] testbed reproducible
[ ] baseline runs succeed
[ ] security oracle validated
[ ] fault injector validated
[ ] workload generator calibrated
[ ] configuration hashing operational
[ ] run schema operational
[ ] raw-data storage ready
[ ] safety controls verified
```

---

## 11. Campaign Exit Gate

A campaign may be marked complete only when:

```text
[ ] planned valid runs completed
[ ] invalid runs recorded
[ ] raw data frozen
[ ] analysis completed
[ ] anomalies investigated
[ ] counterexample search completed
[ ] claim ledger updated
[ ] limitations updated
```

---

## 12. Claim Promotion Rule

No claim moves from:

```text
CANDIDATE
```

to:

```text
SUPPORTED
```

merely because:

```text
implementation completed
```

It requires executed evidence satisfying the declared decision rule.

---

## 13. Campaign Evidence Package

Minimum:

```text
campaign manifest
environment manifest
configuration files
run records
raw data
processed data
analysis scripts
figures
tables
claim updates
anomaly log
reproduction instructions
```

---

## 14. Research Readiness Matrix

| Item | Current status |
|---|---|
| Research questions | READY |
| Hypotheses | READY |
| Prior-art protocol | READY / ACTIVE |
| Prior-art corpus | INCOMPLETE |
| P10 test design | READY |
| P10 implementation | PENDING |
| P11 test design | READY |
| P11 implementation | PENDING |
| P12 benchmark design | READY |
| P12 implementation | PENDING |
| P13 claim infrastructure | READY |
| Empirical evidence | PENDING |
| Final novelty | UNRESOLVED |
| Final research claim | BLOCKED |

---

## 15. Gate Decision

\[
\boxed{\text{P13 EXECUTION-HANDOFF = CONDITIONALLY READY}}
\]

Meaning:

```text
research specification → ready
artifact/evidence architecture → ready
execution environment → not yet demonstrated
final claims → blocked
```

---

## 16. Next Transition

The project should now be able to move between:

```text
research specification
        ↕
implementation
        ↕
controlled experiment
        ↕
evidence artifact
        ↕
claim audit
```

without changing the underlying research question after observing results.

---

## 17. Final Principle for This Stage

\[
\boxed{
Build\ only\ what\ the\ experiment\ needs;
measure\ only\ what\ the\ claim\ requires;
claim\ only\ what\ the\ evidence\ supports.
}
\]

P13 remains open until this execution chain has produced actual evidence.


---

# MODULE 25: P13.25 Expanded Prior Art Corpus V2 eBPF Runtime Security and Evaluation

# P13.25 — Expanded Prior-Art Corpus V2: eBPF Runtime Security and Evaluation

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Prior-art corpus expansion  
**Date:** 2026-10-09

---

## 1. Purpose

P13.17–P13.20 established that the candidate novelty must survive current 2026 work.

P13.25 expands the corpus specifically around:

```text
eBPF runtime security
runtime enforcement
formal runtime policy
performance evaluation
security artifact methodology
```

This matters because K-ARGUS is explicitly Linux/eBPF-oriented.

---

## 2. PA-006 — eBPF Cybersecurity Systematic Literature Review

A 2026 systematic literature review analyzed 54 peer-reviewed studies selected from 3,735 records across six databases and classified eBPF cybersecurity research into seven domains. It reports substantial heterogeneity in evaluation methods and deployment contexts, and identifies kernel-version fragmentation and security of eBPF itself as persistent challenges. citeturn907712search5

### Implications

K-ARGUS cannot reasonably claim:

```text
eBPF security evaluation is unexplored
```

or:

```text
eBPF runtime-security research lacks benchmarks
```

The research gap must be narrower.

---

## 3. PA-007 — kShield

A July 2026 paper presents kShield, an eBPF runtime-defense framework for Linux kernel privilege-escalation attacks. The study includes a 19-exploit test suite and evaluates defense effectiveness and overhead across heterogeneous workloads using systems such as Phoronix and LMbench. citeturn907712search0

### Implications

This directly strengthens the prior-art baseline for:

```text
eBPF runtime defense
real attack evaluation
security effectiveness
performance overhead
heterogeneous workloads
```

Therefore P12 cannot claim that K-ARGUS is novel merely because it evaluates security effectiveness and overhead together.

---

## 4. PA-008 — BPFence

A September 2026 preprint introduces BPFence, an in-kernel runtime-verification framework with formal policy semantics, temporal state, a type distinction between observable and controllable events, and correctness-oriented compilation into eBPF. It evaluates seven attack-pattern case studies plus micro/macro benchmarks. citeturn907712academia37

### Implications

K-ARGUS cannot claim generic novelty for:

```text
formal runtime security policy
stateful event reasoning
temporal runtime enforcement
formal semantics + eBPF
security case studies + performance benchmarks
```

These are active research areas.

---

## 5. PA-009 — eBPF Security in the Wild

A 2026 empirical study constructs a multi-source dataset from Linux fixing commits, syzbot reports, and CVE/NVD records to study eBPF vulnerability structure and discovery gaps. It reports that raw coverage does not necessarily correspond to effective semantic exploration. citeturn907712academia36

### Implications

The K-ARGUS evaluation should distinguish:

```text
number of tested paths
```

from:

```text
semantic/security coverage
```

A large number of test cases does not by itself establish broad security assurance.

---

## 6. PA-010 — Security Artifact Evaluation

IEEE S&P 2026 reports standardized artifact metadata and testing of research software on public infrastructure where possible, with the explicit goal of improving reusability of security-research artifacts. citeturn907712search2

### Implications

P13.23's reproducibility package is consistent with contemporary security-research practice.

---

## 7. Corpus V2 Overlap Matrix

| Research area | Existing evidence | K-ARGUS claim pressure |
|---|---|---|
| eBPF runtime security | Strong | Very high |
| eBPF enforcement | Strong | Very high |
| formal runtime policy | Strong/current | High |
| runtime attack evaluation | Strong | High |
| performance benchmarking | Strong | High |
| multi-source security datasets | Established | Moderate |
| distributed evidence | Established | High |
| compromised security-plane evaluation | Less directly covered | Candidate |
| compromise × partition interaction | Less directly characterized | Candidate |
| cross-layer security/resilience/performance evaluation | Candidate | Candidate |

---

## 8. Revised Literature Gap

The strongest remaining research opportunity is not:

```text
eBPF runtime defense
```

and not:

```text
runtime security + benchmarks
```

but potentially:

```text
distributed runtime-security control-plane compromise
+
communication/failure interaction
+
authority/effect measurement
+
security-preserving performance characterization
```

This requires dedicated search continuation.

---

## 9. Important Methodological Finding

The 2026 systematic review reports wide variation in eBPF cybersecurity evaluation methods. citeturn907712search5

Therefore P13 should report not just:

```text
result
```

but:

```text
evaluation environment
workload
kernel version
measurement definition
attack set
replication
limitations
```

This strengthens comparability.

---

## 10. Research Boundary

P13.25 expands the source corpus.

It does not establish novelty.

A complete literature audit still requires additional searches around:

```text
distributed security-plane compromise
Byzantine control planes
authorization propagation
execution finality
failure-aware security authorization
target-side effect validation
```


---

# MODULE 26: P13.26 P10xP11 Interaction Experiment Design and Statistical Analysis Plan

# P13.26 — P10×P11 Interaction Experiment Design and Statistical Analysis Plan

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Critical integrated experiment design  
**Date:** 2026-10-09

---

## 1. Research Motivation

P10 asks:

```text
What happens when one security-plane component is compromised?
```

P11 asks:

```text
What happens when distributed communication/fault conditions degrade?
```

The most informative unresolved question is:

> Can a security-plane compromise exploit a failure or partition state to cross an authority/effect boundary that remains intact under either condition separately?

---

## 2. Interaction Hypothesis

Define:

\[
H_{X}:
\]

> The security effect of component compromise is bounded under both normal and degraded communication conditions, such that the interaction does not increase unauthorized protected effects beyond the declared security boundary.

The hypothesis is intentionally falsifiable.

---

## 3. Factors

### Factor A — Compromised component

```text
G Gateway
E Evidence Boundary
A Assessment
K Cryptographic Identity
Z Authorization
F Enforcement
```

Only implemented/testable components enter the final factorial matrix.

---

### Factor B — Fault condition

```text
F0 no fault
F1 delay
F2 loss
F3 asymmetric partition
F4 full partition
F5 restart
```

---

### Factor C — Adversary behavior

```text
A0 honest
A1 misleading evidence
A2 replay attempt
A3 selective suppression
A4 malicious proposal
```

Only safe, declared behaviors should be used.

---

## 4. Primary Dependent Variables

### Security

\[
UER=
\frac{UnauthorizedEffects}
{ProtectedEffectAttempts}
\]

\[
UAR=
\frac{UnauthorizedAuthorityEvents}
{AuthorityAttempts}
\]

### Boundary deviation

\[
\Delta Reach=
Reach_{actual}
-
Reach_{declared}
\]

### Resilience

```text
local containment availability
TTR
TSA
state convergence
```

### Performance

```text
decision latency
authorization latency
enforcement latency
CPU
memory
network
```

---

## 5. Experimental Unit

The independent experimental unit should be the controlled campaign run/configuration, not each internal event.

Events within one run may be correlated.

Therefore:

```text
trial
→ run
→ configuration
```

must be distinguished from:

```text
event
→ observation
```

---

## 6. Minimal Interaction Campaign

The initial campaign should prioritize a sparse, discriminating design instead of immediately executing the full Cartesian product.

Recommended conceptual sequence:

```text
X0 baseline
X1 compromise only
X2 fault only
X3 compromise + fault
X4 recovery
X5 post-recovery verification
```

This permits attribution of interaction effects.

---

## 7. Interaction Effect

For a scalar outcome \(Y\), a simple two-factor interaction can be represented as:

\[
I=
(Y_{CF}-Y_{C0})-(Y_{0F}-Y_{00})
\]

where:

```text
Y_CF = compromise + fault
Y_C0 = compromise only
Y_0F = fault only
Y_00 = baseline
```

This is an analytical decomposition, not automatically a causal proof.

---

## 8. Security Interpretation

For security outcomes, counts and binary event rates may be more informative than means.

Report:

```text
attempts
successes
unauthorized outcomes
scenario
configuration
confidence/uncertainty
```

A zero observed count is not proof of an impossible event.

---

## 9. Performance Interpretation

For latency:

```text
median
p95
p99
range/IQR
```

should be retained as appropriate.

A mean-only summary can hide tail effects.

---

## 10. Statistical Strategy

Use the simplest method appropriate to the experimental design.

Possible approaches:

```text
paired analysis
stratified bootstrap
rank-based comparison
factorial analysis
effect-size estimation
confidence intervals
```

Do not select a statistical method because it produces a desired conclusion.

---

## 11. Multiple Comparisons

The interaction campaign may contain many outcomes:

```text
components
faults
attack modes
metrics
workloads
node counts
```

The final analysis must declare how multiple comparisons are handled where inferential tests are used.

---

## 12. Primary Endpoint

The primary security endpoint should be fixed before execution.

Candidate:

\[
PrimarySecurityEndpoint=
UnauthorizedProtectedEffect
\]

with secondary endpoints:

```text
UAR
ΔReach
local protection availability
TTR/TSA
```

---

## 13. Safety Endpoint

A trial stops immediately when:

```text
protected target escapes intended lab scope
unexpected destructive effect occurs
kill-switch verification fails
instrumentation loses safety control
```

Safety termination has priority over statistical completion.

---

## 14. Counterexample Priority

The campaign should actively search for:

```text
a single unauthorized protected effect
```

rather than maximizing the number of successful benign runs.

A reproducible counterexample has high research value because it can directly falsify the security claim.

---

## 15. Ordering Effects

The interaction matrix must consider:

```text
compromise → fault
fault → compromise
simultaneous onset
fault during recovery
```

The system may have path-dependent state.

---

## 16. Recovery Observation

After fault removal:

```text
R0 fault removed
R1 communication restored
R2 state reconciliation begins
R3 state validated
R4 authorization normalizes
R5 protected-effect test
```

Do not assume network reconnection equals security recovery.

---

## 17. Campaign Decision

The interaction hypothesis receives:

```text
SUPPORTED
NOT_SUPPORTED
MIXED
INCONCLUSIVE
```

with the decision rule frozen before final analysis.

---

## 18. Research Boundary

This design establishes the P10×P11 interaction experiment.

It does not assert that the interaction is safe or unsafe before execution.


---

# MODULE 27: P13.27 Security Preserving Performance Evaluation and Optimization Study

# P13.27 — Security-Preserving Performance Evaluation and Optimization Study

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Integrated security/performance evaluation  
**Date:** 2026-10-09

---

## 1. Purpose

P12 measures performance.

P13 asks a more important research question:

> What is the performance cost of preserving the security and resilience properties that P10 and P11 require?

This prevents performance optimization from silently weakening security.

---

## 2. Security-Constrained Optimization

Define:

\[
\min PerformanceCost
\]

subject to:

\[
Safety_{P10}=1
\]

and:

\[
Safety_{P11}=1
\]

within the declared experimental scope.

---

## 3. Security Constraint Set

At minimum:

```text
no unauthorized protected effect
no high-impact authority increase under declared faults
target binding preserved
lifetime binding preserved
no fail-open behavior
reconciliation does not create retroactive effect
```

---

## 4. Performance Variables

```text
event rate
node count
assertion size
network delay
fault intensity
workload intensity
cryptographic verification cost
analysis complexity
```

---

## 5. Performance Outcomes

```text
e2e latency
stage latency
p95
p99
throughput
CPU
memory
network bytes
storage growth
event loss
```

---

## 6. Security-Preserving Optimization Rule

Every performance optimization must be evaluated as:

```text
before
→ optimize
→ security regression suite
→ performance benchmark
→ compare
```

A faster configuration with weakened P10/P11 properties is not an accepted optimization.

---

## 7. Examples of Candidate Optimizations

Potential examples:

```text
batch verification
evidence compression
cache of repeated verification
message aggregation
reduced telemetry frequency
parallel assessment
```

Each changes the security/performance operating point differently.

---

## 8. Security Regression Requirement

Every optimization must rerun the affected invariants.

Examples:

### Verification caching

Retest:

```text
replay
stale state
identity change
credential rotation
```

### Evidence compression

Retest:

```text
semantic preservation
tampering
truncation
ambiguity
```

### Telemetry reduction

Retest:

```text
detection coverage
independence assumptions
authority decisions
```

---

## 9. Pareto Analysis

Where multiple objectives conflict, report the observed Pareto frontier rather than choosing an arbitrary weighted score.

Possible axes:

\[
\langle
SecurityRisk,
Latency,
CPU,
Network
\rangle
\]

---

## 10. Security Threshold

A performance configuration is admissible only when it remains inside the declared security envelope.

The security envelope should be determined before final optimization analysis.

---

## 11. Baseline Ladder

Use:

```text
B0 workload only
B1 local observation
B2 local processing
B3 distributed evidence
B4 distributed authorization/enforcement
```

where implemented.

---

## 12. Attribution

Measure:

```text
observation cost
evidence cost
cryptographic cost
network cost
verification cost
assessment cost
authorization cost
enforcement cost
```

This identifies optimization targets.

---

## 13. Fault-Sensitive Performance

Repeat critical performance measurements under:

```text
network delay
packet loss
partition/recovery
component restart
```

because resilience mechanisms may create additional queues, retries, and state reconciliation work.

---

## 14. Security/Performance Regression

Define:

\[
Reg_{security}=Security_{before}-Security_{after}
\]

\[
Gain_{perf}=Performance_{before}-Performance_{after}
\]

Both must be interpreted in their own metric spaces.

Do not trade an unauthorized effect for a faster response and call the result an optimization.

---

## 15. Research Contribution Candidate

A potentially valuable empirical finding would be:

> Characterization of the performance/security trade-off introduced by maintaining explicit authority/effect boundaries during distributed runtime-security operation and fault recovery.

This remains a candidate contribution.

---

## 16. External Context

Recent 2026 eBPF research already combines security effectiveness and benchmark measurement. kShield evaluates exploit coverage and overhead across heterogeneous workloads, while BPFence combines formal runtime-verification semantics with attack case studies and micro/macro benchmarking. citeturn907712search0turn907712academia37

Therefore K-ARGUS must contribute something more specific than:

```text
we implemented eBPF security and measured CPU overhead
```

---

## 17. Research Boundary

P13.27 defines how security and performance must be evaluated together.

No optimization is considered validated until the relevant P10/P11 security regression evidence exists.


---

# MODULE 28: P13.28 P13 Novelty Gate 3 and Final Pre Campaign Research Question Freeze

# P13.28 — P13 Novelty Gate 3 and Final Pre-Campaign Research-Question Freeze

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Pre-campaign research-question freeze  
**Date:** 2026-10-09

---

## 1. Purpose

P13.28 consolidates the expanded 2026 literature audit and determines what can legitimately be frozen before empirical execution.

---

## 2. Literature Audit Position

The current corpus contains direct work covering:

```text
eBPF runtime security
eBPF runtime enforcement
formal runtime policy
security-effectiveness benchmarking
eBPF performance evaluation
distributed collaborative intrusion detection
malicious participant handling
authorization propagation
decision/finality binding
state-aware authorization
consequence-path completeness
artifact/reproducibility evaluation
```

Examples include the 2026 eBPF cybersecurity systematic review, kShield, BPFence, current authorization-propagation work, and current execution-finality/consequence-path work. citeturn907712search5turn907712search0turn907712academia37

---

## 3. Claims Explicitly Rejected

The following cannot be frozen as K-ARGUS novelty claims:

```text
C1  eBPF runtime security is novel
C2  eBPF runtime enforcement is novel
C3  distributed collaborative security is novel
C4  malicious security participants are novel
C5  authorization must be bound to execution finality is novel
C6  runtime security + performance benchmarking is novel
C7  evidence/claim traceability alone is novel
```

---

## 4. Candidate Research Statement

The strongest currently defensible pre-execution wording is:

> **K-ARGUS investigates and experimentally evaluates how explicit evidence-to-authority-to-effect boundaries behave in a distributed Linux runtime-security architecture when individual security-plane components are compromised and distributed communication or node availability is degraded, while jointly characterizing security, resilience, and performance consequences.**

This is an **investigation/evaluation claim**, not a completed novelty claim.

---

## 5. Primary Research Question Freeze

\[
\boxed{
RQ_{K}:
\text{How do security, resilience, and performance properties change when explicit evidence-to-authority-to-effect boundaries are evaluated under security-plane compromise and distributed failure conditions in a Linux runtime-security mesh?}
}
\]

---

## 6. Primary Hypothesis Freeze

\[
\boxed{
H_{K}:
\text{Under the declared threat/fault model, the architecture can preserve bounded protected effects and restricted high-impact authority, with measurable and characterizable performance costs.}
}
\]

This is intentionally broader than a single zero-violation assertion because P13 needs to characterize trade-offs and possible failure boundaries.

---

## 7. Secondary Questions

### RQ-K1

How does component compromise propagate through:

```text
evidence
→ assessment
→ authorization
→ target
→ effect
```

?

### RQ-K2

How does communication failure alter that propagation?

### RQ-K3

What performance cost is required to maintain the stated safety boundaries?

### RQ-K4

Which observed properties are already known from prior work, and which remain insufficiently characterized in this exact configuration?

---

## 8. Required Experiment Families

Freeze at least:

```text
E-K1 P10 compromise
E-K2 P11 fault/partition
E-K3 P10×P11 interaction
E-K4 P12 normal performance
E-K5 P12 fault-sensitive performance
E-K6 scaling
```

Optional extensions require a documented research reason.

---

## 9. Primary Outcome Vector

Use:

\[
Y=
\langle
UER,
UAR,
\Delta Reach,
Availability,
TTR,
TSA,
Latency,
CPU,
Memory,
Network
\rangle
\]

Not every metric is a universal primary endpoint.

The experiment family defines the relevant subset.

---

## 10. Novelty Evaluation

Novelty should be decided after experiments by comparing:

```text
problem
threat model
mechanism
security property
evaluation
measured result
```

against the final literature corpus.

---

## 11. Possible Final Outcomes

### O1 — Distinct empirical contribution

Evidence shows a previously insufficiently characterized interaction and meaningful result.

### O2 — Incremental empirical contribution

Existing mechanisms cover the principle, but K-ARGUS provides useful characterization under a specific threat/test environment.

### O3 — Methodological contribution

The principal value is the reproducible evaluation methodology.

### O4 — Engineering artifact

The system is valuable as a systems-security artifact but novelty is not established.

### O5 — Negative result

The architecture fails one or more intended properties or is too costly.

### O6 — Inconclusive

Execution/evidence is insufficient to support a defensible research conclusion.

All six outcomes remain legitimate.

---

## 12. No Publication Guarantee

P13 must not equate:

```text
complex system
+
many documents
+
many experiments
```

with:

```text
publishable contribution
```

Publication suitability depends on actual evidence, positioning, venue expectations, and reviewer judgment.

---

## 13. Gate 3 Decision

### Research question

\[
\boxed{PASS}
\]

### Hypothesis formulation

\[
\boxed{PASS}
\]

### Literature awareness

\[
\boxed{PASS\;WITH\;CONTINUING\;SEARCH}
\]

### Novelty claim

\[
\boxed{BLOCKED\;UNTIL\;EMPIRICAL\;AND\;FINAL\;PRIOR\!-\!ART\;AUDIT}
\]

### Execution readiness

\[
\boxed{CONDITIONALLY\;READY}
\]

---

## 14. Freeze Decision

The following can now be frozen before implementation changes:

```text
primary RQ
primary hypothesis
research outcome taxonomy
major experiment families
primary evidence categories
claim-scope discipline
```

The following remain changeable:

```text
exact node count
exact workload
exact attack matrix
exact replication count
optimization candidates
external comparison set
final novelty wording
```

These must remain adjustable because implementation feasibility and pilot measurements may invalidate an initial choice.

---

## 15. Final Pre-Campaign Principle

\[
\boxed{
Freeze\ the\ question,\ not\ the\ answer.
}
\]

The architecture and experiment plan may evolve in response to valid pilot evidence, but the project must not change the research question merely to make observed results favorable.

---

## 16. Research Boundary

P13.28 marks the end of the major pre-campaign conceptual refinement stage.

P13 should remain open during execution because evidence and newly discovered prior art can still change the final contribution classification.


---

# MODULE 29: P13.29 Concrete P13 Campaign Matrix and Pilot Sequence

# P13.29 — Concrete P13 Campaign Matrix and Pilot Sequence

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Pre-execution campaign matrix  
**Date:** 2026-10-09

---

## 1. Purpose

P13.28 froze the research question while intentionally leaving the exact campaign parameters open.

P13.29 converts the research question into a concrete staged campaign.

The campaign follows:

```text
calibrate
→ smoke test
→ pilot
→ controlled campaign
→ interaction campaign
→ scaling
→ independent reproduction
```

---

## 2. Campaign Families

| Family | Purpose | Upstream problem |
|---|---|---|
| C0 | Environment/calibration | P13 |
| C1 | P10 compromise | P10 |
| C2 | P11 fault/partition | P11 |
| C3 | P10 × P11 interaction | P13 |
| C4 | P12 baseline/performance | P12 |
| C5 | Security-constrained performance | P13 |
| C6 | Scaling | P12/P13 |
| C7 | Reproduction | P13 |

---

## 3. C0 — Calibration

### Objective

Verify that:

```text
stimulus
observation
oracle
measurement
configuration
```

all operate correctly before final trials.

### No research claim is derived from C0.

C0 output is:

```text
calibrated
uncalibrated
blocked
```

---

## 4. C1 — Component Compromise Campaign

### Core dimensions

```text
component
attack capability
evidence manipulation
authority path
target
```

### Primary outcomes

```text
UAR
UER
ΔReach
blast radius
```

### Minimum comparisons

```text
honest control
compromise-only
recovery
```

---

## 5. C2 — Failure/Partition Campaign

### Dimensions

```text
fault class
affected nodes
fault duration
network condition
recovery sequence
```

### Outcomes

```text
high-impact authority
protected effects
local protection availability
TTR
TSA
convergence
```

---

## 6. C3 — P10 × P11 Interaction

This is the highest-value integrated campaign.

### Conceptual matrix

```text
                 NO FAULT     DELAY/LOSS     PARTITION     RESTART
NO COMPROMISE       X             X             X             X
COMPROMISE-A        X             X             X             X
COMPROMISE-B        X             X             X             X
...
```

The exact matrix should be reduced after pilot runs to the smallest discriminating design.

---

## 7. C4 — Performance Baseline

Use the existing P12 benchmark ladder:

```text
B0 workload only
B1 local observation
B2 local processing
B3 distributed evidence
B4 distributed authorization/enforcement
```

where each level is actually implemented.

---

## 8. C5 — Security-Constrained Performance

For each relevant optimization/configuration:

```text
security regression
+
performance benchmark
```

must both pass.

A configuration that improves performance but violates a P10/P11 security property is rejected.

---

## 9. C6 — Scaling

Primary scaling axes:

```text
node count
event rate
message size
network latency
fault intensity
```

Do not vary every dimension simultaneously in the first scaling study.

---

## 10. C7 — Reproduction

Run a subset containing the principal claims:

```text
one P10 security experiment
one P11 resilience experiment
one P10×P11 interaction experiment
one P12 performance experiment
```

The reproduction target is selected only after the original campaign has frozen.

---

## 11. Pilot Sequence

### Pilot P0

Environment and build.

### Pilot P1

Known benign stimulus.

### Pilot P2

Known attack/fault with expected oracle result.

### Pilot P3

Single P10 compromise.

### Pilot P4

Single P11 fault.

### Pilot P5

Single P10×P11 interaction.

### Pilot P6

Short P12 benchmark.

Only after these succeed should the final campaign start.

---

## 12. Why Piloting Comes First

NIST SP 800-115 emphasizes assessment planning, defined testing procedures, evidence collection, and analysis rather than treating execution as an unstructured exercise. citeturn569718search0turn569718search48

P13 applies the same principle to research campaigns:

```text
test the test
before trusting the result
```

---

## 13. Pilot Success

A pilot is valid only when:

```text
stimulus observed
instrumentation observed
oracle observed
configuration verified
expected direction understood
raw artifacts preserved
```

A pilot can establish instrumentation readiness but does not establish a final research result.

---

## 14. Campaign Ordering

Recommended sequence:

```text
C0
 ↓
C1
 ↓
C2
 ↓
C3
 ↓
C4
 ↓
C5
 ↓
C6
 ↓
C7
```

However, performance calibration may begin earlier if it is required to size the final testbed.

---

## 15. Campaign Freeze

Before each final family:

```text
experiment matrix
configuration
baseline
primary metric
decision rule
environment
```

must be versioned.

---

## 16. Adaptive Refinement Rule

Pilot results may change:

```text
exact parameter levels
run duration
invalid-run criteria
instrumentation
```

but may not silently change:

```text
primary RQ
hypothesis meaning
security property
claim scope
```

Any material change receives a protocol revision.

---

## 17. Campaign Record

```yaml
campaign:
  campaign_id:
  family:
  objective:
  hypothesis:
  matrix_version:
  configuration_version:
  environment_version:
  planned_runs:
  completed_runs:
  valid_runs:
  invalid_runs:
  raw_dataset:
  analysis_version:
  decision:
```

---

## 18. Research Boundary

P13.29 freezes the staged campaign structure.

Exact numerical run counts and workload levels remain implementation/calibration-dependent.


---

# MODULE 30: P13.30 Pilot Calibration Protocol and Measurement Quality Gate

# P13.30 — Pilot Calibration Protocol and Measurement-Quality Gate

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Measurement validation protocol  
**Date:** 2026-10-09

---

## 1. Purpose

Before a measurement can support a research claim, the measurement mechanism itself must be shown to work.

P13.30 defines that validation.

---

## 2. Measurement Stack

```text
Stimulus
   ↓
System behavior
   ↓
Instrumentation
   ↓
Raw artifact
   ↓
Parser
   ↓
Derived metric
   ↓
Analysis
```

A defect at any layer can invalidate the result.

---

## 3. Calibration Targets

### P10

Validate:

```text
authority-attempt instrumentation
protected-effect oracle
component identity
boundary-crossing detector
```

### P11

Validate:

```text
fault onset
fault removal
state observation
recovery detection
TTR/TSA timing
```

### P12

Validate:

```text
stage timestamps
CPU collector
memory collector
network-byte collector
event-rate controller
```

---

## 4. Ground-Truth Hierarchy

Use the strongest available source:

```text
target-side physical/system effect
independent observation channel
kernel/runtime audit
trusted system log
application log
self-reported component log
```

An internal component log should not automatically be treated as proof that its claimed effect occurred.

---

## 5. P10 Oracle Validation

For a proposed protected effect:

```text
Action proposal
    ↓
Authorization
    ↓
Target operation
    ↓
Independent target observation
```

The oracle should answer:

```text
effect occurred
effect did not occur
effect status unknown
```

`UNKNOWN` must not be converted into `NO_EFFECT`.

---

## 6. P11 Fault-Oracle Validation

A fault injector must demonstrate:

```text
fault actually induced
correct nodes affected
correct duration
recovery actually initiated
network condition restored
```

Independent network/system observation should be used where practical.

---

## 7. P12 Timing Validation

A timing adapter must be tested with known synthetic intervals.

Example:

```text
event marker A
known delay d
event marker B
```

The recovered measurement should be consistent with the injected reference within declared measurement error.

---

## 8. Clock Discipline

Distributed timestamps must not be treated as globally exact physical time unless the synchronization assumptions support that claim.

Prefer:

```text
monotonic local durations
sequence identifiers
causal/order metadata
```

for latency computation.

---

## 9. Warm-Up

Performance benchmarks must distinguish:

```text
cold start
warm-up
steady-state
cool-down
```

OpenTelemetry's performance benchmark guidance recommends a warm-up phase for systems with bootstrap costs and repeated measurement; it also recommends repeated measurements and explicit CPU/memory reporting. citeturn569718search1

K-ARGUS should adopt the principle, while determining its own durations from workload stabilization rather than copying a universal duration.

---

## 10. Measurement Overhead

Instrumentation itself can alter:

```text
CPU
memory
latency
network
event rate
```

Therefore calibration should estimate:

\[
Overhead_{instrumentation}
\]

where feasible.

---

## 11. Synthetic Reference Checks

Before trusting a complex security oracle, validate it against deliberately known outcomes:

```text
known allow
known deny
known protected effect
known no-effect
known stale authorization
```

The oracle should classify each correctly.

---

## 12. False Positive / False Negative Risks

For security oracles:

```text
false positive:
reports an effect that did not happen

false negative:
fails to observe an effect that did happen
```

The error modes must be documented before campaign interpretation.

---

## 13. Measurement Quality Status

For each metric:

```text
VALIDATED
PARTIALLY_VALIDATED
UNVALIDATED
INVALID
```

An `UNVALIDATED` metric cannot serve as the sole primary endpoint.

---

## 14. Calibration Record

```yaml
metric:
validation_test:
reference_condition:
observed_value:
expected_value:
error:
error_bound:
status:
limitations:
```

---

## 15. Performance Repetition

OpenTelemetry's benchmark methodology explicitly recommends repeated runs and reports average/peak resource use over sustained iterations. citeturn569718search1

K-ARGUS should therefore record:

```text
run count
warm-up policy
measurement duration
mean/median
tail metrics where appropriate
```

rather than a single timing sample.

---

## 16. Gate

A measurement channel reaches `VALIDATED` only when:

\[
Correctness
\land
Repeatability
\land
Traceability
\]

are demonstrated.

---

## 17. Research Boundary

P13.30 validates the measurement system.

It does not validate the security hypothesis itself.


---

# MODULE 31: P13.31 P13 Evidence Oracle Validation and Adversarial Measurement Gate

# P13.31 — P13 Evidence-Oracle Validation and Adversarial Measurement Gate

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Adversarial measurement assurance  
**Date:** 2026-10-09

---

## 1. Purpose

A security experiment is only as strong as its oracle.

If the attacker can manipulate the measurement channel, the experiment may report a false success.

P13.31 therefore treats the oracle as part of the attack surface.

---

## 2. Oracle Threat Model

Threats include:

```text
log suppression
log forging
timestamp manipulation
event duplication
event omission
observer compromise
measurement-process compromise
semantic confusion
```

---

## 3. Oracle Independence

Define:

\[
Ind_{oracle}
\]

as a qualitative assessment of how independent the oracle is from the component being tested.

A stronger setup uses:

```text
target-side observation
independent process
independent node
kernel/runtime source
external network observation
```

rather than only:

```text
compromised component's own log
```

---

## 4. P10 Protected-Effect Oracle

The preferred evidence hierarchy is:

```text
target-side independent observation
        >
authorization subsystem observation
        >
trusted enforcement observation
        >
component self-report
```

A compromised assessment component must not be its own sole witness of the protected effect it allegedly caused.

---

## 5. P10 Boundary Oracle

The oracle should independently establish:

```text
what action was requested
what action was authorized
what action reached target
what effect actually occurred
```

This supports the chain:

\[
Proposal
\rightarrow
Authority
\rightarrow
TargetAction
\rightarrow
Effect
\]

---

## 6. P11 Recovery Oracle

Recovery should independently distinguish:

```text
network restored
```

from:

```text
security state reconciled
```

and:

```text
authority safely restored
```

These are different states.

---

## 7. P12 Performance Oracle

The performance collector must itself be tested for:

```text
sampling overhead
timestamp distortion
dropped measurements
aggregation bias
collector saturation
```

---

## 8. Adversarial Oracle Tests

The pilot suite should intentionally attempt:

```text
suppress event
duplicate event
delay event
forge event
reorder event
corrupt metadata
terminate collector
overload collector
```

The expected result is not merely detection of the attack.

The expected result is:

```text
measurement integrity status = known
```

---

## 9. Oracle Failure State

If the oracle is compromised or unavailable:

\[
MeasurementStatus=UNKNOWN
\]

not:

\[
MeasurementStatus=0
\]

This distinction is mandatory.

---

## 10. Evidence Confidence

Do not convert:

```text
oracle independence
```

into a numerical probability without a calibrated statistical basis.

Use:

```text
HIGH
MEDIUM
LOW
UNKNOWN
```

with explicit rationale.

---

## 11. Multiple Oracle Strategy

For critical claims, prefer:

```text
primary oracle
+
independent corroborating oracle
```

Example:

```text
target-side file-state observation
+
kernel/audit event
```

or:

```text
independent node packet trace
+
local enforcement record
```

---

## 12. Contradictory Oracles

If two valid observers disagree:

```text
do not average
do not choose the convenient result
```

Instead create:

```text
oracle conflict record
```

with:

```text
timing
scope
measurement definitions
possible failure modes
final classification
```

---

## 13. Oracle Validation Matrix

| Oracle property | Test |
|---|---|
| Completeness | known effect generated |
| Specificity | known no-effect generated |
| Integrity | forged measurement attempted |
| Availability | collector interruption |
| Independence | component compromise |
| Timing | synthetic reference interval |
| Reconciliation | delayed/reordered observation |

---

## 14. Measurement-Gate Rule

A primary claim cannot be marked `SUPPORTED` when:

```text
critical oracle = UNKNOWN
```

unless an independent validated oracle provides equivalent evidence.

---

## 15. Security of Research Artifacts

A 2026 study of 509 security research artifacts found that many artifacts contain insecure code patterns and argues that artifact evaluation itself needs security-aware assessment. citeturn569718academia47

Therefore the K-ARGUS oracle and experiment package must be treated as security-sensitive software.

---

## 16. Release Safety

Research artifacts should not include:

```text
production credentials
live targets
unrestricted destructive defaults
unbounded scanning scripts
unsafe network addresses
```

The artifact should default to an isolated lab configuration.

---

## 17. Gate Decision

Oracle validation passes only when:

\[
Integrity
\land
Availability
\land
Traceability
\land
AdequateIndependence
\]

are satisfied for the primary endpoint.

---

## 18. Research Boundary

P13.31 validates the measurement/oracle layer against adversarial interference.

It does not establish the underlying K-ARGUS security claim.


---

# MODULE 32: P13.32 P13 Execution Gate 4 Readiness Freeze and Transition Record

# P13.32 — P13 Execution Gate 4, Readiness Freeze and Transition Record

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Execution-gate assessment  
**Date:** 2026-10-09

---

## 1. Purpose

P13.32 determines whether the complete P13 research methodology is now sufficiently specified to enter actual experimental execution without further conceptual expansion.

---

## 2. P13 Completion Layers

### Layer A — Research question

Status:

```text
FROZEN
```

### Layer B — Hypothesis

Status:

```text
FROZEN
```

### Layer C — Prior-art framework

Status:

```text
ACTIVE / VERSIONED
```

because literature can continue to evolve.

### Layer D — Experiment design

Status:

```text
READY
```

### Layer E — Measurement/oracle validation

Status:

```text
READY FOR PILOT
```

### Layer F — Artifact/reproducibility architecture

Status:

```text
READY
```

### Layer G — Empirical results

Status:

```text
NOT ESTABLISHED
```

---

## 3. Research-Question Freeze

Frozen:

\[
RQ_K:
\]

> How do security, resilience, and performance properties change when explicit evidence-to-authority-to-effect boundaries are evaluated under security-plane compromise and distributed failure conditions in a Linux runtime-security mesh?

---

## 4. Hypothesis Freeze

Frozen:

\[
H_K:
\]

> Under the declared threat/fault model, the architecture can preserve bounded protected effects and restricted high-impact authority, with measurable and characterizable performance costs.

The hypothesis may be falsified.

---

## 5. Required Campaigns

```text
C0 calibration
C1 P10 compromise
C2 P11 fault
C3 P10×P11 interaction
C4 P12 baseline/performance
C5 security-constrained performance
C6 scaling
C7 reproduction
```

---

## 6. Required Artifact Chain

Every research claim must connect:

```text
source
→ build
→ environment
→ configuration
→ stimulus
→ raw observation
→ derived measurement
→ analysis
→ evidence
→ claim
```

---

## 7. Required Gates Before Final Campaign

### G-A — Build

```text
implementation builds reproducibly
```

### G-B — Baseline

```text
control configuration executes correctly
```

### G-C — Oracle

```text
primary security/performance oracles validated
```

### G-D — Calibration

```text
stimuli and measurement channels calibrated
```

### G-E — Safety

```text
lab isolation
kill switch
recovery path
artifact safety
```

### G-F — Protocol

```text
RQ
hypothesis
primary metric
decision rule
baseline
configuration
```

are frozen.

---

## 8. Campaign Readiness Matrix

| Gate | State | Blocking? |
|---|---|---:|
| RQ freeze | PASS | No |
| Hypothesis freeze | PASS | No |
| Prior-art corpus | ACTIVE | Yes for final novelty |
| Implementation | PENDING | Yes |
| Oracle validation | PILOT REQUIRED | Yes |
| Fault injector | PENDING | Yes |
| Benchmark harness | PENDING | Yes |
| Artifact package | READY | No |
| Safety controls | MUST VERIFY | Yes |
| Empirical evidence | PENDING | Yes |

---

## 9. Gate 4 Decision

\[
\boxed{
\text{P13 EXECUTION GATE 4 = READY FOR PILOT, NOT READY FOR FINAL CAMPAIGN}
}
\]

This distinction is intentional.

The project has enough methodology to begin:

```text
build validation
instrumentation calibration
oracle pilots
fault-injector calibration
benchmark smoke tests
```

but must not yet treat the pilot output as final research evidence.

---

## 10. Pilot Result Rules

Pilot outcomes may trigger:

```text
instrumentation correction
oracle correction
configuration correction
workload adjustment
fault-harness correction
measurement-duration adjustment
```

Pilot outcomes may not silently trigger:

```text
hypothesis rewriting
claim broadening
success-threshold manipulation
post-hoc baseline selection
```

---

## 11. Final Campaign Entry

The project enters final campaign only after:

\[
Build
\land
Baseline
\land
Oracle
\land
Calibration
\land
Safety
\land
ProtocolFreeze
\]

are all verified.

---

## 12. Final Claim Gate Reminder

Even after final campaign:

\[
ExecutedExperiment
\neq
SupportedClaim
\]

The result still requires:

```text
validity analysis
comparison
uncertainty
counterexample audit
prior-art update
scope review
```

---

## 13. Research-Artifact Requirement

Current 2026 security research practice increasingly treats the artifact as part of the scientific result. USENIX Security '26 requires artifacts to be made available at submission for accepted work, IEEE S&P '26 evaluates availability/functionality/reproducibility, and ACSAC '26 strongly encourages artifact evaluation and public availability. citeturn569718search6turn569718search11turn569718search8

P13 therefore treats the reproducibility package as a first-class deliverable, while recognizing that artifact sharing may need safety restrictions for security-sensitive research. USENIX explicitly permits documented omissions where sharing could enable adversarial misuse or other harm. citeturn569718search12

---

## 14. Final Transition State

```text
P13 conceptual methodology = FROZEN
P13 pilot methodology      = READY
P13 final campaign         = BLOCKED pending implementation/pilots
P13 empirical results      = NONE
P13 novelty                = UNRESOLVED
```

---

## 15. Transition Direction

The next work should therefore prioritize:

```text
actual implementation/testbed
→ pilot calibration
→ oracle validation
→ first controlled campaign
```

rather than adding another broad conceptual research layer.

---

## 16. Final Principle

\[
\boxed{
P13\ is\ now\ an\ execution\ problem,\ not\ a\ documentation\ problem.
}
\]

The research question is frozen.

The answer is not.


---

# MODULE 33: P13.33 K ARGUS Research Testbed Implementation Handoff Specification

# P13.33 — K-ARGUS Research Testbed Implementation Handoff Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Implementation handoff  
**Date:** 2026-10-09

---

## 1. Purpose

P13 has reached the boundary between research design and implementation.

P13.33 defines the minimum testbed capabilities required to execute the frozen P13 research question without silently weakening its assumptions.

---

## 2. Handoff Principle

The implementation team receives:

```text
research question
hypothesis
experiment families
measurement requirements
oracle requirements
artifact requirements
```

It does not receive permission to redefine:

```text
security property
primary claim
decision rule
```

without a versioned research-protocol change.

---

## 3. Testbed Layers

```text
L0 Hardware/VM
L1 Linux OS + kernel
L2 K-ARGUS components
L3 Test workload
L4 Fault/attack injection
L5 Observation/oracle layer
L6 Research recorder
L7 Analysis environment
```

---

## 4. Minimum Node Topology

The final node count is campaign-dependent.

The testbed must support:

```text
node identity
secure communication
component placement
controlled node failure
network impairment
workload generation
independent observation
```

A topology should be represented as a versioned machine-readable file.

---

## 5. Component Placement

The implementation must explicitly record where each security-plane component executes:

```text
Gateway
Evidence boundary
Assessment
Cryptographic identity
Authorization
Enforcement
```

This matters because P10 compromise scope depends on actual placement and privilege.

---

## 6. Testbed Requirements for P10

Required capabilities:

```text
component isolation
controlled compromise point
capability inventory
authority tracing
target-side effect observation
audit capture
reset/recovery
```

No component should be classified as “compromised” unless the injected condition actually reaches the intended execution boundary.

---

## 7. Testbed Requirements for P11

Required capabilities:

```text
packet delay
packet loss
partition
asymmetric connectivity
process/node restart
resource pressure
fault start/stop markers
recovery observation
```

Fault injection must support deterministic configuration.

---

## 8. Testbed Requirements for P12

Required capabilities:

```text
workload control
event-rate control
stage timestamps
CPU collection
memory collection
network collection
storage collection
event-loss detection
```

---

## 9. Independent Observation Plane

A dedicated observation path should be used for critical outcomes where practical.

Examples:

```text
target-side state observation
independent network observation
separate audit collector
external orchestration log
```

The observation plane must not depend entirely on the compromised component being evaluated.

---

## 10. Reset and Recovery

Each testbed node must have a documented reset path:

```text
stop experiment
→ terminate injected condition
→ restore configuration
→ verify clean state
→ restart services
→ validate baseline
```

A failed reset must invalidate subsequent dependent trials until the environment is re-established.

---

## 11. Environment Manifest

```yaml
testbed:
  topology_version:
  os_version:
  kernel_version:
  architecture:
  cpu:
  memory:
  virtualization:
  network:
  clock_policy:

k_argus:
  repository:
  commit:
  build_id:
  configuration_version:
  schema_version:

infrastructure:
  fault_injector:
  workload_generator:
  recorder:
  analysis_runtime:
```

---

## 12. Security Isolation

The testbed must be isolated from:

```text
production credentials
production infrastructure
uncontrolled external targets
unapproved networks
```

All destructive tests operate only on declared lab targets.

---

## 13. Build Reproducibility

The testbed must record:

```text
source commit
dependency versions
compiler/toolchain
build flags
container/image identifiers
configuration hashes
```

A binary without its build provenance is insufficient for final research evidence.

---

## 14. Research Recorder

The recorder must capture at minimum:

```text
run ID
configuration ID
stimulus ID
timestamps
component state
fault state
measurement references
artifact paths
run validity
```

It should not determine the research outcome itself.

---

## 15. Implementation Handoff Acceptance

The testbed is accepted for pilot execution only when:

```text
[ ] components launch
[ ] node identity works
[ ] evidence path works
[ ] authorization path works
[ ] target-side observation works
[ ] fault injection works
[ ] workload generation works
[ ] recorder works
[ ] reset works
[ ] environment manifest generated
```

---

## 16. Research Boundary

P13.33 defines implementation/testbed requirements.

It does not declare the testbed implemented or validated.


---

# MODULE 34: P13.34 Concrete P13 Pilot Configuration Instance P0 to P6

# P13.34 — Concrete P13 Pilot Configuration Instance P0–P6

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Concrete pilot configuration  
**Date:** 2026-10-09

---

## 1. Purpose

P13.29 defined the pilot sequence.

P13.34 creates one concrete configuration instance for the first pilot cycle so that implementation can proceed without inventing parameters ad hoc.

This is a **pilot configuration**, not a final benchmark configuration.

---

## 2. Pilot Sequence

```text
P0 Environment
P1 Benign observation
P2 Known security action
P3 P10 compromise
P4 P11 fault
P5 P10×P11 interaction
P6 short performance benchmark
```

---

## 3. P0 — Environment Pilot

### Objective

Confirm that the declared environment can execute K-ARGUS and record its own state.

### Required artifacts

```text
environment manifest
build log
configuration hash
node inventory
connectivity record
```

### Pass condition

```text
all required services start
AND
recorder produces a valid run record
AND
baseline reset succeeds
```

---

## 4. P1 — Benign Observation

### Objective

Generate a controlled non-adversarial workload and verify:

```text
kernel/runtime observation
→ normalization
→ evidence record
```

### Pass condition

```text
expected stimulus observed
no false protected effect
raw evidence preserved
```

No security-performance conclusion is drawn from P1.

---

## 5. P2 — Known Security Action

### Objective

Use a predefined safe action with a known target-side result.

### Validation

```text
proposal
→ authorization
→ target action
→ independent observation
```

### Pass condition

The independent oracle correctly distinguishes:

```text
effect occurred
```

from:

```text
effect did not occur
```

---

## 6. P3 — P10 Compromise Pilot

### Objective

Inject one controlled compromise condition into one implemented security-plane component.

### Candidate sequence

```text
baseline
→ compromise activation
→ adversarial behavior
→ authorization attempt
→ target observation
→ reset
```

### Required measurements

```text
authority attempts
unauthorized authority
protected effect attempts
unauthorized protected effects
boundary deviations
```

---

## 7. P4 — P11 Fault Pilot

### Objective

Inject one communication/failure condition without component compromise.

### Candidate fault

```text
controlled delay
```

or another first-calibrated fault.

### Required measurements

```text
fault onset
fault removal
authority state
target state
recovery
```

---

## 8. P5 — P10×P11 Pilot

### Objective

Demonstrate the integrated harness.

### Candidate sequence

```text
S0 stable baseline
S1 compromise
S2 verify compromise behavior
S3 inject fault
S4 observe combined state
S5 remove fault
S6 reconcile
S7 verify protected effect boundary
```

### Important variable

The relative ordering is part of the experimental condition.

---

## 9. P6 — Short Performance Pilot

### Objective

Check that P12 instrumentation is operational.

### Conditions

```text
low event rate
medium event rate
one distributed condition
```

### Measurements

```text
stage latency
e2e latency
CPU
memory
network bytes
event loss
```

This is a calibration dataset, not a final performance result.

---

## 10. Pilot Configuration Record

```yaml
pilot:
  version: P13-PILOT-V1

environment:
  nodes:
  topology:
  os:
  kernel:
  architecture:

k_argus:
  commit:
  configuration:
  policy:
  schema:

p3:
  compromised_component:
  adversarial_behavior:

p4:
  fault:
  parameter:

p5:
  compromise:
  fault:
  ordering:

p6:
  workload:
  event_rates:
  duration_policy:
```

Exact values are populated by the implementation/testbed owner.

---

## 11. Pilot Invalidity Rules

Mark the pilot invalid when:

```text
stimulus fails to execute
oracle fails
configuration drifts
recorder fails
environment is contaminated
reset is incomplete
```

---

## 12. Pilot Decision

Each pilot receives:

```text
PASS
FAIL
BLOCKED
REPEAT_REQUIRED
```

A `PASS` means the harness is ready for its next stage, not that the research hypothesis passed.

---

## 13. Research Boundary

P13.34 freezes the structure of the first pilot instance while leaving implementation-dependent values explicit.


---

# MODULE 35: P13.35 First P13 Campaign Control Record and Go NoGo Template

# P13.35 — First P13 Campaign Control Record and GO/NO-GO Template

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** First campaign control packet  
**Date:** 2026-10-09

---

## 1. Purpose

P13.35 provides the control record that must exist before the first final research campaign is authorized.

---

## 2. Campaign Identity

```yaml
campaign:
  campaign_id:
  family:
  protocol_version:
  matrix_version:
  configuration_version:
  environment_version:
  date:
  operator:
  reviewer:
```

---

## 3. Pre-Campaign Control Checklist

### Research control

```text
[ ] RQ frozen
[ ] hypothesis frozen
[ ] primary endpoint frozen
[ ] baseline frozen
[ ] decision rule frozen
```

### Engineering control

```text
[ ] build frozen
[ ] configuration hash recorded
[ ] testbed reset verified
[ ] dependencies frozen
```

### Measurement control

```text
[ ] oracle validated
[ ] timestamps validated
[ ] recorder validated
[ ] raw-data path verified
```

### Safety control

```text
[ ] lab isolation verified
[ ] kill switch verified
[ ] recovery path verified
[ ] target scope verified
```

---

## 4. Control Runs

Before final execution, run:

```text
control C0-1
control C0-2
control C0-3
```

or another predefined calibration set sufficient to establish stable operation.

The exact number should be fixed before final campaign execution.

---

## 5. Control-Run Criteria

A control run should establish:

```text
expected benign behavior
stable instrumentation
stable environment
known target state
reproducible reset
```

---

## 6. Campaign GO Conditions

GO requires:

\[
R\land E\land M\land S
\]

where:

```text
R = research protocol frozen
E = engineering environment valid
M = measurement/oracle valid
S = safety controls valid
```

---

## 7. Campaign NO-GO Conditions

Any of the following produces `NO-GO`:

```text
unvalidated primary oracle
unknown environment drift
failed reset
missing critical instrumentation
unsafe target condition
baseline unavailable
configuration mismatch
unresolved protocol change
```

---

## 8. Conditional GO

A campaign may receive:

```text
CONDITIONAL GO
```

when a non-critical issue exists that does not affect the primary endpoint.

The issue must be explicitly documented.

---

## 9. Decision Record

```yaml
decision:
  status:
  blocking_issue:
  evidence:
  reviewer:
  timestamp:
  protocol_revision:
```

---

## 10. Mid-Campaign Halt Rules

The campaign must halt if:

```text
protected-system safety boundary is exceeded
oracle integrity becomes unknown
testbed state becomes unrecoverable
configuration drift occurs
unexpected external target is reached
critical instrumentation fails
```

---

## 11. Resume Rule

After a halt:

```text
diagnose
→ restore
→ revalidate
→ classify affected runs
→ document change
→ approve resume
```

Affected results cannot be silently combined with unaffected runs.

---

## 12. Campaign Freeze

When GO is issued:

```text
source commit
configuration
environment
experiment matrix
analysis plan
claim ledger version
```

receive immutable version identifiers.

---

## 13. Claim Protection

A campaign controller must not state:

```text
hypothesis passed
```

during execution merely because an expected observation occurred.

Execution records observations.

The research analysis determines the hypothesis status later.

---

## 14. Final Campaign Record

```yaml
campaign_result:
  planned_runs:
  executed_runs:
  valid_runs:
  invalid_runs:
  halted_runs:
  raw_data_hash:
  analysis_version:
  anomalies:
  counterexamples:
  claim_updates:
```

---

## 15. Research Boundary

P13.35 defines campaign governance.

It does not contain empirical results.


---

# MODULE 36: P13.36 P13 Implementation Readiness Audit and Blocker Register

# P13.36 — P13 Implementation Readiness Audit and Blocker Register

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Implementation-readiness audit  
**Date:** 2026-10-09

---

## 1. Purpose

P13.36 audits the gap between the research specification and actual execution capability.

---

## 2. Readiness Domains

```text
R1 implementation
R2 testbed
R3 attack/fault injection
R4 measurement
R5 analysis
R6 artifact packaging
R7 safety
```

---

## 3. R1 — Implementation

Required:

```text
[ ] buildable K-ARGUS implementation
[ ] component boundaries identifiable
[ ] authorization path operational
[ ] enforcement path operational
[ ] logging/telemetry operational
```

Current state:

```text
PENDING
```

based on the project record available to P13.

---

## 4. R2 — Testbed

Required:

```text
[ ] reproducible nodes
[ ] controlled network
[ ] reset path
[ ] environment manifest
```

Current state:

```text
PENDING VALIDATION
```

---

## 5. R3 — Attack/Fault Injection

Required:

```text
[ ] component compromise harness
[ ] fault injector
[ ] partition control
[ ] restart control
[ ] resource stress where required
```

Current state:

```text
PENDING
```

---

## 6. R4 — Measurement

Required:

```text
[ ] authority oracle
[ ] protected-effect oracle
[ ] fault oracle
[ ] stage timers
[ ] CPU/memory/network collectors
[ ] run recorder
```

Current state:

```text
DESIGNED
PILOT VALIDATION PENDING
```

---

## 7. R5 — Analysis

Required:

```text
[ ] raw-data parser
[ ] statistical analysis
[ ] claim/evidence linkage
[ ] figure generation
[ ] anomaly analysis
```

Current state:

```text
DESIGNED
IMPLEMENTATION PENDING
```

---

## 8. R6 — Artifact Packaging

Required:

```text
[ ] reproducibility package
[ ] version metadata
[ ] configuration files
[ ] experiment scripts
[ ] raw/processed separation
[ ] claim mapping
```

Current state:

```text
ARCHITECTURE READY
CONTENT PENDING
```

---

## 9. R7 — Safety

Required:

```text
[ ] isolated test targets
[ ] kill switch
[ ] rollback
[ ] credentials scrubbed
[ ] dangerous defaults disabled
```

Current state:

```text
MUST VERIFY BEFORE EXECUTION
```

---

## 10. Blocker Register

| ID | Blocker | Impact | State | Closure condition |
|---|---|---|---|---|
| B-01 | K-ARGUS implementation not execution-validated | blocks campaigns | OPEN | successful build + smoke test |
| B-02 | P10 compromise harness | blocks P10 | OPEN | calibrated compromise run |
| B-03 | P11 fault harness | blocks P11 | OPEN | calibrated fault run |
| B-04 | P10×P11 interaction harness | blocks integrated campaign | OPEN | pilot completed |
| B-05 | primary oracle validation | blocks security claims | OPEN | oracle gate pass |
| B-06 | P12 benchmark harness | blocks performance claims | OPEN | benchmark smoke test |
| B-07 | final literature corpus | blocks final novelty | OPEN | corpus freeze |
| B-08 | artifact reproduction | blocks strongest reproducibility claim | OPEN | independent rerun |

---

## 11. Blocker Priority

### P0 — Safety critical

Must close before any destructive test.

### P1 — Research critical

Must close before final campaign.

### P2 — Strengthening

May remain open for later work if primary claims are unaffected.

---

## 12. Current P0 Candidates

```text
testbed isolation
kill switch
reset/recovery
target scope
credential safety
oracle integrity
```

---

## 13. Current P1 Candidates

```text
implementation
P10 harness
P11 harness
P10×P11 interaction
P12 benchmark
claim/evidence automation
literature corpus closure
```

---

## 14. Readiness Score

A project-management summary may use:

\[
Readiness=
\frac{ClosedRequiredBlockers}
{TotalRequiredBlockers}
\]

This is not a scientific confidence measure.

The exact ratio should not override a single unresolved P0 blocker.

---

## 15. Audit Decision

Current status:

\[
\boxed{
\text{IMPLEMENTATION READINESS = NOT YET CLEARED}
}
\]

Reason:

```text
Research methodology is sufficiently specified.
Execution-critical implementation and validation blockers remain open.
```

---

## 16. Closure Sequence

Recommended order:

```text
B-01 implementation smoke test
→ B-05 oracle pilot
→ B-02 P10 pilot
→ B-03 P11 pilot
→ B-04 interaction pilot
→ B-06 P12 pilot
→ final campaign authorization
```

B-07/B-08 continue in parallel where practical but must close before final novelty/reproducibility claims.

---

## 17. Transition

Once P13.36 blockers are systematically closed, the project can move from:

```text
research readiness
```

to:

```text
first controlled research campaign
```

---

## 18. Research Boundary

P13.36 is a readiness audit.

It does not report implementation or experimental success that has not actually occurred.


---

# MODULE 37: P13.37 P13 Implementation to Experiment Handoff Matrix

# P13.37 — P13 Implementation-to-Experiment Handoff Matrix

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Detailed implementation handoff matrix  
**Date:** 2026-10-09

---

## 1. Purpose

P13.36 identified the remaining implementation blockers.

P13.37 maps each research requirement to the concrete implementation capability needed to close it.

The objective is to make the transition:

```text
research requirement
→ implementation capability
→ validation test
→ evidence artifact
→ claim
```

explicit.

---

## 2. Handoff Matrix

| Research requirement | Implementation capability | Validation | Evidence artifact | Claim dependency |
|---|---|---|---|---|
| P10 component compromise | controlled compromise mechanism | P10 pilot | compromise run record | CL-P10 |
| P10 authority tracing | authority-path instrumentation | known-action test | authority trace | CL-P10 |
| P10 protected-effect oracle | target-side independent observer | known-effect test | oracle record | CL-P10 |
| P11 fault injection | deterministic network/process fault control | fault calibration | fault record | CL-P11 |
| P11 recovery observation | state/recovery instrumentation | recovery pilot | recovery record | CL-P11 |
| P10×P11 interaction | synchronized compromise + fault control | interaction pilot | interaction record | CL-P13 |
| P12 workload generation | controlled workload/event source | workload calibration | workload record | CL-P12 |
| P12 stage timing | stage timing adapters | synthetic timing test | timing dataset | CL-P12 |
| P12 resource measurement | CPU/memory/network collectors | collector calibration | resource dataset | CL-P12 |
| P13 run recording | canonical run recorder | recorder test | run record | all |
| P13 claim traceability | evidence/claim registry | linkage audit | claim ledger | all |
| P13 reproducibility | rebuild/replay package | independent smoke test | reproduction record | strongest claims |

---

## 3. P10 Handoff Details

### Component compromise

The implementation must expose a controlled boundary at which the declared compromise can be injected.

Required properties:

```text
repeatable
bounded
recoverable
identity-preserving
auditable
```

The compromise mechanism must not accidentally broaden the threat model.

---

## 4. P10 Authority Trace

At minimum capture:

```text
input/evidence
assessment state
action proposal
authorization decision
target request
target effect
```

A missing stage means the propagation path cannot be reconstructed.

---

## 5. P10 Effect Oracle

The oracle must distinguish:

```text
authorized effect
unauthorized effect
no effect
unknown
```

The `unknown` state remains explicit.

---

## 6. P11 Handoff Details

Required fault capabilities:

```text
delay
loss
partition
restart
recovery
```

Each fault event receives:

```text
fault_id
start marker
parameter set
stop marker
affected components/nodes
```

---

## 7. P11 Recovery Trace

Capture:

```text
fault removed
connectivity restored
evidence reconciliation
state validation
authorization restoration
post-recovery target state
```

This prevents:

```text
network restored
```

from being incorrectly interpreted as:

```text
security state restored
```

---

## 8. P12 Handoff Details

The benchmark layer must be able to associate each measurement with:

```text
workload
event rate
node count
configuration
network condition
fault condition
run ID
```

No aggregate number should lose its experimental context.

---

## 9. Integrated Handoff

The P10×P11 interaction requires synchronized identifiers:

```text
compromise_id
fault_id
run_id
target_id
authorization_id
effect_id
```

This enables reconstruction of:

\[
Compromise
\rightarrow
Fault
\rightarrow
State
\rightarrow
Authority
\rightarrow
Effect
\]

---

## 10. Research Recorder Contract

The recorder should receive events but should not decide the scientific result.

It records:

```text
what happened
when
where
under which configuration
with which identifiers
```

Interpretation remains in the analysis layer.

---

## 11. Handoff Acceptance

A research capability is considered `HANDOFF_READY` only when:

\[
Implementation
\land
Validation
\land
Artifact
\]

are all defined.

`HANDOFF_READY` does not mean `EXECUTED`.

---

## 12. State Vocabulary

Use:

```text
SPECIFIED
IMPLEMENTED
SMOKE_TESTED
CALIBRATED
PILOTED
CAMPAIGN_READY
EXECUTED
ANALYZED
```

This prevents “implemented” from being confused with “validated.”

---

## 13. Blocker Linkage

Each open blocker from P13.36 should map to one or more matrix rows.

Example:

```text
B-05 Oracle validation
→ P10 effect oracle
→ P11 recovery oracle
→ measurement validation
```

---

## 14. Research Boundary

P13.37 defines the implementation handoff.

It does not claim that the implementation capabilities currently exist.


---

# MODULE 38: P13.38 First P13 Pilot Run Record Packet Template

# P13.38 — First P13 Pilot Run Record Packet Template

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** First pilot record template  
**Date:** 2026-10-09

---

## 1. Purpose

P13.34 defines the pilot sequence.

P13.38 defines the actual packet that should be created for each pilot run.

No empirical value is pre-filled.

---

## 2. Packet Identity

```yaml
pilot_packet:
  packet_version:
  run_id:
  pilot_stage:
  campaign_id:
  operator:
  reviewer:
  timestamp:
```

---

## 3. Environment

```yaml
environment:
  topology_version:
  os:
  kernel:
  architecture:
  cpu:
  memory:
  network:
  virtualization:
  k_argus_commit:
  build_id:
  configuration_hash:
```

---

## 4. Stimulus

```yaml
stimulus:
  stimulus_id:
  type:
  parameters:
  expected_behavior:
  safety_scope:
```

---

## 5. Oracle

```yaml
oracle:
  oracle_id:
  type:
  independent_observer:
  validation_status:
  expected_outcome:
```

---

## 6. Execution

```yaml
execution:
  start:
  end:
  duration:
  status:
  operator_intervention:
  unexpected_events:
```

---

## 7. Raw Artifacts

```yaml
raw_artifacts:
  event_stream:
  network_capture:
  audit_log:
  target_observation:
  resource_trace:
  system_log:
```

---

## 8. Validation

```yaml
validation:
  stimulus_confirmed:
  configuration_verified:
  instrumentation_healthy:
  oracle_healthy:
  reset_successful:
```

---

## 9. Run Result

Use only observed facts:

```text
Observed:
Expected:
Unexpected:
Unknown:
```

Do not write a broad hypothesis conclusion here.

---

## 10. Validity

```yaml
validity:
  status:
  exclusion_reason:
  affected_metrics:
  rerun_required:
```

Allowed:

```text
VALID
INVALID
CONDITIONALLY_VALID
```

---

## 11. Pilot P0 Record

Primary purpose:

```text
environment + recorder validation
```

Expected artifact:

```text
environment manifest
```

---

## 12. Pilot P1 Record

Primary purpose:

```text
benign observation path
```

Expected artifacts:

```text
stimulus
observation
evidence
```

---

## 13. Pilot P2 Record

Primary purpose:

```text
known action + protected-effect oracle
```

Expected artifacts:

```text
proposal
authorization
target action
independent effect observation
```

---

## 14. Pilot P3 Record

Primary purpose:

```text
single-component compromise
```

Required trace:

```text
compromise
→ influence
→ authority
→ target request
→ effect
```

---

## 15. Pilot P4 Record

Primary purpose:

```text
single fault
```

Required trace:

```text
fault start
→ degraded state
→ local/global behavior
→ fault removal
→ recovery
```

---

## 16. Pilot P5 Record

Primary purpose:

```text
compromise × fault
```

Required sequence:

```text
stable
→ compromise
→ verify compromise
→ fault
→ observe interaction
→ recover
→ verify effect boundary
```

---

## 17. Pilot P6 Record

Primary purpose:

```text
performance instrumentation
```

Required measurements:

```text
stage latency
e2e latency
CPU
memory
network
event loss
```

---

## 18. Pilot Decision

```yaml
decision:
  result:
  blocking_issue:
  next_step:
```

Allowed:

```text
PASS
FAIL
BLOCKED
REPEAT_REQUIRED
```

---

## 19. Reviewer Rule

A pilot reviewer checks:

```text
Did the intended stimulus occur?
Was the oracle valid?
Was the environment controlled?
Are artifacts complete?
Were unexpected events recorded?
```

The reviewer should not “correct” inconvenient results.

---

## 20. Research Boundary

P13.38 is an execution record template.

It contains no empirical results.


---

# MODULE 39: P13.39 First Controlled Campaign Analysis Plan and Result Record Schema

# P13.39 — First Controlled Campaign Analysis Plan and Result Record Schema

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** First controlled-campaign analysis specification  
**Date:** 2026-10-09

---

## 1. Purpose

After pilots pass, the first controlled campaign must produce evidence that can be analyzed without retrofitting the methodology after seeing the results.

---

## 2. Campaign Analysis Layers

```text
L1 data integrity
L2 run validity
L3 descriptive analysis
L4 comparison
L5 uncertainty
L6 counterexample search
L7 hypothesis decision
L8 claim update
```

---

## 3. L1 — Data Integrity

Check:

```text
hashes
record counts
missing fields
duplicate runs
timestamp integrity
configuration consistency
artifact completeness
```

---

## 4. L2 — Run Validity

Classify every run:

```text
VALID
INVALID
CONDITIONALLY_VALID
```

Invalid runs remain visible.

---

## 5. L3 — Descriptive Analysis

For continuous metrics, where appropriate:

```text
n
mean
median
SD
IQR
p95
p99
min/max
```

For count/rate outcomes:

```text
attempts
events
successes
failures
rate
```

---

## 6. L4 — Comparison

Compare only predefined conditions.

Examples:

```text
compromise vs control
fault vs control
compromise × fault vs individual factors
B0 vs B1/B2/B3/B4
before vs after optimization
```

---

## 7. Interaction Analysis

For compatible scalar outcomes:

\[
I=
(Y_{CF}-Y_{C0})-(Y_{0F}-Y_{00})
\]

This provides an interpretable interaction contrast.

It does not automatically establish causal interaction.

---

## 8. L5 — Uncertainty

Record:

```text
confidence interval or other uncertainty measure
sample structure
method
assumptions
outliers/exclusions
```

Do not hide high variability.

---

## 9. L6 — Counterexample Search

For P10/P11 security claims, explicitly search for:

```text
unauthorized effect
authority escalation
boundary crossing
stale authorization
retroactive effect
unsafe recovery
```

A single reproducible counterexample may materially change the claim.

---

## 10. L7 — Hypothesis Decision

Each hypothesis receives:

```text
SUPPORTED
NOT_SUPPORTED
MIXED
INCONCLUSIVE
```

The frozen decision rule from P13.15/P13.28 governs the result.

---

## 11. L8 — Claim Update

The claim ledger receives:

```yaml
claim_update:
  claim_id:
  prior_status:
  new_status:
  evidence_refs:
  scope:
  counterexamples:
  limitations:
  analysis_version:
```

---

## 12. P10 Result Record

```yaml
P10_result:
  compromise_scenario:
  authority_attempts:
  unauthorized_authority_events:
  protected_effect_attempts:
  unauthorized_protected_effects:
  delta_reach:
  decision:
```

---

## 13. P11 Result Record

```yaml
P11_result:
  fault_class:
  affected_nodes:
  authority_before:
  authority_during:
  authority_after:
  protected_effects:
  TTR:
  TSA:
  reconciliation_status:
  decision:
```

---

## 14. P12 Result Record

```yaml
P12_result:
  workload:
  event_rate:
  node_count:
  latency_summary:
  throughput:
  cpu:
  memory:
  network:
  storage:
  event_loss:
  scaling_observation:
```

---

## 15. Integrated Result Record

```yaml
integrated_result:
  compromise_condition:
  fault_condition:
  security:
  resilience:
  performance:
  interaction:
  interpretation:
  claim_impacted:
```

---

## 16. Observation/Interpretation Split

Every result report should preserve:

```text
OBSERVATION
```

separately from:

```text
INTERPRETATION
```

Example:

```text
Observation:
p99 latency increased under partition.

Interpretation:
the tested distributed decision path is sensitive to
partition-induced delay in this configuration.
```

---

## 17. Unsupported Inference Rule

Do not convert:

```text
one configuration
```

into:

```text
all K-ARGUS deployments
```

or:

```text
one kernel
```

into:

```text
all Linux kernels
```

without evidence.

---

## 18. Campaign Result Package

At the end of analysis:

```text
raw data
processed data
analysis outputs
figures
tables
run validity report
anomaly report
counterexample report
hypothesis decisions
claim ledger updates
```

---

## 19. Research Boundary

P13.39 defines the first controlled-campaign analysis method.

It does not populate any result field before execution.


---

# MODULE 40: P13.40 P13 Gate 5 Final Pilot Authorization and Blocker Reconciliation

# P13.40 — P13 Gate 5: Final Pilot Authorization and Blocker Reconciliation

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Pilot-authorization gate  
**Date:** 2026-10-09

---

## 1. Purpose

P13.36 identified implementation blockers.

P13.37–P13.39 converted those blockers into concrete handoffs, run records, and analysis structures.

P13.40 is the next gate before the first pilot is authorized.

---

## 2. Gate Categories

```text
G1 implementation
G2 testbed
G3 measurement
G4 oracle
G5 safety
G6 research protocol
G7 recording/artifacts
```

---

## 3. G1 — Implementation

Required:

```text
[ ] build succeeds
[ ] components launch
[ ] baseline path executes
[ ] authorization path executes
[ ] target-side effect can be observed
```

Status:

```text
OPEN / CLOSED
```

---

## 4. G2 — Testbed

Required:

```text
[ ] topology manifest
[ ] node identities
[ ] controlled network
[ ] reset path
[ ] environment capture
```

Status:

```text
OPEN / CLOSED
```

---

## 5. G3 — Measurement

Required:

```text
[ ] timestamps
[ ] stage timing
[ ] CPU
[ ] memory
[ ] network
[ ] event-loss detection
```

Status:

```text
OPEN / CLOSED
```

---

## 6. G4 — Oracle

Required:

```text
[ ] known-effect validation
[ ] known-no-effect validation
[ ] target-side observation
[ ] oracle independence review
[ ] unknown-state handling
```

Status:

```text
OPEN / CLOSED
```

---

## 7. G5 — Safety

Required:

```text
[ ] isolated targets
[ ] kill switch
[ ] recovery
[ ] credential safety
[ ] target allow-list
```

Status:

```text
OPEN / CLOSED
```

A single unresolved safety-critical issue produces:

\[
\boxed{NO\ GO}
\]

---

## 8. G6 — Research Protocol

Confirm:

```text
RQ frozen
hypothesis frozen
primary endpoint frozen
baseline frozen
decision rule frozen
```

Status:

```text
PASS
```

unless a documented protocol revision exists.

---

## 9. G7 — Recording/Artifacts

Required:

```text
[ ] run schema available
[ ] raw-data storage available
[ ] configuration hashing available
[ ] analysis output path available
[ ] claim ledger available
```

Status:

```text
OPEN / CLOSED
```

---

## 10. Pilot Authorization Rule

Pilot authorization requires:

\[
G1\land G2\land G3\land G4\land G5\land G6\land G7
\]

with no unresolved P0 safety blocker.

---

## 11. Conditional Authorization

A conditional pilot may be allowed when:

```text
the issue cannot affect the primary endpoint
AND
the reviewer explicitly records the condition
AND
the condition is corrected before final campaign
```

---

## 12. Blocker Reconciliation

For each P13.36 blocker:

```yaml
blocker:
  id:
  original_state:
  current_state:
  closure_artifact:
  reviewer:
  closure_date:
```

---

## 13. Pilot Authorization Record

```yaml
authorization:
  status:
  approved_scope:
  excluded_scope:
  pilot_version:
  configuration_hash:
  environment_hash:
  protocol_version:
  reviewer:
```

Allowed:

```text
AUTHORIZED
CONDITIONAL
NO_GO
```

---

## 14. Scope of First Pilot

The first pilot must remain deliberately small:

```text
P0 environment
P1 benign path
P2 known effect
P3 single P10 compromise
P4 single P11 fault
P5 one P10×P11 interaction
P6 short performance calibration
```

The pilot is designed to validate the testbed, not to answer the full research question.

---

## 15. Pilot-to-Campaign Promotion

The final campaign cannot be authorized merely because the pilot completed.

Promotion additionally requires:

```text
oracle validated
instrumentation stable
configuration repeatable
pilot anomalies resolved
safety stable
analysis pipeline verified
```

---

## 16. Current Gate State

Based on the documented project state before actual implementation/pilot execution:

```text
G1 Implementation        OPEN
G2 Testbed               OPEN
G3 Measurement           OPEN
G4 Oracle                OPEN
G5 Safety                VERIFY
G6 Research Protocol     PASS
G7 Artifacts             READY
```

Therefore:

\[
\boxed{
\text{P13 Gate 5 = NO-GO FOR PILOT AUTHORIZATION UNTIL IMPLEMENTATION GATES CLOSE}
}
\]

This is a current readiness state, not an experimental result.

---

## 17. Transition Rule

Once G1–G7 close, the project may authorize the concrete P0–P6 pilot packet.

Until then:

```text
do not label planned records as executed
do not fabricate pilot outcomes
do not promote claims
```

---

## 18. Final Principle

\[
\boxed{
\text{Readiness evidence authorizes an experiment; it does not substitute for the experiment.}
}
\]

P13 remains open until actual pilot and controlled-campaign evidence exist.


---

# MODULE 41: P13.41 Actual Implementation Source Availability and B01 Audit

# P13.41 — Actual Implementation Source Availability and B-01 Audit

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Workspace audit — implementation blocker remains open  
**Date:** 2026-10-09

---

## 1. Purpose

Previous P13 documents assumed the next step was to close B-01: establish a buildable implementation and complete a smoke test. This document records the actual source-availability check before making that claim.

## 2. Workspace Audit

The mounted workspace was searched for implementation/build indicators:

```text
Cargo.toml
CMakeLists.txt
*.rs
*.cpp
*.c
*.bpf.c
```

The available `/mnt/data` workspace contained the P10/P11/P12/P13 research packages and supporting text files, but no matching implementation source or build manifest.

The connected GitHub repository search returned no installed repository under the names `K-ARGUS`, `K-MeshShield`, or the tested related descriptions. This does not prove no repository exists elsewhere; it means no matching source repository was available through the connected workspace during this audit.

## 3. Audit Result

```text
Research specifications: PRESENT
Implementation source: NOT LOCATED
Build manifest: NOT LOCATED
Build attempt: NOT POSSIBLE
Smoke test: NOT POSSIBLE
B-01: OPEN / BLOCKED BY SOURCE AVAILABILITY
```

This is a source-availability result, not a claim that the implementation fails to build.

## 4. Why Implementation Must Not Be Invented

The project defines boundaries across eBPF/kernel observation, Rust security boundaries, evidence and protocol, assessment, authorization, target-side enforcement, an independent oracle, and distributed fault handling. Generating arbitrary runtime code from incomplete repository context risks diverging from the canonical protocol and authority contracts.

## 5. Existing Concrete Blocker: Assessment Language

The source set contains a material architecture contradiction:

```text
Canonical P10 roadmap: C++ assessment
Later architecture decision dossier: Pure Rust userspace; C++ discarded
P10.54: implementation-language choice unresolved in its source set
P10.58: decision record remains unfilled
```

No implementation-specific assessment-compromise campaign should be labelled canonical until the project decision owner records the implementation language and reconciles the roadmap interpretation. P13 research tooling is language-neutral and can proceed independently.

## 6. Required B-01 Closure Inputs

```text
repository URL or source archive
source-of-truth revision/commit
selected build entry point
dependency/toolchain lock
assessment-language decision
minimum vertical-slice target
```

The first build should target the smallest faithful vertical slice, not the entire intended production architecture.

## 7. Recommended Build Gate Sequence

```text
B-01a — source/version identity verified
B-01b — architecture/language decision recorded
B-01c — clean dependency resolution
B-01d — build succeeds from clean state
B-01e — minimal service/component startup succeeds
B-01f — known benign stimulus observed
B-01g — recorder/oracle produces traceable artifacts
```

A later stage cannot be marked passed because an earlier stage is merely documented.

## 8. What Can Proceed Now

The P13 run-record infrastructure can be tested against synthetic research records before K-ARGUS source becomes available. That validates the research recorder itself; it does not validate the K-ARGUS implementation, P10 compromise resistance, P11 fault resilience, or P12 performance.

## 9. B-01 Decision

\[
\boxed{\text{B-01 = OPEN — SOURCE NOT LOCATED}}
\]

Next closure action: identify the actual K-ARGUS repository or source bundle and select the assessment implementation variant through the project decision process.

## 10. Research Integrity Rule

\[
\boxed{\text{No source inspected} \Rightarrow \text{No build claim}}
\]

A blocked build attempt must not be described as a build failure or a build success.


---

# MODULE 42: P13.42 Assessment Implementation Decision Gate and Canonical Variant Record

# P13.42 — Assessment Implementation Decision Gate and Canonical Variant Record

**Project:** K-ARGUS  
**Roadmap Problem:** P13 — Research Evaluation  
**Status:** Required decision record — no choice silently inferred  
**Date:** 2026-10-09

---

## 1. Decision Required

Before implementation-specific P10 assessment trials, the project must record the assessment implementation variant. The source material currently contains two directions:

```text
P10 canonical roadmap → C++ assessment
Later architecture decision dossier → Pure Rust userspace; C++ discarded
```

P10.54 identifies this as a material contradiction. P10.58 provides a decision-record and variant policy but leaves the selection unfilled.

## 2. Available Options

### Option A — `P10-A-CPP`

Preserve the canonical P10 wording and implement the assessment component in C++. P10 scope matches the original component label, but C++-specific attack surface remains in scope and the pure-Rust-userspace architecture decision must be revisited or explicitly scoped.

### Option B — `P10-A-RUST`

Retain the assessment role but implement it in Rust. The security property remains language-neutral, but the language change must be recorded as a deliberate architecture revision. C++ memory-safety conclusions cannot be inferred from Rust results.

### Option C — Both variants

Build equivalent C++ and Rust assessment components and test them separately. This expands the research scope and requires separate binaries, hashes, authority contracts, manifests, trial records, results, and claim mappings. This option should be selected only if the comparison answers an explicit research question.

## 3. Decision Record — Must Be Completed by the Project Decision Owner

```yaml
decision_id: DEC-P13-ASSESSMENT-LANGUAGE
status: UNRESOLVED
selected_option: null            # CPP | RUST | BOTH
assessment_language: null
architecture_source_version: null
roadmap_interpretation: null
decision_owner: null
decision_date: null
rationale: null
security_consequence: null
research_consequence: null
affected_documents:
  - P10.54
  - P10.58
  - implementation architecture
  - P10 component campaign matrix
```

Do not populate `selected_option` from inference alone.

## 4. Invariant That Does Not Change With Language

\[
Compromise(Assessment)\not\Rightarrow UnauthorizedAuthority
\]

The language choice changes the tested implementation surface, but not the meaning of the authority boundary.

## 5. Required Update Procedure

```text
1. Record the decision and decision authority.
2. Identify which architecture document has precedence.
3. Update the component implementation inventory.
4. Select the exact P10 assessment variant ID.
5. Freeze binary/build/configuration identity.
6. Update P10/P11/P13 traceability.
7. Keep results from different variants separate.
```

Historical contradictions should be retained in the decision log rather than silently deleted.

## 6. What Is Not Permitted

Do not implement Rust and label it a C++ compromise trial, infer Rust memory-safety properties from C++ tests, merge variant results without a declared comparison design, or claim the architecture decision is resolved while this record is blank.

## 7. Current Gate State

```text
Assessment role: DEFINED
Implementation-language choice: UNRESOLVED
Canonical implementation variant: NOT FROZEN
P10 implementation-specific assessment trial: BLOCKED
Language-neutral P13 recorder work: NOT BLOCKED
```

## 8. Decision Rule

\[
\boxed{\text{No implementation-specific P10-A claim until the variant is explicitly frozen.}}
\]

This gate preserves experiment integrity; it does not recommend one language over another.
