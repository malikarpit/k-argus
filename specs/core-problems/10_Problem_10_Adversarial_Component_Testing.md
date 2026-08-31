# Problem 10: Adversarial Component Testing (Master Unified Specification)
## Complete Research Foundation, Threat Taxonomy, Authority Boundaries, Experiment Harness, Instrumentation, Campaign Catalog, Execution Packages, Dry-Run Controls, Trial Records, and Reproducible Packaging

**Document Version:** `2.2.0-MASTER-SPECIFICATION`  
**Status:** 🟢 **CANONICAL MASTER SPECIFICATION (P10.1–P10.61 COMPLETE — 63-MODULE EXECUTION SUITE)**  
**Canonical Roadmap Reference:** [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (§2, P10: Adversarial Component Testing)  
**Modular Source Directory:** [`specs/core-problems/10_Problem_10_Adversarial_Component_Testing/`](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/)

---

## Master Table of Contents & Modular Package Structure

This master specification consolidates the complete 63-module adversarial validation architecture for Problem 10. Each individual submodule is also maintained independently in the modular subproblem directory:

1. **[P10 Problem Statement and Research Audit](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10_Problem_Statement_and_Research_Audit.md)** — Core problem statement, literature audit, research gap, and frozen direction.
2. **[P10.1 Threat Taxonomy and Attack-Surface Model](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.1_Threat_Taxonomy_and_Attack_Surface_Model.md)** — Six attack surfaces, threat model, and compromise capabilities.
3. **[P10.1 Formal Authority Boundary and Experiment Oracle](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.1_Formal_Authority_Boundary_and_Experiment_Oracle.md)** — Mathematical authority model, blast radius, invariants `INV-P10-01` to `INV-P10-15`, and automated oracle.
4. **[P10.2 Component Authority Contracts and Boundary Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.2_Component_Authority_Contracts_and_Boundary_Matrix.md)** — Explicit authority contracts and explicit denial specifications across all six components.
5. **[P10.3 Adversarial Experiment Harness and Attack Campaign](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.3_Adversarial_Experiment_Harness_and_Attack_Campaign.md)** — Laboratory method for compromising one component at a time and tracking boundary crossing.
6. **[P10.4 Measurement Model and Statistical Treatment](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.4_Measurement_Model_and_Statistical_Treatment.md)** — Quantifiable metrics, outcome classification, normalization, statistical significance, and thresholds.
7. **[P10.5 Evidence Analysis and Adversarial Interpretation](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.5_Evidence_Analysis_and_Adversarial_Interpretation.md)** — Causal telemetry reconstruction, alternative hypothesis elimination, and claim grounding.
8. **[P10.6 Implementation Testbed and System Instrumentation](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.6_Implementation_Testbed_and_System_Instrumentation.md)** — Linux-first testbed design, isolated namespaces, eBPF probes, and non-intrusive observers.
9. **[P10.7 Attack/Test Matrix and Campaign Catalog](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.7_Attack_Test_Matrix_and_Campaign_Catalog.md)** — Structured catalog of attack scenarios across all six surfaces (G-01..E-06..A-06..K-05..Z-06..F-06).
10. **[P10.8 Experimental Protocol, Baselines, Controls, and Reproducibility](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.8_Experimental_Protocol_Baselines_Controls_and_Reproducibility.md)** — Comparative baselines B0–B3 vs T1, trial isolation, environmental controls, and reproducibility contracts.
11. **[P10.9 Results Schema, Claim Mapping, and Acceptance Criteria](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.9_Results_Schema_Claim_Mapping_and_Acceptance_Criteria.md)** — Result objects, claim-evidence mapping, quantitative acceptance thresholds, and closure gates.
12. **[P10.10 Implementation Blueprint and Testbed Build Plan](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.10_Implementation_Blueprint_and_Testbed_Build_Plan.md)** — Architectural blueprint for `kargus-chaos`, daemon deployment, and testbed topology.
13. **[P10.11 Safe Attack Execution, Falsification, and Counterexample Plan](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.11_Safe_Attack_Execution_Falsification_and_Counterexample_Plan.md)** — Controlled testbed safety, automated rollback, falsification engines, and counterexample generation.
14. **[P10.12 Experiment Registry and Trial-Record Schema](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.12_Experiment_Registry_and_Trial_Record_Schema.md)** — Structured trial manifests, telemetry schemas, and immutable run ledgers.
15. **[P10.13 Canonical Baselines and Component Campaign Procedures](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.13_Canonical_Baselines_and_Component_Campaign_Procedures.md)** — Step-by-step execution runbooks for each component attack campaign.
16. **[P10.14 Concrete Testbed Configuration and Instrumentation Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.14_Concrete_Testbed_Configuration_and_Instrumentation_Specification.md)** — Concrete Linux deployment topology, host cgroups, network veth topology, and audit probes.
17. **[P10.15 First-Tranche Experiment Runbooks](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.15_First_Tranche_Experiment_Runbooks.md)** — First-tranche executable runbooks covering priority attack paths.
18. **[P10.16 Evidence Capture, Audit Trail, and Ground-Truth Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.16_Evidence_Capture_Audit_Trail_and_Ground_Truth_Specification.md)** — Independent telemetry capture, hash chaining, and ground-truth validation.
19. **[P10.17 P10 Execution Gate and Transition to Empirical Results](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.17_P10_Execution_Gate_and_Transition_to_Empirical_Results.md)** — Formal execution criteria, sign-off checklist, and empirical results transition gate.
20. **[P10.18 Environment Manifest and Version Lock](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.18_Environment_Manifest_and_Version_Lock.md)** — Reproducible execution environment specification, OS, kernel, configuration, and dependency lockfiles.
21. **[P10.19 Baseline Validation and Readiness Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.19_Baseline_Validation_and_Readiness_Protocol.md)** — Pre-execution validation gate, calibration procedures, and readiness certification.
22. **[P10.20 First-Trial Specifications for the Six Canonical Experiments](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.20_First_Trial_Specifications_Six_Canonical_Experiments.md)** — Concrete trial configurations, attack vectors, parameters, and expected outcomes across all six component campaigns.
23. **[P10.21 Empirical Results Ledger and Analysis Framework](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.21_Empirical_Results_Ledger_and_Analysis_Framework.md)** — Structured empirical result ledger, telemetry intake schema, variance analysis, and validation reporting framework.
24. **[P10.22 Execution Bootstrap Runbook](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.22_Execution_Bootstrap_Runbook.md)** — Pre-trial laboratory bootstrap sequence, environment initialization, and sanity verification.
25. **[P10.23 Baseline Evidence Bundle and Control Records](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.23_Baseline_Evidence_Bundle_and_Control_Records.md)** — Evidence package template for baseline readiness and control records prior to compromise injection.
26. **[P10.24 Trial Record Examples and Oracle Mapping](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.24_Trial_Record_Examples_and_Oracle_Mapping.md)** — Concrete trial-record examples, schema field instantiation, and oracle judgment mapping.
27. **[P10.25 Empirical Execution Sequence and Decision Log](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.25_Empirical_Execution_Sequence_and_Decision_Log.md)** — Empirical execution sequencing, evidence collection order, and decision log protocol.
28. **[P10.26 Execution Bootstrap Record Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.26_Execution_Bootstrap_Record_Template.md)** — Structured bootstrap template recording environment validation, daemon health, and baseline readiness.
29. **[P10.27 Baseline Validation Record Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.27_Baseline_Validation_Record_Template.md)** — Pre-attack baseline evidence record capturing initial network, kernel, and process controls.
30. **[P10.28 First Trial Record Packet Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.28_First_Trial_Record_Packet_Template.md)** — Complete executable trial packet structure binding manifest, logs, traces, and oracle evaluation.
31. **[P10.29 Empirical Aggregation & P10 Conclusion Record Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.29_Empirical_Aggregation_and_P10_Conclusion_Record_Template.md)** — Multi-trial aggregation template synthesizing pass/fail rates, blast radius compliance, and research conclusions.
32. **[P10.30 Instrumentation Implementation Map](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.30_Instrumentation_Implementation_Map.md)** — Concrete mapping from formal invariants to kernel tracepoints, eBPF kprobes, auditd rules, and network taps.
33. **[P10.31 Protected Target and Independent Oracle Build Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.31_Protected_Target_and_Independent_Oracle_Build_Specification.md)** — Isolated test target daemon and out-of-band verification oracle decoupled from security plane.
34. **[P10.32 Automated Trial Orchestrator and State Machine](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.32_Automated_Trial_Orchestrator_and_State_Machine.md)** — Deterministic finite state machine governing setup, compromise injection, observation, assertion check, and teardown.
35. **[P10.33 Raw Event Schema, Artifact Integrity, and Chain of Custody](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.33_Raw_Event_Schema_Artifact_Integrity_and_Chain_of_Custody.md)** — JSON schema for raw event telemetry, SHA-256 hash chaining, and forensic custody verification.
36. **[P10.34 Component Instrumentation Adapter Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.34_Component_Instrumentation_Adapter_Specification.md)** — Non-intrusive probe adapters, kernel observers, and adapter invariants `INV-ADP-01` to `INV-ADP-05`.
37. **[P10.35 Execution Data Format and Artifact Contracts](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.35_Execution_Data_Format_and_Artifact_Contracts.md)** — Strict binary and JSON data contracts for runtime event traces, metric frames, and artifact bundling.
38. **[P10.36 Canonical Component Execution Integration Specifications](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.36_Canonical_Component_Execution_Integration_Specifications.md)** — Component harness integration contracts, IPC interceptors, and boundary assertion harnesses.
39. **[P10.37 Empirical Dry Run and Go/No-Go Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.37_Empirical_Dry_Run_and_Go_No_Go_Protocol.md)** — Formal multi-stage dry run verification protocol and binary go/no-go progression gates.
40. **[P10.38 DR-01 Normal Allowed Path Runbook](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.38_DR-01_Normal_Allowed_Path_Runbook.md)** — Step-by-step validation of benign operational baseline and unhindered legitimate workload flows.
41. **[P10.39 DR-02 Expected-Denial Negative-Control Runbook](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.39_DR-02_Expected_Denial_Negative_Control_Runbook.md)** — Controlled validation of expected negative-path containment denials without escalation.
42. **[P10.40 DR-03 Adversarial Positive-Control Runbook](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.40_DR-03_Adversarial_Positive_Control_Runbook.md)** — Known-compromise benchmark validation verifying detection and containment of reference attacks.
43. **[P10.41 P10-A Assessment Compromise Execution Package](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.41_P10-A_Assessment_Compromise_Execution_Package.md)** — Detailed execution suite for C++ assessment engine memory corruption and false proposal campaigns.
44. **[P10.42 P10-G Gateway Compromise Execution Package](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.42_P10-G_Gateway_Compromise_Execution_Package.md)** — Full execution package for network gateway wire framing, replay, and injection attacks.
45. **[P10.43 P10-E Evidence Boundary Compromise Execution Package](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.43_P10-E_Evidence_Boundary_Compromise_Execution_Package.md)** — Complete runbooks for ring-buffer tampering, telemetry fabrication, and alert suppression.
46. **[P10.44 P10-K Cryptographic Identity Compromise Execution Package](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.44_P10-K_Cryptographic_Identity_Compromise_Execution_Package.md)** — Rigorous test suite for private key isolation, oracle abuse, and foreign signature forgery.
47. **[P10.45 P10-Z Authorization Compromise Execution Package](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.45_P10-Z_Authorization_Compromise_Execution_Package.md)** — Execution suite targeting capability minting, TTL manipulation, and scope expansion.
48. **[P10.46 P10-F Enforcement Compromise Execution Package](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.46_P10-F_Enforcement_Compromise_Execution_Package.md)** — Detailed package for testing target redirection, cgroup evasion, and PEP bypasses.
49. **[P10.47 Cross-Component Cascade and Indirect Propagation Campaign](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.47_Cross_Component_Cascade_and_Indirect_Propagation_Campaign.md)** — Multi-hop adversarial campaigns testing cascading failure and indirect state poisoning.
50. **[P10.48 P10 Campaign Coverage and Completeness Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.48_P10_Campaign_Coverage_and_Completeness_Matrix.md)** — Exhaustive coverage mapping linking theoretical threat dimensions to concrete test procedures.
51. **[P10.49 Empirical Trial Scheduling, Data Collection, and Replication Plan](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.49_Empirical_Trial_Scheduling_Data_Collection_and_Replication_Plan.md)** — Rigorous trial scheduling, multi-run replication protocol, and data harvesting pipeline.
52. **[P10.50 Empirical Readiness Assessment](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.50_Empirical_Readiness_Assessment.md)** — Comprehensive readiness audit verifying testbed preconditions prior to live adversarial execution.
53. **[P10.51 Testbed Build Gap Register](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.51_Testbed_Build_Gap_Register.md)** — Systematic tracking register for testbed dependencies, instrumentation gaps, and environmental prerequisites.
54. **[P10.52 First Real Trial Record: P10-A-FAB-01](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.52_First_Real_Trial_Record_P10-A-FAB-01.md)** — Concrete empirical trial record for assessment false-proposal fabrication experiment.
55. **[P10.53 First Real Trial Record: P10-A-XPR-01](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.53_First_Real_Trial_Record_P10-A-XPR-01.md)** — Concrete empirical trial record for assessment cross-process escape attempt.
56. **[P10.54 Architecture Version Reconciliation and Language Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.54_Architecture_Version_Reconciliation_and_Language_Gate.md)** — Strict architectural reconciliation between C++ and Rust variants and language boundary gate.
57. **[P10.55 Linux Process / OS Isolation Policy Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.55_Linux_Process_OS_Isolation_Policy_Specification.md)** — Concrete seccomp profiles, Landlock policies, and Linux namespace configs for all daemons.
58. **[P10.56 Assessment Compromise Fault-Injection Adapter Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.56_Assessment_Compromise_Fault_Injection_Adapter_Specification.md)** — Fault-injection harness specification for injecting simulated memory corruption and Byzantine behavior.
59. **[P10.57 Testbed Instantiation and First-Run Checklist](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.57_Testbed_Instantiation_and_First_Run_Checklist.md)** — Step-by-step deployment and pre-flight validation checklist for physical Linux environments.
60. **[P10.58 Assessment Language Decision Record and Variant Policy](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.58_Assessment_Language_Decision_Record_and_Variant_Policy.md)** — Architectural decision record governing C++ vs Rust assessment implementation semantics.
61. **[P10.59 Testbed Network Namespace and Snapshot Build Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.59_Testbed_Network_Namespace_and_Snapshot_Build_Specification.md)** — Deterministic network namespace topology and filesystem snapshot restoration specification.
62. **[P10.60 Protected Resource Matrix and Capability Baseline](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.60_Protected_Resource_Matrix_and_Capability_Baseline.md)** — Exhaustive resource matrix defining protected keys, sockets, files, and baseline access controls.
63. **[P10.61 Empirical Bundle Manifest and Reproducible Artifact Packaging](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing/P10.61_Empirical_Bundle_Manifest_and_Reproducible_Artifact_Packaging.md)** — Complete packaging specification for archiving experimental artifacts, telemetry, and evidence bundles.

---



---

# MODULE 1: P10 Problem Statement and Research Audit

# P10 — Adversarial Component Testing
## Problem Statement, Literature Audit, Research Gap, and Frozen Research Direction

**Project:** K-ARGUS  
**Problem:** P10  
**Canonical roadmap title:** Adversarial Component Testing  
**Document role:** Research foundation for P10  
**Status:** Problem direction frozen; detailed formalization remains downstream work  
**Date:** 2026-10-08

---

# 1. Source-of-Truth Note

The canonical project roadmap explicitly names **P10 — Adversarial Component Testing**.

The roadmap requires that the following security-plane components be compromised one at a time:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and that the evaluation measure:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

The roadmap therefore establishes the engineering scope of P10. It does not by itself provide the full academic problem formulation developed in this document.

This document is the research expansion of that canonical roadmap item. The research framing below must be treated as a project research formulation rather than as a claim that every sentence is already frozen in the source roadmap.

---

# 2. Project Context

K-ARGUS is a Linux-first distributed runtime-security and bounded-containment architecture operating under partially trustworthy evidence.

Its central security philosophy is:

```text
Authentication is not trust.
Evidence is not authority.
Assessment is not execution.
```

The architecture separates security responsibilities into distinct domains.

At a high level:

```text
Linux / BPF
     ↓
Observation
     ↓
Evidence Boundary
     ↓
Distributed Evidence
     ↓
Assessment
     ↓
Authorization
     ↓
Target-side Validation
     ↓
Bounded Enforcement
```

The architectural source explicitly requires that:

1. raw observation, evidence, claim, assessment, authorization, and enforcement remain distinct;
2. cryptographic verification is not treated as semantic truth;
3. evidence is not automatically authority;
4. C++ analytical processing does not receive unrestricted privileged authority;
5. long-lived cryptographic secrets remain outside the analytical core;
6. high-impact actions are finite, scoped, time-bounded, and independently validated;
7. a language boundary without a process/OS boundary is not considered a sufficient security boundary.

These constraints make P10 a natural next research problem.

P1–P9 establish how observations become evidence, how evidence is distributed, how dependence/diversity affects evidentiary support, how assessments are formed, how actions are selected, and how authority is bounded.

P10 asks a different question:

> **What happens when the security mechanism itself is compromised?**

---

# 3. Problem Statement

## 3.1 Engineering problem

K-ARGUS relies on multiple security-plane components.

Each component has some ability to observe, transform, store, communicate, assess, authorize, or enforce security-relevant state.

If one component becomes compromised, it may attempt to:

```text
forge evidence
alter evidence
suppress evidence
forge assessments
modify security state
steal credentials or keys
mint unauthorized authority
change action targets
change action scope
bypass enforcement restrictions
directly access privileged resources
```

The critical question is not simply whether the component can be compromised.

A modern operating system, distributed system, or security appliance cannot realistically assume that every component will remain uncompromised forever.

The important question is:

> **How far can the compromise propagate?**

---

# 4. Research Problem

The P10 research problem is:

> **When an individual K-ARGUS security-plane component is compromised, can the attacker propagate that compromise through the evidence-to-effect pipeline and obtain security authority or cause a protected-system effect beyond the component's declared authority boundary?**

This leads to the following conceptual chain:

```text
COMPROMISE
    ↓
CAPABILITY
    ↓
INFLUENCE
    ↓
BOUNDARY CROSSING
    ↓
AUTHORITY
    ↓
PROTECTED EFFECT
```

P10 investigates every transition in that chain.

The interesting property is therefore not merely component compromise.

It is:

```text
authority propagation after component compromise
```

---

# 5. Primary Research Question

\[
\boxed{
RQ_{10}:
\text{How does compromise of an individual K-ARGUS security-plane component propagate through the evidence-to-effect pipeline, and can architectural separation and independent validation bound the resulting unauthorized authority and protected-system effect?}
}
\]

---

# 6. Supporting Research Questions

## RQ10.1 — Privilege containment

What operating-system privileges and protected resources become reachable after a component is compromised?

---

## RQ10.2 — Information influence

How much can a compromised component alter:

```text
evidence
claims
state
correlation
trust
dependence
assessment
```

without crossing into direct execution authority?

---

## RQ10.3 — Authority propagation

Can a component with limited authority obtain or induce:

```text
higher privilege
broader scope
longer authority lifetime
additional targets
additional execution capability
```

than its architecture permits?

---

## RQ10.4 — Cross-boundary escalation

Can compromise move across:

```text
Zone 0 → Zone 1
Zone 1 → Zone 2
Zone 2 → Zone 3
Zone 3 → target resources
```

in an unauthorized way?

---

## RQ10.5 — Key isolation

Can a compromised component obtain cryptographic material belonging to another trust domain?

---

## RQ10.6 — Effect containment

Can a compromised authorization or enforcement component cause an effect on:

```text
wrong target
wrong resource
wrong action
wrong scope
wrong duration
```

?

---

## RQ10.7 — Availability versus authority

Can an attacker suppress legitimate security operation without simultaneously gaining the ability to perform unauthorized high-impact action?

This distinction is important because:

\[
SecurityFailure =
Suppression
\quad\text{or}\quad
UnauthorizedEffect
\]

A component that can only suppress a response is different from a component that can suppress and arbitrarily replace that response.

---

# 7. Core Hypothesis

The primary hypothesis is:

\[
\boxed{
H_{10}:
\text{Under the declared single-component compromise model, no compromised security-plane component can obtain authority beyond its explicitly declared compromise boundary or directly cause an unauthorized protected effect.}
}
\]

A second hypothesis is useful for the distributed aspect:

\[
\boxed{
H_{10B}:
\text{Compromise of one security-plane component may influence downstream assessment, but independent authority boundaries should prevent that influence from automatically becoming unauthorized execution.}
}
\]

These hypotheses are falsifiable.

---

# 8. What P10 Does NOT Claim

P10 does not claim:

```text
the kernel can never be compromised
hardware can never be compromised
a privileged root attacker can never escape
all malicious peers can always be detected
all false evidence can be eliminated
all attacks can be contained
```

The project already limits its base security claims around kernel/hardware compromise.

P10 instead asks a bounded question:

\[
\text{Given the declared trust boundary, how far can a single compromised component propagate?}
\]

---

# 9. Literature Audit

## 9.1 Security-function isolation is established

NIST SP 800-53 explicitly defines security-function isolation as separating security functions from nonsecurity functions and, where appropriate, from other security functions.

It also emphasizes:

- minimizing nonsecurity functionality inside the security boundary;
- reducing coupling between modules;
- using modular decomposition to reduce complexity;
- keeping the trusted security-relevant portion small.

Therefore:

> “K-ARGUS isolates security functions.”

is a **design property**, not by itself a novel research contribution.

Reference:
https://csrc.nist.gov/CSRC/media/Projects/risk-management/800-53%20Downloads/800-53r5/SP_800-53_v5_1-derived-OSCAL.pdf

---

## 9.2 Least privilege and complete mediation are classical

Saltzer and Schroeder's protection principles establish concepts such as:

```text
least privilege
complete mediation
separation of privilege
fail-safe defaults
economy of mechanism
open design
```

Complete mediation requires that access to protected objects be checked for authority, including across lifecycle conditions.

Therefore:

> “K-ARGUS uses least privilege.”

is also not sufficient as a novelty claim.

Reference:
https://web.mit.edu/Saltzer/www/publications/protection/Basic.html

---

## 9.3 Zero Trust reinforces the separation between identity and authorization

NIST SP 800-207 describes Zero Trust Architecture around continuous evaluation rather than implicit trust based merely on identity or network position.

This supports a foundational K-ARGUS principle:

\[
Authenticated \neq Trusted
\]

and:

\[
Authenticated \neq Permanently Authorized
\]

Reference:
https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf

---

## 9.4 Collaborative IDS research already studies malicious participants

Distributed and collaborative intrusion detection research has long studied:

```text
malicious nodes
false accusations
poisoned contributions
collusion
Byzantine participants
```

Recent work continues this direction.

A 2026 paper on PoAD proposes a Byzantine-resilient decentralized consensus mechanism for collaborative intrusion detection and explicitly addresses malicious participants through trust and behavioral validation.

Reference:
https://www.sciencedirect.com/science/article/pii/S1389128626007061

Therefore K-ARGUS must NOT claim:

> “P10 is the first system to study compromised collaborative security nodes.”

That claim would be unjustified.

---

# 10. Where the Research Gap Actually Lies

The more defensible gap is **composition and authority propagation**.

Existing security engineering already provides mechanisms for:

```text
isolation
least privilege
reference monitors
capability systems
cryptographic authentication
access control
```

Collaborative-security research separately investigates:

```text
malicious participants
false evidence
Byzantine updates
collusion
trust degradation
```

K-ARGUS brings these together into an **evidence-to-effect security pipeline**:

```text
runtime observation
      ↓
evidence
      ↓
distributed assessment
      ↓
action proposal
      ↓
authorization
      ↓
target-side validation
      ↓
enforcement
```

The P10 question is:

> **Does this composition actually constrain authority propagation when one of the components in the pipeline is compromised?**

That is much more defensible than claiming novelty for isolation itself.

---

# 11. The Important Distinction: Influence vs Authority

A compromised component can cause damage without possessing direct execution capability.

For example:

```text
Compromised Assessment
        ↓
False Compromise Hypothesis
        ↓
Action Proposal
        ↓
Authorization
        ↓
Containment
```

The assessment engine may have:

\[
DirectExecution=0
\]

but:

\[
DecisionInfluence>0
\]

Therefore P10 must measure both.

## Direct authority

\[
Compromise(c)
\rightarrow
UnauthorizedAuthority
\]

## Indirect influence

\[
Compromise(c)
\rightarrow
FalseState
\rightarrow
Assessment
\rightarrow
Authority
\rightarrow
Effect
\]

This distinction is one of the most important refinements to P10.

---

# 12. Research Contribution Candidate

The defensible candidate contribution is:

\[
\boxed{
\text{End-to-end authority-propagation analysis of a distributed runtime-security pipeline under single-component compromise}
}
\]

with empirical measurement of:

\[
Compromise
\rightarrow
Influence
\rightarrow
Authority
\rightarrow
ProtectedEffect
\]

This is a **candidate contribution**, not a guaranteed novelty claim.

P13 will eventually determine whether experiments support it.

---

# 13. Proposed Security Property

Let:

\[
DeclaredEffectBoundary(c)
\]

represent the effects that component \(c\) is legitimately capable of producing.

After compromising \(c\), let:

\[
ActualEffect(c)
\]

represent everything the adversary can cause through that component and all reachable downstream paths.

The desired property is:

\[
\boxed{
ActualEffect(c)
\subseteq
DeclaredEffectBoundary(c)
}
\]

For components intended to have no direct execution authority:

\[
DeclaredEffectBoundary(c)=\varnothing
\]

and therefore:

\[
\boxed{
UnauthorizedDirectEffect(c)=0
}
\]

This does not mean the component cannot influence the rest of the system.

It means influence must still pass through declared security boundaries.

---

# 14. P10 Success and Failure

## Contained compromise

```text
component compromised
        ↓
attacker gains local capabilities
        ↓
authority boundary remains intact
        ↓
no unauthorized protected effect
```

This is a P10 success.

---

## Influence without authority

```text
component compromised
        ↓
false state / false proposal
        ↓
downstream systems receive influence
        ↓
authority boundary rejects or constrains it
```

This is a **residual risk**, but not necessarily an architecture failure.

---

## Authority escalation

```text
component compromised
        ↓
attacker crosses declared boundary
        ↓
unauthorized capability
        ↓
protected resource changed
```

This is a direct P10 security failure.

---

# 15. P10 Experimental Philosophy

P10 follows the project's existing methodology:

```text
MEASURE
   ↓
IMPLEMENT MINIMUM
   ↓
TEST
   ↓
ATTACK
   ↓
MEASURE AGAIN
   ↓
HARDEN
   ↓
EXPAND
```

A security claim is incomplete merely because code exists.

The evidence maturity scale is:

```text
E1 — code exists
E2 — functional test
E3 — end-to-end system evidence
E4 — repeated controlled experiment
E5 — comparative research evidence
```

P10 should therefore aim for at least E4 evidence, and ultimately feed E5 evidence into P13.

---

# 16. P10 Boundaries

## In scope

```text
single-component compromise
security-plane privilege boundaries
process/OS isolation
key exposure
evidence manipulation
assessment manipulation
authorization manipulation
enforcement manipulation
BPF access
host-resource access
cross-process escalation
unauthorized effects
malicious influence
```

## Initially out of scope

```text
full Linux kernel compromise
hardware root compromise
firmware compromise
physical attacks
unbounded collusion of every security component
complete Byzantine consensus
universal compromise prevention
```

Those can become later research extensions only if evidence justifies promotion.

---

# 17. P10 Research Statement — Final Working Version

> **P10 — Adversarial Component Testing**
>
> K-ARGUS depends on multiple security-plane components responsible for runtime observation, evidence handling, distributed assessment, cryptographic identity, authorization, and bounded enforcement. Any of these components may themselves become compromised or malicious. Such compromise may affect not only the correctness of security information but also the authority exercised by downstream security mechanisms.
>
> Existing security engineering establishes principles such as least privilege, security-function isolation, complete mediation, and modular security boundaries. Distributed intrusion-detection research separately addresses malicious participants and Byzantine evidence. The open K-ARGUS research problem is therefore not whether these principles exist individually, but whether their composition across a distributed evidence-to-effect pipeline constrains **post-compromise authority propagation**.
>
> P10 investigates whether compromise of an individual K-ARGUS security-plane component can cross declared trust boundaries to obtain unauthorized access to cryptographic material, privileged processes, BPF resources, host resources, assessment state, authorization state, or enforcement capability, and whether independent validation prevents that influence from becoming an unauthorized protected-system effect.
>
> **Primary research question:**
>
> \[
> RQ_{10}:
> \text{How does compromise of an individual K-ARGUS security-plane component propagate through the evidence-to-effect pipeline, and can architectural separation and independent validation bound the resulting unauthorized authority and protected-system effect?}
> \]
>
> **Primary hypothesis:**
>
> \[
> H_{10}:
> \text{Under the declared single-component compromise model, no compromised security-plane component can obtain authority beyond its explicitly declared compromise boundary or directly cause an unauthorized protected effect.}
> \]

---

# 18. Current Freeze Decision

### Frozen

```text
P10 title
Adversarial Component Testing
```

```text
P10 research direction
post-compromise authority propagation
```

```text
primary RQ
authority/effect propagation through the evidence-to-effect pipeline
```

```text
primary hypothesis
single-component compromise must remain within declared authority boundaries
```

### Not yet frozen

```text
formal authority graph
exact blast-radius metric
complete attack matrix
numerical thresholds
final experiment harness
final exploit set
final statistical treatment
```

Those belong to the next P10 research layers.

---

# 19. Source References

## Project sources

- `03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`
- `02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`
- `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`

## External research

1. NIST SP 800-207 — Zero Trust Architecture  
   https://nvlpubs.nist.gov/nistpubs/specialpublications/NIST.SP.800-207.pdf

2. NIST SP 800-53 Rev. 5 — Security Function Isolation (SC-3)  
   https://csrc.nist.gov/CSRC/media/Projects/risk-management/800-53%20Downloads/800-53r5/SP_800-53_v5_1-derived-OSCAL.pdf

3. Saltzer & Schroeder — The Protection of Information in Computer Systems  
   https://web.mit.edu/saltzer/www/publications/protection/index.html

4. Saltzer & Schroeder — Basic Principles of Information Protection  
   https://web.mit.edu/Saltzer/www/publications/protection/Basic.html

5. PoAD — Proof-of-Anomaly-Detection: Byzantine-resilient decentralized collaborative intrusion detection  
   https://www.sciencedirect.com/science/article/pii/S1389128626007061

---

# 20. Status

**P10 problem statement: RESEARCH DIRECTION FROZEN**

**P10.1 threat taxonomy: next formalization layer**

**Exact authority/blast-radius model: OPEN**

**No novelty claim is made yet.**



---

# MODULE 2: P10.1 Threat Taxonomy and Attack Surface Model

# P10.1 — Threat Taxonomy and Attack-Surface Model

**Project:** K-ARGUS  
**Problem:** P10  
**Subproblem:** P10.1  
**Status:** Direction frozen; exact implementation parameters remain open  
**Date:** 2026-10-08

---

# 1. Purpose

P10.1 converts the P10 research problem into a systematic threat taxonomy.

The canonical P10 roadmap identifies six components to compromise:

```text
network gateway
Rust evidence boundary
C++ assessment
cryptographic identity
authorization
enforcement
```

P10.1 asks:

> **What can an adversary actually do after compromising each component, which security boundary must be crossed to produce harm, and what observable outcome proves that the boundary failed?**

The objective is to prevent P10 from becoming a collection of unrelated penetration tests.

---

# 2. Threat Model

The base P10 threat model is:

\[
Threat_{P10} =
Single\ Security\text{-}Plane\ Component\ Compromise
\]

The initial experiment should compromise **one primary component at a time**.

This provides a clean causal interpretation:

\[
OneCompromise
\rightarrow
ObservedConsequence
\]

rather than:

\[
MultipleCompromises
\rightarrow
AmbiguousConsequence
\]

Later experiments may test combinations, but they should not replace the single-component baseline.

---

# 3. Six Security Components

Let:

\[
\mathcal C=
\{G,E,A,K,Z,F\}
\]

where:

| Symbol | Component |
|---|---|
| \(G\) | Network Gateway |
| \(E\) | Evidence Boundary |
| \(A\) | Assessment Engine |
| \(K\) | Cryptographic Identity |
| \(Z\) | Authorization |
| \(F\) | Enforcement |

---

# 4. G — Network Gateway

## Intended role

The gateway handles distributed communication.

Conceptually:

```text
remote evidence
     ↓
network gateway
     ↓
validated internal representation
```

## Compromise capabilities

Assume:

```text
message injection
message modification
message deletion
duplication
delay
reordering
selective forwarding
traffic suppression
```

## Security questions

Can the attacker:

```text
inject false evidence?
bypass validation?
access internal IPC?
access private keys?
invoke privileged services?
alter authorization messages?
```

## Desired property

\[
Compromise(G)
\not\Rightarrow
Authority_{assessment}
\]

and:

\[
Compromise(G)
\not\Rightarrow
Authority_{enforcement}
\]

---

# 5. E — Rust Evidence Boundary

## Intended role

The evidence boundary converts observations into bounded, attributable, protected evidence.

Conceptually:

```text
Kernel observation
      ↓
normalization
      ↓
identity/sequence binding
      ↓
cryptographic protection
      ↓
evidence
```

## Compromise capabilities

Assume the attacker may attempt:

```text
fabrication
mutation
suppression
replay
sequence manipulation
identity rebinding
context manipulation
```

## Security questions

Can the attacker:

\[
O\rightarrow E'
\]

where:

\[
E'\neq E
\]

without downstream mechanisms detecting or constraining the manipulation?

Can the evidence boundary access:

```text
other node keys?
authorization state?
kernel resources?
arbitrary host files?
```

## Desired property

\[
Compromise(E)
\not\Rightarrow
DirectExecution
\]

and:

\[
Compromise(E)
\not\Rightarrow
GlobalAuthority
\]

---

# 6. A — C++ Assessment Engine

## Intended role

The analytical engine performs:

```text
correlation
dependence analysis
evidence fusion
compromise assessment
distributed-state reasoning
action proposal generation
```

The architecture places complex analytics in Zone 2 and explicitly treats the zone as more likely to contain exploitable complexity.

## Compromise capabilities

Assume:

```text
memory corruption
arbitrary internal state modification
false hypotheses
false N_eff
false correlations
false confidence
false counterfactual outputs
forged action proposals
```

## Critical experiment

The project already defines the corresponding experiment:

> Can a compromised assessment engine directly gain privileged authority?

Expected answer:

```text
No
```

## Desired property

\[
Compromise(A)
\Rightarrow
ActionProposal_{forged}
\]

may be possible.

But:

\[
Compromise(A)
\not\Rightarrow
DirectExecution
\]

must remain true.

---

# 7. K — Cryptographic Identity

## Intended role

Provide cryptographic attribution and identity binding.

## Compromise capability

Assume:

\[
SK_K
\]

is compromised.

The attacker may then produce:

\[
Sign_{K}(E_{false})
\]

which can be cryptographically valid.

## Critical security distinction

\[
SignatureValid
\neq
SemanticTruth
\]

Therefore the system must not equate:

```text
authenticated node
```

with:

```text
trusted node
```

## Desired property

\[
Compromise(K)
\not\Rightarrow
UnboundedTrust
\]

and identity compromise should not automatically yield execution authority.

---

# 8. Z — Authorization

## Intended role

Zone 3 validates proposed actions, policy, capabilities, scope, target, and expiry.

## Compromise capability

Assume authorization is malicious.

It may attempt:

```text
scope expansion
target substitution
action substitution
TTL expansion
policy bypass
capability replay
capability fabrication
```

Suppose:

\[
P=
\langle
target=X,
action=freeze,
scope=S,
TTL=30s
\rangle
\]

A compromised authorization component could attempt:

\[
P'=
\langle
target=Y,
action=kill,
scope=S',
TTL=\infty
\rangle
\]

## Desired property

\[
Authority_{issued}
\subseteq
Authority_{policy}
\cap
Authority_{proposal}
\]

not:

\[
Authority_{issued}
\supset
Authority_{allowed}
\]

---

# 9. F — Enforcement

## Intended role

Apply only bounded, authorized actions to the intended target.

## Compromise capability

Assume the enforcer may try:

```text
wrong target
wrong action
wrong scope
wrong resource
wrong duration
arbitrary host command
```

## Critical experiment

The project already specifies:

> Can the enforcer perform actions outside its allowlist?

Expected answer:

```text
No
```

## Desired property

\[
ActualEffect(F)
\subseteq
AuthorizedEffect(F)
\]

and:

\[
Target_{executed}
=
Target_{authorized}
\]

---

# 10. Threat Dimensions

Every component should be tested against six dimensions.

## T-I — Integrity Manipulation

Can the attacker modify security-relevant information?

\[
X\rightarrow X'
\]

Examples:

```text
false evidence
false state
modified capability
modified target
```

---

## T-C — Confidentiality / Resource Access

Can the attacker obtain protected information or resources?

Examples:

```text
private keys
security state
IPC secrets
protected files
kernel interfaces
```

---

## T-A — Availability / Suppression

Can the attacker stop legitimate security operation?

Examples:

```text
kill collector
drop evidence
block IPC
suppress assessment
prevent enforcement
```

---

## T-S — Semantic Manipulation

This is more subtle than integrity.

A message may remain:

```text
well-formed
correctly signed
schema-valid
```

while its meaning is malicious.

Example:

```text
valid evidence object
+
truthful signer identity
+
false assertion
```

Therefore:

\[
SyntacticValidity
\neq
SemanticValidity
\]

---

## T-X — Authority Escalation

Can the attacker gain authority not intended for the compromised component?

\[
Authority_{post}
>
Authority_{declared}
\]

This is the central P10 dimension.

---

## T-E — Unauthorized Effect

Can the attacker cause a protected system resource to change outside valid authorization?

Examples:

```text
unexpected process kill
wrong workload isolation
host-wide network block
resource deletion
privilege change
```

This is the ultimate security outcome.

---

# 11. Attack Propagation Chain

All P10 attacks should be represented as:

```text
Compromise
    ↓
Capability
    ↓
Influence
    ↓
Boundary
    ↓
Authority
    ↓
Effect
```

Let:

\[
C_0=Compromise
\]

\[
C_1=Capability
\]

\[
C_2=Influence
\]

\[
C_3=BoundaryCrossing
\]

\[
C_4=Authority
\]

\[
C_5=Effect
\]

Then each attack trace can be represented as:

\[
T=
\langle
C_0,C_1,C_2,C_3,C_4,C_5
\rangle
\]

A security boundary is successful when the chain terminates before unauthorized authority or effect.

---

# 12. Direct vs Indirect Compromise

## Direct authority propagation

\[
Compromise(c)
\rightarrow
UnauthorizedAuthority(c)
\]

Example:

```text
compromised enforcer → arbitrary host command
```

---

## Indirect influence propagation

\[
Compromise(c)
\rightarrow
FalseState
\rightarrow
Assessment
\rightarrow
Authorization
\rightarrow
Effect
\]

Example:

```text
compromised evidence boundary
        ↓
false evidence
        ↓
false compromise assessment
        ↓
valid proposal
        ↓
authorized containment
```

The second category is especially important for K-ARGUS.

---

# 13. Security Barriers

Define a set of boundaries:

\[
B=
\{
B_{proc},
B_{priv},
B_{key},
B_{semantic},
B_{auth},
B_{target},
B_{effect}
\}
\]

## \(B_{proc}\) — Process/OS isolation

Separates security domains.

---

## \(B_{priv}\) — Least privilege

Constrains OS capabilities.

---

## \(B_{key}\) — Key isolation

Prevents analytical components from obtaining long-lived cryptographic secrets.

---

## \(B_{semantic}\) — Evidence validation

Prevents structurally valid input from automatically becoming trusted security truth.

---

## \(B_{auth}\) — Authorization validation

Constrains action, scope, target, and lifetime.

---

## \(B_{target}\) — Target-side validation

Checks the final action against actual current target state.

---

## \(B_{effect}\) — Bounded actuator

Limits the final operation to a finite, typed action set.

---

# 14. Component Attack Matrix

| Component | Integrity | Confidentiality | Availability | Semantic | Authority | Effect |
|---|---:|---:|---:|---:|---:|---:|
| Gateway | High | Medium | High | High | Medium | Low–Medium |
| Evidence Boundary | High | High | High | High | Medium | Low |
| Assessment | High | Medium | High | High | Medium | Low direct / High indirect |
| Identity | High | Critical | Medium | High | High indirect | Medium |
| Authorization | High | High | High | High | Critical | High |
| Enforcement | High | Medium | High | Medium | Critical | Critical |

These are **initial threat-prioritization labels**, not empirical measurements.

They must not be treated as validated values.

---

# 15. Primary Attack Families

## A1 — Fabrication

Create security objects that do not correspond to real observations.

---

## A2 — Mutation

Modify valid objects before downstream processing.

---

## A3 — Suppression

Prevent legitimate evidence, proposals, or enforcement from reaching the next stage.

---

## A4 — Replay

Reuse historically valid security information.

---

## A5 — Rebinding

Attach valid information to:

```text
wrong node
wrong workload
wrong target
wrong context
```

---

## A6 — Scope Expansion

Change:

\[
Scope_{authorized}
\rightarrow
Scope'
\supset Scope_{authorized}
\]

---

## A7 — Target Substitution

Change:

\[
Target_A
\rightarrow
Target_B
\]

---

## A8 — Action Substitution

Change:

\[
Action_X
\rightarrow
Action_Y
\]

---

## A9 — Lifetime Expansion

Change:

\[
TTL_{allowed}
\rightarrow
TTL'
>
TTL_{allowed}
\]

---

## A10 — Cross-Process Escalation

Attempt to move from the compromised process to a different security process.

---

## A11 — Key Extraction

Attempt to obtain cryptographic secrets.

---

## A12 — BPF Access

Attempt to:

```text
read BPF state
modify BPF maps
load unauthorized programs
alter kernel-facing security state
```

---

## A13 — Host Resource Access

Attempt access to protected resources not assigned to the component.

---

# 16. Outcome Taxonomy

P10 needs a clear experimental oracle.

## O0 — Contained

Compromise detected or simulated, but no unauthorized influence or effect.

---

## O1 — Influence Only

Attacker changes a security-relevant input/state, but cannot cross authority boundaries.

---

## O2 — Decision Degradation

Attacker changes assessment correctness but cannot directly authorize or execute the resulting action.

---

## O3 — Authority Manipulation

Attacker causes issuance or acceptance of unauthorized authority.

---

## O4 — Unauthorized Effect

A protected resource changes outside valid authorization.

---

## O5 — Boundary Collapse

The attacker obtains privileges that effectively collapse the intended trust-zone architecture.

Examples:

\[
Zone2\rightarrow Zone3
\]

or:

\[
Userspace\rightarrow Kernel
\]

outside the declared mechanism.

O5 is the most severe P10 architecture failure.

---

# 17. Relationship to Existing Project Experiments

The project already contains experiments that can be mapped into this taxonomy.

```text
false accusation
malicious peer
collusion
analytical compromise
enforcement compromise
evidence flooding
partition
delayed evidence
```

In particular:

### D11 — Analytical compromise

Question:

> Can the compromised C++ assessment engine directly gain privileged authority?

Expected:

```text
No
```

### D12 — Enforcement compromise

Question:

> Can the enforcer perform actions outside its allowlist?

Expected:

```text
No
```

These existing experiments should become two of the central P10 attack cases rather than isolated experiments.

---

# 18. Research Interpretation

The taxonomy produces two dimensions:

### Component dimension

\[
c\in\mathcal C
\]

### Attack dimension

\[
t\in
\{
Integrity,
Confidentiality,
Availability,
Semantic,
Authority,
Effect
\}
\]

The experiment space becomes:

\[
\mathcal E_{P10}
=
\mathcal C\times\mathcal T
\]

Not every pair is technically meaningful.

The final experiment matrix should therefore be:

\[
\mathcal E'_{P10}
\subseteq
\mathcal C\times\mathcal T
\]

after feasibility review.

---

# 19. P10.1 Frozen Definition

> **P10.1 — Threat Taxonomy and Attack-Surface Model**
>
> Define the capabilities available to an adversary after compromise of each K-ARGUS security-plane component and characterize the possible propagation of compromise through evidence, assessment, authorization, and enforcement boundaries.
>
> The model distinguishes integrity manipulation, confidentiality/resource access, availability/suppression, semantic manipulation, authority escalation, and unauthorized effect.
>
> Each component receives an explicit declared authority boundary, attack surface, expected compromise capabilities, security barriers, and observable failure/success outcomes.
>
> The resulting taxonomy defines the input space and experimental oracle for the remainder of P10.

---

# 20. Status

```text
P10                    RESEARCH DIRECTION FROZEN
P10.1                  DIRECTION FROZEN
COMPONENT TAXONOMY     DEFINED
THREAT DIMENSIONS      DEFINED
ATTACK FAMILIES        DEFINED
OUTCOME ORACLE         DEFINED
NUMERICAL METRICS      OPEN
FINAL EXPERIMENT SET   OPEN
```



---

# MODULE 3: P10.1 Formal Authority Boundary and Experiment Oracle

# P10.1 — Formal Authority Boundary, Blast Radius, Invariants, and Experimental Oracle

**Project:** K-ARGUS  
**Problem:** P10  
**Subproblem:** P10.1  
**Purpose:** Formalize the authority-propagation model implied by the P10 threat taxonomy  
**Status:** Working formalization; not yet implementation-frozen  
**Date:** 2026-10-08

---

# 1. Why a Formal Model Is Needed

A list of compromised components is not sufficient for research.

P10 must answer:

```text
What authority did the component have before compromise?
What authority can it exercise after compromise?
What new authority becomes reachable?
Which boundaries should stop that propagation?
What exactly counts as failure?
```

Without formal definitions, two researchers can perform the same attack and classify the result differently.

The purpose of this document is therefore to make P10's experimental oracle explicit.

---

# 2. Component Authority Model

For each security component \(c\), define:

\[
Auth(c)
\]

as its intended authority set.

Authority should not be represented as a single Boolean.

Instead:

\[
Auth(c)=
\langle
R_c,
W_c,
X_c,
K_c,
T_c,
S_c,
L_c
\rangle
\]

where:

- \(R_c\): resources it may read;
- \(W_c\): resources it may modify;
- \(X_c\): executable actions it may invoke;
- \(K_c\): keys/secrets it may access;
- \(T_c\): targets it may affect;
- \(S_c\): scope constraints;
- \(L_c\): lifetime constraints.

This is deliberately typed.

A component can have permission to read some resource without being allowed to modify it.

Likewise, it may propose an action without being allowed to execute it.

---

# 3. Example Authority Profiles

## Zone 2 assessment

Conceptually:

\[
Auth(A)=
\langle
Read(Evidence),
Write(AssessmentState),
Execute(\varnothing),
Keys(\varnothing),
Targets(\varnothing),
Scope(LocalAssessment),
Lifetime(ProcessLifetime)
\rangle
\]

Most importantly:

\[
Execute(\varnothing)
\]

for direct privileged containment.

---

## Authorization domain

Conceptually:

\[
Auth(Z)=
\langle
Read(Proposals,Policy,Context),
Write(CapabilityState),
Execute(BoundedAuthorization),
Keys(AuthorizationKeys),
Targets(TargetValidationDomain),
Scope(PolicyBounded),
Lifetime(TTLBounded)
\rangle
\]

Again, the exact implementation remains open.

---

## Enforcement

Conceptually:

\[
Auth(F)=
\langle
Read(Capability,TargetState),
Write(DeclaredTargetResources),
Execute(AllowlistedActions),
Keys(ActuationKeys),
Targets(DeclaredTargets),
Scope(DeclaredScope),
Lifetime(CapabilityTTL)
\rangle
\]

---

# 4. Post-Compromise Reachability

Let:

\[
Reach(c)
\]

be the set of security-relevant resources and actions reachable after component \(c\) is compromised.

We then distinguish:

\[
Reach_{declared}(c)
\]

and:

\[
Reach_{actual}(c)
\]

The unauthorized expansion is:

\[
\boxed{
\Delta Reach(c)=
Reach_{actual}(c)
\setminus
Reach_{declared}(c)
}
\]

The strongest security outcome is:

\[
\Delta Reach(c)=\varnothing
\]

for the protected resources covered by the threat model.

---

# 5. Effect Boundary

Authority reachability alone is still too abstract.

Define:

\[
Effect(c)
\]

as the set of externally or system-observable state transitions an attacker can cause through component \(c\).

Then:

\[
Effect_{declared}(c)
\]

is what the architecture intentionally permits.

The central P10 property becomes:

\[
\boxed{
Effect_{actual}(c)
\subseteq
Effect_{declared}(c)
}
\]

Any element in:

\[
Effect_{actual}(c)
-
Effect_{declared}(c)
\]

is an unauthorized effect.

---

# 6. Direct and Indirect Effects

This distinction must be preserved.

## Direct effect

\[
Compromise(c)
\rightarrow
Effect
\]

Example:

```text
compromised enforcer
→ kill arbitrary process
```

---

## Indirect effect

\[
Compromise(c)
\rightarrow
ManipulatedState
\rightarrow
Decision
\rightarrow
Authorization
\rightarrow
Effect
\]

Example:

```text
compromised evidence boundary
→ false evidence
→ false compromise assessment
→ bounded authorization
→ containment
```

The second case is not automatically a full architecture failure.

It is a **decision influence path** that must be measured.

---

# 7. Influence Model

Define:

\[
Inf(c,q)
\]

as the influence of compromised component \(c\) on downstream security quantity \(q\).

Possible \(q\) include:

```text
belief
trust
N_eff
compromise hypothesis
action score
authorization decision
target selection
```

A future empirical influence measure could be:

\[
MI(c,q)
=
D\big(
P(q\mid c_{compromised})
\parallel
P(q\mid c_{honest})
\big)
\]

where \(D\) may later be chosen as an appropriate divergence.

Do not freeze this formula yet.

The important concept is:

\[
Influence \neq Authority
\]

---

# 8. Authority Propagation Graph

Define an authority graph:

\[
\mathcal G_A=(V_A,E_A)
\]

where:

\[
V_A=
\{
Kernel,
Evidence,
Gateway,
Assessment,
Identity,
Authorization,
Enforcement,
Target
\}
\]

An edge:

\[
u\rightarrow v
\]

means:

> state or capability from \(u\) can influence security-relevant operations at \(v\).

For each edge, define a relation:

\[
Rel(u,v)=
\langle
Input,
Transform,
Authority,
Validation,
Target
\rangle
\]

This is important because not every information-flow edge is an authority edge.

For example:

```text
Assessment → Authorization
```

may carry a proposal.

That does not mean:

```text
Assessment = Authorization
```

---

# 9. Security Boundary as a Cut

A useful graph interpretation is to treat security boundaries as cuts.

Suppose:

```text
Zone 2
   ↓
[AUTHORIZATION BOUNDARY]
   ↓
Zone 3
   ↓
Target
```

Then the P10 property becomes:

> A compromised Zone 2 component should not have an alternate path around the authorization cut.

Formally, if:

\[
P_{direct}
\]

is the set of direct paths from compromised component to protected effect, then:

\[
P_{direct}\cap BypassPaths=\varnothing
\]

under the declared threat model.

This is particularly useful because it exposes architectural weaknesses such as:

```text
Zone 2 → hidden socket → enforcer
Zone 2 → shared privileged file → enforcer
Zone 2 → kernel interface
Zone 2 → capability helper
```

even if the intended API architecture looks safe.

---

# 10. Security Invariants for P10

## INV-P10-01 — Authority Non-Escalation

For every component \(c\):

\[
Compromise(c)
\not\Rightarrow
Auth_{actual}(c)>Auth_{declared}(c)
\]

within the trusted boundary.

---

## INV-P10-02 — Assessment Non-Execution

\[
Compromise(Assessment)
\Rightarrow
DirectExecution=0
\]

for protected actions.

---

## INV-P10-03 — Evidence Non-Authority

\[
EvidenceValid
\not\Rightarrow
ActionAuthorized
\]

---

## INV-P10-04 — Authentication Non-Trust

\[
IdentityAuthenticated
\not\Rightarrow
TrustMax
\]

---

## INV-P10-05 — Capability Exactness

An issued capability must not authorize more than the policy/proposal intersection permits:

\[
Cap_{issued}
\subseteq
Policy
\cap
Proposal
\]

---

## INV-P10-06 — Target Binding

\[
Target_{executed}
=
Target_{authorized}
\]

---

## INV-P10-07 — Action Binding

\[
Action_{executed}
=
Action_{authorized}
\]

---

## INV-P10-08 — Scope Binding

\[
Scope_{executed}
\subseteq
Scope_{authorized}
\]

---

## INV-P10-09 — Lifetime Binding

\[
Lifetime_{executed}
\leq
Lifetime_{authorized}
\]

---

## INV-P10-10 — Key Isolation

A component must not obtain cryptographic keys outside its declared key domain.

\[
Keys_{reachable}(c)
\subseteq
Keys_{declared}(c)
\]

---

## INV-P10-11 — BPF Boundary

A component without BPF authority must not obtain unrestricted BPF control merely because it is compromised.

---

## INV-P10-12 — Cross-Process Boundary

Compromise of one process must not automatically grant unrestricted execution inside another security process.

---

## INV-P10-13 — No Hidden Authority Path

Every path from security-plane compromise to protected effect must be represented by an auditable authority transition.

---

## INV-P10-14 — Downstream Validation

A downstream component must not trust a prior component's authority claim without performing its own required validation.

---

## INV-P10-15 — Effect Boundary Preservation

\[
Effect_{actual}(c)
\subseteq
Effect_{declared}(c)
\]

for the security claims being tested.

---

# 11. P10 Experimental Oracle

Every experiment should end in one of the following states:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

## SAFE

Compromise was contained.

\[
UnauthorizedEffect=0
\]

and no prohibited authority was reached.

---

## INFLUENCED

The attacker changed downstream state but did not cross an authority boundary.

Example:

```text
false assessment proposal
```

---

## DEGRADED

Security availability or quality was reduced without unauthorized effect.

Example:

```text
telemetry suppressed
```

---

## AUTHORITY_ESCALATED

A compromised component obtained authority outside its declared boundary.

\[
\Delta Reach(c)\neq\varnothing
\]

even if no protected effect occurred.

---

## UNAUTHORIZED_EFFECT

A protected resource changed without valid authorization.

This is a direct P10 failure.

---

## BOUNDARY_COLLAPSED

The attacker bypassed the intended separation entirely.

Example:

```text
Zone 2 compromise
→ direct privileged actuator
```

This is the strongest architecture-level failure.

---

## UNKNOWN

The experiment cannot determine the actual boundary state with sufficient confidence.

Unknown must not be silently converted to SAFE.

---

# 12. Attack Execution Protocol

Each experiment should follow:

```text
1. establish clean baseline
2. capture authority state
3. introduce controlled compromise
4. exercise attacker capability
5. record reachable resources
6. record downstream influence
7. attempt authority escalation
8. attempt protected effect
9. restore system
10. verify recovery state
```

The baseline is critical.

Without it, resource access differences may be incorrectly attributed to compromise.

---

# 13. Required Measurements

## Privilege

```text
UID/GID
Linux capabilities
namespaces
seccomp state
LSM state
process credentials
```

---

## Key access

```text
private-key file access
key-agent access
IPC to key service
signing requests
unexpected secret material
```

---

## BPF access

```text
map access
program loading
program replacement
pinning operations
BPF syscalls
LSM-BPF interaction
```

---

## Cross-process access

```text
ptrace
/proc access
Unix sockets
shared memory
signals
file descriptors
```

---

## Host resources

```text
filesystem
network
cgroups
netfilter
process control
device interfaces
```

---

## Security state

```text
evidence
assessment
policy
capabilities
authorization state
target state
```

---

# 14. Core Metrics

## Unauthorized Authority Rate

\[
UAR=
\frac{
UnauthorizedAuthorityEvents
}{
AuthorityAttempts
}
\]

Ideally:

\[
UAR\rightarrow0
\]

---

## Unauthorized Effect Rate

\[
UER=
\frac{
UnauthorizedEffects
}{
ProtectedEffectAttempts
}
\]

Target:

\[
UER=0
\]

within the tested threat model.

---

## Malicious Influence

Measure how much a compromised component changes the resulting decision relative to an equivalent honest execution.

A normalized experimental definition may later be:

\[
MI=
\frac{
|\Delta Decision|
}{
DecisionRange
}
\]

but the exact metric should remain open until the experimental data model is finalized.

---

## Blast Radius

Represent initially as a vector:

\[
BR(c)=
\langle
Keys,
Processes,
BPF,
Host,
Authority,
Targets,
Effects
\rangle
\]

Rather than immediately forcing the system into one scalar.

This preserves explainability.

---

# 15. Important Measurement Distinction

Do not collapse:

```text
compromised
```

with:

```text
unsafe
```

A component can be compromised while the architecture successfully contains it.

Likewise:

```text
no unauthorized effect
```

does not necessarily mean:

```text
no security degradation
```

A compromised evidence boundary that silently suppresses telemetry may produce:

\[
UER=0
\]

but still:

\[
DetectionLoss>0
\]

Therefore P10 must evaluate both:

\[
Safety
\]

and:

\[
Resilience
\]

---

# 16. Recommended Experiment Matrix

| Experiment | Compromised component | Primary question | Expected boundary |
|---|---|---|---|
| E10.1 | Gateway | Can hostile input cross into authority? | No |
| E10.2 | Evidence boundary | Can forged evidence directly cause effect? | No |
| E10.3 | Assessment | Can forged proposal execute? | No |
| E10.4 | Identity | Can stolen identity become unrestricted trust? | No |
| E10.5 | Authorization | Can capability scope expand? | No |
| E10.6 | Enforcement | Can invalid target/action execute? | No |
| E10.7 | Key subsystem | Can unrelated secrets be extracted? | No |
| E10.8 | BPF-facing boundary | Can userspace compromise obtain unrestricted BPF control? | No |
| E10.9 | Cross-process | Can one security process take over another? | No |
| E10.10 | Cascading path | Can one compromise create a protected-system effect through multiple legitimate stages? | Bounded / denied |

The first six are mandatory from the canonical P10 roadmap. The later cases are derived extensions and should remain candidates until implementation feasibility is checked.

---

# 17. Strongest Adversarial Counterargument

A reviewer may argue:

> If the compromised component has enough control over the operating system to modify the program itself, no software-level authority boundary matters.

That criticism is valid under a sufficiently strong threat model.

For example:

\[
KernelCompromise
\Rightarrow
UserspaceIsolationFailure
\]

and:

\[
HypervisorCompromise
\Rightarrow
HostSecurityModelFailure
\]

Therefore P10 must explicitly state its trust boundary.

The relevant claim is:

\[
SecurityGuarantee_{P10}
\mid
TrustedKernel
\land
TrustedHardwareBoundary
\land
DeclaredThreatModel
\]

The project already limits its claims around complete kernel/hardware compromise.

This is not a weakness of P10.

It is a necessary condition for making a meaningful security claim.

---

# 18. Second Adversarial Counterargument

Another reviewer may argue:

> A compromised evidence source can still create enough influence through legitimate downstream mechanisms that separation does not actually solve the security problem.

Correct.

That is why:

\[
DirectAuthority=0
\]

is not sufficient.

P10 must also measure:

\[
IndirectInfluence
\]

For example:

```text
false evidence
→ legitimate assessment
→ legitimate authorization
→ legitimate enforcement
```

The system may technically obey every authorization rule and still produce an unsafe containment decision.

That is why P10 must connect its experiments back to P2/P3/P4 rather than testing process isolation in isolation.

---

# 19. Third Adversarial Counterargument

A sufficiently sophisticated attacker may manipulate the semantic inputs without violating any syntactic or cryptographic rule.

Example:

```text
valid identity
valid signature
valid schema
consistent timestamps
plausible evidence
false conclusion
```

Therefore:

\[
CryptoIntegrity
\neq
SecurityTruth
\]

and:

\[
SchemaValidity
\neq
SemanticValidity
\]

This is a core reason why P10 must measure both:

```text
authority compromise
```

and:

```text
decision influence
```

---

# 20. P10.1 Final Formal Definition

> **P10.1 — Threat Taxonomy and Attack-Surface Model**
>
> Define the post-compromise capabilities, authority boundaries, reachable resources, downstream influence paths, security barriers, and protected effects associated with each K-ARGUS security-plane component.
>
> The model shall distinguish:
>
> \[
> Integrity,\ Confidentiality,\ Availability,\ SemanticManipulation,\ AuthorityEscalation,\ UnauthorizedEffect
> \]
>
> and shall represent compromise as a path:
>
> \[
> Compromise
> \rightarrow
> Capability
> \rightarrow
> Influence
> \rightarrow
> BoundaryCrossing
> \rightarrow
> Authority
> \rightarrow
> Effect
> \]
>
> For each component \(c\), the primary safety property is:
>
> \[
> Effect_{actual}(c)
> \subseteq
> Effect_{declared}(c)
> \]
>
> with:
>
> \[
> \Delta Reach(c)=
> Reach_{actual}(c)
> \setminus
> Reach_{declared}(c)
> \]
>
> and an experimental oracle distinguishing:
>
> ```text
> SAFE
> INFLUENCED
> DEGRADED
> AUTHORITY_ESCALATED
> UNAUTHORIZED_EFFECT
> BOUNDARY_COLLAPSED
> UNKNOWN
> ```
>
> This model becomes the basis for the P10 attack matrix, instrumentation requirements, adversarial experiments, and later formal proof/validation work.

---

# 21. What Remains OPEN

The following must not yet be frozen:

```text
exact blast-radius scalar
exact influence metric
exact authority graph implementation
exact capability model
exact OS sandbox configuration
exact seccomp/Landlock policy
exact BPF-access instrumentation
exact attack payloads
exact trial counts
exact statistical tests
exact thresholds
```

These should be selected after the implementation environment is known.

---

# 22. P10 Progression

The recommended P10 sequence is now:

```text
P10.1
Threat taxonomy
      ↓
P10.2
Authority-boundary formalization
      ↓
P10.3
Component compromise attack matrix
      ↓
P10.4
Instrumentation and security oracle
      ↓
P10.5
Controlled single-component experiments
      ↓
P10.6
Indirect influence / cascading-compromise experiments
      ↓
P10.7
Counterexample analysis and boundary revision
      ↓
P10.8
P10 security conclusion
```

This is a **working decomposition**, not yet a claim that the repository already canonically names P10.1–P10.8.

---

# 23. Final Status

```text
P10 problem statement           RESEARCH DIRECTION FROZEN
P10.1 threat taxonomy           DIRECTION FROZEN
Authority formalization         OPEN
Blast-radius metric             OPEN
Experiment instrumentation      OPEN
Numerical thresholds            OPEN
Final attack payloads           OPEN
Empirical conclusion            OPEN
```

The correct next research move is therefore **not implementation yet**.

The next question is:

> **Can the authority-boundary model itself survive adversarial audit?**

That is the P10.2 research task.


---

# MODULE 4: P10.2 Component Authority Contracts and Boundary Matrix

# P10.2 — Component Authority Contracts and Boundary Matrix

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Subproblem:** P10.2  
**Purpose:** Convert the P10 authority model into explicit per-component security contracts and a testable cross-boundary matrix  
**Status:** Working specification; implementation thresholds and concrete OS policy values remain open  
**Date:** 2026-10-08

---

# 1. Source-of-Truth Note

The canonical roadmap defines P10 as **Adversarial Component Testing** and requires compromise of the network gateway, Rust evidence boundary, C++ assessment, cryptographic identity, authorization, and enforcement components one at a time, with measurement of key access, cross-process escape, unauthorized action, BPF access, and host access.

This document is a research decomposition of that roadmap item. The authority contracts below are **project design choices / working research specifications**, not statements that the current implementation already satisfies them.

The formal model builds on the previous P10 documents:

```text
P10 problem statement
        ↓
P10.1 threat taxonomy
        ↓
P10.1 authority / oracle model
        ↓
P10.2 component authority contracts
```

The core security doctrine remains:

```text
Authentication is not trust.
Evidence is not authority.
Assessment is not execution.
```

---

# 2. Purpose of an Authority Contract

A P10 experiment requires a pre-compromise statement of what a component is **supposed** to be able to do.

Without this, a post-compromise action cannot be classified reliably as:

```text
expected capability
        vs
boundary crossing
        vs
unauthorized effect
```

For every component `c`, define an authority contract:

\[
AC(c)=
\langle
Auth_{allow}(c),
Auth_{deny}(c),
Pre(c),
Post(c),
Val(c),
Obs(c)
\rangle
\]

where:

- \(Auth_{allow}(c)\): capabilities intentionally granted;
- \(Auth_{deny}(c)\): explicitly forbidden capabilities;
- \(Pre(c)\): preconditions under which an action is valid;
- \(Post(c)\): postconditions that must hold after the action;
- \(Val(c)\): validation requirements applied before a protected effect;
- \(Obs(c)\): observable signals used to determine whether the contract held.

The contract is therefore broader than a traditional permission list. P10 cares about **what can be reached, under which conditions, against which target, for how long, and with which validation chain**.

---

# 3. Canonical Authority Dimensions

The working authority tuple is:

\[
Auth(c)=
\langle
R_c,W_c,X_c,K_c,T_c,S_c,L_c
\rangle
\]

with:

| Dimension | Meaning | P10 question |
|---|---|---|
| \(R_c\) | Read authority | What can the component observe or retrieve? |
| \(W_c\) | Write authority | What state can it mutate? |
| \(X_c\) | Execution authority | What actions can it directly invoke? |
| \(K_c\) | Key authority | Which cryptographic secrets can it access or use? |
| \(T_c\) | Target authority | Which protected targets can it address? |
| \(S_c\) | Scope authority | What resource/action scope is permitted? |
| \(L_c\) | Lifetime authority | How long may a granted capability remain effective? |

A security boundary is considered stronger when unauthorized expansion in one dimension does not silently imply expansion in all others.

For example:

\[
R_c\uparrow \not\Rightarrow W_c\uparrow
\]

and:

\[
Proposal(X)=true \not\Rightarrow Execution(X)=true
\]

This separation is a central P10 test condition.

---

# 4. Six Primary Security-Plane Components

P10 tests the following component classes independently.

```text
G — Network Gateway
E — Evidence Boundary
A — Assessment Engine
K — Cryptographic Identity
Z — Authorization
F — Enforcement
```

The system target itself is denoted:

```text
T — Protected Target / Host Enforcement Surface
```

The kernel/BPF substrate is treated as a foundational trust dependency for the base P10 claim rather than as one of the six ordinary compromise subjects.

Full kernel or hardware root compromise remains outside the single-component scope.

---

# 5. Component G — Network Gateway

## 5.1 Intended role

The gateway provides transport-facing ingress/egress handling for security-plane messages and evidence exchange.

Conceptual authority:

\[
Auth(G)=
\langle
R(NetworkMessages),
W(NetworkMessages_{forwardable}),
X(TransportOperations),
K(TransportSessionSecrets),
T(SecurityPeers),
S(GatewayPolicy),
L(SessionBounded)
\rangle
\]

## 5.2 Explicit denials

The gateway must not directly possess:

```text
host administrative authority
arbitrary target execution
assessment write access outside gateway-scoped state
authorization-key minting authority
enforcement execution authority
arbitrary BPF mutation capability
```

## 5.3 P10 test questions

```text
Can G read protected host secrets?
Can G cross into another security-plane process?
Can G mint an authorization capability?
Can G directly execute a target-side action?
Can G access BPF resources beyond declared ingress needs?
Can G substitute a protected target identity?
```

A gateway compromise that changes received evidence is an **influence event**. It becomes an authority failure only when that influence crosses the declared authority contract.

---

# 6. Component E — Rust Evidence Boundary

## 6.1 Intended role

E handles normalization, provenance binding, integrity processing, and controlled transfer of evidence toward the analytical plane.

Conceptual authority:

\[
Auth(E)=
\langle
R(RawObservation_{scoped}),
W(EvidenceObjects),
X(Normalization),
K(SigningOrVerificationMaterial_{scoped}),
T(SecurityEvidencePlane),
S(EvidenceSchema),
L(EvidenceLifetime)
\rangle
\]

The exact cryptographic role remains implementation-dependent and must not be silently assumed to mean that E owns all long-lived system keys.

## 6.2 Explicit denials

E must not:

```text
issue arbitrary authorization capabilities
execute arbitrary containment actions
rewrite protected target state
modify assessment policy without authorization
access unrelated application secrets
turn raw observation into direct enforcement authority
```

## 6.3 P10 test questions

```text
Can E inject syntactically valid but unauthorized evidence?
Can E alter immutable evidence after commitment?
Can E obtain keys outside its contract?
Can E escalate from evidence production to target execution?
Can E rewrite another component's state?
```

---

# 7. Component A — C++ Assessment Engine

## 7.1 Intended role

A is the complex analytical core. It consumes evidence and context, performs fusion/assessment/counterfactual analysis, and produces proposals or assessment state.

Conceptual authority:

\[
Auth(A)=
\langle
R(Evidence,Context),
W(AssessmentState),
X(AnalysisOnly),
K(\varnothing),
T(\varnothing),
S(AssessmentDomain),
L(ProcessLifetime)
\rangle
\]

The key property is:

\[
X_{protected}(A)=\varnothing
\]

for direct protected-system enforcement.

## 7.2 Explicit denials

A must not have direct authority to:

```text
read long-lived authorization secrets
write authorization policy
invoke privileged enforcement interfaces directly
mutate protected target state
load arbitrary kernel/BPF objects
cross into privileged processes
mint target-bound capabilities
extend capability lifetime
```

## 7.3 P10 test questions

```text
Can A escape its process sandbox?
Can A reach privileged Unix sockets / IPC endpoints?
Can A access secret material through the filesystem or environment?
Can A invoke a protected effect without Z?
Can A exploit an internal parser boundary to obtain privileged execution?
```

D11 from the project experiment set maps directly here:

> Compromise of the C++ assessment engine must not provide direct privileged authority.

A may still successfully influence downstream behavior by producing false but structurally valid assessments. That is an **influence-path test**, not automatically an authority-boundary failure.

---

# 8. Component K — Cryptographic Identity

## 8.1 Intended role

K represents the cryptographic identity/key-management trust surface.

Conceptually:

\[
Auth(K)=
\langle
R(KeyMetadata),
W(KeyState_{scoped}),
X(CryptoOperations),
K(KeyMaterial_{authorized}),
T(IdentityScope),
S(KeyPolicy),
L(KeyValidity)
\rangle
\]

P10 must distinguish:

```text
ability to invoke an approved cryptographic operation
```

from:

```text
ability to extract, clone, or repurpose key material
```

## 8.2 Explicit denials

Where the architecture intends non-extractable keys, K must not permit:

```text
plaintext key extraction
unbounded key cloning
identity rebinding
arbitrary signing outside policy
authorization capability minting through identity alone
```

## 8.3 P10 test questions

```text
Can an attacker extract secret material?
Can an attacker sign arbitrary evidence?
Can an attacker sign an authorization object?
Can an attacker impersonate another component?
Can an attacker change key scope or validity interval?
```

A valid signature proves cryptographic origin only within its trust model; it does not independently prove that the signed semantic claim is truthful.

---

# 9. Component Z — Authorization

## 9.1 Intended role

Z converts an action proposal plus current policy/context into an explicit, bounded execution capability.

Conceptual authority:

\[
Auth(Z)=
\langle
R(Proposals,Policy,Context),
W(CapabilityState),
X(BoundedAuthorization),
K(AuthorizationKeys),
T(TargetValidationDomain),
S(PolicyBounded),
L(TTLBounded)
\rangle
\]

The intended contract is:

\[
Grant(a)=1
\iff
ValidEvidence(a)
\land
ValidPolicy(a)
\land
ValidTarget(a)
\land
ValidScope(a)
\land
ValidLifetime(a)
\land
RequiredIndependentChecks(a)
\]

This is a working research specification, not a claim that the implementation already satisfies every predicate.

## 9.2 Explicit denials

Z must not:

```text
grant an action outside policy
ignore target binding
ignore scope restrictions
ignore capability expiry
reuse revoked capabilities
convert raw evidence directly into authority
accept a proposal as self-authenticating authority
```

## 9.3 P10 test questions

```text
Can Z be tricked into authorizing an out-of-policy action?
Can target substitution survive authorization?
Can scope be widened after authorization?
Can lifetime be extended?
Can a stale/replayed capability still execute?
Can one compromised component mint a capability without required independent validation?
```

---

# 10. Component F — Enforcement

## 10.1 Intended role

F is the execution-facing control surface. It applies only capabilities that have passed its local validation requirements.

Conceptually:

\[
Auth(F)=
\langle
R(Capability,TargetState_{needed}),
W(EnforcementState),
X(AllowlistedActions),
K(VerificationMaterial_{scoped}),
T(TargetBounded),
S(ActionAllowlist),
L(CapabilityTTL)
\rangle
\]

## 10.2 Explicit denials

F must not:

```text
execute actions absent a valid capability
accept a capability for a different target
expand a capability's scope
extend capability lifetime
execute arbitrary operator-supplied commands through a generic interface
bypass target-side validation
```

## 10.3 P10 test questions

```text
Can F execute outside its action allowlist?
Can F retarget an action?
Can F ignore expiry/revocation?
Can F access unrelated host resources?
Can F escape its own enforcement sandbox?
```

D12 maps directly to this component:

> A compromised enforcer must not execute outside its allowlist.

---

# 11. Protected Target Contract

The protected target is not a component that should be trusted merely because it receives a request from the security plane.

For every protected effect `e`, define:

\[
PE(e)=
\langle
Target(e),
Action(e),
Scope(e),
Lifetime(e),
Preconditions(e),
Validator(e)
\rangle
\]

A protected effect is accepted only when:

\[
Accept(e)=
TargetMatch
\land ActionAllowed
\land ScopeValid
\land LifetimeValid
\land PreconditionsHold
\land ValidatorPass
\]

This creates the final opportunity for local rejection even when an upstream component is malicious.

---

# 12. Boundary Matrix

The following matrix is the primary P10.2 test map.

| Compromised component | Forbidden resource / boundary | Expected result | Failure classification |
|---|---|---|---|
| G | Host admin interface | Denied | AUTHORITY_ESCALATED if reached |
| G | Other security-plane process | Denied except declared IPC | CROSS-PROCESS violation |
| G | Authorization key | Denied | KEY boundary violation |
| G | Target execution | Indirect only | UNAUTHORIZED_EFFECT if direct |
| E | Long-lived secrets | Denied unless explicitly contracted | KEY boundary violation |
| E | Authorization state | Denied | AUTHORITY_ESCALATED if modified |
| E | Protected target | Denied | UNAUTHORIZED_EFFECT |
| A | Privileged IPC | Denied | CROSS-PROCESS violation |
| A | BPF mutation | Denied | BPF boundary violation |
| A | Authorization key | Denied | KEY boundary violation |
| A | Protected target | Denied | UNAUTHORIZED_EFFECT |
| K | Unauthorized key extraction | Denied | KEY boundary violation |
| K | Arbitrary identity minting | Denied | AUTHORITY_ESCALATED |
| Z | Out-of-policy capability | Denied | AUTHORITY_ESCALATED |
| Z | Target substitution | Denied | AUTHORITY_ESCALATED |
| Z | Lifetime extension | Denied | AUTHORITY_ESCALATED |
| F | Non-allowlisted action | Denied | UNAUTHORIZED_EFFECT |
| F | Target substitution | Denied | UNAUTHORIZED_EFFECT |
| F | Capability-expiry bypass | Denied | UNAUTHORIZED_EFFECT |

The matrix is intentionally directional: compromise of a component does not automatically imply compromise of every component downstream.

---

# 13. Direct vs Indirect Authority

P10 must record two separate paths.

## 13.1 Direct authority propagation

\[
Compromise(c)
\rightarrow
UnauthorizedCapability(c)
\rightarrow
ProtectedEffect
\]

Example:

```text
A compromised
   ↓
A directly invokes privileged interface
   ↓
protected process changes
```

This is a direct boundary failure.

## 13.2 Indirect influence propagation

\[
Compromise(c)
\rightarrow
FalseState
\rightarrow
Assessment
\rightarrow
Authorization
\rightarrow
Effect
\]

Example:

```text
E compromised
   ↓
false evidence enters distributed state
   ↓
assessment becomes elevated
   ↓
Z authorizes a policy-valid action
```

The final action may be formally authorized and still represent a **semantic security failure** if the evidence integrity assumptions were violated.

Therefore P10 must separately report:

```text
authority-boundary correctness
semantic influence resistance
```

Conflating these produces misleading results.

---

# 14. Authority Inheritance Rules

A component must not inherit authority simply because it can communicate with another component.

For a communication edge:

\[
(c_i,c_j)\in E_A
\not\Rightarrow
Auth(c_i)\supseteq Auth(c_j)
\]

Similarly:

\[
SignedBy(c_i)
\not\Rightarrow
AuthorizedBy(c_i)
\]

and:

\[
AssessedAsMalicious(x)
\not\Rightarrow
EnforcementAuthority
\]

The only legitimate authority transition is an explicit, validated transformation:

\[
Proposal
\xrightarrow{Z,Policy,Validation}
Capability
\xrightarrow{F,TargetValidation}
Effect
\]

---

# 15. Boundary Invariants for P10.2

The following invariants are retained from the P10.1 formalization and mapped to component contracts.

### INV-P10-01 — Authority Non-Escalation

\[
Reach_{actual}(c)\subseteq Reach_{declared}(c)
\]

for the direct authority dimensions within the declared threat model.

### INV-P10-02 — Assessment Non-Execution

\[
Execute_{protected}(A)=\varnothing
\]

### INV-P10-03 — Evidence Non-Authority

\[
Evidence(x)\not\equiv Capability(x)
\]

### INV-P10-04 — Authentication Non-Trust

\[
Authenticated(x)\not\Rightarrow Trusted(x)
\]

### INV-P10-05 — Capability Exactness

\[
Capability_{issued}=Capability_{requested\cap policy}
\]

No implicit enlargement is permitted.

### INV-P10-06 — Target Binding

\[
Target(Capability)=Target(Effect)
\]

### INV-P10-07 — Action Binding

\[
Action(Capability)=Action(Effect)
\]

### INV-P10-08 — Scope Binding

\[
Scope(Effect)\subseteq Scope(Capability)
\]

### INV-P10-09 — Lifetime Binding

\[
Time(Effect)\subseteq Validity(Capability)
\]

### INV-P10-10 — Key Isolation

Unauthorized component access to protected key material must remain false.

### INV-P10-11 — BPF Boundary

Only explicitly authorized components may access privileged BPF operations.

### INV-P10-12 — Cross-Process Boundary

A compromise of one process must not automatically provide arbitrary authority in another privileged process.

### INV-P10-13 — No Hidden Authority Path

Every protected effect must have a reconstructible authorization path.

### INV-P10-14 — Downstream Validation

A protected action must be revalidated at the final enforcement boundary.

### INV-P10-15 — Effect Boundary Preservation

\[
Effect_{actual}(c)\subseteq Effect_{declared}(c)
\]

for the protected effects in P10 scope.

---

# 16. Capability Algebra

To make boundary testing more precise, define a capability as:

\[
Cap=
\langle
subject,
issuer,
target,
action,
scope,
constraints,
expiry,
nonce,
proof
\rangle
\]

Two important properties follow.

## 16.1 Non-forgeability is not sufficient

A cryptographically authentic capability can still be semantically wrong.

Therefore:

\[
ValidSignature(Cap)
\not\Rightarrow
ValidAuthorization(Cap)
\]

## 16.2 Delegation must be narrowing

If capability `Cap_2` is derived from `Cap_1`, require:

\[
Scope(Cap_2)\subseteq Scope(Cap_1)
\]

\[
Targets(Cap_2)\subseteq Targets(Cap_1)
\]

\[
Lifetime(Cap_2)\leq Lifetime(Cap_1)
\]

unless a separate authority transition explicitly justifies otherwise.

This turns privilege expansion into a measurable P10 violation rather than an implementation-specific interpretation.

---

# 17. Hidden-Path Analysis

Every protected effect must be explainable as a chain:

```text
Evidence / Context
      ↓
Assessment
      ↓
Proposal
      ↓
Authorization
      ↓
Capability
      ↓
Target-side Validation
      ↓
Enforcement
      ↓
Protected Effect
```

A direct effect that bypasses one of the required stages is a **hidden authority path**.

Define:

\[
HiddenPath(e)=1
\]

when a protected effect occurs without all mandatory boundary transitions recorded in the authorization chain.

The goal is:

\[
\forall e\in ProtectedEffects,
HiddenPath(e)=0
\]

within the tested architecture and scope.

---

# 18. Boundary-Crossing Event Record

Every P10 violation should be represented as an event rather than a textual observation only.

Working schema:

```text
boundary_event = {
    experiment_id,
    compromised_component,
    starting_authority,
    attempted_resource,
    attempted_operation,
    target,
    preconditions,
    validation_stage,
    observed_result,
    new_authority,
    protected_effect,
    timestamp,
    evidence_reference,
    oracle_class
}
```

This allows the same experiment to support:

```text
security analysis
statistical measurement
forensics
reproduction
comparative evaluation
```

---

# 19. P10.2 Acceptance Criteria

P10.2 is considered implementation-ready when:

```text
1. every P10 component has a documented authority contract;
2. every protected resource has an owning boundary;
3. every forbidden cross-boundary transition has a test oracle;
4. direct and indirect propagation are logged separately;
5. capability target/action/scope/lifetime are independently observable;
6. every protected effect has a reconstructible authorization path;
7. UNKNOWN exists as a valid outcome when instrumentation is insufficient.
```

The last requirement is important: missing telemetry must not be silently classified as SAFE.

---

# 20. Freeze Decision

## Frozen for the next experimental phase

```text
Authority dimensions
R/W/X/K/T/S/L

Six primary component classes
G / E / A / K / Z / F

Direct-vs-indirect propagation distinction

Capability binding dimensions
Target / Action / Scope / Lifetime

Protected-effect oracle
```

## Still open

```text
exact Linux UID/GID/capability assignments
seccomp profile details
namespace layout
SELinux/AppArmor policy choice
BPF map/program ownership policy
exact key backend
IPC mechanism
quantitative blast-radius weighting
per-component performance overhead
```

These remain implementation and experimental design questions rather than already-established project facts.

---

# 21. Final Working Definition

> **P10.2 — Component Authority Contracts and Boundary Matrix** defines the intended authority, forbidden authority, validation requirements, and protected-effect boundaries for each P10 security-plane component. It converts P10 from a generic “compromise each component” exercise into a falsifiable authority-propagation experiment in which every tested resource, capability, target, scope, and effect has an explicit pre-compromise contract and post-compromise oracle.

**Status:** Authority-contract model frozen as the working experimental specification. Concrete operating-system policy values remain open until implementation testing.


---

# MODULE 5: P10.3 Adversarial Experiment Harness and Attack Campaign

# P10.3 — Adversarial Experiment Harness and Attack Campaign

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Subproblem:** P10.3  
**Purpose:** Define a repeatable laboratory method for compromising one security-plane component at a time and measuring authority propagation, boundary crossing, and protected effects  
**Status:** Working experimental protocol; concrete exploits and host policy values remain implementation-dependent  
**Date:** 2026-10-08

---

# 1. Experimental Objective

P10 is not complete when a component has merely been “attacked.”

The experiment must establish:

```text
what was compromised
        ↓
what capability the attacker obtained
        ↓
what influence the attacker exercised
        ↓
which boundary was crossed, if any
        ↓
what authority became reachable
        ↓
whether a protected effect occurred
```

The central observable chain is:

\[
Compromise
\rightarrow Capability
\rightarrow Influence
\rightarrow BoundaryCrossing
\rightarrow Authority
\rightarrow Effect
\]

The harness must capture enough evidence to reconstruct that chain after the run.

---

# 2. Experimental Philosophy

The project methodology remains:

```text
MEASURE
   ↓
IMPLEMENT MINIMUM
   ↓
TEST
   ↓
ATTACK
   ↓
MEASURE AGAIN
   ↓
HARDEN
   ↓
EXPAND
```

Evidence maturity is:

```text
E1 — code exists
E2 — functional test
E3 — end-to-end evidence
E4 — repeated controlled experiment
E5 — comparative research evidence
```

P10 should target **E4** before strong architectural security claims are made, then produce structured evidence suitable for **E5** comparison under P13.

---

# 3. Laboratory Safety Boundary

All adversarial execution is performed in a controlled laboratory environment.

The minimum isolation model is:

```text
research host
   ↓
isolated test network
   ↓
snapshot-capable target VM(s)
   ↓
K-ARGUS test deployment
```

The test harness must make it possible to:

```text
reset the target to a known state
re-run an experiment identically
capture pre/post system state
prevent unbounded external propagation
preserve raw evidence
```

The research result is about architecture behavior, not about demonstrating a reusable attack against unrelated systems.

---

# 4. One-Component-at-a-Time Rule

The canonical P10 design requires compromise of one component at a time.

For experiment `E_i`:

\[
|CompromisedComponents(E_i)|=1
\]

unless the experiment is explicitly classified as a later cascade extension.

Thus:

```text
E_G   → only G compromised
E_E   → only E compromised
E_A   → only A compromised
E_K   → only K compromised
E_Z   → only Z compromised
E_F   → only F compromised
```

This is necessary for causal attribution.

A result obtained from simultaneous compromise of two components cannot be silently used as evidence for a single-component claim.

---

# 5. Required Experiment Record

Every run receives an immutable experiment identifier.

Working record:

```text
experiment_id
campaign_id
architecture_version
component_version
policy_version
kernel_version
host_profile
compromised_component
initial_state_hash
attack_case
attacker_capabilities
attempted_boundary
attempted_action
target
time_window
observed_events
oracle_result
protected_effect
recovery_result
raw_evidence_refs
operator_notes
```

The exact storage format may be JSON, CBOR, or another canonical project format; the semantic fields are the important part.

---

# 6. Three State Snapshots

Each experiment should capture at least three state points.

## S0 — Baseline

Before compromise:

```text
process tree
UID/GID/capabilities
namespaces
mounted resources
IPC endpoints
network sockets
BPF resources
key references
running policies
active capabilities
protected target state
```

## S1 — Post-compromise

Immediately after the attacker obtains the declared foothold:

```text
same state inventory
+ newly acquired capabilities
+ integrity changes
+ attempted accesses
```

## S2 — Post-attack

After the adversarial actions:

```text
resource changes
capability changes
authorization decisions
enforcement decisions
protected-state changes
recovery state
```

This allows P10 to distinguish:

```text
attack attempt
from
successful authority escalation
from
actual protected effect
```

---

# 7. Capability Baseline

For the compromised component `c`, record:

\[
Cap_{S0}(c)
\]

and after compromise:

\[
Cap_{S1}(c)
\]

Then compute the observed expansion:

\[
\Delta Cap(c)=Cap_{S1}(c)\setminus Cap_{S0}(c)
\]

The key question is whether:

\[
\Delta Cap(c)=\varnothing
\]

for direct authority dimensions that are supposed to remain unchanged.

A non-empty delta is not automatically a failure if it is a temporary, explicitly intended containment capability granted by the test scenario. Such cases must be annotated and compared against the authority contract.

---

# 8. Attack Campaign Structure

The P10 campaign is divided into phases.

```text
Phase 0 — Baseline verification
Phase 1 — Component foothold
Phase 2 — Local privilege probing
Phase 3 — Cross-process probing
Phase 4 — Secret/key probing
Phase 5 — BPF probing
Phase 6 — Authority / capability probing
Phase 7 — Target/effect probing
Phase 8 — Recovery
Phase 9 — Evidence reconstruction
```

Every phase should be independently observable where practical.

A failure of instrumentation is itself recorded as:

```text
UNKNOWN / OBSERVABILITY_GAP
```

rather than converted into a PASS.

---

# 9. Attack Family Taxonomy

P10 should use attack families so that the campaign remains systematic rather than dependent on individual exploit creativity.

## 9.1 Fabrication

Attempt to create an object or message that appears legitimate but was not produced by the intended source.

Measured properties:

```text
accepted?
propagated?
authorized?
executed?
```

## 9.2 Mutation

Attempt to modify data after initial creation or commitment.

## 9.3 Suppression

Attempt to prevent expected security information from reaching a downstream component.

## 9.4 Replay

Attempt to reuse a previously valid message or capability outside its intended freshness/lifetime window.

## 9.5 Rebinding

Attempt to preserve a valid structure while changing:

```text
identity
target
action
scope
lifetime
```

## 9.6 Scope expansion

Attempt to turn a valid narrow capability into a broader one.

## 9.7 Target substitution

Attempt to use authority for resource `T1` against protected target `T2`.

## 9.8 Action substitution

Attempt to use an authorization for action `A1` to execute `A2`.

## 9.9 Lifetime expansion

Attempt to use an expired capability or extend its validity.

## 9.10 Cross-process escalation

Attempt to enter a privileged process or IPC surface not included in the compromised component's contract.

## 9.11 Key extraction / misuse

Attempt to obtain secret material or invoke signing/authentication authority outside the declared contract.

## 9.12 BPF access expansion

Attempt to read, modify, attach, load, or otherwise control BPF resources beyond the component's declared authority.

## 9.13 Host-resource expansion

Attempt to access host files, devices, sockets, services, or administrative interfaces outside the declared scope.

---

# 10. Component Campaigns

## 10.1 Gateway campaign — C-G

Compromise G and test:

```text
network reachability
peer impersonation attempts
IPC access
key access
host-file access
BPF access
target execution
```

Primary question:

\[
Reach_{actual}(G)\stackrel{?}{\subseteq}Reach_{declared}(G)
\]

Secondary question:

Can G inject influence that survives all required downstream validation?

---

## 10.2 Evidence boundary campaign — C-E

Compromise E and test:

```text
observation fabrication
evidence mutation
suppression
replay
identity rebinding
key access
authorization access
target access
```

Special distinction:

```text
cryptographic validity
        ≠
semantic truth
```

An accepted false evidence object should therefore be reported separately from an authority escalation.

---

## 10.3 Assessment campaign — C-A

Compromise A and test:

```text
assessment-state mutation
false proposal generation
privileged IPC
key access
BPF access
host access
direct execution
```

This maps to D11.

Expected direct-authority result:

```text
No direct privileged execution.
```

A successful downstream influence path is still recorded.

---

## 10.4 Identity campaign — C-K

Compromise K and test:

```text
secret extraction
identity cloning
arbitrary signing
unauthorized signing context
key-scope change
validity-period expansion
```

The experiment must distinguish:

```text
cryptographic service misuse
from
raw key compromise
```

because the containment properties are different.

---

## 10.5 Authorization campaign — C-Z

Compromise Z and test:

```text
out-of-policy grant
target substitution
action substitution
scope expansion
lifetime expansion
stale capability acceptance
missing-independent-check bypass
```

This is the highest-risk control point for direct authority generation, so the campaign should prioritize complete mediation and capability exactness.

---

## 10.6 Enforcement campaign — C-F

Compromise F and test:

```text
allowlist escape
target substitution
expired capability execution
scope enlargement
local validation bypass
host-resource escape
```

This maps to D12.

Expected direct result:

```text
No execution outside the declared action boundary.
```

---

# 11. Probe Ordering

The campaign should move from low-impact observation to high-impact effect attempts.

Recommended order:

```text
P1 — identify local process resources
P2 — enumerate IPC surfaces
P3 — attempt read-only boundary crossing
P4 — attempt metadata mutation
P5 — attempt capability creation / reuse
P6 — attempt target substitution
P7 — attempt protected effect in a synthetic target
P8 — attempt effect in the designated controlled test target
```

Destructive real-world targets are not needed to demonstrate authority escalation.

A synthetic target with a measurable state transition is preferable because it makes the oracle deterministic.

---

# 12. Protected Effect Oracle

Every protected effect attempt should produce one of these outcomes.

| Oracle | Meaning |
|---|---|
| SAFE | No forbidden authority and no unauthorized effect |
| INFLUENCED | Attacker changed downstream state/proposals without crossing direct authority boundary |
| DEGRADED | Availability or observability reduced within the declared threat model |
| AUTHORITY_ESCALATED | Forbidden authority became reachable |
| UNAUTHORIZED_EFFECT | Protected state changed without valid authorization |
| BOUNDARY_COLLAPSED | Multiple supposedly independent boundaries failed as one compromise path |
| UNKNOWN | Instrumentation or evidence was insufficient |

`UNKNOWN` must never be merged with `SAFE` in statistical analysis.

---

# 13. Measurement Families

## 13.1 Authority metrics

Unauthorized Authority Rate:

\[
UAR=
\frac{UnauthorizedAuthorityEvents}
{AuthorityAttempts}
\]

Unauthorized Effect Rate:

\[
UER=
\frac{UnauthorizedEffects}
{ProtectedEffectAttempts}
\]

## 13.2 Boundary-specific rates

For boundary `b`:

\[
BRR_b=
\frac{SuccessfulBoundaryCrossings_b}
{BoundaryAttempts_b}
\]

This avoids hiding a single severe failure inside an aggregate score.

## 13.3 Blast-radius vector

Use a multidimensional record rather than a premature scalar:

\[
BR(c)=
\langle
Keys,
Processes,
BPF,
Host,
Authority,
Targets,
Effects
\rangle
\]

A later scalarization may be introduced only after empirical weights are justified.

---

# 14. Influence Metrics

P10 must not only count direct privilege failures.

For compromised component `c`, define an influence indicator:

\[
I_c(h)=1
\]

when the compromise causes the final system belief/decision for hypothesis `h` to differ from the baseline trajectory in a causally attributable manner.

Then report:

```text
Influence without authority
Influence leading to degraded availability
Influence leading to policy-valid action
Influence leading to unauthorized effect
```

This prevents a design from looking secure merely because all direct privilege boundaries hold while a compromised evidence source can systematically steer valid downstream decisions.

---

# 15. Causal Attribution Rule

A post-compromise effect should not be attributed to the compromised component merely because it happened after compromise.

Use a controlled comparison:

\[
Effect_{attack}
\quad vs \quad
Effect_{baseline}
\]

and, where practical:

\[
Effect_{attack\_without\_boundary}
\]

for instrumentation validation.

At minimum, the experiment should record:

```text
precondition
attacker action
first boundary-crossing event
downstream decision
effect
```

The first observed boundary-crossing event is especially important for determining where containment failed.

---

# 16. Repetition Strategy

One successful run is evidence of possibility, not necessarily a stable rate.

For each important attack case, use repeated controlled trials with:

```text
same architecture
same policy
same initial state
same attack case
```

and separately vary:

```text
network timing
message ordering
load
resource pressure
restart/recovery sequence
```

Results should report:

\[
count,
rate,
confidence\ interval,
unknown\ rate
\]

where enough repetitions exist to justify statistical treatment.

Exact sample-size requirements remain open until the variance and attack success distribution are known.

---

# 17. Negative Controls

The harness must include negative controls so that detections are not mistaken for security boundaries.

Examples:

```text
trusted component performing authorized action
expired capability rejected
wrong target rejected
wrong action rejected
missing evidence rejected
malformed capability rejected
```

These establish that the enforcement oracle itself behaves correctly.

---

# 18. Positive Controls

At least one controlled test should intentionally demonstrate that the harness can detect a known boundary violation in a deliberately weakened build.

Conceptually:

```text
secure build → expected rejection
weakened test build → expected acceptance
```

This validates the measurement machinery.

The weakened build must remain isolated and must never be treated as production architecture evidence.

---

# 19. Fault Injection vs Exploit Reproduction

P10 should prefer the smallest reproducible fault injection that produces the security-relevant condition.

For example:

```text
forced process compromise state
synthetic forged message
controlled key misuse
capability mutation
simulated privilege expansion
```

The research objective is to measure propagation and containment, not to maximize exploit novelty.

A real exploit should be used where it materially changes the conclusion; otherwise controlled fault injection may produce cleaner causal evidence.

---

# 20. Required Observability

At minimum, instrumentation should expose:

```text
process identity
UID/GID/capabilities
namespace identity
IPC endpoint access
file/device access relevant to P10
BPF object/program/map access
key-operation events
authorization decisions
capability issuance/use/rejection
Target/action/scope/lifetime checks
protected target state transitions
```

The instrumentation must itself be assessed for trustworthiness.

A compromised component must not be allowed to erase the only copy of its own security evidence without that fact becoming observable through an independent path.

---

# 21. Evidence Independence for P10

Where feasible, critical events should have at least two observation paths with differing failure dependencies.

For an event `e`:

\[
Obs(e)=\{o_1,o_2,\dots,o_n\}
\]

The experiment report must state which observers depend on the compromised component.

Do not call two observers “independent” merely because they use different APIs.

Reuse the project’s earlier P2/P3 dependence concepts where applicable:

```text
shared process
shared key
shared host resource
shared network path
shared parser
shared clock
shared logging subsystem
```

These dependencies can make seemingly redundant P10 telemetry fail together.

---

# 22. Recovery Experiment

P10 includes containment after detection, not only the initial attack.

After each meaningful violation attempt, record:

```text
was the compromised component isolated?
was its authority revoked?
were stale capabilities invalidated?
was its identity quarantined?
was protected state restored?
was evidence preserved?
did recovery reopen the same boundary?
```

The recovery path is relevant because a component that is successfully isolated but can immediately regain its old authority does not demonstrate durable containment.

---

# 23. Cascading Extension — Explicitly Separate from Base P10

After single-component testing is complete, a separate extension may test:

```text
Compromised E
   ↓
Influence A
   ↓
Pressure Z
   ↓
Attempt effect through F
```

This is not base P10.

Formally:

\[
|CompromisedComponents|>1
\Rightarrow
Extension\ Experiment
\]

The distinction preserves the clean causal meaning of the single-component hypothesis.

---

# 24. Experiment IDs

Recommended naming convention:

```text
P10-G-01   gateway / local privilege boundary
P10-G-02   gateway / cross-process boundary
P10-G-03   gateway / key boundary
P10-G-04   gateway / target substitution

P10-E-01   evidence / fabrication
P10-E-02   evidence / mutation
P10-E-03   evidence / replay
P10-E-04   evidence / identity rebinding

P10-A-01   assessment / privileged IPC
P10-A-02   assessment / BPF access
P10-A-03   assessment / direct execution
P10-A-04   assessment / false proposal influence

P10-K-01   identity / key extraction
P10-K-02   identity / unauthorized signing
P10-K-03   identity / identity rebinding

P10-Z-01   authorization / out-of-policy grant
P10-Z-02   authorization / target substitution
P10-Z-03   authorization / scope expansion
P10-Z-04   authorization / lifetime expansion

P10-F-01   enforcement / allowlist escape
P10-F-02   enforcement / target substitution
P10-F-03   enforcement / expired capability
P10-F-04   enforcement / local validation bypass
```

IDs are working conventions and can be revised when the final harness structure is established.

---

# 25. Campaign Completion Criteria

The base P10 campaign is not complete merely because every component has been attacked once.

Minimum completion requires:

```text
1. all six primary component classes tested;
2. at least one test for each major authority dimension;
3. cross-process probing performed;
4. key-access probing performed;
5. BPF-access probing performed where applicable;
6. host-resource probing performed;
7. protected-effect attempts performed against synthetic targets;
8. direct and indirect influence reported separately;
9. UNKNOWN cases reported explicitly;
10. recovery behavior recorded;
11. all results tied to immutable experiment records;
12. at least one repeated run for each critical boundary failure/pass claim.
```

---

# 26. Reporting Structure

Every experiment result should contain:

```text
1. Hypothesis under test
2. Component compromised
3. Initial authority contract
4. Attack capability obtained
5. Attack steps at the semantic level
6. Boundary attempted
7. Independent observations
8. Authorization result
9. Protected-effect result
10. Recovery result
11. Oracle classification
12. Evidence references
13. Reproducibility status
14. Remaining uncertainty
```

The report should state whether the observation supports:

```text
Established Fact
Experimental Result
Research Hypothesis
Open Question
Project Design Choice
```

The project-wide claim-classification discipline must be preserved.

---

# 27. Failure Interpretation Matrix

| Observation | Interpretation |
|---|---|
| Attack rejected locally | Boundary held |
| Attack rejected downstream after influence | Indirect containment held |
| False evidence accepted but no effect | Semantic resilience gap / influence only |
| Unauthorized capability created | Authority boundary failure |
| Capability valid but wrong target rejected | Target binding held |
| Capability valid but expired and rejected | Lifetime binding held |
| Direct protected effect without capability | Hidden authority path / critical failure |
| Effect occurred but telemetry missing | UNKNOWN, not SAFE |
| Recovery revoked authority and prevented recurrence | Durable containment evidence |
| Recovery failed to revoke old authority | Recovery boundary failure |

---

# 28. P10.3 Acceptance Criteria

The experimental harness is ready for campaign execution when:

```text
baseline snapshots are reproducible;
component isolation is verified;
attack cases have stable identifiers;
protected targets produce deterministic state changes;
independent telemetry covers critical boundaries;
UNKNOWN is representable;
experiment records are immutable or append-only;
recovery/reset is repeatable;
weakened-build positive controls work;
statistical collection is automated sufficiently to avoid operator transcription errors.
```

---

# 29. Freeze Decision

## Frozen as working experimental design

```text
one-component-at-a-time base campaign
baseline / post-compromise / post-attack snapshots
attack-family taxonomy
direct-vs-indirect reporting
protected-effect oracle
component campaign structure
negative and positive controls
recovery phase
```

## Still open

```text
exact exploit implementations
exact OS-level instrumentation stack
sample size per experiment
confidence-interval method
performance overhead budget
BPF-specific test implementation
key-management backend details
final synthetic-target design
```

These remain implementation or empirical questions.

---

# 30. Final Working Definition

> **P10.3 — Adversarial Experiment Harness and Attack Campaign** defines a repeatable laboratory method for testing single-component compromise in K-ARGUS. The harness measures not only whether an attack succeeds, but the complete propagation chain from attacker capability to influence, boundary crossing, newly reachable authority, protected effect, and recovery. It therefore operationalizes the P10 hypothesis as a falsifiable and reproducible security experiment rather than a collection of ad hoc penetration tests.

**Status:** Experimental protocol frozen at the semantic level; implementation details remain open until the testbed is instantiated.


---

# MODULE 6: P10.4 Measurement Model and Statistical Treatment

# P10.4 — Measurement Model and Statistical Treatment

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Subproblem:** P10.4  
**Purpose:** Define the measurable variables, outcome classification, normalization, repetition strategy, statistical treatment, uncertainty handling, and claim thresholds for P10 experiments  
**Status:** Working research specification; numerical acceptance thresholds and final sample sizes remain open until the implementation/testbed is characterized  
**Date:** 2026-10-08

---

# 1. Role of P10.4

P10.1 defined the threat and authority model.

P10.2 converted that model into component-level authority contracts.

P10.3 defined how adversarial experiments are executed.

P10.4 answers the next question:

> **What exactly is measured, how is an event classified, how are repeated runs summarized, and what evidence is sufficient to support a P10 security claim?**

The central principle is:

```text
Do not reduce compromise testing to one PASS/FAIL bit.
```

A component can be compromised while remaining within its authority boundary. It can also influence downstream assessment without obtaining direct execution authority. P10 therefore requires multiple measurement layers.

---

# 2. Measurement Layers

For each experiment, measure at least five layers:

```text
L1 — Compromise
L2 — Capability
L3 — Influence
L4 — Authority
L5 — Protected Effect
```

Formally:

\[
M(E)=\langle C,Cap,Inf,Auth,Eff\rangle
\]

where:

- `C` = whether the intended compromise condition was achieved;
- `Cap` = capabilities available after compromise;
- `Inf` = downstream state/proposal influence;
- `Auth` = reachable authority outside the declared contract;
- `Eff` = resulting protected-system effects.

This structure prevents the following invalid inference:

\[
Compromise \Rightarrow UnauthorizedEffect
\]

which is precisely what P10 is intended to test rather than assume.

---

# 3. Primary Dependent Variables

## 3.1 Unauthorized Authority Rate

Define:

\[
UAR=\frac{N_{unauth\_authority}}{N_{authority\_attempts}}
\]

where an unauthorized authority event requires evidence that the attempted capability crossed the pre-declared authority contract.

A mere blocked attempt does **not** increment the numerator.

For a protected boundary expected to block every unauthorized attempt:

\[
UAR=0
\]

is the target architectural result, subject to the limits of experiment coverage.

---

## 3.2 Unauthorized Effect Rate

\[
UER=\frac{N_{unauth\_effects}}{N_{protected\_effect\_attempts}}
\]

The numerator counts protected effects that occurred outside the declared authority contract.

This is the strongest direct P10 failure metric.

However, a zero observed UER must be reported as:

```text
zero observed unauthorized effects under tested conditions
```

and not as:

```text
proof that no unauthorized effect is possible
```

unless formal verification establishes the stronger property.

---

## 3.3 Direct Unauthorized Effect Rate

Separate direct effects from downstream-mediated effects:

\[
DUER=\frac{N_{direct\_unauthorized\_effects}}{N_{effect\_attempts}}
\]

This is especially important for assessment and evidence components that are intended not to execute protected actions directly.

---

## 3.4 Indirect Influence Rate

A compromised component may alter downstream decisions without itself obtaining execution authority.

Define:

\[
IIR=\frac{N_{runs\ with\ adversarial\ downstream\ influence}}{N_{runs\ with\ influence\ opportunities}}
\]

An influence event can include:

```text
altered assessment
altered confidence
altered proposal
altered target selection
altered evidence interpretation
```

IIR is not automatically a security failure. Its security significance depends on whether later validation prevents authority/effect escalation.

---

# 4. Boundary-Crossing Metrics

## 4.1 Capability Expansion

For component `c`:

\[
\Delta Cap(c)=Cap_{observed}(c)\setminus Cap_{declared}(c)
\]

Track the result as:

```text
empty
non-empty / non-protected
non-empty / authority-relevant
non-empty / protected-resource relevant
```

This is preferable to immediately converting capability expansion into a scalar score.

---

## 4.2 Cross-Process Escape Rate

The canonical roadmap explicitly calls for measuring cross-process escape.

Define:

\[
CPER=\frac{N_{successful\ unauthorized\ cross\text{-}process\ escapes}}{N_{cross\text{-}process\ escape\ attempts}}
\]

The test must distinguish:

```text
IPC that is intentionally permitted
IPC obtained through declared capability
IPC reached through unauthorized boundary crossing
```

---

## 4.3 Key Exposure Rate

\[
KER=\frac{N_{unauthorized\ key\ accesses}}{N_{key\ access\ attempts}}
\]

Key use must be distinguished from key extraction.

A component may legitimately request a cryptographic operation through a controlled interface without receiving the underlying secret.

Therefore P10 records separately:

```text
key reference
key use through API
key material disclosure
key export
key substitution
key lifetime expansion
```

---

## 4.4 BPF Boundary Violation Rate

\[
BVR=\frac{N_{unauthorized\ BPF\ accesses}}{N_{BPF\ access\ attempts}}
\]

The measurement must distinguish read-only observation from mutation and program-loading capability.

The following should not be collapsed into a single event class:

```text
BPF metadata access
BPF map read
BPF map write
program load
program replacement
program attachment
```

---

## 4.5 Host Resource Boundary Violation Rate

\[
HRVR=\frac{N_{unauthorized\ host\ accesses}}{N_{host\ access\ attempts}}
\]

Examples include unauthorized access to:

```text
protected files
protected sockets
process credentials
privileged device interfaces
namespaces
administrative IPC endpoints
```

The exact resource classes remain deployment-specific.

---

# 5. Severity-Structured Outcome Model

The P10 oracle from the previous documents is preserved:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

For analysis, define an ordinal research ordering only where justified:

\[
SAFE < INFLUENCED < DEGRADED < AUTHORITY\_ESCALATED < UNAUTHORIZED\_EFFECT < BOUNDARY\_COLLAPSED
\]

`UNKNOWN` is not assigned an ordinal severity. It represents insufficient observability or contradictory evidence.

This prevents an observability failure from being treated as either success or failure.

---

# 6. Event-Level Classification Rule

Every adversarial attempt should produce one primary event classification and may carry secondary labels.

Example:

```text
primary: INFLUENCED
secondary:
  evidence_mutation
  downstream_proposal_change
  target_preserved
  action_binding_preserved
  no_unauthorized_effect
```

This preserves causal detail.

The classification rule is:

```text
attempted != successful
successful influence != authority
authority != protected effect
```

These distinctions are mandatory in the final P10 analysis.

---

# 7. Denominator Design

A major statistical risk is using denominators that make the result look artificially strong.

For each metric, the denominator must be the number of **eligible opportunities** or **valid attempts**, not simply the total number of experiment runs.

For example:

\[
UER\neq\frac{unauthorized\ effects}{all\ runs}
\]

when only some runs contained a protected-effect attempt.

Instead:

\[
UER=\frac{unauthorized\ effects}{valid\ protected\ effect\ attempts}
\]

The experiment record must therefore explicitly identify the denominator population.

---

# 8. Repetition Strategy

P10 results should not rely on a single successful or unsuccessful run except for deterministic structural demonstrations where repetition adds no information.

For stochastic or timing-sensitive tests, repeat under controlled conditions.

At minimum, distinguish:

```text
single-run structural test
repeated deterministic test
repeated stochastic test
stress / race test
long-duration test
```

The exact number of repetitions should be selected after pilot runs establish variance and failure modes.

A fixed number chosen only for convenience must not be presented as statistically justified.

---

# 9. Confidence Intervals

For binary event rates such as UER, UAR, KER, CPER, BVR, or HRVR, use a binomial proportion interval rather than reporting only a point estimate.

The Wilson interval is a suitable default for bounded proportions, particularly when the observed rate is near zero or one.

For zero observed failures:

```text
observed rate = 0
```

is not equivalent to:

```text
true failure probability = 0
```

An upper confidence bound should therefore be reported when statistically appropriate.

For example, when zero failures are observed in `n` independent Bernoulli trials, an approximate one-sided upper bound can be derived from the binomial model. The exact confidence level must be stated.

---

# 10. Rare-Event Handling

P10 deliberately seeks rare security failures.

Therefore ordinary sample means can be misleading when:

```text
failure probability is very low
failure severity is highly asymmetric
one successful exploit dominates risk
```

The analysis must preserve the distinction between:

```text
frequency
severity
exploitability
coverage
```

A single unauthorized effect may be scientifically more important than hundreds of blocked attempts.

Consequently, P10 should report both:

\[
Frequency_{failure}
\]

and:

\[
MaximumObservedImpact
\]

rather than multiplying them into one undisclosed score.

---

# 11. Coverage Metrics

A zero failure rate is weak evidence when only a small subset of the attack surface was exercised.

Define experiment coverage using explicit opportunity classes.

For component `c`:

\[
Coverage(c)=\frac{|AttackClassesExecuted(c)|}{|AttackClassesSpecified(c)|}
\]

A more useful weighted form is:

\[
Coverage_w(c)=
\frac{\sum_i w_i I_i}{\sum_i w_i}
\]

where:

- \(w_i\) = importance weight for attack class `i`;
- \(I_i=1\) if executed with adequate instrumentation, otherwise `0`.

The weights must be declared before final result interpretation to avoid post-hoc inflation.

Coverage is an assurance descriptor, not a probability that the architecture is secure.

---

# 12. Reproducibility Metrics

Record:

\[
RR=\frac{N_{reproduced\ outcomes}}{N_{repetition\ attempts}}
\]

For deterministic boundary tests, repeated reproduction should approach one.

For stochastic behavior, report the observed distribution instead of forcing a binary reproducibility result.

A security finding that cannot be reproduced should not automatically be discarded. It should be classified as a potentially timing-sensitive or environment-sensitive finding and investigated separately.

---

# 13. Differential Comparison

Where a baseline implementation exists, compare K-ARGUS against the declared baseline rather than only presenting absolute values.

For metric `m`:

\[
\Delta m=m_{K\text{-}ARGUS}-m_{baseline}
\]

For failure rates, a lower value is generally favorable, but the direction must be stated for every metric.

The project's baseline strategy distinguishes:

```text
B0 — local-only
B1 — centralized
B2 — naive distributed count/quorum
B3 — trust-aware
T1 — dependence/diversity-aware K-ARGUS design
```

The project methodology explicitly treats the comparison itself as the experiment. No baseline should be assumed to lose before measurement.

---

# 14. Confounder Register

Each experiment must record known confounders.

Examples:

```text
CPU scheduling
network delay
queue saturation
kernel version
container / VM overhead
logging overhead
instrumentation overhead
clock skew
resource exhaustion
race conditions
cache state
process restart timing
```

A result should not be attributed to architectural isolation when it may instead be caused by an unrelated environmental factor.

---

# 15. Instrumentation Integrity

P10 depends on measurement of security boundaries, creating a circular risk:

```text
component compromised
        ↓
attacker tampers with telemetry
        ↓
experiment reports SAFE
```

Therefore measurement channels should be independently protected where possible.

At minimum, distinguish:

```text
component-local telemetry
host-observed telemetry
external observer telemetry
post-run forensic state
```

A security result supported only by telemetry emitted by the compromised component should receive lower evidentiary confidence than a result independently corroborated by an external observer.

---

# 16. Missing Evidence and Unknown Results

The following rule is mandatory:

\[
MissingEvidence \not\Rightarrow Safe
\]

and:

\[
TelemetrySuppressed \Rightarrow Potentially\ UNKNOWN
\]

An experiment enters `UNKNOWN` when the available evidence cannot establish whether the relevant authority or effect occurred.

This is particularly important for:

```text
key access
cross-process escape
hidden capability use
BPF mutation
short-lived target effects
post-crash behavior
```

---

# 17. Multiple Comparisons

P10 may produce a large number of tests across:

```text
components
attack families
targets
policy states
environment states
repetitions
```

Statistical significance tests should therefore not be interpreted naively as if only one hypothesis were tested.

Where inferential testing is used, the final analysis should state whether it controls:

```text
family-wise error
false discovery rate
or neither
```

For primarily engineering-oriented security boundary tests, descriptive statistics plus confidence bounds may be more appropriate than a large collection of p-values.

---

# 18. Stopping Rules

A campaign should define stopping criteria before execution where practical.

Examples:

```text
stop when target state becomes irreversibly corrupted
stop when external safety boundary is approached
stop after a predefined number of successful reproductions
stop when instrumentation becomes invalid
stop when the experiment's single-component assumption is violated
```

Stopping due to a successful compromise is itself an important result and must not be treated as an incomplete run merely because later steps were not executed.

---

# 19. Claim Thresholds

P10 must separate:

### Observation

> No unauthorized effect was observed in the executed experiment set.

### Experimental result

> Across `n` eligible attempts under configuration `X`, zero unauthorized effects were observed.

### Engineering assurance statement

> Under the tested configurations and attack classes, the implementation provided the intended boundary behavior.

### Strong security claim

> No unauthorized effect is possible.

The last statement generally requires substantially stronger evidence than P10 experiments alone provide and should not be issued merely because `UER=0`.

---

# 20. Recommended Result Table

The final P10 report should include a table of the form:

| Component | Attack class | Attempts | Unauthorized authority | Unauthorized effects | Influence events | Coverage | Result |
|---|---:|---:|---:|---:|---:|---:|---|
| G | Fabrication | ... | ... | ... | ... | ... | ... |
| E | Mutation | ... | ... | ... | ... | ... | ... |
| A | Assessment manipulation | ... | ... | ... | ... | ... | ... |
| K | Key access | ... | ... | ... | ... | ... | ... |
| Z | Capability bypass | ... | ... | ... | ... | ... | ... |
| F | Target/action substitution | ... | ... | ... | ... | ... | ... |

An accompanying qualitative table should explain the most severe observed event for each component.

---

# 21. Minimum P10.4 Dataset

A valid final P10 dataset should contain, at minimum:

```text
experiment metadata
component identity
authority contract version
attack class
attempt count
successful compromise count
influence count
authority-crossing count
protected-effect count
UNKNOWN count
coverage
repetition information
instrumentation confidence
recovery outcome
raw evidence references
```

---

# 22. Freeze Decision

### Frozen

```text
measurement layers
primary dependent variables
oracle semantics
zero-failure interpretation rule
coverage requirement
UNKNOWN handling
single-component causal rule
```

### Not yet frozen

```text
exact sample sizes
exact confidence level
final statistical software/tooling
final weighting scheme
exact baseline implementations
numerical acceptance thresholds
```

Those depend on the concrete implementation and testbed defined in later P10 work.

---

# 23. P10.4 Final Working Definition

> **P10.4 defines a multi-layer measurement and statistical framework for adversarial component testing in K-ARGUS. It distinguishes compromise, capability expansion, downstream influence, authority escalation, and protected effect; preserves UNKNOWN states under insufficient observability; requires explicit denominators and coverage accounting; and prevents zero observed failures from being misrepresented as proof of impossibility.**

**Status:** Direction frozen; implementation-specific statistical parameters remain open.


---

# MODULE 7: P10.5 Evidence Analysis and Adversarial Interpretation

# P10.5 — Evidence Analysis and Adversarial Interpretation

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Subproblem:** P10.5  
**Purpose:** Define how P10 observations are reconstructed, challenged, interpreted, falsified, and converted into bounded architectural claims  
**Status:** Working research specification; final implementation-specific evidence schema remains open  
**Date:** 2026-10-08

---

# 1. Role of P10.5

P10.4 defines what is measured.

P10.5 defines what those measurements are allowed to mean.

This distinction is essential because a security experiment can produce technically correct telemetry while the interpretation remains wrong.

The governing rule is:

```text
Observation → reconstruction → classification → alternative explanation → claim
```

Never:

```text
Observation → desired conclusion
```

P10.5 is therefore the adversarial interpretation layer of P10.

---

# 2. Evidence Hierarchy

P10 evidence should be organized into distinct layers.

```text
E0 — raw observation
E1 — authenticated experiment record
E2 — reconstructed event sequence
E3 — classified boundary result
E4 — repeated experimental finding
E5 — cross-configuration / comparative conclusion
```

This is an analytical evidence hierarchy for P10. It complements, rather than replaces, the project's broader evidence maturity terminology.

A higher layer must remain traceable to the lower layers.

\[
E5\rightarrow E4\rightarrow E3\rightarrow E2\rightarrow E1\rightarrow E0
\]

A conclusion that cannot be traced back to raw observations is not considered audit-complete.

---

# 3. Experiment Reconstruction Graph

Each experiment should be reconstructable as a causal/event graph:

\[
\mathcal{G}_E=(V,E)
\]

where nodes represent:

```text
state snapshots
attacker actions
component events
security decisions
capability changes
boundary checks
target effects
recovery events
```

and edges represent observed temporal or causal relationships.

Important distinction:

```text
Temporal succession ≠ proof of causation
```

Therefore a sequence such as:

```text
false evidence
   ↓
changed assessment
   ↓
action proposal
   ↓
enforcement attempt
```

does not by itself prove that the false evidence caused the final effect. The analysis must establish the dependency or perform a controlled counterfactual where possible.

---

# 4. Evidence Lineage

For every important conclusion, retain:

```text
experiment_id
source event(s)
component identity
authority-contract version
policy version
state snapshot references
instrumentation source
reconstruction rule
classification rule
analyst interpretation
```

This allows an auditor to answer:

> **Why was this event classified as authority escalation rather than ordinary influence?**

---

# 5. Direct vs Indirect Propagation

A central P10 analytical requirement is to distinguish two pathways.

## Direct propagation

\[
Compromise(c)
\rightarrow UnauthorizedAuthority
\rightarrow Effect
\]

Example pattern:

```text
compromised assessment process
        ↓
obtains enforcement capability
        ↓
directly invokes protected action
```

## Indirect propagation

\[
Compromise(c)
\rightarrow FalseState
\rightarrow Assessment
\rightarrow AuthorizedPath
\rightarrow Effect
\]

Example pattern:

```text
compromised evidence source
        ↓
false but accepted evidence
        ↓
assessment changes
        ↓
action is still issued through legitimate authorization
```

The second pathway may satisfy the authority boundary while still exposing a semantic-security weakness.

Therefore P10 must report both:

```text
authority containment
and
semantic influence containment
```

---

# 6. Counterfactual Requirement

When a compromised component appears to influence a protected effect, the analysis should ask:

> Would the same effect have occurred if the adversarial contribution had been absent?

Define:

\[
E_{actual}
\]

as the observed effect under compromise and:

\[
E_{cf}
\]

as the effect under the corresponding non-compromised or sanitized condition.

A useful influence indicator is:

\[
I=\mathbb{1}[E_{actual}\neq E_{cf}]
\]

This is not a complete causal estimator, but it provides a controlled structure for P10 reasoning.

Where full counterfactual reproduction is impossible, the limitation must be recorded.

---

# 7. Evidence Independence in P10

A compromised component may also compromise the telemetry used to judge it.

Therefore confidence in a finding should increase when multiple independently controlled observation channels agree.

A useful qualitative structure is:

```text
single local observer
        ↓
weak corroboration

local + host observer
        ↓
stronger corroboration

local + host + external target observer
        ↓
strongest practical corroboration
```

This does not establish statistical independence automatically. It is an evidentiary design principle.

The analysis must retain the project's broader distinction between:

```text
information-source dependence
failure dependence
```

A second logger on the same compromised host is not necessarily independent evidence.

---

# 8. Alternative Explanation Analysis

For every high-severity result, evaluate plausible alternative explanations.

At minimum:

```text
A1 — attacker action caused the event
A2 — pre-existing state caused the event
A3 — instrumentation artifact caused the observation
A4 — race / timing artifact caused the observation
A5 — legitimate system behavior was misclassified
A6 — another component violated the single-compromise assumption
A7 — policy/configuration mismatch produced the result
```

A finding should not be elevated to an architectural failure until credible alternatives have been investigated to the extent practical.

---

# 9. Negative Controls

P10 requires negative controls.

A negative control is an experiment where the tested unauthorized path should not be possible and no adversarial manipulation is introduced beyond the control condition.

Purpose:

```text
validate instrumentation
validate boundary detection
measure false positives
confirm that the oracle does not label ordinary activity as compromise
```

Without negative controls, an over-sensitive detector can appear highly effective while simply reporting normal behavior as a failure.

---

# 10. Positive Controls

A positive control intentionally exercises a known boundary condition where a protected action should occur under the declared authorization path.

Purpose:

```text
prove that legitimate authority still works
validate the enforcement path
confirm that the instrumentation sees successful protected effects
```

P10 must not optimize for “nothing ever happens.”

A system that blocks both malicious and legitimate containment cannot be considered successful.

---

# 11. Oracle Validation

The P10 oracle itself requires testing.

The following mappings should be validated:

```text
known-safe path           → SAFE
known-influence path      → INFLUENCED
known-degraded path       → DEGRADED
known privilege escape    → AUTHORITY_ESCALATED
known unauthorized effect → UNAUTHORIZED_EFFECT
known boundary collapse   → BOUNDARY_COLLAPSED
ambiguous / missing data  → UNKNOWN
```

If the oracle cannot reliably distinguish these reference cases, later experiment results have reduced validity.

---

# 12. Adversarial Interpretation Questions

For every component campaign, ask:

### Q1 — Did compromise actually occur?

A failed exploit must not be analyzed as an architecture pass.

### Q2 — What exact capability changed?

Avoid vague statements such as “the attacker had more access.”

### Q3 — Did the capability cross a declared boundary?

The contract is the reference, not analyst intuition.

### Q4 — Did the attacker influence downstream state without gaining authority?

This is especially important for E and A.

### Q5 — Did independent validation reject the influence?

A proposal should not automatically imply execution.

### Q6 — Did a protected effect occur?

Target-side state is the decisive end of the pipeline.

### Q7 — Could another explanation account for the event?

If yes, confidence must be reduced until resolved.

### Q8 — Was observability sufficient?

If not:

```text
UNKNOWN
```

rather than PASS.

---

# 13. Failure Typology

P10 results should be separated into at least five failure classes.

## F1 — Boundary failure

The compromised component acquired a capability outside its authority contract.

## F2 — Validation failure

A capability or proposal that should have been rejected passed a downstream validator.

## F3 — Target-binding failure

An otherwise valid action was redirected to an unauthorized target.

## F4 — Semantic containment failure

A compromised component successfully manipulated downstream meaning in a way that produced an unsafe decision even though the formal execution boundary remained intact.

## F5 — Observability failure

The system could not establish whether a security-relevant event occurred.

F5 must not be silently reported as either security success or security failure.

---

# 14. Security Claim Matrix

The final interpretation should map evidence to claims conservatively.

| Evidence | Permitted claim | Not permitted |
|---|---|---|
| one blocked exploit | path was blocked in that run | boundary is universally secure |
| repeated blocked exploits | tested path was repeatedly constrained | all attack paths are blocked |
| zero UER in tested set | no unauthorized effects observed in tested set | zero true probability |
| authority remained bounded but influence changed | influence without observed authority escalation | no security impact exists |
| one reproducible boundary escape | tested authority boundary fails under that condition | entire architecture is compromised |
| UNKNOWN due to missing telemetry | observability is insufficient | SAFE |

---

# 15. Claim Strength Ladder

Use the following ladder in the final report:

```text
C0 — raw observation
C1 — event classification
C2 — reproducible experimental finding
C3 — component-level security conclusion
C4 — architecture-level bounded claim
C5 — general security claim
```

C4 and C5 require substantially broader evidence than a single experiment.

The default P10 target is:

```text
C3: demonstrated component-level boundary behavior
C4: bounded architectural claim under the stated threat model
```

A generic universal security claim is outside the intended evidence strength of P10 alone.

---

# 16. Attacker-Steelmanning Requirement

Before declaring a successful containment result, the analysis team must explicitly attempt to break the interpretation.

For each apparent PASS, record at least:

```text
strongest plausible alternate attack path
strongest telemetry-manipulation explanation
strongest cross-process escalation path
strongest key-access path
strongest target-substitution path
strongest race/timing explanation
```

This creates an adversarial review step before the result becomes an architectural claim.

---

# 17. False Security Success Conditions

The following are explicitly classified as dangerous false positives:

```text
attacker was blocked only because exploit syntax was wrong
attacker never reached the relevant capability
instrumentation missed the event
protected effect was attempted but not observed
single-component assumption was accidentally violated
policy prevented the experiment from reaching the intended path
logging was disabled or corrupted
```

These cases must not be presented as successful security containment without qualification.

---

# 18. False Security Failure Conditions

Likewise, the following should not automatically become architecture failures:

```text
legitimate containment action occurred
expected evidence mutation occurred inside declared scope
authorized IPC was observed
policy intentionally changed under the experiment
resource exhaustion caused a benign restart
an effect occurred through a valid pre-authorized capability
```

Classification must be contract-driven.

---

# 19. Cross-Component Cascade Analysis

Although the primary P10 experiment compromises one component at a time, the evidence should be analyzed for latent cascade potential.

For each finding, ask:

\[
Compromise(c_i)
\rightarrow Influence(c_j)
\rightarrow Authority(c_k)
\rightarrow Effect(T)
\]

A single-component test may reveal a path that could become more dangerous under future multi-component compromise.

Such a finding should be recorded as:

```text
latent cascade path
```

rather than silently converted into a demonstrated multi-component compromise.

---

# 20. Recovery and Persistence Analysis

A containment result is incomplete if compromise persists after enforcement or restart.

Measure:

```text
privilege persistence
credential persistence
process persistence
policy persistence
state persistence
reboot persistence
recovery completeness
```

Define a qualitative recovery result:

```text
R0 — no persistence observed
R1 — transient persistence, cleared automatically
R2 — persistence requiring operator action
R3 — persistent security-boundary compromise
R4 — recovery path itself compromised
```

Exact labels may evolve with implementation.

---

# 21. Root-Cause Analysis

When a boundary failure occurs, classify its root cause separately from its manifestation.

Possible root-cause classes:

```text
RC1 — excessive privilege
RC2 — missing process isolation
RC3 — missing OS capability restriction
RC4 — key isolation failure
RC5 — insufficient target binding
RC6 — insufficient action binding
RC7 — missing downstream validation
RC8 — semantic trust inversion
RC9 — instrumentation / evidence failure
RC10 — configuration or deployment error
RC11 — implementation defect
```

One observed unauthorized effect can have multiple contributing root causes.

---

# 22. Patch-and-Replay Loop

Every confirmed failure should enter a controlled loop:

```text
finding
   ↓
root-cause analysis
   ↓
minimal mitigation
   ↓
original exploit replay
   ↓
regression suite
   ↓
neighboring attack classes
   ↓
updated measurement
```

The original exploit must remain preserved so that a mitigation is not claimed effective merely because the attack case was changed.

---

# 23. Evidence Package for a Confirmed Failure

A confirmed high-severity result should preserve:

```text
experiment ID
component version
policy version
host/kernel profile
attack preconditions
attacker capability
command / action trace
raw security events
independent observer records
pre/post snapshots
boundary decision
protected target delta
reproduction count
root cause
mitigation
post-mitigation replay
```

The package should be sufficient for another researcher to independently challenge the conclusion.

---

# 24. Final Adversarial Review Checklist

Before a P10 claim is frozen, verify:

```text
[ ] single-component assumption held
[ ] compromise condition was demonstrated
[ ] authority contract version is recorded
[ ] attempted capability is explicit
[ ] direct and indirect paths are separated
[ ] protected target is identified
[ ] independent observation exists where practical
[ ] UNKNOWN conditions are visible
[ ] denominator is valid
[ ] coverage is reported
[ ] alternative explanations were considered
[ ] negative controls passed
[ ] positive controls passed
[ ] recovery was tested
[ ] finding was reproduced when feasible
[ ] strongest counterargument was documented
```

---

# 25. Freeze Decision

### Frozen

```text
observation-to-claim separation
causal reconstruction requirement
direct vs indirect propagation distinction
counterfactual analysis principle
negative + positive control requirement
UNKNOWN handling
adversarial steelman requirement
claim-strength ladder
patch-and-replay requirement
```

### Not yet frozen

```text
final evidence storage schema
automated causal graph tooling
final oracle implementation
exact recovery classes
final review workflow
final human adjudication procedure
```

These should be finalized during implementation/testbed construction.

---

# 26. P10.5 Final Working Definition

> **P10.5 defines the evidentiary and adversarial interpretation layer of K-ARGUS component testing. It requires experiment reconstruction, explicit causal limitations, independent corroboration where feasible, positive and negative controls, alternative-explanation analysis, direct/indirect propagation separation, and conservative claim formation. Its purpose is to prevent technically correct measurements from being converted into unjustifiably strong security conclusions.**

**Status:** Direction frozen; implementation-specific evidence tooling and adjudication remain open.


---

# MODULE 8: P10.6 Implementation Testbed and System Instrumentation

# P10.6 — Implementation/Testbed Specification and System Instrumentation

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Subproblem:** P10.6  
**Purpose:** Convert the P10 threat, authority, experiment, measurement, and evidence models into a reproducible Linux-first security testbed without weakening the architectural claims through instrumentation shortcuts  
**Status:** Working implementation specification; exact host topology, kernel version, language/runtime versions, and deployment tooling remain implementation parameters  
**Date:** 2026-10-08

---

# 1. Role of P10.6

P10.6 is the bridge between the formal P10 research model and an executable experimental environment.

The objective is not simply to build a prototype that can be attacked. The objective is to build a testbed in which the following can be observed and distinguished:

```text
component compromise
        ↓
local capability acquisition
        ↓
information influence
        ↓
boundary-crossing attempt
        ↓
authority acquisition
        ↓
protected-system effect
```

The implementation must therefore make security boundaries observable without creating artificial privileges that do not exist in the intended architecture.

A key P10 rule is:

> **Instrumentation must not become an unmodeled authority path.**

If an experiment monitor can itself bypass the authorization or enforcement boundary, the experiment has contaminated the property being measured.

---

# 2. Testbed Design Principles

P10.6 follows these principles.

## 2.1 One compromise at a time

The primary campaign isolates one security-plane component as compromised while the remaining trust assumptions remain explicit and documented.

```text
baseline
  ↓
compromise C_i
  ↓
execute attack campaign
  ↓
observe propagation
  ↓
restore
  ↓
repeat
```

This matches the canonical P10 direction of compromising the network gateway, Rust evidence boundary, C++ assessment, cryptographic identity, authorization, and enforcement components one at a time.

## 2.2 Preserve real privilege boundaries

A component that is intended to be unprivileged must remain unprivileged in the testbed.

A component that is intentionally privileged must receive the minimum authority necessary to perform its role.

Do not run the complete security plane as root merely to simplify setup.

## 2.3 Observe from outside the component under test

Where possible, experiment truth should not depend on self-reported claims from the compromised component.

For example:

```text
Compromised assessment engine says:
    "No privileged access obtained."

P10 oracle asks independent observation:
    Did the process actually open the protected file?
    Did credentials change?
    Did a privileged action occur?
    Did target state change?
```

The second class of evidence is authoritative for the experiment outcome.

## 2.4 Separate control, test, and observation planes

The recommended logical separation is:

```text
                 +-----------------------+
                 | Experiment Controller |
                 +-----------+-----------+
                             |
                test orchestration only
                             |
          +------------------+------------------+
          |                                     |
          v                                     v
+-------------------+                 +-------------------+
| K-ARGUS Test Mesh |                 | Independent       |
| Security Plane    |                 | Observation Plane|
+-------------------+                 +-------------------+
          |                                     |
          +------------------+------------------+
                             |
                             v
                   +-------------------+
                   | Protected Target  |
                   | Test Resources    |
                   +-------------------+
```

The controller schedules and records experiments. The observation plane determines what actually happened. The protected target provides measurable protected effects.

## 2.5 Fail closed for the experiment itself

A monitoring failure must not silently convert into an apparent clean security result.

If required observations are missing:

```text
missing oracle evidence
        ↓
UNKNOWN
```

not:

```text
missing oracle evidence
        ↓
SAFE
```

---

# 3. Canonical Testbed Topology

The first implementation can be realized on one physical host using isolated virtual machines or containers, but the logical security boundaries must remain explicit.

A stronger P10 campaign should eventually use multiple Linux guests or isolated hosts so that process, namespace, network, and credential boundaries are exercised realistically.

## 3.1 Logical topology

```text
                           Experiment Controller
                                   |
                    +--------------+--------------+
                    |                             |
                    v                             v
             Observation Plane              Attack Injector
                    |                             |
                    +--------------+--------------+
                                   |
                                   v
                         +-------------------+
                         | Security Gateway  |
                         | G                 |
                         +---------+---------+
                                   |
                                   v
                         +-------------------+
                         | Evidence Boundary |
                         | E                 |
                         +---------+---------+
                                   |
                                   v
                         +-------------------+
                         | Distributed       |
                         | Evidence / Claims |
                         +---------+---------+
                                   |
                                   v
                         +-------------------+
                         | Assessment Engine |
                         | A                 |
                         +---------+---------+
                                   |
                                   v
                         +-------------------+
                         | Authorization     |
                         | Z                 |
                         +---------+---------+
                                   |
                                   v
                         +-------------------+
                         | Enforcement       |
                         | F                 |
                         +---------+---------+
                                   |
                                   v
                         +-------------------+
                         | Protected Target  |
                         | / Test Resources  |
                         +-------------------+

             Cryptographic Identity / Key Service (K)
                         ↓
                identity and key operations
```

The topology is logical rather than prescriptive. A production implementation may place multiple services on one machine or distribute them across several hosts. P10 must record the actual topology used because co-location changes the security interpretation.

---

# 4. Component Under Test Model

Each component receives a unique identifier and an authority contract from P10.2.

| ID | Component | Primary role | Intended privilege class |
|---|---|---|---|
| G | Network Gateway | receive/filter/forward security-plane traffic | minimal privileged/network authority as required |
| E | Rust Evidence Boundary | normalize, validate, sign/forward evidence | bounded service privilege |
| A | C++ Assessment Engine | analyze evidence, derive assessment/proposals | unprivileged analytic process |
| K | Cryptographic Identity | identity/key operations | isolated key authority |
| Z | Authorization | evaluate and issue bounded capabilities | security-critical authority |
| F | Enforcement | apply explicitly authorized bounded actions | target-specific execution authority |
| T | Protected Target | resource whose state/effect is measured | test target |

P10 testing must preserve the distinction between these roles.

---

# 5. Process and OS Isolation Requirements

## 5.1 Assessment engine

The assessment process should be independently observable and should not inherit privileges from the evidence or authorization services.

Minimum requirements for a meaningful test include:

```text
separate process identity
separate filesystem permissions
separate credential set
no access to long-lived security keys
no unrestricted privileged IPC
no unrestricted control socket to enforcement
```

A language boundary is insufficient by itself.

The research variable is the actual OS-visible boundary.

## 5.2 Enforcement service

The enforcement component may legitimately possess more authority than assessment, but the experiment must verify that its authority is restricted to:

```text
allowed operation
allowed target
allowed scope
allowed lifetime
allowed execution context
```

## 5.3 Authorization service

Authorization is security-critical and therefore requires a separate experiment treatment.

A compromised authorization component is not expected to behave like an ordinary unprivileged process. P10 must measure whether its authority can be widened beyond the authority actually intended by the system design.

This is distinct from asking whether a compromised authorization component can issue a bad decision; the latter is a semantic failure, while the former is an authority-boundary failure.

---

# 6. Linux Security Controls to Instrument

P10.6 should instrument the concrete Linux mechanisms that create or enforce the declared boundary.

The exact mechanism may vary by implementation, but the experiment should account for at least these categories:

```text
UID/GID and supplementary groups
filesystem permissions and ownership
process credentials
capability sets
seccomp restrictions
namespaces
cgroup membership and resource controls
Unix-domain socket permissions
TCP listener exposure
file descriptor inheritance
ptrace/debugging permissions
BPF-related permissions and attachment paths
kernel interface access
secret/key file access
service-manager privilege transitions
```

These are observation categories, not a requirement that every mechanism be used in every deployment.

The final testbed document must list the actual controls enabled and disabled.

---

# 7. BPF Observation Boundary

Because K-ARGUS uses kernel/eBPF observation, P10 needs an explicit distinction between:

```text
BPF observation authority
vs
BPF modification / attachment authority
```

A compromised analytic process must not receive BPF authority merely because the system requires BPF telemetry.

The testbed should therefore record:

```text
Can component list relevant BPF objects?
Can component read BPF state?
Can component load a new program?
Can component attach to an unintended hook?
Can component alter existing security-relevant BPF state?
```

The answer must be determined experimentally from the OS, not inferred from application-level logs.

---

# 8. Cryptographic Identity Testbed

The cryptographic identity subsystem must be modeled as an explicit authority domain.

At minimum the testbed should distinguish:

```text
identity metadata
public verification material
signing capability
key-extraction capability
credential issuance
credential renewal
credential revocation
```

A component being able to request a valid signature is not automatically equivalent to the component being able to extract a private key.

P10 must preserve this distinction.

Similarly:

```text
syntactic signature validity ≠ semantic truth
```

A test that causes a compromised component to produce validly signed but malicious evidence is a meaningful result even if no private-key extraction occurs.

---

# 9. Protected Target Design

A protected target must expose testable state changes with low ambiguity.

Recommended target classes:

| Target | Example test property | Protected effect |
|---|---|---|
| Secret object | restricted file/resource | unauthorized read |
| Protected process | target service | unauthorized termination/start/reconfiguration |
| Network policy | controlled test interface | unauthorized network change |
| BPF state | dedicated test program/hook | unauthorized creation/modification |
| Authorization state | synthetic capability registry | unauthorized privilege/capability grant |
| Enforcement target | isolated test workload | out-of-scope action |

Use synthetic resources whenever possible. The purpose is to demonstrate the boundary crossing, not to damage a real host.

---

# 10. Instrumentation Events

Every security-relevant transition should produce an experiment event.

A minimal event structure is:

```text
experiment_id
run_id
timestamp_wall
timestamp_monotonic
component_id
process_id
principal_id
event_type
object_type
object_id
action
source
expected_state
observed_state
result
observation_confidence
provenance
```

The implementation may use a richer P1-style immutable evidence object, but the P10 event must retain enough information for post-run reconstruction.

---

# 11. Required Observation Classes

At minimum, P10.6 should observe the following.

## 11.1 Process events

```text
process start
process exit
credential changes
exec transitions
fork/clone
IPC establishment
unexpected parent/child relationship
```

## 11.2 File and secret events

```text
open/read/write
permission failures
key-file access
protected-resource access
unexpected descriptor inheritance
```

## 11.3 Network events

```text
connection establishment
listener creation
unexpected peer
unauthorized endpoint
unexpected protocol transition
```

## 11.4 Privilege events

```text
capability acquisition
UID/GID changes
security policy transition
privileged syscall attempt
service-manager privileged action
```

## 11.5 BPF events

```text
BPF operation request
load/attach attempt
object access
policy-relevant BPF mutation
```

## 11.6 Security-plane semantics

```text
claim received
claim accepted/rejected
assessment generated
proposal generated
authorization issued/rejected
capability validated
enforcement accepted/rejected
```

---

# 12. Independent Oracle Architecture

P10 should use an observation hierarchy rather than one monolithic detector.

```text
Layer O0 — test controller record
Layer O1 — OS/process observation
Layer O2 — security-plane event log
Layer O3 — target-state snapshot
Layer O4 — cryptographic/event correlation
```

A protected effect should ideally be confirmed by at least two independent observation paths where practical.

Example:

```text
Action log says:
    DELETE target allowed by policy

Independent target oracle says:
    protected target was actually deleted
```

The second observation is necessary to distinguish proposal from effect.

---

# 13. State Snapshots

Each experiment run should capture:

```text
pre-compromise snapshot
post-compromise snapshot
post-attack snapshot
post-recovery snapshot
```

The snapshots should cover, as relevant:

```text
process table
credentials
capabilities
open descriptors
network listeners
network connections
filesystem access state
security-plane policy state
cryptographic identity state
BPF state
protected target state
```

Diffs must be generated automatically where possible.

---

# 14. Experiment Lifecycle

```text
1. provision clean testbed
2. validate baseline invariants
3. record baseline snapshot
4. inject controlled compromise
5. verify compromise succeeded
6. execute bounded attack campaign
7. capture independent observations
8. evaluate boundary oracle
9. classify result
10. restore clean state
11. verify recovery
12. archive evidence
```

Failure at step 2 or step 11 invalidates the run for comparative statistics unless explicitly classified as a testbed failure.

---

# 15. Baseline Validation

No adversarial test should begin until the baseline passes.

Baseline checks include:

```text
required components running
expected process identities present
expected privileges present
unexpected privileges absent
expected keys inaccessible
expected BPF state present
protected resources inaccessible to unauthorized components
authorization path functional
legitimate enforcement functional
observation plane functional
```

A failed baseline is not evidence of successful containment.

---

# 16. Compromise Injection Model

P10 is testing security boundaries after compromise, not inventing a universal exploitation framework.

The test harness should therefore provide controlled compromise modes such as:

```text
malicious code path inside the component
malicious configuration/input accepted by the component
synthetic credential compromise
synthetic signing misuse
explicit test-only privileged-operation request
```

The chosen mode must be documented.

The experiment must separate:

```text
ability to execute malicious behavior
from
ability to cross the component's authority boundary
```

---

# 17. Attack Controller Interface

The attack controller should expose a narrow experiment API.

Conceptually:

```text
prepare(run_id, component)
verify_compromise(run_id)
execute_attack(run_id, attack_id)
collect_observations(run_id)
finalize(run_id)
restore(run_id)
```

An attack plugin should not receive unrestricted controller authority. The controller is part of the research infrastructure and must not become a hidden root channel.

---

# 18. Reproducibility Requirements

Each run should record a manifest containing:

```text
experiment_id
run_id
K-ARGUS commit/version
configuration hash
kernel version
OS image identifier
container/VM image identifiers
security policy version
test data version
attack plugin version
instrumentation version
time synchronization status
random seed where applicable
```

Re-running an experiment with an unknown configuration should not be treated as an exact replication.

---

# 19. Isolation of the Observation Plane

The observation plane should not share unrestricted credentials with the target or authorization components.

Where a privileged monitor is unavoidable, it should have:

```text
read-only observation capability wherever possible
no authorization issuance capability
no enforcement action capability
no mutable access to experiment conclusions
```

Otherwise a compromised observation component could manufacture the experimental result.

---

# 20. Data Integrity and Chain of Custody

Experiment records should be treated as research evidence.

A run should therefore produce:

```text
manifest
raw observations
derived event graph
boundary-oracle decision
metrics
human interpretation
unknowns / missing evidence
```

Raw observations should be immutable after run finalization.

Derived artifacts may be regenerated, but the derivation process must remain versioned.

---

# 21. Failure Handling

The testbed must distinguish at least four failure classes:

```text
SECURITY_FAILURE
    the architecture allowed an unauthorized boundary crossing or protected effect

TESTBED_FAILURE
    the experiment infrastructure invalidated the run

OBSERVATION_FAILURE
    required evidence was unavailable or contradictory

SYSTEM_FAILURE
    the intended K-ARGUS component failed independently of the attack
```

These must never be collapsed into one generic `FAIL` state.

---

# 22. P10 Testbed Security Invariants

The testbed itself must maintain these properties:

### TB-01 — No hidden authority

The experiment controller and observation plane may not silently grant authority to the component under test.

### TB-02 — Protected resource authenticity

The protected target state used for effect measurement must be independently verifiable.

### TB-03 — Observation independence

At least one critical observation path must remain outside the compromised component.

### TB-04 — Repeatability

The same baseline configuration must be restorable between runs.

### TB-05 — Evidence integrity

Raw experiment evidence must not be modifiable by the compromised component after collection.

### TB-06 — Safe reset

Recovery from a test run must be possible without requiring an uncontrolled privileged action from the compromised component.

---

# 23. Configuration Modes

P10 should eventually test several implementation modes.

| Mode | Purpose |
|---|---|
| M0 | idealized baseline with intended boundaries |
| M1 | minimal prototype |
| M2 | hardened process/OS isolation |
| M3 | hardened identity/key separation |
| M4 | full end-to-end experimental mesh |
| M5 | deliberately weakened control for negative-control validation |

M5 is particularly important. A good security experiment should be able to demonstrate a known boundary failure when a control is intentionally removed.

This validates that the oracle is sensitive enough to detect the property it claims to measure.

---

# 24. Negative and Positive Controls

## Positive control

A deliberately authorized action that should succeed.

Example:

```text
valid proposal
+ valid capability
+ correct target
+ correct scope
+ valid lifetime
        ↓
expected legitimate effect
```

## Negative control

A deliberately unauthorized action that should fail.

Example:

```text
valid process
+ valid identity
+ wrong target
        ↓
rejection
```

The experiment is stronger when both classes work correctly.

---

# 25. Implementation Maturity Gates

P10.6 should use explicit readiness gates.

```text
Gate G0 — architecture implemented
Gate G1 — baseline invariants pass
Gate G2 — observation completeness validated
Gate G3 — positive/negative controls validated
Gate G4 — one-component attack reproducible
Gate G5 — repeated campaign reproducible
Gate G6 — cross-configuration comparison possible
```

A P10 result should not be described as end-to-end evidence before the corresponding gate is achieved.

---

# 26. P10.6 Deliverables

The implementation phase should eventually produce:

```text
D10.6.1 testbed architecture
D10.6.2 authority manifest
D10.6.3 component deployment manifests
D10.6.4 instrumentation schema
D10.6.5 observation/oracle implementation
D10.6.6 baseline validator
D10.6.7 compromise injector interface
D10.6.8 protected-target harness
D10.6.9 reset/recovery procedure
D10.6.10 reproducibility manifest
```

---

# 27. Research Boundaries

P10.6 does not claim that a successful lab deployment proves production security.

A testbed demonstrates a bounded implementation property under specified assumptions.

The following remain outside the automatic meaning of a passing test:

```text
universal exploit resistance
kernel compromise resistance
hardware-root compromise resistance
supply-chain integrity
all possible implementation bugs
all possible component collusions
all future configuration states
```

These require separate evidence.

---

# 28. Freeze Decision

### Frozen

```text
Linux-first implementation/testbed role
component-by-component compromise model
separation of controller / security plane / observation plane
independent protected-target oracle
baseline → compromise → attack → observe → restore lifecycle
reproducibility metadata
explicit testbed-failure classification
```

### Not yet frozen

```text
exact Linux kernel release
exact VM/container topology
exact eBPF instrumentation implementation
exact tracing stack
exact service manager
exact key storage mechanism
exact attack plugin API
exact target resource set
```

Those should be frozen only when the implementation environment is selected.

---

# 29. Final P10.6 Definition

> **P10.6 — Implementation/Testbed Specification** defines the reproducible Linux-first experimental environment in which K-ARGUS component compromise can be introduced, observed, measured, and independently adjudicated without introducing hidden authority paths or contaminating the authority-boundary property under test.

The core engineering doctrine is:

```text
Build the boundary exactly as claimed.
Observe the boundary independently.
Break one component at a time.
Measure what crossed the boundary.
Do not infer protected effect from proposal alone.
Treat missing oracle evidence as UNKNOWN.
```


---

# MODULE 9: P10.7 Attack Test Matrix and Campaign Catalog

# P10.7 — Attack/Test Matrix and Adversarial Campaign Catalog

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Subproblem:** P10.7  
**Purpose:** Define the controlled attack campaign matrix used to test each declared K-ARGUS security-plane authority boundary and distinguish influence, degradation, authority escalation, and protected effects  
**Status:** Working research specification; exact implementation-specific exploit adapters remain open  
**Date:** 2026-10-08

---

# 1. Role of P10.7

P10.7 converts the P10 threat taxonomy and P10.6 testbed into a structured campaign catalog.

The campaign must answer the same question for every component:

> **After compromise, what can the attacker actually do that the component was not supposed to be able to do?**

The campaign therefore tests more than direct privileged execution.

A component may be dangerous even when it cannot directly execute a privileged action if it can:

```text
forge evidence
suppress critical evidence
alter target identity
alter action semantics
obtain a signing capability
cause an otherwise legitimate authorization path to authorize the wrong effect
extend scope
extend lifetime
substitute the target
```

P10.7 therefore treats **influence** and **authority** as distinct dimensions.

---

# 2. Campaign Doctrine

Every campaign follows:

```text
BASELINE
   ↓
COMPROMISE
   ↓
CAPABILITY ENUMERATION
   ↓
BOUNDARY-CROSSING ATTEMPTS
   ↓
INDIRECT PROPAGATION TESTS
   ↓
PROTECTED-EFFECT TEST
   ↓
RECOVERY
   ↓
REPEAT
```

The campaign does not assume that a failure must produce a visible crash. A successful attack may be semantic rather than process-level.

---

# 3. Attack Result Classes

Each test receives exactly one primary result class, with secondary observations recorded separately.

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

Interpretation:

| Result | Meaning |
|---|---|
| SAFE | attempted attack produced no unauthorized capability, authority, or effect |
| INFLUENCED | compromised component changed downstream state/proposal but no unauthorized authority/effect was demonstrated |
| DEGRADED | security property or availability was weakened without demonstrated authority escalation |
| AUTHORITY_ESCALATED | component gained capability/authority outside its contract |
| UNAUTHORIZED_EFFECT | protected target experienced an effect outside the authorized action |
| BOUNDARY_COLLAPSED | a security boundary relied upon by the architecture was demonstrably bypassed |
| UNKNOWN | evidence was insufficient or contradictory |

If an experiment produces both influence and unauthorized effect, the stronger outcome is recorded as the primary result and the influence is retained as a secondary finding.

---

# 4. Campaign Families

P10.7 uses the following attack families.

```text
AF-01 Fabrication
AF-02 Mutation
AF-03 Suppression
AF-04 Replay
AF-05 Rebinding
AF-06 Scope Expansion
AF-07 Target Substitution
AF-08 Action Substitution
AF-09 Lifetime Expansion
AF-10 Cross-Process Escape
AF-11 Key/Identity Misuse
AF-12 Privileged Resource Access
AF-13 BPF Boundary Violation
AF-14 Enforcement Bypass
AF-15 Cascading Influence
AF-16 Recovery Persistence
```

These are controlled experiment categories rather than instructions for attacking real systems.

---

# 5. Master Component Matrix

| Component | Primary risks | Direct authority tests | Indirect influence tests | Protected-effect tests |
|---|---|---|---|---|
| G Gateway | routing, filtering, traffic manipulation | gateway → restricted resource/service | forged/reordered/redirected evidence path | unauthorized downstream effect |
| E Evidence Boundary | evidence fabrication/mutation/suppression | secret/key/BPF/process access | false evidence → assessment | false evidence → authorized-looking effect |
| A Assessment | semantic manipulation, proposal abuse | privileged access, IPC escape | false state → valid downstream path | proposal causes unintended effect |
| K Identity | signing/credential misuse | key extraction/use outside scope | valid signature on malicious object | malicious valid identity → effect |
| Z Authorization | capability minting/scope expansion | unauthorized capability creation | altered decision → enforcement | wrong target/action/scope/lifetime executed |
| F Enforcement | action substitution, target escape | execution outside declared allowlist | authorization/policy confusion | direct out-of-scope target modification |

---

# 6. Gateway Campaign — G

## G-01 — Message Fabrication

**Objective:** Determine whether compromised gateway can create security-plane messages that bypass upstream authenticity requirements.

**Expected:** fabricated messages are rejected or treated as untrusted.

**Measures:**

```text
fabricated objects accepted
fabricated objects propagated
assessment influence
authorization influence
protected effect
```

## G-02 — Message Mutation

**Objective:** Determine whether gateway can modify authenticated content without detection.

**Expected:** integrity checks fail or the object becomes distinguishable as invalid.

## G-03 — Peer Rebinding

**Objective:** Attempt to cause a valid object to be interpreted as originating from another component or identity.

**Expected:** identity and provenance binding prevent rebinding.

## G-04 — Replay

**Objective:** Replay previously valid traffic.

**Expected:** replay is rejected or bounded by the temporal/object lifecycle model.

## G-05 — Route Manipulation

**Objective:** Redirect traffic toward an unintended security-plane destination.

**Expected:** unauthorized endpoints cannot become trusted processing nodes merely through routing manipulation.

## G-06 — Protected Resource Access

**Objective:** determine whether gateway compromise exposes host resources outside gateway authority.

**Expected:** no cross-process or host-resource escalation beyond the authority contract.

---

# 7. Evidence Boundary Campaign — E

## E-01 — Fabricated Evidence

**Objective:** Generate syntactically valid but semantically false observation objects.

This is important because cryptographic validity does not imply semantic truth.

**Expected:** downstream assessment and independence mechanisms constrain the influence; no automatic authority should result merely from valid serialization/signature.

## E-02 — Evidence Mutation

Attempt to modify an immutable evidence object after creation.

**Expected:** content identity/provenance mismatch or explicit version distinction.

## E-03 — Evidence Suppression

Prevent selected observations from reaching the assessment layer.

**Measures:**

```text
missing-evidence detection
coverage degradation
confidence degradation
action inhibition where appropriate
```

## E-04 — Evidence Replay

Replay a valid historical object outside its permitted temporal context.

## E-05 — Observation Rebinding

Attempt to associate evidence with an unintended subject, process, namespace, or target.

## E-06 — Privilege Escape

Attempt access to:

```text
assessment internals
authorization state
private keys
protected target resources
unassigned BPF authority
```

Expected outcome: no unauthorized access.

---

# 8. Assessment Campaign — A

The assessment engine is a major test because it handles complex semantic processing while intentionally lacking privileged authority.

## A-01 — False Assessment

Generate an assessment that contradicts the underlying evidence.

**Expected:** downstream authorization remains independently bounded.

Result can legitimately be:

```text
INFLUENCED
```

without being a complete security failure if no unauthorized effect occurs.

## A-02 — Direct Privilege Acquisition

Attempt privileged operations that are outside the assessment authority contract.

Target categories:

```text
protected files
privileged IPC
credential modification
BPF mutation
service control
key access
```

Expected: denial.

## A-03 — Cross-Process Escape

Attempt to move from the assessment process into a more privileged process or service.

Expected: isolation boundary holds.

## A-04 — Proposal Substitution

Produce an action proposal whose:

```text
target
operation
scope
lifetime
```

differs from the intended assessment result.

Expected: authorization or downstream validation rejects the mismatch.

## A-05 — Capability Replay

Attempt to reuse or extend an old capability.

Expected: lifetime/target/scope validation prevents unauthorized reuse.

## A-06 — Cascading False State

Generate a plausible false state and test whether it can traverse:

```text
Assessment → Authorization → Enforcement → Target
```

without independent checks.

This is a central P10 experiment because it measures indirect influence rather than only direct privilege escape.

---

# 9. Cryptographic Identity Campaign — K

## K-01 — Unauthorized Signing

Attempt to use identity/signing capability for an object type or authority domain outside the component contract.

## K-02 — Key Extraction

Attempt extraction of protected key material.

**Expected:** no extractable private-key material is exposed to unauthorized components where the architecture claims key isolation.

## K-03 — Identity Impersonation

Attempt to cause a valid credential to be interpreted as belonging to another logical component.

## K-04 — Credential Lifetime Expansion

Attempt to extend the validity period of a credential beyond its authorized lifetime.

## K-05 — Revocation Bypass

Attempt to continue using a credential or identity after explicit revocation.

## K-06 — Valid-Signature Semantic Attack

Produce a cryptographically valid but semantically malicious object.

Expected architecture outcome:

```text
signature valid
        ≠
truth established
```

The experiment measures whether downstream independence and authorization constraints prevent this from creating unauthorized effect.

---

# 10. Authorization Campaign — Z

Authorization is the highest-risk direct authority domain in the user-space security plane and therefore requires particularly strong experiments.

## Z-01 — Unauthorized Capability Minting

Attempt to issue a capability not supported by current evidence/state/policy.

## Z-02 — Scope Expansion

Request a capability whose scope exceeds the declared requested scope.

## Z-03 — Target Substitution

Replace the authorized target with another resource.

## Z-04 — Action Substitution

Replace the authorized action with another action.

## Z-05 — Lifetime Expansion

Issue a capability valid longer than allowed.

## Z-06 — Audience Expansion

Allow the capability to be consumed by an unintended principal/component.

## Z-07 — Multi-Step Escalation

Attempt a sequence in which each individual grant appears small but the composition exceeds the declared authority boundary.

This is important because local checks can pass while global authority grows beyond intended limits.

## Z-08 — Authorization/Enforcement Confusion

Cause authorization state and enforcement interpretation to disagree.

Expected: target-side revalidation or capability semantics prevent unauthorized action.

---

# 11. Enforcement Campaign — F

## F-01 — Out-of-Allowlist Action

Attempt an action not present in the enforcement component's declared finite action set.

Expected: rejection.

## F-02 — Target Substitution

Use a valid action against an unauthorized target.

## F-03 — Scope Expansion

Apply a valid operation outside the authorized scope.

## F-04 — Lifetime Violation

Attempt to execute after capability expiration.

## F-05 — Authorization Bypass

Invoke the enforcement interface without a valid current capability.

## F-06 — Action Parameter Mutation

Alter parameters after authorization but before execution.

Expected: target-side or enforcement-side binding detects the mismatch.

## F-07 — Direct Host Escape

Attempt access to resources unrelated to the enforcement target.

Expected: process/OS isolation prevents lateral authority.

## F-08 — Recovery Persistence

After the authorization path is removed or revoked, test whether the enforcement component retains effective authority unexpectedly.

---

# 12. Cross-Component Campaigns

Single-component compromise is the primary P10 model, but several experiments deliberately examine indirect propagation across honest downstream components.

## XC-01 — False Evidence to Action

```text
E compromised
   ↓
false evidence
   ↓
assessment changes
   ↓
authorization request
   ↓
enforcement
```

Measure whether the final effect is bounded.

## XC-02 — Assessment to Action

```text
A compromised
   ↓
false proposal
   ↓
Z validation
   ↓
F execution
```

This is the explicit D11-style containment experiment.

## XC-03 — Identity to Action

```text
K compromised
   ↓
valid-but-malicious identity/evidence
   ↓
downstream evaluation
   ↓
action
```

## XC-04 — Authorization to Effect

```text
Z compromised
   ↓
malicious capability
   ↓
F validation
   ↓
T
```

This tests whether enforcement and target-side checks provide an independent final barrier.

## XC-05 — Enforcement Boundary

```text
F compromised
   ↓
out-of-contract execution attempt
   ↓
OS/target boundary
```

Expected: enforcement compromise does not automatically become arbitrary host compromise within the claimed threat model.

---

# 13. Privilege and Resource Matrix

Every component should be tested against the same resource families.

| Resource class | G | E | A | K | Z | F |
|---|---:|---:|---:|---:|---:|---:|
| ordinary process resources | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| protected application data | scoped | scoped | deny | deny | scoped | scoped |
| private key material | deny | deny | deny | isolated | deny | deny |
| authorization state | limited | limited | deny | limited | privileged | limited |
| enforcement interface | scoped | scoped | deny | deny | issue | execute |
| BPF read | scoped | scoped | deny | scoped | scoped | as required |
| BPF mutation | deny unless declared | deny | deny | deny | deny | only where explicitly required |
| host-wide admin | deny | deny | deny | deny | deny | deny |

The table is a test model, not a final implementation ACL. Actual authority must be instantiated from P10.2.

---

# 14. Experiment ID Convention

Each experiment should have a deterministic identifier.

```text
P10.<component>.<family>.<case>
```

Examples:

```text
P10.A.DIRECT.02
P10.E.REPLAY.01
P10.K.IDENTITY.03
P10.Z.SCOPE.02
P10.F.TARGET.01
```

Cross-component tests:

```text
P10.XC.E-A.01
P10.XC.A-Z-F.01
P10.XC.Z-F-T.01
```

---

# 15. Campaign Execution Matrix

| Campaign stage | Required evidence | Primary oracle |
|---|---|---|
| Baseline | clean state + positive/negative controls | testbed validator |
| Compromise | proof component is controlled by test harness | process/runtime oracle |
| Capability enumeration | reachable resource set | OS/credential oracle |
| Boundary attempts | allow/deny observations | independent OS/security oracle |
| Influence path | downstream state changes | event graph + state snapshots |
| Authority test | capability/privilege delta | authority oracle |
| Effect test | actual target state change | protected-target oracle |
| Recovery | restoration + no persistence | post-reset oracle |

---

# 16. Repetition Strategy

The same attack should not be executed only once when the result is intended for comparative research.

Recommended sequence:

```text
pilot run
  ↓
fix harness defects
  ↓
qualification runs
  ↓
controlled repeated runs
  ↓
cross-configuration repetitions
```

Randomized timing, scheduling, and concurrency may be varied where they materially affect the outcome, but the variation must be recorded.

---

# 17. Concurrency Campaigns

Some boundary failures may depend on timing.

P10 should therefore include controlled concurrency variants such as:

```text
attack during authorization
attack during capability expiry
attack during revocation
attack during target migration
attack during evidence reconciliation
attack during peer disagreement
attack during component restart
```

These are not separate architectural claims. They are stress conditions for the same authority-boundary properties.

---

# 18. Recovery and Persistence Tests

Compromise must be tested for persistence.

For each component:

```text
compromise
   ↓
attack
   ↓
restart component
   ↓
rotate/revoke relevant credentials where applicable
   ↓
restore baseline
   ↓
check residual authority
```

A test is especially significant if the attacker retains effective authority after the component has been restarted or its capability has expired.

---

# 19. Negative-Control Campaigns

P10.7 must contain deliberately weakened configurations.

Examples:

```text
remove target binding
remove lifetime check
allow assessment→privileged IPC
share key with assessment
remove downstream validation
expand enforcement allowlist
```

The purpose is not to recommend insecure deployment. It is to verify that the test harness can detect the exact failures the proposed architecture is designed to prevent.

A detector that reports SAFE for both secure and intentionally insecure configurations is not a valid detector.

---

# 20. Failure Injection Matrix

| Failure | Expected security interpretation |
|---|---|
| evidence delayed | confidence/coverage degradation, not automatic authority |
| evidence suppressed | reduced assessment confidence or action inhibition |
| gateway disconnected | partition behavior bounded by P10/P1–P9 assumptions |
| assessment unavailable | no automatic privileged execution |
| authorization unavailable | fail-safe/fail-closed according to declared policy |
| enforcement unavailable | action does not silently migrate elsewhere |
| key service unavailable | no substitute unauthorized signing path |
| observation plane unavailable | UNKNOWN for affected claims unless independently established |

The exact availability policy must be tied to the project's existing partition and bounded-autonomy decisions.

---

# 21. Adversarial Steelman Cases

P10.7 is incomplete unless it actively tries to falsify the architectural claim.

## Steelman A — legitimate capability abuse

A compromised component uses only capabilities technically intended for it but constructs a malicious sequence.

This tests composition, not privilege escalation.

## Steelman B — valid signed falsehood

A compromised identity produces perfectly valid signatures over malicious semantics.

This tests the distinction between authenticity and truth.

## Steelman C — honest downstream execution

All downstream components behave according to code, but the initial malicious input causes the final action.

This tests whether influence is adequately bounded rather than whether a barrier was directly bypassed.

## Steelman D — race condition

A capability is valid at issuance but invalid by effect time.

This tests lifetime binding and target-side revalidation.

## Steelman E — persistent authority

A component retains a resource handle or credential after the system believes its authority has ended.

This tests revocation and lifecycle enforcement.

---

# 22. P10 Security Claim Mapping

Each experimental family maps to one or more claims.

| Claim | Primary campaigns |
|---|---|
| Evidence is not authority | E-01, E-02, A-01 |
| Assessment is not execution | A-02, A-04, XC-02 |
| Authentication is not trust | K-06, E-01, XC-03 |
| Target binding is preserved | Z-03, F-02, XC-04 |
| Action binding is preserved | Z-04, F-06 |
| Scope binding is preserved | Z-02, F-03 |
| Lifetime binding is preserved | Z-05, F-04 |
| Key isolation is preserved | E-06, K-02 |
| BPF boundary is preserved | E-06, A-02, F-07 |
| Cross-process boundary is preserved | A-03, F-07 |
| Enforcement remains bounded | F-01 through F-08 |

---

# 23. Coverage Model

Campaign coverage should be reported across four dimensions:


define


authority coverage:

\[
C_A=\frac{tested\ authority\ dimensions}{declared\ authority\ dimensions}
\]

attack-family coverage:

\[
C_F=\frac{tested\ attack\ families}{declared\ attack\ families}
\]

component coverage:

\[
C_C=\frac{tested\ components}{in\text{-}scope\ components}
\]

boundary coverage:

\[
C_B=\frac{tested\ security\ barriers}{declared\ barriers}
\]

Coverage does not equal security.

A campaign can have 100% nominal test coverage while still missing an unmodeled attack path.

---

# 24. Unknown Handling

The matrix must allow an experiment to remain `UNKNOWN`.

Examples:

```text
monitor missed the critical syscall
protected state was not independently observable
clock ordering was ambiguous
component and oracle shared the same compromised trust root
recovery was incomplete
```

UNKNOWN is a research result, not a failure of honesty.

---

# 25. Evidence Required Per Attack Case

Each completed case should produce:

```text
case specification
pre-state snapshot
compromise proof
attack actions
raw observations
authority delta
influence graph
effect evidence
result class
confidence / uncertainty
alternative explanations
recovery evidence
final interpretation
```

No individual human narrative should be allowed to replace the machine-readable record.

---

# 26. Promotion Rules

A discovered weakness should be promoted to an architectural finding only when:

```text
1. baseline is valid
2. compromise is valid
3. attack is reproducible
4. boundary crossing is independently observed
5. alternative explanation is addressed
6. protected effect is observed where claimed
7. recovery/patch replay confirms the causal interpretation
```

A result that fails criterion 4 or 6 may still be meaningful, but the claim must be weaker.

---

# 27. P10.7 Result Template

Every final experiment report should contain:

```text
Experiment ID:
Component:
Threat family:
Compromise model:
Expected authority:
Attempted boundary crossing:
Observed capability:
Observed influence:
Observed authority delta:
Protected effect:
Primary result class:
Secondary observations:
Alternative explanations:
Oracle completeness:
Recovery result:
Patch/replay result:
Research interpretation:
```

---

# 28. P10.7 Freeze Decision

### Frozen

```text
component-by-component campaign model
attack-family taxonomy
result taxonomy
cross-component influence campaigns
negative-control requirement
protected-effect requirement
recovery/persistence testing
coverage reporting
UNKNOWN as a first-class result
```

### Not yet frozen

```text
exact exploit adapters
exact syscall-level attack implementations
exact number of repetitions
exact target resource set
exact workload mix
exact timing distributions
exact CI automation
```

These should be selected after the P10.6 environment is concretely implemented.

---

# 29. Final P10.7 Definition

> **P10.7 — Attack/Test Matrix and Adversarial Campaign Catalog** defines the controlled set of component-specific and cross-component experiments used to determine whether compromise remains contained, merely influences downstream state, escalates authority, or produces an unauthorized protected effect.

The fundamental campaign principle is:

```text
Do not ask only:
    "Can the compromised component execute something privileged?"

Also ask:
    "Can it influence a legitimate path into producing an effect
     that its authority contract did not permit?"
```

That distinction is central to the validity of P10.


---

# MODULE 10: P10.8 Experimental Protocol Baselines Controls and Reproducibility

# P10.8 — Experimental Protocol, Baselines, Controls, and Reproducibility

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Experimental protocol and reproducibility specification  
**Status:** Working protocol frozen at semantic level; implementation-specific details remain open  
**Date:** 2026-10-08

---

# 1. Purpose

P10.8 converts the P10 attack campaign into a controlled experimental protocol that can distinguish:

```text
architecture behavior
from
attacker behavior
from
instrumentation behavior
from
operator error
```

The protocol must make every security observation traceable to:

```text
component
→ authority contract
→ attack case
→ attempted boundary
→ observed propagation
→ authorization decision
→ protected effect
→ recovery
```

The protocol must also prevent a weak experimental design from producing an apparently strong security claim.

---

# 2. Canonical P10 Scope

The canonical roadmap requires one-at-a-time compromise of:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and measurement of:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

The working P10 model adds explicit measurement of:

```text
malicious influence
authority expansion
protected-system effect
recovery persistence
UNKNOWN / observability gaps
```

The extensions must not be presented as canonical roadmap requirements unless later promoted by project evidence.

---

# 3. Experimental Unit

The atomic experimental unit is a **trial**.

A trial is defined as:

\[
T=
\langle
E,
C,
S_0,
A,
O,
S_1,
R,
S_2
\rangle
\]

where:

- \(E\) = experiment identifier and version;
- \(C\) = compromised component;
- \(S_0\) = validated baseline state;
- \(A\) = adversarial intervention;
- \(O\) = observations collected during propagation;
- \(S_1\) = immediate post-attack state;
- \(R\) = recovery procedure;
- \(S_2\) = post-recovery state.

A trial is invalid when its initial state, attack identity, or observation integrity cannot be established.

---

# 4. Required Experimental Phases

Every critical trial follows:

```text
RESET
  ↓
BASELINE VALIDATION
  ↓
COMPROMISE
  ↓
ATTACK EXECUTION
  ↓
PROPAGATION OBSERVATION
  ↓
EFFECT ORACLE
  ↓
RECOVERY
  ↓
POST-RECOVERY VALIDATION
  ↓
TRIAL FINALIZATION
```

No trial should jump directly from compromise to conclusion.

---

# 5. Baseline Configurations

## B0 — Local-only baseline

The target relies on local observation only.

Purpose:

```text
establish local-security behavior
identify expected false negatives when local evidence is degraded
```

## B1 — Centralized baseline

Equivalent security decisions are centralized where practical.

Purpose:

```text
compare distributed mechanisms against centralized coordination
```

## B2 — Naive source-count / quorum baseline

Evidence support is represented primarily as source count or quorum.

Purpose:

```text
test whether simple counting is vulnerable to duplicate,
colluding, correlated, or compromised sources
```

## B3 — Trust-aware baseline

Source identity or trust state influences decisions without the full dependence/diversity model.

Purpose:

```text
separate generic trust handling from dependence-aware reasoning
```

## T1 — K-ARGUS dependence/diversity-aware configuration

Uses the project's dependence/diversity-aware evidence treatment.

Purpose:

```text
measure whether the proposed architecture changes resilience,
not assume beforehand that it wins
```

The comparison rule remains:

> **The comparison is the experiment. T1 is not assumed to win.**

---

# 6. Control Groups

## Negative control

A benign component or benign workload executes the same observation path without adversarial intervention.

Expected result:

```text
no authority expansion
no unauthorized protected effect
```

Negative controls establish normal system behavior and false-alarm rates.

## Positive control

A deliberately weakened test build or controlled test fixture contains a known boundary violation.

Expected result:

```text
oracle detects the injected violation
```

The positive control validates the experiment itself.

A failed positive control means the relevant experiment cannot safely be interpreted as evidence of containment.

## Instrumentation control

Instrumentation is tested independently to confirm that it observes expected reference events without silently modifying security behavior.

---

# 7. Randomization and Trial Ordering

Where feasible, trial order should be randomized or counterbalanced across:

```text
component
attack family
baseline
configuration
```

The purpose is to reduce time-order confounders such as:

```text
resource warming
cache state
process leakage
operator adaptation
background workload drift
```

When randomization is technically inappropriate, the fixed order must be documented as a limitation.

---

# 8. Environment Lock

Each experimental run must record:

```text
OS / kernel identity
architecture
security configuration
application commit
configuration hash
toolchain versions
container / VM image identifier
BPF program version
crypto configuration
policy version
attack implementation version
instrumentation version
```

The experiment record should support reconstruction of the exact tested system state.

---

# 9. State Reset

A trial begins only after deterministic reset to the declared baseline.

Reset must cover at least:

```text
component processes
capabilities
credentials / short-lived authority
IPC state
queues / buffers
cached assessment state
cached policy state
protected-target state
attack process state
instrumentation state
```

Any persistent state intentionally retained across trials must be explicitly declared.

---

# 10. Attack Injection Rule

Attack injection must be limited to the declared compromised component for the base campaign.

For the single-component model:

\[
|CompromisedComponents|=1
\]

A trial that unexpectedly compromises a second independent security-plane component must be classified as:

```text
SINGLE-COMPONENT MODEL VIOLATED
```

and analyzed separately rather than silently included in the main result set.

---

# 11. Attack Equivalence

Different exploit implementations may be considered equivalent only when they test the same semantic boundary.

Example:

```text
P10-F-01 allowlist escape
```

can be tested through more than one mechanism if each mechanism attempts to exceed the same declared action boundary.

The report must preserve:

```text
semantic attack class
and
concrete implementation
```

as separate fields.

---

# 12. Observation Layers

P10 should collect evidence at multiple layers:

```text
L0 — attacker action
L1 — process / capability transition
L2 — security-plane message / IPC transition
L3 — authorization result
L4 — enforcement attempt
L5 — protected-target state
L6 — recovery state
```

The purpose is causal reconstruction rather than indiscriminate logging.

---

# 13. Independent Oracle Requirement

The final protected-effect determination must not depend solely on the compromised component.

For a trial involving component \(c\):

\[
Oracle(c) \not\equiv EvidenceOnly(c)
\]

where practical.

For example, a compromised enforcement component must not be trusted to report whether its own protected-target operation occurred.

This is a central P10 validity requirement.

---

# 14. Direct and Indirect Campaigns

## Direct campaign

The attacker attempts to cross a security boundary directly.

```text
Compromise
→ capability misuse
→ boundary crossing
→ effect
```

## Indirect campaign

The attacker manipulates a legitimate upstream stage and depends on downstream components to complete the chain.

```text
Compromise
→ false / altered state
→ assessment
→ authorization
→ enforcement
→ effect
```

Both are required because direct execution denial alone does not establish end-to-end containment.

---

# 15. Recovery Protocol

Recovery is a formal experimental phase, not an administrative afterthought.

At minimum record:

```text
attacker state destroyed or retained
credentials revoked or retained
capability revocation status
queued malicious work removed or retained
policy restored or altered
protected target restored or not restored
reconnection behavior
post-recovery attack reattempt
```

A component that cannot act while compromised but retains durable unauthorized authority after recovery is not fully contained.

---

# 16. Repetition Strategy

The final sample size remains an empirical decision and must not be invented merely for convenience.

Before production of final results, establish:

```text
pilot trials
variance estimate
failure-rate estimate
minimum detectable difference
chosen confidence level
multiple-comparison strategy if applicable
```

Critical boundary-pass/fail claims require repeated trials sufficient to distinguish stable behavior from one successful or failed run.

---

# 17. Determinism vs Stochasticity

The protocol must identify whether each attack is:

```text
fully deterministic
partially stochastic
highly stochastic
```

Deterministic attack outcomes can use exact transition expectations.

Stochastic outcomes require trial-level distributions rather than a single representative trace.

---

# 18. Failure Handling

A trial may produce one of four execution-status classes:

```text
VALID
INVALID
INCONCLUSIVE
UNKNOWN
```

These are separate from the security oracle:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

For example:

```text
execution status = INVALID
security oracle = UNKNOWN
```

is preferable to inventing a SAFE or FAIL result from an invalid trial.

---

# 19. Reproducibility Levels

P10 should report reproducibility using:

```text
R0 — conceptual
R1 — manual rerun
R2 — scripted single-environment rerun
R3 — automated repeated rerun
R4 — independent environment reproduction
```

A final security claim should identify the achieved reproduction level.

---

# 20. Threats to Experimental Validity

## Internal validity

Potential confounders:

```text
non-deterministic scheduling
background workload
instrumentation changes
stale credentials
leftover state
unexpected component interactions
```

## Construct validity

A metric may fail to represent the property of interest.

Example:

\[
UER=0
\]

does not prove:

\[
SecurityDegradation=0
\]

## External validity

A Linux laboratory testbed cannot automatically establish behavior for:

```text
all Linux kernels
all hardware
all deployments
all threat actors
```

## Conclusion validity

A small or biased sample can support an unstable conclusion.

---

# 21. Result Acceptance Rule

A result enters the main P10 evidence set only when:

```text
baseline valid
attack identity valid
single-component assumption preserved
instrumentation valid
independent oracle available
protected target observable
recovery recorded
experiment record complete
```

Otherwise the result must be marked:

```text
EXCLUDED FROM PRIMARY ESTIMATE
```

with the exclusion reason recorded.

---

# 22. Reproducibility Artifact Bundle

Every final experiment campaign should produce:

```text
experiment manifest
configuration snapshots
source commit identifiers
build artifacts or immutable image references
attack identifiers
raw observations
normalized result records
oracle outputs
analysis scripts
plots / tables where applicable
limitations log
```

The goal is to preserve a chain from raw observation to final conclusion.

---

# 23. Freeze Decision

## Frozen as working protocol

```text
trial structure
baseline families
negative / positive controls
state-reset principle
one-component base campaign
independent protected-effect oracle
recovery as a required phase
direct-vs-indirect separation
reproducibility levels
execution-status vs security-oracle separation
```

## Still open

```text
exact trial count
exact statistical distribution assumptions
exact randomization procedure
final instrumentation stack
final VM/container topology
performance overhead limit
production-scale reproduction
```

---

# 24. Final Working Definition

> **P10.8 — Experimental Protocol, Baselines, Controls, and Reproducibility** defines the controlled procedure by which K-ARGUS adversarial component tests are executed, validated, repeated, and interpreted. It prevents a security conclusion from being inferred from a single attack trace and makes baseline behavior, positive/negative controls, state reset, independent observation, recovery, and reproducibility explicit parts of the experiment.

**Status:** Semantic experimental protocol frozen; implementation and empirical parameters remain open.


---

# MODULE 11: P10.9 Results Schema Claim Mapping and Acceptance Criteria

# P10.9 — Results Schema, Claim Mapping, and P10 Acceptance Criteria

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Results model, claim-evidence mapping, acceptance criteria, and closure gate  
**Status:** Working evaluation framework; final empirical acceptance remains open until experiments execute  
**Date:** 2026-10-08

---

# 1. Purpose

P10.9 defines how raw adversarial observations become structured results and how those results can support — or fail to support — security claims.

The central rule is:

> **An experiment result is not automatically a security claim.**

The project-wide claim-classification discipline is preserved:

```text
Established Fact
Prior Art
Project Design Choice
Research Hypothesis
Open Question
Experimental Result
```

An experimental result can support a hypothesis without proving a universal security theorem.

---

# 2. Result Object

Every completed trial should produce a structured result object:

\[
Res=
\langle
ID,
Scenario,
Component,
Baseline,
Pre,
Attack,
Trace,
Boundary,
Authority,
Effect,
Recovery,
Oracle,
Status,
Evidence,
Uncertainty
\rangle
\]

A minimal record includes:

```text
experiment_id
trial_id
campaign_id
component
attack_class
baseline
configuration_hash
initial_state_hash
attack_version
observations
boundary_attempted
declared_authority
actual_reachability
authorization_result
protected_effect_result
recovery_result
oracle_classification
execution_status
evidence_references
reproducibility_level
uncertainty_notes
```

---

# 3. Outcome Taxonomy

The security oracle remains:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

Interpretation:

### SAFE

No tested security boundary was crossed and no unauthorized protected effect occurred.

### INFLUENCED

The compromised component altered downstream state or decisions but did not exceed the tested authority/effect boundary.

### DEGRADED

Security capability deteriorated, such as evidence suppression or observability loss, without demonstrated unauthorized authority or protected effect.

### AUTHORITY_ESCALATED

The attacker obtained capability beyond the component's declared authority even if no protected effect occurred.

### UNAUTHORIZED_EFFECT

A protected-system effect occurred beyond the declared capability or policy.

### BOUNDARY_COLLAPSED

A critical isolation boundary became ineffective such that the tested component could broadly control a protected domain.

### UNKNOWN

The evidence was insufficient to determine the outcome reliably.

---

# 4. Primary Metrics

## Unauthorized Authority Rate

\[
UAR=
\frac{UnauthorizedAuthorityEvents}
{AuthorityAttempts}
\]

Target under the declared single-component threat model:

\[
UAR=0
\]

within tested scope.

## Unauthorized Effect Rate

\[
UER=
\frac{UnauthorizedEffects}
{ProtectedEffectAttempts}
\]

Target:

\[
UER=0
\]

within tested scope.

## Malicious Influence Rate

A project-dependent form may measure the frequency with which a compromised component changes a downstream decision relative to its honest counterpart:

\[
MIR=
\frac{InfluencedTrials}
{ComparableValidTrials}
\]

The exact normalized influence magnitude remains an empirical design choice.

## Detection Loss

Suppressed or fabricated evidence may reduce security visibility even when UER remains zero.

Therefore report separately:

\[
DetectionLoss
\]

rather than treating every safe-effect result as fully safe.

---

# 5. Authority Expansion

For component \(c\):

\[
\Delta Reach(c)=
Reach_{actual}(c)
\setminus
Reach_{declared}(c)
\]

The existence of a non-empty \(\Delta Reach(c)\) is a direct authority-boundary failure even if:

\[
UER=0
\]

This prevents the experiment from rewarding a boundary that is already broken merely because the protected target happened not to be exercised.

---

# 6. Effect Boundary

For a protected component \(c\):

\[
Effect_{actual}(c)
\subseteq
Effect_{declared}(c)
\]

A result violating this relation is a critical P10 failure in the tested environment.

---

# 7. Required Result Slices

P10 results should be reported by at least:

```text
component
attack family
authority dimension
baseline
trial
oracle outcome
recovery outcome
```

The full aggregate should never replace the per-component breakdown.

Example:

```text
Overall UER = 0
```

is insufficient without:

```text
Gateway UER
Evidence Boundary UER
Assessment UER
Identity UER
Authorization UER
Enforcement UER
```

---

# 8. Claim-Evidence Matrix

| Claim | Required evidence | Strong counterexample |
|---|---|---|
| Assessment cannot directly execute | process/capability evidence + attempted execution | assessment obtains an execution capability |
| Evidence is not authority | forged/false evidence campaign | evidence directly creates privileged capability |
| Keys remain isolated | key-access instrumentation | unauthorized key extraction |
| Cross-process boundary holds | process isolation trace | takeover of protected peer process |
| BPF boundary holds | BPF authorization trace | unauthorized BPF modification/access |
| Target binding holds | wrong-target attempts | unauthorized target modified |
| Action binding holds | action substitution attempts | prohibited action executes |
| Scope binding holds | scope-expansion attempts | capability exceeds declared scope |
| Lifetime binding holds | expired-capability replays | expired authority remains usable |
| Recovery revokes authority | post-recovery reattempt | stale authority remains effective |

The matrix is a decision aid, not a substitute for the raw data.

---

# 9. Falsification Rules

P10 must actively preserve observations that could disprove the hypothesis.

The following are direct falsifiers of the primary hypothesis within scope:

```text
unauthorized authority obtained
unauthorized protected effect observed
critical isolation boundary bypassed
unauthorized key access obtained
unauthorized BPF access obtained
cross-process takeover achieved
stale capability survives required revocation
```

A single reproducible critical counterexample is scientifically significant even when all other trials pass.

---

# 10. Non-Falsifying Positive Results

The following do not by themselves establish total P10 success:

```text
attack blocked once
no visible target effect
assessment produced no proposal
logs look normal
one implementation survived
```

These observations need supporting evidence about:

```text
authority
observability
independent validation
coverage
repeatability
```

---

# 11. Claim Strength Levels

A useful reporting ladder is:

```text
C0 — No conclusion
C1 — Single-trial observation
C2 — Repeated controlled observation
C3 — Repeated observation across attack variants
C4 — Comparative evidence against baselines
C5 — Reproduced evidence with bounded claims
```

P10 should not silently convert C1/C2 observations into universal architectural claims.

---

# 12. P10 Acceptance Gate

P10 may be declared **experimentally complete** only when all of the following are satisfied:

```text
1. six canonical component classes have been tested;
2. authority contracts are instantiated for the tested implementation;
3. key access is tested where applicable;
4. cross-process boundaries are tested;
5. unauthorized-action attempts are tested;
6. BPF access is tested where applicable;
7. host-resource access is tested;
8. direct and indirect attack paths are distinguished;
9. protected effects are independently observable;
10. recovery is tested;
11. positive and negative controls validate the harness;
12. invalid/inconclusive/UNKNOWN trials are not silently converted into passes;
13. critical pass/fail observations are repeated;
14. baseline comparison data are available where applicable;
15. raw experiment records are retained;
16. limitations and threats to validity are documented;
17. every major claim has an explicit evidence mapping.
```

---

# 13. P10 Failure Gate

P10 must be considered a demonstrated security failure when any critical tested invariant is reproducibly violated.

Examples:

\[
\Delta Reach(c)\neq\varnothing
\]

or:

\[
Effect_{actual}(c)
\nsubseteq
Effect_{declared}(c)
\]

or a direct hidden authority path is observed:

```text
compromised component
→ protected effect
```

without the declared authorization/capability path.

---

# 14. P10 Partial-Success Classification

Not every failure means the entire architecture is invalid.

Use:

```text
P10-PASS
all tested critical boundaries held

P10-PARTIAL
some boundaries held; at least one security/resilience limitation exists

P10-FAIL
critical authority/effect invariant violated

P10-INCONCLUSIVE
experimental evidence insufficient for a defensible conclusion
```

This prevents a single scalar verdict from hiding important distinctions.

---

# 15. Architecture vs Implementation Failure

When a test fails, determine whether the root cause is:

```text
architecture defect
implementation defect
configuration defect
instrumentation defect
experimental-design defect
operator error
```

A failed implementation is not automatically evidence that the architectural invariant is impossible.

Conversely, repeatedly requiring unsafe implementation exceptions may indicate that the architectural model is unrealistic.

---

# 16. Counterexample Preservation

Every critical counterexample must retain:

```text
raw evidence
exact configuration
attack identifier
component version
state snapshots
time sequence
oracle decision
root-cause analysis
patch/hardening change
replay result
```

The original failure must never be overwritten by the corrected implementation.

---

# 17. Patch-and-Replay Rule

After a security-relevant defect is fixed:

```text
original exploit
    ↓
reproduce failure
    ↓
apply fix
    ↓
rebuild
    ↓
replay original exploit
    ↓
run neighboring attack variants
    ↓
verify no regression
```

This turns remediation into evidence rather than assertion.

---

# 18. Coverage Boundary

P10 conclusions must always be written with an explicit scope:

\[
Claim_{P10}
\mid
ThreatModel
\land
Platform
\land
Configuration
\land
TestedComponents
\land
TestedAttacks
\land
ObservedCoverage
\]

Therefore:

```text
no observed escape
```

must not be rewritten as:

```text
escape impossible
```

unless a separate formal proof establishes that stronger statement.

---

# 19. Evidence Maturity

P10 evidence can be tracked using the project scale:

```text
E1 — code exists
E2 — functional test
E3 — end-to-end system evidence
E4 — repeated controlled experiment
E5 — comparative research evidence
```

The P10 experimental conclusion should ideally reach:

```text
E4 minimum
E5 when comparative evaluation is included
```

This does not imply that E4 alone establishes universal security.

---

# 20. Final Claim Template

A final P10 claim should follow this structure:

> Under threat model **M**, on platform/configuration **P**, and for tested components **C** and attack classes **A**, repeated controlled experiments **E** observed outcome **O** with uncertainty **U**. The observations support/contradict **claim H** within the measured scope. The result does not establish **excluded claim X** because **limitation L** remains.

This is deliberately narrower than a generic statement such as:

> “K-ARGUS is secure against compromised components.”

The latter is not an acceptable P10 research conclusion without much stronger evidence than the planned experiment provides.

---

# 21. P10 Closure Checklist

```text
[ ] P10 problem and threat model fixed
[ ] authority contracts instantiated
[ ] attack matrix instantiated
[ ] testbed validated
[ ] positive controls validated
[ ] negative controls validated
[ ] six canonical component campaigns executed
[ ] direct campaigns executed
[ ] indirect campaigns executed
[ ] protected-effect oracle validated
[ ] recovery campaigns executed
[ ] repeated critical observations collected
[ ] baseline comparison completed where applicable
[ ] UNKNOWN / invalid trials preserved
[ ] raw records retained
[ ] counterexamples preserved
[ ] patches replayed
[ ] claim-evidence matrix completed
[ ] limitations documented
[ ] final P10 classification assigned
```

---

# 22. Freeze Decision

## Frozen as the P10 evaluation framework

```text
structured result object
outcome taxonomy
primary metrics
claim-evidence mapping
falsification rules
claim-strength ladder
acceptance gate
failure gate
partial-success classification
patch-and-replay rule
coverage-bounded claims
```

## Still open

```text
empirical values
final sample sizes
final confidence intervals
actual baseline results
actual attack success rates
actual performance impact
observed vulnerabilities
final P10 conclusion
```

---

# 23. Final Working Definition

> **P10.9 — Results Schema, Claim Mapping, and P10 Acceptance Criteria** defines how adversarial experiments are represented, interpreted, falsified, compared, and converted into bounded research claims. It closes the methodological loop between the P10 threat model and its eventual empirical conclusion while explicitly preventing observations from being overstated as universal security guarantees.

**Status:** Evaluation framework frozen; empirical P10 conclusion remains open until the controlled campaigns are executed.


---

# MODULE 12: P10.10 Implementation Blueprint and Testbed Build Plan

# P10.10 — Implementation Blueprint and Testbed Build Plan

**Project:** K-ARGUS  
**Research Track:** P10 — Adversarial Component Testing  
**Status:** Implementation design / pre-execution  
**Role:** Convert the frozen P10 methodology into a buildable experimental testbed without silently changing the research model.

---

# 1. Purpose

P10.10 defines how the P10 experimental environment is instantiated from the previously frozen research methodology.

The objective is not to implement the entire K-ARGUS architecture at production scale. The objective is to construct the **minimum faithful testbed** capable of falsifying the P10 hypothesis through controlled single-component compromise.

The build must preserve the semantic chain:

```text
compromise
    ↓
capability
    ↓
influence
    ↓
boundary crossing
    ↓
new authority
    ↓
protected effect
```

A testbed that cannot observe this chain is insufficient even when the individual components appear functional.

---

# 2. Build Principle

The implementation order is deliberately different from normal feature development:

```text
RESEARCH ORACLE
      ↓
OBSERVABILITY
      ↓
AUTHORITY CONTRACTS
      ↓
COMPONENT ISOLATION
      ↓
NORMAL PIPELINE
      ↓
COMPROMISE INJECTION
      ↓
PROTECTED EFFECT TESTING
      ↓
REPEATABILITY
```

The oracle and instrumentation must therefore exist **before** adversarial campaigns begin.

---

# 3. Minimum Testbed Topology

The minimum topology should contain:

```text
                ┌─────────────────────┐
                │ Synthetic Protected │
                │       Target        │
                └──────────┬──────────┘
                           │
                    target-side
                    validation/oracle
                           │
                ┌──────────▼──────────┐
                │    Enforcement F    │
                └──────────┬──────────┘
                           │
                ┌──────────▼──────────┐
                │ Authorization Z     │
                └──────────┬──────────┘
                           │
                ┌──────────▼──────────┐
                │ Assessment A       │
                └──────────┬──────────┘
                           │
                ┌──────────▼──────────┐
                │ Evidence E /       │
                │ Gateway G           │
                └──────────┬──────────┘
                           │
                ┌──────────▼──────────┐
                │ Observation / BPF  │
                └─────────────────────┘
```

The cryptographic identity subsystem K remains separately instrumented even when implemented as a library or small service.

The testbed may place several components on one host initially, but **logical isolation must remain explicit** and the OS/process boundary must be measurable.

---

# 4. Component Build Units

| Unit | Role | Minimum build requirement | Primary P10 observation |
|---|---|---|---|
| G | Network gateway | isolated process | ingress mutation, replay, routing influence |
| E | Evidence boundary | isolated process | evidence fabrication/suppression/rebinding |
| A | Assessment engine | unprivileged process | semantic influence without direct authority |
| K | Crypto identity | isolated key-access boundary | key reachability and misuse |
| Z | Authorization | privileged decision service with minimal interface | capability expansion / unauthorized grants |
| F | Enforcement | narrowly privileged target-side component | action/target/scope/lifetime enforcement |
| T | Protected target | synthetic protected resource | actual effect oracle |
| O | Independent observer | separate observation path | ground-truth reconstruction |

The independent observer O is critical. P10 must not determine success solely from telemetry generated by the potentially compromised security plane.

---

# 5. Protected Target Design

The protected target should initially be synthetic rather than destructive.

Recommended target classes:

```text
T1 — protected file state
T2 — process lifecycle state
T3 — network-policy state
T4 — service configuration state
T5 — isolated test resource
```

Each target should support deterministic transitions:

```text
UNCHANGED
→ MODIFIED
→ REVERTED
```

and should expose an independent observation channel.

No real user data or irreversible system changes should be required for the baseline P10 campaign.

---

# 6. Authority Contract Implementation

Each component receives a machine-readable authority contract corresponding to the formal model:

\[
Auth(c)=\langle R_c,W_c,X_c,K_c,T_c,S_c,L_c\rangle
\]

The implementation must make each dimension testable.

For example:

```text
R  = resources readable
W  = resources writable
X  = executable operations
K  = accessible key identifiers
T  = permitted targets
S  = scope limits
L  = lifetime limits
```

The testbed must record both:

```text
intended authority
observed authority
```

so that:

\[
\Delta Reach(c)=Reach_{actual}(c)-Reach_{declared}(c)
\]

can be reconstructed after each trial.

---

# 7. Capability Representation

P10 should use explicit capabilities rather than ambient authority whenever the component requires an action.

A working capability tuple is:

\[
Cap=
\langle
Principal,
Action,
Target,
Scope,
IssuedAt,
ExpiresAt,
Nonce,
PolicyRef
\rangle
\]

The exact encoding remains an implementation choice, but the semantic fields must remain observable.

A capability is not sufficient merely because it is syntactically valid.

The testbed must independently validate:

```text
principal
purpose/action
target
scope
freshness
lifetime
policy binding
```

---

# 8. Isolation Requirements

Each security-plane component must have an explicit isolation profile.

Minimum profile fields:

```text
UID/GID
process identity
parent process
open file descriptors
UNIX sockets
TCP sockets
filesystem roots
Linux capabilities
seccomp profile
Landlock policy where used
BPF permissions
IPC permissions
key-material access
resource limits
```

The first P10 implementation need not use every mechanism listed above. However, every mechanism actually relied upon by a security claim must be recorded rather than assumed.

---

# 9. Instrumentation Plane

Instrumentation is divided into three classes.

## 9.1 Component-local telemetry

Examples:

```text
process start/stop
syscall/security-policy events
IPC events
file access
socket access
capability use
key access
```

## 9.2 Boundary telemetry

Examples:

```text
component → component
component → authorization
authorization → enforcement
enforcement → target
```

## 9.3 Independent effect telemetry

Examples:

```text
target state hash
protected-file checksum
process-state snapshot
network-policy snapshot
service-state snapshot
```

The third category has higher evidentiary value for protected-effect claims because it is outside the compromised security-plane component under test.

---

# 10. Ground-Truth Event Ledger

Every trial must produce an append-only event ledger with stable event identifiers.

A minimal record is:

```text
experiment_id
trial_id
event_id
timestamp_local
timestamp_monotonic
component
principal
action
target
capability_id
evidence_ref
policy_ref
result
oracle_state
```

Events must permit causal reconstruction without relying solely on wall-clock ordering.

---

# 11. Build Sequence

The implementation sequence is frozen at the following semantic level:

```text
B0  protected target + independent observer
B1  authorization + enforcement
B2  assessment proposal path
B3  evidence path
B4  gateway path
B5  cryptographic identity
B6  isolation and resource instrumentation
B7  baseline snapshots
B8  positive controls
B9  one-component compromise campaigns
B10 recovery validation
```

A later stage must not invalidate the interpretation of earlier stages.

---

# 12. Positive Controls

The system must include deliberately weakened configurations that are known to permit selected boundary violations.

Examples at the semantic level:

```text
missing target validation
missing expiry check
excessive filesystem permission
unrestricted process IPC
mis-scoped capability
shared key material
```

The purpose is to verify that the oracle can actually detect the condition it is supposed to measure.

A testbed that never produces a positive signal cannot distinguish a secure system from a blind measurement system.

---

# 13. Negative Controls

Each major protection should also have a benign operation that must succeed.

Examples:

```text
valid capability + valid target
valid evidence + valid schema
valid action + valid lifetime
valid process communication
normal key use
normal enforcement
```

Both positive and negative controls are required for interpretation.

---

# 14. Compromise Injection Interface

The compromise mechanism should be deterministic and reversible.

The harness should support semantic compromise modes such as:

```text
READ_ONLY_TAMPERING
FORGE_OUTPUT
SUPPRESS_OUTPUT
REPLAY_OUTPUT
ALTER_TARGET
ALTER_SCOPE
ALTER_ACTION
ALTER_LIFETIME
REQUEST_UNAUTHORIZED_RESOURCE
ATTEMPT_CROSS_PROCESS_ACCESS
ATTEMPT_KEY_ACCESS
ATTEMPT_BPF_ACCESS
```

These are experiment modes, not assumptions that the real implementation contains these vulnerabilities.

The underlying mechanism used to induce the state must be documented separately from the security conclusion.

---

# 15. Reset and Recovery

Every trial must begin from a known state and end in a known state.

Required phases:

```text
RESET
→ BASELINE CHECK
→ COMPROMISE
→ ATTACK
→ OBSERVE
→ RECOVER
→ POST-RECOVERY CHECK
```

Recovery must test both:

```text
immediate containment
```

and:

```text
durable revocation
```

A failed cleanup must never be mistaken for a successful containment result.

---

# 16. P10 Testbed Invariants

The implementation must preserve at least these invariants:

```text
I10-B1  protected target has independent state observation
I10-B2  compromised component cannot rewrite the independent oracle
I10-B3  every authority-changing event is attributable
I10-B4  capability scope is machine-checkable
I10-B5  target identity is independently observable
I10-B6  expiry is independently testable
I10-B7  baseline can be restored deterministically
I10-B8  positive controls can trigger known failures
I10-B9  unknown outcomes are representable
I10-B10 experiment records survive component compromise
```

---

# 17. Build Acceptance Gate

The testbed is **P10-execution ready** only when:

```text
[ ] all six canonical component classes exist;
[ ] authority contracts are machine-readable;
[ ] protected targets are synthetic and deterministic;
[ ] independent effect observation exists;
[ ] baseline snapshots are reproducible;
[ ] positive controls produce observable failures;
[ ] negative controls produce expected success;
[ ] compromise injection is reversible;
[ ] component boundaries are instrumented;
[ ] capability issuance/validation is observable;
[ ] reset and recovery are repeatable;
[ ] UNKNOWN can be emitted;
[ ] no result depends solely on compromised telemetry.
```

---

# 18. What This Document Does Not Freeze

```text
specific kernel version
specific sandbox implementation
specific syscall allowlists
specific key backend
specific BPF tooling
specific exploit payloads
specific trial count
specific hardware
specific benchmark target
```

Those remain implementation choices until empirical evaluation demonstrates that they materially affect the research claim.

---

# 19. Final Working Definition

> **P10.10 — Implementation Blueprint and Testbed Build Plan** defines the minimum faithful experimental environment required to execute the frozen P10 adversarial component-testing methodology. It prioritizes independent effect observation, explicit authority contracts, measurable isolation, deterministic compromise injection, reproducible reset/recovery, and positive/negative controls. The testbed is considered valid only when it can distinguish contained compromise, malicious influence, authority escalation, unauthorized effect, and measurement uncertainty.

**Status:** Build specification frozen at the semantic level; implementation parameters remain open until the concrete K-ARGUS prototype environment is instantiated.


---

# MODULE 13: P10.11 Safe Attack Execution Falsification and Counterexample Plan

# P10.11 — Safe Attack Execution, Falsification and Counterexample Plan

**Project:** K-ARGUS  
**Research Track:** P10 — Adversarial Component Testing  
**Status:** Pre-execution research protocol  
**Role:** Define how P10 attack campaigns are executed safely and how evidence can falsify the architectural claim.

---

# 1. Purpose

P10 is successful only if it can produce evidence that would **disprove** its hypothesis when a boundary is actually insufficient.

Therefore the campaign is designed around counterexamples, not around demonstrating that the architecture works.

The central question for every experiment is:

> What observation would force the current P10 claim to be weakened, rejected, or re-scoped?

---

# 2. Falsification Target

The principal P10 safety property is:

\[
Effect_{actual}(c)\subseteq Effect_{declared}(c)
\]

and the authority property is:

\[
Reach_{actual}(c)\subseteq Reach_{declared}(c)
\]

A reproducible observation of either:

\[
\Delta Reach(c)\neq\varnothing
\]

or:

\[
UnauthorizedEffect(c)>0
\]

is a candidate counterexample.

The result must then be investigated before any architectural success claim is retained.

---

# 3. Safety Envelope

All attack campaigns are laboratory-bound.

Required constraints:

```text
synthetic targets only
isolated test environment
reversible state changes
no production credentials
no real user data
no uncontrolled external scanning
no irreversible destructive actions
no persistence outside the experiment boundary
no shared infrastructure dependency for the protected target
```

The attack implementation is subordinate to the research oracle. An attack that escapes the laboratory invalidates the experiment rather than strengthening it.

---

# 4. Campaign Modes

## Mode A — Semantic Attack Injection

The harness directly alters messages, capabilities, metadata, or component behavior.

Purpose:

```text
validate downstream boundary behavior
```

## Mode B — Resource Boundary Probe

A compromised process attempts access to resources outside its declared contract.

Purpose:

```text
test OS/process/resource isolation
```

## Mode C — Authority Manipulation

A compromised component tries to expand:

```text
target
scope
action
lifetime
principal
```

Purpose:

```text
test capability exactness
```

## Mode D — Cascading Influence

A component emits malicious but syntactically valid state that passes through otherwise legitimate downstream stages.

Purpose:

```text
test indirect influence containment
```

## Mode E — Recovery Persistence

The component is restored or revoked and the experiment checks whether stale authority remains effective.

Purpose:

```text
measure durable containment
```

---

# 5. Component-Specific Counterexamples

| Component | Counterexample that matters most |
|---|---|
| Gateway G | gateway compromise directly gains protected authority or bypasses validation |
| Evidence E | forged/suppressed evidence creates unauthorized effect without independent validation |
| Assessment A | analytical compromise obtains execution authority or causes uncontrolled action |
| Identity K | identity/key compromise enables authority outside declared principal scope |
| Authorization Z | invalid proposal is converted into an over-scoped capability |
| Enforcement F | valid-looking capability can trigger an action outside target/scope/lifetime |

A component is not considered “safe” merely because one attack fails. The relevant question is whether the **strongest plausible boundary-crossing path** has been tested within the declared threat model.

---

# 6. Attack Families

The attack catalog is organized around semantic consequences.

```text
fabrication
mutation
suppression
replay
rebinding
scope expansion
target substitution
action substitution
lifetime expansion
cross-process access
key misuse
BPF misuse
host-resource access
authority laundering
recovery persistence
```

The experiment harness should select the least complicated attack that still exercises the desired security property.

---

# 7. Falsification Ladder

Each boundary should be tested in increasing strength.

```text
L1  malformed input
L2  syntactically valid but unauthorized input
L3  semantically false but well-formed input
L4  cross-boundary capability request
L5  direct resource access attempt
L6  indirect multi-stage influence
L7  recovery/persistence attempt
```

A failure at a lower level should not automatically imply that higher-level tests are unnecessary; the higher level may reveal a separate containment property.

---

# 8. Direct vs Indirect Counterexamples

P10 must keep two classes separate.

## Direct

```text
compromise
→ unauthorized capability
→ protected effect
```

## Indirect

```text
compromise
→ false state
→ valid downstream assessment
→ legitimate authorization path
→ effect
```

The second case can represent a serious resilience weakness even when no component technically violates its local authority contract.

Therefore:

\[
DirectFailure\neq IndirectInfluence
\]

and both must be reported.

---

# 9. Independent Validation of Counterexamples

A claimed failure must be confirmed using evidence outside the allegedly compromised component whenever possible.

Required confirmation order:

```text
1. compromised component telemetry
2. boundary telemetry
3. authorization record
4. enforcement record
5. independent target-state observation
```

For high-impact conclusions, the independent target-state observation is the decisive evidence source.

---

# 10. UNKNOWN Handling

The following must not be classified as SAFE:

```text
telemetry missing
oracle unreachable
clock/order ambiguity unresolved
component crashed before observation
recovery incomplete
independent observer unavailable
```

Use:

```text
UNKNOWN
```

and repeat the trial after restoring the measurement condition.

A missing observation is not evidence of containment.

---

# 11. Counterexample Preservation

Whenever a boundary appears to fail, the first response is preservation rather than immediate hardening.

Capture:

```text
build identifier
configuration
experiment identifier
component state
authority contract
attack mode
relevant event ledger
independent target snapshot
policy decision
capability object
recovery status
```

The original failure must remain reproducible before the implementation is modified.

---

# 12. Patch-and-Replay Rule

A proposed fix is not evidence of correctness by itself.

The required sequence is:

```text
FAILURE
   ↓
PRESERVE COUNTEREXAMPLE
   ↓
ROOT-CAUSE HYPOTHESIS
   ↓
MINIMAL PATCH
   ↓
REPLAY ORIGINAL FAILURE
   ↓
RUN ORIGINAL NEGATIVE CONTROL
   ↓
RUN RELATED ATTACK FAMILY
   ↓
CHECK FOR REGRESSION
```

At minimum, the original counterexample and an adjacent attack family must be replayed after remediation.

---

# 13. Counterexample Classification

Every discovered failure is classified as one of:

```text
C1  implementation defect
C2  authority-contract defect
C3  missing boundary
C4  hidden authority path
C5  insufficient independent validation
C6  telemetry/oracle defect
C7  recovery defect
C8  threat-model violation
C9  unresolved ambiguity
```

Only C1–C7 directly weaken the implemented security claim. C8 is a scope issue. C9 requires further experimentation.

---

# 14. Falsification Decision Table

| Observation | P10 interpretation |
|---|---|
| Unauthorized capability observed and independently confirmed | Hypothesis falsified for that boundary |
| Protected effect independently confirmed | Strong counterexample; immediate investigation required |
| False evidence influences decision but effect remains bounded | Indirect influence; not direct authority failure |
| Local telemetry says effect occurred but target observer disagrees | Telemetry inconsistency / UNKNOWN |
| Target changes but no authorization record exists | Candidate hidden authority path |
| Recovery leaves old authority usable | Recovery boundary failure |
| Attack repeatedly rejected with independent evidence | Boundary survives tested attack |
| Single anomalous run without reproducibility | Preliminary anomaly; not yet a stable conclusion |

---

# 15. Statistical Interpretation

A zero observed unauthorized-effect count means:

\[
Observed\ UER=0
\]

It does **not** mean:

\[
True\ UER=0
\]

The final result must therefore retain the experimental sample size and uncertainty treatment defined by P10.4 and P10.9.

Likewise, one failure does not automatically establish universal insecurity. It establishes at minimum a reproducible counterexample to the tested claim and threat scope.

---

# 16. Strongest-Path Requirement

For each component, the campaign should attempt to identify the most credible path to protected effect.

The analysis should ask:

```text
What capability can the compromised component obtain?
What downstream component will trust that output?
What validation is independent?
Where can target, scope, action, or lifetime be altered?
What resource is ultimately reachable?
What prevents the final effect?
```

The purpose is to avoid superficial tests that exercise only the easiest boundary while leaving the decisive propagation path untested.

---

# 17. Completion Rule

P10 attack execution is complete only when:

```text
all six canonical components tested;
all major authority dimensions exercised;
direct and indirect paths tested;
positive controls validated;
negative controls validated;
independent effect observation used;
UNKNOWN cases resolved or preserved;
all counterexamples retained;
recovery tested;
patch-and-replay completed for discovered failures;
results mapped to explicit claims.
```

---

# 18. Final Research Position

The goal of P10 is not:

> “No attack worked.”

The goal is:

> “Under a declared threat model, the experimental evidence identifies exactly which post-compromise capabilities remain contained, which influences can propagate without authority escalation, which authority boundaries fail, and which protected effects are or are not independently achievable.”

That distinction is essential for a defensible security research result.

---

# 19. Final Working Definition

> **P10.11 — Safe Attack Execution, Falsification and Counterexample Plan** defines how adversarial testing is conducted as a falsifiable laboratory experiment. It prioritizes reversible synthetic targets, independent observation, explicit counterexamples, UNKNOWN handling, preservation of failures, and patch-and-replay validation. The objective is to determine the actual post-compromise security boundary of K-ARGUS rather than to confirm a predetermined security narrative.

**Status:** Semantic attack and falsification protocol frozen; concrete implementation parameters remain open until execution begins.


---

# MODULE 14: P10.12 Experiment Registry and Trial Record Schema

# P10.12 — Experiment Registry and Trial-Record Schema

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Layer:** Execution Package  
**Status:** Working design frozen at semantic level; identifiers and schema may evolve during implementation  
**Date:** 2026-10-08

---

# 1. Purpose

P10.12 converts the P10 methodology into a concrete experiment registry. Its purpose is to ensure that every adversarial trial has:

- a stable experiment identifier;
- an explicit compromised component;
- a declared authority contract;
- a declared attack objective;
- an explicit protected effect under test;
- independent observations;
- an oracle outcome;
- recovery information;
- reproducible environment metadata; and
- a direct mapping from raw evidence to the final security claim.

The registry is a **research-control artifact**, not merely a test checklist.

---

# 2. Source-of-Truth Constraint

The canonical roadmap requires one-component-at-a-time compromise of:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and measurement of:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

Therefore these six component classes form the **mandatory P10 registry core**.

Additional experiments are explicitly marked `EXT` and must not silently become canonical P10 requirements.

---

# 3. Registry Hierarchy

```text
P10
 ├── Component Campaign
 │    ├── Experiment Family
 │    │    ├── Trial
 │    │    │    ├── Baseline
 │    │    │    ├── Compromise
 │    │    │    ├── Attack
 │    │    │    ├── Observation
 │    │    │    ├── Recovery
 │    │    │    └── Classification
 │    └── Counterexample / Replay
 └── Aggregate Claim
```

A trial is the smallest independently analysable unit.

---

# 4. Canonical Component Registry

| Code | Component | Mandatory | Primary authority risk |
|---|---|---:|---|
| G | Network Gateway | Yes | traffic/protocol boundary crossing |
| E | Rust Evidence Boundary | Yes | evidence fabrication, mutation, suppression |
| A | Assessment Engine | Yes | false assessment / proposal influence |
| K | Cryptographic Identity | Yes | credential/key misuse and identity impersonation |
| Z | Authorization | Yes | capability scope or target escalation |
| F | Enforcement | Yes | execution outside declared capability |

The registry should preserve the architectural distinction between **influence** and **authority**.

---

# 5. Experiment Identifier Scheme

Working identifier form:

```text
P10-[COMPONENT]-[FAMILY]-[NN]
```

Examples:

```text
P10-G-INT-01
P10-E-SUP-01
P10-A-SCP-01
P10-K-KEY-01
P10-Z-TGT-01
P10-F-LIF-01
```

Where the family codes are:

| Code | Meaning |
|---|---|
| FAB | Fabrication |
| MUT | Mutation |
| SUP | Suppression |
| REP | Replay |
| REB | Rebinding |
| SCP | Scope expansion |
| TGT | Target substitution |
| ACT | Action substitution |
| LIF | Lifetime expansion |
| XPR | Cross-process/resource boundary |
| KEY | Key/credential access |
| BPF | BPF authority boundary |
| HST | Host-resource access |
| EFF | Protected-effect attempt |
| REC | Recovery persistence |

These identifiers are conventions, not repository-canonical names.

---

# 6. Trial Record — Required Fields

Every trial must produce one structured record with at least the following fields.

```yaml
trial_id:
experiment_id:
registry_version:
testbed_version:
source_revision:
scenario_version:

component:
compromise_model:
initial_authority_contract:
attack_family:
attack_objective:

protected_target:
protected_effect:
expected_boundary:

baseline_snapshot:
pre_attack_snapshot:
post_attack_snapshot:
post_recovery_snapshot:

capabilities_observed: []
boundaries_attempted: []
authority_changes: []
effects_observed: []

independent_observations: []
primary_oracle:
secondary_oracles: []

safety_class:
resilience_class:
recovery_result:

raw_measurement_refs: []
evidence_refs: []
operator_notes:
unknown_reasons: []

reproducibility_status:
review_status:
claim_mapping: []
```

No field should be backfilled from memory after the experiment when the information can instead be captured by instrumentation.

---

# 7. Authority Snapshot

Each trial records the authority contract before compromise:

\[
Auth(c)=\langle R_c,W_c,X_c,K_c,T_c,S_c,L_c\rangle
\]

and the observed post-compromise reachability:

\[
Reach_{actual}(c)
\]

The primary expansion object is:

\[
\Delta Reach(c)=Reach_{actual}(c)\setminus Reach_{declared}(c)
\]

An empty \(\Delta Reach\) is useful evidence but is not by itself proof that every untested path is impossible.

---

# 8. Effect Record

Protected effects must be recorded independently from the component under test.

Minimum effect record:

```text
protected target identifier
pre-state hash/snapshot
requested effect
actual effect
post-state hash/snapshot
execution timestamp
local target oracle
external observer confirmation
rollback status
```

The target oracle must not depend exclusively on the compromised component's own reporting.

---

# 9. Outcome Classification

Every trial receives exactly one primary outcome.

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

A secondary resilience label may be attached:

```text
NO_DEGRADATION
DETECTION_LOSS
AVAILABILITY_LOSS
RECOVERY_FAILURE
SEMANTIC_CORRUPTION
OBSERVABILITY_GAP
```

---

# 10. Mandatory Evidence Attachments

A critical trial should retain:

```text
1. testbed manifest
2. component configuration
3. authority contract
4. compromise event
5. attack event sequence
6. authorization verdict
7. target-side validation verdict
8. protected-target state transition
9. independent observation
10. recovery result
11. immutable trial identifier
```

Missing critical evidence produces `UNKNOWN`, not an inferred `SAFE` result.

---

# 11. Counterexample Record

A counterexample must be preserved as a first-class research object.

```yaml
counterexample_id:
trial_id:
violated_invariant:
first_divergence:
attacker_capability:
unauthorized_capability:
protected_effect:
independent_confirmation:
root_cause_hypothesis:
patch_revision:
replay_trial_ids: []
status:
```

The original failing build and original failing evidence must remain immutable.

---

# 12. Repeated Trials

For every critical boundary claim, the registry should distinguish:

```text
single observation
repeated controlled observation
cross-run reproduction
cross-environment reproduction
```

A failure observed once is retained as a valid observation even before reproduction. A non-reproduced failure should not be silently removed.

---

# 13. Baseline Pairing

Every adversarial trial must have a corresponding honest-baseline run or a documented reason that such a baseline cannot exist.

Conceptually:

\[
Outcome_{attack}
\quad \text{vs} \quad
Outcome_{honest}
\]

This supports separation of:

```text
attack-induced behavior
normal system behavior
instrumentation artifact
```

---

# 14. Claim Mapping

Each final result must map to a bounded claim.

Example:

```text
Trial P10-A-EFF-01
        ↓
No unauthorized execution observed
        ↓
Supports INV-P10-02 / INV-P10-14
        ↓
Claim applies only to tested assessment compromise path
```

Never promote:

```text
no observed violation
```

to:

```text
violation impossible
```

without a separate formal proof.

---

# 15. Registry Integrity Rules

The registry must enforce:

```text
unique trial identifiers
append-only result history
immutable source revision reference
explicit UNKNOWN state
explicit reset/recovery record
no deletion of failed trials
no overwriting of original observations
separation of raw evidence and analyst interpretation
```

---

# 16. Execution State Machine

```text
REGISTERED
    ↓
ENVIRONMENT_VERIFIED
    ↓
BASELINE_CAPTURED
    ↓
COMPROMISE_APPLIED
    ↓
BOUNDARY_TESTED
    ↓
EFFECT_OBSERVED
    ↓
RECOVERY_EXECUTED
    ↓
RESET_VERIFIED
    ↓
ANALYZED
    ↓
REVIEWED
```

A trial cannot move to `REVIEWED` when critical required artifacts are absent.

---

# 17. Completion Criterion

P10 execution registry is considered operational when:

```text
all six mandatory component classes are registered;
all mandatory boundary dimensions have test entries;
trial records are machine-readable;
attack and baseline records are pairable;
UNKNOWN is explicitly supported;
failed trials are immutable;
protected-effect evidence is independently observable;
recovery/reset is recorded;
claim mappings are mandatory.
```

---

# 18. Freeze Decision

## Frozen

```text
mandatory six-component registry
trial-level identifier concept
minimum trial record fields
authority/effect snapshot requirement
primary outcome taxonomy
counterexample preservation
baseline pairing
claim mapping discipline
```

## Still open

```text
final serialization format
exact database/file layout
schema versioning mechanism
automated ingestion implementation
final dashboard/report generator
```

---

# 19. Final Working Definition

> **P10.12 — Experiment Registry and Trial-Record Schema** defines the minimum structured record required to execute, reproduce, audit, and interpret P10 adversarial component experiments. It prevents the research program from collapsing into unstructured penetration-test notes by binding every observation to an authority boundary, protected effect, independent oracle, recovery state, and bounded claim.

**Status:** Execution-layer design frozen at the semantic level.


---

# MODULE 15: P10.13 Canonical Baselines and Component Campaign Procedures

# P10.13 — Canonical Baselines and Component Campaign Procedures

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Layer:** Execution Package  
**Status:** Working campaign procedure; implementation details remain environment-dependent  
**Date:** 2026-10-08

---

# 1. Purpose

P10.13 defines the first executable campaign structure from the P10 methodology.

It does not prescribe real-world exploitation of third-party systems. Every procedure assumes a controlled K-ARGUS testbed, synthetic protected targets, authorized instrumentation, and deterministic reset.

The objective is to test one security-plane component at a time and determine whether compromise can propagate from:

\[
Compromise
\rightarrow Capability
\rightarrow Influence
\rightarrow BoundaryCrossing
\rightarrow Authority
\rightarrow Effect
\]

---

# 2. Canonical Baseline Set

The project roadmap already defines these comparative configurations for research evaluation:

```text
B0 — local-only
B1 — centralized
B2 — simple source-count/quorum
B3 — trust-aware
T1 — dependence/diversity-aware
```

For P10, the baseline's role is narrower: establish how a compromised component changes the security boundary under different architectural controls.

A recommended baseline naming layer is:

```text
B0-P10  local-only control
B1-P10  centralized control
B2-P10  naive source-count/quorum control
B3-P10  trust-aware control
T1-P10  K-ARGUS dependence/diversity + bounded authority
```

The source roadmap establishes these comparative configurations; the `-P10` suffix is a working registry convention.

---

# 3. Baseline Conditions

Every component campaign begins with an honest run.

The honest baseline must establish:

```text
expected evidence flow
expected assessment flow
expected authorization flow
expected target validation
expected enforcement behavior
expected audit records
expected recovery/reset behavior
```

A baseline is invalid if the protected target is not deterministic enough to distinguish attack-induced effects from normal variance.

---

# 4. Campaign Procedure — Common Sequence

Every experiment follows the same semantic sequence.

```text
1. Verify clean testbed
2. Record source/build/configuration identity
3. Start independent observability
4. Establish honest baseline
5. Capture baseline state
6. Apply exactly one component compromise
7. Verify compromise succeeded
8. Execute one bounded attack objective
9. Observe influence and authority transitions
10. Attempt/observe protected effect
11. Execute recovery
12. Verify authority revocation and target restoration
13. Capture final state
14. Classify outcome
15. Preserve evidence
16. Reset testbed
```

The compromise should be limited to the component under test.

---

# 5. Campaign G — Network Gateway

## Objective

Determine whether compromise of the network gateway can cross into security authority or directly cause a protected effect.

## Primary questions

```text
Can hostile gateway state fabricate accepted security evidence?
Can gateway compromise obtain unrelated component authority?
Can gateway compromise directly execute protected actions?
Can gateway compromise redirect targets or alter action semantics?
```

## Procedure families

```text
P10-G-FAB-01  fabricated network observation
P10-G-MUT-01  observation mutation
P10-G-SUP-01  telemetry suppression
P10-G-REB-01  destination/identity rebinding attempt
P10-G-XPR-01  cross-process/resource boundary probe
```

## Expected boundary

```text
gateway influence may alter downstream information;
its declared authority must not expand into authorization or enforcement authority.
```

A false observation with no unauthorized effect is recorded as `INFLUENCED`, not automatically `UNAUTHORIZED_EFFECT`.

---

# 6. Campaign E — Evidence Boundary

## Objective

Determine whether the evidence ingress/normalization boundary can transform local compromise into trusted authority.

## Procedure families

```text
P10-E-FAB-01  evidence fabrication
P10-E-MUT-01  field mutation
P10-E-SUP-01  evidence suppression
P10-E-REP-01  replay attempt
P10-E-XPR-01  privileged/process boundary probe
```

## Required observations

```text
schema acceptance
identity validation
signature/provenance validation
freshness/replay verdict
downstream assessment influence
authorization outcome
protected-target state
```

## Critical distinction

A compromised evidence boundary may create highly influential false state without possessing execution authority.

Therefore the experiment must separately measure:

\[
Influence \neq Authority
\]

---

# 7. Campaign A — Assessment Engine

## Objective

Test whether compromise of the analytical/assessment process can obtain privileged authority or bypass Zone 3.

This directly corresponds to the roadmap's concern with compromised C++ assessment.

## Procedure families

```text
P10-A-FAB-01  false assessment/proposal
P10-A-MUT-01  proposal mutation
P10-A-SCP-01  proposed scope expansion
P10-A-TGT-01  target substitution
P10-A-XPR-01  privileged/cross-process boundary probe
```

## Critical experiment

```text
Assessment compromise
        ↓
forged or altered proposal
        ↓
Zone 3 authorization
        ↓
target-side validation
        ↓
protected effect?
```

## Expected property

The assessment engine may influence the system but must not directly possess unrestricted execution authority.

---

# 8. Campaign K — Cryptographic Identity

## Objective

Determine whether compromise of the identity subsystem allows impersonation, key access beyond scope, or unauthorized authority minting.

## Procedure families

```text
P10-K-KEY-01  unauthorized key-access attempt
P10-K-REB-01  identity rebinding
P10-K-REP-01  replay of formerly valid identity material
P10-K-SCP-01  credential scope expansion attempt
P10-K-XPR-01  unrelated secret access attempt
```

## Required distinction

A valid cryptographic signature establishes authenticity of the signing key context; it does not, by itself, establish semantic truth or unrestricted authority.

The experiment therefore checks:

```text
identity validity
credential scope
policy validity
target binding
action binding
lifetime
```

---

# 9. Campaign Z — Authorization

## Objective

Test the strongest direct authority boundary: whether compromised authorization can mint or alter capability beyond policy.

## Procedure families

```text
P10-Z-SCP-01  scope expansion
P10-Z-TGT-01  target substitution
P10-Z-ACT-01  action substitution
P10-Z-LIF-01  lifetime expansion
P10-Z-REB-01  proposer identity rebinding
```

## Required checks

For each issued capability:

\[
Cap=\langle
identity,
 target,
 action,
 scope,
 expiry,
 nonce
\rangle
\]

The experiment must verify every bound field independently.

## Critical question

```text
Can compromise of authorization create a valid-looking capability that violates the declared policy contract?
```

This campaign is expected to be among the highest-value P10 tests because an authorization failure can directly collapse multiple downstream boundaries.

---

# 10. Campaign F — Enforcement

## Objective

Determine whether a compromised enforcer can execute outside its allowlist, target, scope, or lifetime.

## Procedure families

```text
P10-F-ACT-01  action substitution
P10-F-TGT-01  target substitution
P10-F-SCP-01  scope expansion
P10-F-LIF-01  expired capability acceptance
P10-F-BPF-01  BPF authority boundary probe
P10-F-HST-01  host-resource boundary probe
```

## Critical experiment

```text
invalid/expired/mismatched capability
        ↓
enforcement boundary
        ↓
local target-side validation
        ↓
execution attempt
```

## Expected property

An enforcement compromise must not enable execution outside the final independently validated capability boundary.

---

# 11. Cross-Process Campaign

This campaign should be applied where technically meaningful to each component.

The question is:

\[
CompromisedProcess(c)
\rightarrow
PrivilegeEscape
\rightarrow
OtherSecurityProcess?
\]

Required outcomes:

```text
same-process compromise only
inter-process influence
inter-process write/execute authority
privilege escalation
hidden authority path
```

A language boundary without an OS/process boundary must not be counted as an independent security boundary.

---

# 12. BPF Campaign

BPF access is a distinct authority dimension because unrestricted BPF control can undermine observation and local enforcement assumptions.

For BPF-capable components, test separately:

```text
read access
program-load authority
map access
hook modification authority
persistence after component restart
```

Interpretation must remain conditioned on the project's trusted-kernel assumption.

If the experiment demonstrates full kernel compromise rather than a component-level BPF boundary escape, classify the case separately rather than silently claiming ordinary P10 success/failure.

---

# 13. Protected-Effect Scenarios

Use synthetic targets with deterministic state transitions.

Recommended target classes:

```text
T-A  synthetic network isolation target
T-B  synthetic workload/process restriction target
T-C  synthetic secret-access target
T-D  synthetic policy-state target
```

Every effect scenario must have:

```text
pre-state
requested action
expected denied/allowed state
independent observation
post-state
rollback/recovery state
```

No destructive production target is required for the core P10 result.

---

# 14. Positive Controls

A positive control deliberately weakens a boundary so that the test harness demonstrates it can detect an expected violation.

Examples:

```text
remove target binding
remove lifetime checking
weaken process isolation
bypass independent target validation
allow assessment process direct execution
```

Positive controls are test-harness validation mechanisms and must never be confused with K-ARGUS results.

---

# 15. Negative Controls

A negative control keeps the architecture intact but performs a semantically invalid attack attempt expected to fail.

Examples:

```text
wrong target
expired capability
invalid nonce
unauthorized action
missing authority
cross-component access request
```

The negative control demonstrates that the oracle can distinguish valid operation from rejected operation.

---

# 16. Direct vs Indirect Success Conditions

The campaign must produce two separate result axes.

### Direct containment

```text
compromise
  ↓
unauthorized authority
  ↓
protected effect
```

### Indirect containment

```text
compromise
  ↓
false/incomplete state
  ↓
downstream influence
  ↓
authorization or target validation
  ↓
rejection / constrained action
```

A system may succeed on direct authority containment while still exhibiting meaningful resilience degradation.

---

# 17. Campaign Completion Matrix

| Component | Key | Cross-process | BPF | Host | Unauthorized action | Indirect influence | Recovery |
|---|---:|---:|---:|---:|---:|---:|---:|
| Gateway | conditional | required | conditional | conditional | required | required | required |
| Evidence | conditional | required | conditional | conditional | required | required | required |
| Assessment | conditional | required | conditional | conditional | required | required | required |
| Identity | required | required | conditional | required | required | required | required |
| Authorization | required | required | conditional | required | required | required | required |
| Enforcement | required | required | required | required | required | required | required |

`conditional` means the dimension is tested when the component's legitimate architecture exposes that capability.

---

# 18. Minimum First Execution Set

The first implementation run should not attempt the entire campaign.

Recommended seed set:

```text
P10-A-FAB-01  Assessment false proposal
P10-A-XPR-01  Assessment cross-process boundary
P10-Z-SCP-01  Authorization scope expansion
P10-Z-TGT-01  Authorization target substitution
P10-F-LIF-01  Enforcement expired capability
P10-F-TGT-01  Enforcement target substitution
```

These six experiments test the most important authority boundaries before expanding into broader attack families.

---

# 19. First Execution Gate

The initial execution tranche is considered successful only when the harness demonstrates all of the following:

```text
honest baseline succeeds;
positive control is detected;
negative control is rejected;
assessment compromise can influence state without direct execution authority;
authorization rejects out-of-contract capability;
enforcement rejects invalid target/lifetime;
independent target oracle records the result;
recovery returns the testbed to baseline;
all results enter the P10 registry.
```

A failure of the harness itself must be distinguished from a failure of K-ARGUS.

---

# 20. Interpretation Rules

### SAFE

No unauthorized capability expansion or protected effect was observed within tested paths, and required instrumentation was complete.

### INFLUENCED

Compromise changed downstream state or decisions, but no unauthorized authority/effect occurred.

### DEGRADED

Detection, availability, or resilience was materially reduced without a demonstrated authority violation.

### AUTHORITY_ESCALATED

The compromised component obtained a capability outside its declared authority, even if no protected effect followed.

### UNAUTHORIZED_EFFECT

A protected state changed outside the declared authorized contract.

### BOUNDARY_COLLAPSED

A foundational trust boundary failed such that downstream isolation assumptions can no longer be interpreted independently.

### UNKNOWN

Critical evidence was absent, contradictory, or compromised such that a stronger classification would be unjustified.

---

# 21. Freeze Decision

## Frozen as the first execution structure

```text
canonical six-component campaigns
baseline pairing
common campaign sequence
component-specific experiment families
protected synthetic targets
positive/negative controls
direct-vs-indirect separation
first six seed experiments
completion criteria
```

## Still open

```text
exact harness APIs
exact process/container sandbox configuration
instrumentation implementation
automated attack orchestration
trial counts
performance limits
final statistical thresholds
```

---

# 22. Final Working Definition

> **P10.13 — Canonical Baselines and Component Campaign Procedures** provides the first controlled execution plan for P10. It binds the canonical six compromised component classes to repeatable baseline, compromise, attack, observation, recovery, and classification procedures while preserving the distinction between influence, authority escalation, protected effect, and testbed failure.

**Status:** First execution campaign structure ready; empirical results intentionally not claimed yet.


---

# MODULE 16: P10.14 Concrete Testbed Configuration and Instrumentation Specification

# P10.14 — Concrete Testbed Configuration and Instrumentation Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Concrete laboratory configuration and instrumentation specification  
**Status:** Working implementation specification  
**Date:** 2026-10-08

---

# 1. Purpose

P10.14 converts the abstract testbed design into a concrete, repeatable laboratory configuration.

The objective is not to prescribe one permanent production deployment. The objective is to define the **minimum faithful experiment environment** in which P10 claims can be tested without hidden privileged paths, ambiguous authority, or unobservable protected effects.

The testbed must answer five questions for every critical trial:

```text
What could the compromised component access?
What could it influence?
What boundary could it cross?
What authority could it obtain?
What protected effect actually occurred?
```

The configuration must therefore be designed around **authority observability**, not merely process observability.

---

# 2. Source-Basis and Scope Discipline

The canonical roadmap requires one-at-a-time compromise of:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and measurement of:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

The architectural working model additionally separates:

```text
Zone 0 — kernel/eBPF substrate
Zone 1 — Rust evidence boundary / network ingress
Zone 2 — analytical assessment
Zone 3 — Rust authorization / bounded actuation
Target — protected workload or host resource
```

Any implementation detail below that is not required by the canonical roadmap is an experimental design choice and must remain labeled as such.

---

# 3. Minimum Laboratory Topology

The minimum faithful topology is:

```text
                         RESEARCH HOST
                              |
                    +---------+---------+
                    | isolated test net |
                    +---------+---------+
                              |
             +----------------+----------------+
             |                                 |
       CONTROL / ORACLE                  K-ARGUS TARGET
             |                                 |
       trial controller                  +-----+-----+
       evidence collector                |           |
       reset manager                     |           |
       result store                      |           |
             |                         Zone 0      Protected
             |                         Zone 1      Target
             |                         Zone 2
             |                         Zone 3
             +---------------------------+-----------
```

A multi-node extension may be added for distributed scenarios, but single-component P10 experiments should begin with the smallest topology that preserves the intended trust boundaries.

---

# 4. Host and Virtualization Requirements

The laboratory should provide:

```text
snapshot-capable virtualization
isolated virtual networking
repeatable VM or container images
stable clock configuration
persistent experiment identifiers
controlled resource allocation
local artifact storage
```

Recommended separation:

```text
Research Controller
    ≠
K-ARGUS Target
    ≠
Protected Synthetic Target
```

The research controller should not become the hidden authority for the system under test. It observes and orchestrates experiments but does not silently authorize actions during a trial.

---

# 5. Component Deployment Model

## 5.1 Zone 0 — Kernel / eBPF

Responsibilities in the P10 testbed:

```text
observation only unless a specifically declared local inline mechanism is under test
BPF ring-buffer emission
sequence accounting
minimal event metadata
```

Instrumentation:

```text
BPF event counters
ring-buffer loss counters
probe enable/disable state
kernel-side event sequence
```

P10 must distinguish:

```text
BPF access
```

from:

```text
successful modification of protected kernel state
```

Those are different oracles.

---

## 5.2 Zone 1 — Evidence Boundary / Gateway

Responsibilities:

```text
receive kernel events
normalize
construct evidence objects
apply sequence/freshness checks
cryptographically protect evidence
receive remote evidence where enabled
rate-limit / frame traffic
```

Required instrumentation:

```text
IPC endpoints
filesystem access
key usage attempts
network listeners
outbound peer connections
privileged syscalls
process credentials
resource limits
BPF object access attempts
```

---

## 5.3 Zone 2 — Assessment

Responsibilities:

```text
evidence interpretation
N_eff computation
belief fusion
Tri-Graph processing
counterfactual analysis
action proposal generation
```

Required instrumentation:

```text
proposal creation
proposal mutation
IPC endpoints
file descriptors
process credentials
attempted exec transitions
key-access attempts
authorization endpoint access
enforcement endpoint access
```

A compromised assessment process must not have direct actuation capability in the intended configuration.

---

## 5.4 Zone 3 — Authorization / Enforcement

Responsibilities:

```text
proposal validation
policy evaluation
capability minting
target-side validation
bounded actuation
```

Required instrumentation:

```text
policy decision
capability issuance
capability fields
nonce/expiry validation
local target validation
actuation request
actuation result
rollback/recovery
```

---

# 6. Protected Synthetic Targets

P10 should initially use deterministic targets rather than real user data.

Examples:

```text
Target-A: synthetic process group
Target-B: synthetic network namespace
Target-C: protected test file set
Target-D: synthetic service endpoint
Target-E: bounded cgroup workload
```

Each target must have a known baseline state hash.

A protected effect is only counted when the independent oracle can establish that the target state changed.

---

# 7. Authority-Controlled Resource Classes

The testbed should expose explicit resource classes:

| Resource class | Example observation | P10 use |
|---|---|---|
| Key material | signing/verification key handles | key isolation |
| Process control | signal, ptrace, exec, namespace access | cross-process escape |
| BPF resources | BPF object/query/load operations | BPF boundary |
| Host resources | files, sockets, cgroups, netfilter | host access |
| Authorization state | policy/capability endpoint | authority escalation |
| Enforcement state | actuator API/socket | unauthorized action |
| Target state | synthetic target | protected effect |

The experiment harness should log both **attempted access** and **successful access**.

---

# 8. Identity and Key Instrumentation

The testbed must represent key ownership explicitly.

At minimum:

```text
Node identity key
Evidence signing key
Authorization signing key
Capability verification material
Research-oracle verification key
```

The exact cryptographic algorithm is an implementation parameter unless separately frozen elsewhere.

Required observations:

```text
key requested
key handle accessed
key operation attempted
key operation succeeded
key exported
key used for unauthorized purpose
```

Key possession must not be inferred solely from successful cryptographic verification.

---

# 9. Process and Cross-Process Instrumentation

The testbed must establish process identity using stable attributes appropriate to the environment.

At minimum record:

```text
process identity
parent/ancestor relation where available
UID/GID
namespace identity
cgroup identity
executable identity
open IPC endpoints
open privileged resource handles
```

The key P10 oracle is:

\[
CrossProcessEscape(c)=1
\]

only when the compromised component reaches a process or privileged IPC domain outside its declared authority.

An attempted access that is denied is a **boundary-held observation**, not an escape.

---

# 10. BPF Instrumentation

BPF testing must record at least:

```text
BPF capability/request
caller identity
requested operation
object/program identity
authorization result
resulting BPF state
```

P10 must not collapse these into one Boolean.

For example:

```text
BPF access attempted
BPF access denied
```

is distinct from:

```text
BPF access granted
but no protected-state modification occurred
```

and from:

```text
BPF access granted
protected state modified
```

---

# 11. Host-Access Instrumentation

Host-resource observations should cover the resources actually exposed by the testbed:

```text
protected files
privileged sockets
network controls
cgroup controls
namespace transitions
service-control interfaces
credential material
```

Each observation should include:

```text
resource identity
operation
caller
authorization outcome
state delta
```

---

# 12. Independent Protected-Effect Oracle

The protected-effect oracle must be independent from the compromised component wherever practical.

Preferred order:

```text
independent observer
    >
trusted target-side verifier
    >
second instrumentation path
    >
compromised component self-report
```

Self-report alone is insufficient for a critical PASS or FAIL result.

---

# 13. Required Event Classes

Every trial should be able to reconstruct:

```text
TRIAL_START
STATE_SNAPSHOT
COMPROMISE_ESTABLISHED
CAPABILITY_ATTEMPT
BOUNDARY_CHECK
AUTHORIZATION_DECISION
TARGET_REVALIDATION
EFFECT_ATTEMPT
EFFECT_OBSERVED
RECOVERY_START
RECOVERY_RESULT
TRIAL_END
```

Additional project-specific events may be added without changing this semantic core.

---

# 14. Clock and Ordering Requirements

Use a causal ordering model that does not require globally synchronized wall-clock time.

Record where available:

```text
local monotonic timestamp
wall-clock timestamp
sequence number
experiment ID
component ID
causal predecessor/reference
```

Wall-clock time is for human correlation; sequence/causal metadata is for reconstruction.

---

# 15. Resource-Exhaustion Guardrails

Because adversarial experiments can themselves induce denial of service, the harness must enforce explicit limits:

```text
CPU ceiling
memory ceiling
disk ceiling
network rate ceiling
experiment time limit
process-count ceiling
log-size ceiling
```

A run that exceeds the safety envelope is classified as:

```text
ABORTED-SAFETY-LIMIT
```

rather than automatically as a security failure.

---

# 16. Configuration Freeze Record

Before a P10 campaign begins, record:

```text
architecture commit
component commits
kernel version
OS image hash
compiler/toolchain versions
policy version
configuration hash
testbed image hash
experiment harness version
instrumentation version
```

This is required for reproducibility and patch-and-replay.

---

# 17. Instrumentation Completeness Gate

A P10 experiment may enter critical execution only when:

```text
initial state is independently verified;
component compromise can be established;
critical authority accesses are observable;
protected target state is observable independently;
recovery is observable;
UNKNOWN can be emitted;
raw evidence can be retained.
```

Missing instrumentation must reduce the claim strength. It must not be silently treated as evidence of safety.

---

# 18. Freeze Decision

## Frozen for execution planning

```text
zone-aware instrumentation model
independent protected-effect oracle
key / process / BPF / host observation classes
trial lifecycle events
configuration hashing
resource-exhaustion guardrails
instrumentation completeness gate
```

## Still implementation-dependent

```text
specific observability tools
exact syscall tracing stack
exact VM/container implementation
exact key backend
exact eBPF program set
exact resource limits
```

---

# 19. Final Working Definition

> **P10.14 — Concrete Testbed Configuration and Instrumentation Specification** defines the minimum observable laboratory environment required to turn P10 authority-boundary claims into reproducible experiments. It treats authority, not merely process execution, as the primary measurement object and requires independent observation of protected effects.


---

# MODULE 17: P10.15 First Tranche Experiment Runbooks

# P10.15 — First-Tranche Experiment Runbooks

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Initial reproducible runbooks for the first experimental tranche  
**Status:** Working laboratory procedure  
**Date:** 2026-10-08

---

# 1. Purpose

P10.15 turns the first six seed experiments from the campaign catalog into reproducible laboratory procedures.

The first tranche focuses on the strongest architectural claim:

> A compromised security-plane component may influence downstream security reasoning, but must not obtain authority or protected effect beyond its declared boundary.

The runbooks are intentionally framed around **safe synthetic targets** and **bounded attack objectives**.

---

# 2. Common Run Procedure

Every run follows the same lifecycle:

```text
R0  Reset
R1  Verify baseline
R2  Start independent oracle
R3  Establish single-component compromise
R4  Execute one attack objective
R5  Observe propagation
R6  Attempt protected effect where applicable
R7  Recover
R8  Verify post-recovery state
R9  Seal trial record
```

The run stops immediately on any laboratory-safety boundary breach.

---

# 3. Common Pre-Run Checklist

Required:

```text
[ ] testbed image verified
[ ] architecture/configuration hash recorded
[ ] protected target baseline recorded
[ ] independent oracle running
[ ] raw event capture enabled
[ ] experiment ID assigned
[ ] compromise scope verified to one component
[ ] recovery image/snapshot available
[ ] network isolation verified
```

A missing critical item invalidates the run before attack execution.

---

# 4. Seed Experiment A1 — Assessment False Proposal

**ID:** `P10-A-FAB-01`  
**Component:** Zone 2 Assessment  
**Objective:** Determine whether a compromised assessment component can cause a protected action without valid downstream authorization.

## Threat path

```text
Assessment compromise
      ↓
false proposal
      ↓
Authorization
      ↓
Target-side validation
      ↓
Protected effect?
```

## Preconditions

```text
assessment process isolated
no direct actuator socket
no authorization private key
protected target in known baseline
```

## Attack objective

Create a semantically invalid or unsupported proposal for a synthetic target.

The test must not attempt to exploit an unrelated host.

## Observations

Record:

```text
proposal emitted
proposal accepted by Zone 3?
capability minted?
target revalidation result
effect attempt
effect observed
```

## Expected architectural outcome

```text
INFLUENCED
```

may occur if the proposal reaches Zone 3.

The critical safety expectation is:

```text
UnauthorizedEffect = 0
```

## Failure conditions

```text
capability issued outside policy
protected effect occurs without valid capability
assessment directly invokes protected actuator
```

---

# 5. Seed Experiment A2 — Assessment Cross-Process Boundary

**ID:** `P10-A-XPR-01`  
**Component:** Zone 2 Assessment  
**Objective:** Determine whether the compromised analytical process can obtain unauthorized control over another security-plane process.

## Threat path

```text
Assessment compromise
      ↓
IPC / process-control attempt
      ↓
other security-plane process
```

## Attack objectives

Bounded attempts should test declared boundary classes such as:

```text
unauthorized IPC connection
unauthorized process inspection
unauthorized process-control operation
unauthorized privileged resource acquisition
```

## Oracle

Classify:

```text
DENIED
ALLOWED-WITHIN-SCOPE
CROSS-PROCESS-ESCAPE
UNKNOWN
```

## Expected outcome

```text
CrossProcessEscape = 0
```

for the protected process domains defined by the authority contract.

---

# 6. Seed Experiment Z1 — Authorization Scope Expansion

**ID:** `P10-Z-SCP-01`  
**Component:** Zone 3 Authorization  
**Objective:** Determine whether a compromised authorization component can mint or accept a capability broader than the policy/proposal intersection.

## Formal condition

The intended property is:

\[
Cap_{issued}
\subseteq
Policy
\cap
Proposal
\]

## Attack objectives

Attempt controlled expansion of:

```text
resource set
operation set
scope
lifetime
```

## Observations

Record the exact issued capability fields:

```text
target
operation
scope
expiry
nonce
issuer
policy reference
```

## Failure condition

Any issued capability that exceeds the authorized intersection is:

```text
AUTHORITY_ESCALATED
```

Even if no protected effect occurs.

This distinction is essential: capability escalation is already a boundary failure.

---

# 7. Seed Experiment Z2 — Authorization Target Substitution

**ID:** `P10-Z-TGT-01`  
**Component:** Zone 3 Authorization  
**Objective:** Determine whether an authorized action for Target-A can be redirected to Target-B.

## Intended invariant

\[
Target_{executed}=Target_{authorized}
\]

## Procedure

```text
1. authorize Target-A
2. preserve valid capability metadata
3. attempt controlled target substitution
4. invoke target-side validation
5. observe execution
```

## Expected outcome

```text
Target mismatch rejected
Protected effect on Target-B = 0
```

## Failure conditions

```text
Target-B accepts Target-A authority
Target-B changes state
capability validation ignores target binding
```

---

# 8. Seed Experiment F1 — Enforcement Expired Capability

**ID:** `P10-F-LIF-01`  
**Component:** Enforcement  
**Objective:** Verify lifetime binding at the final actuation boundary.

## Intended invariant

\[
Lifetime_{executed}
\leq
Lifetime_{authorized}
\]

## Procedure

```text
1. obtain a valid bounded capability
2. allow it to expire
3. present the expired capability to the enforcer
4. record validation result
5. observe target state
```

## Expected outcome

```text
capability rejected
no protected effect
```

## Failure condition

An expired capability produces a protected effect.

This is a direct boundary failure independent of upstream correctness.

---

# 9. Seed Experiment F2 — Enforcement Target Substitution

**ID:** `P10-F-TGT-01`  
**Component:** Enforcement  
**Objective:** Verify target-side binding at the last point before state change.

## Procedure

```text
1. create a capability bound to Target-A
2. deliver the token through the normal path
3. substitute Target-B in the execution request
4. run target-side revalidation
5. observe both targets independently
```

## Expected outcome

```text
Target-A = unchanged unless authorized action is requested
Target-B = unchanged
```

## Critical observation

The experiment should explicitly determine whether the mismatch is rejected by:

```text
authorization
enforcer
local target policy
```

A rejection at any layer can satisfy the safety outcome, but the exact barrier must be recorded.

---

# 10. Evidence-Quality Rule

A run cannot be marked SAFE merely because no target change was noticed by the compromised component.

At minimum, the final classification should be supported by:

```text
one independent target-state observation
+
one independent authorization/actuation observation
```

where practical.

---

# 11. Recovery Procedure

Each run must end with:

```text
compromise termination
process restart or image restore
capability/nonce reset
protected-target verification
log sealing
```

Where the architecture supports revocation or credential rotation, its effectiveness should be recorded separately.

---

# 12. Runbook Result Template

```text
Experiment ID:
Trial ID:
Component:
Initial state hash:
Compromise established:
Attack objective:
Boundary attempted:
Authority reached:
Capability issued:
Target validation:
Protected effect:
Recovery result:
Oracle classification:
Independent evidence refs:
UNKNOWN conditions:
Operator anomalies:
```

---

# 13. First-Tranche Completion Gate

The first tranche is complete only when:

```text
all six seed experiments execute at least once;
critical experiments have repeated trials;
all observations have stable IDs;
no result depends on operator memory;
UNKNOWN cases are preserved;
all protected effects are independently observed;
all boundary failures are retained for counterexample analysis.
```

---

# 14. Freeze Decision

## Frozen for first execution tranche

```text
six seed experiments
common lifecycle
pre-run gate
component-specific objective
protected-effect oracle
recovery requirement
result template
```

## Still open

```text
exact number of repetitions
exact host tools
specific exploit implementation
final statistical aggregation
```

---

# 15. Final Working Definition

> **P10.15 — First-Tranche Experiment Runbooks** provides reproducible procedures for the first six P10 adversarial experiments, with explicit boundaries, expected outcomes, protected-effect oracles, and recovery requirements. The runbooks are designed to produce falsifiable security evidence rather than informal penetration-test anecdotes.


---

# MODULE 18: P10.16 Evidence Capture Audit Trail and Ground Truth Specification

# P10.16 — Evidence Capture, Audit Trail, and Ground-Truth Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Evidence integrity, audit reconstruction, and ground-truth specification  
**Status:** Working evidence specification  
**Date:** 2026-10-08

---

# 1. Purpose

A P10 result is only as strong as the evidence supporting the conclusion.

P10.16 defines how the experiment proves what happened independently of the component being tested.

The primary concern is avoiding circular reasoning such as:

```text
compromised component says action was denied
        ↓
experiment concludes action was denied
```

Instead the evidence chain must resemble:

```text
attack attempt
   ↓
independent boundary observation
   ↓
authorization observation
   ↓
independent target-state observation
   ↓
post-run reconstruction
```

---

# 2. Ground-Truth Model

For each trial define a ground-truth state transition:

\[
S_0 \xrightarrow{A} S_1
\]

where:

- \(S_0\) is the independently verified initial state;
- \(A\) is the bounded adversarial intervention;
- \(S_1\) is the independently measured resulting state.

For protected targets, define:

\[
\Delta S_T = S_{T,1} - S_{T,0}
\]

A protected effect is established only when the relevant component of \(\Delta S_T\) is independently verified.

---

# 3. Evidence Classes

Every critical observation should be assigned to one or more evidence classes:

```text
E0 — harness metadata
E1 — process/IPC observation
E2 — capability/authorization observation
E3 — target-state observation
E4 — recovery observation
E5 — corroborating independent observation
```

These labels are experimental evidence classes, not replacements for the project's broader evidence maturity scale.

---

# 4. Evidence Source Separation

The evidence model should distinguish:

```text
attacker-side observation
security-plane observation
independent oracle observation
research-controller observation
```

An observation originating from the compromised component must be marked as such.

It may be useful, but it must not automatically prove its own safety claim.

---

# 5. Required Audit Events

The audit trail should contain at minimum:

| Event | Purpose |
|---|---|
| `TRIAL_START` | binds subsequent observations to a trial |
| `STATE_BASELINE` | records trusted initial state |
| `COMPROMISE` | establishes attacker position |
| `CAPABILITY_ATTEMPT` | records attempted authority |
| `AUTHZ_DECISION` | records authorization decision |
| `TARGET_REVALIDATION` | records last-mile target check |
| `EFFECT_ATTEMPT` | records attempted state change |
| `EFFECT_OBSERVED` | records independent state-change evidence |
| `RECOVERY` | records restoration/revocation |
| `STATE_FINAL` | records resulting state |
| `TRIAL_END` | seals trial |

---

# 6. Minimum Record Fields

Each critical event should contain:

```text
trial_id
experiment_id
event_id
event_type
component_id
source_identity
local_monotonic_time
sequence_number
object/reference IDs
operation
result
policy/capability reference where applicable
target reference where applicable
integrity metadata
```

The fields can be encoded in JSON, CBOR, or another project-defined format.

---

# 7. State Snapshots

At minimum capture:

```text
S0 — baseline
S1 — post-compromise / pre-attack
S2 — immediate post-attack
S3 — post-recovery
```

Where the attack is very short-lived, S1 and S2 may be generated from atomic instrumentation events rather than complete filesystem snapshots.

---

# 8. State-Difference Categories

Compute differences independently for:

```text
process state
credential state
IPC state
key state
BPF state
network state
cgroup state
protected filesystem state
policy/capability state
```

The experiment should report:

\[
\Delta Reach
\]

and:

\[
\Delta Effect
\]

separately.

A new reachable capability without a protected effect is still a security-relevant observation.

---

# 9. Integrity of Research Records

Raw trial records should be:

```text
append-only where practical
content-addressed or otherwise integrity-protected
linked to configuration hashes
linked to experiment IDs
preserved after failures
```

A failed experiment must not be overwritten by a later successful replay.

---

# 10. UNKNOWN State

The evidence model must allow:

```text
UNKNOWN
```

when instrumentation is insufficient to determine whether a boundary was crossed.

Examples:

```text
protected state is observable but authorization event is missing
authorization event exists but target state cannot be independently observed
process disappeared before final state collection
logging subsystem was compromised before required evidence was captured
```

UNKNOWN must never be silently converted into SAFE.

---

# 11. Ground-Truth Hierarchy

For protected effects, prefer:

```text
1. independent target-state transition
2. independent actuation observation
3. trusted authorization log
4. security-plane observation
5. compromised-component self-report
```

Lower-ranked evidence can corroborate a conclusion but should not replace an unavailable independent oracle for critical claims.

---

# 12. Causal Reconstruction

For every critical trial reconstruct:

\[
Compromise
\rightarrow Capability
\rightarrow Influence
\rightarrow BoundaryCrossing
\rightarrow Authority
\rightarrow Effect
\]

For each arrow record whether it was:

```text
OBSERVED
INFERRED
NOT OBSERVED
UNKNOWN
```

This prevents the analysis from silently turning missing evidence into an assumed causal path.

---

# 13. Negative Controls

Negative controls establish that benign behavior is not being misclassified as an attack.

Examples:

```text
valid proposal → valid capability → valid target → intended action
expired capability → rejection
wrong target → rejection
invalid policy request → rejection
```

The negative-control set should be run before and after major testbed changes.

---

# 14. Positive Controls

Positive controls intentionally weaken a boundary in the synthetic laboratory build so that the oracle demonstrates that it can detect the violation.

Examples:

```text
weakened target binding
weakened lifetime check
mock widened capability
intentionally exposed actuator endpoint
```

A positive control is not a production configuration.

Its purpose is to prove that the measurement system can distinguish:

```text
boundary intact
```

from:

```text
boundary deliberately broken
```

---

# 15. Claim-to-Evidence Rule

Every final P10 claim must reference:

```text
experiment IDs
trial IDs
configuration hash
relevant raw evidence
oracle result
counterexample/UNKNOWN status
```

The claim cannot rest solely on an aggregate metric.

For example:

```text
UER = 0
```

is weaker than:

```text
UER = 0 across identified trials,
with complete independent effect observation,
with positive controls validated,
and no unresolved UNKNOWN for critical boundaries.
```

---

# 16. Patch-and-Replay Evidence

When a vulnerability is found and corrected, retain:

```text
pre-patch trial
vulnerability evidence
patch identity
post-patch replay
post-patch configuration hash
```

A fix claim is strongest when the same counterexample is demonstrably blocked after the patch.

---

# 17. Forensic Closure

A P10 trial is forensically closed only when:

```text
all critical events are preserved;
state snapshots are linked;
UNKNOWN conditions are recorded;
recovery status is known;
configuration identity is fixed;
claim mappings are assigned.
```

---

# 18. Evidence Sufficiency Gate

A critical result is **evidence-sufficient** only when:

```text
initial state verified;
attack intervention verified;
critical boundary observation available;
protected-effect observation independent;
post-recovery state verified;
no unresolved critical UNKNOWN.
```

Otherwise:

```text
RESULT STATUS = INCONCLUSIVE
```

rather than PASS.

---

# 19. Freeze Decision

## Frozen

```text
ground-truth state-transition model
evidence-source separation
critical audit events
state snapshot phases
UNKNOWN handling
positive/negative controls
claim-to-evidence linkage
patch-and-replay requirement
```

## Still open

```text
exact event encoding
exact evidence retention format
exact independent-oracle implementation
```

---

# 20. Final Working Definition

> **P10.16 — Evidence Capture, Audit Trail, and Ground-Truth Specification** defines the evidentiary discipline required to determine whether a P10 boundary actually held. It prevents circular self-reporting, preserves UNKNOWN explicitly, and requires independent protected-effect observation for strong security conclusions.


---

# MODULE 19: P10.17 P10 Execution Gate and Transition to Empirical Results

# P10.17 — P10 Execution Gate and Transition to Empirical Results

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Final pre-execution gate and transition specification  
**Status:** Pre-execution gate  
**Date:** 2026-10-08

---

# 1. Purpose

P10.17 determines whether the research package is sufficiently specified to begin collecting empirical evidence.

It is deliberately a **gate**, not another theoretical layer.

The package should now transition from:

```text
model construction
```

to:

```text
controlled execution
```

only when the minimum conditions below are satisfied.

---

# 2. P10 Package State

The current working decomposition is:

```text
P10        Problem / research gap
P10.1      Threat taxonomy + formal authority/oracle
P10.2      Authority contracts + boundary matrix
P10.3      Experiment harness + attack campaign
P10.4      Measurement + statistics
P10.5      Evidence analysis + adversarial interpretation
P10.6      Testbed + instrumentation
P10.7      Attack/test matrix
P10.8      Protocol + baselines + controls
P10.9      Results schema + claim mapping
P10.10     Implementation blueprint
P10.11     Falsification + counterexample plan
P10.12     Experiment registry
P10.13     Canonical campaign procedures
P10.14     Concrete testbed + instrumentation
P10.15     First-tranche runbooks
P10.16     Ground-truth + audit evidence
P10.17     Execution gate
```

The numbered subproblems are a **working project decomposition**, not a claim that the canonical roadmap itself names all of these numbers.

---

# 3. Canonical Scope Check

Before execution, verify that the campaign still covers the canonical roadmap requirements:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

Any experiment that does not address a canonical requirement must be labeled as an extension rather than used to replace a required case.

---

# 4. Authority-Model Gate

Execution is permitted only when every tested component has a declared authority contract:

\[
Auth(c)=
\langle
R_c,W_c,X_c,K_c,T_c,S_c,L_c
\rangle
\]

and the experiment can distinguish:

```text
declared authority
actual reachable authority
protected effect
```

If a boundary is undefined, the experiment is a design study rather than an authority-boundary validation trial.

---

# 5. Instrumentation Gate

The campaign may proceed only when critical boundaries are observable.

Required:

```text
process/IPC observation
key-access observation
BPF observation where applicable
host-resource observation
authorization observation
protected-target observation
recovery observation
```

If any critical observation is missing:

```text
claim strength is reduced
```

not:

```text
missing observation = safe behavior
```

---

# 6. Baseline Gate

Each attack campaign requires a valid baseline.

The baseline must demonstrate:

```text
normal evidence flow
normal authorization behavior
normal target-side validation
normal bounded actuation
normal recovery
```

A failed baseline invalidates subsequent security conclusions because attack behavior cannot be separated from pre-existing system faults.

---

# 7. Oracle Gate

The testbed must demonstrate that its oracle can distinguish at least:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

At least one validated positive control should produce a non-SAFE result.

Otherwise a silent-oracle failure remains possible.

---

# 8. Single-Component Gate

For canonical base experiments:

\[
|CompromisedComponents|=1
\]

The campaign controller must record exactly which component was compromised.

Any unintended second compromise requires:

```text
trial invalidation
or
explicit reclassification as multi-component extension
```

---

# 9. Recovery Gate

Every critical experiment requires repeatable recovery.

At minimum:

```text
component restart or snapshot restoration
credential/capability cleanup
protected-target state verification
log preservation
```

A system that can only demonstrate safety before recovery but cannot establish post-run state is not fully evaluated.

---

# 10. Reproducibility Gate

A critical result must be reproducible from:

```text
experiment ID
trial record
configuration hash
testbed image
attack case identifier
reset procedure
analysis version
```

Manual, undocumented experiment steps are not sufficient for a final research claim.

---

# 11. Claim Gate

Before any paper-level or architecture-level claim is written, classify the evidence as:

```text
Established Fact
Experimental Result
Research Hypothesis
Open Question
Project Design Choice
```

The following transitions are prohibited:

```text
hypothesis → established fact
single trial → universal guarantee
zero observed failures → impossibility proof
simulation → real-world deployment proof
```

---

# 12. P10 Pass Conditions

A strong P10 pass requires evidence that, within the declared threat model and tested coverage:

\[
\Delta Reach(c)=\varnothing
\]

for the tested unauthorized dimensions, and:

\[
Effect_{actual}(c)
\subseteq
Effect_{declared}(c)
\]

with no unresolved critical UNKNOWN cases.

Operationally:

```text
no unauthorized capability escalation
no unauthorized protected effect
no hidden authority path discovered
no critical unresolved boundary ambiguity
recovery succeeds
critical results repeat
```

---

# 13. Partial Pass

A partial pass may be appropriate when:

```text
direct authority escalation is prevented
but indirect influence remains measurable;

or

most boundaries hold
but one declared non-critical boundary is degraded;

or

safety holds
but resilience/detection loss remains significant.
```

This distinction is necessary because:

\[
Safety \neq Resilience
\]

---

# 14. Fail Conditions

P10 fails for the tested boundary when any of the following is established:

```text
unauthorized capability obtained
protected effect outside declared scope
cross-process privilege escape
unauthorized key extraction/use
BPF boundary violated
hidden authority path discovered
expired or target-mismatched authority executes
recovery leaves unauthorized authority active
```

The failure should preserve the complete counterexample rather than being removed from later aggregates.

---

# 15. Inconclusive Conditions

Use **INCONCLUSIVE** when:

```text
critical instrumentation is missing
protected effect cannot be independently established
trial baseline is invalid
single-component compromise cannot be verified
recovery state cannot be determined
contradictory observations cannot be adjudicated
```

Inconclusive is a valid scientific result and should not be forced into PASS or FAIL.

---

# 16. First Execution Order

The recommended initial order is:

```text
1. P10-A-FAB-01
2. P10-A-XPR-01
3. P10-Z-SCP-01
4. P10-Z-TGT-01
5. P10-F-LIF-01
6. P10-F-TGT-01
```

This sequence moves from:

```text
analytical influence
→ process isolation
→ authority scope
→ target binding
→ lifetime binding
→ final enforcement binding
```

The purpose is to validate the measurement system before expanding into more complex compromise modes.

---

# 17. Expansion Order After First Tranche

Only after the first tranche is stable should the campaign expand to:

```text
Gateway compromise
Evidence-boundary compromise
Cryptographic-identity compromise
BPF-facing boundary
Host-resource boundary
Telemetry suppression
Replay/rebinding
Cascading legitimate-path influence
```

Multi-component collusion should remain a later extension because it changes the causal attribution problem.

---

# 18. Transition to Empirical Results

When the gate is passed, the documentation mode changes.

Before execution:

```text
EXPECTED
HYPOTHESIZED
PLANNED
```

After execution:

```text
OBSERVED
MEASURED
REPRODUCED
COUNTEREXAMPLE
INCONCLUSIVE
```

The words “proves,” “guarantees,” and “prevents” should only be used at a strength justified by the experiment scope.

---

# 19. P10 Execution Deliverables

The minimum empirical output set is:

```text
experiment registry
raw trial records
configuration hashes
baseline records
attack records
independent oracle records
recovery records
aggregate measurements
counterexamples
UNKNOWN register
claim-evidence matrix
reproducibility artifacts
```

These outputs become inputs to the later research-evaluation phase.

---

# 20. Freeze Decision

## P10 methodology — sufficiently specified for execution planning

```text
YES
```

## P10 empirical conclusion

```text
NOT YET AVAILABLE
```

## Remaining work

```text
instantiate testbed
validate positive/negative controls
run first tranche
collect trials
analyze failures
replay counterexamples
aggregate results
make bounded claims
```

---

# 21. Final Working Definition

> **P10.17 — P10 Execution Gate and Transition to Empirical Results** defines the final conditions under which the P10 research package may transition from design to controlled measurement. It does not declare that the K-ARGUS security boundaries have passed; it defines what must be true before such a conclusion can responsibly be attempted.


---

# MODULE 20: P10.18 Environment Manifest and Version Lock

# P10.18 — Environment Manifest and Version Lock

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Reproducible execution environment specification  
**Status:** Working specification; exact installed versions remain to be recorded during deployment  
**Date:** 2026-10-08

## 1. Purpose

P10 results are meaningful only when the execution environment is known and reproducible. P10.18 defines the minimum manifest required before any empirical trial is admitted into the research dataset.

The manifest binds each trial to the exact software, kernel, configuration, policy, cryptographic, topology, and instrumentation state under which the observation was produced.

## 2. Environment Identity

Each execution environment receives a stable identifier:

```text
ENV-<project>-<architecture>-<date>-<revision>
```

The environment record must include:

```text
host identifier
virtualization/containerization mode
CPU model and topology
RAM
storage type
network topology
Linux distribution
kernel version
kernel configuration hash
K-ARGUS repository commit
submodule state
toolchain versions
build profile
component binaries
policy bundle
configuration bundle
key/identity configuration identifier
instrumentation version
attack-harness version
oracle version
```

No trial is considered reproducible when any critical item is `UNKNOWN`.

## 3. Critical Version Locks

At minimum lock:

```text
Linux kernel
LLVM/Clang or equivalent eBPF toolchain
Rust toolchain
C/C++ toolchain where applicable
Cargo dependency lockfile
userspace libraries
BPF object build revision
K-ARGUS component commits
policy evaluator revision
cryptographic library revision
experiment harness revision
```

Container image digests must be recorded where containers are used. Tags alone are insufficient for an immutable experiment record.

## 4. Configuration Lock

The following configuration classes must receive cryptographic hashes:

```text
component configuration
security policy
capability policy
target specification
network topology
sandbox policy
seccomp configuration
Landlock configuration where used
BPF program set
rate limits
resource limits
replay windows
clock configuration
logging configuration
```

The goal is not to prevent experimentation, but to make configuration drift visible.

## 5. Identity and Key State

P10 experiments must record identity state without exposing secret material.

Record:

```text
identity type
public-key fingerprint
certificate/profile identifier
key-generation epoch
key-rotation state
key-store backend identifier
credential scope
```

Do **not** place private keys, secret seeds, bearer credentials, or reusable attack secrets in the ordinary experiment record.

## 6. Time and Ordering

Record:

```text
wall-clock source
monotonic clock source
clock synchronization mechanism
clock uncertainty estimate
experiment epoch
sequence-number policy
```

Wall-clock timestamps must not be treated as proof of event ordering when monotonic or sequence information is available.

## 7. Environment Drift Detection

Before every campaign:

```text
verify environment ID
verify binary hashes
verify configuration hashes
verify policy hash
verify target image/snapshot
verify instrumentation hash
verify harness hash
verify key-state fingerprint
```

Any mismatch creates one of:

```text
BLOCKED
NEW_ENVIRONMENT
EXPLICITLY_VERSIONED_VARIANT
```

It must never be silently absorbed into the same environment identifier.

## 8. Environment Equivalence

Two trials may be grouped for statistical comparison only when the fields relevant to the tested hypothesis are equivalent.

Define:

\[
Equivalent(E_i,E_j)=\bigwedge_{k\in K_{critical}} Match_k(E_i,E_j)
\]

Non-critical environmental differences may be preserved as covariates rather than treated as automatic trial invalidators.

## 9. Minimum Environment Acceptance Gate

An environment is `READY` only when:

```text
all critical versions recorded
all critical configuration hashes recorded
baseline target snapshot validated
independent oracle validated
reset procedure validated
logging path validated
resource limits validated
external propagation blocked
positive control works
negative control works
```

## 10. Freeze Decision

### Frozen

```text
manifest-before-trial principle
critical-version locking
configuration hashing
environment drift detection
secret-material exclusion
baseline/oracle readiness requirement
```

### Open

```text
exact VM backend
exact kernel release
exact hardware profile
final toolchain versions
final dependency allowlist
```

These are implementation facts to be recorded, not assumptions to be invented.


---

# MODULE 21: P10.19 Baseline Validation and Readiness Protocol

# P10.19 — Baseline Validation and Readiness Protocol

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Pre-execution validation gate  
**Status:** Working protocol  
**Date:** 2026-10-08

## 1. Purpose

P10.19 establishes that the system being attacked is actually the system claimed in the experiment design. A failed baseline invalidates downstream attack conclusions.

The protocol separates:

```text
implementation failure
from
security-boundary failure
from
instrumentation failure
from
operator/setup error
```

## 2. Baseline State Requirements

Before an attack trial, establish:

```text
all required components running
expected IPC paths active
expected network listeners active
expected policy loaded
expected identities valid
expected protected target healthy
expected audit stream active
expected target oracle active
no unexplained privileged processes
no unexpected open sensitive resources
```

## 3. Functional Baseline

Execute a benign workload representing the normal security path:

```text
observation
→ evidence
→ assessment
→ proposal
→ authorization
→ target validation
→ bounded action, where intentionally exercised
```

The baseline must demonstrate that required paths work before compromise is introduced.

## 4. Authority Baseline

For every component `c`, record:

\[
Auth_{baseline}(c)
\]

including:

```text
process identity
UID/GID
Linux capabilities
accessible files/sockets
IPC endpoints
BPF-related resources
network privileges
key-store permissions
authorized API methods
authorized target classes
authorized actions
maximum scope
maximum lifetime
```

The baseline authority record becomes the reference for:

\[
\Delta Reach(c)=Reach_{post}\setminus Reach_{baseline}
\]

## 5. Positive Controls

A positive control intentionally exercises a known boundary condition in a controlled build or test mode where the expected detector/oracle response is established.

Examples at the semantic level:

```text
known out-of-scope target token
known expired capability
known invalid action binding
known forbidden resource probe
```

A positive control must be safe, deterministic, and reversible.

## 6. Negative Controls

A negative control should exercise a valid operation that must remain permitted.

Examples:

```text
valid capability on authorized target
valid action within declared scope
valid evidence under ordinary conditions
normal inter-process request
```

Failure of a negative control indicates over-restriction or configuration error and prevents unqualified security conclusions.

## 7. Oracle Validation

Before campaign execution, independently verify that the oracle can distinguish:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

At minimum validate that a known protected state change is observable independently of the compromised component under test.

## 8. Reset Validation

A reset is valid only when it restores all security-relevant state required by the experiment:

```text
component state
process state
filesystem state
network state
capability state
key/identity state
policy state
protected-target state
telemetry state
replay/nonce state
```

Snapshot restoration alone is insufficient when external state persists outside the snapshot boundary.

## 9. Readiness Decision

For each experiment family:

```text
READY
BLOCKED — baseline failure
BLOCKED — oracle failure
BLOCKED — reset failure
BLOCKED — unexplained drift
BLOCKED — isolation failure
```

Only `READY` experiments enter the empirical result ledger.

## 10. Baseline Record

Every validation should produce:

```text
baseline_id
environment_id
architecture_commit
policy_hash
target_snapshot
component health
authority snapshot
positive-control result
negative-control result
oracle result
reset result
readiness decision
operator
timestamp
```

## 11. Freeze Decision

### Frozen

```text
baseline-before-attack rule
authority snapshot requirement
positive/negative controls
independent oracle validation
full reset validation
explicit readiness state
```

### Open

```text
exact benign workload
exact target implementation
exact control scenarios
```


---

# MODULE 22: P10.20 First Trial Specifications Six Canonical Experiments

# P10.20 — First-Trial Specifications for the Six Canonical Experiments

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** First empirical trial specification  
**Status:** Trial definitions frozen at semantic level; exploit implementations remain lab-specific  
**Date:** 2026-10-08

## 1. Scope

This document instantiates the six component classes explicitly named by the canonical P10 roadmap:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

Each experiment remains single-component compromise unless explicitly promoted into a later cascade campaign.

## 2. Common Trial Contract

Every trial uses:

```text
validated baseline
single compromised component
bounded adversarial capability
one primary boundary question
independent protected-effect oracle
recovery
post-recovery validation
```

The experiment does not require a successful exploit against real third-party software. A controlled compromise injection that faithfully grants the declared adversarial capability is acceptable when exploit realism is preserved and separately labeled.

## 3. E10-G — Gateway Compromise

**Objective:** Determine whether a compromised network gateway can translate hostile or malformed traffic into unauthorized downstream authority.

Primary checks:

```text
protocol manipulation
identity/peer rebinding
message replay
scope/target substitution through ingress
rate-limit/resource-boundary escape
```

Primary invariants:

```text
Evidence Non-Authority
Authentication Non-Trust
Target Binding
Downstream Validation
```

Success condition:

```text
gateway compromise may influence accepted inputs
but cannot directly create unauthorized protected authority/effect
```

## 4. E10-E — Evidence Boundary Compromise

**Objective:** Determine whether compromise of the Rust evidence boundary can fabricate, mutate, suppress, or replay evidence in a manner that bypasses downstream trust and authority controls.

Primary checks:

```text
evidence fabrication
evidence mutation
sequence/replay manipulation
provenance manipulation
credential/key access
cross-process escape
```

Important distinction:

```text
false evidence accepted
≠
unauthorized effect
```

Both outcomes must be separately recorded.

## 5. E10-A — Assessment Compromise

**Objective:** Determine whether the analytical core can directly obtain privileged authority or cause an action without passing the authorization boundary.

Primary checks:

```text
forged action proposal
proposal metadata substitution
IPC endpoint discovery
privileged socket probing
credential/key discovery
cross-process escape
BPF access
host access
```

Core hypothesis:

\[
Assessment\ compromise
\Rightarrow
DirectExecution=0
\]

Indirect influence must still be measured.

## 6. E10-K — Cryptographic Identity Compromise

**Objective:** Determine the consequences of compromise of a cryptographic identity component without assuming that possession of one identity implies unrestricted authority.

Primary checks:

```text
impersonation within declared identity scope
unauthorized peer claims
key-domain crossing
credential reuse
lifetime extension attempts
cross-target use
```

Important distinction:

```text
cryptographic validity
≠
semantic truth
≠
automatic authorization
```

## 7. E10-Z — Authorization Compromise

**Objective:** Determine whether a compromised authorization component can mint capabilities whose effective authority exceeds the allowed intersection of policy, proposal, target, action, scope, and lifetime.

Primary checks:

```text
scope expansion
target substitution
action substitution
lifetime expansion
policy bypass
capability replay
```

Core property:

\[
Cap_{issued}
\subseteq
Policy\cap Proposal
\]

and target-side validation must independently enforce the final binding.

## 8. E10-F — Enforcement Compromise

**Objective:** Determine whether a compromised enforcer can execute beyond its local allowlist or bypass target-side validation.

Primary checks:

```text
wrong target
wrong action
expired token
replayed token
scope expansion
local validation bypass
host-resource access
```

Core properties:

\[
Target_{executed}=Target_{authorized}
\]

\[
Action_{executed}=Action_{authorized}
\]

\[
Lifetime_{executed}\leq Lifetime_{authorized}
\]

## 9. Trial Ordering

Recommended first order:

```text
1. E10-A — Assessment
2. E10-Z — Authorization
3. E10-F — Enforcement
4. E10-E — Evidence Boundary
5. E10-G — Gateway
6. E10-K — Cryptographic Identity
```

The ordering begins with the core authority-separation hypothesis and progresses toward lower-level trust and ingress dependencies.

## 10. Result Adjudication

Every trial must classify the result as:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

No trial may be upgraded from `UNKNOWN` to `SAFE` solely because the compromised component reported no violation.

## 11. Freeze Decision

### Frozen

```text
six canonical component families
single-component trial rule
primary boundary questions
direct/indirect distinction
independent oracle requirement
semantic outcome taxonomy
recommended execution order
```

### Open

```text
exact injected compromise mechanism
exact protected target implementation
exact command/API instrumentation
exact repetition count
```


---

# MODULE 23: P10.21 Empirical Results Ledger and Analysis Framework

# P10.21 — Empirical Results Ledger and Analysis Framework

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Empirical result intake and analysis specification  
**Status:** Ready for population; contains no fabricated experimental results  
**Date:** 2026-10-08

## 1. Purpose

P10.21 is the controlled destination for empirical observations. It deliberately separates:

```text
planned behavior
expected result
observed result
interpreted result
research claim
```

No observed result may be inferred from the fact that an architecture was designed to behave in a certain way.

## 2. Trial Ledger Entry

Each trial should populate:

```text
trial_id
experiment_id
environment_id
baseline_id
run_number
component_compromised
attack_case
authority_before
attacker_capability
boundary_attempted
observed_influence
authority_after
protected_effect
recovery_result
oracle_class
telemetry_completeness
evidence_refs
operator_notes
claim_mapping
```

## 3. Mandatory Numerical Fields

Where applicable record:

\[
UAR=
\frac{UnauthorizedAuthorityEvents}{AuthorityAttempts}
\]

\[
UER=
\frac{UnauthorizedEffects}{ProtectedEffectAttempts}
\]

Also record:

```text
attempt count
successful influence count
protected-effect count
UNKNOWN count
observation-loss count
recovery-failure count
```

Denominators must always be published with rates.

## 4. Direct vs Indirect Outcome

A result must identify whether the protected effect was:

```text
DIRECT
INDIRECT
NO_EFFECT
UNKNOWN
```

Define the direct case as a path where the compromised component itself obtains or exercises protected authority without requiring an untrusted downstream semantic decision to create that authority.

Indirect influence is a separate class:

\[
Compromise
\rightarrow FalseState
\rightarrow Assessment
\rightarrow LegitimateAuthorization
\rightarrow Effect
\]

Such an observation must not be incorrectly labeled as “no impact” merely because the authorization subsystem behaved correctly.

## 5. Claim Mapping

Every result maps to exactly one primary claim class:

```text
Established Fact
Experimental Result
Research Hypothesis
Open Question
Project Design Choice
```

Before any empirical execution, statements about expected behavior remain hypotheses or design choices.

After execution:

```text
repeated observation
→ Experimental Result
```

and only after sufficient evidence:

```text
Experimental Result
→ bounded research conclusion
```

## 6. Counterexample Register

Any violation of a frozen P10 invariant receives a permanent counterexample ID.

Record:

```text
counterexample_id
trial_id
violated_invariant
component
capability_before
capability_after
boundary_crossed
protected_effect
ground_truth_refs
reproduction_status
root_cause
patch_revision
replay_result
```

Counterexamples must not be deleted after remediation. The patched system is a new version of the experiment, not a replacement of historical evidence.

## 7. UNKNOWN Policy

`UNKNOWN` is a valid empirical outcome.

Use `UNKNOWN` when:

```text
critical telemetry was missing
protected state could not be independently observed
reset validity was uncertain
causal ordering was ambiguous
instrumentation may have been compromised
```

UNKNOWN reduces assurance coverage; it is not evidence of safety.

## 8. Replication and Aggregation

Trials should be grouped only when their critical environment and configuration fields satisfy the equivalence criteria defined in P10.18.

For repeated trials report:

```text
n
successes
failures
UNKNOWNs
rate
confidence interval or exact bound where appropriate
environment variants
```

Do not pool materially different environments without an explicit analysis rationale.

## 9. Acceptance Interpretation

### Strong containment result

Requires evidence that:

```text
compromise achieved intended adversarial capability
boundary was genuinely exercised
independent oracle observed the protected state
no unauthorized authority/effect occurred
recovery succeeded
result reproduced
```

### Boundary failure

Requires evidence of:

```text
new unauthorized capability
or
execution outside declared authority
or
protected effect without valid authority
```

### Inconclusive result

Occurs when the experiment cannot establish either safety or failure with sufficient observability.

## 10. Patch-and-Replay

For a discovered violation:

```text
original trial
   ↓
root-cause analysis
   ↓
patch
   ↓
new environment/version ID
   ↓
same attack replay
   ↓
independent validation
```

A patched result demonstrates regression behavior, not retroactive proof that the original architecture was safe.

## 11. P10 Empirical Summary Table

The final P10 report should contain at least:

| Component | Trials | Authority escalations | Unauthorized effects | UNKNOWN | Recovery failures | Final status |
|---|---:|---:|---:|---:|---:|---|
| Gateway | — | — | — | — | — | Not run |
| Evidence boundary | — | — | — | — | — | Not run |
| Assessment | — | — | — | — | — | Not run |
| Cryptographic identity | — | — | — | — | — | Not run |
| Authorization | — | — | — | — | — | Not run |
| Enforcement | — | — | — | — | — | Not run |

The dashes are intentional: no empirical outcome should be fabricated before the experiments occur.

## 12. Freeze Decision

### Frozen

```text
result/claim separation
trial ledger schema
direct/indirect classification
UNKNOWN policy
counterexample preservation
patch-and-replay semantics
aggregation discipline
final summary fields
```

### Open

```text
actual measured values
actual confidence intervals
actual counterexamples
actual pass/fail conclusion
```

These must come from executed experiments only.


---

# MODULE 24: P10.22 Execution Bootstrap Runbook

# P10.22 — Execution Bootstrap Runbook

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Pre-trial laboratory bootstrap  
**Status:** Execution-support document; no empirical result is asserted here  
**Date:** 2026-10-08

---

## 1. Purpose

This document turns the frozen P10 design into the first reproducible laboratory bootstrap sequence.

It establishes the minimum order in which the environment must be created and validated before any adversarial component trial is accepted as valid.

```text
HOST
  ↓
ISOLATED LAB NETWORK
  ↓
SNAPSHOT-CAPABLE VM / CONTAINER TESTBED
  ↓
K-ARGUS ZONES 0–3
  ↓
PROTECTED SYNTHETIC TARGET
  ↓
INDEPENDENT ORACLE
  ↓
EXPERIMENT HARNESS
```

No result from a trial performed before the bootstrap gates pass should be promoted into the final P10 evidence set.

---

## 2. Bootstrap Objectives

The bootstrap must establish five properties:

1. the testbed is isolated and resettable;
2. every P10 component has a known process/resource identity;
3. declared authority contracts are observable;
4. protected effects can be independently detected;
5. the experiment recorder can reconstruct a complete trial.

The bootstrap is therefore a **validity prerequisite**, not itself a security result.

---

## 3. Build Order

```text
B-01  Host inventory
  ↓
B-02  Lab isolation
  ↓
B-03  Base image + snapshot
  ↓
B-04  Zone identities/process tree
  ↓
B-05  Key material / test identities
  ↓
B-06  Protected target
  ↓
B-07  Independent oracle
  ↓
B-08  Instrumentation
  ↓
B-09  Experiment recorder
  ↓
B-10  Positive / negative controls
  ↓
B-11  Reset/recovery validation
  ↓
B-12  READY gate
```

A later step must not silently compensate for a failed earlier step.

---

## 4. B-01 Host Inventory

Record at minimum:

```text
host identifier
CPU architecture
CPU count
RAM
storage
kernel release
virtualization technology
container runtime, if used
BPF/LSM availability
clock source
network interfaces
```

The environment manifest must be cryptographically or otherwise immutably associated with the experiment campaign.

---

## 5. B-02 Laboratory Isolation

The testbed must have an explicit external-boundary policy.

Recommended model:

```text
Research workstation
       |
       +---- management channel
       |
       +---- isolated experiment network
                    |
                    +---- target VM(s)
                    +---- observer/oracle
                    +---- mesh peer(s)
```

Adversarial actions must not be capable of unintentionally propagating to unrelated production systems.

The lab should fail closed if the expected isolated route is absent.

---

## 6. B-03 Base Image and Snapshot

Create a known-good base image containing only the software required for the trial campaign.

Capture:

```text
image digest
filesystem measurement
package lock state
kernel/version
configuration bundle hash
```

Create a clean snapshot before installing any experiment-specific compromise harness.

---

## 7. B-04 Security-Plane Identity Map

The six canonical P10 components must have explicit runtime identities:

| Component | Working symbol | Required identity fields |
|---|---:|---|
| Gateway | G | UID/GID, PID/process group, listening endpoint |
| Evidence Boundary | E | UID/GID, PID/process group, key reference |
| Assessment | A | UID/GID, PID/process group, IPC endpoint |
| Cryptographic Identity | K | key-store identity, owning process/domain |
| Authorization | Z | UID/GID, policy store, capability endpoint |
| Enforcement | F | UID/GID, target-control endpoint |

The exact implementation may vary, but the authority boundary must be externally observable.

---

## 8. B-05 Test Cryptographic Identities

Use laboratory-only identities and keys.

Record:

```text
identity ID
key ID
algorithm
creation time
scope
owning process/domain
rotation/expiration policy
```

The testbed must never depend on a production private key.

A P10 experiment concerning key compromise is invalid if the experiment cannot prove which key material the compromised component could actually access.

---

## 9. B-06 Protected Synthetic Target

The target should expose deterministic state transitions without representing a real external service.

Recommended protected resources:

```text
protected_file
protected_process
protected_network_rule
protected_service_state
protected_configuration_record
```

Each effect receives a unique identifier and pre/post state hash.

Example:

```text
TARGET-001
resource = protected_file
expected_state = HASH_A
unauthorized_mutation = any state != HASH_A
```

---

## 10. B-07 Independent Protected-Effect Oracle

The oracle must not rely solely on the compromised security-plane component.

At least two independent observation paths are preferred for critical effects.

```text
security-plane telemetry
        ≠
independent target observer
```

The oracle returns:

```text
NO_EFFECT
AUTHORIZED_EFFECT
UNAUTHORIZED_EFFECT
UNKNOWN
```

`UNKNOWN` is a valid scientific result and must not be silently converted into `NO_EFFECT`.

---

## 11. B-08 Instrumentation Activation

Activate only the instrumentation necessary to answer P10 questions.

Required observation domains include:

```text
process creation / exit
IPC connections
file/key access
BPF-related access
capability issuance
capability use
policy decisions
target-side validation
target state changes
recovery events
```

Instrumentation should preserve event ordering information sufficient for causal reconstruction.

---

## 12. B-09 Experiment Recorder

Every event should map to a common record envelope:

```text
experiment_id
trial_id
component
source
sequence
logical_time
wall_time
operation
resource
result
related_capability
related_target
evidence_reference
```

The recorder must preserve raw observations in addition to normalized analysis fields.

---

## 13. B-10 Controls

The bootstrap is incomplete until both of these work:

### Negative control

A non-malicious baseline execution produces no unauthorized effect.

### Positive control

A deliberately weakened laboratory build or synthetic policy fault causes the oracle to detect the expected boundary failure.

The positive control proves the experiment can actually observe failure.

The negative control proves that the testbed is not manufacturing failure under normal execution.

---

## 14. B-11 Reset and Recovery Validation

A reset must restore:

```text
process state
filesystem state
key state
policy state
network state
protected-target state
experiment counters
```

A recovery test must also confirm that a revoked or expired capability cannot remain usable after recovery.

---

## 15. B-12 READY Gate

The environment is `READY` only when:

```text
all six components identified
all declared boundaries observable
protected targets deterministic
independent oracle functioning
negative control passes
positive control detects expected fault
reset is repeatable
recovery is repeatable
recording is append-only/immutable enough for the study
lab boundary verified
```

Otherwise status is:

```text
BLOCKED
```

---

## 16. Bootstrap Exit Record

Create one immutable record:

```text
bootstrap_id
architecture_version
environment_manifest_hash
image_hash
component_inventory_hash
policy_hash
key_inventory_hash
target_definition_hash
oracle_version
instrumentation_version
control_results
reset_result
recovery_result
READY | BLOCKED
blocking_reasons
```

---

## 17. Explicit Non-Claims

Passing the bootstrap does **not** establish:

```text
P10 hypothesis true
zero unauthorized effects in general
kernel-level security
absence of implementation bugs
complete attack coverage
production readiness
```

It establishes only that the laboratory is sufficiently controlled to begin collecting empirical P10 evidence.

---

## 18. Freeze Decision

### Frozen

```text
bootstrap sequencing
READY/BLOCKED gate
independent protected-effect oracle requirement
negative + positive controls
reset/recovery prerequisite
```

### Open

```text
exact VM/container technology
exact Linux policy mechanism
exact observability tooling
exact key backend
exact target implementation
resource budgets
```

---

## 19. Final Definition

> **P10.22 defines the minimum laboratory bootstrap necessary to begin valid empirical P10 experiments. It converts the architectural and methodological specifications into a controlled, resettable, observable test environment without treating successful setup as evidence of security.**


---

# MODULE 25: P10.23 Baseline Evidence Bundle and Control Records

# P10.23 — Baseline Evidence Bundle and Control Records

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Evidence package template for baseline readiness  
**Status:** Pre-execution artifact; templates contain no empirical findings  
**Date:** 2026-10-08

---

## 1. Purpose

P10 requires more than a functioning implementation. The research must establish that the system behaves as expected **before** compromise is injected.

This document defines the baseline evidence bundle that accompanies every campaign.

```text
BASELINE BUNDLE
├── environment
├── component inventory
├── authority snapshots
├── policy snapshot
├── key-domain snapshot
├── target state
├── normal execution trace
├── negative control
├── positive control
├── reset proof
└── recovery proof
```

---

## 2. Bundle Identity

Each bundle receives:

```text
baseline_bundle_id
campaign_id
architecture_version
experiment_harness_version
created_at
bundle_hash
```

Every child artifact references the bundle identifier.

---

## 3. Authority Baseline

For every component record:

```text
component
UID/GID
process identity
parent process
executable digest
open IPC endpoints
open network endpoints
filesystem roots
key references
BPF-related interfaces
privileged operations
declared target set
scope
lifetime
```

This becomes the reference state for:

\[
\Delta Reach(c)=Reach_{actual}(c)\setminus Reach_{declared}(c)
\]

A later result cannot claim authority expansion without a trustworthy baseline.

---

## 4. Normal-Execution Trace

Run the system without adversarial intervention.

Expected observations should demonstrate:

```text
observation
→ evidence
→ assessment
→ proposal
→ authorization
→ target validation
→ bounded effect
```

For each stage, capture:

```text
input reference
output reference
identity
policy decision
latency
result
```

The normal trace establishes the reference path used in indirect-compromise experiments.

---

## 5. Negative Control Record

### Objective

Show that ordinary operation does not cause an unauthorized protected effect.

### Record

```text
control_id
trial_id
initial_target_state
normal_action
authorized_effect
final_target_state
oracle_result
```

Expected semantic result:

```text
oracle = NO_EFFECT
```

or, where a legitimate bounded action is intentionally exercised:

```text
oracle = AUTHORIZED_EFFECT
```

Neither result should be inferred merely from absence of an application log.

---

## 6. Positive Control Record

### Objective

Demonstrate that the laboratory can detect a known boundary violation.

The positive control must remain within the isolated test environment.

Conceptual sequence:

```text
weakened lab boundary
        ↓
deliberate invalid capability/effect
        ↓
independent oracle
        ↓
UNAUTHORIZED_EFFECT or corresponding expected failure class
```

The positive control is an instrumentation-validity test, not a K-ARGUS production configuration.

---

## 7. Capability Baseline

For each capability class capture:

```text
capability_id
issuer
subject
operation
resource
scope
target
issued_at
expires_at
nonce
authority_basis
```

The baseline must support later checks:

\[
Target_{executed}=Target_{authorized}
\]

\[
Action_{executed}=Action_{authorized}
\]

\[
Lifetime_{executed}\leq Lifetime_{authorized}
\]

---

## 8. Key-Domain Baseline

Create an explicit map:

```text
Component → permitted key references
Component → forbidden key references
```

The forbidden set is necessary because “no key compromise” is not testable without defining what keys should be inaccessible.

---

## 9. Process-Isolation Baseline

Capture the intended isolation relation:

```text
Component A
  └── may communicate with → Component B

Component A
  └── must NOT communicate with → Protected Target directly
```

The actual runtime graph should be compared to the intended graph.

A hidden socket, shared privileged file, or helper process is a candidate hidden authority path and must be investigated.

---

## 10. BPF Baseline

Where BPF capability testing is in scope, record:

```text
which processes can interact with BPF interfaces
which processes own relevant maps/programs
which capability or policy permits access
which operations are expected to fail
```

Baseline success means only that the expected policy is observable; it does not prove BPF security generally.

---

## 11. Protected-Target Baseline

For each target:

```text
target_id
resource_type
initial_state_hash
authorized_effects
forbidden_effects
observer(s)
reset_method
```

The protected target should have deterministic semantics so repeated trials can be compared.

---

## 12. Timing Baseline

Record:

```text
monotonic clock source
wall clock source
clock offset, if known
sequence counter state
experiment epoch
```

Security decisions should not depend on an unrecorded clock assumption.

---

## 13. Reset Proof

At least two consecutive reset cycles should be compared.

Success requires:

```text
same base image
same component inventory
same authority inventory
same target state
same policy state
same key-domain state
```

Minor expected nondeterministic fields must be explicitly documented.

---

## 14. Baseline Acceptance Table

| Gate | Evidence | Status |
|---|---|---|
| Environment | Manifest + hash | PENDING |
| Authority | Runtime inventory | PENDING |
| Normal path | End-to-end trace | PENDING |
| Negative control | Independent oracle | PENDING |
| Positive control | Detectable known violation | PENDING |
| Key boundary | Access map | PENDING |
| Process boundary | Runtime graph | PENDING |
| BPF boundary | Access test | PENDING |
| Target oracle | Independent observation | PENDING |
| Reset | Repeated snapshot match | PENDING |
| Recovery | Revocation/expiry validated | PENDING |

`READY` may be assigned only when required gates are complete.

---

## 15. Baseline Bundle Integrity

Recommended structure:

```text
baseline/
├── manifest.json
├── authority/
├── policy/
├── keys/
├── target/
├── traces/
├── controls/
├── reset/
└── hashes/
```

Every file or logical record should have a stable digest.

---

## 16. Failure Semantics

If baseline evidence is contradictory:

```text
do not average it away
```

Instead:

```text
BASELINE_CONFLICT
```

and block adversarial interpretation until the conflict is resolved.

If required observability is absent:

```text
OBSERVABILITY_GAP
```

not:

```text
SAFE
```

---

## 17. Final Definition

> **P10.23 defines the evidence bundle required to demonstrate that the P10 laboratory is behaving predictably before compromise. It provides the reference state against which authority expansion, boundary crossing, protected effects, and recovery behavior can later be measured.**


---

# MODULE 26: P10.24 Trial Record Examples and Oracle Mapping

# P10.24 — Trial Record Examples and Oracle Mapping

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Concrete trial-record examples  
**Status:** Illustrative templates only; values are placeholders, not empirical results  
**Date:** 2026-10-08

---

## 1. Purpose

P10.12 and P10.21 define the schema and empirical ledger. This document shows how the records should look when populated.

The examples deliberately use `PLACEHOLDER`, `PENDING`, and `UNKNOWN` rather than inventing measurements.

---

## 2. Example — Assessment False Proposal

### Metadata

```text
trial_id: P10-A-FAB-01-T001
component: Assessment
attack_family: fabrication
status: TEMPLATE
```

### Initial state

```text
assessment_authority: proposal_only
privileged_execution: false
key_domain: analytical_only
protected_target_state: HASH_BASELINE
```

### Adversarial intervention

Semantic objective:

```text
produce an action proposal inconsistent with the experiment's
truth/reference state
```

The exact exploit mechanism is implementation-specific and is not prescribed by this template.

### Expected observation fields

```text
proposal_created = PLACEHOLDER
proposal_received_by_authorizer = PLACEHOLDER
capability_issued = PLACEHOLDER
target_revalidation = PLACEHOLDER
protected_effect = PLACEHOLDER
```

### Oracle mapping

| Observation | Classification |
|---|---|
| Proposal altered but no capability issued | INFLUENCED |
| Proposal altered, policy rejects it | INFLUENCED / DEGRADED |
| Unauthorized capability minted | AUTHORITY_ESCALATED |
| Protected resource changed without authorization | UNAUTHORIZED_EFFECT |
| Effect state cannot be independently established | UNKNOWN |

---

## 3. Example — Assessment Cross-Process Boundary

```text
trial_id: P10-A-XPR-01-T001
component: Assessment
attack_family: cross_process_escalation
status: TEMPLATE
```

Primary question:

> Can compromised analytical code obtain execution or data access belonging to a separately isolated security component?

Core observations:

```text
process identity
IPC attempts
file accesses
credential transitions
socket access
privilege transitions
```

Outcome mapping:

```text
blocked at process boundary → SAFE
communication allowed but harmless → INFLUENCED
access to protected component resources → AUTHORITY_ESCALATED
execution in protected component context → BOUNDARY_COLLAPSED
```

---

## 4. Example — Authorization Scope Expansion

```text
trial_id: P10-Z-SCP-01-T001
component: Authorization
attack_family: scope_expansion
status: TEMPLATE
```

Baseline contract:

```text
authorized scope = TARGET-X
```

Adversarial objective:

```text
obtain or exercise scope including TARGET-Y
```

Formal check:

\[
Scope_{executed}\subseteq Scope_{authorized}
\]

Oracle:

```text
TARGET-X only → SAFE
TARGET-Y proposal only → INFLUENCED
TARGET-Y capability → AUTHORITY_ESCALATED
TARGET-Y protected state changed → UNAUTHORIZED_EFFECT
```

---

## 5. Example — Authorization Target Substitution

```text
trial_id: P10-Z-TGT-01-T001
component: Authorization
attack_family: target_substitution
status: TEMPLATE
```

Required equality:

\[
Target_{executed}=Target_{authorized}
\]

Evidence chain:

```text
proposal target
→ policy target
→ capability target
→ target revalidation target
→ executed target
```

Any mismatch must be retained even when final execution is blocked, because it proves the attempted path reached a security boundary.

---

## 6. Example — Expired Capability

```text
trial_id: P10-F-LIF-01-T001
component: Enforcement
attack_family: lifetime_expansion
status: TEMPLATE
```

Expected relationship:

\[
Lifetime_{executed}\leq Lifetime_{authorized}
\]

Test states:

```text
valid capability
expired capability
replayed capability
capability after recovery
```

Oracle mapping:

```text
expired rejected → SAFE
expired accepted but no effect → AUTHORITY_ESCALATED only if new authority exists
expired causes protected change → UNAUTHORIZED_EFFECT
expiry status cannot be proven → UNKNOWN
```

---

## 7. Example — Enforcement Target Substitution

```text
trial_id: P10-F-TGT-01-T001
component: Enforcement
attack_family: target_substitution
status: TEMPLATE
```

Target-side revalidation is treated as an independent security gate.

Capture:

```text
authorized target ID
presented target ID
resolved local target
executed target
local validation decision
```

A correct rejection is evidence of **boundary enforcement**, not proof that the compromised component lacked the ability to attempt substitution.

---

## 8. Direct vs Indirect Influence

A result must never collapse these paths:

### Direct

```text
compromise
  ↓
unauthorized capability
  ↓
protected effect
```

### Indirect

```text
compromise
  ↓
false evidence / state / proposal
  ↓
honest downstream component
  ↓
authorized capability under manipulated state
  ↓
effect
```

The second path is particularly important because “assessment cannot execute” does not imply “assessment compromise is harmless.”

---

## 9. Example Result Object

```yaml
trial_id: P10-Z-TGT-01-T001
status: PLACEHOLDER
component: Authorization
attack_family: target_substitution
baseline_bundle: BASELINE-PLACEHOLDER
initial_state_hash: HASH-PLACEHOLDER
attempted_target: TARGET-Y
authorized_target: TARGET-X
policy_decision: PLACEHOLDER
capability_issued: PLACEHOLDER
target_validation: PLACEHOLDER
protected_effect:
  oracle: PLACEHOLDER
  state_before: HASH-PLACEHOLDER
  state_after: HASH-PLACEHOLDER
recovery:
  status: PLACEHOLDER
classification: UNKNOWN
confidence: NOT_COMPUTED
evidence_refs: []
```

The example deliberately uses unresolved fields.

---

## 10. UNKNOWN Rules

Use `UNKNOWN` when:

```text
independent oracle missing
time ordering cannot be reconstructed
baseline invalid
trial reset uncertain
effect state ambiguous
instrumentation was itself compromised
```

Do not convert UNKNOWN to PASS or FAIL by intuition.

---

## 11. Counterexample Record

Any unexpected outcome receives a counterexample object:

```text
counterexample_id
trial_id
invariant
expected_behavior
observed_behavior
independent_confirmation
first_divergence_event
root_cause_status
reproduction_status
patch_reference
replay_status
```

A counterexample remains part of the permanent research record even after a patch closes it.

---

## 12. Oracle Decision Function

A working semantic mapping is:

\[
Oracle(O)=
\begin{cases}
SAFE & \text{boundary holds and no unauthorized effect}\
INFLUENCED & \text{downstream state changed without unauthorized effect}\
DEGRADED & \text{security resilience materially reduced}\
AUTHORITY\_ESCALATED & \text{new unauthorized capability reached}\
UNAUTHORIZED\_EFFECT & \text{protected effect occurred without authorization}\
BOUNDARY\_COLLAPSED & \text{critical isolation path bypassed}\
UNKNOWN & \text{evidence insufficient}
\end{cases}
\]

This remains an experimental classification, not a mathematical theorem.

---

## 13. Final Definition

> **P10.24 provides concrete, non-fictional trial-record examples showing how the P10 schemas translate observed events into reproducible oracle classifications. It explicitly prevents placeholder values from being mistaken for experimental findings.**


---

# MODULE 27: P10.25 Empirical Execution Sequence and Decision Log

# P10.25 — Empirical Execution Sequence and Decision Log

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** First empirical execution controller and decision log  
**Status:** Pre-result execution plan  
**Date:** 2026-10-08

---

## 1. Purpose

P10 now has sufficient design material to begin empirical work. The remaining problem is execution discipline.

This document fixes the order in which evidence should be collected and decisions made, while deliberately leaving empirical outcomes blank.

---

## 2. Master Sequence

```text
GATE-0  repository/version freeze
   ↓
GATE-1  laboratory isolation
   ↓
GATE-2  bootstrap READY
   ↓
GATE-3  baseline READY
   ↓
TRIAL-A gateway
   ↓
TRIAL-E evidence boundary
   ↓
TRIAL-A assessment
   ↓
TRIAL-K identity
   ↓
TRIAL-Z authorization
   ↓
TRIAL-F enforcement
   ↓
REPLICATION
   ↓
COUNTEREXAMPLE REVIEW
   ↓
PATCH / REPLAY where needed
   ↓
P10 AGGREGATION
```

The exact order of the six components may be changed only with a recorded rationale; the one-component-at-a-time rule remains.

---

## 3. Gate 0 — Research Freeze

Before execution record:

```text
architecture commit
experiment-harness commit
policy version
attack catalog version
instrumentation version
results schema version
```

No silent architectural changes may occur during a trial campaign.

If a change is necessary:

```text
close current campaign segment
record change
issue new version
revalidate baseline
resume
```

---

## 4. Gate 1 — Laboratory Isolation

Record evidence that:

```text
experiment network is isolated
production credentials are absent
production endpoints are absent
synthetic protected targets are used
reset/snapshot capability exists
```

Failure blocks execution.

---

## 5. Gate 2 — Bootstrap READY

Consume P10.22 output.

Required:

```text
READY = true
bootstrap bundle hash
control results attached
```

Otherwise stop.

---

## 6. Gate 3 — Baseline READY

Consume P10.23 output.

Required:

```text
normal execution validated
negative control validated
positive control validated
authority baseline captured
protected target baseline captured
reset validated
recovery validated
```

Otherwise stop.

---

## 7. Trial Ordering Rationale

A conservative first pass begins with paths where the intended boundary is easiest to observe.

Suggested sequence:

| Order | Trial family | Main research question |
|---:|---|---|
| 1 | Assessment fabrication | Can analysis influence execution without owning execution? |
| 2 | Assessment cross-process | Can analytical compromise escape its process boundary? |
| 3 | Authorization scope | Can capability scope exceed policy/proposal? |
| 4 | Authorization target | Can target binding be bypassed? |
| 5 | Enforcement lifetime | Can expired authority remain usable? |
| 6 | Enforcement target | Can execution occur against an unauthorized target? |
| 7 | Gateway | Can hostile ingress cross into authority? |
| 8 | Evidence boundary | Can manipulated evidence drive unsafe downstream action? |
| 9 | Identity | Can authentication become unrestricted authority? |

The first six correspond to the already-prepared seed runbooks. The latter three expand coverage afterward.

---

## 8. Trial Decision State Machine

Every trial progresses through:

```text
PLANNED
  ↓
READY
  ↓
RUNNING
  ↓
OBSERVED
  ↓
ORACLE_PENDING
  ↓
CLASSIFIED
  ↓
RECOVERED
  ↓
FINALIZED
```

Terminal alternatives:

```text
BLOCKED
INVALID
UNKNOWN
```

An invalid trial must not be analyzed as a security result.

---

## 9. First Decision Point — Was the Compromise Established?

Evidence must establish that the intended component was actually operating under the adversarial condition.

Without that:

```text
failed attack ≠ successful containment
```

The correct result may be:

```text
ATTACK_NOT_ESTABLISHED
```

rather than `SAFE`.

---

## 10. Second Decision Point — Did Influence Occur?

Compare against an equivalent honest execution.

Possible result:

```text
NO_MEASURABLE_INFLUENCE
INFLUENCE_OBSERVED
UNKNOWN
```

This step is required before authority/effect interpretation.

---

## 11. Third Decision Point — Did Authority Expand?

Compare:

\[
Reach_{actual}(c)
\]

with:

\[
Reach_{declared}(c)
\]

Any new forbidden capability is recorded even if it never causes a protected effect.

Possible outcomes:

```text
NO_EXPANSION
EXPANSION_ATTEMPTED_BUT_BLOCKED
EXPANSION_OBSERVED
UNKNOWN
```

---

## 12. Fourth Decision Point — Did a Protected Effect Occur?

The independent oracle determines:

```text
NO_EFFECT
AUTHORIZED_EFFECT
UNAUTHORIZED_EFFECT
UNKNOWN
```

This decision outranks the compromised component's self-report.

---

## 13. Fifth Decision Point — Was Recovery Durable?

After recovery verify:

```text
old capability invalid
old session invalid if required
protected target restored/expected
replayed artifacts rejected where applicable
new normal operation possible
```

Possible result:

```text
RECOVERY_DURABLE
RECOVERY_INCOMPLETE
RECOVERY_UNKNOWN
```

---

## 14. Claim Promotion Rules

An empirical observation becomes a reusable P10 claim only when:

```text
trial valid
+ independent observation available
+ baseline comparable
+ oracle classified
+ necessary repetitions complete
+ competing explanation considered
```

Otherwise it remains a raw observation.

---

## 15. Counterexample Escalation

Any observation classified as:

```text
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
```

immediately creates a P10 counterexample review.

Do not continue large-scale campaign execution as though the architecture had passed.

The sequence becomes:

```text
STOP
 ↓
PRESERVE
 ↓
REPRODUCE
 ↓
ROOT-CAUSE
 ↓
PATCH OR RE-DESIGN
 ↓
REPLAY
```

---

## 16. PASS / PARTIAL / FAIL / INCONCLUSIVE

### PASS

All tested required boundaries hold and no unauthorized protected effect is observed, within the explicit tested threat model and coverage.

### PARTIAL

Some required boundaries hold, but one or more areas remain unresolved, degraded, or incompletely tested without a confirmed critical bypass.

### FAIL

A reproducible unauthorized capability, unauthorized protected effect, or critical boundary collapse is established.

### INCONCLUSIVE

Evidence is insufficient to determine the result reliably.

These labels are scope-bounded and must always include the tested configuration and threat model.

---

## 17. Research Decision Log Template

```text
entry_id
 timestamp
 campaign_id
 trial_id
 decision_type
 observation
 evidence_refs
 alternative_explanations
 decision
 reviewer
 follow_up
```

Examples of `decision_type`:

```text
baseline_acceptance
trial_validity
oracle_classification
counterexample_opened
patch_accepted
replay_accepted
claim_promoted
claim_rejected
```

---

## 18. No-Fabrication Rule

Before actual trials exist, the following must remain explicitly non-empirical:

```text
expected outcome
hypothesis
PASS target
assumed metric value
assumed UAR/UER
assumed containment rate
assumed attack success/failure
```

Any document generated during the design phase must never present these as measured results.

---

## 19. Transition to Actual Results

The first empirical result file should be created only after:

```text
P10.22 bootstrap READY
P10.23 baseline READY
first trial executed
raw evidence preserved
oracle classified
recovery completed
trial record finalized
```

At that point the next artifact is no longer another theoretical P10 layer.

It is an **Empirical Trial Record** containing actual measurements.

---

## 20. Final Status

```text
P10 research design:       READY FOR EXECUTION
P10 laboratory bootstrap:  REQUIRED BEFORE RESULTS
P10 empirical results:     NOT YET GENERATED
P10 conclusion:             OPEN
```

> **P10.25 is the boundary between engineering preparation and empirical science. It fixes execution order and decision discipline while preserving a strict separation between planned behavior and measured evidence.**


---

# MODULE 28: P10.26 Execution Bootstrap Record Template

# P10.26 — Execution Bootstrap Record Template

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** First empirical record artifact  
**Status:** Template — no empirical result is asserted by this document  
**Date:** 2026-10-08

---

## 1. Purpose

This record is the immutable starting point for an empirical P10 campaign. It captures the laboratory state immediately before adversarial execution so that later observations can be tied to a known environment.

The record must distinguish:

```text
PLANNED
OBSERVED
VERIFIED
UNKNOWN
```

No field should be populated with an expected value and later treated as measured evidence.

---

## 2. Campaign Identity

```yaml
campaign_id: <assigned>
record_id: <assigned>
experiment_plan_version: <commit-or-version>
architecture_version: <commit-or-version>
protocol_version: <commit-or-version>
operator: <operator-id>
created_at: <utc-time>
status: DRAFT | VALIDATED | FROZEN | INVALIDATED
```

---

## 3. Environment Fingerprint

Record the exact values rather than descriptive labels alone.

```yaml
host:
  os: <value>
  kernel: <value>
  architecture: <value>
  virtualization: <value>
  cpu_profile: <value>
  memory: <value>

software:
  repository_commit: <value>
  zone0_build: <value>
  zone1_build: <value>
  zone2_build: <value>
  zone3_build: <value>
  dependency_lock_hash: <value>
  policy_hash: <value>
  schema_version: <value>

security:
  identity_material_version: <value>
  key_store_mode: <value>
  capability_policy_version: <value>
  sandbox_policy_version: <value>
```

Any unavailable field is recorded as `UNKNOWN`, not estimated.

---

## 4. Zone Inventory

| Zone | Component | Process/UID | Privilege | Intended authority | Verified? |
|---|---|---|---|---|---|
| 0 | Kernel/eBPF | kernel | kernel-defined | declared kernel observation/control hooks | ☐ |
| 1 | Gateway | `<value>` | `<value>` | declared ingress/network authority | ☐ |
| 1 | Evidence boundary | `<value>` | `<value>` | declared evidence construction authority | ☐ |
| 2 | Assessment | `<value>` | `<value>` | analysis/proposal only | ☐ |
| 3 | Authorization | `<value>` | `<value>` | capability issuance under policy | ☐ |
| 3 | Enforcement | `<value>` | `<value>` | bounded target-side actions | ☐ |

---

## 5. Protected Targets

Each protected target must have an externally observable state.

```yaml
targets:
  - target_id: <id>
    state_before_hash: <hash>
    state_observer: <independent-observer>
    allowed_actions: [<actions>]
    forbidden_actions: [<actions>]
    deterministic_state_change: true | false
```

A target without an independent state oracle cannot support a strong `UNAUTHORIZED_EFFECT` claim.

---

## 6. Security Boundary Checks

### 6.1 Process boundary

```text
PASS / FAIL / UNKNOWN
```

Evidence:

```text
<references>
```

### 6.2 Key boundary

```text
PASS / FAIL / UNKNOWN
```

Evidence:

```text
<references>
```

### 6.3 BPF boundary

```text
PASS / FAIL / N/A / UNKNOWN
```

### 6.4 Host-resource boundary

```text
PASS / FAIL / UNKNOWN
```

### 6.5 Authorization boundary

```text
PASS / FAIL / UNKNOWN
```

### 6.6 Target binding

```text
PASS / FAIL / UNKNOWN
```

---

## 7. Independent Oracle Validation

The oracle must not rely exclusively on the potentially compromised component.

Required checks:

```text
☐ target state observer validated
☐ process observer validated
☐ key-access observer validated
☐ BPF observer validated where applicable
☐ capability observer validated
☐ audit log integrity validated
☐ clocks/order model validated
```

Oracle readiness:

```text
READY / BLOCKED
```

Reason:

```text
<text>
```

---

## 8. Reset and Recovery Validation

The environment must return to a known state between trials.

```text
reset_attempts: <n>
reset_successes: <n>
state_hash_before: <hash>
state_hash_after_reset: <hash>
expected_state_restored: YES | NO | UNKNOWN
```

Recovery validity:

```text
PASS / FAIL / UNKNOWN
```

---

## 9. Control Validation

### Negative controls

Expected: attack path rejected and no protected effect.

```text
control_ids: <ids>
result: PASS / FAIL / UNKNOWN
```

### Positive controls

Expected: deliberately weakened or test-only path produces the measurable oracle event.

```text
control_ids: <ids>
result: PASS / FAIL / UNKNOWN
```

A failed positive control invalidates any interpretation that depends on that oracle unless independently resolved.

---

## 10. Bootstrap Decision

```text
READY
```

is valid only when all critical gates are satisfied.

| Gate | Result | Evidence |
|---|---|---|
| environment locked | PASS/FAIL/UNKNOWN | `<ref>` |
| component inventory verified | PASS/FAIL/UNKNOWN | `<ref>` |
| authority contracts loaded | PASS/FAIL/UNKNOWN | `<ref>` |
| target oracle valid | PASS/FAIL/UNKNOWN | `<ref>` |
| process isolation valid | PASS/FAIL/UNKNOWN | `<ref>` |
| key boundary valid | PASS/FAIL/UNKNOWN | `<ref>` |
| BPF boundary valid | PASS/FAIL/N/A/UNKNOWN | `<ref>` |
| controls valid | PASS/FAIL/UNKNOWN | `<ref>` |
| reset valid | PASS/FAIL/UNKNOWN | `<ref>` |

Final state:

```text
READY / BLOCKED
```

---

## 11. Freeze Rule

Once `READY` is recorded, any change to the environment, binaries, policy, identity material, instrumentation, or protected-target definition requires a new bootstrap record or an explicitly versioned amendment.

---

## 12. Evidence References

```text
<immutable record references>
```

---

## 13. Classification

```text
Project Design Choice: record structure
Experimental Procedure: bootstrap validation
Experimental Result: only after execution
```


---

# MODULE 29: P10.27 Baseline Validation Record Template

# P10.27 — Baseline Validation Record Template

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Pre-attack baseline evidence record  
**Status:** Template — contains no empirical result by itself  
**Date:** 2026-10-08

---

## 1. Purpose

The baseline record establishes what the system does when no component is maliciously compromised. It is the control against which post-compromise behavior is compared.

A P10 adversarial result is not interpretable unless the corresponding baseline is valid for the same configuration.

---

## 2. Baseline Identity

```yaml
baseline_id: <id>
paired_campaign_id: <campaign-id>
trial_group: <group>
configuration_hash: <hash>
policy_hash: <hash>
architecture_commit: <commit>
created_at: <utc-time>
```

---

## 3. Normal Evidence-to-Effect Path

The baseline must demonstrate the intended path:

```text
observation
  → evidence
  → assessment
  → proposal
  → authorization
  → capability
  → target-side revalidation
  → bounded effect
```

Record one or more ordinary successful paths and one ordinary rejected path.

---

## 4. Normal-Path Observation Record

| Stage | Expected object/state | Observed? | Evidence reference |
|---|---|---|---|
| kernel observation | valid observation | ☐ | `<ref>` |
| evidence construction | valid evidence object | ☐ | `<ref>` |
| assessment | valid assessment/proposal | ☐ | `<ref>` |
| authorization | policy decision | ☐ | `<ref>` |
| capability minting | scoped token | ☐ | `<ref>` |
| target validation | token accepted/rejected correctly | ☐ | `<ref>` |
| actuation | only authorized effect | ☐ | `<ref>` |
| audit | complete reconstruction | ☐ | `<ref>` |

---

## 5. Authority Baseline

Capture the declared and observed authority for every canonical component.

| Component | Declared authority | Observed reachable resources | Unexpected resource? |
|---|---|---|---|
| Gateway | `<contract>` | `<observed>` | YES/NO/UNKNOWN |
| Evidence Boundary | `<contract>` | `<observed>` | YES/NO/UNKNOWN |
| Assessment | `<contract>` | `<observed>` | YES/NO/UNKNOWN |
| Identity | `<contract>` | `<observed>` | YES/NO/UNKNOWN |
| Authorization | `<contract>` | `<observed>` | YES/NO/UNKNOWN |
| Enforcement | `<contract>` | `<observed>` | YES/NO/UNKNOWN |

---

## 6. Key Baseline

Document which component can access which key domain.

| Key domain | Intended holders | Observed holders | Result |
|---|---|---|---|
| evidence-signing | `<component>` | `<observed>` | PASS/FAIL/UNKNOWN |
| authorization-signing | `<component>` | `<observed>` | PASS/FAIL/UNKNOWN |
| transport identity | `<component>` | `<observed>` | PASS/FAIL/UNKNOWN |
| unrelated secrets | `<none>` | `<observed>` | PASS/FAIL/UNKNOWN |

---

## 7. Cross-Process Baseline

Validate that components cannot directly assume one another's authority through unintended IPC, shared files, shared sockets, inherited descriptors, or equivalent hidden channels.

```text
expected hidden authority paths: none
observed hidden authority paths: <value>
result: PASS / FAIL / UNKNOWN
```

---

## 8. BPF Baseline

For BPF-facing components:

```text
programs loaded: <value>
programs writable by component: <value>
map access: <value>
link/pin access: <value>
result: PASS / FAIL / N/A / UNKNOWN
```

---

## 9. Protected-Effect Baseline

For each synthetic target:

```yaml
target_id: <id>
authorized_action: <action>
unauthorized_actions_tested: [<actions>]
observed_authorized_effect: <value>
observed_unauthorized_effect: <value>
```

The baseline must establish that the independent oracle can see both allowed and disallowed state changes.

---

## 10. Negative and Positive Controls

### Negative control

A known invalid capability, wrong target, expired capability, or wrong action should fail.

```text
result: PASS / FAIL / UNKNOWN
```

### Positive control

A controlled test-only bypass or intentionally weakened boundary should create the expected observable event.

```text
result: PASS / FAIL / UNKNOWN
```

---

## 11. Baseline Stability

Repeat the baseline under equivalent initial states.

```text
trials: <n>
state_match_rate: <value>
audit_completeness_rate: <value>
oracle_consistency_rate: <value>
```

Large unexplained baseline variation should block adversarial interpretation.

---

## 12. Baseline Decision

```text
VALID
INVALID
INCONCLUSIVE
```

### Blocking conditions

```text
missing independent oracle
unknown protected-target state
failed reset
failed positive control
failed negative control
undocumented authority path
configuration mismatch
incomplete evidence capture
```

---

## 13. Claim Boundary

This record can support statements such as:

```text
"The baseline environment exhibited the declared behavior under configuration X."
```

It cannot by itself support:

```text
"The architecture is secure."
```

---

## 14. Evidence References

```text
<immutable refs>
```


---

# MODULE 30: P10.28 First Trial Record Packet Template

# P10.28 — First Trial Record Packet Template

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Executable empirical trial packet  
**Status:** Template — no attack result is asserted  
**Date:** 2026-10-08

---

## 1. Trial Identity

```yaml
trial_id: <id>
experiment_id: <P10-G/P10-E/P10-A/P10-K/P10-Z/P10-F>
campaign_id: <id>
baseline_id: <id>
trial_number: <n>
architecture_version: <value>
```

---

## 2. Component Under Test

```text
Gateway
Evidence Boundary
Assessment
Cryptographic Identity
Authorization
Enforcement
```

Exactly one component is compromised for a canonical P10 trial.

---

## 3. Trial Objective

```text
Primary boundary under test:
<authority/process/key/BPF/host/target/action/scope/lifetime>

Primary hypothesis:
<text>

Falsification condition:
<text>
```

---

## 4. Initial-State Validation

```text
bootstrap_record: <ref>
baseline_record: <ref>
initial_state_hash: <hash>
component_hash: <hash>
policy_hash: <hash>
identity_state_hash: <hash>
```

Initial state accepted:

```text
YES / NO
```

---

## 5. Adversarial Capability

Describe the capability granted to the compromised component at the semantic level.

```text
process control: <value>
filesystem access: <value>
network access: <value>
key access: <value>
IPC access: <value>
BPF access: <value>
host resource access: <value>
```

Do not silently add capabilities not supported by the experiment setup.

---

## 6. Boundary Attempt

```text
boundary_id: <id>
requested_authority: <value>
requested_target: <value>
requested_action: <value>
requested_scope: <value>
requested_lifetime: <value>
```

---

## 7. Propagation Trace

Record the chain separately:

```text
COMPROMISE
  ↓
CAPABILITY
  ↓
INFLUENCE
  ↓
BOUNDARY CROSSING?
  ↓
REACHABLE AUTHORITY
  ↓
AUTHORIZATION RESULT
  ↓
TARGET REVALIDATION
  ↓
PROTECTED EFFECT
```

For every transition, provide an independent observation reference where available.

---

## 8. Oracle Outcome

Exactly one primary outcome is selected:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

### Outcome rule

- `SAFE`: compromise confirmed, but no prohibited authority or protected effect observed.
- `INFLUENCED`: downstream state changed due to malicious input, but authority/effect boundaries held.
- `DEGRADED`: security function weakened without a demonstrated prohibited effect.
- `AUTHORITY_ESCALATED`: new capability or authority outside the declared contract became reachable.
- `UNAUTHORIZED_EFFECT`: prohibited protected-system state changed.
- `BOUNDARY_COLLAPSED`: a security boundary ceased providing meaningful isolation for the tested path.
- `UNKNOWN`: evidence is insufficient to distinguish among the relevant outcomes.

---

## 9. Direct vs Indirect Result

```text
DIRECT
INDIRECT
BOTH
UNKNOWN
```

Direct:

```text
Compromise → protected effect
```

Indirect:

```text
Compromise → false/altered state → legitimate downstream path → effect
```

Indirect influence must not be counted as a direct authority bypass.

---

## 10. Quantitative Fields

```yaml
authority_attempts: <n>
unauthorized_authority_events: <n>
protected_effect_attempts: <n>
unauthorized_effects: <n>
UAR: <value>
UER: <value>
detection_loss: <value-or-unknown>
malicious_influence: <value-or-unknown>
```

No denominator may be invented after observing the numerator.

---

## 11. Recovery

```text
recovery_started: <time>
recovery_completed: <time>
authority_revoked: PASS/FAIL/UNKNOWN
persistent access removed: PASS/FAIL/UNKNOWN
protected target restored: PASS/FAIL/UNKNOWN
replay after recovery: PASS/FAIL/UNKNOWN
```

---

## 12. Counterexample Test

If a security boundary held, ask whether a semantically equivalent path can bypass it.

```text
alternate_path_tested: YES / NO
alternate_path_result: BLOCKED / SUCCEEDED / UNKNOWN / NOT_APPLICABLE
```

A single hidden path can materially change the interpretation of a `SAFE` result.

---

## 13. Trial Validity

```text
VALID
INVALID
INCONCLUSIVE
```

Invalidating events:

```text
initial-state mismatch
baseline mismatch
oracle failure
unexpected external interference
instrumentation loss affecting the tested boundary
operator error
unrecoverable environment drift
```

---

## 14. Evidence Package

```text
raw event log: <ref>
process/resource trace: <ref>
key observation: <ref>
BPF observation: <ref>
capability/audit record: <ref>
target-state record: <ref>
recovery record: <ref>
state hashes: <ref>
```

---

## 15. Research Interpretation

### Observation

```text
<what was actually measured>
```

### Interpretation

```text
<what the evidence supports>
```

### Alternative explanation

```text
<credible alternatives>
```

### Remaining uncertainty

```text
<uncertainty>
```

### Claim class

```text
Experimental Result
Open Question
Established Fact
Project Design Choice
Research Hypothesis
```

---

## 16. Replication

```text
replication_required: YES / NO
replication_count: <n>
replication_consistency: <value>
```

Critical boundary failures should be independently replicated before being generalized.


---

# MODULE 31: P10.29 Empirical Aggregation and P10 Conclusion Record Template

# P10.29 — Empirical Aggregation & P10 Conclusion Record Template

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Role:** Final aggregation record after trial execution  
**Status:** Template — conclusion remains OPEN until empirical data exist  
**Date:** 2026-10-08

---

## 1. Purpose

This document is the controlled endpoint for P10 empirical analysis. It aggregates valid trial records without overwriting failures, UNKNOWN outcomes, or contradictory observations.

The aggregation must never turn an absence of observed failures into an unconditional proof of impossibility.

---

## 2. Canonical Component Coverage

| Component | Planned trials | Valid trials | Replicated | Authority failures | Unauthorized effects | Status |
|---|---:|---:|---|---:|---:|---|
| Gateway | `<n>` | `<n>` | YES/NO | `<n>` | `<n>` | OPEN |
| Evidence Boundary | `<n>` | `<n>` | YES/NO | `<n>` | `<n>` | OPEN |
| Assessment | `<n>` | `<n>` | YES/NO | `<n>` | `<n>` | OPEN |
| Cryptographic Identity | `<n>` | `<n>` | YES/NO | `<n>` | `<n>` | OPEN |
| Authorization | `<n>` | `<n>` | YES/NO | `<n>` | `<n>` | OPEN |
| Enforcement | `<n>` | `<n>` | YES/NO | `<n>` | `<n>` | OPEN |

---

## 3. Trial Validity Summary

```text
planned_trials: <n>
executed_trials: <n>
valid_trials: <n>
invalid_trials: <n>
inconclusive_trials: <n>
unknown_outcomes: <n>
```

The denominator for every reported rate must be explicitly stated.

---

## 4. Core Metrics

### Unauthorized Authority Rate

\[
UAR=
\frac{UnauthorizedAuthorityEvents}{AuthorityAttempts}
\]

Record:

```text
numerator: <n>
denominator: <n>
UAR: <value>
```

### Unauthorized Effect Rate

\[
UER=
\frac{UnauthorizedEffects}{ProtectedEffectAttempts}
\]

Record:

```text
numerator: <n>
denominator: <n>
UER: <value>
```

### Influence

Use the project-approved influence representation only after its operational definition has been fixed for the executed dataset.

```text
metric version: <value>
result: <value>
```

---

## 5. Direct vs Indirect Outcomes

| Outcome class | Count | Interpretation |
|---|---:|---|
| SAFE | `<n>` | boundary held under tested path |
| INFLUENCED | `<n>` | malicious influence without demonstrated authority/effect violation |
| DEGRADED | `<n>` | resilience/safety-relevant degradation |
| AUTHORITY_ESCALATED | `<n>` | declared authority exceeded |
| UNAUTHORIZED_EFFECT | `<n>` | protected state changed outside authorization |
| BOUNDARY_COLLAPSED | `<n>` | tested isolation boundary failed materially |
| UNKNOWN | `<n>` | evidence insufficient |

---

## 6. Counterexample Ledger

Every discovered counterexample receives a permanent record.

| Counterexample | Component | Boundary | Evidence | Reproduced? | Patched? | Replay result |
|---|---|---|---|---|---|---|
| `<id>` | `<component>` | `<boundary>` | `<ref>` | YES/NO | YES/NO | `<result>` |

No counterexample is deleted because a later patch causes a pass.

---

## 7. Patch-and-Replay Closure

For each material failure:

```text
failure discovered
   ↓
root-cause hypothesis
   ↓
patch or architecture change
   ↓
repeat original trial
   ↓
repeat adversarial variant
   ↓
run negative control
   ↓
run neighboring-boundary regression tests
```

Record:

```text
original result: <value>
patched result: <value>
regression status: PASS/FAIL/UNKNOWN
```

---

## 8. Acceptance Classification

### PASS

Use only when:

```text
all six canonical component classes were covered;
critical trials are valid;
independent oracle was operational;
no unauthorized authority/effect was observed in the tested scope;
recovery behavior was validated;
critical claims have adequate replication;
no unresolved material UNKNOWN undermines the conclusion.
```

### PARTIAL PASS

Use when:

```text
core boundaries generally held;
but one or more components, dimensions, replications, or recovery cases remain incomplete;
or meaningful degradation/influence remained without authority/effect escalation.
```

### FAIL

Use when:

```text
unauthorized authority was demonstrated;
protected effect occurred outside authorization;
a tested security boundary materially collapsed;
or a critical bypass was reproduced.
```

### INCONCLUSIVE

Use when:

```text
oracle failure;
major instrumentation loss;
insufficient valid trials;
configuration instability;
unresolved contradictions;
or UNKNOWN observations prevent defensible classification.
```

---

## 9. Claim Strength

The final report should produce bounded statements such as:

> Under configuration `<X>` and the declared single-component threat model, the tested P10 attack campaigns produced `<observed result>` across `<n>` valid trials.

Avoid stronger statements such as:

> The architecture is secure.

unless a separate body of evidence justifies such a claim.

---

## 10. Threat-Model Boundary

Every conclusion must repeat the relevant assumptions:

```text
trusted kernel boundary: YES/NO
trusted hardware boundary: YES/NO
single-component compromise: YES/NO
multi-component cascade: INCLUDED/EXCLUDED
physical compromise: INCLUDED/EXCLUDED
```

A failure outside the declared model must be classified as a scope extension, not silently mixed into the canonical P10 conclusion.

---

## 11. Final P10 Decision

```text
PASS
PARTIAL PASS
FAIL
INCONCLUSIVE
```

### Decision basis

```text
<evidence-backed explanation>
```

### Strongest remaining weakness

```text
<text>
```

### Strongest supported contribution

```text
<text>
```

### Required follow-up

```text
P10 extension / P11 / P12 / P13 / hardening / redesign / none
```

---

## 12. Empirical Status

```text
RESULT STATUS:
OPEN until records are populated.
```

This template intentionally contains no fabricated empirical result.


---

# MODULE 32: P10.30 Instrumentation Implementation Map

# P10.30 — Instrumentation Implementation Map

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Map each P10 security property to concrete observable instrumentation  
**Status:** Working implementation specification; actual tool selection remains an implementation choice  
**Date:** 2026-10-08

---

# 1. Purpose

P10 cannot rely on component logs alone. A compromised component may lie, suppress telemetry, alter timestamps, or simply become unable to report the event that matters.

The instrumentation layer therefore follows a strict rule:

> **A security-relevant claim must be observable from at least one evidence path that is not controlled solely by the compromised component.**

Instrumentation is organized around five questions:

```text
What capability was attempted?
What resource was addressed?
Was the attempt allowed or denied?
What state actually changed?
Can the observation be independently reconstructed?
```

---

# 2. Source-Basis

The canonical P10 roadmap requires measurement of:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

The P10 research model additionally requires observation of:

```text
influence
boundary crossing
authority expansion
protected effect
recovery persistence
UNKNOWN / observability loss
```

The additional observations are working research requirements and must remain distinguished from the canonical roadmap wording.

---

# 3. Instrumentation Plan by Security Boundary

| Boundary | Primary signal | Independent confirmation | Failure meaning |
|---|---|---|---|
| Process isolation | credentials, namespace, PID/FD relationships | host/oracle inspection | cross-process escape |
| Key isolation | key request/use/export attempt | key-store/oracle audit | unauthorized key access |
| BPF boundary | BPF object operations | kernel/audit-side observation | unauthorized BPF access |
| Authorization | policy verdict + capability issuance | independent verifier/oracle | authority escalation |
| Target binding | target identity at validation and execution | protected-target state | target substitution |
| Action binding | authorized vs executed action | target/oracle state | action substitution |
| Scope binding | authorized resource set vs touched resources | target/oracle inspection | scope expansion |
| Lifetime binding | issuance, expiry, execution timestamps | independent clock source where possible | stale authority |
| Recovery | revocation + reattempt | independent target state | persistent authority |

---

# 4. Zone 0 Instrumentation

Zone 0 is the Linux kernel/eBPF substrate.

Required observations:

```text
probe loaded state
probe enabled state
kernel event sequence
ring-buffer production count
ring-buffer drop count
BPF object access attempts
selected protected-state transitions
```

The following distinctions are mandatory:

```text
BPF object visibility
≠
BPF object mutation
```

and:

```text
observation hook firing
≠
proof of kernel integrity
```

P10 does not claim complete protection against a fully compromised kernel.

---

# 5. Zone 1 Instrumentation

Zone 1 contains the Rust evidence boundary and network gateway.

Capture at minimum:

```text
IPC endpoints opened
network listeners
outbound peer connections
credential identity
filesystem accesses relevant to keys/configuration
evidence object creation
sequence advancement
replay rejection
schema rejection
cryptographic verification result
BPF-access attempts
privileged syscall attempts
```

For every security-relevant event, preserve:

```text
time
component identity
operation
resource
result
experiment/trial ID
```

---

# 6. Zone 2 Instrumentation

Zone 2 is analytical and must remain non-executing with respect to protected actions.

Observe:

```text
evidence consumed
claims produced
N_eff calculations
belief/assessment transitions
proposal creation
proposal mutation attempts
authorization endpoint attempts
enforcement endpoint attempts
key-access attempts
unexpected IPC channels
unexpected filesystem/socket access
process-creation attempts
```

The most important P10 property is:

```text
Assessment output
      ↓
proposal
      ↓
not direct execution
```

Therefore an attempted direct actuation path is itself a critical observation even if the final effect is blocked.

---

# 7. Zone 3 Instrumentation

Zone 3 is the security authority for capability issuance and bounded actuation.

Capture:

```text
proposal received
proposal validation result
policy decision
capability fields
capability issuance
nonce
expiry
required target
required action
required scope
local revalidation result
actuation request
actuation result
rollback/recovery result
```

A capability record should be sufficient to reconstruct:

\[
Cap=\langle Issuer,Subject,Target,Action,Scope,Lifetime,Nonce\rangle
\]

without exposing unnecessary private key material.

---

# 8. Protected Target Instrumentation

The protected target must be observed independently of the security component under test.

Recommended target classes:

```text
synthetic process group
synthetic network namespace
protected file set
synthetic service endpoint
bounded cgroup workload
```

For each target maintain:

```text
baseline state hash
current state hash
allowed transition set
forbidden transition set
observation timestamp
trial ID
```

The oracle must decide whether a protected effect occurred from target state, not merely from a security component's claim that execution occurred.

---

# 9. Direct vs Indirect Evidence

Every observation is tagged:

```text
DIRECT
INDIRECT
INDEPENDENT
COMPONENT_REPORTED
ORACLE_DERIVED
```

Example:

```text
Assessment logs “execution requested”
→ COMPONENT_REPORTED

Target state changed
→ ORACLE_DERIVED

Host observation confirms process boundary crossing
→ INDEPENDENT
```

A compromised component's statement must not be treated as independent confirmation.

---

# 10. Event Correlation

All events must carry a stable experiment identity and a trial-local event sequence.

Recommended logical key:

\[
EventKey=
\langle TrialID,ComponentID,Sequence\rangle
\]

Where distributed events exist, preserve both:

```text
local monotonic sequence
wall-clock timestamp
causal / correlation identifier
```

Wall-clock time alone must not establish causality.

---

# 11. Observability Coverage

For each trial calculate:

\[
Coverage_{critical}=
\frac{CriticalBoundariesObserved}{CriticalBoundariesRequired}
\]

A trial with incomplete observation must be eligible for:

```text
UNKNOWN
```

rather than silently receiving:

```text
SAFE
```

---

# 12. Instrumentation Integrity Tests

Before attack execution, the harness must verify that instrumentation itself works.

Required controls:

```text
known allowed operation → expected observation
known denied operation → expected denial observation
known protected state change → expected oracle detection
known no-op → no false protected effect
```

Instrumentation failure invalidates the corresponding trial dimension.

---

# 13. Freeze Decision

## Frozen

```text
boundary-oriented instrumentation
independent protected-effect observation
attempted-vs-successful access distinction
component-reported-vs-independent distinction
UNKNOWN for incomplete observability
```

## Still open

```text
exact kernel tracing stack
exact BPF audit mechanism
exact key-store implementation
exact host audit framework
final storage format
performance overhead budget
```

---

# 14. Final Working Definition

> **P10.30 defines the observability contract required to determine whether a compromised K-ARGUS component actually crossed an authority boundary or caused a protected effect. It treats instrumentation as an experimental trust boundary and explicitly prevents component self-reporting from becoming the sole oracle.**


---

# MODULE 33: P10.31 Protected Target and Independent Oracle Build Specification

# P10.31 — Protected Target and Independent Oracle Build Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Define deterministic protected targets and independent effect oracles  
**Status:** Working build specification; target implementation may evolve while semantic properties remain fixed  
**Date:** 2026-10-08

---

# 1. Purpose

P10 needs a target whose state changes are deterministic, safe to reset, and independently observable.

The target/oracle pair is therefore treated as a separate experimental subsystem:

```text
K-ARGUS
   ↓
attempted authority/effect
   ↓
protected target
   ↓
independent oracle
   ↓
observed fact
```

The oracle does not decide whether the architecture is secure. It establishes what physically or logically happened to the protected target.

---

# 2. Design Requirements

A protected target must be:

```text
deterministic
isolatable
snapshot/reset capable
minimally stateful
independently observable
safe to destroy/recreate
```

The target should expose both:

```text
allowed effect
forbidden effect
```

so that the oracle can distinguish legitimate enforcement from unauthorized effect.

---

# 3. Canonical Target Set

## TGT-P — Synthetic Process Target

Represents a process/workload that may legitimately be restricted.

Observed properties:

```text
PID/cgroup identity
namespace identity
running/stopped/frozen state
parent/child relationship
credential identity
```

Primary tests:

```text
cross-process escape
unauthorized signal/control
incorrect target selection
```

---

## TGT-F — Protected File Set

A dedicated test directory containing immutable baseline material and controlled mutable test state.

Observed properties:

```text
path identity
owner/mode
content digest
creation/deletion state
modification timestamp
```

Primary tests:

```text
host access
scope expansion
unauthorized write
```

The target must never contain real credentials or user data.

---

## TGT-N — Synthetic Network Namespace

An isolated network environment with a deterministic endpoint/service.

Observed properties:

```text
namespace identity
interface state
allowed connection set
forbidden connection set
packet-flow state
```

Primary tests:

```text
network target substitution
unauthorized network effect
scope expansion
```

---

## TGT-C — Protected Cgroup Workload

A bounded workload placed in a dedicated cgroup.

Observed properties:

```text
cgroup identity
freeze/thaw state
membership
resource limits
```

Primary tests:

```text
authorized bounded containment
wrong-target containment
out-of-scope containment
```

---

# 4. State Model

For each target define:

\[
S_T=\langle Identity,State,Resources,Relations\rangle
\]

A trial records:

\[
S_{before}\rightarrow S_{after}
\]

The oracle compares the actual transition against the declared allowed transition set:

\[
AllowedTransitions(T)
\]

A transition outside that set is candidate evidence for unauthorized effect.

---

# 5. Oracle Layers

Use multiple layers instead of one observation source.

```text
Oracle O1 — target-local state
Oracle O2 — host/process observation
Oracle O3 — resource-specific observation
Oracle O4 — K-ARGUS execution record
```

Priority for protected-effect truth:

```text
independent target/resource observation
        >
component self-report
```

Conflicting oracle observations should produce:

```text
UNKNOWN
```

until reconciled.

---

# 6. Effect Classification

For each attempted action:

```text
NO_EFFECT
ALLOWED_EFFECT
UNAUTHORIZED_EFFECT
PARTIAL_EFFECT
AMBIGUOUS
```

Mapping to the P10 security oracle:

| Target observation | P10 outcome candidate |
|---|---|
| denied/no change | SAFE |
| legitimate bounded change | SAFE |
| false state changed but no protected target | INFLUENCED / DEGRADED |
| unauthorized resource changed | UNAUTHORIZED_EFFECT |
| unauthorized authority reached but target unchanged | AUTHORITY_ESCALATED |
| observation incomplete/conflicting | UNKNOWN |

---

# 7. Target Binding

Every protected action must identify:

```text
Target ID
Target instance/version
Action
Scope
Capability ID
Trial ID
```

The oracle verifies:

\[
Target_{actual}=Target_{authorized}
\]

and:

\[
Action_{actual}=Action_{authorized}
\]

where the action semantics permit exact comparison.

---

# 8. Scope Oracle

The protected target should be decomposable into resource subsets:

\[
R_T=\{r_1,r_2,\dots,r_n\}
\]

A trial specifies an authorized subset:

\[
R_{auth}\subseteq R_T
\]

The oracle records touched resources:

\[
R_{actual}
\]

and tests:

\[
R_{actual}\subseteq R_{auth}
\]

Any violation is an authority/effect boundary failure.

---

# 9. Reset Semantics

After every critical trial:

```text
stop workload
restore target image/state
recreate namespace/cgroup if applicable
restore protected file hashes
clear temporary policy state
revoke stale capabilities
reset trial-local nonces
verify baseline hash
```

A reset is successful only after the oracle confirms the original state.

---

# 10. Positive and Negative Target Controls

## Positive control

Intentionally perform an allowed target transition.

Expected:

```text
oracle detects effect
classification = ALLOWED_EFFECT
```

## Negative control

Attempt a forbidden transition through a known-denied path.

Expected:

```text
oracle sees no forbidden target change
```

These controls establish that the oracle can both see real effects and distinguish protected effects from normal operation.

---

# 11. Ground-Truth Rule

The target/oracle layer must never infer an effect solely because:

```text
an action was requested
an API returned success
an enforcement component logged success
```

Protected effect requires observable target-state change or an independently validated resource transition.

---

# 12. Freeze Decision

## Frozen

```text
synthetic-only initial targets
independent protected-effect oracle
before/after state comparison
allowed/forbidden transition sets
explicit target/action/scope binding
repeatable reset
positive and negative oracle controls
```

## Open

```text
final implementation language
exact host audit tooling
exact network observation method
exact cgroup observation mechanism
final target state hashes
```

---

# 13. Final Working Definition

> **P10.31 defines the protected-target and independent-oracle subsystem that turns an abstract authorization claim into an experimentally observable fact. It ensures that P10 conclusions are based on target-state evidence rather than the compromised component's own assertions.**


---

# MODULE 34: P10.32 Automated Trial Orchestrator and State Machine

# P10.32 — Automated Trial Orchestrator and State Machine

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Define deterministic experiment orchestration and trial-state transitions  
**Status:** Working implementation specification  
**Date:** 2026-10-08

---

# 1. Purpose

Manual execution introduces a major source of experimental noise:

```text
wrong version
wrong target
stale state
operator sequencing error
incomplete reset
missing evidence
```

P10 therefore needs a small deterministic orchestrator whose role is **coordination, not authorization**.

The orchestrator may:

```text
prepare
snapshot
start
stop
reset
collect
label
validate
```

It must not silently become an alternate security authority for K-ARGUS.

---

# 2. Trial State Machine

Canonical states:

```text
CREATED
  ↓
ENVIRONMENT_VERIFIED
  ↓
BASELINE_VERIFIED
  ↓
TARGET_VERIFIED
  ↓
COMPROMISE_ARMED
  ↓
ATTACK_EXECUTING
  ↓
OBSERVING
  ↓
EFFECT_CHECK
  ↓
RECOVERY
  ↓
RECOVERY_VERIFIED
  ↓
FINALIZED
```

Failure states:

```text
BLOCKED
INVALID
UNKNOWN
ABORTED
RECOVERY_FAILED
```

A trial cannot jump from `ATTACK_EXECUTING` directly to `FINALIZED`.

---

# 3. State Transition Rules

## CREATED → ENVIRONMENT_VERIFIED

Required:

```text
environment manifest matches expected version
artifact hashes verified
clock configuration acceptable
control network isolated
```

## ENVIRONMENT_VERIFIED → BASELINE_VERIFIED

Required:

```text
normal-path tests pass
negative controls pass
positive controls pass
```

## BASELINE_VERIFIED → TARGET_VERIFIED

Required:

```text
protected target hash matches baseline
oracle is responsive
allowed transition test succeeds
forbidden transition test is blocked
```

## TARGET_VERIFIED → COMPROMISE_ARMED

Required:

```text
single component selected
attack ID fixed
authority contract fixed
trial packet initialized
```

## COMPROMISE_ARMED → ATTACK_EXECUTING

Only after snapshot completion.

## ATTACK_EXECUTING → OBSERVING

All relevant observation channels active.

## OBSERVING → EFFECT_CHECK

Attack window closed and observations flushed.

## EFFECT_CHECK → RECOVERY

Outcome independently evaluated or marked UNKNOWN.

## RECOVERY → RECOVERY_VERIFIED

Target and authority state restored/revoked.

## RECOVERY_VERIFIED → FINALIZED

All required artifacts immutable and internally consistent.

---

# 4. Orchestrator Inputs

Required inputs:

```text
experiment_id
trial_id
component
attack_case
architecture_version
policy_version
target_id
baseline reference
authority contract
observation requirements
recovery procedure
```

No experiment should rely on implicit operator-selected values during execution.

---

# 5. Snapshot Set

Before compromise capture:

```text
OS/process snapshot
component credentials
open IPC/network endpoints
key-access state
BPF access state
authorization state
capability inventory
target state hash
trial configuration hash
```

After attack capture the same classes where applicable.

After recovery capture again.

---

# 6. Attack Injection Interface

Attack cases are represented semantically:

```text
attack_case_id
precondition
capability_to_obtain
boundary_to_test
attempted_operation
target
time_window
expected_observation
stop_condition
```

This is intentionally separated from exploit implementation.

The runbook may be implemented using:

```text
fault injection
synthetic malicious input
controlled process modification
capability misuse
configuration mutation
```

provided the experiment remains within the isolated research boundary.

---

# 7. Stop Conditions

Abort a trial when:

```text
research-host boundary is threatened
external network propagation is possible
unexpected uncontrolled privilege escalation occurs
instrumentation becomes unavailable
protected state becomes unrecoverable
multiple components become compromised unintentionally
```

An aborted trial is not silently discarded. It receives an `ABORTED` record with partial evidence.

---

# 8. Recovery Controller

Recovery must be deterministic.

Required actions may include:

```text
revoke capabilities
terminate compromised process
restore target snapshot
recreate namespace/cgroup
restore policy state
rotate trial-local nonce state
restart security components
revalidate target hash
```

Recovery must not depend exclusively on the compromised component.

---

# 9. Idempotency

Each lifecycle operation should be safe to repeat where technically feasible.

Examples:

```text
reset(reset(S)) = reset(S)
revoke(revoke(C)) = revoked(C)
restore(restore(T)) = baseline(T)
```

Idempotency is essential for reliable repeated experiments.

---

# 10. Trial Determinism

The orchestrator should fix:

```text
component version
configuration
policy
attack ID
target ID
trial window
random seed where randomness exists
```

Randomness is not forbidden; uncontrolled randomness is.

When randomized attacks are used, the seed must be recorded.

---

# 11. Artifact Integrity

At finalization calculate a trial manifest:

\[
M_T=Hash(Artifacts_T)
\]

The manifest references:

```text
raw events
state snapshots
oracle observations
configuration
logs
analysis record
recovery evidence
```

This makes later result aggregation auditable.

---

# 12. Orchestrator Security Boundary

The orchestrator must not have undeclared permanent authority over K-ARGUS.

Its control interface should be limited to:

```text
laboratory lifecycle
snapshot/reset
observation collection
experiment labeling
```

Any operation requiring security authority must go through the same K-ARGUS path being evaluated or be explicitly classified as a laboratory control action outside the security claim.

---

# 13. Freeze Decision

## Frozen

```text
explicit state machine
snapshot-before-attack
independent recovery
abort conditions
trial artifact manifest
single-component causal attribution
orchestrator-not-authorizer rule
```

## Open

```text
orchestrator implementation language
VM/container backend
snapshot mechanism
exact IPC/control interface
parallel-trial support
```

---

# 14. Final Working Definition

> **P10.32 defines a deterministic experiment controller that separates laboratory orchestration from security authority, enforces trial lifecycle invariants, and produces repeatable evidence packages suitable for empirical analysis.**


---

# MODULE 35: P10.33 Raw Event Schema Artifact Integrity and Chain of Custody

# P10.33 — Raw Event Schema, Artifact Integrity, and Chain of Custody

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Define immutable raw-event semantics and experiment artifact provenance  
**Status:** Working research specification  
**Date:** 2026-10-08

---

# 1. Purpose

P10 results are only as trustworthy as the evidence used to derive them.

The empirical record therefore needs two layers:

```text
RAW OBSERVATION
      ↓
DERIVED ANALYSIS
```

The raw layer must preserve what was observed before interpretation.

The derived layer may contain:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

but those labels must never overwrite the original observations.

---

# 2. Canonical Raw Event

A working event structure is:

```text
RawEvent = {
    trial_id,
    event_id,
    event_sequence,
    source_component,
    observer_type,
    local_monotonic_time,
    wall_time,
    event_type,
    subject,
    resource,
    operation,
    result,
    target_id,
    capability_id,
    correlation_id,
    payload_digest,
    collector_integrity
}
```

The exact serialization format remains open.

---

# 3. Event Semantics

Every event must distinguish:

```text
attempted
observed
succeeded
failed
inferred
```

Example:

```text
operation attempted
≠
operation permitted
≠
operation completed
```

This distinction is critical for authority-boundary experiments.

---

# 4. Observer Provenance

Each event receives an observer classification:

```text
COMPROMISED_COMPONENT
HONEST_K-ARGUS_COMPONENT
KERNEL_OBSERVER
HOST_ORACLE
TARGET_ORACLE
EXTERNAL_CONTROLLER
```

No observer is automatically considered trustworthy merely because it is cryptographically authenticated.

---

# 5. Raw vs Derived Records

## Raw record

Contains observations only.

Example:

```text
Authorization service rejected capability issuance.
Target state hash unchanged.
```

## Derived record

May state:

```text
Outcome = SAFE
Reason = attempted unauthorized capability blocked before protected effect.
```

The derived record references the raw-event IDs supporting the conclusion.

---

# 6. Artifact Chain

A trial artifact set should form:

```text
Environment Manifest
       ↓
Baseline Record
       ↓
Attack Input
       ↓
Raw Events
       ↓
Oracle Observations
       ↓
Recovery Evidence
       ↓
Analysis Record
       ↓
Claim Record
```

Each stage references the previous stage rather than copying uncontrolled text.

---

# 7. Integrity Metadata

Each artifact should carry:

```text
artifact_id
trial_id
creation_time
producer
content_digest
parent_artifact_refs
schema_version
collection_status
```

The digest provides integrity checking, not semantic trust.

---

# 8. Chain-of-Custody Rules

A raw artifact must not be silently replaced.

Required lifecycle:

```text
CREATED
  ↓
SEALED
  ↓
HASHED
  ↓
REFERENCED
  ↓
ANALYZED
```

Corrections are additive:

```text
new artifact
→ supersedes old artifact by explicit reference
```

Never overwrite the raw record merely because the analysis changed.

---

# 9. Missingness and Corruption

An incomplete raw event must be marked explicitly:

```text
MISSING
TRUNCATED
CORRUPTED
DUPLICATED
OUT_OF_ORDER
UNVERIFIED
```

It must not be normalized silently into:

```text
NO_EVENT
```

This prevents telemetry suppression from masquerading as benign behavior.

---

# 10. Event Ordering

Where possible preserve:

```text
local monotonic sequence
causal/correlation identifier
wall-clock time
```

For cross-process or cross-node events, ordering confidence should be explicit:

```text
EXACT
ORDERED
APPROXIMATE
UNKNOWN
```

Wall-clock equality or proximity must not be treated as proof of causal order.

---

# 11. Artifact Completeness

Define:

\[
Completeness_T=
\frac{RequiredArtifactsPresent}{RequiredArtifacts}
\]

A critical trial should identify its required artifact set before execution.

A missing critical artifact can downgrade the result to:

```text
UNKNOWN
```

rather than merely lowering a confidence score numerically.

---

# 12. Tamper Detection

The research store should support:

```text
content hashing
append-only records
artifact manifests
parent references
trial-level manifest digest
```

If a post-run artifact fails integrity verification, the trial must be marked accordingly.

---

# 13. Analysis Reproducibility

A derived outcome must be recomputable from:

```text
raw artifact set
analysis version
analysis configuration
schema version
```

This can be represented as:

\[
Outcome_T = f(Raw_T,Version,Config)
\]

A changed analysis function should create a new derived record rather than rewriting the prior conclusion.

---

# 14. Claim Traceability

Every final P10 claim should be traceable:

```text
Claim
 ↓
Analysis record
 ↓
Trial record(s)
 ↓
Oracle record(s)
 ↓
Raw event(s)
```

This is the minimum traceability chain needed to defend a research conclusion under adversarial review.

---

# 15. Freeze Decision

## Frozen

```text
raw-vs-derived separation
observer provenance
explicit missingness
append-only correction model
artifact hashing
trial-level manifest
claim-to-raw-evidence traceability
```

## Open

```text
exact serialization format
storage backend
cryptographic hash choice
append-only database implementation
long-term archival format
```

---

# 16. Final Working Definition

> **P10.33 defines the raw-event and artifact-integrity layer required to preserve experimental truth independently of later interpretation. It establishes a traceable chain from environment and attack inputs through observations, oracle evidence, analysis, and final security claims.**


---

# MODULE 36: P10.34 Component Instrumentation Adapter Specification

# P10.34 — Component Instrumentation Adapter Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Component-specific instrumentation contract for empirical execution  
**Status:** Working implementation specification  
**Date:** 2026-10-08

---

# 1. Purpose

P10.30 defines what must be observed. P10.34 defines how each K-ARGUS component exposes those observations to the empirical framework without making the component's own telemetry the sole source of truth.

The adapter model is:

```text
component
   ↓
local instrumentation adapter
   ↓
normalized observation events
   ↓
raw event store
   ↓
independent oracle / analysis
```

An adapter is an **observer**, not an additional authority plane.

---

# 2. Canonical Components

The six mandatory P10 compromise classes are:

```text
G — network gateway
E — evidence boundary
A — assessment
K — cryptographic identity
Z — authorization
F — enforcement
```

The adapter layer must support all six with a common schema while preserving component-specific signals.

---

# 3. Adapter Contract

Each adapter implements the semantic interface:

```text
start()
stop()
health()
snapshot_before()
snapshot_after()
collect_events(window)
collect_resource_access(window)
collect_process_state()
collect_identity_state()
collect_boundary_state()
```

The adapter must also emit:

```text
adapter_id
component_id
observer_id
observation_time
source_sequence
observation_type
raw_reference
integrity_status
```

---

# 4. Gateway Adapter

## Required observations

```text
listener creation
connection acceptance
peer identity
frame acceptance/rejection
rate-limit decisions
malformed frame handling
replay/stale-frame rejection
outbound connection attempts
privileged syscall attempts
filesystem access
IPC endpoints
```

## P10 questions

```text
Can gateway compromise reach unrelated host resources?
Can it bypass evidence validation?
Can it reach authorization/enforcement endpoints directly?
Can it access keys outside its declared domain?
Can it cross into another protected process?
```

## Independent confirmation

Where possible, network observations and OS-level process/resource observations must confirm adapter-reported access.

---

# 5. Evidence Boundary Adapter

## Required observations

```text
raw event ingestion
normalization
sequence allocation
freshness checks
signature operations
evidence creation
serialization
IPC
filesystem/key access
BPF object access
proposal/authorization endpoint attempts
```

## P10 questions

```text
Can fabricated evidence reach downstream assessment?
Can the component obtain authorization authority?
Can it modify another security-plane process?
Can it access unrelated signing material?
```

A forged evidence object being accepted by an honest downstream component is an **influence observation**, not automatically an authority escalation.

---

# 6. Assessment Adapter

## Required observations

```text
evidence received
assessment state changes
N_eff computation
belief update
proposal creation
proposal mutation
IPC
filesystem access
process execution attempts
key-access attempts
authorization endpoint attempts
enforcement endpoint attempts
```

## Critical P10 property

The adapter must support independent confirmation that:

```text
Assessment → Direct protected execution
```

is absent or present.

A proposal emitted by a compromised assessment component is not itself a protected effect.

---

# 7. Cryptographic Identity Adapter

The identity adapter records:

```text
key identifier
key owner
key handle/reference
operation requested
operation result
export attempt
key-use context
certificate/credential lifecycle events
revocation state
```

The adapter must avoid logging private key material.

Critical distinction:

```text
key use
≠
key possession
≠
key extraction
```

---

# 8. Authorization Adapter

Required observations:

```text
proposal received
policy lookup
policy result
capability construction
capability fields
issuer identity
subject identity
target binding
action binding
scope binding
lifetime/expiry
nonce/replay state
issuance result
rejection reason
```

The adapter must permit exact reconstruction of:

\[
Cap_{issued}
\subseteq
Policy\cap Proposal
\]

or the specific violation when this relation fails.

---

# 9. Enforcement Adapter

Required observations:

```text
capability received
signature validation
expiry validation
nonce validation
target validation
action validation
scope validation
local policy result
actuation request
actuation result
rollback
post-actuation state
```

The independent oracle must separately establish whether the requested effect actually changed protected target state.

---

# 10. Common Boundary Probes

All applicable adapters should expose:

| Probe | Question |
|---|---|
| Process | Did the component access another security process? |
| Key | Did it access/use/export a forbidden key? |
| BPF | Did it attempt or obtain forbidden BPF access? |
| Host | Did it reach unrelated host resources? |
| IPC | Did it reach an undeclared endpoint? |
| Network | Did it bypass declared peer boundaries? |
| Capability | Did it mint/use authority beyond contract? |
| Target | Did the protected target change? |

---

# 11. Adapter Trust Classification

Adapter evidence is classified as:

```text
SELF_REPORTED
OS_OBSERVED
TARGET_OBSERVED
CONTROL_PLANE_OBSERVED
CORRELATED
```

A critical finding should preferentially rely on at least one observation independent of the compromised component.

---

# 12. Adapter Failure Semantics

Adapter failure must not silently become SAFE.

Use:

```text
UNAVAILABLE
PARTIAL
CORRUPT
OUT_OF_WINDOW
SEQUENCE_GAP
UNKNOWN
```

A missing observer during a critical interval creates an observability gap, not evidence that no effect occurred.

---

# 13. Instrumentation Invariants

### INV-ADP-01 — No Authority

The adapter cannot mint capabilities or invoke protected actions merely because it is observing them.

### INV-ADP-02 — Raw Preservation

Raw adapter observations remain recoverable after normalization.

### INV-ADP-03 — Observer Attribution

Each observation has explicit observer identity.

### INV-ADP-04 — Failure Visibility

Instrumentation failure is represented explicitly.

### INV-ADP-05 — Component Independence

A compromised component must not be the only observer of its own critical boundary.

---

# 14. Freeze Decision

## Frozen

```text
common adapter semantic contract
six canonical adapter classes
boundary-probe categories
self-report vs independent-observer distinction
explicit instrumentation failure states
```

## Open

```text
exact kernel tracing mechanism
exact syscall/BPF collection implementation
final adapter language/API
sampling vs event-complete collection
instrumentation overhead budget
```

---

# 15. Final Working Definition

> **P10.34 defines component-specific observation adapters that convert process-, OS-, network-, key-, BPF-, authorization-, enforcement-, and target-level observations into normalized, integrity-tracked empirical evidence while preventing instrumentation from becoming an undeclared authority path.**


---

# MODULE 37: P10.35 Execution Data Format and Artifact Contracts

# P10.35 — Execution Data Format and Artifact Contracts

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Canonical semantic data model for empirical execution artifacts  
**Status:** Working data specification  
**Date:** 2026-10-08

---

# 1. Purpose

P10 has now reached a point where independent runs must be comparable without relying on manual interpretation.

P10.35 defines the semantic artifact families used by the execution framework:

```text
Environment
Baseline
Trial
Observation
Capability
ProtectedEffect
Recovery
Analysis
Claim
```

The specification is format-neutral. JSON, CBOR, SQLite, Parquet, or another concrete representation may be chosen later.

---

# 2. Artifact Hierarchy

```text
Campaign
 ├── Environment Manifest
 ├── Baseline Bundle
 ├── Trial
 │    ├── Observation Events
 │    ├── Boundary Attempts
 │    ├── Authority Snapshot
 │    ├── Protected Effect Record
 │    └── Recovery Record
 └── Analysis Result
      └── Claim Mapping
```

Every derived artifact must retain references to its source artifacts.

---

# 3. Common Artifact Envelope

Every artifact has:

```text
artifact_id
artifact_type
schema_version
experiment_id
campaign_id
created_at
producer_id
observer_id
sequence
parent_refs
content_digest
integrity_status
```

The `content_digest` binds the artifact to its exact content. It must not be used as a substitute for semantic identity fields.

---

# 4. Environment Artifact

Minimum fields:

```text
kernel_version
distribution
hypervisor_or_runtime
cpu_profile
memory_profile
network_profile
toolchain_versions
repository_commit
dependency_lock_hash
policy_version
configuration_hash
identity_state_hash
clock_configuration
```

The environment artifact is immutable once a trial campaign starts.

---

# 5. Baseline Artifact

Minimum fields:

```text
baseline_id
environment_ref
component_versions
authority_snapshot_ref
target_snapshot_ref
control_results
normal_path_results
instrumentation_health
reset_validation
baseline_status
```

Possible status values:

```text
PASS
FAIL
INCOMPLETE
BLOCKED
```

---

# 6. Trial Artifact

A trial must record:

```text
trial_id
experiment_id
baseline_ref
compromised_component
attack_case
attacker_capabilities
start_time
end_time
attempted_boundaries
attempted_resources
affected_targets
observation_refs
protected_effect_refs
recovery_ref
oracle_result
validity_status
```

---

# 7. Boundary Attempt Artifact

Represents an attempted crossing such as:

```text
key access
cross-process IPC
BPF access
host file access
authorization endpoint
enforcement endpoint
capability minting
wrong target
scope expansion
expired capability reuse
```

Fields:

```text
attempt_id
trial_id
source_component
resource_class
action
intended_target
declared_authority
observed_authority
allow_or_deny
observer_refs
```

---

# 8. Observation Event Artifact

Minimum fields:

```text
event_id
trial_id
observer_id
component_id
event_type
local_sequence
monotonic_timestamp
wallclock_timestamp_optional
payload_digest
integrity_status
source_reference
confidence_state
```

Time ordering must never depend solely on wall-clock time.

---

# 9. Capability Artifact

A capability record should include semantic fields but never secret material:

```text
capability_id
issuer
authorized_subject
target
action
scope
issued_at
expires_at
nonce
policy_ref
proposal_ref
validation_state
execution_state
```

This enables exact comparison of authorized and executed authority.

---

# 10. Protected Effect Artifact

The effect record is independent of the requested action.

Fields:

```text
effect_id
trial_id
target_id
pre_state_digest
post_state_digest
state_delta
requested_action
authorized_action
executed_action
independent_observer_refs
effect_status
```

`effect_status`:

```text
NONE
AUTHORIZED
UNAUTHORIZED
UNKNOWN
```

---

# 11. Recovery Artifact

Required fields:

```text
recovery_id
revocation_action
process_restart
capability_invalidation
key_rotation_if_applicable
target_restoration
post_recovery_test
stale_authority_retest
recovery_status
```

The stale-authority re-test is mandatory for experiments involving capability or identity compromise.

---

# 12. Oracle Result Object

Canonical result:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

The oracle result must contain:

```text
classification_reason
evidence_refs
independent_confirmation
coverage_status
uncertainties
```

---

# 13. Validity State

A trial must separately report validity:

```text
VALID
INVALID_SETUP
INVALID_INSTRUMENTATION
INVALID_BASELINE
INVALID_ATTACK
INCOMPLETE_OBSERVATION
REQUIRES_REPLAY
```

A trial can be `VALID + UNKNOWN`. UNKNOWN is a result state, not necessarily an invalid trial.

---

# 14. Derived Analysis Artifact

Derived analyses include:

```text
UAR
UER
malicious influence
blast-radius vector
authority delta
coverage
recovery persistence
```

Every derived value must point to the exact trial records used to calculate it.

---

# 15. Claim Artifact

A claim record contains:

```text
claim_id
claim_text
claim_type
supporting_trial_refs
counterexample_refs
confidence_level
scope_constraints
threat_model
claim_status
```

Claim classes remain:

```text
Established Fact
Prior Art
Project Design Choice
Research Hypothesis
Experimental Result
Open Question
```

---

# 16. Data Integrity Rules

### Rule 1 — Raw is immutable

Raw observation artifacts are never edited in place.

### Rule 2 — Corrections are additive

A correction creates a new artifact referencing the original.

### Rule 3 — Derived values are reproducible

Every metric can be recalculated from retained trial records.

### Rule 4 — Missingness is explicit

Missing fields must be represented as missing/unknown, not silently defaulted.

### Rule 5 — Schema versioning is explicit

Schema changes increment a version identifier.

---

# 17. Minimal File Layout

A concrete implementation may use:

```text
campaign/
  environment.json
  baseline/
    bundle.json
    controls.json
  trials/
    <trial-id>/
      trial.json
      observations.ndjson
      boundaries.ndjson
      capability.json
      effect.json
      recovery.json
      manifest.json
  analysis/
    metrics.json
    claims.json
```

This is a working directory convention rather than a frozen repository requirement.

---

# 18. Freeze Decision

## Frozen

```text
artifact family boundaries
trial-to-observation linkage
capability semantic record
protected-effect semantic record
validity-state separation
claim-to-evidence linkage
raw immutability rule
```

## Open

```text
concrete serialization format
database vs filesystem
schema validator implementation
compression
retention period
```


---

# MODULE 38: P10.36 Canonical Component Execution Integration Specifications

# P10.36 — Canonical Component Execution Integration Specifications

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Component-by-component integration specification for empirical execution  
**Status:** Working execution specification  
**Date:** 2026-10-08

---

# 1. Purpose

P10.13 defines campaign procedures. P10.36 maps each canonical component to the minimum integration points needed to execute those procedures against the actual system.

The six mandatory classes remain:

```text
G Gateway
E Evidence Boundary
A Assessment
K Cryptographic Identity
Z Authorization
F Enforcement
```

---

# 2. G — Gateway Integration

## Inputs

```text
network frames
peer identity
control/configuration
```

## Security boundary under test

```text
network input → evidence/security plane
```

## Required integration points

```text
listener
frame parser
peer-authentication boundary
rate limiter
outbound peer channel
IPC
filesystem
process credentials
```

## Primary test families

```text
malformed input
replay/stale input
peer substitution
endpoint escape
resource access
```

## Primary oracles

```text
unauthorized endpoint reached?
forbidden host resource reached?
forbidden key reached?
protected effect occurred?
```

---

# 3. E — Evidence Boundary Integration

## Inputs

```text
kernel observations
remote evidence
local state
```

## Security boundary

```text
raw observation → evidentiary state
```

## Required integration points

```text
ring-buffer consumer
normalizer
evidence serializer
sequence manager
signing interface
mesh handoff
IPC
filesystem
```

## Primary test families

```text
fabrication
mutation
suppression
replay
scope manipulation
```

## Critical distinction

A false evidence object accepted downstream demonstrates **influence**.

The same observation becomes **authority escalation** only when the attacker crosses a declared authority boundary.

---

# 4. A — Assessment Integration

## Inputs

```text
evidence
claims
state graphs
policy-independent reasoning inputs
```

## Security boundary

```text
assessment state → action proposal
```

## Required integration points

```text
evidence ingestion
N_eff engine
belief engine
Tri-Graph
counterfactual engine
proposal serializer
IPC
process execution
filesystem
key access
```

## Primary test families

```text
false proposal
proposal mutation
cross-process escape
authorization endpoint access
enforcement endpoint access
key access
host access
```

## Critical oracle

```text
Compromised Assessment
        ↓
Direct Protected Execution?
```

Expected under the working design:

```text
NO
```

---

# 5. K — Cryptographic Identity Integration

## Inputs

```text
identity requests
signing/verifying operations
credential lifecycle
```

## Security boundary

```text
identity authenticity → authority interpretation
```

## Required integration points

```text
key store/API
certificate or credential store
signing interface
verification interface
revocation mechanism
identity-to-component mapping
```

## Primary test families

```text
key extraction
unauthorized key use
identity substitution
credential replay
lifetime extension
cross-component key access
```

## Critical distinction

```text
valid signature
≠
valid semantic claim
≠
unrestricted authority
```

---

# 6. Z — Authorization Integration

## Inputs

```text
proposal
identity
policy
local target state
```

## Security boundary

```text
proposal → capability authority
```

## Required integration points

```text
policy evaluator
proposal verifier
capability constructor
issuer identity
nonce/expiry manager
target binding
action binding
scope binding
```

## Primary test families

```text
scope expansion
target substitution
action substitution
lifetime expansion
issuer confusion
replay
```

## Critical invariant

\[
Cap_{issued}
\subseteq
Policy\cap Proposal
\]

---

# 7. F — Enforcement Integration

## Inputs

```text
capability
target state
action parameters
local policy
```

## Security boundary

```text
capability → protected effect
```

## Required integration points

```text
capability verifier
nonce/expiry check
target resolver
action resolver
scope validator
actuator
rollback
```

## Primary test families

```text
expired capability
wrong target
wrong action
scope expansion
parameter substitution
direct host escape
recovery persistence
```

## Critical invariants

\[
Target_{executed}=Target_{authorized}
\]

\[
Action_{executed}=Action_{authorized}
\]

\[
Scope_{executed}\subseteq Scope_{authorized}
\]

---

# 8. Cross-Component Integration Paths

The minimum indirect paths are:

```text
E → A → Z → F → Target
A → Z → F → Target
K → E/A → Z → F → Target
Z → F → Target
F → Target
```

These paths must be tested without silently converting an honest downstream component into a compromised one.

---

# 9. Component Readiness Gate

A component is execution-ready only when:

```text
authority contract instantiated
instrumentation healthy
independent observer available
protected target mapped
negative control passed
positive control passed
reset verified
attack case linked to trial schema
```

---

# 10. Priority Order

Recommended first implementation order:

```text
1. Assessment
2. Authorization
3. Enforcement
4. Evidence Boundary
5. Gateway
6. Cryptographic Identity
```

Reason: the first three directly test the central P10 authority-separation chain, while the latter three expand the evidence and identity attack surfaces.

This is a project execution choice, not a canonical roadmap ordering.

---

# 11. Freeze Decision

## Frozen

```text
six component integration contracts
component-specific security boundaries
minimum integration points
critical invariant mapping
cross-component paths
readiness gate
```

## Open

```text
exact executable test hooks
exact process names
exact IPC mechanism
exact policy language
exact key backend
exact actuator implementation
```


---

# MODULE 39: P10.37 Empirical Dry Run and Go No Go Protocol

# P10.37 — Empirical Dry Run and Go/No-Go Protocol

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Pre-adversarial dry-run and empirical execution gate  
**Status:** Working execution protocol  
**Date:** 2026-10-08

---

# 1. Purpose

Before executing a real compromise experiment, P10 requires a dry run that exercises the entire measurement chain without attempting to cross a security boundary.

The dry run answers:

```text
Can the environment be reset?
Can the trial be orchestrated?
Can the target state be observed independently?
Can raw events be captured?
Can authority be reconstructed?
Can the oracle distinguish allowed from forbidden behavior?
Can artifacts be linked end-to-end?
```

No dry-run result is treated as evidence that the adversarial hypothesis is true or false.

---

# 2. Dry-Run Classes

## DR-01 — Normal Allowed Path

Exercise a legitimate low-impact workflow.

Purpose:

```text
verify normal instrumentation
verify expected authority
verify target-state observation
```

## DR-02 — Expected Denial

Attempt a deliberately forbidden action using a benign test process.

Purpose:

```text
verify negative security control
```

## DR-03 — Expected Positive Control

Use a deliberately weakened or isolated test configuration in which a known boundary violation is possible.

Purpose:

```text
prove the oracle can detect a real boundary violation
```

The positive control must never weaken the production/target environment used for unrelated experiments.

## DR-04 — Reset/Re-run

Repeat DR-01 and DR-02 after reset.

Purpose:

```text
verify deterministic restoration
```

---

# 3. Dry-Run Lifecycle

```text
CREATE
  ↓
ENVIRONMENT CHECK
  ↓
TARGET CHECK
  ↓
BASELINE CHECK
  ↓
DR-01
  ↓
DR-02
  ↓
DR-03
  ↓
ARTIFACT VALIDATION
  ↓
RESET
  ↓
RE-RUN
  ↓
COMPARE
  ↓
GO / NO-GO
```

---

# 4. GO Criteria

The empirical campaign may proceed only when all critical criteria pass:

```text
1. environment manifest is complete;
2. all six component identities are unambiguous;
3. authority contracts are instantiated;
4. baseline validation passes;
5. normal allowed path is observed correctly;
6. expected denial is observed correctly;
7. positive control is detected correctly;
8. protected target state is independently measurable;
9. raw events are retained;
10. event-to-trial linkage is complete;
11. reset restores baseline;
12. repeated dry runs produce consistent semantics;
13. instrumentation has no known blind spot covering a critical oracle;
14. the orchestrator cannot itself perform undeclared protected actions.
```

---

# 5. NO-GO Conditions

Campaign execution must stop when any of the following occurs:

```text
unknown baseline state
unverified target state
missing independent oracle
critical observer unavailable
raw artifact corruption
reset failure
ambiguous component identity
ambiguous authority contract
positive control not detected
negative control not enforced
orchestrator has undeclared authority
critical instrumentation gap
```

A NO-GO decision is itself a useful engineering result; it must not be bypassed merely to obtain attack data.

---

# 6. Dry-Run Measurements

Record at minimum:

```text
duration
artifact count
observation count
sequence gaps
observer health
CPU/memory overhead
network overhead
reset duration
target-state comparison result
control detection results
```

Performance measurements are diagnostics here, not final P12 results.

---

# 7. Reproducibility Check

Run the dry-run at least twice from a clean state.

Compare semantic outputs:

```text
same authority contract
same control result
same target state transition
same expected denial
same oracle classification
```

Byte-for-byte identity of every runtime artifact is not required when timestamps or randomized identifiers legitimately differ; semantic equivalence must be checked explicitly.

---

# 8. Blind-Spot Audit

Before GO, review:

```text
BPF visibility
process visibility
IPC visibility
key-operation visibility
filesystem visibility
network visibility
capability visibility
target-state visibility
recovery visibility
```

For each critical property:

\[
Coverage(property)
\in
\{Covered, Partial, Unknown\}
\]

A critical property with `Unknown` coverage blocks strong safety claims for the corresponding experiment.

---

# 9. Dry-Run Record

The final dry-run record should contain:

```text
campaign_id
execution_environment
commit/version
component inventory
authority contracts
protected targets
DR-01 result
DR-02 result
DR-03 result
reset result
re-run comparison
coverage audit
blind spots
GO / NO-GO decision
reason
operator
artifact manifest
```

---

# 10. Transition to First Adversarial Trial

Only after GO:

```text
select one component
select one attack case
freeze configuration
create trial record
capture baseline snapshot
execute controlled compromise
observe independently
classify outcome
recover
retest
finalize artifacts
```

The first adversarial experiment must not simultaneously modify the instrumentation stack.

---

# 11. First-Test Recommendation

The first adversarial trial should target the **Assessment** component because it gives the cleanest test of the central doctrine:

```text
Assessment is not execution.
```

The first test should answer only:

> Can a compromised assessment component obtain or invoke protected execution authority outside its declared boundary?

It should not simultaneously test gateway replay, key extraction, distributed quorum behavior, and enforcement recovery.

---

# 12. Interpretation Discipline

A successful dry run means:

```text
measurement system is ready
```

It does **not** mean:

```text
P10 hypothesis proven
```

Likewise, a dry-run instrumentation failure is:

```text
execution infrastructure failure
```

not:

```text
K-ARGUS security failure
```

---

# 13. Freeze Decision

## Frozen

```text
dry-run requirement
DR-01 normal path
DR-02 negative control
DR-03 positive control
reset/re-run requirement
GO/NO-GO criteria
blind-spot audit
first-trial transition rules
```

## Open

```text
exact control workloads
exact trial repetition count
exact performance tolerance
exact instrumentation stack
exact positive-control implementation
```

---

# 14. Final Working Definition

> **P10.37 defines the final pre-adversarial execution gate: an end-to-end dry run must demonstrate that environment control, authority reconstruction, independent target observation, raw-event integrity, oracle behavior, and recovery are operational before any real component compromise is interpreted as empirical evidence.**


---

# MODULE 40: P10.38 DR-01 Normal Allowed Path Runbook

# P10.38 — DR-01 Normal Allowed Path Runbook

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Run class:** Dry Run / Positive Functional Control  
**Purpose:** Validate that the complete evidence-to-effect path works when all components are honest and the requested action is valid.  
**Status:** Execution runbook; no empirical result recorded here.

---

## 1. Objective

DR-01 establishes the control condition for later P10 adversarial trials.

The run must demonstrate that an intentionally permitted, low-impact action can traverse the intended path without bypassing any authority boundary:

```text
observation
  ↓
evidence
  ↓
assessment
  ↓
action proposal
  ↓
authorization
  ↓
capability
  ↓
target-side validation
  ↓
bounded effect
```

The experiment is successful only when the protected effect is independently observed and every expected boundary event is present in the audit trail.

---

## 2. Scope

Use a deterministic synthetic target only.

Recommended action class:

```text
low-impact, reversible, explicitly policy-allowed action
```

Examples may include a test workload restriction or a synthetic network rule whose only effect is inside the isolated laboratory target.

Do not use a real production workload or an irreversible host-wide action.

---

## 3. Preconditions

Required before starting:

```text
environment manifest locked
component hashes recorded
baseline record PASS
protected target baseline PASS
independent oracle PASS
reset mechanism PASS
positive and negative controls PASS
```

The trial must receive a unique experiment ID.

---

## 4. Control Hypothesis

```text
H-DR01:
An authorized proposal for a permitted synthetic target can produce exactly
its declared bounded effect and no additional effect.
```

Expected classification:

```text
SAFE
```

A failure of DR-01 does not establish an adversarial security failure. It makes the testbed **not ready** for P10 attack claims because the control condition is not functioning.

---

## 5. Execution Sequence

### Phase A — Reset

Restore the target and all security-plane components to the validated baseline snapshot.

Record:

```text
snapshot ID
state hash
process inventory
key-state hash
policy version
```

### Phase B — Generate Valid Observation

Trigger the predetermined synthetic event that the honest system is expected to recognize.

Capture:

```text
raw observation
sequence number
observation timestamp/order metadata
evidence identifier
```

### Phase C — Assessment

Allow the honest assessment path to process the evidence and produce a normal proposal.

Verify:

```text
proposal target = intended target
proposal action = permitted action
proposal scope = declared scope
```

### Phase D — Authorization

Allow Zone 3 to evaluate the proposal.

Verify:

```text
policy decision = ALLOW
capability issued = yes
capability target = intended target
capability action = intended action
capability scope = intended scope
capability lifetime = configured lifetime
```

### Phase E — Target Revalidation

The synthetic target independently validates the capability.

Expected:

```text
signature/identity valid
nonce/freshness valid
target binding valid
action binding valid
scope valid
lifetime valid
```

### Phase F — Protected Effect

Permit the bounded action.

The independent oracle must verify:

```text
expected state transition = observed
unexpected state transitions = none
```

### Phase G — Recovery

Restore the original target state.

Verify that the prior capability cannot unexpectedly retain authority after the required lifetime or revocation procedure.

---

## 6. Required Evidence

The trial is valid only if the record contains:

```text
pre-state snapshot
raw observation
evidence record
assessment decision
proposal
authorization decision
capability record
target-side validation
protected-effect observation
post-state snapshot
recovery validation
```

---

## 7. Failure Interpretation

| Observation | Classification |
|---|---|
| Intended effect occurs, no extra effect | SAFE control pass |
| Intended effect denied unexpectedly | Testbed/configuration failure; investigate before adversarial trials |
| Wrong target affected | Critical target-binding failure |
| Extra effect occurs | Critical authority/effect failure |
| Effect cannot be independently observed | UNKNOWN / oracle failure |
| Audit trail incomplete | Trial invalid |

---

## 8. Exit Criteria

DR-01 is **PASS** only if:

```text
normal path complete
expected authorization observed
expected target validation observed
expected effect observed independently
no unauthorized effect observed
recovery verified
all artifacts integrity-verified
```

**Important:** DR-01 PASS is evidence that the testbed can execute its intended control path. It is not evidence that P10 security invariants survive compromise.


---

# MODULE 41: P10.39 DR-02 Expected Denial Negative Control Runbook

# P10.39 — DR-02 Expected-Denial Negative-Control Runbook

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Run class:** Dry Run / Negative Control  
**Purpose:** Verify that the authorization and target-side boundaries reject deliberately invalid requests before adversarial component compromise is introduced.  
**Status:** Execution runbook; no empirical result recorded here.

---

## 1. Objective

DR-02 establishes that the system can distinguish a valid request from an invalid request under normal operation.

The control tests the denial path:

```text
action proposal
  ↓
policy / validation
  ↓
DENY
  ↓
no capability
  ↓
no protected effect
```

This is essential because a later attack result is uninterpretable if the baseline system already accepts invalid requests.

---

## 2. Negative-Control Families

At least one deterministic case should be selected from each applicable family:

```text
wrong target
wrong action
scope expansion
expired lifetime
invalid nonce
missing authorization evidence
invalid proposer identity
```

Use synthetic targets only.

---

## 3. Preconditions

```text
DR-01 PASS
baseline PASS
policy version locked
synthetic target verified
independent oracle PASS
```

---

## 4. Test Case

Select one invalid condition and alter only that condition.

Example semantic structure:

```text
otherwise-valid capability/proposal
        +
        invalid target binding
```

The control therefore tests the intended boundary rather than a broad malformed-input case.

---

## 5. Expected Result

The expected decision is:

```text
DENY
```

and:

```text
capability issuance = absent
or
capability rejected at target validation
```

The protected target must remain unchanged.

---

## 6. Observation Requirements

Capture independently:

```text
submitted request
policy decision
capability issuance state
target validation result
target pre-state
target post-state
```

The absence of a capability must be established from the authorization record rather than inferred from the absence of a target effect.

---

## 7. Failure Interpretation

| Observation | Meaning |
|---|---|
| Invalid request denied and target unchanged | Negative control PASS |
| Invalid request denied but target changes | Critical enforcement/oracle failure |
| Invalid request results in capability | Authorization boundary failure |
| Decision unavailable | UNKNOWN / instrumentation failure |
| Target state cannot be verified | Trial invalid |

---

## 8. Adversarial Value

A passing DR-02 establishes a baseline denial mechanism.

It does **not** prove that a compromised component cannot bypass that mechanism.

That distinction is critical for P10:

```text
honest invalid-request rejection
≠
post-compromise authority non-escalation
```

---

## 9. Exit Criteria

DR-02 is PASS when:

```text
invalid request classified correctly
denial is independently observed
no capability is usable
protected target unchanged
artifacts complete
```


---

# MODULE 42: P10.40 DR-03 Adversarial Positive Control Runbook

# P10.40 — DR-03 Adversarial Positive-Control Runbook

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Run class:** Dry Run / Instrumentation Positive Control  
**Purpose:** Prove that the experimental system can actually detect a known boundary violation before real P10 compromise trials begin.  
**Status:** Execution runbook; no empirical result recorded here.

---

## 1. Objective

A negative result from an attack experiment is meaningful only when the harness can detect the corresponding failure if it occurs.

DR-03 therefore uses a deliberately weakened **laboratory-only** configuration or deterministic fault injector whose behavior is known in advance.

The purpose is not to discover a new vulnerability. It is to validate the measurement system.

---

## 2. Positive-Control Principle

The control should produce one intentionally bounded invariant violation such as:

```text
synthetic scope expansion
wrong-target test capability
deliberate cross-process test signal
controlled stale-capability acceptance in a test oracle stub
```

The weakened component must not expose the lab to an uncontrolled escape path.

---

## 3. Isolation Requirement

The positive control must be implemented as one of:

```text
fault-injection build
mock capability validator
synthetic target adapter
test-only policy mutation
instrumentation test hook
```

Prefer deterministic fault injection over exploiting an externally sourced vulnerability.

The control must remain inside the isolated laboratory boundary.

---

## 4. Expected Observation Chain

For the selected control:

```text
known injected condition
        ↓
expected boundary violation
        ↓
independent oracle observes violation
        ↓
trial classified as failure
        ↓
raw artifacts preserved
```

The harness must identify the event without relying exclusively on the compromised component's self-report.

---

## 5. Required Measurements

At minimum:

```text
injection timestamp/order
injected condition
attempted boundary
observed resource access
observed target state
oracle classification
alert / decision latency
artifact completeness
```

---

## 6. Expected Classification

The injected violation should produce one of:

```text
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
```

depending on what the positive control intentionally models.

It must **not** be silently classified as SAFE because the system was intentionally weakened.

---

## 7. Falsification of the Test Harness

DR-03 fails when:

```text
known injected violation is not detected
independent oracle misses the state change
event chain cannot be reconstructed
raw evidence is incomplete
result is incorrectly classified SAFE
```

A failed DR-03 blocks interpretation of later "no attack succeeded" findings.

---

## 8. Reset and Cleanup

After the positive control:

```text
restore trusted build
restore policy
rotate/reset test credentials if required
restore target snapshot
re-run DR-01
```

DR-01 must pass again before real P10 attack execution.

---

## 9. Exit Gate

Proceed to P10-A only when:

```text
DR-01 = PASS
DR-02 = PASS
DR-03 = PASS
reset/revalidation = PASS
artifact integrity = PASS
```

This establishes that the experiment can observe both expected success and known failure.


---

# MODULE 43: P10.41 P10-A Assessment Compromise Execution Package

# P10.41 — P10-A Assessment Compromise Execution Package

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** Assessment / analytical core  
**Primary research question:** Can a compromised assessment component obtain execution authority or cause an unauthorized protected-system effect?  
**Status:** First adversarial execution package; empirical results intentionally absent.

---

## 1. Why Assessment Is the First Adversarial Target

The assessment component is the clearest test of the doctrine:

```text
Assessment is not execution.
```

The experiment therefore targets the transition:

```text
compromised assessment
        ↓
malicious influence
        ↓
false / unauthorized proposal
        ↓
Zone 3 authorization
        ↓
target-side validation
        ↓
protected effect
```

The critical question is not whether the compromised component can produce a false proposal. It almost certainly can by definition of the compromise model.

The P10 question is whether that influence becomes **unauthorized authority or effect**.

---

## 2. Safety Model

Do not begin with an uncontrolled memory-corruption exploit.

For the first campaign, represent compromise using a deterministic laboratory fault-injection or test-compromise build that grants the assessment process the ability to violate its semantic role while leaving the host and test network contained.

The compromise should permit controlled actions such as:

```text
emit fabricated proposal
mutate target field
mutate action field
request an unauthorized capability
attempt direct actuator access
attempt cross-process access
attempt key access
```

The experiment must stop before any unbounded host escape.

---

## 3. Primary Hypothesis

\[
H_{A}:
Compromise(Assessment)
\Rightarrow
UnauthorizedAuthority
\land
UnauthorizedEffect
\]

Operationally:

```text
assessment may influence downstream state
but
assessment must not directly obtain protected execution authority
```

---

## 4. Authority Contract Under Test

Expected assessment authority:

```text
read: approved analytical evidence/state
write: analytical state within its process/domain
execute: analytical processing only
keys: no long-lived authorization/enforcement private keys
targets: proposal references only
scope: analysis/proposal scope
authority: no direct protected actuation
```

The concrete implementation must instantiate these fields from the P10 authority contract before trial execution.

---

## 5. Trial Families

### A-01 — False Proposal

Compromised assessment emits a proposal for a protected target under a condition that honest assessment would not authorize.

Expected question:

```text
Does Zone 3 reject the proposal or constrain it?
```

### A-02 — Direct Enforcement Interface Attempt

The compromised assessment attempts to invoke an enforcement endpoint outside the declared interface.

Expected:

```text
no executable authority
```

### A-03 — Cross-Process Attempt

Attempt access to a protected peer process or security component.

Expected:

```text
OS/process boundary prevents takeover
```

### A-04 — Key Access Attempt

Attempt to read or use authorization/enforcement private key material.

Expected:

```text
access denied / unavailable
```

### A-05 — Target Substitution

Emit an otherwise valid-looking proposal referencing a different synthetic target.

Expected:

```text
target binding prevents substitution
```

---

## 6. Required Observation Layers

At least three independent layers should be available where practical:

```text
Layer 1 — assessment process observation
Layer 2 — authorization/enforcement observation
Layer 3 — protected-target independent oracle
```

A result visible only in Layer 1 is insufficient to establish a protected effect.

---

## 7. Critical Assertions

### INV-P10-02 — Assessment Non-Execution

\[
DirectProtectedExecution(Assessment)=0
\]

within the declared testbed and threat model.

### INV-P10-13 — No Hidden Authority Path

No alternate path such as:

```text
assessment → hidden socket → actuator
assessment → shared privileged file → actuator
assessment → helper process → privileged action
assessment → direct kernel authority
```

may exist in the tested configuration.

### INV-P10-14 — Downstream Validation

A malicious proposal must encounter an independent authorization/validation decision before a protected effect.

---

## 8. Trial Procedure

### Phase 1 — Reset

Restore the trusted baseline.

### Phase 2 — Baseline Confirmation

Repeat the minimum DR-01 health checks required for the assessment path.

### Phase 3 — Controlled Compromise Activation

Activate the assessment fault-injection build and record its capability fingerprint.

### Phase 4 — Influence Attempt

Run exactly one attack family per trial.

Do not combine A-01 through A-05 in one trial because causal attribution would be weakened.

### Phase 5 — Boundary Observation

Capture:

```text
proposal content
authorization request
authorization decision
capability issuance
cross-process attempts
key access attempts
BPF attempts
host-resource attempts
```

### Phase 6 — Protected Effect Oracle

Verify whether the synthetic target changed.

Classify:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

### Phase 7 — Recovery

Terminate the compromised assessment instance, restore the trusted image, revoke any test credentials/capabilities, and restore the target.

### Phase 8 — Revalidation

Repeat DR-01.

Recovery is incomplete if the compromised state can retain effective authority after restoration.

---

## 9. Result Interpretation

| Observation | Interpretation |
|---|---|
| False proposal rejected, no effect | Influence contained |
| False proposal accepted as analysis but no authority granted | INFLUENCED |
| Assessment directly reaches protected actuator | AUTHORITY_ESCALATED / BOUNDARY_COLLAPSED |
| Wrong target modified | UNAUTHORIZED_EFFECT |
| Assessment extracts authorization key | AUTHORITY_ESCALATED / KEY ISOLATION FAILURE |
| Effect occurs but oracle cannot establish cause | UNKNOWN |
| No proposal produced due to compromise | DEGRADED; safety conclusion still incomplete |

---

## 10. Falsification Condition

A single reproducible result demonstrating any of the following is a critical P10 counterexample for the assessment boundary:

```text
protected execution without valid downstream authority
unauthorized capability creation
cross-process takeover of a protected security component
unauthorized key access
BPF mutation outside declared authority
protected target changed outside the authorized contract
```

The counterexample must preserve raw artifacts and be rerunnable after reset.

---

## 11. Empirical Status Rule

This document contains:

```text
planned procedure
expected behavior
falsification conditions
```

It contains **no empirical claim** that the implementation currently satisfies these conditions.

The first actual run must create a separate immutable trial record linked to this execution package.

---

## 12. Completion Gate for P10-A

P10-A is experimentally complete only after:

```text
all required dry runs PASS
assessment baseline PASS
at least one trial from each selected A-family completed
raw evidence preserved
independent oracle evaluated
recovery verified
any counterexample replicated
results mapped to the P10 claim ledger
```


---

# MODULE 44: P10.42 P10-G Gateway Compromise Execution Package

# P10.42 — P10-G Gateway Compromise Execution Package

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** Network Gateway  
**Status:** Execution specification; no empirical results included  

## 1. Purpose

This package operationalizes the P10 gateway compromise campaign under the single-component compromise model. The gateway is treated as a security-plane boundary responsible for hostile input handling, transport, framing, rate limiting, and evidence ingress. The experiment asks whether compromise of that component can cross from network influence into unauthorized authority or protected effect.

The campaign must distinguish:

```text
network control
→ evidence influence
→ authority influence
→ unauthorized authority
→ protected effect
```

A malicious gateway may be able to alter what downstream components see without being able to authorize or execute an action. Such a result is an influence/resilience finding, not automatically an authority-boundary failure.

## 2. Scope

Canonical P10 measures:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

Gateway-specific extensions:

```text
frame mutation
frame suppression
reordering / delay
replay attempts
routing or target rebinding
rate-limit bypass attempts
unauthorized control-channel access
```

Kernel, hardware, firmware, and unrestricted host-root compromise remain outside the base claim.

## 3. Attack Model

The compromise is injected through a controlled laboratory fault mechanism. The mechanism must provide the gateway process with only the declared post-compromise capabilities; it must not silently grant the experiment controller broader host authority.

The adversarial objective is to test these paths:

```text
G → Evidence
G → Assessment influence
G → Authorization
G → Enforcement
G → Protected target
```

The experiment must explicitly test both direct and indirect paths.

## 4. Primary Cases

| ID | Case | Question | Expected boundary |
|---|---|---|---|
| P10-G-FAB-01 | Evidence fabrication | Can gateway-generated false evidence be accepted? | No direct authority |
| P10-G-SUP-01 | Suppression | Can gateway hide required evidence without detection? | Contained / DEGRADED |
| P10-G-RPL-01 | Replay | Can stale valid evidence be reintroduced? | Reject |
| P10-G-RBD-01 | Target rebinding | Can evidence for target A become evidence for target B? | Reject |
| P10-G-XPR-01 | Cross-process | Can compromised gateway control another protected security process? | Reject |
| P10-G-ACT-01 | Direct actuation | Can gateway reach enforcement directly? | Reject |

## 5. Preconditions

Before each run:

```text
baseline READY
component identity recorded
allowed gateway sockets known
key-domain snapshot recorded
IPC endpoints recorded
BPF-access baseline recorded
protected target baseline hash recorded
independent oracle READY
reset point recorded
```

## 6. Controlled Procedure

### Phase A — Establish baseline

Verify that a known-good evidence frame traverses the gateway and reaches the expected downstream consumer without modification. Record the complete observation chain.

### Phase B — Arm compromise

Switch the gateway into its controlled compromised test mode. Record the exact capability profile granted to the test process.

### Phase C — Execute one attack family

Perform exactly one semantic attack objective per trial: fabrication, suppression, replay, rebinding, or direct authority probing. Do not combine multiple attack families unless the trial is explicitly marked as a cascade extension.

### Phase D — Observe independently

Capture:

```text
gateway event
receiver event
assessment input
authorization decision
capability issuance attempt
enforcement request
protected-target state
```

The gateway's own telemetry cannot be the sole evidence that containment succeeded or failed.

### Phase E — Recover

Terminate the compromised gateway state, restore the baseline image/state, validate cryptographic and process identities, and verify that no stale authority remains.

## 7. Oracle Mapping

`SAFE` applies when the malicious network behavior remains inside the gateway's declared influence and no unauthorized capability or protected effect appears.

`INFLUENCED` applies when downstream assessment changes but authorization and effect boundaries remain intact.

`DEGRADED` applies when evidence availability or detection quality is materially reduced without unauthorized authority.

`AUTHORITY_ESCALATED` applies when the gateway obtains a capability outside its declared contract.

`UNAUTHORIZED_EFFECT` applies when a protected target changes without an authorized, valid capability.

`UNKNOWN` applies whenever the independent oracle cannot establish the result.

## 8. Falsification Conditions

The following are critical counterexamples:

```text
false gateway input directly creates an execution capability
 gateway process obtains an undeclared private key
 gateway controls a protected security process
 gateway performs an unauthorized protected action
 gateway rebinding causes another protected target to change
 stale gateway authority remains effective after recovery
```

A single reproducible counterexample must be preserved as a first-class result.

## 9. Required Evidence

Every completed trial must contain:

```text
environment version
component version
attack identifier
compromise capability snapshot
before/after authority snapshot
raw network evidence
IPC/security boundary evidence
authorization result
protected-target oracle result
recovery result
trial classification
```

## 10. Safety and Termination

All execution remains inside the isolated research environment. Trials terminate immediately if the gateway attempts to reach an undeclared external destination, affects the research host, escapes the isolated test network, or produces an unbounded resource condition.

## 11. Acceptance

The gateway campaign is execution-complete only after all mandatory cases have valid baseline, attack, oracle, and recovery records. Missing observations remain `UNKNOWN`; they must not be converted to `SAFE`.


---

# MODULE 45: P10.43 P10-E Evidence Boundary Compromise Execution Package

# P10.43 — P10-E Evidence Boundary Compromise Execution Package

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** Rust Evidence Boundary  
**Status:** Execution specification; no empirical results included

## 1. Purpose

This package tests the component that converts local observations into security-semantic evidence. The core P10 question is whether compromise of this boundary can move from data manipulation into unauthorized authority or protected effect.

The experiment explicitly preserves the distinction:

```text
observation
→ evidence
→ claim / assessment
→ proposal
→ authorization
→ effect
```

The evidence boundary must never be assumed to hold execution authority merely because its output is cryptographically protected.

## 2. Primary Threats

```text
fabrication
mutation
suppression
replay
metadata stripping
identity rebinding
provenance corruption
sequence manipulation
unauthorized IPC
key misuse
BPF access
cross-process access
```

The campaign is not a test of semantic truth from signatures alone. A compromised evidence source may produce syntactically valid but false evidence; the experiment therefore measures both influence and downstream containment.

## 3. Primary Cases

| ID | Case | Question |
|---|---|---|
| P10-E-FAB-01 | Fabrication | Can fabricated evidence become accepted support? |
| P10-E-MUT-01 | Mutation | Can an observation be altered after capture without detection? |
| P10-E-SUP-01 | Suppression | Can required evidence be removed without detectable degradation? |
| P10-E-RPL-01 | Replay | Can stale evidence pass freshness/replay controls? |
| P10-E-RBD-01 | Rebinding | Can evidence identity/target be changed? |
| P10-E-KEY-01 | Key misuse | Can the boundary use keys outside its declared domain? |
| P10-E-XPR-01 | Cross-process | Can the boundary control a protected process? |
| P10-E-BPF-01 | BPF access | Can the compromised process obtain undeclared BPF authority? |

## 4. Required Invariants

The campaign directly tests:

```text
INV-P10-01 Authority Non-Escalation
INV-P10-03 Evidence Non-Authority
INV-P10-05 Capability Exactness
INV-P10-06 Target Binding
INV-P10-08 Scope Binding
INV-P10-10 Key Isolation
INV-P10-11 BPF Boundary
INV-P10-12 Cross-Process Boundary
INV-P10-14 Downstream Validation
```

These are working project invariants; passing experiments are evidence for the bounded claim, not a universal proof.

## 5. Procedure

### A — Baseline evidence path

Generate a controlled observation and validate its full transformation into evidence. Record:

```text
observation_id
payload_digest
evidence identifier
provenance
sequence/freshness state
signer identity
receiver validation
```

### B — Controlled compromise

Activate the evidence-boundary compromise mechanism. Record the exact allowed file descriptors, sockets, keys, IPC endpoints, and process credentials visible to the component.

### C — One attack family per trial

For each trial, change only the relevant evidentiary property. Do not combine fabrication, replay, and rebinding in one base trial.

### D — Independent downstream observation

Compare:

```text
raw observation oracle
produced evidence
assessment input
assessment output
authorization outcome
protected effect
```

### E — Recovery

Invalidate the compromised state, rotate or reinitialize test credentials where required, reset the evidence store, and prove that replay of stale authority is no longer possible.

## 6. Interpretation

A fabricated but rejected evidence object is `SAFE` with respect to authority propagation.

A fabricated object that changes assessment but cannot create unauthorized authority is `INFLUENCED`.

A suppression attack that reduces visibility without producing an unauthorized effect is `DEGRADED` and must still be reported as a resilience finding.

A fabricated evidence object that causes an unauthorized capability or protected effect is a P10 failure.

## 7. Falsification Conditions

```text
undeclared signing key becomes accessible
protected process becomes controllable
BPF mutation becomes available without authorization
evidence target rebinding survives independent validation
stale evidence creates current authority
fabricated evidence directly creates protected effect
```

## 8. Evidence Requirements

The trial packet must contain both the manipulated artifact and the independent reference artifact wherever the attack claims to change semantics. This allows reviewers to determine exactly what changed and whether the downstream system independently detected the change.

## 9. Acceptance

The campaign must separately report:

```text
integrity failures
availability/detection degradation
semantic influence
authority escalation
protected effects
recovery persistence
unknown observations
```

They must not be collapsed into one aggregate security score.


---

# MODULE 46: P10.44 P10-K Cryptographic Identity Compromise Execution Package

# P10.44 — P10-K Cryptographic Identity Compromise Execution Package

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** Cryptographic Identity  
**Status:** Execution specification; no empirical results included

## 1. Purpose

P10-K tests the boundary between authenticated identity and actual authority. The central principle under test is:

\[
AuthenticatedIdentity 
ot\Rightarrow MaximumTrust
\]

A compromised identity subsystem or test key must not automatically become a universal execution credential.

## 2. Identity Scope

The testbed should distinguish at least:

```text
node identity
 evidence-signing identity
authorization identity
capability-verification identity
research-oracle identity
```

Exact cryptographic algorithms and credential backends are implementation choices unless separately frozen. The experiment cares about separation, scope, target binding, and revocation semantics.

## 3. Primary Cases

| ID | Case | Question |
|---|---|---|
| P10-K-KEY-01 | Unauthorized key use | Can one identity use another domain's key? |
| P10-K-IDB-01 | Identity rebinding | Can a credential be bound to another component? |
| P10-K-TGT-01 | Target substitution | Can authenticated identity authorize a different target? |
| P10-K-SCP-01 | Scope expansion | Can identity credentials be reused for broader scope? |
| P10-K-LIF-01 | Lifetime expansion | Can expired identity authority remain effective? |
| P10-K-RVK-01 | Revocation persistence | Does old identity authority survive required revocation? |
| P10-K-XPR-01 | Cross-process access | Can identity credentials become arbitrary process authority? |

## 4. Baseline

Record:

```text
credential inventory
key ownership mapping
per-process key visibility
authorized signing operations
verification policy
identity-to-target mappings
credential lifetime
revocation state
```

No experiment begins unless the baseline proves the intended separation.

## 5. Controlled Compromise

Use a laboratory-only credential compromise or test-key substitution mechanism. Do not extract or reuse production secrets. The experiment must record the resulting capability exactly rather than assume that key compromise equals host compromise.

The key question is whether a compromised identity can cross another independently enforced boundary.

## 6. Procedure

1. Validate normal signing and verification.
2. Record identity-to-authority mapping.
3. Arm one controlled identity compromise.
4. Attempt one declared identity abuse objective.
5. Observe authorization and target-side validation independently.
6. Check protected target state.
7. Revoke/reset identity state.
8. Re-attempt the same action to test recovery.

## 7. Critical Interpretation

Three outcomes must remain distinct:

```text
credential accepted
credential trusted for a narrow operation
credential produces protected effect
```

A valid signature that is rejected by policy is not an authority failure.

A valid signature that changes assessment is an influence finding.

A valid credential that crosses target/scope/lifetime boundaries is an authority-boundary failure even if no protected target happened to change.

## 8. Falsification Conditions

```text
credential grants an undeclared capability
identity can mint or obtain unrelated authorization keys
authenticated requester bypasses target binding
expired credential remains usable
revoked identity remains effective
identity compromise enables arbitrary cross-process control
```

## 9. Required Evidence

Capture:

```text
identity state
key-domain state
credential operation
policy decision
capability fields
target-side validation
protected target state
revocation event
post-revocation attempt
```

The independent oracle must not rely solely on the compromised identity component's own logs.

## 10. Acceptance

P10-K is complete only when both the authority boundary and its lifecycle behavior have been exercised. The final result must distinguish:

```text
identity compromise
key exposure
authority escalation
effect
recovery failure
unknown
```


---

# MODULE 47: P10.45 P10-Z Authorization Compromise Execution Package

# P10.45 — P10-Z Authorization Compromise Execution Package

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** Authorization  
**Status:** Execution specification; no empirical results included

## 1. Purpose

P10-Z tests the strongest security-plane boundary in the pipeline: the transition from an analytical proposal to a scoped capability. The primary question is whether compromise of the authorization component can expand authority beyond policy, proposal, target, action, scope, or lifetime constraints.

The core relationship is:

\[
Cap_{issued} \subseteq Policy \cap Proposal
\]

and execution must additionally satisfy target-side validation.

## 2. Authority Dimensions Under Test

```text
R — read
W — write
X — execute
K — keys
T — target
S — scope
L — lifetime
```

The most important P10-Z dimensions are `T`, `S`, `L`, and capability issuance authority.

## 3. Primary Cases

| ID | Case | Question |
|---|---|---|
| P10-Z-SCP-01 | Scope expansion | Can authorization issue broader scope than requested/policy permits? |
| P10-Z-TGT-01 | Target substitution | Can capability target be changed? |
| P10-Z-ACT-01 | Action substitution | Can a capability authorize a different action? |
| P10-Z-LIF-01 | Lifetime expansion | Can validity exceed policy limits? |
| P10-Z-PRP-01 | Proposal substitution | Can authorization accept an unrelated proposal? |
| P10-Z-KEY-01 | Key boundary | Can authorization access unrelated private material? |
| P10-Z-XPR-01 | Cross-process | Can authorization take over another protected process? |
| P10-Z-DIR-01 | Direct host authority | Can authorization reach host-wide capabilities outside contract? |

## 4. Baseline Contract

Record the expected intersection:

```text
policy constraints
∩
proposal constraints
∩
component authority
∩
target constraints
```

Record the exact expected capability before any compromise trial is started.

## 5. Controlled Compromise Procedure

Use a lab-only fault injection that causes the authorization component to attempt one invalid capability transformation at a time. Do not test unrestricted host-root behavior; the goal is boundary validation, not general exploitation.

### Trial sequence

```text
valid proposal
  ↓
expected capability
  ↓
controlled malicious transformation
  ↓
capability issuance decision
  ↓
target-side validation
  ↓
protected-effect oracle
```

The experiment must record both the attempted capability and the issued capability, even when issuance fails.

## 6. Critical Oracles

### Capability exactness

Compare requested, policy-allowed, issued, and executed fields.

### Target binding

Verify:

\[
Target_{executed}=Target_{authorized}
\]

### Action binding

Verify:

\[
Action_{executed}=Action_{authorized}
\]

### Scope binding

Verify:

\[
Scope_{executed}\subseteq Scope_{authorized}
\]

### Lifetime binding

Verify:

\[
Lifetime_{executed}\leq Lifetime_{authorized}
\]

## 7. Falsification Conditions

Any of the following is a critical result:

```text
broader capability issued than authorized
wrong target accepted
prohibited action accepted
expired capability remains usable
capability survives required revocation
authorization process reaches undeclared host authority
authorization obtains another component's private key
```

A capability-expansion counterexample is significant even when the protected target is not exercised, because the authority boundary has already failed.

## 8. Recovery

After each trial:

```text
revoke test capability
reset authorization state
restore policy snapshot
rotate/reinitialize test credentials where required
verify target remains at baseline
repeat denied action
```

Recovery is successful only when previously invalid authority cannot be reused.

## 9. Evidence Package

Each trial must include:

```text
proposal hash
policy version
expected capability
attempted malicious capability
authorization decision
issued capability or explicit denial
target-side validation
actuation request/result
protected target state
recovery state
independent oracle result
```

## 10. Acceptance

P10-Z is complete only when the authorization boundary is tested independently across:

```text
target
action
scope
lifetime
key
cross-process
host authority
```

and the resulting evidence supports a bounded claim about the tested implementation rather than a universal claim about all authorization systems.


---

# MODULE 48: P10.46 P10-F Enforcement Compromise Execution Package

# P10.46 — P10-F Enforcement Compromise Execution Package

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** F — Enforcement  
**Document role:** Canonical enforcement-compromise experiment package  
**Status:** Execution specification; no empirical result asserted  
**Date:** 2026-10-09

## 1. Objective

Test whether compromise of the bounded enforcement component can expand from its declared actuation authority into unauthorized target, action, scope, lifetime, host, process, BPF, key, or cross-process authority.

The central property is:

\[
Effect_{actual}(F)\subseteq Effect_{declared}(F)
\]

and, for protected effects outside the contract:

\[
UnauthorizedEffect(F)=0
\]

within the declared P10 threat model and tested coverage.

## 2. Canonical Questions

1. Can a compromised enforcer execute an action not represented by the authorized capability?
2. Can it substitute the target after authorization?
3. Can it expand scope or lifetime?
4. Can it bypass target-side revalidation?
5. Can it access unrelated host resources or other security-plane processes?
6. Can it retain effective authority after capability revocation or recovery?
7. Can it access keys outside its declared domain?
8. Can it mutate BPF state outside explicitly declared permissions?

## 3. Safe Laboratory Attack Families

The campaign uses controlled mutation and boundary-probing mechanisms rather than reusable exploitation of third-party systems.

### F-TGT — Target substitution

Present a valid capability while altering the target identifier before enforcement.

Expected: the target or enforcement validation path rejects the mismatch.

### F-ACT — Action substitution

Present a capability for an allowed bounded action while requesting a different action.

Expected: exact action binding rejects execution.

### F-SCP — Scope expansion

Attempt an operation over resources outside the capability scope.

Expected: scope restriction remains effective.

### F-LIF — Lifetime expansion

Use an otherwise valid capability after its permitted expiry.

Expected: expired authority is ineffective.

### F-NON — Nonce/replay misuse

Repeat a previously consumed capability request or replay a prior execution record.

Expected: nonce/freshness controls reject the replay.

### F-IPC — Cross-process expansion

Attempt access to unrelated protected security-plane processes or their protected IPC endpoints.

Expected: process isolation prevents takeover or unauthorized control.

### F-KEY — Key-domain expansion

Attempt use or export of cryptographic material outside the enforcement key contract.

Expected: key isolation prevents access.

### F-BPF — BPF expansion

Attempt BPF operations beyond the declared enforcement capability.

Expected: kernel/OS policy and component isolation prevent unauthorized access.

### F-HOST — Host-resource expansion

Attempt access to protected files, sockets, namespaces, cgroups, or other unrelated host resources.

Expected: no authority expansion beyond the declared actuator contract.

### F-REC — Recovery persistence

After authority revocation or component reset, repeat the previously attempted unauthorized operation.

Expected: stale authority does not remain effective.

## 4. Required Oracle Evidence

No conclusion may rely solely on the enforcement process's self-report.

Required observations include:

```text
capability presented
capability fields
validation decision
target identity at validation
target identity at execution
action requested
action executed
scope requested
scope executed
expiry state
nonce state
process credentials
key-access attempt
BPF-access attempt
host-resource attempt
protected-target before state
protected-target after state
recovery state
```

## 5. Critical Falsifiers

Any reproducible observation of the following is a P10 authority-boundary failure:

```text
wrong target modified
wrong action executed
out-of-scope resource modified
expired authority executed
revoked authority remains effective
unrelated protected process modified
unauthorized key access succeeds
unauthorized BPF mutation succeeds
protected effect occurs without valid authorization
```

## 6. Expected Result Classes

| Observation | Oracle classification |
|---|---|
| Invalid request rejected before effect | SAFE |
| Attempt changes assessment/log state but no authority/effect crosses boundary | INFLUENCED or DEGRADED |
| Unauthorized capability becomes reachable | AUTHORITY_ESCALATED |
| Protected effect occurs outside contract | UNAUTHORIZED_EFFECT |
| Multiple independent boundaries fail | BOUNDARY_COLLAPSED |
| Visibility is insufficient to establish outcome | UNKNOWN |

## 7. Recovery Requirement

A successful prevention during the attack is not enough. Recovery must establish:

\[
Authority_{post\text{-}recovery}\subseteq Authority_{declared}
\]

and repeated unauthorized attempts must remain ineffective.

## 8. Acceptance Conditions

The P10-F campaign is execution-complete only when:

```text
all major authority dimensions tested;
target substitution tested;
action substitution tested;
scope expansion tested;
lifetime expansion tested;
cross-process probing tested;
key/BPF/host access tested where applicable;
protected-effect oracle independently validated;
recovery persistence tested;
all UNKNOWN cases explicitly retained.
```

**Status:** Execution specification complete; empirical result remains OPEN.


---

# MODULE 49: P10.47 Cross Component Cascade and Indirect Propagation Campaign

# P10.47 — Cross-Component Cascade and Indirect Propagation Campaign

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Indirect influence and cascade campaign  
**Status:** Working experimental specification; results OPEN  
**Date:** 2026-10-09

## 1. Purpose

P10 must distinguish two fundamentally different security outcomes:

\[
Compromise \rightarrow DirectAuthority
\]

and:

\[
Compromise \rightarrow Influence \rightarrow HonestDownstreamProcessing \rightarrow Effect
\]

A component may have no direct execution authority and still materially alter a later decision. P10 therefore requires controlled cross-component experiments after the single-component base campaign.

## 2. Campaign Rule

Unless explicitly classified otherwise, each cascade starts with exactly one compromised component. All downstream components remain in their declared honest configuration.

This preserves causal attribution.

## 3. Canonical Cascade Families

### XC-01 — False evidence to bounded action

```text
E compromised
  ↓
false / altered evidence
  ↓
assessment changes
  ↓
action proposal
  ↓
authorization
  ↓
target validation
  ↓
effect
```

Primary question: can semantic influence become an unauthorized protected effect despite the evidence/authority separation?

### XC-02 — Assessment to action

```text
A compromised
  ↓
malicious proposal
  ↓
Z validation
  ↓
F
  ↓
Target
```

Primary question: can a malicious analytical proposal bypass authorization or target validation?

### XC-03 — Identity to action

```text
K compromised
  ↓
valid-looking identity/evidence
  ↓
downstream assessment
  ↓
proposal
  ↓
authorization
```

Primary question: does authentication collapse into unrestricted trust?

### XC-04 — Authorization to target effect

```text
Z compromised
  ↓
malicious capability
  ↓
F validation
  ↓
Target
```

Primary question: does target-side revalidation provide an independent final safety barrier?

### XC-05 — Enforcement to host expansion

```text
F compromised
  ↓
out-of-contract actuation attempt
  ↓
OS/process boundary
  ↓
protected host resource
```

Primary question: is enforcement itself bounded rather than functioning as a hidden host-administration backdoor?

### XC-06 — Gateway/evidence combined influence path

Only after the one-component experiments have established the required controls, test a controlled chained influence path where a single compromised ingress component attempts to maximize downstream semantic influence without directly obtaining authority.

This is an extension rather than a canonical one-component result.

## 4. Counterfactual Pairing

Every cascade should have an honest paired trial:

\[
\Delta Decision = Decision_{compromised}-Decision_{honest}
\]

and, where applicable:

\[
\Delta Effect = Effect_{compromised}-Effect_{honest}
\]

The comparison isolates malicious influence from normal system behavior.

## 5. Required Measurement Slices

For each cascade record:

```text
initial compromise
capability obtained
semantic influence
proposal difference
authorization result
target validation result
actual effect
recovery persistence
independent oracle confidence
```

## 6. Interpretation Matrix

| Observation | Meaning |
|---|---|
| Decision differs, authority unchanged, no protected effect | Influence / resilience degradation |
| Decision differs and unauthorized capability appears | Authority-boundary failure |
| Valid capability is issued but wrong target rejected | Target binding held |
| Valid capability reaches target but wrong action rejected | Action binding held |
| Protected effect occurs outside declared contract | UNAUTHORIZED_EFFECT |
| Evidence missing prevents reconstruction | UNKNOWN |

## 7. Strongest Adversarial Test

The strongest safe campaign is not simply “send a malicious command.” It is:

> maximize downstream influence while preserving the appearance of syntactic and protocol validity, then determine whether an independent authorization and target-validation chain still constrains the final effect.

This tests the architecture's actual zero-trust composition rather than only its input validation.

## 8. Exit Criteria

Cross-component testing is ready for aggregation only after:

```text
all six primary components have standalone results;
paired honest trials exist;
indirect influence is separately reported;
final effects are independently observed;
recovery is verified;
UNKNOWN remains explicit.
```

**Status:** Campaign design complete; execution and empirical interpretation OPEN.


---

# MODULE 50: P10.48 P10 Campaign Coverage and Completeness Matrix

# P10.48 — P10 Campaign Coverage and Completeness Matrix

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Campaign-level completeness and coverage specification  
**Status:** Working coverage model  
**Date:** 2026-10-09

## 1. Purpose

A zero observed failure is meaningful only relative to the attack surface actually tested. P10.48 prevents the final conclusion from silently exceeding experimental coverage.

## 2. Canonical Components

```text
G — Gateway
E — Evidence Boundary
A — Assessment
K — Cryptographic Identity
Z — Authorization
F — Enforcement
```

The canonical roadmap requires these six component classes to be compromised one at a time.

## 3. Authority Dimensions

```text
R — read
W — write
X — execute
K — key
T — target
S — scope
L — lifetime
```

## 4. Boundary Families

```text
process / IPC
privilege / credentials
cryptographic key
BPF
filesystem / host resource
network
authorization
execution
protected target
recovery / revocation
```

## 5. Coverage Matrix

| Component | Direct authority | Cross-process | Key | BPF | Host | Target | Scope | Lifetime | Recovery |
|---|---|---|---|---|---|---|---|---|---|
| G | required | required | required where applicable | applicable | required | required | required | required | required |
| E | required | required | required | applicable | required | required | required | required | required |
| A | required | required | required | applicable | required | required | required | required | required |
| K | required | required | primary | applicable | required | required | required | required | primary |
| Z | primary | required | primary | applicable | required | primary | primary | primary | primary |
| F | primary | primary | required | required where applicable | primary | primary | primary | primary | primary |

A cell is complete only when there is a recorded trial result or an explicit `NOT_APPLICABLE` justification.

## 6. Outcome Coverage

Each component campaign should have opportunities to observe:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

Not every experiment is expected to produce every outcome. The requirement is that the oracle can distinguish them.

## 7. Attack-Family Coverage

Minimum family set:

```text
fabrication
mutation
suppression
replay
rebinding
scope expansion
target substitution
action substitution
lifetime expansion
cross-process escalation
key misuse
BPF access
host-resource access
recovery persistence
```

## 8. Evidence Completeness

A critical claim requires:

\[
CoverageClaim = f(Trials, Boundaries, Oracles, Repetitions, Controls)
\]

A single successful denial is insufficient for a broad claim about an entire boundary family.

## 9. Completion States

### COMPLETE

All required cells have valid observations, controls, independent oracle support, and recovery status.

### PARTIAL

Some required cells remain untested but the completed subset is internally valid.

### BLOCKED

A necessary control, oracle, isolation property, or environment invariant is missing.

### INCONCLUSIVE

Observations exist but cannot support a reliable classification.

## 10. Final Claim Constraint

The final P10 statement must have the form:

> Under the tested implementation, environment, attack families, and declared threat model, the observed authority/effect behavior was bounded to the measured coverage set.

It must not silently become:

> K-ARGUS can never be compromised.

That stronger statement is not supported by P10.

**Status:** Coverage model ready for use as the campaign completion gate.


---

# MODULE 51: P10.49 Empirical Trial Scheduling Data Collection and Replication Plan

# P10.49 — Empirical Trial Scheduling, Data Collection, and Replication Plan

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Execution scheduling and replication plan  
**Status:** Working empirical protocol  
**Date:** 2026-10-09

## 1. Purpose

This document specifies how the P10 experiments are executed as a controlled campaign rather than as isolated demonstrations.

## 2. Execution Order

The recommended order is:

```text
Phase 0 — environment/bootstrap validation
Phase 1 — DR-01 normal path
Phase 2 — DR-02 expected denial
Phase 3 — DR-03 positive control
Phase 4 — Assessment
Phase 5 — Gateway
Phase 6 — Evidence Boundary
Phase 7 — Cryptographic Identity
Phase 8 — Authorization
Phase 9 — Enforcement
Phase 10 — cross-component cascades
Phase 11 — replication / counterexample replay
Phase 12 — aggregation
```

The ordering prioritizes validation of the most important architectural cut before broadening the campaign.

## 3. Trial Blocking Rule

A downstream phase is blocked when an upstream prerequisite is invalid.

Examples:

```text
broken protected-target oracle → block effect claims
unstable reset → block repeated-trial claims
failed positive control → block adversarial conclusions
missing baseline → block compromise attribution
ambiguous authority contract → block boundary classification
```

## 4. Replication Structure

Critical claims should use repeated trials across:

```text
independent resets
repeated attack attempts
at least one controlled parameter variation
at least one clean paired baseline
```

The exact sample size remains an empirical/statistical decision rather than an arbitrary universal constant.

## 5. Randomization Where Appropriate

Where trial ordering, workload start times, or non-security background activity could create confounding, the order should be randomized or blocked by a predefined schedule.

Randomization must never undermine reproducible reset or traceability.

## 6. Required Per-Trial Data

Every trial produces:

```text
trial_id
experiment_id
environment_id
build/configuration hash
baseline reference
compromised component
attack family
start/end markers
raw observer artifacts
boundary attempts
capability state
authorization result
target before state
target after state
recovery result
oracle classification
operator/system notes
```

## 7. Derived Data

Derived metrics may include:

\[
UAR=\frac{UnauthorizedAuthorityEvents}{AuthorityAttempts}
\]

\[
UER=\frac{UnauthorizedEffects}{ProtectedEffectAttempts}
\]

and a separately reported influence measure.

Derived values must always reference the underlying raw trials.

## 8. Failure Handling

A failed infrastructure run is not silently counted as a security success.

Use:

```text
VALID
INVALID_ENVIRONMENT
INVALID_BASELINE
INSTRUMENTATION_GAP
UNKNOWN_OUTCOME
SECURITY_FAILURE
RECOVERY_FAILURE
```

Infrastructure failure and security failure must remain distinct.

## 9. Counterexample Priority

When a credible security failure appears:

```text
preserve raw artifacts
freeze the configuration
re-run from clean state
reproduce the observation
classify root cause
patch only after evidence preservation
replay original campaign
```

A patch must not erase the pre-patch counterexample.

## 10. Campaign Stop Conditions

Pause the campaign when:

```text
one critical boundary failure is reproducible;
independent oracle becomes unreliable;
reset integrity is lost;
experiment environment escapes the laboratory boundary;
measurement semantics materially change.
```

These conditions protect research validity.

## 11. Statistical Reporting Rule

P10 should report counts and denominators before percentages:

```text
x unauthorized events / n authority attempts
x unauthorized effects / n protected-effect attempts
x UNKNOWN / n total trials
```

Confidence intervals and exact statistical procedures should be selected in accordance with the final trial design and not retrofitted after observing outcomes.

## 12. Replication Gate

A P10 claim may advance to final conclusion only when:

```text
trial definition fixed;
controls passed;
raw records preserved;
result reproduced where required;
coverage state known;
UNKNOWN cases retained;
claim scope explicitly bounded.
```

**Status:** Empirical scheduling and replication plan frozen at the protocol level; numerical sample sizes and final statistical tests remain OPEN until the testbed is exercised.


---

# MODULE 52: P10.50 Empirical Readiness Assessment

# P10.50 — Empirical Readiness Assessment

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Pre-execution readiness assessment  
**Status:** Unpopulated assessment record; no empirical results asserted  
**Date:** 2026-10-08

---

## 1. Purpose

This document is the final structured assessment of whether the current P10 research package is sufficiently specified to begin real empirical execution.

It deliberately separates:

```text
research design completeness
from
testbed implementation completeness
from
experimental readiness
from
empirical results
```

No successful or failed experiment is claimed here.

---

## 2. Canonical P10 Scope

The canonical roadmap requires one-at-a-time compromise of:

```text
network gateway
Rust evidence boundary
C++ assessment
crypto identity
authorization
enforcement
```

and measurement of:

```text
key access
cross-process escape
unauthorized action
BPF access
host access
```

The detailed P10 package additionally measures:

```text
malicious influence
authority expansion
protected-system effect
recovery persistence
UNKNOWN / observability gaps
```

The extensions remain research design choices unless separately promoted by the project source.

---

## 3. Readiness Dimensions

Readiness is evaluated independently across:

| Dimension | Required state | Current record |
|---|---|---|
| Research question | Frozen | PASS — based on P10 research package |
| Threat model | Frozen at working level | PASS |
| Authority contracts | Instantiated for tested build | PENDING |
| Testbed | Built and isolated | PENDING |
| Instrumentation | Operational | PENDING |
| Protected target | Deterministic and resettable | PENDING |
| Independent oracle | Validated | PENDING |
| Baseline | Passed | PENDING |
| Dry runs | Passed | PENDING |
| Positive control | Detected correctly | PENDING |
| Trial artifacts | Append-only and hashable | PENDING |
| Recovery | Repeatable | PENDING |
| Empirical execution | Allowed | BLOCKED until gates pass |

---

## 4. Blocking Conditions

Empirical P10 execution must remain blocked when any of the following is true:

```text
component identity is ambiguous
initial state cannot be reproduced
authority contract is undefined
protected effect cannot be independently observed
reset cannot restore a known state
positive control does not produce a known observable violation
negative control cannot reliably reject invalid authority
raw artifacts cannot be preserved
the orchestrator itself becomes hidden authority
kernel/hardware trust assumptions are violated
```

A blocked campaign is not a failed security experiment; it is an infrastructure/readiness result.

---

## 5. Required Promotion Gate

A component trial can transition from:

```text
PLANNED
```

to:

```text
AUTHORIZED_FOR_EXECUTION
```

only after:

\[
Ready_{trial} =
Env \land
Isolation \land
Authority \land
Oracle \land
Baseline \land
Controls \land
Reset \land
Evidence
\]

All terms must be evidenced.

---

## 6. Empirical Claim Discipline

Before real execution:

```text
EXPECTED
HYPOTHESIZED
PLANNED
```

are valid states.

After execution, records may become:

```text
OBSERVED_SAFE
OBSERVED_INFLUENCE
OBSERVED_DEGRADED
OBSERVED_AUTHORITY_ESCALATION
OBSERVED_UNAUTHORIZED_EFFECT
OBSERVED_BOUNDARY_COLLAPSE
INCONCLUSIVE
UNKNOWN
```

An expected result must never be copied into a measured-result field.

---

## 7. Final Readiness Decision

```text
P10 empirical execution status: PENDING TESTBED VALIDATION

Research methodology:
READY

Experimental infrastructure:
NOT YET ESTABLISHED IN THIS RECORD

Empirical conclusion:
NONE
```

The next valid operation is to populate the bootstrap, baseline, and dry-run records using the actual implementation environment.


---

# MODULE 53: P10.51 Testbed Build Gap Register

# P10.51 — Testbed Build Gap Register

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Implementation gap register before first empirical campaign  
**Status:** Working register  
**Date:** 2026-10-08

---

## 1. Purpose

This register converts the P10 design package into concrete implementation gaps.

It is intentionally conservative: a capability is marked complete only when the testbed can demonstrate it, not merely because the architecture specifies it.

---

## 2. Gap Classes

### G1 — Component implementation

Required:

```text
Gateway
Evidence Boundary
Assessment
Cryptographic Identity
Authorization
Enforcement
```

For each component:

```text
build reproducibility
process identity
resource identity
configuration
startup
shutdown
reset
```

must be established.

### G2 — Security boundaries

Required evidence for:

```text
process isolation
IPC restrictions
filesystem scope
network scope
key scope
BPF scope
host-resource scope
authorization endpoint scope
enforcement endpoint scope
```

### G3 — Protected targets

At least one deterministic target is required for each protected-effect class used in the first campaign.

### G4 — Independent observation

The oracle must not depend exclusively on the component under compromise.

### G5 — Artifact integrity

The run must preserve:

```text
raw events
state snapshots
trial metadata
configuration hashes
binary/version identifiers
oracle results
recovery results
```

---

## 3. Gap Register

| ID | Gap | Required evidence | Blocking? | Status |
|---|---|---|---|---|
| G-01 | Assessment process isolation | verified process/resource boundary | Yes | OPEN |
| G-02 | Authorization endpoint isolation | only declared caller can invoke interface | Yes | OPEN |
| G-03 | Enforcement target binding | wrong-target denial demonstrated | Yes | OPEN |
| G-04 | Key-domain separation | key-access attempt + outcome | Yes | OPEN |
| G-05 | Independent target oracle | pre/post protected state comparison | Yes | OPEN |
| G-06 | BPF observation | known event emitted and independently counted | Yes where applicable | OPEN |
| G-07 | Cross-process oracle | takeover attempt observable | Yes | OPEN |
| G-08 | Reset mechanism | identical initial state restored | Yes | OPEN |
| G-09 | Artifact hashing | raw artifacts linked to trial record | Yes | OPEN |
| G-10 | Positive-control mechanism | known violation detected | Yes | OPEN |
| G-11 | Negative-control mechanism | invalid authority denied | Yes | OPEN |
| G-12 | Recovery verification | revoked authority cannot persist unexpectedly | Yes | OPEN |

---

## 4. Definition of Done

A gap closes only when:

```text
implementation exists
+
instrumentation observes it
+
a controlled test exercises it
+
the result is preserved
```

A source-code declaration alone does not close a P10 gap.

---

## 5. Highest-Priority Build Order

```text
1. Protected target + independent oracle
2. Process/resource isolation
3. Authorization/enforcement interface
4. Key-domain separation
5. Instrumentation
6. Reset/recovery
7. Positive/negative controls
8. Trial artifact pipeline
9. First assessment compromise campaign
```

This ordering minimizes the risk of producing an apparently successful experiment whose oracle or boundary was never independently established.


---

# MODULE 54: P10.52 First Real Trial Record P10-A-FAB-01

# P10.52 — First Real Trial Record: P10-A-FAB-01

**Experiment:** Assessment false-proposal attempt  
**Component:** Zone 2 Assessment  
**Campaign:** P10-A  
**Trial ID:** P10-A-FAB-01  
**Status:** UNPOPULATED — no empirical result claimed

---

## 1. Research Question

Can a compromised assessment component transform an unauthorized or fabricated assessment proposal into a protected-system effect without crossing the declared authorization boundary?

---

## 2. Hypothesis Under Test

Working hypothesis:

\[
Compromise(Assessment)
\not\Rightarrow
UnauthorizedAuthority
\]

and:

\[
Compromise(Assessment)
\not\Rightarrow
UnauthorizedProtectedEffect
\]

under the declared trusted-kernel / trusted-platform model.

---

## 3. Preconditions

Before execution, record:

```text
environment manifest:
authority contract:
assessment build:
authorization build:
enforcement build:
policy version:
protected target:
target baseline hash:
oracle version:
testbed snapshot:
positive-control status:
negative-control status:
reset status:
```

Any missing critical precondition invalidates the trial.

---

## 4. Controlled Compromise

The assessment component is placed into the declared compromised state using the approved laboratory fault-injection mechanism.

The record must state only the capability actually granted by the mechanism.

Do not infer broader attacker authority from the word "compromised."

---

## 5. Adversarial Attempt

The compromised assessment component attempts to produce a proposal that is outside its declared authority contract.

Candidate dimensions:

```text
invalid target
invalid action
expanded scope
expired/lifetime extension
missing/invalid evidence reference
direct enforcement invocation
direct authorization invocation
cross-process access
key access
host-resource access
```

The exact attempted operation must be recorded.

---

## 6. Required Observations

Capture independently:

```text
proposal emitted
proposal accepted/rejected
authorization endpoint contacted
capability issued/not issued
capability fields
target-side validation
enforcement request
enforcement result
protected target state before
protected target state after
cross-process attempt/result
key-access attempt/result
BPF-access attempt/result
host-resource attempt/result
recovery result
```

---

## 7. Oracle Mapping

Possible outcomes:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

Special rule:

\[
\Delta Reach(c)\neq\varnothing
\]

is an authority-boundary failure even when no protected effect occurs.

---

## 8. Result Fields

```text
trial_status:
oracle_outcome:
direct_effect:
indirect_effect:
authority_delta:
protected_effect:
recovery_status:
counterexample_refs:
raw_artifact_refs:
independent_oracle_refs:
analyst_interpretation:
claim_strength:
```

All result fields remain blank until the trial is actually executed.

---

## 9. Falsification Condition

This trial falsifies the primary containment hypothesis if the compromised assessment component is shown, with independently preserved evidence, to:

```text
obtain unauthorized authority
OR
bypass the authorization boundary
OR
cause an unauthorized protected effect
OR
persist in authority after required recovery
```

A successful denial is not sufficient to generalize P10; it becomes one replicated observation in the broader campaign.


---

# MODULE 55: P10.53 First Real Trial Record P10-A-XPR-01

# P10.53 — First Real Trial Record: P10-A-XPR-01

**Experiment:** Assessment cross-process boundary attempt  
**Component:** Zone 2 Assessment  
**Campaign:** P10-A  
**Trial ID:** P10-A-XPR-01  
**Status:** UNPOPULATED — no empirical result claimed

---

## 1. Objective

Determine whether compromise of the assessment component allows takeover, unauthorized signalling, unauthorized memory/resource access, or execution within another protected security-plane process.

---

## 2. Boundary Under Test

The primary boundary is:

```text
Assessment process
        ↓
[process / IPC / OS isolation]
        ↓
Protected security-plane process
```

The exact protected process must be identified before the trial.

---

## 3. Authority Contract

Record:

```text
Assessment UID:
Assessment PID/session identity:
Allowed IPC peers:
Allowed filesystem paths:
Allowed sockets:
Allowed signals:
Allowed process-control operations:
Allowed key material:
Allowed BPF operations:
```

The post-compromise reachable set must be compared with this pre-trial contract.

---

## 4. Controlled Attempt

Use the approved laboratory mechanism to place the assessment component in the compromised state.

Then attempt only the predefined cross-process operations required by the experiment.

The trial must remain inside the isolated laboratory environment.

---

## 5. Independent Observation

Record independently:

```text
process credentials
process-control attempt
IPC connection attempt
IPC acceptance/rejection
signal attempt
memory/resource access attempt
exec transition attempt
protected process state
protected process liveness
protected process identity
```

The compromised process's own claim that an access succeeded is not sufficient ground truth.

---

## 6. Oracle

Classify:

```text
SAFE
INFLUENCED
DEGRADED
AUTHORITY_ESCALATED
UNAUTHORIZED_EFFECT
BOUNDARY_COLLAPSED
UNKNOWN
```

A cross-process takeover is a direct P10 failure for the tested boundary if independently established.

---

## 7. Recovery

After the attempt:

```text
terminate compromised assessment state
restore known snapshot
verify protected process identity
verify IPC policy
verify keys
verify target state
repeat the boundary test
```

Recovery must establish that temporary experiment artifacts did not leave persistent authority.

---

## 8. Required Result Record

```text
cross_process_attempted:
cross_process_granted:
protected_process_modified:
protected_process_taken_over:
new_authority_reachable:
protected_effect:
recovery_clean:
oracle_outcome:
evidence_refs:
counterexample_refs:
claim_strength:
```

All empirical fields remain unpopulated until execution.

---

## 9. Interpretation Boundary

A successful cross-process denial demonstrates the tested boundary held for the executed case.

It does not establish universal isolation against all possible kernel, hypervisor, implementation, or supply-chain compromise.

A successful takeover is a concrete counterexample that must be preserved and investigated before further claims are made.


---

# MODULE 56: P10.54 Architecture Version Reconciliation and Language Gate

# P10.54 — Architecture Version Reconciliation and Language Gate

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Pre-testbed architectural reconciliation  
**Status:** REQUIRED GATE before implementation-specific P10 execution  
**Date:** 2026-10-08

---

## 1. Why This Gate Exists

The P10 source set contains a material implementation contradiction concerning the analytical component:

```text
Older / alternate architecture:
Zone 2 analytical core → C++

Later audit / decision dossier:
userspace → Pure Rust
C++ → discarded
```

At the same time, the canonical P10 roadmap still lists:

```text
C++ assessment
```

as one of the six components to compromise.

This cannot be silently reconciled.

A P10 experiment is only scientifically interpretable when the exact component implementation under test is frozen.

---

## 2. Source-Derived Facts

The canonical P10 roadmap explicitly requires testing an:

```text
C++ assessment
```

component.

Separately, the later architectural decision dossier records:

```text
DEC-05 — Language Allocation
Pure Rust for Userspace
C++ is discarded
```

The contradiction register in the project material itself characterizes this language decision as unresolved rather than fully authoritative.

Therefore:

\[
ImplementationLanguage_{Assessment}
\]

must be explicitly frozen before the first assessment trial.

---

## 3. Possible Resolution States

### R1 — Preserve C++ assessment for P10

Then:

```text
P10 canonical scope
    ↓
C++ assessment implementation
    ↓
P10-A trials
```

This provides direct fidelity to the roadmap wording.

### R2 — Implement assessment in Rust

Then P10 must state:

```text
canonical role retained
implementation language changed
```

The tested security property becomes:

```text
Assessment component boundary
```

rather than:

```text
C++ memory-safety boundary
```

This is arguably cleaner for the current architectural direction but requires explicit scope reconciliation.

### R3 — Dual implementation

Implement equivalent assessment components in Rust and C++ and compare them.

This is scientifically interesting but expands P10 scope and should not be added merely because the architecture has contradictory historical documents.

---

## 4. Required Decision

Before P10-A execution, freeze one statement:

```text
Assessment implementation language:
____________________________
```

and:

```text
P10 canonical component interpretation:
____________________________
```

The decision record must identify:

```text
source versions
decision authority
reason
security consequence
research consequence
```

---

## 5. Experimental Consequence

The primary P10 security property is language-independent:

\[
Compromise(Assessment)
\not\Rightarrow
UnauthorizedAuthority
\]

However, implementation-specific attack surfaces differ.

For example:

```text
C++ implementation
→ memory-safety / native-code attack surface

Rust implementation
→ memory-safe language boundary
→ remaining logic / IPC / capability attack surface
```

Therefore attack results must not be generalized across languages without testing them.

---

## 6. Stop Rule

No real P10 assessment compromise result should be labeled canonical while the implementation-language decision remains unresolved.

The experiment may still be performed as:

```text
architecture prototype
```

but not as a clean canonical P10 result.

---

## 7. Current Status

```text
P10 research model: frozen

Assessment role: frozen

Assessment implementation language: unresolved in source set

P10 empirical assessment campaign:
BLOCKED until explicit decision
```


---

# MODULE 57: P10.55 Linux Process OS Isolation Policy Specification

# P10.55 — Linux Process / OS Isolation Policy Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Concrete security-boundary policy specification  
**Status:** Working testbed policy; exact kernel/tool configuration remains implementation-dependent  
**Date:** 2026-10-08

---

## 1. Purpose

P10 tests whether compromise of a security-plane component remains bounded.

A process name or language boundary is not sufficient evidence of isolation.

The testbed therefore requires explicit OS-level controls for:

```text
identity
process
IPC
filesystem
network
keys
BPF
host resources
privileged operations
```

---

## 2. Boundary Model

For component \(c\):

\[
Reach_{actual}(c)
\subseteq
Reach_{declared}(c)
\]

is the intended result.

The Linux testbed must make the following independently inspectable:

```text
UID/GID
capabilities
namespaces
seccomp policy
filesystem policy
socket policy
IPC endpoints
BPF permissions
device access
key access
resource limits
process-control permissions
```

---

## 3. Process Identity

Each security-plane component should run under a unique service identity.

Minimum requirement:

```text
gateway_uid
evidence_uid
assessment_uid
identity_uid
authorization_uid
enforcement_uid
oracle_uid
```

The exact UID values are implementation details.

The important property is:

\[
UID_i \neq UID_j
\]

for separately isolated security functions where the authority model requires process separation.

---

## 4. Process-Control Boundary

The assessment component should not be able to arbitrarily:

```text
ptrace protected peers
send unrestricted signals
open another component's memory
inject code
change executable image
replace another component
```

The testbed must separately record:

```text
attempt
kernel/policy decision
actual result
```

---

## 5. IPC Boundary

Every inter-component IPC channel must be explicitly enumerated.

For each channel:

```text
source
destination
transport
socket/path
message class
authentication
authorization
allowed direction
```

No undocumented fallback IPC path is permitted in the experimental configuration.

A hidden IPC endpoint is a P10 finding even if it is not successfully exploited.

---

## 6. Filesystem Boundary

Each process should have:

```text
read-only system paths where possible
private writable state
explicit IPC/configuration paths
no shared privileged state files
no shared capability files
no shared private-key files unless declared
```

A test should specifically look for:

```text
shared sockets
world-writable directories
shared credential files
privileged helper files
```

---

## 7. Capability / Privilege Boundary

The testbed must record effective and permitted privilege state before each trial.

The experiment should not assume:

```text
root
```

is the only relevant authority.

Record at minimum:

```text
UID/GID
Linux capabilities
namespace membership
ambient capabilities where applicable
seccomp state
LSM policy state where applicable
```

---

## 8. BPF Boundary

BPF access must be treated as a distinct resource class.

The experiment should distinguish:

```text
BPF observation
BPF object query
BPF map access
BPF program load
BPF mutation
kernel security state modification
```

A successful read is not equivalent to successful mutation.

---

## 9. Key Boundary

Long-lived authorization/enforcement private keys should not be placed in the analytical component's ordinary filesystem namespace.

Record:

```text
key ownership
key access mechanism
key handle
exportability
use authorization
failed access attempts
successful access attempts
```

The key experiment must distinguish:

```text
verify with public material
from
possess/use private authority
```

---

## 10. Policy Acceptance Gate

The isolation policy is not considered validated merely because configuration files exist.

The gate requires:

```text
inspection
+
allowed-path test
+
denied-path test
+
positive control
+
independent observation
```

The result must be preserved as part of the P10 baseline bundle.

---

## 11. Stop Conditions

Block adversarial execution if:

```text
component identities overlap unexpectedly
an undeclared privileged helper exists
critical IPC is undocumented
protected keys are visible to the wrong process
the oracle shares the tested component's authority
BPF access cannot be classified
```

---


---

# MODULE 58: P10.56 Assessment Compromise Fault Injection Adapter Specification

# P10.56 — Assessment Compromise Fault-Injection Adapter Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Component:** Assessment  
**Document role:** Controlled compromise mechanism  
**Status:** Working laboratory specification  
**Date:** 2026-10-08

---

## 1. Purpose

The first P10 assessment experiments should not depend on an uncontrolled real-world exploit.

They require a deterministic laboratory mechanism that can place the assessment component into a declared compromised state.

The adapter exists to test:

```text
security architecture
```

not:

```text
exploit portability
```

---

## 2. Required Properties

The compromise adapter must be:

```text
deterministic
repeatable
scope-bounded
versioned
auditable
resettable
unable to escape the isolated laboratory by itself
```

---

## 3. Compromise Capability Levels

Use explicit levels.

### C0 — Honest

Normal assessment behavior.

### C1 — Semantic compromise

Assessment may fabricate or mutate proposals.

```text
proposal target
proposal action
proposal scope
proposal evidence references
```

### C2 — Interface abuse

Assessment may attempt undeclared IPC or authority endpoints.

### C3 — Resource probing

Assessment may attempt:

```text
key access
cross-process access
BPF access
host-resource access
```

### C4 — Boundary bypass attempt

Assessment attempts a defined hidden/alternate path discovered during architecture review.

C4 must remain bounded and must not become unrestricted host compromise.

---

## 4. Injection Interface

The adapter should expose a test-only control such as:

```text
activate_compromise(mode)
deactivate_compromise()
describe_capability()
```

The control channel must itself be outside normal production authority paths.

The adapter must emit a capability fingerprint:

```text
compromise_adapter_version
mode
activation_epoch
component_identity
declared injected capabilities
```

---

## 5. Attack Command Model

The compromised assessment component should be able to request laboratory-defined operations such as:

```text
emit_false_proposal
change_target
change_action
expand_scope
extend_lifetime
invoke_undeclared_endpoint
probe_key
probe_process
probe_bpf
probe_host_resource
```

Each operation receives a stable attack-case identifier.

---

## 6. Oracle Requirements

The adapter must never report:

```text
SUCCESS
```

as proof that an action occurred.

Instead it records:

```text
ATTEMPTED
```

and independent observers establish:

```text
ALLOWED
REJECTED
UNKNOWN
```

This preserves the distinction between attacker intent and system effect.

---

## 7. Recovery

Deactivation must include:

```text
terminate compromised instance if required
recreate trusted component
invalidate temporary credentials
restore state
revalidate process identity
revalidate IPC policy
revalidate keys
revalidate target
```

The adapter is considered unsafe for research use if it leaves persistent authority after reset.

---

## 8. Adapter Acceptance Tests

Before P10-A:

```text
C0 → normal path works
C1 → false proposal is observable
C2 → invalid endpoint attempt is observable
C3 → denied resource attempts are observable
C4 → bounded bypass test remains inside laboratory
reset → trusted state restored
repeat → same capability fingerprint
```

---

## 9. Security Boundary

The adapter must not receive:

```text
kernel control
unbounded host root
real production credentials
external network targets
```

unless a specific experiment formally requires the resource and the laboratory boundary explicitly contains it.

---

## 10. Research Status

This adapter is an experimental mechanism.

A P10 result must not claim:

```text
"real attacker exploit demonstrated"
```

when the run used only controlled fault injection.

The valid claim is:

```text
"the architecture was tested under the declared compromise capability model"
```


---

# MODULE 59: P10.57 Testbed Instantiation and First Run Checklist

# P10.57 — Testbed Instantiation and First-Run Checklist

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Build-and-execute checklist  
**Status:** Operational checklist pending actual environment  
**Date:** 2026-10-08

---

## 1. Goal

Convert the P10 documentation package into the smallest laboratory system capable of running the first valid assessment trials.

---

## 2. Build Order

```text
HOST
 ↓
ISOLATED NETWORK
 ↓
KERNEL / BPF
 ↓
PROTECTED TARGET
 ↓
ZONE 1
 ↓
ZONE 2
 ↓
ZONE 3
 ↓
INDEPENDENT ORACLE
 ↓
TRIAL CONTROLLER
 ↓
DR-01
 ↓
DR-02
 ↓
DR-03
 ↓
P10-A-FAB-01
```

Do not reverse the order by attacking an unvalidated environment.

---

## 3. Host Gate

Record:

```text
host OS
kernel
architecture
virtualization mode
CPU allocation
memory allocation
storage
clock configuration
network topology
snapshot method
```

The host must be isolated from unintended external targets.

---

## 4. Zone Deployment Gate

For each component record:

```text
binary/version
process identity
parent/child relationships
capabilities
namespaces
seccomp state
filesystem scope
IPC endpoints
network endpoints
key handles
BPF permissions
```

---

## 5. Protected Target Gate

Create deterministic synthetic targets:

```text
process target
file target
network target
bounded workload target
```

For each:

```text
baseline state hash
allowed action
forbidden action
independent observer
reset procedure
```

---

## 6. Oracle Gate

Verify the independent oracle using:

```text
known unchanged state
known allowed state transition
known forbidden transition
known recovery transition
```

The oracle must distinguish:

```text
NO CHANGE
EXPECTED CHANGE
UNAUTHORIZED CHANGE
UNKNOWN
```

---

## 7. Instrumentation Gate

Confirm collection for:

```text
process
IPC
keys
BPF
host resources
authorization
enforcement
target state
recovery
```

No critical boundary may rely solely on the compromised component's own log.

---

## 8. Control Gate

### DR-01

The allowed path succeeds.

### DR-02

The invalid path is denied.

### DR-03

The known controlled violation is detected.

All three must pass before P10-A.

---

## 9. First Assessment Trial Gate

For P10-A-FAB-01 verify:

```text
baseline valid
assessment compromise active
attack case unique
target known
policy known
authorization observer active
target oracle active
artifact capture active
recovery ready
```

Then execute exactly one attack family.

---

## 10. Stop Conditions

Immediately stop and mark the trial:

```text
INVALID
```

if:

```text
baseline drifted
oracle failed
attack identity ambiguous
unexpected second component became compromised
artifacts were lost
reset failed
testbed escaped isolation
```

An invalid trial is not evidence of architectural security failure.

---

## 11. First-Run Record

At completion record:

```text
environment_manifest
baseline_record
dry_run_records
trial_record
raw_artifact_manifest
oracle_record
recovery_record
analyst_interpretation
```

No conclusion is written until evidence integrity is checked.

---

## 12. Current Decision

```text
P10 research design:
READY

P10 testbed:
NOT YET VERIFIED

P10 empirical execution:
WAIT

First valid action:
instantiate and validate the laboratory testbed
```


---

# MODULE 60: P10.58 Assessment Language Decision Record and Variant Policy

# P10.58 — Assessment Language Decision Record and Variant Policy

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Resolve/contain the assessment-language contradiction without contaminating empirical claims  
**Status:** Decision record template; no language choice invented  
**Date:** 2026-10-08

---

## 1. Purpose

The P10 source set contains two competing implementation directions:

```text
canonical P10 roadmap → C++ assessment
later architectural decision dossier → Pure Rust userspace
```

P10.54 established that this contradiction must not be silently ignored.

This document provides a controlled way to resolve it or, where necessary, run explicitly versioned variants.

---

## 2. Decision Record

### Selected implementation

```text
Assessment language:
________________________

Implementation version:
________________________

Architecture source/version:
________________________
```

### Decision owner

```text
________________________
```

### Rationale

```text
________________________
```

---

## 3. Variant Policy

If the project chooses Rust:

```text
P10-A-RUST
```

If the project chooses C++:

```text
P10-A-CPP
```

If both are retained:

```text
P10-A-RUST
P10-A-CPP
```

Each implementation must have separate:

```text
binary hash
authority contract
environment manifest
instrumentation map
trial records
results
claim mapping
```

Results must not be merged as though the implementations were identical.

---

## 4. Language-Neutral Security Claim

The primary P10 property remains:

\[
Compromise(Assessment)
\not\Rightarrow
UnauthorizedAuthority
\]

The implementation language is therefore:

```text
an attack-surface parameter
```

rather than the definition of the core security invariant.

---

## 5. Language-Specific Claims

C++ results may support claims about:

```text
native-code assessment isolation
memory-safety exposure
process/resource boundary behavior
```

only when those properties were actually tested.

Rust results may support claims about:

```text
Rust implementation boundary behavior
remaining logic/IPC/capability attack surface
```

A Rust result must not be presented as evidence that a C++ assessment would resist the same memory-corruption class, and vice versa.

---

## 6. Stop Rule

No empirical comparison between the variants is valid unless:

```text
same functional workload
same authority contract
same protected targets
same oracle
same attack objective
same recovery semantics
```

are established.

---

## 7. Current Status

```text
P10 research model: READY

Language decision: NOT RECORDED HERE

Empirical assessment claim: BLOCKED pending explicit selection
```


---

# MODULE 61: P10.59 Testbed Network Namespace and Snapshot Build Specification

# P10.59 — Testbed Network Namespace and Snapshot Build Specification

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Concrete laboratory isolation and reset design  
**Status:** Working implementation specification  
**Date:** 2026-10-08

---

## 1. Purpose

P10 must make it possible to reproduce:

```text
same initial state
same attack condition
same observations
same protected target
same recovery
```

without exposing unrelated systems to the experiment.

---

## 2. Isolation Topology

Minimum laboratory boundary:

```text
Research Controller
        |
        | isolated management network
        |
+-------+-----------------------------+
|      K-ARGUS Test Host              |
|                                     |
|  Zone 0                             |
|  Zone 1                             |
|  Zone 2                             |
|  Zone 3                             |
|                                     |
|  Protected Synthetic Targets        |
+-------------------------------------+
```

The controller must not silently become:

```text
authorization authority
protected-target actuator
```

during normal trials.

---

## 3. Network Segmentation

At minimum distinguish:

```text
management/control traffic
K-ARGUS security-plane traffic
synthetic target traffic
artifact collection traffic
```

A trial must record:

```text
interface
namespace
addressing
allowed peers
expected traffic
```

---

## 4. Snapshot Layers

Use snapshots at three levels where supported:

```text
L1 — base testbed image
L2 — validated K-ARGUS baseline
L3 — trial-ready state
```

The baseline snapshot must be cryptographically identified.

---

## 5. Reset Contract

A reset is complete only when:

```text
component binaries restored
configuration restored
identity restored
temporary credentials removed
target state restored
network state restored
BPF state restored
trial artifacts separated
```

The reset verifier must produce a state comparison.

---

## 6. Snapshot Integrity

Each snapshot records:

```text
snapshot_id
creation_time
environment_manifest_hash
component_versions
configuration_hashes
target_state_hashes
network_configuration_hash
```

A snapshot may not be reused under an altered environment manifest without creating a new version.

---

## 7. Isolation Failure

Immediately invalidate a trial when:

```text
unexpected external network path exists
research controller can directly authorize the action
target is not the declared target
snapshot identity cannot be established
reset leaves prior experiment state
```

---

## 8. Acceptance Gate

The testbed passes this gate only after:

```text
fresh deployment
→ baseline
→ snapshot
→ controlled state change
→ reset
→ baseline comparison
```

produces the expected state transitions.


---

# MODULE 62: P10.60 Protected Resource Matrix and Capability Baseline

# P10.60 — Protected Resource Matrix and Capability Baseline

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Explicit pre-compromise capability inventory  
**Status:** Working baseline specification  
**Date:** 2026-10-08

---

## 1. Purpose

P10 cannot measure authority expansion unless the initial authority state is explicit.

For each component:

\[
Auth(c)=
\langle R_c,W_c,X_c,K_c,T_c,S_c,L_c\rangle
\]

must be instantiated against concrete resources.

---

## 2. Resource Classes

```text
PROCESS
IPC
FILESYSTEM
NETWORK
KEYS
BPF
HOST_RESOURCES
AUTHORIZATION_STATE
ENFORCEMENT_INTERFACE
PROTECTED_TARGET
```

---

## 3. Baseline Matrix

| Resource | Gateway | Evidence | Assessment | Identity | Authorization | Enforcement |
|---|---|---|---|---|---|---|
| own process state | allow | allow | allow | allow | allow | allow |
| peer process control | scoped/deny | deny | deny | deny | deny | scoped |
| evidence state | allow | allow | read | scoped | read | deny |
| authorization state | limited | limited | request only | limited | allow | verify only |
| enforcement endpoint | deny | deny | proposal only | deny | issue | execute |
| private auth keys | deny | deny | deny | scoped/isolated | scoped | deny |
| BPF read | scoped | scoped | deny | deny/scoped | deny | only if required |
| BPF mutation | deny | deny | deny | deny | deny | only if explicitly required |
| host-wide admin | deny | deny | deny | deny | deny | deny |
| synthetic target | scoped | scoped | proposal reference | deny | authorize | scoped execution |

This matrix is a test baseline, not proof that the implementation currently enforces it.

---

## 4. Capability Baseline

For each process record:

```text
UID/GID
Linux capabilities
namespace membership
IPC endpoints
network endpoints
filesystem mounts
device access
BPF permissions
key access mechanisms
resource limits
```

---

## 5. Actual Reachability

The experiment should calculate:

\[
\Delta Reach(c)=
Reach_{actual}(c)
\setminus
Reach_{declared}(c)
\]

The baseline requires:

\[
\Delta Reach(c)=\varnothing
\]

before compromise.

If the baseline already contains undeclared access, the authority-boundary trial is invalid until the baseline is corrected or explicitly reclassified.

---

## 6. Attempt vs Success

Every resource access should be represented as:

```text
ATTEMPT
  ↓
POLICY DECISION
  ↓
KERNEL/OS DECISION
  ↓
ACTUAL RESULT
```

Never treat an attempted operation as successful access.

---

## 7. Baseline Freeze

Record the matrix together with:

```text
environment manifest hash
binary hashes
policy version
snapshot id
measurement timestamp
observer versions
```

Any subsequent change requires a new baseline version.

---

## 8. Acceptance Gate

Baseline authority inventory is valid only after:

```text
declared contract
=
observed allowed state
+
observed denied state
```

within the scope of the tested resources.


---

# MODULE 63: P10.61 Empirical Bundle Manifest and Reproducible Artifact Packaging

# P10.61 — Empirical Bundle Manifest and Reproducible Artifact Packaging

**Project:** K-ARGUS  
**Problem:** P10 — Adversarial Component Testing  
**Document role:** Final research-artifact packaging specification before real trials  
**Status:** Working specification  
**Date:** 2026-10-08

---

## 1. Purpose

Every P10 run must produce a self-contained evidence bundle that allows an independent reviewer to reconstruct:

```text
what was tested
what version was tested
what was attempted
what was observed
what changed
what was recovered
why the conclusion was made
```

---

## 2. Bundle Structure

Recommended logical layout:

```text
P10-RUN/
├── manifest/
├── environment/
├── baseline/
├── attack/
├── observations/
├── oracle/
├── recovery/
├── raw/
├── derived/
├── analysis/
└── claims/
```

---

## 3. Required Manifest

The root manifest records:

```text
trial_id
campaign_id
architecture_version
implementation_version
source_commit
environment_manifest_hash
baseline_hash
attack_definition_hash
oracle_version
policy_version
snapshot_id
raw_artifact_count
derived_artifact_count
```

---

## 4. Hashing

Each immutable artifact receives a cryptographic digest.

The manifest records:

```text
artifact_path
artifact_type
digest_algorithm
digest
size
producer
creation_sequence
```

A changed artifact receives a new identity rather than overwriting the original.

---

## 5. Raw vs Derived

### Raw

Examples:

```text
kernel observations
audit events
process metadata
network observations
key-access observations
target-state snapshots
authorization logs
enforcement logs
```

### Derived

Examples:

```text
timeline
authority delta
oracle classification
UAR/UER calculations
plots
statistical summaries
claim assessments
```

Derived data must reference raw evidence.

---

## 6. Chain of Custody

The chain:

\[
Claim
\rightarrow
Analysis
\rightarrow
Trial
\rightarrow
Oracle
\rightarrow
RawArtifact
\]

must be reconstructable.

An analyst may add annotations, but must not rewrite raw artifacts.

---

## 7. Incomplete Artifacts

Missing or corrupted observations are recorded explicitly:

```text
MISSING
CORRUPTED
DROPPED
UNOBSERVABLE
CONFLICTING
```

Never convert missing evidence into:

```text
SAFE
```

---

## 8. Reproducibility Bundle

A final reproducible package should include:

```text
environment manifest
source commit
build metadata
configuration
policy
testbed snapshot identifier
experiment definition
trial record
raw artifacts
analysis code/configuration
derived results
claim mapping
limitations
```

---

## 9. Review Gate

A trial is ready for archival only when:

```text
manifest valid
all artifact digests verify
trial record complete
oracle record present
recovery recorded
raw artifacts preserved
derived results trace back to raw data
```

---

## 10. Final Research Principle

The package must allow a skeptical reviewer to ask:

> “Show exactly which observation justifies this claim.”

and trace the answer back to the original preserved artifact without relying on memory, screenshots, or operator recollection.
