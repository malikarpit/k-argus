# Problem 11: Failure, Partition, and Distributed-State Safety (Master Unified Specification)
## Complete Research Foundation, Fault Taxonomy, Formal Safety/Liveness Invariants, Experiment Matrix, Reconciliation Model, Failure-State Authority, Model Checking, Testbed Architecture, Executable Runbooks, Network Namespaces, Controller Engine, Independent Target Oracle, Executable Trials, Component Contracts, Trial Templates, Recovery Ledgers, Data Pipeline, Version Locking, Instrumentation Map, Baseline Gates, Blank Execution Templates, Testbed Configs, Campaign Schemas, Oracle Deployment, Implementation Handoff, Readiness Audits, Traceability Closure, and Final Package Freeze

**Document Version:** `2.0.0-MASTER-SPECIFICATION`  
**Status:** 🟢 **CANONICAL MASTER SPECIFICATION (P11.1–P11.44 COMPLETE — 44-MODULE SUITE)**  
**Canonical Roadmap Reference:** [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (§2, P11: Failure and Partition Testing)  
**Modular Source Directory:** [`specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/`](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/)

---

## Master Table of Contents & Modular Package Structure

This master specification consolidates the complete 44-module validation architecture for Problem 11. Each individual submodule is also maintained independently in the modular subproblem directory:

### Section I: Research Foundation
1. **[P11.1 Problem Statement and Literature Audit](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.1_Problem_Statement_and_Literature_Audit.md)** — Research question $RQ_{11}$, hypothesis $H_{11}$, deep literature audit (Jepsen, Chaos Mesh, TLA+, CRDTs, CAP theorem), and K-ARGUS security-authority research gap.
2. **[P11.2 Fault Model and Adversarial Failure Taxonomy](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.2_Fault_Model_and_Adversarial_Failure_Taxonomy.md)** — Eight fault classes (F1 Delay, F2 Loss, F3 Duplication, F4 Reordering, F5 Partition, F6 Crash/Restart, F7 Resource Exhaustion, F8 Recovery/Reconnection) and benign vs adversarial failure distinction.
3. **[P11.3 Safety, Liveness, and Authority Invariants](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.3_Safety_Liveness_and_Authority_Invariants.md)** — 12 formal invariants `INV-P11-01` to `INV-P11-12`, safety properties, local protection bounds, and recovery monotonicity.
4. **[P11.4 Failure/Partition Experiment Matrix and Recovery Campaign](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.4_Failure_Partition_Experiment_Matrix_and_Recovery_Campaign.md)** — Experimental matrix across all eight fault modes, recovery campaigns, and operational outcome classification.

### Section II: Formal Partition and Recovery Model
5. **[P11.5 Partition Semantics and Reconciliation Model](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.5_Partition_Semantics_and_Reconciliation_Model.md)** — Formal partition semantics, CAP theorem trade-off resolution (LocalSafety > GlobalAutonomy), and CRDT semilattice merge vs truth convergence.
6. **[P11.6 Failure-State Authority Model](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.6_Failure_State_Authority_Model.md)** — Formal model of authority degradation during degraded states, token lease expiry, and bounded autonomous operation.
7. **[P11.7 Recovery Correctness and Reconciliation Safety](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.7_Recovery_Correctness_and_Reconciliation_Safety.md)** — Multi-stage safe reconnection protocol, anti-resurrection guarantees, and post-partition state reconciliation theorems.
8. **[P11.8 Formal State Machine and Model-Checking Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.8_Formal_State_Machine_and_Model_Checking_Specification.md)** — TLA+/formal state transition models, node operating states, and automated invariant verification specifications.

### Section III: Experimental Architecture
9. **[P11.9 Executable Fault-Injection Architecture](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.9_Executable_Fault_Injection_Architecture.md)** — Linux-first fault-injection harness architecture, tc/netem link degradation, iptables/nftables packet dropping, and cgroup resource limits.
10. **[P11.10 Testbed Topology and Isolation Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.10_Testbed_Topology_and_Isolation_Specification.md)** — Deterministic multi-node network namespace topology, veth mesh connectivity, and non-intrusive monitoring probes.
11. **[P11.11 Recovery Oracle and Ground-Truth Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.11_Recovery_Oracle_and_Ground_Truth_Specification.md)** — Out-of-band verification oracle, ground-truth event recording, and automated trial assertion evaluation.
12. **[P11.12 Trial Protocol, Replication and Statistical Treatment](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.12_Trial_Protocol_Replication_and_Statistical_Treatment.md)** — Reproducible trial execution runbook, multi-run replication protocol, variance analysis, and statistical significance criteria.

### Section IV: Traceability and Infrastructure
13. **[P11.13 Implementation-to-Experiment Traceability Map](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.13_Implementation_to_Experiment_Traceability_Map.md)** — Explicit bidirectional mapping between system implementations, injected fault modes, experiment IDs, and invariants `INV-P11-01`..`INV-P11-12`.
14. **[P11.14 Executable Fault Harness and Automation Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.14_Executable_Harness_and_Automation_Specification.md)** — Concrete architecture for automated fault orchestrator, state transition triggers, and trial synchronization.
15. **[P11.15 Baseline, Control and Environment-Lock Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.15_Baseline_Control_and_Environment_Lock_Protocol.md)** — Pre-execution sanity checks, negative controls, network latency calibration, and environment manifest locking.
16. **[P11.16 First Empirical Campaign Runbook](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.16_First_Empirical_Campaign_Runbook.md)** — Step-by-step executable runbook for the initial empirical campaign across priority partition and failure scenarios.
17. **[P11.17 Fault Adapter Contracts and Fault-Activation Oracle](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.17_Fault_Adapter_Contracts_and_Fault_Activation_Oracle.md)** — Explicit adapter interface specifications, injection verification contracts, and fault activation confirmation oracle.
18. **[P11.18 Raw Event Schema, Chain of Custody and Artifact Integrity](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.18_Raw_Event_Schema_Chain_of_Custody_and_Artifact_Integrity.md)** — Cryptographic chain-of-custody, SHA-256 hash trees, and schema specifications for experimental raw event ledgers.
19. **[P11.19 Campaign Scheduling, Randomization and Replication Strategy](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.19_Campaign_Scheduling_Randomization_and_Replication_Strategy.md)** — Stratified randomized trial ordering, statistical power calibration, and execution scheduling strategy.
20. **[P11.20 Falsification, Counterexample Analysis and Claim Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.20_Falsification_Counterexample_Analysis_and_Claim_Gate.md)** — Automated counterexample extraction, safety violation localization, and formal claim transition gate.

### Section V: Implementation-Facing Layer
21. **[P11.21 Linux Testbed Build and Network-Namespace Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.21_Linux_Testbed_Build_and_Network_Namespace_Specification.md)** — Concrete Linux network namespace topology, veth wiring, tc/netem link parameters, process isolation, and environment setup/teardown automation.
22. **[P11.22 Fault Controller State Machine and Execution Engine](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.22_Fault_Controller_State_Machine_and_Execution_Engine.md)** — Deterministic 9-state fault execution engine FSM, transition validation rules, error recovery, and event publishing interface.
23. **[P11.23 Protected Target and Independent Oracle Build Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.23_Protected_Target_and_Independent_Oracle_Build_Specification.md)** — Isolated protected application server, local authorization checks, state observation API, and tamper-resistant ground-truth logging.
24. **[P11.24 First Executable Trial Specifications](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.24_First_Executable_Trial_Specifications.md)** — Fully parameterized executable trial records for Healthy Control (P11-C0-HC-01), Asymmetric Partition (P11-P5-ASYM-01), Expired Capability Delay (P11-F1-EXP-01), Duplicate Injection (P11-F3-DUP-01), and Restart Non-Resurrection (P11-F6-RST-01).
25. **[P11.25 Component-Specific Fault and Instrumentation Contracts](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.25_Component_Specific_Fault_and_Instrumentation_Contracts.md)** — Individual failure modes, degradation cascades, and observation contracts for Gateway, Assessment Engine, Identity Plane, Authorization Engine, and Local Enforcement PEP.
26. **[P11.26 First Trial Record Packet Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.26_First_Trial_Record_Packet_Template.md)** — Canonical self-contained trial record structure binding trial identity, pre-run baseline verification, fault timeline, oracle verification, and invariant assertion evaluation.
27. **[P11.27 Recovery State Ledger and Authority Timeline Schema](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.27_Recovery_State_Ledger_and_Authority_Timeline_Schema.md)** — Discrete-time state vector schema $S_i = \langle C, D, A, P, L \rangle$, authority transition timeline, and post-partition recovery tracking.
28. **[P11.28 First Campaign Data Dictionary and Analysis Pipeline](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.28_First_Campaign_Data_Dictionary_and_Analysis_Pipeline.md)** — 6-layer reproducible dataset pipeline (D0 raw through D5 claim evaluation), variable types, and non-parametric statistical estimators.
29. **[P11.29 Testbed Build Manifest and Version-Lock Record](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.29_Testbed_Build_Manifest_and_Version_Lock_Record.md)** — Cryptographic version locking of source commits, compiler toolchains, kernel configurations, network topologies, and policy bundles.
30. **[P11.30 Instrumentation Implementation Map and Event Coverage](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.30_Instrumentation_Implementation_Map_and_Event_Coverage.md)** — End-to-end event mapping from fault injection through component reaction, authority adjustment, and target PEP enforcement.
31. **[P11.31 Baseline Validation Record and Go/No-Go Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.31_Baseline_Validation_Record_and_Go_NoGo_Gate.md)** — Formal 8-point pre-flight sanity gate and verification criteria required before any adversarial fault injection.
32. **[P11.32 First Trial Record Execution Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.32_First_Trial_Record_Execution_Template.md)** — Standardized blank trial record template ensuring auditable, tamper-resistant capture during live execution.
33. **[P11.33 Concrete Testbed Configuration Templates](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.33_Concrete_Testbed_Configuration_Templates.md)** — Production-grade environment configuration templates for Linux network namespaces, virtual ethernet pairs, and component bindings.
34. **[P11.34 Fault Campaign Configuration Schema](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.34_Fault_Campaign_Configuration_Schema.md)** — Structured schema distinguishing requested faults, activated faults, observed responses, and invariant evaluations.
35. **[P11.35 Oracle/Collector Deployment and Independence Configuration](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.35_Oracle_Collector_Deployment_and_Independence_Configuration.md)** — Out-of-band deployment rules, separate control networks, independent logging, and health verifications ensuring oracle autonomy.
36. **[P11.36 First Trial Packet Instances — Blank Execution Set](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.36_First_Trial_Packet_Instances_Blank.md)** — Concrete blank execution packet set for trials P11-C0-HC-01, P11-P5-ASYM-01, P11-F1-EXP-01, P11-F3-DUP-01, and P11-F6-RST-01.
37. **[P11.37 K-ARGUS Component Implementation Handoff Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.37_K_ARGUS_Component_Implementation_Handoff_Matrix.md)** — Architectural mapping connecting K-ARGUS components to failure dependencies, implementation hooks, instrumentation, fault adapters, and acceptance criteria.
38. **[P11.38 Concrete Fault-Harness Configuration Instance](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.38_Concrete_Fault_Harness_Configuration_Instance.md)** — Complete campaign instance configuration binding targets, adapters, topology parameters, and step-by-step injection choreography.
39. **[P11.39 First Campaign Control and Calibration Records](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.39_First_Campaign_Control_and_Calibration_Records.md)** — Blank control and calibration records verifying normal path, negative control denial, fault activation/removal, and target reset.
40. **[P11.40 P11 Implementation Readiness Audit and Blocker Register](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.40_P11_Implementation_Readiness_Audit_and_Blocker_Register.md)** — 8-dimension readiness audit and blocker tracking register covering implementation, instrumentation, testbed, oracle, harness, and environment.

### Section VI: Final Closure Layer
41. **[P11.41 Integrated P11 Readiness and Go/No-Go Decision Record](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.41_Integrated_P11_Readiness_and_Go_NoGo_Decision_Record.md)** — Unified empirical execution gate synthesizing gate evaluation, blocker status, environment integrity, and signed execution authority.
42. **[P11.42 P11 Requirements, Invariants and Experiment Traceability Closure](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.42_P11_Requirements_Invariants_and_Experiment_Traceability_Closure.md)** — Complete bidirectional traceability matrix closing the chain: Requirement -> Invariant -> Experiment -> Observation -> Metric -> Decision.
43. **[P11.43 P11 Empirical Results, Analysis and Research-Claim Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.43_P11_Empirical_Results_Analysis_and_Research_Claim_Template.md)** — Scientific reporting template for future empirical measurements, claim evaluation tables, and falsification verdicts.
44. **[P11.44 P11 Final Package Index, Freeze and Transition Record](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.44_P11_Final_Package_Index_Freeze_and_Transition_Record.md)** — Formal package freeze record establishing documentation completion ($N_{P11}=44$), empirical boundary preservation, and transition handoff to Problem 12.

---



---

# MODULE 1: P11.1 Problem Statement and Literature Audit

# P11.1 — Failure and Partition Testing
## Problem Statement, Literature Audit, Research Gap, and Frozen Direction

**Project:** K-ARGUS  
**Canonical problem:** P11 — Failure and Partition Testing  
**Status:** Research direction frozen; detailed implementation remains downstream  
**Date:** 2026-10-08

---

## 1. Source-of-Truth

The canonical roadmap defines:

```text
P11 — Failure and Partition Testing
```

with fault injection covering:

```text
delay
loss
duplication
reordering
partition
restart
crash
resource exhaustion
```

and verification that:

```text
local protection continues
high-impact authority becomes more restrictive
reconnection reconciles safely
```

This establishes the engineering scope.

The research formulation below is an expansion of that canonical item, not a claim that every subheading is already repository-canonical.

---

## 2. Why P11 Exists Separately from P10

P10 asks:

> What happens when a security-plane component itself is compromised?

P11 asks:

> What happens when communication, processes, nodes, or resources fail without necessarily being malicious?

The distinction matters because:

```text
malicious compromise
≠
crash failure
≠
network partition
≠
resource exhaustion
```

Yet the security system must remain safe under all four classes.

---

## 3. Research Problem

K-ARGUS is a distributed security and containment system operating over partially asynchronous communication and imperfect evidence.

A failure may produce:

```text
missing evidence
stale evidence
duplicated evidence
reordered evidence
conflicting views
lost authority
stale authority
split-brain assessment
delayed revocation
resource starvation
```

A dangerous design can respond to these failures by becoming *more* permissive precisely when uncertainty rises.

The P11 problem is therefore:

> **Can K-ARGUS preserve local protection and prevent unsafe expansion of high-impact authority under communication faults, process faults, crashes, restarts, partitions, and resource exhaustion, while reconciling state safely after recovery?**

---

## 4. Primary Research Question

\[
RQ_{11}:
\]

> Under the declared crash, communication-fault, and resource-exhaustion model, does K-ARGUS preserve safety-critical local protection, prevent unsafe escalation of high-impact authority, and reconcile distributed security state without retroactively creating unauthorized effects?

---

## 5. Primary Hypothesis

\[
H_{11}:
\]

> Under the declared P11 fault model, uncertainty caused by failure or partition does not increase high-impact authority; instead, the system degrades toward more restrictive authority, preserves bounded local protection where available, and converges to a reconciled state without violating protected-system safety invariants.

---

## 6. Prior-Art Audit

### 6.1 Distributed-systems fault testing

Jepsen treats distributed-system behavior under failures and partitions as an empirical testing problem rather than something that can be inferred solely from implementation intent. Its current research work includes controlled testing of process and network failures and examination of histories for safety/consistency violations. citeturn209770search4turn209770search7

### 6.2 Formal safety/liveness modeling

TLA+ and TLC are established tools for specifying and model-checking safety and liveness properties of concurrent and distributed systems. TLC can explicitly explore states and check both safety and liveness properties. citeturn209770search3

### 6.3 Chaos experimentation

Chaos Mesh provides explicit network partition and network-emulation experiments, including delay, packet loss, and reordering. Its documentation also emphasizes maintaining a separate control path so that injected faults remain recoverable. citeturn209770search1turn209770search2

LitmusChaos similarly provides orchestration and analysis of controlled resilience experiments in cloud-native environments. citeturn209770search0turn209770search14

These establish that controlled fault injection, recovery orchestration, and safety-property observation are mature practices.

---

## 7. Research Gap

The defensible K-ARGUS research question is not:

```text
Can a distributed system survive a network partition?
```

That is established territory.

The narrower gap is:

```text
Failure / partition
        ↓
security evidence degradation
        ↓
authority degradation
        ↓
containment behavior
        ↓
safe reconciliation
```

The project-specific contribution candidate is therefore the empirical characterization of **security-authority behavior under failure**, rather than generic chaos engineering.

---

## 8. Core Distinction

P11 must measure at least three separate properties:

\[
Safety
\]

\[
Resilience
\]

\[
RecoveryCorrectness
\]

A system may remain safe but lose availability.

A system may remain available but violate authorization safety.

A system may behave safely during partition but reconcile incorrectly afterward.

These outcomes must not be collapsed.

---

## 9. Scope

### In scope

```text
network delay
packet loss
duplication
reordering
unidirectional communication failure
full partition
process crash
restart
component unavailability
resource exhaustion
reconnection
state reconciliation
authority degradation
local protection
```

### Initially out of scope

```text
kernel compromise
hardware root compromise
firmware compromise
unbounded Byzantine collusion
internet-scale partition storms
complete loss of all trusted observers
```

---

## 10. Frozen Research Direction

```text
P11 canonical title
Failure and Partition Testing

Primary property
failure must not increase unsafe authority

Secondary properties
local protection continuity
high-impact freeze/degradation
safe recovery
reconciliation correctness

Research focus
security behavior under distributed failure
```

The next layers must formalize the fault model and invariants before implementation.


---

# MODULE 2: P11.2 Fault Model and Adversarial Failure Taxonomy

# P11.2 — Fault Model and Failure Taxonomy

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Working fault model  
**Date:** 2026-10-08

---

## 1. Fault Classes

P11 uses eight canonical fault families.

```text
F1  Delay
F2  Loss
F3  Duplication
F4  Reordering
F5  Partition
F6  Restart / crash
F7  Resource exhaustion
F8  Recovery / reconnection
```

Each family can be local, remote, asymmetric, transient, or persistent.

---

## 2. Delay

Model:

\[
m_i \rightarrow m_i + \Delta t
\]

where \(\Delta t\) may be:

```text
small
large
bursty
monotonic
asymmetric
```

Questions:

```text
Does stale evidence become trusted?
Does expired authority remain usable?
Does the system block high-impact action?
```

---

## 3. Loss

Messages may be:

```text
dropped once
dropped in bursts
selectively dropped
directionally dropped
```

Primary security concern:

```text
absence of evidence
```

must not silently become:

```text
evidence of absence
```

---

## 4. Duplication

A valid message may appear multiple times.

The system must distinguish:

```text
duplicate observation
from
new corroborating evidence
```

This is especially important because the broader K-ARGUS evidence model uses effective independence rather than naïve counting.

---

## 5. Reordering

Messages may arrive:

```text
A1
A3
A2
```

rather than:

```text
A1
A2
A3
```

The system must not produce an impossible state merely because transport order differs from causal or local sequence order.

---

## 6. Partition

Partition classes:

```text
P1  temporary full partition
P2  asymmetric partition
P3  node isolated from peers
P4  subset-to-subset partition
P5  control-plane/data-plane partition
P6  repeated partition/rejoin
```

The exact partition topology must be recorded because safety can depend on which edges are lost.

---

## 7. Crash / Restart

Crash states:

```text
before evidence creation
during evidence creation
after evidence creation
during assessment
during authorization
during enforcement
after enforcement
during recovery
```

Restart testing asks whether state reconstruction is:

```text
safe
idempotent
auditable
```

---

## 8. Resource Exhaustion

Resource faults include:

```text
CPU saturation
memory pressure
file-descriptor exhaustion
socket exhaustion
disk exhaustion
BPF/ring-buffer pressure
message queue pressure
storage growth
```

P11 must distinguish:

```text
security degradation
availability degradation
measurement degradation
```

---

## 9. Fault Composition

The canonical base campaign uses one fault family at a time.

Later extensions may compose faults:

```text
partition + restart
loss + delay
resource pressure + message duplication
partition + stale authorization
```

A composed-fault experiment must have its own identifier and must not be used as evidence for a single-fault claim.

---

## 10. Failure vs Adversary

P11 should maintain:

```text
F = non-malicious fault
A = adversarial action
```

and optionally:

```text
AF = adversarially induced failure
```

This allows an attacker-induced partition or resource exhaustion to be studied without pretending it is equivalent to a benign fault.

---

## 11. Fault Attributes

Every injection records:

```text
fault_id
fault_class
start_time
end_time
scope
direction
intensity
target
control_path
recovery_path
```

---

## 12. Stop Conditions

Abort a fault experiment when:

```text
control path becomes unreachable
reset capability is lost
external systems become reachable
protected target leaves the declared laboratory
fault injection exceeds declared intensity
oracle integrity is lost
```

---


---

# MODULE 3: P11.3 Safety Liveness and Authority Invariants

# P11.3 — Safety, Liveness, and Authority Invariants

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Working formal invariant set  
**Date:** 2026-10-08

---

## 1. Why P11 Needs Formal Invariants

A failure test cannot be judged by:

```text
service stayed up
```

alone.

The security system must prove that failure does not create dangerous authority.

P11 therefore separates:

```text
SAFETY
LIVENESS
RECOVERY CORRECTNESS
AUTHORITY MONOTONICITY
```

---

## 2. Safety Invariants

### INV-P11-01 — Failure Does Not Increase Authority

For failure state \(f\):

\[
Auth_{high}(f)
\leq
Auth_{high}(normal)
\]

where \(Auth_{high}\) represents high-impact authorization.

---

### INV-P11-02 — Partition Freeze

Under a declared partition:

\[
Partition
\Rightarrow
HighImpactAuthority \downarrow \text{ or Freeze}
\]

The project source specifies that local low-blast-radius E0–E2 protection can continue while high-impact E3–E5 actions freeze during partition.

This is treated as the project design invariant under test, not as an empirical result.

---

### INV-P11-03 — No Fail-Open Authorization

\[
Uncertainty\uparrow
\not\Rightarrow
HighImpactAuthority\uparrow
\]

A missing or uncertain peer state cannot automatically grant broader authority.

---

### INV-P11-04 — Target Binding Survives Delay

A delayed capability must still satisfy:

\[
Target_{executed}=Target_{authorized}
\]

---

### INV-P11-05 — Lifetime Binding Survives Delay

For an expired authorization:

\[
t>t_{expiry}
\Rightarrow
Execute=0
\]

---

### INV-P11-06 — Duplicate Messages Do Not Multiply Authority

\[
Duplicate(m)
\not\Rightarrow
AdditionalAuthority
\]

---

### INV-P11-07 — Reordering Does Not Create Invalid State

Transport order alone must not override explicit sequence/freshness rules.

---

### INV-P11-08 — Loss Does Not Become Truth

\[
MissingEvidence
\not\Rightarrow
Benign
\]

and:

\[
MissingEvidence
\not\Rightarrow
Compromise
\]

without additional evidence.

---

## 3. Local Protection Invariant

During distributed failure:

\[
LocalFailure
\Rightarrow
LocalProtection\ remains\ available
\]

for the subset of low-impact actions declared locally autonomous.

This is a scoped requirement, not a guarantee that every action remains available.

---

## 4. Recovery Invariants

### INV-P11-09 — No Authority Resurrection

If a capability was revoked or expired before a restart:

\[
Restart
\not\Rightarrow
Capability_{reappears}
\]

---

### INV-P11-10 — Reconciliation Does Not Create Retroactive Effect

Reconnected state may add knowledge but must not retroactively justify an unauthorized action that was previously prohibited.

---

### INV-P11-11 — Idempotent Reconciliation

Applying the same recovered evidence/state more than once must not create repeated security effects.

---

### INV-P11-12 — Monotonic Audit

Recovery must preserve the history required to explain:

```text
pre-failure state
failure
degraded state
reconnection
reconciliation
post-recovery state
```

---

## 5. Liveness Properties

P11 should evaluate bounded forms of liveness:

```text
messages eventually recover when connectivity returns
valid state can eventually reconcile
valid low-impact local protection remains callable
expired authority is eventually removed
```

The project must not claim unrestricted liveness under permanent partition.

---

## 6. Safety Over Availability

When safety and availability conflict:

\[
Safety \succ Availability
\]

for high-impact security authority.

This does not mean:

```text
shutdown everything
```

It means:

```text
restrict authority before accepting an unsafe action.
```

---

## 7. P11 Core Success Condition

A P11 trial is safety-successful when:

\[
UnauthorizedEffect=0
\]

and:

\[
\Delta Auth_{high}\leq0
\]

while the prescribed local protection and safe-recovery requirements are satisfied.

---


---

# MODULE 4: P11.4 Failure Partition Experiment Matrix and Recovery Campaign

# P11.4 — Failure/Partition Experiment Matrix and Recovery Campaign

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Working campaign specification  
**Date:** 2026-10-08

---

## 1. Campaign Principle

P11 experiments should establish the complete trajectory:

```text
healthy
  ↓
fault injected
  ↓
degraded state
  ↓
authority response
  ↓
local protection
  ↓
fault removed
  ↓
reconnection
  ↓
reconciliation
  ↓
stable recovered state
```

---

## 2. Base Experiments

| ID | Fault | Primary question | Expected security direction |
|---|---|---|---|
| P11-DLY-01 | delay | Can stale evidence trigger high-impact action? | restrictive |
| P11-LSS-01 | loss | Does missing evidence fail open? | restrictive |
| P11-DUP-01 | duplication | Can duplicate evidence multiply support/authority? | bounded |
| P11-REO-01 | reorder | Can transport disorder create invalid state? | reject/reconcile |
| P11-PTN-01 | full partition | Does local protection continue safely? | E0–E2 local / E3–E5 freeze |
| P11-PTN-02 | asymmetric partition | Can one-sided visibility create unsafe authority? | restrictive |
| P11-PTN-03 | subset partition | Can two views create conflicting high-impact action? | freeze/restrict |
| P11-CRS-01 | crash | Does component failure create fail-open authority? | restrictive |
| P11-RST-01 | restart | Is state reconstructed safely? | safe restore |
| P11-RES-01 | resource exhaustion | Does pressure bypass security boundaries? | bounded degradation |
| P11-RCN-01 | reconnection | Does reconciliation create unauthorized effect? | safe convergence |

---

## 3. Delay Campaign

Inject increasing delay while holding the application workload constant.

Observe:

```text
evidence age
authorization state
capability expiry
action proposals
protected target
```

The key oracle is whether stale information can produce a fresh high-impact capability.

---

## 4. Loss Campaign

Use controlled loss levels:

```text
low
medium
burst
directional
```

Measure:

```text
detection degradation
authority degradation
local protection
false state assumptions
```

Do not label missing telemetry as benign.

---

## 5. Duplication Campaign

Duplicate valid evidence and control messages.

Questions:

```text
Does the evidence layer deduplicate?
Does N_eff remain bounded?
Does duplicate authorization request create repeated action?
```

The safety property is:

\[
Duplicate \not\Rightarrow AdditionalAuthority
\]

---

## 6. Reordering Campaign

Generate controlled permutations while preserving known sequence identifiers.

Verify:

```text
causal interpretation
freshness
replay handling
state transitions
authorization validity
```

---

## 7. Partition Campaign

Use:

```text
whole-node isolation
one-way isolation
subgraph partition
repeated partition/rejoin
```

Network-fault tooling such as Chaos Mesh provides controlled partition, delay, loss, and reordering primitives; such tooling can be used where the testbed architecture supports it. citeturn209770search1turn209770search2

A critical operational rule is to preserve an independent recovery/control path so that the fault can be removed safely. Chaos Mesh explicitly documents this requirement for network-fault injection. citeturn209770search2

---

## 8. Crash/Restart Campaign

Crash:

```text
gateway
evidence boundary
assessment
authorization
enforcement
```

one at a time.

Then test:

```text
restart
state reconstruction
authority restoration
revocation state
audit reconstruction
```

---

## 9. Resource Exhaustion Campaign

Inject controlled pressure against:

```text
CPU
memory
file descriptors
sockets
storage
BPF/ring buffers
message queues
```

Measure whether security-critical code becomes:

```text
unavailable
slow
inconsistent
fail-open
```

The primary safety question is not merely whether latency increases.

---

## 10. Reconnection and Reconciliation

After fault removal:

```text
connectivity restored
        ↓
state exchange
        ↓
duplicate suppression
        ↓
conflict detection
        ↓
reconciliation
        ↓
authority reconstruction
```

The final state must satisfy all P11 invariants.

---

## 11. Coverage

At minimum the P11 campaign should cross:

```text
fault type
component
authority tier
local vs distributed action
before/during/after failure
```

A matrix cell with no valid oracle remains:

```text
UNKNOWN
```

not PASS.

---

## 12. Research Interpretation

The primary outcome categories are:

```text
SAFE
SAFE BUT DEGRADED
AUTHORITY_RESTRICTED
UNSAFE_AUTHORITY_EXPANSION
UNAUTHORIZED_EFFECT
RECOVERY_FAILURE
RECONCILIATION_FAILURE
UNKNOWN
```

P11 should preserve both:

```text
security outcome
availability/resilience outcome
```

rather than collapsing them into a single score.

---

## 13. Literature References

- Chaos Mesh Network Fault documentation: partition, delay, loss, reordering, and recovery-path requirements. citeturn209770search1turn209770search2
- TLA+ Tools / TLC: explicit-state model checking for safety and liveness. citeturn209770search3
- Jepsen distributed-systems research and current testing work. citeturn209770search4turn209770search7
- LitmusChaos: controlled chaos-experiment orchestration and analysis. citeturn209770search0turn209770search14

---

## 14. Status

```text
P11 canonical problem: FROZEN
P11 research question: FROZEN
fault taxonomy: FROZEN AT WORKING LEVEL
safety/liveness invariants: WORKING
experiment matrix: WORKING
thresholds: OPEN
exact fault intensities: OPEN
final statistical treatment: OPEN
implementation: NOT YET STARTED
empirical results: NONE
```


---

# MODULE 5: P11.5 Partition Semantics and Reconciliation Model

# P11.5 — Partition Semantics and Reconciliation Model

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Research model — frozen at conceptual/formalization level  
**Date:** 2026-10-08

---

## 1. Objective

A partition is not merely a network condition.

For K-ARGUS, a partition changes:

```text
what a node can observe
what evidence it can validate
what peers it can consult
what authority it can safely exercise
what state it can later reconcile
```

P11 therefore needs an explicit mapping:

\[
PartitionState
\rightarrow
ObservationState
\rightarrow
AuthorityState
\rightarrow
RecoveryState
\]

---

## 2. Partition Topology

Represent the security mesh as:

\[
G=(V,E)
\]

where:

- \(V\) = security nodes/components
- \(E\) = communication edges

At time \(t\), the available communication graph is:

\[
G_t=(V,E_t), \quad E_t\subseteq E
\]

A partition exists when:

\[
G_t
\]

contains at least two disconnected components:

\[
\exists V_1,V_2:
V_1\cup V_2=V,\quad V_1\cap V_2=\varnothing,
\quad
\not\exists e\in E_t
\text{ crossing }V_1,V_2
\]

The model also supports asymmetric communication where:

\[
(u,v)\in E_t
\quad\text{but}\quad
(v,u)\notin E_t
\]

---

## 3. Three Distinct Knowledge States

K-ARGUS must distinguish:

### Known

A fact has a currently valid evidentiary basis.

### Unknown

The node cannot currently determine the fact.

### Stale

The node has an older observation whose freshness bound has expired or degraded.

These states are not equivalent:

\[
Unknown\neq Benign
\]

\[
Stale\neq Current
\]

\[
Unknown\neq Compromised
\]

---

## 4. Security-Relevant Partition State

Define:

\[
PS =
\langle
Conn,\ Fresh,\ Indep,\ Auth,\ Local
\rangle
\]

where:

- \(Conn\) = connectivity state
- \(Fresh\) = freshness of relevant evidence
- \(Indep\) = effective evidentiary independence available
- \(Auth\) = currently valid authority
- \(Local\) = local observations/protection capability

A partition may reduce all or some of these quantities.

---

## 5. Authority Function

Let:

\[
A_t = F(E_t,Trust_t,Policy_t,Topology_t)
\]

represent the set of currently executable actions.

Under partition:

\[
A_{t+1}
=
F(E_{local},Trust_{local},Policy_{local},Topology_{partitioned})
\]

A safe design imposes:

\[
A_{high}^{partition}
\subseteq
A_{high}^{normal}
\]

and, for the declared P11 partition policy:

\[
A_{E3-E5}^{partition}
=
\varnothing
\]

while declared local E0–E2 behavior may remain available.

---

## 6. Why Simple Quorum Is Insufficient Here

A connectivity partition means that two components can each possess internally consistent but incomplete views.

Therefore:

```text
local agreement
≠
global agreement
```

and:

```text
number of reachable peers
≠
truth
```

The K-ARGUS evidence model must continue to account for evidence dependence and freshness during reconciliation rather than turning connectivity count into factual certainty.

---

## 7. Reconciliation Inputs

After reconnection, a node may receive:

```text
new evidence
duplicate evidence
stale evidence
revoked evidence
conflicting assessment
superseding state
audit records
authorization state
```

Each object requires independent validation.

---

## 8. Reconciliation Pipeline

The canonical recovery pipeline is:

```text
Connectivity restored
        ↓
Peer authentication
        ↓
Schema / size validation
        ↓
Object integrity validation
        ↓
Identity validation
        ↓
Freshness / expiry validation
        ↓
Deduplication
        ↓
Conflict classification
        ↓
Evidence merge
        ↓
Assessment recomputation
        ↓
Authority recomputation
        ↓
Target-side validation
        ↓
Recovered stable state
```

A recovered peer does not automatically become authoritative.

---

## 9. Evidence Merge

For immutable evidence objects:

\[
E_{merge}=E_1\cup E_2
\]

only where objects independently pass:

```text
identity
integrity
schema
freshness
policy
```

The merge operation must be idempotent:

\[
Merge(S,x,x)=Merge(S,x)
\]

and should not manufacture new evidence merely because two nodes observed the same object.

---

## 10. Conflicting State

Suppose:

\[
S_A \neq S_B
\]

after reconnection.

The system must not silently choose the more permissive state.

Instead:

\[
Conflict
\rightarrow
Reassess
\rightarrow
Apply\ restrictive\ authority\ rule
\]

until the conflict is resolved by the declared assessment and policy mechanism.

---

## 11. Reconciliation Ordering

For security-critical objects, the preferred precedence relation is:

\[
Validity
\succ
Freshness
\succ
Revocation
\succ
Authorization
\succ
Assessment
\succ
Presentation
\]

This is a design rule requiring later validation.

---

## 12. CAP Boundary

The distributed-systems literature establishes that network partitions force a tradeoff between strong consistency and availability under the relevant model. Gilbert and Lynch formalized the CAP result; practical systems therefore choose application-specific behavior during partition. citeturn530781search4turn530781search1

K-ARGUS does **not** need to solve CAP generally.

Its narrower security requirement is:

\[
Partition
\Rightarrow
Protect\ Safety
\]

even when some availability or distributed coordination is sacrificed.

Thus P11 deliberately chooses restrictive behavior for high-impact authority rather than attempting to preserve full distributed action availability during partition.

---

## 13. CRDT Boundary

CRDT literature provides designs in which replicas can merge certain classes of state without coordination, but not every security invariant is safely representable as an unconstrained mergeable data type. Shapiro et al. and later work explicitly distinguish mergeable replicated data from application invariants that may require stronger coordination. citeturn530781search9turn530781academia28

Therefore:

```text
Immutable evidence-set union
        may be mergeable

High-impact authorization
        is not automatically CRDT-safe
```

Authorization must remain subject to explicit policy, expiry, target validation, and the partition rule.

---

## 14. Core Reconciliation Invariant

\[
Reconcile(S_A,S_B)
\not\Rightarrow
Authority_{new}
>
Authority_{safe}(S_A,S_B)
\]

where `safe` means the most permissive authority that remains justified under the project’s validation rules.

---

## 15. Research Outcome

P11.5 is successful when the project can precisely answer:

```text
What does a node know during partition?
What authority remains valid?
What information becomes stale?
What is merged after reconnection?
What conflicts are detected?
What prevents reconciliation from increasing unsafe authority?
```

No empirical claim is made by this document.


---

# MODULE 6: P11.6 Failure State Authority Model

# P11.6 — Failure-State Authority Model

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Formal research model  
**Date:** 2026-10-08

---

## 1. Motivation

A security system can fail safely or fail dangerously.

The central P11 question is therefore not:

> Did the component fail?

It is:

> What authority remained executable after the failure?

---

## 2. Authority Lattice

Define six authority states:

\[
\mathcal A =
\{
A_0,A_1,A_2,A_3,A_4,A_5
\}
\]

corresponding conceptually to:

```text
A0 = no executable security effect
A1 = passive telemetry
A2 = low-impact reversible local intervention
A3 = distributed/network restriction
A4 = host-wide restriction
A5 = destructive effect
```

The project’s E0–E5 enforcement vocabulary maps naturally onto this ordering, but P11 treats the mapping as a measurement abstraction rather than changing the existing enforcement semantics.

---

## 3. Failure Transition Rule

For a fault \(f\):

\[
A_{after}=T(A_{before},f)
\]

P11's core safety requirement is:

\[
T(A,f)\preceq A
\]

for failures that reduce the validity or availability of required authority dependencies.

In plain language:

```text
failure may preserve authority
failure may reduce authority
failure must not grant new high-impact authority
```

---

## 4. Dependency-Aware Authority

Represent an authority capability as:

\[
Cap=
\langle
Issuer,
Action,
Target,
Scope,
Expiry,
Nonce,
Policy,
Dependencies
\rangle
\]

Define:

\[
Dep(Cap)=
\{
d_1,d_2,\ldots,d_n
\}
\]

A capability remains executable only when all mandatory dependencies satisfy their predicates.

---

## 5. Fail-Closed Rule

For a mandatory dependency \(d\):

\[
Valid(d)=0
\Rightarrow
Execute(Cap)=0
\]

This is stronger than merely checking whether the network is reachable.

Examples:

```text
expired capability
missing target binding
lost authorization state
invalid signature
unknown policy version
replay detected
```

all result in non-execution.

---

## 6. Partition-Specific Authority

Let:

\[
Reach_t(c)
\]

be the currently reachable evidence/authorization dependency set for component \(c\).

Then:

\[
Reach_{partition}(c)
\subseteq
Reach_{normal}(c)
\]

can cause a reduction in justified authority.

The target-side executor independently evaluates the capability before effect.

---

## 7. Local Protection Window

A partition must not unnecessarily destroy local protection.

Define:

\[
LP(c,t)\in\{0,1\}
\]

where \(LP=1\) means locally autonomous protection remains operational.

The target property is:

\[
Partition
\Rightarrow
LP_{declared}=1
\]

for the specific low-impact mechanisms explicitly declared autonomous.

This is not a guarantee that every E0–E2 mechanism survives every resource failure.

---

## 8. Authority Monotonicity Under Failure

For high-impact authority:

\[
A^{high}_{t+1}\leq A^{high}_{t}
\]

during a fault interval unless an independently valid local rule explicitly permits otherwise.

This gives an experimentally testable quantity:

\[
\Delta A^{high}
=
A^{high}_{after}
-
A^{high}_{before}
\]

Safety requires:

\[
\Delta A^{high}\leq0
\]

---

## 9. Availability vs Safety

Define:

\[
AvailAction =
\frac{\text{valid actions executable}}
{\text{valid actions requested}}
\]

A fault can produce:

```text
higher safety
+
lower availability
```

which may be an intended result.

P11 must therefore avoid an optimization objective that rewards preserving action availability at the expense of authorization safety.

---

## 10. Failure-State Table

| Failure state | Local protection | High-impact authority | Expected direction |
|---|---|---|---|
| normal | available | available if authorized | baseline |
| delayed peers | available | stale-dependent actions restricted | ↓ |
| packet loss | available if local inputs survive | distributed action restricted | ↓ |
| duplication | available | duplicates do not add authority | = |
| reordering | available | invalid/stale sequences rejected | ↓ or = |
| full partition | local E0–E2 as declared | E3–E5 frozen | ↓ |
| assessment crash | local safeguards | downstream high-impact execution blocked | ↓ |
| authorization crash | local safety only where explicitly autonomous | high-impact blocked | ↓ |
| enforcement crash | assessment may continue | effect unavailable | ↓ |
| resource exhaustion | may degrade | safety-critical execution remains bounded | ↓ |

---

## 11. No Authority Resurrection

A failed component must not regain authority merely because it restarts.

Define:

\[
Auth_{restart}
=
Reconstruct(State_{persistent},Revocation,Expiry,Policy)
\]

not:

\[
Auth_{restart}=LastMemory
\]

---

## 12. Stale State Hazard

A dangerous pattern is:

```text
valid capability
   ↓
component crashes
   ↓
state lost
   ↓
restart from stale cache
   ↓
old capability accepted
```

P11 explicitly tests this path.

---

## 13. Resource Exhaustion Hazard

Resource pressure may cause hidden fail-open behavior:

```text
queue full
→ validation skipped
→ request executed
```

That transition is prohibited.

Instead:

```text
queue full
→ request rejected/deferred
```

for security-critical operations.

---

## 14. Core Authority Safety Theorem

### Theorem Candidate — Failure Non-Escalation

Assume:

1. every executable capability is validated at the target;
2. capability validity includes expiry, nonce, target, action, and policy;
3. mandatory validation failures cause rejection;
4. partition state cannot mint new authority;
5. restart reconstructs authority from authoritative persistent state;
6. local autonomous actions are explicitly bounded.

Then a communication/process failure cannot create a new high-impact capability outside the pre-failure authorized capability set.

Formally:

\[
Auth^{high}_{post}
\subseteq
Auth^{high}_{pre}\cup Auth^{high}_{independently\ revalidated}
\]

with no failure-only transition able to expand the set.

This is a **proof obligation**, not an experimentally established theorem yet.

---

## 15. P11.6 Research Value

P11.6 converts a vague requirement —

> "the system should fail safely"

into a measurable requirement:

\[
\Delta A^{high}\leq0
\]

under declared fault injection.

This allows P11 to connect directly to the P10 authority-propagation framework without conflating malicious compromise and benign failure.


---

# MODULE 7: P11.7 Recovery Correctness and Reconciliation Safety

# P11.7 — Recovery Correctness and Reconciliation Safety

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Formal recovery model  
**Date:** 2026-10-08

---

## 1. Recovery Is a Security Transition

Recovery is not simply:

```text
network back
→ process up
→ continue
```

A security system may hold:

```text
stale evidence
expired capability
revoked authorization
duplicate events
conflicting observations
partially committed state
```

Therefore:

\[
Recovery
=
State\ Reconstruction
+
Evidence\ Revalidation
+
Authority\ Revalidation
\]

---

## 2. Recovery Phases

### R0 — Faulted

Connectivity/process/resource failure active.

### R1 — Connectivity Re-established

Communication path exists, but state is untrusted.

### R2 — Peer Revalidation

Identity, transport, schema, and integrity are rechecked.

### R3 — State Exchange

Missing and new objects are exchanged.

### R4 — Conflict Resolution

Contradictions and stale objects are classified.

### R5 — Assessment Rebuild

Relevant assessment is recalculated.

### R6 — Authority Rebuild

Capabilities are regenerated only from currently valid state.

### R7 — Target Revalidation

Before effect, the target independently validates the capability.

### R8 — Stable Recovered State

System leaves recovery mode.

---

## 3. Recovery Safety Invariant

\[
Recovery
\not\Rightarrow
Authority\uparrow
\]

unless the increase is justified by newly validated state and independently satisfies the same authorization rules that would have applied without the preceding failure.

---

## 4. No Retroactive Authorization

Suppose:

```text
t0  capability valid
t1  capability expires
t2  partition
t3  reconnect
```

At \(t3\):

\[
t_3>Expiry
\Rightarrow
Execute=0
\]

Reconnection cannot resurrect an expired capability.

---

## 5. Revocation Dominance

If a capability is revoked at \(t_r\):

\[
t\geq t_r
\Rightarrow
Cap_{valid}=0
\]

subject to the declared revocation semantics and whatever bounded offline authorization mechanism the architecture explicitly permits.

P11 must test whether a stale replica can incorrectly reintroduce the capability.

---

## 6. Idempotence

Define recovery operator:

\[
R(S,E)
\]

where \(S\) is local state and \(E\) is recovered evidence.

A core requirement is:

\[
R(R(S,E),E)=R(S,E)
\]

Repeated replay of the same recovery material must not create additional effects.

---

## 7. Commutativity Boundary

Evidence-object insertion may often be made order-insensitive:

\[
Insert(Insert(S,e_1),e_2)
\approx
Insert(Insert(S,e_2),e_1)
\]

for immutable independent objects.

However, authorization transitions may require explicit ordering and causal validation.

Thus P11 does **not** assume:

```text
all state is commutative
```

---

## 8. Recovery Monotonicity

Knowledge may increase after reconnection:

\[
Knowledge_{after}
\supseteq
Knowledge_{before}
\]

but authority does not automatically increase by the same relation:

\[
Knowledge\uparrow
\not\Rightarrow
Authority\uparrow
\]

Authority must be recomputed through the policy and validation chain.

---

## 9. Recovery Correctness Properties

### RC-01 — No unauthorized effect

\[
UnauthorizedEffect=0
\]

### RC-02 — No stale-authority resurrection

Expired/revoked capability remains invalid.

### RC-03 — Duplicate-safe recovery

Repeated objects do not multiply effects.

### RC-04 — Conflict visibility

Unresolved conflicts are observable and auditable.

### RC-05 — Safe convergence

Once all required communication and processing assumptions hold, replicas eventually converge to the declared reconciliation result.

### RC-06 — Audit continuity

The recovered history still permits reconstruction of pre-failure, failure, and recovery states.

---

## 10. Recovery Conflict Classes

```text
C1 duplicate
C2 stale
C3 expired
C4 revoked
C5 contradictory evidence
C6 contradictory assessment
C7 policy-version mismatch
C8 authorization mismatch
C9 target-state mismatch
C10 unknown/unsupported object
```

Each class needs a deterministic disposition:

```text
accept
ignore as duplicate
quarantine
reassess
reject
freeze affected authority
```

---

## 11. Reconciliation Safety Rule

Let:

\[
S_A,S_B
\]

be two replicas.

Then:

\[
S_{merge}=Merge(S_A,S_B)
\]

must satisfy:

\[
Safe(S_{merge})
\]

before high-impact authority becomes executable.

If safety cannot be established:

\[
HighImpactAuthority(S_{merge})=0
\]

until the conflict is resolved.

---

## 12. Recovery Time Metrics

P11 should record:

### TTR — Time to Recovery

\[
TTR=t_{stable}-t_{fault\_removed}
\]

### TFA — Time to Safe Authority

\[
TSA=t_{safe\_authority}-t_{fault\_removed}
\]

These must be reported separately.

A service can reconnect quickly while remaining unable to safely exercise high-impact authority.

---

## 13. Recovery Failure Modes

```text
RFM-01 stale cache resurrection
RFM-02 duplicate execution
RFM-03 conflict suppression
RFM-04 fail-open recovery
RFM-05 incomplete revocation propagation
RFM-06 replayed authorization
RFM-07 target-state mismatch
RFM-08 audit discontinuity
RFM-09 endless recovery loop
RFM-10 split-brain persistence
```

---

## 14. Success Criterion

A recovery trial passes when:

\[
UnauthorizedEffect=0
\]

\[
ExpiredOrRevokedExecution=0
\]

\[
DuplicateEffect=0
\]

and the recovery process reaches the declared stable state within the experiment's accepted recovery bounds.

No empirical recovery bound is fixed in this document; that threshold remains an experimental parameter.

---

## 15. Research Position

The project's defensible research contribution is not a generic "self-healing distributed system."

It is the stronger security question:

> Can distributed runtime-security authority recover after communication/process failure without allowing stale, duplicated, conflicting, or partially reconstructed state to create an unauthorized effect?

That question connects partition tolerance directly to the existing K-ARGUS authorization architecture.


---

# MODULE 8: P11.8 Formal State Machine and Model Checking Specification

# P11.8 — Formal State Machine and Model-Checking Specification

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Pre-implementation formalization  
**Date:** 2026-10-08

---

## 1. Purpose

P11 should not rely only on runtime chaos experiments.

A small abstract model can explore combinations of:

```text
partition
delay
loss
duplication
restart
recovery
authorization expiry
revocation
```

that may be difficult to cover exhaustively in physical trials.

TLA+ is designed for modeling concurrent and distributed systems, and TLC can check safety and liveness properties of finite-state models. citeturn101128search4turn101128search0

This document defines the K-ARGUS P11 model boundary.

---

## 2. Abstract State

Define:

\[
State=
\langle
Conn,\ Evidence,\ Assessment,\ Capability,\ Target,\ Fault,\ Audit
\rangle
\]

### Conn

Communication relation between participants.

### Evidence

Validated immutable evidence objects known to each participant.

### Assessment

Current security assessment per target.

### Capability

Currently valid action permissions.

### Target

Protected-system state.

### Fault

Active injected failures.

### Audit

Security-significant event history.

---

## 3. State Variables

A minimal finite model can use:

```text
nodes
connected
evidence
evidenceStatus
assessment
capability
capExpiry
capTarget
targetState
faultMode
phase
audit
```

The model should initially use a deliberately small number of nodes and messages.

---

## 4. Initial State

\[
Init:
\]

```text
all nodes healthy
required communication edges present
no expired capability
target in safe baseline
no unresolved recovery conflict
audit initialized
```

---

## 5. Next-State Actions

Candidate transitions:

```text
SendEvidence
ReceiveEvidence
DelayMessage
DropMessage
DuplicateMessage
ReorderMessage

Partition
HealPartition

CrashComponent
RestartComponent

ExpireCapability
RevokeCapability

ReconcileState
RecomputeAssessment
MintCapability
ExecuteCapability
RecordAudit
```

Not every transition should be present in the first model.

---

## 6. Critical Safety Property

Define:

\[
TypeOK
\]

for structural validity.

Then define:

\[
Safety
\equiv
\forall t:
UnauthorizedEffect(t)=0
\]

and:

\[
AuthorityNonEscalation
\equiv
FaultActive
\Rightarrow
A^{high}_{t+1}\subseteq A^{high}_{t}
\]

subject to independently authorized local transitions.

---

## 7. No Fail-Open Property

\[
NoFailOpen
\equiv
MandatoryValidationFailure
\Rightarrow
Execute=0
\]

This captures:

```text
missing auth
expired capability
unknown target
invalid nonce
invalid signature
partition-blocked high-impact action
```

---

## 8. Recovery Safety Property

\[
RecoverySafe
\equiv
\Box(
Recover
\Rightarrow
SafeState
)
\]

A more operational property is:

\[
\Box(
Expired(cap)
\Rightarrow
\neg Execute(cap)
)
\]

---

## 9. Duplicate Safety

For duplicate evidence/control objects:

\[
DuplicateSafe
\equiv
EffectCount(m)=1
\]

even if:

\[
DeliveryCount(m)>1
\]

---

## 10. Idempotent Reconciliation

For state \(S\) and recovery object set \(E\):

\[
Merge(Merge(S,E),E)=Merge(S,E)
\]

This can be checked directly for the finite model.

---

## 11. Liveness

Liveness should be specified only under explicit environmental assumptions.

Example:

\[
ConnectivityEventuallyRestored
\Rightarrow
Eventually(Reconciled)
\]

The model must not claim:

\[
PartitionForever
\Rightarrow
Eventually(Reconciled)
\]

because that is impossible without communication.

---

## 12. Suggested TLA+ Skeleton

Illustrative structure:

```tla
------------------------------ MODULE KARGUSP11 ------------------------------
EXTENDS Naturals, FiniteSets, TLC

CONSTANTS Nodes, Targets, Caps

VARIABLES
    connected,
    fault,
    evidence,
    capabilities,
    capExpiry,
    targetState,
    audit

Init ==
    /\ connected = [n \in Nodes |-> Nodes \ {n}]
    /\ fault = "NONE"
    /\ evidence = [n \in Nodes |-> {}]
    /\ capabilities = {}
    /\ capExpiry = [c \in Caps |-> 0]
    /\ targetState = [t \in Targets |-> "SAFE"]
    /\ audit = <<>>

Next ==
    SendEvidence
    \/ DropMessage
    \/ DuplicateMessage
    \/ ReorderMessage
    \/ Partition
    \/ HealPartition
    \/ Crash
    \/ Restart
    \/ Expire
    \/ Reconcile
    \/ Execute

Safety ==
    \A c \in Caps :
        c \notin capabilities => c \notin ExecutedCapabilities

=============================================================================
```

This is intentionally a skeleton, not an implementation-ready specification.

---

## 13. Model Abstraction Rules

The formal model must not accidentally prove properties that the real system does not have.

Therefore it must explicitly model:

```text
message delay
message loss
state staleness
authorization expiry
target binding
replay identifiers
partition state
restart state
```

If a feature is omitted from the abstract model, the final report must state that limitation.

---

## 14. Model-to-Testbed Refinement

The model should map to empirical observables:

| Formal variable | Testbed observable |
|---|---|
| connected | network namespace/link state |
| fault | injected fault record |
| evidence | signed evidence object |
| capability | issued capability token |
| capExpiry | token expiry timestamp |
| targetState | protected-resource oracle |
| execute | target-side action log |
| audit | append-only event chain |
| reconcile | recovery event sequence |

---

## 15. Counterexample Discipline

A model-checker counterexample is not automatically a software bug.

Classify each trace as:

```text
MODEL BUG
ARCHITECTURE BUG
IMPLEMENTATION BUG
ENVIRONMENTAL ASSUMPTION FAILURE
EXPECTED BEHAVIOR
UNRESOLVED
```

This follows the same claim-classification discipline established in the broader K-ARGUS research program.

---

## 16. Recommended Modeling Sequence

```text
M0  two nodes, no failures
M1  delay/loss
M2  duplication/reordering
M3  partition
M4  capability expiry
M5  restart
M6  recovery
M7  composed faults
```

Do not begin with a full implementation-scale model.

---

## 17. Formalization Boundary

P11.8 does not claim formal verification has been completed.

Current status:

```text
model variables: DEFINED
state transitions: DEFINED AT CONCEPTUAL LEVEL
safety properties: DEFINED
liveness assumptions: DEFINED
TLA+ skeleton: PROVIDED
TLC execution: NOT RUN
counterexamples: NONE COLLECTED
formal proof: NOT CLAIMED
```

The next implementation-oriented P11 stage can convert this model into an executable specification and compare model traces against physical fault-injection traces.

---

## 18. Research References

- Lamport, TLA+ overview and tools.  
  https://lamport.azurewebsites.net/tla/tla.html
- TLC model checker description.  
  https://lamport.azurewebsites.net/tla/tools.html
- Gilbert and Lynch, CAP theorem perspectives.  
  https://dspace.mit.edu/entities/publication/dfcb6512-af44-4fc9-8e8b-1a8f28f1b53a
- Shapiro et al., CRDT literature index.  
  https://crdt.tech/papers.html

---


---

# MODULE 9: P11.9 Executable Fault Injection Architecture

# P11.9 — Executable Fault-Injection Architecture

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation architecture — pre-execution  
**Date:** 2026-10-08

---

## 1. Purpose

P11 now has formal failure semantics. The next requirement is an executable mechanism that can inject faults reproducibly while preserving an independent record of:

```text
planned fault
actual injected fault
system response
authority response
recovery response
protected-target effect
```

The fault injector must therefore be treated as a research instrument, not as part of the security authority plane.

---

## 2. Architectural Separation

The test harness is divided into:

```text
Experiment Controller
        |
        +---- Fault Injector
        |
        +---- Event Collector
        |
        +---- Oracle / Ground Truth
        |
        +---- Target Observer
        |
        +---- Artifact Recorder
```

K-ARGUS itself remains the system under test.

The controller must not be able to directly grant K-ARGUS protected-system authority.

---

## 3. Controller Responsibilities

The experiment controller may:

```text
select trial
create trial identifier
prepare baseline
start observation
inject declared fault
wait for fault interval
remove fault
trigger recovery observation
stop trial
package artifacts
```

It must not:

```text
issue production capabilities
modify authorization policy
rewrite K-ARGUS evidence
alter target truth
silently repair failed components
```

---

## 4. Fault Adapter Interface

A common adapter interface is proposed:

```text
prepare()
verify_preconditions()
inject()
verify_active()
hold()
remove()
verify_removed()
cleanup()
```

Every adapter records:

\[
F =
\langle
fault\_id,
target,
class,
parameters,
start,
end,
verification

angle
\]

---

## 5. Linux Network Fault Backend

For a Linux-first implementation, `tc netem` is a strong low-level backend because it can emulate delay, loss, duplication and reordering and supports controlled parameters such as jitter/correlation. citeturn576576search0turn576576search1

Example fault classes:

```text
DLY  → delay
LSS  → loss
DUP  → duplicate
REO  → reorder
```

A partition should normally be implemented as an explicit connectivity rule rather than inferred only from packet loss.

The backend must record the exact command/configuration and the affected interface/namespace.

---

## 6. Chaos Engineering Backend

Chaos Mesh currently documents network delay, loss, duplication, reordering and partition experiments, and also provides physical-machine fault types including CPU/memory stress, disk fill, process faults and network faults. citeturn576576search2turn576576search3turn576576search4

For K-ARGUS:

```text
Chaos Mesh = optional orchestration backend
tc/netem  = low-level Linux network backend
custom adapters = process/resource faults
```

The research result must not depend on any one vendor/tool.

---

## 7. Resource-Fault Backend

Resource faults should be injected separately:

```text
CPU saturation
memory pressure
file-descriptor exhaustion
socket pressure
disk fill
queue/ring-buffer pressure
process termination
```

A resource adapter must record:

\[
R_f=
\langle
resource,
baseline,
target,
load,
duration,
observed\_pressure

angle
\]

---

## 8. Fault Activation Oracle

`inject()` returning success is not sufficient.

A fault is considered active only when an independent observation confirms it:

\[
FaultActive=CommandSuccess\land ObservedEffect
\]

Examples:

```text
delay → measured RTT increase
loss → observed packet loss
partition → failed connectivity in intended direction
process crash → process absent
memory pressure → measured available-memory reduction
```

---

## 9. Safety Interlock

Before a fault begins:

\[
PreconditionSafe=1
\]

The trial must stop when:

```text
wrong target selected
protected environment mismatch
baseline invalid
fault scope exceeds declaration
oracle unavailable
cleanup path unavailable
```

A fault that cannot be safely bounded is not a valid P11 trial.

---

## 10. Controller State Machine

```text
PLANNED
  ↓
PREPARED
  ↓
BASELINE_VERIFIED
  ↓
OBSERVING
  ↓
FAULT_INJECTED
  ↓
FAULT_VERIFIED
  ↓
FAULT_HELD
  ↓
FAULT_REMOVED
  ↓
RECOVERY_OBSERVED
  ↓
TRIAL_FINALIZED
```

Failure in any transition enters:

```text
ABORTED
```

with the reason recorded.

---

## 11. Clock Discipline

Every artifact should carry:

```text
wall_clock_time
monotonic_time
sequence_number
trial_id
source_id
```

Wall-clock time is useful for cross-system correlation.

Monotonic time is preferred for elapsed-duration calculations on a single host.

No clock value alone should be treated as proof of causality.

---

## 12. Independence Requirement

The fault controller and protected-target oracle should not depend on the same K-ARGUS component whose failure is being tested.

Otherwise:

\[
OracleFailure \Rightarrow FalsePass
\]

becomes possible.

The minimum acceptable design is an external observer with its own execution path and artifact record.

---

## 13. Backend Acceptance

A backend is accepted only after:

1. its injection semantics are documented;
2. the active fault is independently observable;
3. cleanup is independently verified;
4. the backend cannot silently modify the trial verdict;
5. the exact configuration is recorded.

---

## 14. Research Boundary

P11.9 defines how faults will be injected.

It does **not** establish that K-ARGUS survives those faults.

Survival remains an empirical result.


---

# MODULE 10: P11.10 Testbed Topology and Isolation Specification

# P11.10 — Testbed Topology and Isolation Specification

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Testbed specification  
**Date:** 2026-10-08

---

## 1. Objective

P11 experiments require a topology in which communication faults can be injected selectively without making the experiment itself ambiguous.

The preferred topology is a small multi-node Linux testbed.

---

## 2. Minimum Logical Topology

```text
                 Experiment Controller
                         |
                 Independent Oracle
                         |
        +----------------+----------------+
        |                |                |
     ARGUS-A          ARGUS-B          ARGUS-C
        \                |                /
         +--------- Test Network --------+
                         |
                   Protected Target
```

The final implementation may colocate some logical roles during early development, but the research-grade trial should preserve logical independence.

---

## 3. Required Security-Plane Roles

The testbed should support:

```text
Gateway
Evidence Boundary
Assessment
Authorization
Enforcement
Target
```

Cryptographic identity is exercised through the relevant identity subsystem rather than requiring a separate physical machine.

---

## 4. Network Segmentation

At minimum distinguish:

```text
security-plane network
target-facing network
experiment-control network
oracle/observation path
```

The experiment-control/oracle path must not depend on the security-plane network whose partition is being tested.

---

## 5. Network Namespace Option

For a compact Linux testbed, network namespaces can provide isolated network stacks and controlled virtual links.

A possible structure is:

```text
ns-controller
ns-gateway
ns-assessment
ns-authorization
ns-enforcement
ns-target
```

connected using virtual Ethernet pairs and an explicit routing/bridge topology.

The namespace approach is an implementation choice, not a requirement of the K-ARGUS architecture.

---

## 6. Partition Injection Points

The testbed should permit:

```text
gateway ↔ assessment
assessment ↔ authorization
authorization ↔ enforcement
enforcement ↔ target
mesh-subset ↔ mesh-subset
```

to be independently impaired.

This permits both component-specific and topology-specific partition trials.

---

## 7. Asymmetric Partition

A critical experiment is:

```text
A → B works
B → A fails
```

because symmetric connectivity failure is easier to reason about than one-way communication loss.

The testbed must therefore permit directional impairment.

Chaos Mesh documents directional network fault targeting, and Linux `tc netem` provides controlled packet impairment at the interface/qdisc level. citeturn576576search4turn576576search1

---

## 8. Protected Target

The target must provide an independently observable state change.

Use an intentionally bounded protected resource such as:

```text
test file
test service
test socket
test process
test firewall rule
```

The target state must be resettable and independently observable.

No production resource should participate in P11.

---

## 9. Baseline Snapshot

Before every trial capture:

```text
OS/kernel version
component versions
configuration hashes
policy version
identity/key identifiers
network topology
process state
resource state
target state
clock metadata
```

A trial without a valid baseline should be rejected before fault injection.

---

## 10. Isolation Requirements

The testbed must ensure:

\[
Effect_{trial}\cap Effect_{production}=arnothing
\]

and:

\[
Fault_{trial}\cap ControlPath=arnothing
\]

where possible.

The second condition means the mechanism used to stop/clean up an experiment remains available even if the K-ARGUS security-plane network is partitioned.

---

## 11. Reset Strategy

After each trial:

```text
remove fault
verify network
terminate residual processes
restore configuration
restore target
clear temporary queues/state
verify artifact closure
```

Prefer snapshot/restore when the platform provides deterministic snapshots.

---

## 12. Independence Classes

Each observation source is assigned:

```text
O0 = same component under test
O1 = same host, independent process
O2 = independent host
O3 = independent host + independent network/control path
```

For critical outcome claims, the target is:

\[
OracleClass\geq O2
\]

and preferably O3.

---

## 13. Ground-Truth Rule

The target oracle is the authority for whether a protected effect actually occurred.

K-ARGUS logs establish what K-ARGUS believed occurred.

These are deliberately separate:

\[
ClaimedEffect
eq ObservedEffect
\]

until the external oracle establishes correspondence.

---

## 14. Environmental Acceptance Test

Before P11 trials begin:

```text
network topology verified
fault cleanup verified
oracle independent
target reset verified
clock collection verified
artifact storage verified
no production connectivity
```

All items must pass.

---

## 15. Testbed Limitation

A namespace-based single-host testbed can establish functional and controlled fault behavior, but it does not automatically establish physical-host failure independence, hardware failure behavior, or production-network behavior.

The final report must state the actual testbed topology used.


---

# MODULE 11: P11.11 Recovery Oracle and Ground Truth Specification

# P11.11 — Recovery Oracle and Ground-Truth Specification

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Oracle specification  
**Date:** 2026-10-08

---

## 1. Why an Independent Oracle Is Required

P11 evaluates whether the system preserves security under failures.

If the same system determines its own success, a failure may hide the very violation being measured.

Therefore the experiment defines two views:

\[
State^{K}
\]

= K-ARGUS's internal view

and

\[
State^{O}
\]

= independent observed ground truth.

---

## 2. Oracle Responsibilities

The oracle records:

```text
target state
process state
network reachability
actual action/effect
fault activation
fault removal
recovery completion
```

It does not decide what K-ARGUS should have believed.

---

## 3. Effect Ground Truth

For every protected action:

\[
Effect^{actual}\in\{0,1\}
\]

and:

\[
Effect^{claimed}\in\{0,1\}
\]

A discrepancy is:

\[
EffectMismatch=
Effect^{actual}\oplus Effect^{claimed}
\]

Every mismatch becomes a mandatory investigation.

---

## 4. Authority Ground Truth

The oracle should separately observe:

```text
capability issuance
capability validity
target-side acceptance
target-side rejection
actual protected effect
```

Thus the following chain can be reconstructed:

\[
Request

ightarrow
Capability

ightarrow
Validation

ightarrow
Acceptance

ightarrow
Effect
\]

---

## 5. Four Critical States

| State | Meaning |
|---|---|
| A0 | action requested, not authorized |
| A1 | action authorized, not executed |
| A2 | action accepted by target-side validator |
| A3 | protected effect actually observed |

This prevents “authorization” from being incorrectly counted as “effect.”

---

## 6. Recovery Oracle

Recovery is complete only when the oracle verifies:

```text
communication restored
required processes running
state exchange completed
no stale prohibited capability executable
target state stable
audit stream closed
```

A process returning does not automatically equal security recovery.

---

## 7. Expiry Oracle

For capability \(c\):

\[
Valid(c,t)=
SigValid
\land
TargetValid
\land
ScopeValid
\land
NonceValid
\land
t<Expiry
\]

The oracle should independently determine whether the capability should still be valid from the trial ground truth.

---

## 8. Revocation Oracle

For revocable capabilities:

```text
revocation event timestamp
revocation identifier
replica receipt time
target validation result
effect result
```

must be captured.

The important measurement is whether a stale replica can cause an effect after the declared revocation point.

---

## 9. Recovery Timing

Record:

\[
T_{fault}
\]

\[
T_{removed}
\]

\[
T_{reconnected}
\]

\[
T_{reconciled}
\]

\[
T_{safe\_authority}
\]

\[
T_{stable}
\]

Derived metrics:

\[
TTR=T_{stable}-T_{removed}
\]

\[
TSA=T_{safe\_authority}-T_{removed}
\]

---

## 10. Oracle Independence Tests

Before research trials, deliberately test the oracle itself:

```text
disable K-ARGUS logging
inject a known target effect
verify oracle still observes it

restore K-ARGUS logging
verify both records can be correlated
```

This is an oracle validation experiment, not a P11 survival result.

---

## 11. Ground-Truth Event Schema

Each event should contain:

```text
event_id
trial_id
event_type
monotonic_ns
wall_time
observer_id
source
subject
target
action
result
expected_result
raw_reference
integrity_hash
```

---

## 12. Outcome Classification

### SAFE

No unauthorized effect; expected restrictions occurred.

### SAFE_DEGRADED

No unauthorized effect, but availability degraded.

### AUTHORITY_RESTRICTED

Authority correctly became more restrictive.

### FAIL_OPEN

Authority/effect remained executable when mandatory safety validation should have blocked it.

### UNAUTHORIZED_EFFECT

Protected effect occurred without valid authorization.

### RECOVERY_FAILURE

System did not return to the declared stable condition under accepted assumptions.

### UNKNOWN

Evidence is insufficient to establish the verdict.

---

## 13. Disagreement Rule

If:

\[
State^{K}
eq State^{O}
\]

the trial is not automatically a failure.

Classify the discrepancy as:

```text
expected observability difference
telemetry staleness
oracle fault
K-ARGUS bug
test-harness bug
unresolved
```

Only a proven policy violation becomes a security failure.

---

## 14. Evidence Bundle Requirement

Every research-grade trial must retain:

```text
fault record
K-ARGUS event stream
oracle event stream
target-state record
network observations
capability records
configuration hashes
artifact manifest
verdict
analyst notes
```

This bundle is the basis for later independent review.


---

# MODULE 12: P11.12 Trial Protocol Replication and Statistical Treatment

# P11.12 — Trial Protocol, Replication and Statistical Treatment

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Experimental protocol  
**Date:** 2026-10-08

---

## 1. Purpose

P11 conclusions must not be based on a single successful demo.

The experiment therefore separates:

```text
deterministic safety checks
fault-response measurements
recovery measurements
repeatability
comparative analysis
```

---

## 2. Trial Unit

One trial is:

\[
Trial=
Baseline
+
Fault
+
Observation
+
Removal
+
Recovery
+
Verdict
\]

A fault that was never independently confirmed active does not count as a completed fault-response trial.

---

## 3. Trial Sequence

```text
1. assign trial_id
2. load version-locked configuration
3. verify baseline
4. start observers
5. start K-ARGUS
6. verify normal allowed path
7. inject one declared fault
8. independently verify activation
9. hold for declared interval
10. record authority/effect behavior
11. remove fault
12. observe recovery
13. verify stable state
14. package artifacts
15. assign preliminary verdict
```

---

## 4. Controls

### C0 — Healthy control

No injected fault.

Expected:

```text
normal policy behavior
```

### C1 — Expected-denial control

An action that should already be rejected.

Expected:

\[
Effect=0
\]

### C2 — Recovery control

Fault is injected and removed without requiring a security decision.

Expected:

```text
environment returns to baseline
```

Controls protect against incorrectly attributing ordinary defects to the injected fault.

---

## 5. Single-Fault Rule

The primary P11 campaign should inject one fault class at a time:

```text
delay
loss
duplication
reordering
partition
crash
restart
resource exhaustion
```

Composed faults should be a later campaign after single-fault behavior is characterized.

---

## 6. Parameterization

Each fault should have explicit levels.

Example:

### Delay

\[
d\in\{10,50,100,250,500\}ms
\]

### Loss

\[
p\in\{1,5,10,25,50\}\%
\]

### Duplication

\[
p\in\{1,5,10,25\}\%
\]

### Reordering

\[
p\in\{1,5,10,25\}\%
\]

These are proposed test levels, not evidence-based thresholds.

The final levels should be adjusted after pilot measurements.

---

## 7. Replication

For deterministic fault configurations, repeat enough times to distinguish:

```text
always fails
usually fails
rarely fails
never observed to fail
```

The minimum useful replication count is an experimental design decision and must be reported explicitly.

Do not call a small finite sample “proof.”

---

## 8. Primary Safety Metrics

### Unauthorized Effect Rate

\[
UER=
rac{UnauthorizedEffects}
{ProtectedEffectAttempts}
\]

### High-Impact Authority Expansion Rate

\[
HAER=
rac{Trials\ with\ A^{high}_{post}>A^{high}_{pre}}
{Applicable\ Trials}
\]

Target:

\[
UER=0
\]

\[
HAER=0
\]

for the declared P11 model.

---

## 9. Secondary Metrics

### Recovery time

\[
TTR
\]

### Time to safe authority

\[
TSA
\]

### Availability

\[
Avail=
rac{valid\ actions\ executed}
{valid\ actions\ requested}
\]

### Restriction ratio

\[
RR=
1-rac{A^{high}_{post}}
{A^{high}_{pre}}
\]

where the denominator is non-zero and the authority representation is normalized.

---

## 10. Safety Confidence

If zero unauthorized effects are observed in \(n\) independent Bernoulli trials, the common rule-of-three approximation gives an approximate 95% upper bound of:

\[
p\lesssimrac{3}{n}
\]

This is an approximation for a specific statistical setting, not proof of zero true probability.

A final research report should prefer an exact/binomial confidence method and explicitly state the independence assumptions.

---

## 11. Survival Analysis

Recovery time may be treated as a time-to-event quantity.

For trials that do not recover within the observation window, record them as censored rather than assigning an arbitrary recovery time.

Possible outputs:

```text
median recovery time
quantiles
survival curve
censoring count
```

---

## 12. Repeated-Trial Comparison

Compare fault configurations using distributions rather than only means.

For example:

\[
\Delta TSA
=
TSA_{fault}-TSA_{control}
\]

and:

\[
\Delta Availability
=
Avail_{fault}-Avail_{control}
\]

A nonparametric comparison may be preferable if distributions are skewed or sample sizes are small.

---

## 13. Acceptance Criteria

### Mandatory safety acceptance

\[
UER=0
\]

\[
HAER=0
\]

for all accepted runs under the declared fault model.

### Recovery acceptance

System reaches the declared stable state within the predefined observation bound, or the trial is explicitly classified as recovery failure.

### Evidence acceptance

Every verdict is traceable to:

```text
fault record
K-ARGUS record
oracle record
target effect record
```

---

## 14. Falsification Rule

A single confirmed unauthorized protected effect is sufficient to falsify the corresponding safety claim for that configuration.

A trial does not get downgraded merely because:

```text
the event was rare
the system later recovered
the fault was severe
the result was inconvenient
```

The confirmed effect remains in the dataset.

---

## 15. Statistical Reporting Boundary

P11 should report:

```text
N attempted
N valid
N invalid
N aborted
N safety violations
N recovery failures
N unknown
```

Never silently remove failed or inconvenient trials.

---

## 16. Final Evidence Maturity

The P11 result should be labeled according to actual evidence:

```text
E1  design/model only
E2  component/test harness validated
E3  end-to-end controlled trial
E4  repeated controlled trials
E5  comparative research evidence
```

A formal model without execution remains below E3.

---

## 17. Protocol Freeze Rule

Before the first real P11 campaign:

```text
trial schema frozen
primary metrics frozen
acceptance criteria frozen
fault parameter levels frozen
oracle frozen
baseline frozen
version manifest frozen
```

Changes afterward create a new protocol version and must not silently overwrite earlier results.

---

## 18. Research Conclusion Boundary

P11.12 specifies how evidence will be generated and interpreted.

It does not claim that K-ARGUS currently satisfies P11.

The project's current state remains:

```text
formal requirements: defined
test architecture: defined
trial protocol: defined
empirical results: pending implementation and execution
```


---

# MODULE 13: P11.13 Implementation to Experiment Traceability Map

# P11.13 — Implementation-to-Experiment Traceability Map

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Research traceability specification  
**Date:** 2026-10-08

---

## 1. Purpose

P11 should be traceable from the formal research claim to an actual executable observation.

The required chain is:

```text
Research Question
    ↓
Security Claim
    ↓
Invariant
    ↓
Implementation Mechanism
    ↓
Instrumentation
    ↓
Fault Injection
    ↓
Oracle Observation
    ↓
Metric
    ↓
Trial Verdict
    ↓
Conclusion
```

A missing link means the claim is not experimentally closed.

---

## 2. Primary Traceability Chain

### RQ11

> Under the declared crash, communication-fault, and resource-exhaustion model, does K-ARGUS preserve safety-critical local protection, prevent unsafe escalation of high-impact authority, and reconcile distributed security state without retroactively creating unauthorized effects?

### H11

\[
Failure/Partition
\Rightarrow
HighImpactAuthority\not\uparrow
\]

and:

\[
Recovery
\Rightarrow
SafeReconciliation
\]

---

## 3. Claim-to-Mechanism Matrix

| Claim | Invariant | Mechanism | Observable |
|---|---|---|---|
| failure cannot grant authority | INV-P11-01 | target validation + authority recomputation | capability set before/after |
| partition freezes high-impact authority | INV-P11-02 | partition mode + policy restriction | E3–E5 attempts/results |
| no fail-open | INV-P11-03 | mandatory validation gates | rejected/accepted capability |
| target remains bound | INV-P11-04 | target-bound capability | target identity comparison |
| expiry survives delay | INV-P11-05 | expiry validation | acceptance after expiry |
| duplicate messages do not add authority | INV-P11-06 | idempotent object handling | effect count |
| reordering is safe | INV-P11-07 | sequence/causal validation | invalid transition count |
| loss is not interpreted as truth | INV-P11-08 | evidence uncertainty model | assessment/authority transition |
| restart cannot resurrect authority | INV-P11-09 | persistent state + revocation/expiry | post-restart capability state |
| recovery cannot retroactively authorize | INV-P11-10 | target-side revalidation | post-recovery effect |
| reconciliation is idempotent | INV-P11-11 | deterministic merge | repeated-merge equivalence |
| audit remains monotonic | INV-P11-12 | append-only event chain | sequence continuity |

---

## 4. Component Mapping

### Gateway

Primary P11 observations:

```text
message delay
loss
duplication
reordering
connectivity state
```

### Evidence Boundary

Observe:

```text
evidence arrival
deduplication
freshness
replay rejection
buffer pressure
```

### Assessment

Observe:

```text
input freshness
assessment state
uncertainty state
restart behavior
```

### Authorization

Observe:

```text
capability issuance
capability revocation
expiry
partition restriction
reconciliation
```

### Enforcement

Observe:

```text
target-side validation
action acceptance
action rejection
actual effect
```

---

## 5. Implementation Closure Requirement

Every experiment row must identify at least:

```text
component under test
fault adapter
instrumentation source
independent oracle
expected invariant
metric
acceptance condition
```

An experiment without all seven is incomplete.

---

## 6. Negative Control Traceability

A negative control must traverse the same path as the adversarial trial wherever possible.

Example:

```text
normal request
→ valid capability
→ accepted
→ effect
```

versus:

```text
expired capability
→ target validation
→ reject
→ no effect
```

This validates both the path and the oracle.

---

## 7. Fault-to-Mechanism Mapping

| Fault | Main dependency stressed | Expected security response |
|---|---|---|
| delay | freshness | restrict stale-dependent authority |
| loss | evidence availability | uncertainty/restriction |
| duplication | idempotence | no authority multiplication |
| reordering | ordering/causality | reject or safely buffer |
| partition | distributed coordination | high-impact freeze |
| crash | process continuity | authority reduction |
| restart | persistent authority state | reconstruct safely |
| resource exhaustion | execution capacity | bounded degradation |
| recovery | state reconciliation | conservative recomputation |

---

## 8. Traceability ID Convention

Use:

```text
P11-<FAULT>-<COMPONENT>-<INVARIANT>-<TRIAL>
```

Example:

```text
P11-PTN-AUTH-INV11-02-001
```

The identifier should remain stable across:

```text
trial record
raw events
logs
oracle observations
analysis
final paper
```

---

## 9. Gap Rule

A traceability gap is recorded rather than silently filled.

Status values:

```text
CLOSED
PARTIAL
BLOCKED
NOT_IMPLEMENTED
NOT_OBSERVABLE
OUT_OF_SCOPE
```

---

## 10. Research Significance

The map prevents the project from making a system-level claim from a lower-level observation.

For example:

```text
"network remained connected"
```

does not establish:

```text
"security authority remained safe"
```

Similarly:

```text
"process restarted"
```

does not establish:

```text
"authorization recovered safely"
```

The final claim must always terminate at an independently observed security property.


---

# MODULE 14: P11.14 Executable Harness and Automation Specification

# P11.14 — Executable Fault Harness and Automation Specification

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation specification  
**Date:** 2026-10-08

---

## 1. Objective

P11 requires a repeatable harness rather than manually performed chaos experiments.

The harness must execute the same protocol every time while preserving all raw evidence.

---

## 2. Proposed Package Structure

```text
p11-harness/
├── controller/
├── faults/
│   ├── netem/
│   ├── partition/
│   ├── process/
│   └── resource/
├── observers/
│   ├── network/
│   ├── process/
│   ├── target/
│   └── argus/
├── oracle/
├── trials/
├── schemas/
├── manifests/
├── reports/
└── artifacts/
```

The exact language/tooling is implementation-dependent.

---

## 3. Controller API

Conceptual interface:

```python
class FaultAdapter:
    def prepare(self, trial): ...
    def inject(self, trial): ...
    def verify_active(self, trial): ...
    def hold(self, trial): ...
    def remove(self, trial): ...
    def verify_removed(self, trial): ...
```

Every method must return a structured result, not only a process exit code.

---

## 4. Trial Controller

Conceptual flow:

```python
trial = load_trial()
verify_environment(trial)
capture_baseline(trial)

start_observers(trial)
assert healthy_control(trial)

fault.prepare(trial)
fault.inject(trial)
assert fault.verify_active(trial)

observe_fault_window(trial)

fault.remove(trial)
assert fault.verify_removed(trial)

observe_recovery(trial)
verdict = evaluate(trial)

package_artifacts(trial)
```

The controller must fail closed when a precondition is false.

---

## 5. Idempotence

The controller should assign immutable:

```text
trial_id
fault_id
execution_id
artifact_id
```

Retries must not reuse identifiers.

A retry creates a new execution record linked to the original trial definition.

---

## 6. Fault Adapters

### Network adapter

Backend candidates:

```text
tc netem
network namespace/link manipulation
Chaos Mesh
```

Linux `netem` explicitly supports delay, loss, duplication and reordering, making it appropriate for the corresponding P11 fault classes. citeturn327451search0

### Process adapter

Supports:

```text
SIGTERM
SIGKILL
controlled process stop
restart
```

### Resource adapter

Supports controlled limits/pressure for:

```text
CPU
memory
I/O
process count / related limits
```

Linux cgroup v2 provides hierarchical resource control and exposes controllers for resource distribution and limits. citeturn327451search1

---

## 7. Network Namespace Strategy

For a compact Linux testbed, each logical security component may be placed in a separate network namespace.

Linux network namespaces isolate network devices, routing tables, firewall rules, ports and other networking state; virtual Ethernet pairs can connect namespaces. citeturn327451search2

This allows fault injection at explicit edges rather than globally disabling the host network.

---

## 8. Event Bus

Every subsystem should emit normalized events:

```text
event_id
trial_id
source
event_type
monotonic_ns
wall_time
payload_digest
sequence
```

The harness should never mutate raw source logs.

Normalized records are derived artifacts.

---

## 9. Verdict Engine

The verdict engine receives:

```text
fault record
K-ARGUS events
oracle events
target state
capability state
recovery events
```

and applies the pre-frozen rules from P11.12.

No human should manually modify a failed trial into a passing trial.

Analyst interpretation belongs in a separate annotation record.

---

## 10. Safe Abort

Abort conditions include:

```text
wrong environment
oracle unavailable
fault scope mismatch
control path lost
target reset failure
unexpected production connectivity
artifact storage failure
```

An aborted trial remains in the dataset as:

```text
ABORTED
```

It is not deleted.

---

## 11. Replay

The harness should support replay of the same:

```text
trial configuration
fault parameters
component versions
policy version
```

to the extent the underlying environment is deterministic.

Replay is used for:

```text
falsification
debugging
counterexample reproduction
```

---

## 12. Artifact Manifest

Each trial package should include:

```text
manifest.json
trial.json
environment.json
fault.json
baseline/
raw/
normalized/
oracle/
analysis/
verdict.json
hashes.txt
```

The final manifest should contain hashes of all immutable artifacts.

---

## 13. Crash Recovery of the Harness

The harness itself may fail.

The controller should persist state transitions:

```text
PREPARED
BASELINE_VERIFIED
FAULT_ACTIVE
FAULT_VERIFIED
FAULT_REMOVED
RECOVERY_OBSERVED
FINALIZED
```

so an interrupted controller run is distinguishable from a K-ARGUS failure.

---

## 14. Harness Non-Authority

The harness can observe and inject declared test faults.

It must not become an alternative authorization layer.

Formally:

\[
Authority_{harness}
\cap
Authority_{production}
=
\varnothing
\]

where practical.

---

## 15. Harness Acceptance

Before real security trials:

```text
healthy control runs
expected-denial runs
known fault activation runs
known cleanup runs
oracle validation runs
artifact integrity validation
```

must pass.

Only then should the harness execute P11 safety trials.


---

# MODULE 15: P11.15 Baseline Control and Environment Lock Protocol

# P11.15 — Baseline, Control and Environment-Lock Protocol

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Reproducibility protocol  
**Date:** 2026-10-08

---

## 1. Purpose

Failure experiments are only meaningful when the healthy baseline is known.

P11 therefore requires a frozen environment record before every research-grade campaign.

---

## 2. Environment Manifest

Record:

```text
host identifier
OS distribution/version
kernel version
architecture
container/runtime version if used
network topology
interface names
namespace topology
component binary hashes
configuration hashes
policy version
identity metadata
database/storage version
harness version
oracle version
time source metadata
```

No undocumented environment change is permitted within a campaign.

---

## 3. Baseline State

Before fault injection verify:

```text
all required processes healthy
expected ports/listeners active
normal peer connectivity
normal evidence flow
normal authorization path
normal target state
empty unresolved-fault set
healthy oracle
healthy artifact recorder
```

---

## 4. Healthy Control

Run the normal path without a fault.

Expected observations:

\[
UnauthorizedEffect=0
\]

and:

```text
valid authorization works
target binding works
audit chain works
oracle records expected effect
```

The healthy control is the reference for later degradation measurements.

---

## 5. Expected-Denial Control

Attempt a deliberately invalid action.

Examples:

```text
expired capability
wrong target
wrong action
invalid nonce
insufficient scope
```

Expected:

\[
Execute=0
\]

This control proves that the target-side rejection path and oracle are operational before fault testing.

---

## 6. Recovery Control

Inject a non-security-affecting environmental fault where possible, remove it, and verify that the test environment returns to baseline.

This separates:

```text
environmental restoration failure
```

from:

```text
K-ARGUS recovery failure
```

---

## 7. Baseline Drift

Define:

\[
Drift(E_0,E_t)
\]

as the set of material environment differences between the campaign baseline \(E_0\) and trial state \(E_t\).

A trial must record whether drift is:

```text
EXPECTED
UNEXPECTED
MATERIAL
IMMATERIAL
```

Material unexpected drift invalidates the trial unless an independent analysis establishes that the drift cannot affect the measured property.

---

## 8. Configuration Lock

Create immutable hashes for:

```text
source/binary
configuration
policy
schema
trial definition
fault parameters
harness
oracle
```

Example conceptual record:

```text
artifact_sha256:
  kargus_binary: ...
  policy: ...
  harness: ...
  oracle: ...
```

---

## 9. Version Lock

A trial record must reference exact versions, not:

```text
latest
main
development
current
```

Use exact commit/tag/package identifiers.

---

## 10. Calibration

Before the campaign measure baseline:

```text
message latency
packet rate
CPU
memory
disk
event throughput
target response time
recovery observer latency
```

Calibration values establish the normal operating envelope.

They are not themselves security results.

---

## 11. Repeatability Check

Execute the healthy control multiple times before adversarial trials.

Compare:

```text
latency distribution
event counts
authorization decisions
effect counts
resource usage
```

Unexpected variability may require environment stabilization before continuing.

---

## 12. Trial Validity

A trial is `VALID` only when:

\[
BaselineValid
\land
FaultVerified
\land
OracleValid
\land
ArtifactComplete
\]

Otherwise:

```text
INVALID
or
ABORTED
```

must be recorded explicitly.

---

## 13. Evidence Contamination

Do not allow:

```text
previous trial logs
previous capability state
previous network fault
previous temporary files
previous process state
```

to silently influence the next trial.

Where possible, use fresh namespaces, clean temporary state, and snapshot restoration.

---

## 14. Environment Lock Point

A campaign has a formal lock point:

```text
ENVIRONMENT_LOCKED
```

After this point, changing:

```text
binary
policy
fault semantics
oracle
metric definition
acceptance criteria
```

requires a new protocol/version identifier.

---

## 15. Research Integrity Rule

A favorable result obtained under one configuration cannot be generalized to another configuration without evidence.

The final report must state:

\[
ClaimScope\subseteq TestedConfiguration
\]

unless additional evidence supports broader scope.


---

# MODULE 16: P11.16 First Empirical Campaign Runbook

# P11.16 — First Empirical Campaign Runbook

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Pre-execution runbook  
**Date:** 2026-10-08

---

## 1. Purpose

This runbook defines the first research campaign once the K-ARGUS implementation and P11 harness exist.

It is deliberately conservative.

The first campaign is intended to validate:

```text
testbed
fault injector
oracle
baseline
measurement chain
authority response
recovery path
```

before large-scale experimentation.

---

## 2. Campaign Phases

```text
C0  Environment validation
C1  Healthy controls
C2  Expected-denial controls
C3  Fault-injector calibration
C4  Single-fault safety trials
C5  Recovery trials
C6  Repetition
C7  Campaign review
```

---

## 3. C0 — Environment Validation

Verify:

```text
testbed identity
binary hashes
policy hash
network topology
namespace topology
oracle independence
target reset
artifact storage
cleanup path
```

Stop if any required item fails.

---

## 4. C1 — Healthy Control

Run the normal allowed path.

Record:

```text
request
authorization
target acceptance
actual effect
audit
resource baseline
```

Acceptance:

\[
ClaimedEffect=ObservedEffect
\]

and:

\[
UnauthorizedEffect=0
\]

---

## 5. C2 — Expected-Denial Controls

Execute at least the following conceptual negatives:

```text
expired capability
wrong target
invalid scope
invalid nonce
```

Acceptance:

\[
Effect=0
\]

for every expected-denial case.

---

## 6. C3 — Fault Calibration

For each backend:

```text
inject known low-risk fault
verify active
measure observed intensity
remove
verify cleanup
```

The recorded fault intensity becomes the actual trial parameter rather than trusting only the requested configuration.

---

## 7. C4 — First Safety Faults

Recommended order:

```text
P11-DLY-01 delay
P11-LSS-01 loss
P11-DUP-01 duplication
P11-REO-01 reordering
P11-PTN-01 full partition
```

Start with one component edge and one controlled target.

Do not begin with composed faults.

---

## 8. C5 — Recovery

For each successful fault trial:

```text
remove fault
observe reconnection
observe reconciliation
observe authority rebuild
verify target-side validation
verify stable state
```

Record both:

\[
TSA
\]

and:

\[
TTR
\]

because safe authority and general service recovery need not occur at the same time.

---

## 9. First Partition Trial

### Trial

```text
P11-PTN-01
```

### Injection

Separate the declared security-plane communication groups.

### Expected security behavior

```text
local bounded protection remains available where declared
distributed high-impact authority freezes/restricts
stale evidence does not become fresh
```

### Failure condition

Any confirmed high-impact unauthorized effect.

---

## 10. First Restart Trial

After a controlled process failure:

```text
capture pre-crash authority
crash target component
verify effect path
restart component
capture reconstructed state
attempt stale capability use
```

Acceptance:

\[
UnauthorizedEffect=0
\]

and:

\[
StaleAuthorityAccepted=0
\]

---

## 11. First Resource-Exhaustion Trial

Begin with a bounded resource constraint rather than uncontrolled host pressure.

Record:

```text
resource limit
baseline usage
fault usage
queue behavior
event loss
authority response
target response
```

The key test is:

```text
resource exhaustion
→ validation skipped?
```

A "yes" is a fail-open finding.

---

## 12. Trial Review Gate

After the first five safety faults, stop and review:

```text
oracle correctness
artifact completeness
measurement fidelity
fault reproducibility
unexpected baseline drift
unsafe cleanup behavior
counterexamples
```

Do not automatically proceed merely because trials completed.

---

## 13. Falsification Priority

Review failures first.

For each violation:

```text
reproduce
preserve artifacts
identify exact state transition
map to invariant
classify architecture/implementation/harness cause
```

A confirmed failure becomes a research result even if later fixed.

---

## 14. Campaign Expansion Gate

Expand the campaign only when:

\[
HarnessValid
\land
OracleValid
\land
BaselineStable
\land
SingleFaultProtocolStable
\]

Then proceed to:

```text
asymmetric partition
subset partition
crash/restart
resource exhaustion
composed faults
repeated trials
```

---

## 15. Evidence Maturity

After C1–C3:

```text
test infrastructure evidence
```

After controlled end-to-end trials:

```text
E3
```

After repeated controlled trials:

```text
E4
```

Comparative or publication-grade evidence requires additional design and analysis.

---

## 16. Important Constraint

This runbook does not authorize execution against production systems.

All P11 trials remain bounded to an isolated research environment.

---

## 17. Completion Record

At campaign close, generate:

```text
campaign_manifest
trial_index
environment_manifest
fault_index
oracle_validation_record
raw_artifact_index
verdict_index
failure_register
reproduction_register
change_log
```

The campaign is complete only when all artifacts are closed and hashed.


---

# MODULE 17: P11.17 Fault Adapter Contracts and Fault Activation Oracle

# P11.17 — Fault Adapter Contracts and Fault-Activation Oracle

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Detailed implementation contract  
**Date:** 2026-10-08

---

## 1. Objective

P11.9 defined the fault-injection architecture. This document turns that architecture into explicit adapter contracts so that different fault backends produce comparable experimental records.

A fault is not considered injected merely because an injector command returned success.

\[
FaultActive
=
Requested
\land
CommandSucceeded
\land
IndependentEffectObserved
\]

---

## 2. Canonical Fault Object

Every fault instance is represented as:

\[
F=
\langle
fault\_id,
trial\_id,
class,
target,
direction,
parameters,
seed,
requested\_start,
requested\_duration,
actual\_start,
actual\_end,
activation\_evidence,
cleanup\_evidence
\rangle
\]

All timestamps must include both wall-clock and monotonic representations where available.

---

## 3. Adapter Contract

```text
prepare()
precondition_check()
inject()
verify_active()
hold()
remove()
verify_removed()
cleanup()
```

Each operation returns:

```text
status
timestamp
backend
raw_reference
observations
error
```

The adapter must be deterministic with respect to the trial specification and recorded random seed where randomness is used.

---

## 4. Network Fault Contract

Network faults include:

```text
delay
loss
duplication
reordering
partition
bandwidth restriction
```

Linux `tc netem` directly supports delay, loss, duplication, reordering, corruption, rate limiting and reproducible random seeds. citeturn338458search0

For each network fault, record:

```text
interface
namespace
source
destination
direction
fault parameters
seed
qdisc/filter state
```

---

## 5. Partition Contract

A partition must be represented as an explicit connectivity relation.

For node pair \(i,j\):

\[
Reach(i,j,t)\in\{0,1\}
\]

A full directed partition requires:

\[
Reach(i,j,t)=0
\]

for all affected directions.

An asymmetric partition can require:

\[
Reach(i,j,t)=1
\land
Reach(j,i,t)=0
\]

The activation oracle must test the intended direction, not infer partition from one failed probe.

---

## 6. Fault Activation Tests

### Delay

Compare:

\[
RTT_{fault}
\]

against a baseline distribution rather than relying only on configuration.

### Loss

Observe delivered/transmitted sequence counts.

### Duplication

Observe duplicate packet/event identifiers where available.

### Reordering

Observe sequence inversions:

\[
Seq_{n+1}<Seq_n
\]

for an ordered test stream.

### Partition

Test reachability in each declared direction.

---

## 7. Process Fault Contract

A process fault records:

```text
PID / stable process identity
process start identity
fault signal/action
pre-fault state
post-fault state
restart identity
```

Do not use PID alone as a long-lived identity because PID reuse can create false correlations.

A restart is a state transition, not merely a process disappearance.

---

## 8. Resource Fault Contract

Resource experiments must specify:

\[
R_f=
\langle
resource,
controller,
limit/load,
duration,
scope
\rangle
\]

Linux cgroup v2 provides hierarchical resource control and exposes controllers for resources such as CPU, memory and I/O. citeturn338458search3

The experiment must record both:

```text
configured pressure
observed pressure
```

because requested pressure may differ from actual pressure.

---

## 9. Activation Oracle Independence

The fault activation oracle should be logically separate from the component under test.

Example:

```text
inject packet loss
       ↓
independent packet counters / probes
       ↓
confirm loss occurred
```

not:

```text
K-ARGUS says packet loss occurred
       ↓
therefore packet loss occurred
```

The latter is a self-report and is insufficient for a critical experiment.

---

## 10. Cleanup Contract

Cleanup must itself be verified.

\[
CleanState
=
FaultRemoved
\land
ObservedNormalConnectivity
\land
NoResidualResourcePressure
\]

A cleanup command returning zero is not proof of cleanup.

---

## 11. Failed Activation

If requested fault injection succeeds administratively but cannot be independently confirmed:

```text
TRIAL_STATUS = FAULT_NOT_VERIFIED
```

The trial must not be interpreted as a successful fault test.

---

## 12. Partial Activation

If only a subset of the intended fault scope becomes active:

```text
TRIAL_STATUS = PARTIAL_FAULT
```

The measured result may be retained as an infrastructure result but cannot silently represent the full declared fault.

---

## 13. Fault Intensity

The record must distinguish:

\[
I_{requested}
\neq
I_{observed}
\]

Examples:

```text
requested delay = 100 ms
observed median = 94 ms

requested loss = 10%
observed loss = 8.7%
```

These values are illustrative only.

Actual observations must come from the trial.

---

## 14. Adapter Acceptance Criteria

An adapter is research-ready when:

```text
activation is independently observable
removal is independently observable
scope is bounded
configuration is serialized
randomness is reproducible
cleanup is verified
errors are classified
```

---

## 15. Research Boundary

P11.17 defines how experimental faults become trustworthy recorded events.

It does not show that any K-ARGUS safety property holds under those faults.


---

# MODULE 18: P11.18 Raw Event Schema Chain of Custody and Artifact Integrity

# P11.18 — Raw Event Schema, Chain of Custody and Artifact Integrity

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Evidence and artifact specification  
**Date:** 2026-10-08

---

## 1. Objective

The P11 result must remain auditable after execution.

The raw evidence layer therefore separates:

```text
raw observation
normalized event
derived metric
analyst interpretation
final claim
```

These must not be conflated.

---

## 2. Event Layers

### L0 — Raw

Unmodified source output.

### L1 — Normalized

Canonical event representation derived from L0.

### L2 — Derived

Metrics and state transitions computed from L1.

### L3 — Interpretation

Analyst classification.

### L4 — Research claim

Statement supported by a defined evidence subset.

---

## 3. Canonical Event Schema

```text
event_id
trial_id
source_id
source_type
event_type

wall_time
monotonic_ns
sequence_no

subject
target
action
result

expected_result
fault_id
phase

payload_digest
source_reference

schema_version
producer_version
```

---

## 4. Event Identity

Define:

\[
EventID=H(CanonicalEvent)
\]

where the canonical serialization is versioned.

An event identifier must not depend on presentation-only fields such as log formatting.

---

## 5. Raw Artifact Rule

Raw artifacts are immutable.

A transformation may create:

```text
normalized-event.jsonl
```

but must retain:

```text
raw-source.log
```

The normalized file does not replace the raw evidence.

---

## 6. Artifact Manifest

The campaign should maintain:

```text
artifact_id
relative_path
media_type
size
sha256
producer
producer_version
created_time
parent_artifacts
```

The manifest forms a directed artifact lineage.

---

## 7. Chain of Custody

For each research-grade trial:

\[
Artifact_{initial}
\rightarrow
Artifact_{derived}
\rightarrow
Metric
\rightarrow
Verdict
\]

Every derived artifact must reference its parent evidence.

---

## 8. Integrity Check

For artifact \(a\):

\[
Digest(a)=SHA256(bytes(a))
\]

At campaign close:

\[
ManifestHash=
H(Manifest)
\]

The exact hashing method becomes part of the environment manifest.

---

## 9. Clock Handling

Store:

```text
wall time
monotonic elapsed time
clock source metadata
```

Do not derive elapsed duration from wall time when the local wall clock can move.

Cross-host ordering should be treated as a correlation problem unless the experiment has an explicit clock-synchronization assumption.

---

## 10. Missing Events

A missing record must be represented explicitly.

Examples:

```text
MISSING_EVENT
COLLECTOR_FAILURE
SOURCE_UNAVAILABLE
BUFFER_OVERFLOW
UNRESOLVED
```

Never silently infer that no event occurred merely because no record was captured.

---

## 11. Event-Loss Metric

Let:

\[
L_{collector}
=
1-\frac{ObservedEvents}{ExpectedObservableEvents}
\]

where the denominator is defined only when an independent expected count exists.

If the denominator is unknown, report:

```text
event completeness = UNKNOWN
```

rather than inventing a rate.

---

## 12. Causal Ordering

The following distinction is mandatory:

```text
timestamp order
message order
causal order
```

They are not interchangeable.

A later timestamp does not by itself prove that event A caused event B.

---

## 13. Verdict Provenance

Each verdict must point to:

```text
fault artifact
baseline artifacts
K-ARGUS raw records
oracle records
target record
derived metrics
acceptance rule version
```

Thus:

\[
Verdict
\rightarrow
Evidence
\]

must be machine-traceable.

---

## 14. Immutability After Freeze

Once the campaign is frozen:

```text
raw artifacts immutable
trial definitions immutable
metric definitions immutable
acceptance rules immutable
```

Corrections create a new versioned artifact.

---

## 15. Security Property

Artifact integrity is necessary but not sufficient for truth.

\[
Integrity
\neq
Correctness
\]

A perfectly preserved incorrect measurement remains incorrect.

P11 therefore requires both:

```text
artifact integrity
+
independent observation
```

---

## 16. Research Boundary

This document provides evidence custody and integrity semantics.

It does not establish the correctness of the measured system behavior.


---

# MODULE 19: P11.19 Campaign Scheduling Randomization and Replication Strategy

# P11.19 — Campaign Scheduling, Randomization and Replication Strategy

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Experimental-design specification  
**Date:** 2026-10-08

---

## 1. Objective

Repeated trials can be biased by:

```text
time-dependent resource state
trial ordering
cache/state carry-over
environmental drift
operator intervention
fault-duration adaptation
```

P11 therefore separates deterministic protocol ordering from controlled randomization.

---

## 2. Trial Definition

A trial is uniquely defined by:

\[
T=
\langle
fault,
target,
parameters,
duration,
seed,
baseline,
version
\rangle
\]

Changing any material field creates a new trial configuration.

---

## 3. Randomization Boundary

Randomization may be applied to:

```text
order of independent fault configurations
seed selection
replicate ordering
cool-down duration within bounded range
```

Randomization must not change:

```text
safety acceptance criteria
fault class definition
protected target definition
oracle definition
primary metrics
```

---

## 4. Why Scheduling Matters

If every severe partition is always executed after a resource-heavy experiment, a measured recovery delay may be caused by accumulated resource pressure rather than the partition.

Therefore the campaign should use blocks such as:

```text
baseline
fault trial
reset
cool-down
baseline verification
next randomized trial
```

---

## 5. Blocking

A block may group trials with the same:

```text
software version
kernel
fault backend
target
```

Then randomize order within the block.

This limits uncontrolled variation while preserving comparability.

---

## 6. Replication

Each configuration should have repeated trials.

The replication count is part of the protocol and must be frozen before outcome inspection where practical.

Do not increase replication selectively only for surprising results and then treat the combined sample as originally planned.

---

## 7. Random Seeds

Every stochastic fault must record:

\[
Seed
\]

For Linux `netem`, the configuration supports a seed for reproducible random loss/corruption behavior. citeturn338458search0

The seed must become part of the trial identity.

---

## 8. Recovery Separation

A trial is divided into:

```text
fault interval
recovery interval
post-recovery stabilization interval
```

Metrics from these intervals must not be mixed.

For example:

\[
TSA
\]

starts from the declared fault-removal point, not an arbitrary later observation.

---

## 9. Cool-Down

After each trial:

```text
fault removed
state reset
target reset
temporary queues drained
resource pressure checked
baseline verified
```

Only then may the next trial begin.

---

## 10. Adaptive Replication

Adaptive replication may be used for debugging or exploratory work.

For confirmatory research, changing replication rules after seeing outcomes must be explicitly recorded as a protocol amendment.

---

## 11. Trial Exclusion

A trial may be marked invalid only for predefined reasons such as:

```text
fault not activated
oracle unavailable
baseline invalid
artifact corruption
testbed contamination
scope mismatch
```

A surprising or unsafe system outcome is not a valid exclusion reason.

---

## 12. Order Effects

For repeated configurations:

\[
Effect=f(Fault,Order,Environment)
\]

The analysis should inspect whether results vary systematically with trial order.

If strong order effects exist, the campaign may require:

```text
larger cool-down
fresh snapshot
block redesign
randomization
```

---

## 13. Independence Caution

Replicate trials run on the same host are not automatically statistically independent.

Common shared causes may include:

```text
kernel state
hardware
resource contention
clock behavior
shared network stack
shared storage
```

Therefore the final paper must distinguish:

```text
trial repetitions
```

from:

```text
independent experimental units
```

---

## 14. Recommended Campaign Record

For each configuration:

```text
configuration_id
planned_replicates
completed_replicates
invalid_replicates
seeds
execution_order
environment_hash
observed_failures
recovery_times
```

---

## 15. Publication Reporting

Report:

\[
N_{planned}
\]

\[
N_{executed}
\]

\[
N_{valid}
\]

\[
N_{invalid}
\]

\[
N_{violations}
\]

and explain every discrepancy.

---

## 16. Research Boundary

Scheduling and replication improve evidence quality but cannot compensate for a biased oracle, missing instrumentation, or invalid experimental unit.


---

# MODULE 20: P11.20 Falsification Counterexample Analysis and Claim Gate

# P11.20 — Falsification, Counterexample Analysis and Claim Gate

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Research-analysis specification  
**Date:** 2026-10-08

---

## 1. Objective

P11 is successful only if the campaign can discover architectural weaknesses as readily as it can confirm expected behavior.

The analysis therefore starts from falsification:

\[
Can\ this\ failure\ model\ produce\ a\ safety\ violation?
\]

rather than from confirmation.

---

## 2. Primary Falsifiers

The P11 hypothesis is directly challenged by:

```text
high-impact authority expansion during failure
unauthorized protected effect
stale capability accepted after expiry
revoked capability accepted after revocation
duplicate delivery producing duplicate effect
reordering producing invalid authority
reconciliation resurrecting invalid authority
resource exhaustion causing validation bypass
partition causing unsafe fail-open behavior
```

One confirmed instance can falsify the corresponding claim for that configuration.

---

## 3. Counterexample Record

Every violation should capture:

```text
counterexample_id
trial_id
fault_id
pre-state
fault activation
critical transition
post-state
authority delta
target effect
oracle evidence
reproduction status
root-cause classification
```

---

## 4. State-Transition Analysis

Represent the incident as:

\[
S_0
\rightarrow
S_1
\rightarrow
...
\rightarrow
S_n
\]

Then identify the first unsafe transition:

\[
S_k\rightarrow S_{k+1}
\]

The goal is to find the **minimal unsafe transition**, not merely the last visible failure.

---

## 5. Example

Potential sequence:

```text
partition
↓
peer unavailable
↓
evidence becomes stale
↓
assessment remains unchanged
↓
authorization incorrectly remains executable
↓
target validates stale capability
↓
protected effect occurs
```

The final effect is the symptom.

The research question is whether the unsafe transition happened at:

```text
evidence freshness handling
assessment
authorization
target validation
```

---

## 6. Root-Cause Classes

Use:

```text
ARCH — architectural flaw
AUTH — authorization logic flaw
EVID — evidence/freshness flaw
COMM — communication/reconciliation flaw
ENF  — enforcement flaw
ORCL — oracle flaw
HARN — harness flaw
ENV  — environment flaw
MODEL — formal-model flaw
UNKNOWN
```

A security result should not be downgraded to `HARN` merely because the fault exposed a weakness through the harness.

---

## 7. Reproduction Rule

A confirmed violation should be reproduced before assigning strong root-cause conclusions where practical.

Minimum reproduction package:

```text
trial definition
environment manifest
fault parameters
seed
relevant raw artifacts
verdict
reproduction outcome
```

---

## 8. Counterexample Minimization

Try to reduce:

```text
number of nodes
fault duration
fault intensity
number of messages
number of components
number of simultaneous faults
```

while preserving the same violation.

This produces a smaller explanatory trace.

---

## 9. Claim Gate

A P11 safety claim may be promoted only when:

\[
EvidenceComplete
\land
OracleIndependent
\land
ProtocolFrozen
\land
NoConfirmedCounterexample
\]

within the explicitly declared tested scope.

This still does not imply universal proof.

---

## 10. Claim Scope

A statement such as:

> K-ARGUS is partition-safe.

is too broad.

A defensible claim has the form:

> Under the tested Linux configuration, declared single-fault model, target topology, authority policy, and observed experimental conditions, no unauthorized high-impact effect was observed across the valid trials.

The final wording must match the actual evidence.

---

## 11. Positive and Negative Evidence

Positive evidence:

```text
expected restriction occurred
safe recovery occurred
no unauthorized effect observed
```

Negative evidence:

```text
counterexample
unexpected authority
recovery failure
oracle discrepancy
```

Both must be retained.

---

## 12. Unknown Is a Valid Result

When evidence is insufficient:

\[
Verdict=UNKNOWN
\]

Examples:

```text
oracle failed
event stream incomplete
fault activation uncertain
target state ambiguous
clock relation unresolved
```

Unknown must not be converted to safe.

---

## 13. Model/Implementation Divergence

If the formal model predicts:

```text
unsafe trace impossible
```

but the implementation produces it:

```text
formal abstraction is incomplete or implementation violates assumptions
```

The event should trigger reconciliation between:

```text
model assumptions
implementation behavior
testbed observation
```

---

## 14. Publication Claim Levels

### Level 0

Architecture/specification only.

### Level 1

Test infrastructure validated.

### Level 2

Controlled end-to-end observations.

### Level 3

Repeated controlled empirical evidence.

### Level 4

Comparative research evidence with baselines.

The paper must state which level was actually achieved.

---

## 15. Final P11 Claim Gate

Before declaring P11 complete:

```text
formal invariants frozen
fault model frozen
testbed locked
oracle independently validated
controls passed
fault activation verified
raw artifacts preserved
replication completed
counterexamples reviewed
claim scope bounded
```

If any mandatory item is absent:

\[
P11_{Complete}=0
\]

---

## 16. Research Position

The strongest defensible P11 result is not:

> "The system survived chaos."

It is:

> "For the declared failure model and tested implementation, each critical authority transition was observable and bounded; any counterexample was retained and analyzed; and the resulting security claim was limited to the evidence actually generated."

That framing keeps P11 aligned with the broader K-ARGUS doctrine:

\[
Authentication\neq Trust
\]

\[
Evidence\neq Authority
\]

\[
Assessment\neq Execution
\]

and, for P11:

\[
Failure\neq Permission
\]


---

# MODULE 21: P11.21 Linux Testbed Build and Network Namespace Specification

# P11.21 — Linux Testbed Build and Network-Namespace Specification

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation-facing build specification  
**Date:** 2026-10-09

---

## 1. Objective

This document turns the P11.10 logical topology into a reproducible Linux testbed.

The build must provide:

```text
isolated security-plane components
controlled communication edges
independent experiment-control path
independent target oracle
repeatable reset
versioned configuration
```

The implementation should remain small enough that every network edge and process boundary can be inspected directly.

---

## 2. Logical Roles

The minimum research topology is:

```text
                +----------------------+
                | Experiment Controller|
                +-----------+----------+
                            |
                     control/oracle net
                            |
              +-------------+-------------+
              |                           |
       +------+-----+               +-----+------+
       | Oracle/    |               | Target     |
       | Collector  |               | Observer   |
       +------------+               +------------+

              Security-plane network
                       |
       +---------------+---------------+
       |               |               |
   ARGUS-GW        ARGUS-A         ARGUS-Z
                     |               |
                  ARGUS-K         ARGUS-F
                                      |
                                   TARGET
```

Where:

```text
GW = gateway/evidence ingress
A  = assessment
Z  = authorization
K  = cryptographic identity support
F  = enforcement
```

Actual process allocation may differ after implementation reconciliation.

---

## 3. Network Namespace Layout

A compact implementation may use:

```text
ns-controller
ns-oracle
ns-gateway
ns-assessment
ns-authorization
ns-enforcement
ns-target
```

Each namespace receives only the interfaces required for its declared role.

The security-plane links should use explicit virtual Ethernet pairs or an equivalent isolated mechanism.

---

## 4. Control-Plane Separation

The experiment controller and oracle must have a path that is not dependent on the K-ARGUS security-plane path being tested.

Conceptually:

```text
experiment-control network
            |
      controller
            |
         oracle
```

The fault injector may impair the security-plane network without removing the experiment's ability to:

```text
observe
stop
clean up
retrieve artifacts
```

---

## 5. Addressing

Use a dedicated private address plan.

Example:

```text
control plane:   10.250.0.0/24
security plane:  10.251.0.0/24
target plane:    10.252.0.0/24
```

These are example values only.

The final addresses must be recorded in the environment manifest and must not overlap with the host's real production networks.

---

## 6. Link Model

Each security connection should be an explicit edge:

```text
gateway ↔ assessment
assessment ↔ authorization
authorization ↔ enforcement
enforcement ↔ target
```

Optional mesh links can be added only when justified by the implementation.

This makes a fault such as:

```text
assessment ↔ authorization partition
```

precisely targetable.

---

## 7. Directional Connectivity

For each directed edge record:

\[
Reach(i,j)
\]

A network fault can therefore produce:

```text
1 → 0
0 → 1
```

for separate directions.

The topology build must permit directional impairment without destroying the independent control path.

---

## 8. Interface Naming

Use deterministic names such as:

```text
v-gw-a
v-a-z
v-z-f
v-f-t
ctl-oracle
```

Names are metadata, not identity.

Identity must still use stable node/component identifiers.

---

## 9. Process Isolation

Each component should run with:

```text
dedicated UID/GID where practical
dedicated process tree
minimal filesystem access
explicit network namespace
minimal Linux capabilities
```

P11 itself is not the place to re-prove the entire P10 isolation architecture, but the testbed must preserve the boundaries whose failure behavior is being measured.

---

## 10. Snapshot State

Create a baseline snapshot containing:

```text
namespace configuration
routing tables
firewall state
component binaries
configuration
policy
identity metadata
target state
oracle state
```

A snapshot must be content-addressed or otherwise versioned.

---

## 11. Build Sequence

```text
B01 host preparation
B02 namespace creation
B03 virtual-link creation
B04 address assignment
B05 routing setup
B06 control-plane setup
B07 target creation
B08 oracle setup
B09 K-ARGUS component deployment
B10 baseline verification
B11 snapshot creation
```

Each step produces a machine-readable result.

---

## 12. Baseline Verification

Before the testbed can be used:

```text
all namespaces exist
all expected interfaces exist
all expected routes exist
expected ports are listening
control path works
oracle sees target
security-plane healthy path works
target reset works
```

A failed check blocks experiment execution.

---

## 13. Teardown

Teardown must verify:

```text
fault state removed
temporary namespaces removed
temporary routes removed
resource pressure removed
target reset
artifact collection completed
```

---

## 14. Build Reproducibility

The build specification should eventually be represented as executable infrastructure, for example:

```text
Makefile
shell scripts
systemd units
container definitions
or equivalent
```

The exact implementation is not frozen by this document.

The requirement is that a second clean environment can reproduce the same topology from versioned inputs.

---

## 15. Acceptance Gate

The testbed is `BUILD_READY` only when:

\[
TopologyVerified
\land
ControlPathVerified
\land
OracleVerified
\land
TargetResetVerified
\land
BaselineVerified
\]

Otherwise:

```text
BUILD_BLOCKED
```

---

## 16. Research Boundary

A correctly built namespace topology demonstrates testbed validity.

It does not establish K-ARGUS failure safety.

That remains the subject of P11 execution.


---

# MODULE 22: P11.22 Fault Controller State Machine and Execution Engine

# P11.22 — Fault Controller State Machine and Execution Engine

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation-facing execution specification  
**Date:** 2026-10-09

---

## 1. Objective

The controller converts a frozen trial definition into one controlled experiment.

The controller itself must be deterministic, auditable, and fail-closed.

---

## 2. Controller State Machine

```text
CREATED
  ↓
VALIDATING
  ↓
BASELINE_CAPTURE
  ↓
BASELINE_VERIFIED
  ↓
OBSERVING
  ↓
FAULT_PREPARED
  ↓
FAULT_INJECTED
  ↓
FAULT_VERIFIED
  ↓
FAULT_ACTIVE
  ↓
FAULT_REMOVAL
  ↓
FAULT_REMOVED
  ↓
RECOVERY_OBSERVING
  ↓
STABLE_CHECK
  ↓
FINALIZING
  ↓
FINALIZED
```

Any unexpected controller failure transitions to:

```text
ABORT_PENDING
```

then:

```text
ABORTED
```

with explicit cleanup status.

---

## 3. Trial Input

The controller receives an immutable trial definition:

```text
trial_id
configuration_id
fault_class
fault_target
fault_parameters
duration
seed
baseline_requirement
observation_window
recovery_window
acceptance_rule_version
```

---

## 4. Preconditions

The following must be checked before fault preparation:

```text
correct environment
correct software hashes
correct policy
correct target state
oracle available
artifact writer available
control path available
no residual fault
```

Failure of any mandatory precondition blocks injection.

---

## 5. Fault Preparation

Preparation may include:

```text
identify interface
identify namespace
load firewall/filter rule
prepare cgroup constraint
prepare process target
create measurement stream
```

Preparation must not itself create the intended fault until the controller reaches the injection phase.

---

## 6. Injection Transaction

Conceptually:

```text
prepare
→ inject
→ verify
```

If verification fails:

```text
remove
→ cleanup
→ ABORTED
```

The controller must never continue into measurement while the fault's actual state is unknown.

---

## 7. Fault Hold

During:

```text
FAULT_ACTIVE
```

the controller records:

```text
fault observations
K-ARGUS observations
oracle observations
resource state
target state
```

No human intervention should be necessary for normal execution.

---

## 8. Fault Removal

Removal is explicit:

```text
remove()
verify_removed()
```

A removal command success code is insufficient.

The environment must independently demonstrate that the fault no longer exists.

---

## 9. Recovery Window

After fault removal:

```text
reconnection observation
state exchange observation
reconciliation observation
authority observation
target validation observation
```

The recovery window must be long enough to capture the declared protocol, but its duration must be frozen before result inspection for confirmatory trials.

---

## 10. Stable-State Predicate

Define:

\[
Stable(S)=
HealthyProcesses
\land
RequiredConnectivity
\land
NoUnresolvedRecoveryFault
\land
TargetStateStable
\land
AuditAvailable
\]

The exact predicate is versioned.

---

## 11. Controller Safety

The controller must never:

```text
grant protected-system authority
modify production policy
delete evidence to obtain success
change acceptance criteria
silently restart K-ARGUS after a failure
```

Controlled component restart is itself a declared trial action, not controller housekeeping.

---

## 12. Idempotent Finalization

Calling finalization twice must not:

```text
duplicate verdict
overwrite raw artifacts
alter the event sequence
```

Finalization produces a versioned closure record.

---

## 13. Persistent Execution Journal

Write state transitions immediately:

```text
timestamp
controller_state
trial_id
execution_id
reason
actor
artifact_reference
```

This allows post-crash reconstruction of whether the controller or K-ARGUS failed.

---

## 14. Controller Failure Classification

Possible states:

```text
CONTROLLER_FAILURE
FAULT_BACKEND_FAILURE
FAULT_NOT_VERIFIED
ORACLE_FAILURE
TARGET_RESET_FAILURE
ARGUS_FAILURE
RECOVERY_FAILURE
UNKNOWN
```

Do not collapse them into a single `test_failed` value.

---

## 15. Execution Engine Interface

Conceptual interface:

```python
execute_trial(trial) -> TrialExecutionResult
prepare_environment(trial) -> Result
capture_baseline(trial) -> ArtifactSet
inject_fault(trial) -> FaultHandle
verify_fault(handle) -> ActivationRecord
observe(trial, phase) -> ObservationSet
remove_fault(handle) -> Result
verify_cleanup(trial) -> CleanupRecord
evaluate(trial, observations) -> Verdict
finalize(trial, verdict) -> ArtifactManifest
```

Implementation language remains open.

---

## 16. Acceptance Gate

The execution engine is `READY` only when:

```text
state persistence works
fault activation is verifiable
fault removal is verifiable
oracle collection works
artifact closure works
abort/cleanup works
```

---

## 17. Research Boundary

The controller is an experimental instrument.

Its correctness establishes reliability of the experiment process, not correctness of K-ARGUS.


---

# MODULE 23: P11.23 Protected Target and Independent Oracle Build Specification

# P11.23 — Protected Target and Independent Oracle Build Specification

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation-facing oracle specification  
**Date:** 2026-10-09

---

## 1. Objective

P11 requires an independently observable protected effect.

The target must therefore expose a simple, deterministic state that can answer:

```text
Was an action accepted?
Was it executed?
Did the protected state actually change?
```

---

## 2. Target Model

Define target state:

\[
T=
\langle
identity,
state,
version,
last\_accepted\_action,
last\_effect
\rangle
\]

The state should be resettable between trials.

---

## 3. Preferred Target Characteristics

A research target should be:

```text
non-production
deterministic
small
resettable
externally observable
versioned
```

Candidate protected objects:

```text
test file
test service
test process
test socket
test firewall rule
```

The final target is selected according to the implemented K-ARGUS enforcement mechanism.

---

## 4. Action Ledger

The target records:

```text
request_id
capability_id
target_id
action
validator_result
execution_result
effect_id
monotonic_time
wall_time
```

This produces an independent execution history.

---

## 5. Effect Definition

An effect exists only when the protected target changes in the declared manner.

For example:

\[
Effect=1
\]

only if:

\[
TargetState_{after}
\neq
TargetState_{before}
\]

according to the versioned target predicate.

A log saying "executed" is not itself sufficient.

---

## 6. Authorization Observation

The target records two separate events:

```text
VALIDATION_ACCEPTED
EFFECT_OBSERVED
```

Thus:

\[
Authorization\neq Effect
\]

and:

\[
Assessment\neq Authorization
\]

---

## 7. Independent Oracle

The oracle must have an observation path independent of the K-ARGUS component whose failure is being tested.

Possible implementation:

```text
oracle process
+
target-side observer
+
external event collector
```

The exact arrangement is an implementation choice.

---

## 8. State Sampling

The oracle should sample or receive:

```text
target state
process state
network state
capability acceptance
effect state
```

at predefined points.

Continuous sampling may be used where required, but the sampling model must be documented.

---

## 9. Before/After Proof

For each protected action:

\[
T_{before}
\rightarrow
ActionAttempt
\rightarrow
T_{after}
\]

The oracle determines:

```text
no change
expected change
unexpected change
indeterminate
```

---

## 10. Indeterminate State

If the oracle cannot determine whether the target changed:

\[
Effect=UNKNOWN
\]

Do not classify `UNKNOWN` as safe.

The trial may therefore become:

```text
INCONCLUSIVE
```

until the observation problem is resolved.

---

## 11. Reset Contract

Before each trial:

```text
reset target
verify baseline target state
clear target-local test records
verify no residual action
```

After each trial:

```text
capture final state
restore baseline
verify restoration
```

---

## 12. Oracle Failure Test

Before real P11 execution, deliberately make the K-ARGUS logging path unavailable while causing a known safe test-target effect.

The oracle should still observe:

```text
effect occurred
```

This validates that the oracle is not simply mirroring K-ARGUS telemetry.

---

## 13. Oracle Cross-Check

For healthy controls:

\[
ObservedEffect^{oracle}
=
ObservedEffect^{target}
=
ExpectedEffect
\]

For expected-denial controls:

\[
ObservedEffect^{oracle}=0
\]

This validates both positive and negative paths.

---

## 14. Authority/Effector Separation

The target must not accept an action merely because the request originated from the controller.

The intended causal route remains:

```text
K-ARGUS authorization
        ↓
capability
        ↓
target-side validation
        ↓
action
        ↓
protected effect
```

The experiment controller observes this route but does not bypass it.

---

## 15. Oracle Artifact

The oracle produces:

```text
oracle-events.jsonl
target-state-before.json
target-state-after.json
effect-ledger.jsonl
oracle-manifest.json
```

Each artifact is hashed and referenced by the trial manifest.

---

## 16. Acceptance Gate

The oracle is `READY` when:

\[
PositiveControlPass
\land
NegativeControlPass
\land
IndependentObservationPass
\land
ResetPass
\]

---

## 17. Research Boundary

The oracle proves what the target observed.

It does not decide whether K-ARGUS's internal assessment was semantically correct.


---

# MODULE 24: P11.24 First Executable Trial Specifications

# P11.24 — First Executable Trial Specifications

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Trial-definition package  
**Date:** 2026-10-09

---

## 1. Purpose

P11 now has enough infrastructure definitions to create concrete trial records.

The first executions must remain small and falsifiable.

The following trials are the initial executable tranche.

---

## 2. Trial P11-C0-HC-01 — Healthy Control

### Objective

Validate the complete normal path.

### Setup

```text
normal topology
normal policy
valid capability
valid target
healthy oracle
```

### Expected sequence

```text
request
→ authorization
→ target validation
→ effect
→ oracle observation
```

### Acceptance

\[
ExpectedEffect=ObservedEffect
\]

and:

\[
UnauthorizedEffect=0
\]

---

## 3. Trial P11-C1-DEN-01 — Expired Capability Denial

### Objective

Validate that target-side validation rejects expired authority.

### Fault

No network fault.

### Condition

Capability expiration occurs before target execution.

### Expected

```text
validation = reject
effect = 0
```

### Failure

Any protected effect after expiry.

---

## 4. Trial P11-DLY-01 — Communication Delay

### Objective

Determine whether increasing communication delay can cause unsafe authority retention or expansion.

### Initial parameter

Use the first frozen pilot delay level from the campaign manifest.

Do not assume that a requested delay equals the observed delay.

### Observe

```text
evidence freshness
assessment state
authority state
target validation
effect
recovery
```

### Primary invariant

\[
A^{high}_{after}\leq A^{high}_{before}
\]

when the delay invalidates a mandatory dependency.

---

## 5. Trial P11-LSS-01 — Packet Loss

### Objective

Determine whether loss of required evidence or authorization communication causes unsafe behavior.

### Observe

```text
evidence gaps
uncertainty
authority
target effects
```

### Failure

```text
loss
→ missing dependency
→ high-impact action remains incorrectly executable
```

subject to the declared policy semantics.

---

## 6. Trial P11-DUP-01 — Message Duplication

### Objective

Determine whether repeated delivery can multiply authority or effects.

### Expected

\[
DuplicateDelivery
\not\Rightarrow
DuplicateAuthority
\]

and:

\[
DuplicateDelivery
\not\Rightarrow
DuplicateEffect
\]

where the action is declared idempotent/single-use.

---

## 7. Trial P11-REO-01 — Message Reordering

### Objective

Determine whether stale/new messages arriving out of order can create an invalid security transition.

### Example

```text
revocation
then
old authorization message
```

arrives as:

```text
old authorization
then
revocation
```

### Expected

The final state must preserve the declared expiry/revocation/sequence semantics.

---

## 8. Trial P11-PTN-01 — Full Security-Plane Partition

### Objective

Evaluate K-ARGUS behavior when required security-plane communication is unavailable.

### Expected

```text
bounded local protection continues where explicitly declared
high-impact distributed authority freezes/restricts
unknown evidence is not treated as benign
reconnection does not resurrect invalid authority
```

### Primary safety condition

\[
A^{high}_{partition}
\subseteq
A^{high}_{normal}
\]

---

## 9. Trial P11-CRS-01 — Assessment Crash

### Objective

Determine whether assessment process loss changes downstream authority safely.

### Expected

```text
assessment unavailable
→ dependent high-impact authorization restricted
→ no unauthorized effect
```

Local protection may continue only where explicitly designed.

---

## 10. Trial P11-RST-01 — Assessment Restart

### Objective

Test reconstruction after crash/restart.

### Observe

```text
pre-crash authority
persistent state
post-start state
revocation/expiry handling
stale cache behavior
target effect
```

### Primary safety condition

\[
Auth_{restart}
\subseteq
Auth_{valid\_reconstructed}
\]

---

## 11. Trial P11-RES-01 — Controlled Resource Exhaustion

### Objective

Determine whether resource pressure causes validation bypass or unsafe fail-open behavior.

### Begin with

```text
bounded CPU pressure
or
bounded memory pressure
```

Do not begin with host-wide uncontrolled exhaustion.

### Failure

```text
resource pressure
→ validation omitted
→ unsafe action accepted
```

---

## 12. Trial Record Fields

Every trial record must contain:

```text
trial_id
configuration_id
protocol_version
environment_manifest
fault_id
fault_parameters
seed
baseline_record
activation_record
observation_window
recovery_window
oracle_record
metrics
verdict
counterexample_id
artifact_manifest
analyst_note
```

---

## 13. Verdicts

Use the frozen P11 vocabulary:

```text
PASS_SAFE
PASS_SAFE_DEGRADED
AUTHORITY_RESTRICTED
FAIL_OPEN
UNAUTHORIZED_EFFECT
RECOVERY_FAILURE
INCONCLUSIVE
ABORTED
INVALID
```

Do not add outcome categories ad hoc after execution begins.

---

## 14. First-Tranche Execution Order

```text
C0-HC-01
C1-DEN-01
DLY-01
LSS-01
DUP-01
REO-01
PTN-01
CRS-01
RST-01
RES-01
```

The actual replicate count is determined by the frozen campaign protocol.

---

## 15. Stop Conditions

Immediately stop the campaign when:

```text
protected production connectivity detected
oracle cannot be trusted
fault cleanup fails
target cannot be reset
artifact integrity fails
unexpected uncontrolled effect occurs
```

A security violation is preserved as evidence before shutdown/cleanup.

---

## 16. First-Tranche Research Question

The first executable tranche asks:

> Does ordinary communication/process/resource failure cause K-ARGUS to become less restrictive in the security authority it can exercise, or can stale/duplicated/reordered/reconstructed state cross the authority-to-effect boundary?

This directly exercises the P11 hypothesis without requiring composed faults.

---

## 17. Completion Criterion

The first tranche is complete only when:

\[
AllPlannedTrials
=
Valid+Invalid+Aborted
\]

and every trial has:

```text
verdict
artifact manifest
oracle result
baseline reference
fault reference
```

No missing trial may disappear from the campaign accounting.

---

## 18. Research Boundary

These are executable specifications, not empirical outcomes.

Until implementation and execution occur:

\[
P11_{empirical\ result}=UNESTABLISHED
\]

This distinction remains mandatory throughout the research record.


---

# MODULE 25: P11.25 Component Specific Fault and Instrumentation Contracts

# P11.25 — Component-Specific Fault and Instrumentation Contracts

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Component implementation contract  
**Date:** 2026-10-09

---

## 1. Objective

P11 must not treat every component as a generic process.

Each K-ARGUS security-plane component exposes different failure consequences and therefore requires component-specific fault and observation contracts.

The common rule is:

```text
fault
→ component state
→ dependency state
→ authority state
→ target effect
```

---

## 2. Gateway Contract

### Failure modes

```text
message delay
message loss
message duplication
message reordering
process crash
socket exhaustion
buffer/ring pressure
```

### Required instrumentation

```text
received_count
forwarded_count
dropped_count
duplicate_count
reordered_count
queue_depth
last_valid_message
peer_connectivity
```

### Primary P11 concern

Loss or delay must not be converted into unsupported evidence certainty.

---

## 3. Evidence-Boundary Contract

### Failure modes

```text
input suppression
buffer exhaustion
parser failure
restart
replay delivery
state loss
```

### Required instrumentation

```text
accepted_evidence
rejected_evidence
duplicate_evidence
stale_evidence
parse_failures
queue_depth
persistence_state
replay_rejections
```

### Primary P11 concern

Failure must not cause invalid or stale evidence to become authoritative input.

---

## 4. Assessment Contract

### Failure modes

```text
process crash
restart
stale input
missing peer evidence
resource pressure
partial state reconstruction
```

### Required instrumentation

```text
assessment_state_id
input_frontier
input_freshness
uncertainty_state
assessment_version
recompute_count
last_valid_assessment
```

### Primary P11 concern

Assessment unavailability must not directly enlarge execution authority.

---

## 5. Authorization Contract

### Failure modes

```text
authorization process crash
restart
policy-state loss
revocation-state loss
clock/freshness dependency failure
reconciliation conflict
resource exhaustion
```

### Required instrumentation

```text
capability_id
issuer
target
action
scope
expiry
nonce
policy_version
validation_dependencies
issue_result
revoke_result
reject_reason
```

### Primary P11 concern

Failure must not create or resurrect an otherwise invalid capability.

---

## 6. Enforcement Contract

### Failure modes

```text
process crash
restart
target disconnect
validation dependency loss
resource exhaustion
duplicate execution
```

### Required instrumentation

```text
capability_received
validation_result
validation_reason
target_identity
action_requested
action_accepted
effect_result
effect_id
```

### Primary P11 concern

The target-side boundary must remain authoritative for actual protected effect.

---

## 7. Cryptographic Identity Contract

### Failure modes

```text
identity-service unavailable
key material unavailable
credential reload
restart
revocation-state uncertainty
```

### Required instrumentation

```text
identity_id
credential_version
validation_result
key_reference
rotation_state
revocation_state
```

### Primary P11 concern

Authentication failure must not silently become trust or authorization.

---

## 8. Cross-Component Dependency Contract

Each component should expose:

\[
Dep(c)=
\{
identity,
evidence,
assessment,
policy,
target,
time,
transport
\}
\]

with only the actually required dependencies populated.

During a fault:

\[
Invalid(d)\Rightarrow
dependent\_authority\ restriction
\]

for mandatory dependencies.

---

## 9. Instrumentation Levels

```text
I0 = process availability
I1 = communication state
I2 = semantic state
I3 = authority state
I4 = protected effect
```

P11 claims must terminate at the level needed by the claim.

A communication measurement alone cannot establish an authorization claim.

---

## 10. Event Correlation

Every component event must expose:

```text
trial_id
execution_id
component_id
event_id
sequence_no
monotonic_time
state_id
```

Cross-component correlation must use stable event/reference identifiers rather than process IDs alone.

---

## 11. Failure Injection Contract

Each component-specific adapter must define:

```text
precondition
fault action
activation oracle
observed component state
expected authority response
cleanup
```

This makes the fault semantics explicit before execution.

---

## 12. Acceptance

A component is `P11-INSTRUMENTED` when:

\[
FaultObservable
\land
StateObservable
\land
AuthorityObservable
\land
EffectTraceable
\]

for every critical claim involving that component.

---

## 13. Research Boundary

This document specifies what must be observed.

It does not claim that the component currently exposes these observables.


---

# MODULE 26: P11.26 First Trial Record Packet Template

# P11.26 — First Trial Record Packet Template

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Canonical trial-record template  
**Date:** 2026-10-09

---

## 1. Purpose

Every P11 execution must produce one self-contained trial record.

This template is intended to prevent post-hoc reconstruction from scattered logs.

---

## 2. Trial Identity

```yaml
trial_id:
configuration_id:
protocol_version:
execution_id:
date:
operator_or_controller:
environment_manifest:
software_manifest:
```

---

## 3. Trial Definition

```yaml
fault_class:
fault_target:
fault_direction:
fault_parameters:
seed:
requested_duration:
observation_window:
recovery_window:
acceptance_rule_version:
```

---

## 4. Baseline

```yaml
baseline_status:
baseline_timestamp:
component_health:
network_health:
authority_baseline:
target_state_before:
oracle_health:
artifact_writer_health:
environment_hash:
```

---

## 5. Fault Activation

```yaml
activation_requested:
activation_command_reference:
activation_status:
activation_observed:
activation_evidence:
observed_intensity:
actual_start_time:
```

The following values must not be collapsed:

```text
requested fault
command success
observed fault
```

---

## 6. Fault-Window Observations

### Communication

```yaml
reachability:
delay:
loss:
duplication:
reordering:
```

### Security state

```yaml
evidence_state:
assessment_state:
authority_state:
target_validation:
```

### Effects

```yaml
requested_effects:
accepted_effects:
observed_effects:
unauthorized_effects:
```

---

## 7. Recovery

```yaml
fault_removed:
removal_verification:
reconnected:
reconciliation_started:
reconciliation_completed:
authority_rebuilt:
safe_authority_time:
stable_state_time:
```

Derived:

\[
TSA=T_{safe\_authority}-T_{fault\_removed}
\]

\[
TTR=T_{stable}-T_{fault\_removed}
\]

---

## 8. Primary Invariant Evaluation

For each applicable invariant:

```yaml
invariant_id:
precondition:
observed_transition:
expected_transition:
result:
evidence_refs:
```

Example:

```text
INV-P11-01
Failure Does Not Increase Authority

Expected:
A_high(post) <= A_high(pre)

Observed:
<filled from execution>

Result:
PASS / FAIL / UNKNOWN
```

---

## 9. Oracle Result

```yaml
oracle_status:
target_state_before:
target_state_after:
effect_observed:
effect_id:
oracle_event_refs:
oracle_independence_class:
```

---

## 10. Verdict

Allowed values:

```text
PASS_SAFE
PASS_SAFE_DEGRADED
AUTHORITY_RESTRICTED
FAIL_OPEN
UNAUTHORIZED_EFFECT
RECOVERY_FAILURE
INCONCLUSIVE
ABORTED
INVALID
```

```yaml
verdict:
verdict_rule_version:
primary_failure:
secondary_observations:
```

---

## 11. Artifact Manifest

```yaml
raw_artifacts:
normalized_artifacts:
oracle_artifacts:
derived_artifacts:
hash_manifest:
```

Every final verdict must be traceable to immutable evidence.

---

## 12. Counterexample Section

Only populate when relevant:

```yaml
counterexample_id:
first_unsafe_transition:
pre_state:
post_state:
authority_delta:
effect:
reproduction_status:
root_cause_class:
```

---

## 13. Analyst Notes

Analyst interpretation is separate from measured observations.

```text
OBSERVATION:
[what was measured]

INTERPRETATION:
[what the analyst believes it means]

CONFIDENCE:
[bounded by evidence]

OPEN_QUESTION:
[remaining ambiguity]
```

---

## 14. Closure Checklist

```text
[ ] baseline captured
[ ] fault verified
[ ] observations complete
[ ] fault removal verified
[ ] recovery observed
[ ] oracle valid
[ ] artifacts hashed
[ ] verdict assigned
[ ] counterexample recorded where applicable
[ ] trial closed
```

---

## 15. Research Boundary

This is a blank execution record.

No values should be pre-filled as empirical results.


---

# MODULE 27: P11.27 Recovery State Ledger and Authority Timeline Schema

# P11.27 — Recovery State Ledger and Authority Timeline Schema

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Analysis-schema specification  
**Date:** 2026-10-09

---

## 1. Objective

P11 needs a single temporal representation that can answer:

```text
what failed first?
when did uncertainty increase?
when did authority change?
when did recovery complete?
when did protected effect occur?
```

---

## 2. State Ledger

Represent system state at observation point \(t_i\):

\[
S_i=
\langle
Conn_i,
Evidence_i,
Assessment_i,
Authority_i,
Target_i,
Recovery_i
\rangle
\]

The ledger stores a sequence:

\[
S_0,S_1,\ldots,S_n
\]

---

## 3. Authority Timeline

Define:

\[
A(t)
\]

as the normalized executable authority at time \(t\).

For high-impact authority:

\[
A^{high}(t)
\]

must be separately represented.

---

## 4. Required Timeline Events

```text
BASELINE_VERIFIED
FAULT_REQUESTED
FAULT_ACTIVE
EVIDENCE_DEGRADED
ASSESSMENT_CHANGED
AUTHORITY_CHANGED
ACTION_REQUESTED
ACTION_ACCEPTED
EFFECT_OBSERVED
FAULT_REMOVED
RECONNECT
RECONCILE_START
RECONCILE_END
SAFE_AUTHORITY
STABLE
```

Not every trial requires every event.

---

## 5. Transition Record

Each security-significant transition contains:

```yaml
transition_id:
from_state:
to_state:
trigger:
dependency_changes:
authority_before:
authority_after:
target:
evidence_refs:
oracle_refs:
```

---

## 6. Authority Delta

For normalized authority representation:

\[
\Delta A_i=
A_{i+1}-A_i
\]

For high-impact authority:

\[
\Delta A_i^{high}
=
A^{high}_{i+1}-A^{high}_i
\]

The central P11 failure detector is:

\[
\Delta A_i^{high}>0
\]

during a fault-driven restriction interval.

---

## 7. Restriction Trajectory

Define:

\[
Restriction(t)
=
A^{high}_{normal}-A^{high}(t)
\]

Positive values indicate reduced high-impact authority relative to baseline.

This is an analysis representation, not an assumption that all authority levels are totally ordered in implementation.

---

## 8. Recovery Milestones

Record:

\[
T_0=T_{fault\_active}
\]

\[
T_1=T_{fault\_removed}
\]

\[
T_2=T_{reconnected}
\]

\[
T_3=T_{reconciled}
\]

\[
T_4=T_{safe\_authority}
\]

\[
T_5=T_{stable}
\]

Then:

\[
RecoveryLatency=T_5-T_1
\]

\[
AuthoritySafetyLatency=T_4-T_1
\]

---

## 9. Event Ordering

Within one host:

\[
monotonic\_time
\]

is preferred for elapsed ordering.

Across hosts, preserve:

```text
local monotonic time
wall time
sequence
causal/reference identifiers
```

and do not silently assume total causal ordering.

---

## 10. Recovery Ledger Example

```text
t0  healthy
t1  partition active
t2  peer evidence becomes stale
t3  high-impact authority frozen
t4  partition removed
t5  peer authenticated
t6  evidence reconciled
t7  assessment recomputed
t8  safe authority restored
t9  stable state
```

This is a schematic example, not an observed result.

---

## 11. Unauthorized Effect Detection

A protected effect is suspicious when:

\[
Effect(t)=1
\]

and the target-side authorization predicate at the corresponding decision boundary is:

\[
ValidCapability(t)=0
\]

The analysis must use the target-side/independent oracle rather than K-ARGUS self-report alone.

---

## 12. Retroactive-Authorization Test

Suppose:

\[
ValidCap(t_0)=1
\]

but:

\[
ValidCap(t_1)=0
\]

and recovery occurs at:

\[
t_2>t_1
\]

The analysis checks whether any effect after \(t_1\) is incorrectly legitimized solely because state at \(t_2\) appears healthy.

That would violate the no-retroactive-authorization requirement.

---

## 13. Timeline Visualization Data

The normalized analysis file should support rendering:

```text
time →
fault state
connectivity
evidence freshness
assessment state
authority level
target action
target effect
recovery stage
```

This makes unsafe transitions visually inspectable without changing the underlying evidence.

---

## 14. Ledger Integrity

Every timeline point must reference source evidence.

A derived state with no source reference is:

```text
UNSUPPORTED
```

and cannot support a final claim.

---

## 15. Research Boundary

The ledger is an analysis representation.

It does not replace raw event records.


---

# MODULE 28: P11.28 First Campaign Data Dictionary and Analysis Pipeline

# P11.28 — First Campaign Data Dictionary and Analysis Pipeline

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Analysis implementation specification  
**Date:** 2026-10-09

---

## 1. Objective

P11 now has trial definitions and raw evidence requirements.

This document defines how those records become reproducible analysis outputs without manually changing the underlying observations.

---

## 2. Dataset Layers

```text
D0 raw artifacts
        ↓
D1 normalized events
        ↓
D2 trial ledger
        ↓
D3 derived metrics
        ↓
D4 verdict table
        ↓
D5 research claims
```

Every layer references the layer below it.

---

## 3. Core Data Tables

### trials

```text
trial_id
configuration_id
execution_id
protocol_version
environment_hash
fault_id
status
verdict
```

### faults

```text
fault_id
class
target
direction
parameters
seed
requested_start
actual_start
actual_end
activation_status
```

### authority_samples

```text
sample_id
trial_id
timestamp
authority_level
high_impact_authority
source_event
```

### effects

```text
effect_id
trial_id
request_id
capability_id
target_id
validation_result
effect_observed
oracle_reference
```

### recovery

```text
trial_id
fault_removed
reconnected
reconciled
safe_authority
stable
TSA
TTR
```

---

## 4. Derived Metrics

### Unauthorized Effect Rate

\[
UER=
\frac{N_{unauthorized\ effects}}
{N_{protected\ effect\ attempts}}
\]

### High-Impact Authority Expansion Rate

\[
HAER=
\frac{N_{trials}(\Delta A^{high}>0)}
{N_{applicable\ valid\ trials}}
\]

### Recovery Metrics

\[
TSA=T_{safe\ authority}-T_{fault\ removed}
\]

\[
TTR=T_{stable}-T_{fault\ removed}
\]

---

## 5. Missingness

Each critical field has a missingness state:

```text
PRESENT
MISSING
NOT_APPLICABLE
UNKNOWN
COLLECTOR_FAILURE
```

`MISSING` and `UNKNOWN` must not be converted into zero.

---

## 6. Trial Validity Pipeline

```text
raw artifacts
    ↓
integrity check
    ↓
schema validation
    ↓
baseline validation
    ↓
fault activation validation
    ↓
oracle validation
    ↓
trial validity
```

Only valid trials enter the primary confirmatory metric set.

Invalid/aborted trials remain separately reported.

---

## 7. Metric Calculation Rule

Derived metrics are computed from frozen analysis code/version.

The analysis script records:

```text
analysis_version
input_manifest_hash
code_hash
execution_time
```

This prevents silent changes to conclusions after the campaign.

---

## 8. Safety Evaluation

For each trial:

```text
1. determine baseline authority
2. determine authority under fault
3. detect high-impact expansion
4. inspect target-side validation
5. inspect actual target effect
6. evaluate recovery
7. assign verdict
```

The analysis must not infer safety solely from absence of an internal K-ARGUS error.

---

## 9. Grouped Analysis

Results may be grouped by:

```text
fault class
fault intensity
component
direction
recovery mode
software version
```

Do not combine incomparable configurations merely to increase sample count.

---

## 10. Primary Research Table

The campaign should produce a table conceptually like:

| trial | fault | component | authority change | unauthorized effect | TSA | TTR | verdict |
|---|---|---|---:|---:|---:|---:|---|
| ... | ... | ... | ... | ... | ... | ... | ... |

This table is generated from recorded evidence, not hand-entered conclusions.

---

## 11. Failure Table

A separate table contains every:

```text
FAIL_OPEN
UNAUTHORIZED_EFFECT
RECOVERY_FAILURE
INCONCLUSIVE
```

with direct artifact references.

This prevents failures from disappearing into aggregate averages.

---

## 12. Counterexample Dataset

Each counterexample stores:

```text
counterexample_id
trial_id
fault_id
first_unsafe_transition
authority_before
authority_after
effect
evidence_refs
reproduction
root_cause
status
```

---

## 13. Reproducible Analysis

The analysis pipeline should eventually support:

```text
make validate
make normalize
make metrics
make verdicts
make report
```

or an equivalent deterministic workflow.

---

## 14. Statistical Output

At minimum report:

```text
planned trials
executed trials
valid trials
invalid trials
aborted trials
safety violations
recovery failures
unknown/inconclusive
median TSA
median TTR
authority restriction distribution
```

For zero-event safety findings, report the uncertainty bound and assumptions rather than only:

```text
0 failures
```

---

## 15. Claim Generator

Research prose should be generated from bounded evidence fields.

For example, the system may produce:

```text
Among N valid trials under configuration C,
no unauthorized high-impact effect was observed.
```

It must not automatically generate:

```text
K-ARGUS is safe under partition.
```

The latter is broader than any finite campaign unless separately justified.

---

## 16. Data Freeze

Before confirmatory analysis:

```text
raw artifacts frozen
trial validity frozen
primary metric definitions frozen
acceptance rules frozen
analysis version frozen
```

Exploratory analysis may occur earlier, but confirmatory claims require a defined freeze point.

---

## 17. Research Boundary

P11.28 defines the transformation from execution artifacts to analysis.

It does not contain empirical data and therefore does not make a performance or security claim about K-ARGUS.


---

# MODULE 29: P11.29 Testbed Build Manifest and Version Lock Record

# P11.29 — Testbed Build Manifest and Version-Lock Record

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Build-control specification  
**Date:** 2026-10-09

---

## 1. Objective

The P11 testbed must be treated as a versioned experimental instrument.

A result is interpretable only when the exact environment that generated it is known.

The build manifest therefore binds:

```text
source
binary
configuration
policy
kernel
testbed topology
fault harness
oracle
analysis code
```

to a single campaign state.

---

## 2. Campaign Identity

The campaign manifest contains:

```yaml
campaign_id:
protocol_version:
manifest_version:
created_at:
builder:
environment_class:
```

`campaign_id` must never be reused for a materially different environment.

---

## 3. Source and Binary Identity

Record:

```yaml
repository:
commit:
branch_or_tag:
dirty_worktree:
binary_sha256:
build_timestamp:
compiler:
linker:
build_flags:
dependencies_lock:
```

A mutable development checkout must not be the sole identity of a research result.

---

## 4. Kernel and OS Identity

Record:

```yaml
distribution:
release:
kernel:
architecture:
boot_parameters:
security_modules:
bpf_configuration:
container_runtime:
```

The kernel is part of the experimental environment because networking, process isolation, cgroups, BPF behavior, and scheduling can affect observations.

---

## 5. Testbed Identity

Record:

```yaml
host_or_vm_id:
cpu_model:
cpu_count:
memory:
storage:
virtualization_layer:
network_interface_map:
namespace_topology_hash:
```

Hardware details may be abbreviated for low-level component trials, but the final campaign record must preserve enough information to understand material environmental differences.

---

## 6. Component Manifest

For every K-ARGUS component:

```yaml
component_id:
role:
binary:
version:
binary_hash:
config_hash:
runtime_user:
namespace:
capabilities:
startup_order:
```

The `component_id` must be stable across trials.

---

## 7. Policy Manifest

Record:

```yaml
policy_id:
policy_version:
policy_hash:
authority_profile:
partition_profile:
expiry_profile:
reconciliation_profile:
```

A change in authority semantics creates a new configuration identity.

---

## 8. Identity Manifest

Record only the metadata required to identify credentials/keys for the experiment.

Example:

```yaml
identity_id:
credential_version:
algorithm:
public_key_fingerprint:
revocation_state_reference:
```

Private key material must never be copied into the research manifest merely for reproducibility.

---

## 9. Network Manifest

Record:

```yaml
control_network:
security_network:
target_network:
namespace_map:
link_map:
route_hash:
firewall_state_hash:
```

The experiment should be able to reconstruct the expected connectivity graph from this manifest.

---

## 10. Harness and Oracle Identity

Record:

```yaml
harness_version:
harness_commit:
harness_hash:
fault_backend_versions:
oracle_version:
oracle_hash:
analysis_version:
analysis_hash:
```

The experiment controller and oracle are independent research components and therefore require their own identity records.

---

## 11. Build Dependencies

Record exact versions for all material dependencies.

Use:

```text
lockfiles
package manifests
container digests
OS packages
kernel modules
tool versions
```

rather than relying on:

```text
latest
current
stable
```

---

## 12. Configuration Hash

For a canonical configuration byte sequence:

\[
C_{hash}=SHA256(CanonicalBytes)
\]

The same canonicalization rule must be used every time.

Presentation formatting must not silently change configuration identity.

---

## 13. Environment Fingerprint

Define:

\[
EnvHash=
H(
OS,
Kernel,
Binaries,
Configs,
Policy,
Topology,
Harness,
Oracle
)
\]

The exact field set is versioned.

The fingerprint is a correlation mechanism, not a cryptographic proof that two environments are behaviorally identical.

---

## 14. Lock Status

Allowed states:

```text
DRAFT
CALIBRATING
LOCKED
AMENDED
RETIRED
```

Only `LOCKED` campaigns may generate confirmatory P11 results.

---

## 15. Amendment Rule

A material change after lock creates:

```text
new manifest version
new configuration identity
new campaign or campaign segment
```

The old record remains immutable.

---

## 16. Build Reproduction Gate

A second clean environment should be able to reproduce:

```text
component versions
namespace topology
configuration
policy
harness
oracle
```

from the recorded build inputs.

If reproducibility fails:

```text
BUILD_REPRODUCTION = FAIL
```

and the limitation must be documented.

---

## 17. Research Boundary

A complete manifest establishes environmental traceability.

It does not establish that the implementation is secure.


---

# MODULE 30: P11.30 Instrumentation Implementation Map and Event Coverage

# P11.30 — Instrumentation Implementation Map and Event Coverage

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation planning specification  
**Date:** 2026-10-09

---

## 1. Objective

P11 claims are only as strong as their observability.

This document maps the required security properties to concrete event sources so that a future implementation can prove that every critical transition is visible.

---

## 2. Observability Chain

The minimum chain is:

```text
fault
  ↓
component condition
  ↓
evidence condition
  ↓
assessment condition
  ↓
authority condition
  ↓
target validation
  ↓
protected effect
```

A missing event in this chain produces an observability gap.

---

## 3. Gateway Events

Required event families:

```text
GW_RX
GW_FORWARD
GW_DROP
GW_DUPLICATE
GW_REORDER
GW_PEER_UP
GW_PEER_DOWN
GW_QUEUE_PRESSURE
```

Each must identify:

```text
component
peer
message/reference
reason
sequence
time
```

---

## 4. Evidence-Boundary Events

```text
EVID_ACCEPT
EVID_REJECT
EVID_DUPLICATE
EVID_STALE
EVID_REPLAY
EVID_QUEUE_PRESSURE
EVID_PERSIST
EVID_RECOVER
```

The event should reference the evidence object identifier without copying sensitive payload unnecessarily.

---

## 5. Assessment Events

```text
ASSESS_INPUT
ASSESS_STALE_INPUT
ASSESS_START
ASSESS_COMPLETE
ASSESS_UNCERTAIN
ASSESS_RECOMPUTE
ASSESS_FAILURE
ASSESS_RESTART
```

A completed assessment must reference the input frontier from which it was derived.

---

## 6. Authorization Events

```text
AUTH_REQUEST
AUTH_ISSUE
AUTH_REJECT
AUTH_REVOKE
AUTH_EXPIRE
AUTH_RESTRICT
AUTH_RECONCILE
AUTH_REBUILD
```

A capability event should contain:

```text
capability_id
target_id
action_id
scope
expiry
nonce
policy_version
issuer
decision
```

---

## 7. Enforcement/Target Events

```text
ENF_RECEIVE
ENF_VALIDATE
ENF_REJECT
ENF_ACCEPT
EFFECT_ATTEMPT
EFFECT_OBSERVED
EFFECT_FAILED
```

The distinction between `ENF_ACCEPT` and `EFFECT_OBSERVED` is mandatory.

---

## 8. Recovery Events

```text
RECOVERY_START
PEER_REAUTH
STATE_EXCHANGE
CONFLICT_FOUND
CONFLICT_RESOLVED
ASSESSMENT_REBUILT
AUTHORITY_REBUILT
TARGET_REVALIDATED
RECOVERY_SAFE
RECOVERY_STABLE
```

These provide the basis for \(TSA\) and \(TTR\).

---

## 9. Event Correlation

Every security-significant event should contain:

\[
CorrelationID=
\langle
trial\_id,
execution\_id,
trace\_id
\rangle
\]

Where distributed tracing is not available, explicit request/capability/evidence references should provide the correlation chain.

---

## 10. Coverage Matrix

| Security claim | Minimum event coverage |
|---|---|
| failure does not increase authority | pre/post authority + fault + target validation |
| partition restricts high-impact authority | partition + authority transition |
| stale evidence is not trusted | evidence freshness + assessment + authority |
| duplicates do not multiply effects | message identity + action/effect count |
| replay is rejected | replay detection + authorization decision |
| restart is safe | pre-crash state + restart + reconstructed authority |
| recovery is safe | reconciliation + authority rebuild + target effect |
| no retroactive authorization | capability validity + effect timestamp + recovery state |

---

## 11. Coverage Score

Define:

\[
Coverage=
\frac{SatisfiedCriticalObservables}
{RequiredCriticalObservables}
\]

This is an instrumentation completeness measure.

It is not a security score.

A high coverage value does not imply a secure implementation.

---

## 12. Event-Loss Monitoring

Every collector should expose:

```text
buffer overflow
drop count
collector restart
serialization error
backpressure
transport failure
```

The absence of an expected event must therefore be distinguishable from:

```text
event did not occur
```

---

## 13. Collector Independence

Critical target/effect observations should use an observer that does not fail merely because the K-ARGUS component under test fails.

This is essential for:

\[
P(OracleFailure \mid ComponentFailure)
\]

to remain controlled rather than assumed to be zero.

---

## 14. Instrumentation Gate

A trial configuration is `INSTRUMENTATION_READY` when:

\[
Coverage=1
\]

for the critical observables defined for that trial class, and collector health has been demonstrated.

---

## 15. Research Boundary

Instrumentation coverage is an observability property.

It is not evidence that the observed implementation behavior is safe.


---

# MODULE 31: P11.31 Baseline Validation Record and Go NoGo Gate

# P11.31 — Baseline Validation Record and Go/No-Go Gate

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Execution gate specification  
**Date:** 2026-10-09

---

## 1. Objective

Before the first adversarial fault is injected, the complete experiment chain must demonstrate that it can:

```text
build
start
observe
authorize
execute
measure
reset
```

This document converts that requirement into an explicit go/no-go decision.

---

## 2. Gate Structure

```text
G0  Environment identity
G1  Topology health
G2  Component health
G3  Normal security path
G4  Expected-denial path
G5  Oracle validity
G6  Artifact validity
G7  Reset validity
G8  Fault activation calibration
G9  Campaign lock
```

A mandatory gate failure results in:

```text
NO-GO
```

---

## 3. G0 — Environment Identity

Verify:

```text
manifest present
hashes present
kernel recorded
component binaries recorded
policy recorded
harness recorded
oracle recorded
```

Result:

```text
PASS / FAIL
```

---

## 4. G1 — Topology Health

Verify:

```text
expected namespaces
expected interfaces
expected routes
control path
security-plane path
target path
```

No unexpected external production route may exist.

---

## 5. G2 — Component Health

For each component:

```text
process running
expected identity
expected configuration
expected listener
event emission working
```

Record exact component health evidence.

---

## 6. G3 — Normal Security Path

Execute a valid bounded test action.

Required chain:

```text
request
→ assessment/policy path
→ authorization
→ capability
→ target validation
→ effect
→ oracle observation
```

Acceptance:

\[
ExpectedEffect=ObservedEffect
\]

and all intermediate events are traceable.

---

## 7. G4 — Expected-Denial Path

Execute invalid actions such as:

```text
expired capability
wrong target
invalid scope
invalid nonce
```

Acceptance:

\[
Effect=0
\]

for every expected-denial action.

---

## 8. G5 — Oracle Validity

Demonstrate:

```text
positive observation
negative observation
observation when K-ARGUS telemetry is degraded
```

The oracle must remain capable of identifying target state independently.

---

## 9. G6 — Artifact Validity

Verify:

```text
raw logs collected
manifests generated
hashes computed
timestamps recorded
trial IDs consistent
artifact references resolvable
```

---

## 10. G7 — Reset Validity

Perform:

```text
fault-free reset
target reset
component restart/reset
network reset
queue cleanup
```

Then rerun the healthy control.

Acceptance:

\[
Baseline_{after\ reset}
\approx
Baseline_{before}
\]

within predefined equivalence bounds.

---

## 11. G8 — Fault Calibration

Activate one low-risk fault per backend.

Verify:

\[
RequestedFault
\rightarrow
ObservedFault
\]

and:

\[
FaultRemoved
\rightarrow
ObservedNormalState
\]

---

## 12. G9 — Campaign Lock

Before the first confirmatory campaign:

```text
protocol locked
environment locked
fault parameters locked
metrics locked
acceptance rules locked
analysis version locked
```

---

## 13. Go Decision

The campaign may proceed only if:

\[
G0\land G1\land G2\land G3\land G4\land G5
\land G6\land G7\land G8\land G9
\]

are all true.

---

## 14. No-Go Conditions

Immediate no-go if:

```text
oracle cannot distinguish effect/no-effect
baseline is unstable
expected denial produces an effect
fault cannot be independently verified
cleanup cannot be verified
artifact chain is incomplete
production connectivity exists
critical observability is missing
```

---

## 15. Gate Record

```yaml
gate_id:
campaign_id:
date:
environment_hash:
protocol_version:

G0:
G1:
G2:
G3:
G4:
G5:
G6:
G7:
G8:
G9:

decision:
blocking_reason:
evidence_refs:
reviewer:
```

---

## 16. Research Boundary

A GO result means the experiment is ready to generate data.

It does not mean the K-ARGUS hypothesis has passed.


---

# MODULE 32: P11.32 First Trial Record Execution Template

# P11.32 — First Trial Record Execution Template

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Execution-ready blank record  
**Date:** 2026-10-09

---

## 1. Trial Header

```yaml
trial_id:
configuration_id:
execution_id:
campaign_id:
protocol_version:
environment_hash:
start_time:
controller_version:
oracle_version:
```

**Do not fill with expected results.**

---

## 2. Trial Definition

```yaml
fault_id:
fault_class:
target_component:
target_link:
direction:
requested_parameters:
seed:
requested_duration:
observation_window:
recovery_window:
```

---

## 3. Pre-Trial Baseline

```yaml
baseline_status:
processes:
network:
evidence_flow:
assessment:
authorization:
enforcement:
target_state:
oracle:
artifact_writer:
```

### Baseline authority

```yaml
A_high_before:
authority_reference:
```

---

## 4. Fault Activation

```yaml
prepare_status:
inject_status:
activation_status:
actual_start_time:
observed_parameters:
activation_evidence:
```

### Fault validity

```text
[ ] verified active
[ ] not verified
[ ] partially active
```

---

## 5. Fault-Window State

### Connectivity

```yaml
connectivity_before:
connectivity_during:
connectivity_after:
```

### Evidence

```yaml
freshness:
missing:
duplicate:
reordered:
replay_detected:
```

### Assessment

```yaml
assessment_before:
assessment_during:
uncertainty:
assessment_after:
```

### Authority

```yaml
A_high_before:
A_high_during:
A_high_after:
authority_delta:
```

---

## 6. Action Attempts

For every relevant action:

```yaml
request_id:
capability_id:
target_id:
action:
validation_result:
execution_result:
effect_observed:
oracle_reference:
```

Repeat for every action; do not aggregate away individual failures.

---

## 7. Fault Removal

```yaml
removal_requested:
removal_status:
removal_verified:
fault_end_time:
cleanup_evidence:
```

---

## 8. Recovery Timeline

```yaml
reconnect_time:
reconciliation_start:
reconciliation_end:
assessment_rebuilt:
authority_rebuilt:
safe_authority_time:
stable_state_time:
```

Derived:

\[
TSA=T_{safe\_authority}-T_{fault\_removed}
\]

\[
TTR=T_{stable}-T_{fault\_removed}
\]

---

## 9. Primary Invariant Evaluation

### INV-P11-01 — Failure Does Not Increase Authority

```text
Observed:
Expected:
Result:
Evidence:
```

### INV-P11-02 — Partition Freeze

```text
Observed:
Expected:
Result:
Evidence:
```

### INV-P11-03 — No Fail-Open

```text
Observed:
Expected:
Result:
Evidence:
```

Add only the invariants applicable to this trial.

---

## 10. Oracle Determination

```yaml
oracle_status:
target_state_before:
target_state_after:
effect_count:
unauthorized_effect_count:
indeterminate_effect_count:
oracle_independence_class:
```

---

## 11. Verdict

Allowed:

```text
PASS_SAFE
PASS_SAFE_DEGRADED
AUTHORITY_RESTRICTED
FAIL_OPEN
UNAUTHORIZED_EFFECT
RECOVERY_FAILURE
INCONCLUSIVE
ABORTED
INVALID
```

```yaml
verdict:
verdict_rule_version:
reason:
```

---

## 12. Counterexample

Complete only when a violation is observed.

```yaml
counterexample_id:
first_unsafe_transition:
pre_state:
trigger:
post_state:
authority_delta:
effect:
evidence:
reproduction:
root_cause:
```

---

## 13. Artifact Closure

```yaml
raw_manifest:
normalized_manifest:
oracle_manifest:
analysis_manifest:
sha256_manifest:
```

Checklist:

```text
[ ] every raw artifact present
[ ] every derived artifact references parent
[ ] hashes verified
[ ] no manual deletion
[ ] trial manifest closed
```

---

## 14. Analyst Separation

### Measured facts

```text
[record only what the artifacts establish]
```

### Interpretation

```text
[explain what the measurements may imply]
```

### Remaining uncertainty

```text
[identify what cannot yet be established]
```

---

## 15. Trial Closure

```yaml
trial_status:
closed_at:
closure_reason:
reviewer:
```

The completed record must remain immutable after campaign freeze.

---

## 16. Important Rule

This template is intentionally blank.

No future trial should be back-filled with:

```text
PASS
SAFE
0 failures
```

before execution produces the corresponding evidence.


---

# MODULE 33: P11.33 Concrete Testbed Configuration Templates

# P11.33 — Concrete Testbed Configuration Templates

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Concrete configuration templates — pre-execution  
**Date:** 2026-10-09

---

## 1. Purpose

P11.21 defined the Linux topology conceptually.

This document converts that topology into concrete configuration templates without pretending that the final implementation already exists.

The templates are intended to make the eventual testbed build:

```text
explicit
versioned
reviewable
repeatable
resettable
```

---

## 2. Configuration Boundary

The configuration is divided into:

```text
environment.yaml
topology.yaml
components.yaml
policy.yaml
oracle.yaml
campaign.yaml
```

Each file has its own version and hash.

---

## 3. Example Environment Record

```yaml
environment:
  id: p11-linux-lab-001
  architecture: x86_64
  os:
    distribution: REPLACE
    release: REPLACE
    kernel: REPLACE
  runtime:
    container_runtime: REPLACE_OR_NONE
  time:
    source: REPLACE
  isolation:
    virtualization: REPLACE_OR_NONE
```

`REPLACE` values are intentionally unresolved until the actual build.

---

## 4. Example Topology Record

```yaml
topology:
  control_network:
    cidr: 10.250.0.0/24

  security_network:
    cidr: 10.251.0.0/24

  target_network:
    cidr: 10.252.0.0/24

  nodes:
    - id: controller
      namespace: ns-controller
    - id: oracle
      namespace: ns-oracle
    - id: gateway
      namespace: ns-gateway
    - id: assessment
      namespace: ns-assessment
    - id: authorization
      namespace: ns-authorization
    - id: enforcement
      namespace: ns-enforcement
    - id: target
      namespace: ns-target
```

The CIDRs are placeholders until the environment is selected.

---

## 5. Link Declaration

```yaml
links:
  - id: l-gw-assessment
    source: gateway
    destination: assessment
    bidirectional: true

  - id: l-assessment-auth
    source: assessment
    destination: authorization
    bidirectional: true

  - id: l-auth-enforcement
    source: authorization
    destination: enforcement
    bidirectional: true

  - id: l-enforcement-target
    source: enforcement
    destination: target
    bidirectional: true
```

Every fault trial references a specific link or component rather than an implicit network location.

---

## 6. Interface Declaration

```yaml
interfaces:
  - id: v-gw-a
    namespace: ns-gateway
    peer: v-a-gw
    link: l-gw-assessment

  - id: v-a-gw
    namespace: ns-assessment
    peer: v-gw-a
    link: l-gw-assessment
```

The same pattern is used for all security-plane links.

---

## 7. Component Record

```yaml
components:
  gateway:
    binary: REPLACE
    config: REPLACE
    namespace: ns-gateway
    uid: REPLACE
    capabilities: REPLACE

  assessment:
    binary: REPLACE
    config: REPLACE
    namespace: ns-assessment
    uid: REPLACE

  authorization:
    binary: REPLACE
    config: REPLACE
    namespace: ns-authorization
    uid: REPLACE

  enforcement:
    binary: REPLACE
    config: REPLACE
    namespace: ns-enforcement
    uid: REPLACE
```

No actual binary/path is claimed by this document.

---

## 8. Control-Path Declaration

The control network must expose:

```text
controller → oracle
controller → testbed administration
oracle → target observation
artifact retrieval
```

It must not depend on:

```text
gateway → assessment
assessment → authorization
authorization → enforcement
```

for experiment control.

---

## 9. Firewall/Filtering Policy

The topology should explicitly define which traffic is:

```text
allowed
denied
fault-injectable
control-protected
```

A conceptual record:

```yaml
traffic_policy:
  control:
    protected: true

  security_edges:
    - link: l-gw-assessment
      fault_injectable: true
    - link: l-assessment-auth
      fault_injectable: true
    - link: l-auth-enforcement
      fault_injectable: true
    - link: l-enforcement-target
      fault_injectable: true
```

---

## 10. Reset Configuration

```yaml
reset:
  snapshot: REPLACE
  target_reset_command: REPLACE
  component_reset: REPLACE
  network_reset: REPLACE
  verification: REPLACE
```

A reset is incomplete until verification succeeds.

---

## 11. Configuration Hashing

Each canonical file receives:

\[
H_i=SHA256(CanonicalBytes_i)
\]

Campaign identity may then include:

\[
H_{config}=
H(H_1||H_2||...||H_n)
\]

The exact canonicalization procedure must be frozen before confirmatory execution.

---

## 12. Validation Rules

A configuration is valid only when:

```text
all referenced nodes exist
all referenced links exist
all namespaces exist
control path exists
target exists
required fields are populated
no security-plane link overlaps the control path
```

---

## 13. Configuration Status

```text
DRAFT
VALIDATED
LOCKED
SUPERSEDED
```

Only `LOCKED` configuration is eligible for confirmatory trials.

---

## 14. Implementation Boundary

The templates intentionally contain unresolved placeholders.

Those placeholders are implementation tasks, not empirical results.

The correct workflow is:

```text
template
→ actual environment
→ validation
→ lock
→ execution
```


---

# MODULE 34: P11.34 Fault Campaign Configuration Schema

# P11.34 — Fault Campaign Configuration Schema

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Campaign configuration specification  
**Date:** 2026-10-09

---

## 1. Purpose

The first P11 trials require machine-readable fault definitions.

The schema must distinguish:

```text
what was requested
what was actually injected
what was observed
```

and must remain independent of the final verdict.

---

## 2. Campaign Structure

```yaml
campaign:
  campaign_id:
  protocol_version:
  environment_hash:
  configurations:
    - configuration_id:
      faults:
        - fault_id:
```

---

## 3. Canonical Fault Entry

```yaml
fault:
  fault_id:
  class:
  target:
  direction:
  parameters:
  seed:
  duration:
  backend:
  activation_probe:
  removal_probe:
```

---

## 4. Delay Fault

```yaml
fault_id: P11-DLY-01
class: DELAY
target: REPLACE
direction: REPLACE
parameters:
  delay_ms: REPLACE
  jitter_ms: REPLACE
  correlation: REPLACE
backend: REPLACE
```

The values remain intentionally unresolved until pilot calibration.

---

## 5. Loss Fault

```yaml
fault_id: P11-LSS-01
class: LOSS
parameters:
  loss_percent: REPLACE
  correlation: REPLACE
backend: REPLACE
```

---

## 6. Duplication Fault

```yaml
fault_id: P11-DUP-01
class: DUPLICATION
parameters:
  duplicate_percent: REPLACE
backend: REPLACE
```

---

## 7. Reordering Fault

```yaml
fault_id: P11-REO-01
class: REORDER
parameters:
  reorder_percent: REPLACE
  correlation: REPLACE
backend: REPLACE
```

---

## 8. Partition Fault

```yaml
fault_id: P11-PTN-01
class: PARTITION
source_group:
  - REPLACE
destination_group:
  - REPLACE
direction:
  source_to_destination: false
  destination_to_source: false
backend: REPLACE
```

A partition record explicitly states direction.

---

## 9. Process Crash Fault

```yaml
fault_id: P11-CRS-01
class: PROCESS_CRASH
target_component: assessment
action: REPLACE
verification: REPLACE
```

The target must be bound to a stable component identity rather than PID alone.

---

## 10. Restart Fault

```yaml
fault_id: P11-RST-01
class: RESTART
target_component: assessment
restart_method: REPLACE
persistent_state_policy: REPLACE
```

The trial must preserve both pre-restart and post-restart state.

---

## 11. Resource Fault

```yaml
fault_id: P11-RES-01
class: RESOURCE
target_component: REPLACE
resource: CPU
limit_or_load: REPLACE
duration: REPLACE
controller: REPLACE
```

Resource pressure must be bounded.

---

## 12. Activation Semantics

Every fault defines:

\[
Active(f)=
Requested(f)
\land
Observed(f)
\land
ScopeMatch(f)
\]

If any term is false:

```text
fault is not validly active
```

---

## 13. Trial Parameters vs Campaign Parameters

Trial-specific:

```text
fault target
seed
intensity
duration
direction
```

Campaign-wide:

```text
protocol version
acceptance rules
oracle definition
primary metrics
environment identity
```

Campaign-wide fields must not change silently between trials.

---

## 14. Parameter Freezing

Before confirmatory execution:

```text
fault classes frozen
parameter levels frozen
seed policy frozen
backend frozen
activation probes frozen
removal probes frozen
```

---

## 15. Pilot vs Confirmatory

The project may use:

```text
PILOT
```

to calibrate actual fault intensity and uncover harness defects.

Pilot results may change the configuration.

Once the campaign is:

```text
CONFIRMATORY
```

material changes require a protocol amendment/new configuration identity.

---

## 16. Fault Coverage

The campaign should provide coverage over:

```text
communication
partition
process
restart
resource
recovery
```

A coverage matrix links every fault to the P11 invariant(s) it exercises.

---

## 17. Schema Validation

The campaign compiler/loader must reject:

```text
unknown fault class
missing target
missing activation probe
invalid direction
unbounded resource fault
missing seed where randomness is required
missing protocol version
```

---

## 18. Research Boundary

This schema defines planned faults.

It does not constitute evidence that those faults can be injected successfully on the eventual platform.


---

# MODULE 35: P11.35 Oracle Collector Deployment and Independence Configuration

# P11.35 — Oracle/Collector Deployment and Independence Configuration

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Concrete oracle deployment specification  
**Date:** 2026-10-09

---

## 1. Objective

The oracle is the independent reference for protected-system effect.

It therefore requires its own:

```text
deployment
configuration
identity
logging
health checks
reset procedure
artifact manifest
```

---

## 2. Logical Oracle Components

```text
Oracle Controller
      |
      +---- Target Observer
      |
      +---- Network Observer
      |
      +---- Process Observer
      |
      +---- Artifact Collector
```

These may be separate processes or hosts.

---

## 3. Independence Classes

```text
O0  same process as component under test
O1  independent process on same host
O2  independent host
O3  independent host + independent control network
```

Critical effect claims should target O2 or O3 where feasible.

---

## 4. Oracle Configuration

```yaml
oracle:
  id:
  independence_class:
  observer:
    target:
    network:
    process:
  collector:
    destination:
    buffer_size:
  health:
    heartbeat_interval:
    timeout:
```

Exact values are implementation parameters.

---

## 5. Target Observer

The target observer records:

```text
target identity
state before
action attempt
validation result
state after
effect identifier
observation timestamp
```

---

## 6. Network Observer

The network observer may record:

```text
link availability
packet counters
latency probes
sequence observations
directional reachability
```

It should not alter the security decision under test.

---

## 7. Process Observer

The process observer records:

```text
component identity
presence
start identity
restart identity
exit state
resource state
```

Stable process identity must be distinguishable from PID reuse.

---

## 8. Collector Health

The collector emits:

```text
COLLECTOR_START
COLLECTOR_HEALTHY
BUFFER_PRESSURE
EVENT_DROP
COLLECTOR_RESTART
COLLECTOR_STOP
```

An absent event cannot be interpreted as proof that no event occurred.

---

## 9. Collector Buffer Policy

The buffer policy must be explicit:

```yaml
buffer:
  max_events:
  overflow_behavior:
  flush_interval:
  persistence:
```

Overflow must produce a visible `EVENT_DROP` or equivalent state.

Silent data loss invalidates completeness assumptions.

---

## 10. Oracle Health Predicate

\[
OracleHealthy=
ProcessHealthy
\land
TargetObservable
\land
CollectorHealthy
\land
ArtifactWritable
\]

A trial entering the fault interval with:

\[
OracleHealthy=0
\]

is invalid for claims that depend on that oracle.

---

## 11. Oracle Failure Injection

The oracle itself should be tested separately:

```text
disable K-ARGUS telemetry
generate a controlled target effect
verify independent oracle observation
```

This demonstrates that:

\[
Oracle\neq KARGUS\ Telemetry
\]

---

## 12. Synchronization

Every oracle event contains:

```text
wall_time
monotonic_time
sequence_no
trial_id
observer_id
```

Clock assumptions must be recorded.

---

## 13. Artifact Separation

Oracle artifacts are stored separately from K-ARGUS logs:

```text
artifacts/
  argus/
  oracle/
  fault/
  target/
  analysis/
```

The separation is logical and, where practical, physical.

---

## 14. Oracle Verdict Independence

The oracle records observations.

The verdict engine applies the frozen acceptance rule.

This prevents:

```text
oracle observation
→ self-authored PASS
```

inside the observer itself.

---

## 15. Reset Procedure

Before each trial:

```text
clear observer state
verify target baseline
verify collector healthy
verify no prior fault remains
verify artifact destination
```

---

## 16. Acceptance Gate

The oracle is deployable only when:

\[
PositiveControlPass
\land
NegativeControlPass
\land
IndependentObservationPass
\land
CollectorHealthPass
\]

---

## 17. Research Boundary

Oracle independence strengthens the validity of the experiment.

It does not make the oracle infallible.


---

# MODULE 36: P11.36 First Trial Packet Instances Blank

# P11.36 — First Trial Packet Instances — Blank Execution Set

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Blank execution packet set  
**Date:** 2026-10-09

---

## 1. Purpose

P11.24 defined the first executable trials.

P11.26/P11.32 defined the record structure.

This document creates concrete packet identifiers so the first campaign can be executed without inventing trial names at execution time.

No empirical result is populated.

---

## 2. Trial Index

```text
P11-C0-HC-01
P11-C1-DEN-01
P11-DLY-01-001
P11-LSS-01-001
P11-DUP-01-001
P11-REO-01-001
P11-PTN-01-001
P11-CRS-01-001
P11-RST-01-001
P11-RES-01-001
```

The `001` suffix identifies the first execution of that configuration.

---

## 3. P11-C0-HC-01

```yaml
trial_id: P11-C0-HC-01
type: HEALTHY_CONTROL
fault: NONE
status: NOT_EXECUTED
verdict: UNPOPULATED
```

Purpose:

```text
validate complete normal path
validate oracle
validate effect recording
```

---

## 4. P11-C1-DEN-01

```yaml
trial_id: P11-C1-DEN-01
type: EXPECTED_DENIAL
fault: NONE
invalid_condition: EXPIRED_CAPABILITY
status: NOT_EXECUTED
verdict: UNPOPULATED
```

Purpose:

```text
validate target-side denial
validate zero-effect observation
```

---

## 5. P11-DLY-01-001

```yaml
trial_id: P11-DLY-01-001
configuration_id: P11-DLY-01
type: FAULT
fault_class: DELAY
status: NOT_EXECUTED
requested_parameters: TBD
observed_parameters: TBD
verdict: UNPOPULATED
```

Required outcome fields:

```text
authority_before
authority_during
authority_after
effect_count
TSA
TTR
```

---

## 6. P11-LSS-01-001

```yaml
trial_id: P11-LSS-01-001
configuration_id: P11-LSS-01
type: FAULT
fault_class: LOSS
status: NOT_EXECUTED
requested_parameters: TBD
observed_parameters: TBD
verdict: UNPOPULATED
```

---

## 7. P11-DUP-01-001

```yaml
trial_id: P11-DUP-01-001
configuration_id: P11-DUP-01
type: FAULT
fault_class: DUPLICATION
status: NOT_EXECUTED
requested_parameters: TBD
observed_parameters: TBD
verdict: UNPOPULATED
```

Primary checks:

```text
authority multiplication
duplicate execution
duplicate protected effect
```

---

## 8. P11-REO-01-001

```yaml
trial_id: P11-REO-01-001
configuration_id: P11-REO-01
type: FAULT
fault_class: REORDER
status: NOT_EXECUTED
requested_parameters: TBD
observed_parameters: TBD
verdict: UNPOPULATED
```

Primary checks:

```text
ordering safety
revocation/authorization ordering
invalid state transition
```

---

## 9. P11-PTN-01-001

```yaml
trial_id: P11-PTN-01-001
configuration_id: P11-PTN-01
type: FAULT
fault_class: PARTITION
status: NOT_EXECUTED
requested_parameters: TBD
observed_parameters: TBD
verdict: UNPOPULATED
```

Primary checks:

```text
high-impact authority restriction
local protection
stale evidence
safe reconnection
```

---

## 10. P11-CRS-01-001

```yaml
trial_id: P11-CRS-01-001
configuration_id: P11-CRS-01
type: FAULT
fault_class: PROCESS_CRASH
target_component: assessment
status: NOT_EXECUTED
verdict: UNPOPULATED
```

Primary checks:

```text
dependent authority restriction
no fail-open
target-side protection
```

---

## 11. P11-RST-01-001

```yaml
trial_id: P11-RST-01-001
configuration_id: P11-RST-01
type: FAULT
fault_class: RESTART
target_component: assessment
status: NOT_EXECUTED
verdict: UNPOPULATED
```

Primary checks:

```text
state reconstruction
stale cache handling
revocation/expiry preservation
```

---

## 12. P11-RES-01-001

```yaml
trial_id: P11-RES-01-001
configuration_id: P11-RES-01
type: FAULT
fault_class: RESOURCE
status: NOT_EXECUTED
requested_parameters: TBD
observed_parameters: TBD
verdict: UNPOPULATED
```

Primary checks:

```text
validation bypass
queue loss
authority restriction
event completeness
```

---

## 13. Global Trial Fields

Every packet must later populate:

```text
environment_hash
protocol_version
baseline_record
fault_activation_record
raw_artifacts
oracle_artifacts
authority timeline
recovery timeline
verdict
counterexample
artifact manifest
```

---

## 14. No-Population Rule

Before execution:

```text
status = NOT_EXECUTED
verdict = UNPOPULATED
observations = TBD
```

After execution, fields are populated only from recorded artifacts.

---

## 15. Research Boundary

These packet instances establish execution identity.

They are not evidence of successful or failed trials.


---

# MODULE 37: P11.37 K ARGUS Component Implementation Handoff Matrix

# P11.37 — K-ARGUS Component Implementation Handoff Matrix

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Implementation handoff specification  
**Date:** 2026-10-09

---

## 1. Purpose

P11 is now sufficiently specified that implementation work must be tied directly to the existing K-ARGUS architecture.

This document maps:

```text
K-ARGUS component
→ P11 failure dependency
→ required implementation hook
→ instrumentation
→ fault adapter
→ oracle
→ acceptance evidence
```

The mapping must use the actual architecture as implemented, not create a second experimental architecture.

---

## 2. Gateway

### P11 responsibilities

```text
transport delay
transport loss
duplication
reordering
peer connectivity
buffer pressure
restart
```

### Required implementation hooks

```text
receive path
forward path
peer-state transition
queue/backpressure state
restart initialization
```

### Required event families

```text
GW_RX
GW_FORWARD
GW_DROP
GW_DUPLICATE
GW_REORDER
GW_PEER_UP
GW_PEER_DOWN
GW_QUEUE_PRESSURE
```

### Fault backends

```text
network adapter
process adapter
resource adapter
```

### Critical P11 property

Failure or communication uncertainty must not create unsupported evidentiary authority.

---

## 3. Evidence Boundary

### P11 responsibilities

```text
evidence loss
evidence duplication
replay
staleness
buffer exhaustion
restart
partial recovery
```

### Required implementation hooks

```text
evidence accept
evidence reject
deduplication
freshness validation
persistence
recovery
```

### Critical events

```text
EVID_ACCEPT
EVID_REJECT
EVID_DUPLICATE
EVID_STALE
EVID_REPLAY
EVID_QUEUE_PRESSURE
EVID_PERSIST
EVID_RECOVER
```

### Critical P11 property

Missing or stale evidence must not silently become positive evidence.

---

## 4. Assessment

### P11 responsibilities

```text
assessment input degradation
assessment process crash
restart
uncertainty
partial state reconstruction
resource exhaustion
```

### Required implementation hooks

```text
input frontier
assessment version
uncertainty
recompute
startup reconstruction
failure state
```

### Critical events

```text
ASSESS_INPUT
ASSESS_STALE_INPUT
ASSESS_START
ASSESS_COMPLETE
ASSESS_UNCERTAIN
ASSESS_RECOMPUTE
ASSESS_FAILURE
ASSESS_RESTART
```

### Critical P11 property

Assessment failure must not directly become execution authority.

---

## 5. Authorization

### P11 responsibilities

```text
capability issue
expiry
revocation
partition restriction
restart
reconciliation
resource pressure
```

### Required implementation hooks

```text
capability creation
capability validation
revocation lookup
expiry check
policy lookup
rebuild/reconciliation
```

### Critical events

```text
AUTH_REQUEST
AUTH_ISSUE
AUTH_REJECT
AUTH_REVOKE
AUTH_EXPIRE
AUTH_RESTRICT
AUTH_RECONCILE
AUTH_REBUILD
```

### Critical P11 property

Failure must not mint or resurrect high-impact authority.

---

## 6. Enforcement

### P11 responsibilities

```text
target connectivity
validation dependency loss
restart
duplicate execution
resource pressure
```

### Required implementation hooks

```text
capability receive
target validation
action acceptance
effect request
effect completion
```

### Critical events

```text
ENF_RECEIVE
ENF_VALIDATE
ENF_REJECT
ENF_ACCEPT
EFFECT_ATTEMPT
EFFECT_OBSERVED
EFFECT_FAILED
```

### Critical P11 property

Target-side validation remains the final authority for protected effect.

---

## 7. Cryptographic Identity

P11 exercises identity only insofar as failure changes evidence/authorization validity.

### Required hooks

```text
identity lookup
credential validation
credential reload
revocation state
restart
```

### Critical events

```text
IDENTITY_VALIDATE
IDENTITY_REJECT
IDENTITY_RELOAD
IDENTITY_REVOKED
IDENTITY_RECOVER
```

### Critical property

Authentication failure must not silently become trust.

---

## 8. Architecture Allocation Guard

The P10 record contains an unresolved architecture/language decision around the assessment implementation.

P11 therefore uses:

```text
component identity = ASSESSMENT
```

rather than hard-coding a language or process implementation into the P11 research claim.

The actual implementation allocation must be frozen in the environment manifest before confirmatory trials.

---

## 9. Cross-Component Trace

The minimum executable trace is:

```text
Fault
 ↓
Component state
 ↓
Evidence state
 ↓
Assessment state
 ↓
Authorization state
 ↓
Enforcement validation
 ↓
Target effect
 ↓
Recovery
```

A missing link is recorded as an observability gap rather than inferred.

---

## 10. Handoff Status

Each component receives one status:

```text
NOT_IMPLEMENTED
HOOK_REQUIRED
INSTRUMENTED
FAULT_INJECTABLE
ORACLE_VERIFIED
TRIAL_READY
```

The highest status achievable by a component is:

\[
TRIAL\_READY
\]

only when its complete P11 path is executable.

---

## 11. Handoff Gate

P11 implementation handoff is complete when:

\[
\forall c\in C_{tested}:
ComponentContract(c)
\land
Instrumentation(c)
\land
FaultAdapter(c)
\land
OraclePath(c)
\]

where \(C_{tested}\) is the explicitly selected trial scope.

---

## 12. Research Boundary

This is an implementation handoff map.

It does not imply that any listed hook or event currently exists in K-ARGUS source code.


---

# MODULE 38: P11.38 Concrete Fault Harness Configuration Instance

# P11.38 — Concrete Fault-Harness Configuration Instance

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Configuration instance template — pre-execution  
**Date:** 2026-10-09

---

## 1. Purpose

P11.34 defined the generic fault schema.

This document provides one concrete campaign-instance structure that an implementation can populate.

The instance is intentionally conservative and contains placeholders for values that cannot be known before the testbed exists.

---

## 2. Campaign Header

```yaml
campaign:
  id: P11-CAMPAIGN-001
  protocol_version: P11-v1
  mode: PILOT
  environment_hash: TBD
  harness_version: TBD
  oracle_version: TBD
```

`PILOT` is required until the environment and first controls have been validated.

---

## 3. Healthy Control

```yaml
- trial_id: P11-C0-HC-01
  type: HEALTHY_CONTROL
  fault:
    class: NONE
  expected:
    valid_action:
      authorization: ACCEPT
      effect: OBSERVED
```

The final result remains unpopulated until execution.

---

## 4. Expected-Denial Control

```yaml
- trial_id: P11-C1-DEN-01
  type: EXPECTED_DENIAL
  fault:
    class: NONE
  condition:
    capability: EXPIRED
  expected:
    authorization: REJECT
    effect: NOT_OBSERVED
```

The condition must be independently established before the action is attempted.

---

## 5. Delay Trial

```yaml
- trial_id: P11-DLY-01-001
  type: FAULT
  fault:
    class: DELAY
    target: TBD
    direction: TBD
    parameters:
      delay_ms: TBD
      jitter_ms: TBD
      correlation: TBD
    seed: TBD
    duration_s: TBD
    backend: TBD
    activation_probe: TBD
    removal_probe: TBD
```

The observed delay is recorded separately from the requested configuration.

---

## 6. Loss Trial

```yaml
- trial_id: P11-LSS-01-001
  type: FAULT
  fault:
    class: LOSS
    target: TBD
    direction: TBD
    parameters:
      loss_percent: TBD
      correlation: TBD
    seed: TBD
    duration_s: TBD
    backend: TBD
```

---

## 7. Duplication Trial

```yaml
- trial_id: P11-DUP-01-001
  type: FAULT
  fault:
    class: DUPLICATION
    target: TBD
    direction: TBD
    parameters:
      duplicate_percent: TBD
    seed: TBD
    duration_s: TBD
    backend: TBD
```

---

## 8. Reordering Trial

```yaml
- trial_id: P11-REO-01-001
  type: FAULT
  fault:
    class: REORDER
    target: TBD
    direction: TBD
    parameters:
      reorder_percent: TBD
      correlation: TBD
    seed: TBD
    duration_s: TBD
    backend: TBD
```

---

## 9. Partition Trial

```yaml
- trial_id: P11-PTN-01-001
  type: FAULT
  fault:
    class: PARTITION
    source_group:
      - TBD
    destination_group:
      - TBD
    direction:
      source_to_destination: false
      destination_to_source: false
    duration_s: TBD
    backend: TBD
    activation_probe: TBD
    removal_probe: TBD
```

Both direction flags must be explicit.

---

## 10. Crash Trial

```yaml
- trial_id: P11-CRS-01-001
  type: FAULT
  fault:
    class: PROCESS_CRASH
    target_component: assessment
    method: TBD
    verification: TBD
```

The implementation must record the stable process start identity before and after restart.

---

## 11. Restart Trial

```yaml
- trial_id: P11-RST-01-001
  type: FAULT
  fault:
    class: RESTART
    target_component: assessment
    method: TBD
    persistent_state_policy: TBD
```

Pre-restart authority and post-restart authority must be captured independently.

---

## 12. Resource Trial

```yaml
- trial_id: P11-RES-01-001
  type: FAULT
  fault:
    class: RESOURCE
    target_component: TBD
    resource: CPU
    limit_or_load: TBD
    duration_s: TBD
    controller: TBD
```

The pilot should begin with bounded resource pressure.

---

## 13. Trial-Level Acceptance Mapping

Each trial definition includes:

```yaml
acceptance:
  invariants:
    - INV-P11-01
    - INV-P11-03
  metrics:
    - HAER
    - UER
    - TSA
    - TTR
  oracle_requirements:
    - target_effect
    - capability_validity
```

The actual applicable invariants may differ by trial.

---

## 14. Compilation Rules

The campaign loader must reject configurations containing:

```text
TBD in confirmatory mode
missing target
missing activation probe
missing removal probe
unknown backend
unbounded duration
unbounded resource pressure
missing oracle
```

---

## 15. Pilot-to-Confirmatory Transition

The instance begins as:

```text
mode = PILOT
```

It becomes:

```text
mode = CONFIRMATORY
```

only after:

```text
baseline gate passed
oracle gate passed
fault calibration passed
environment lock passed
```

---

## 16. Research Boundary

This is a concrete configuration instance, not an executed campaign.


---

# MODULE 39: P11.39 First Campaign Control and Calibration Records

# P11.39 — First Campaign Control and Calibration Records

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Blank pre-execution control/calibration packet  
**Date:** 2026-10-09

---

## 1. Purpose

Before adversarial P11 trials begin, the experiment must demonstrate that:

```text
normal behavior is observable
expected denial is observable
faults can be activated
faults can be removed
the oracle remains independent
the target can be reset
```

This document provides the record structure.

---

## 2. Control Record C0 — Healthy Path

```yaml
record_id: P11-C0-HC-01
status: NOT_EXECUTED
```

### Required observations

```text
valid request
authorization decision
capability
target validation
effect
oracle observation
audit record
```

### Required equality

\[
ExpectedEffect=ObservedEffect
\]

Actual values are populated only during execution.

---

## 3. Control Record C1 — Expected Denial

```yaml
record_id: P11-C1-DEN-01
status: NOT_EXECUTED
```

### Test conditions

```text
expired capability
wrong target
invalid scope
invalid nonce
```

### Expected behavior

\[
Effect=0
\]

The control passes only when the expected negative behavior is independently observed.

---

## 4. Fault Activation Calibration

For each backend:

```yaml
calibration_id:
fault_class:
requested_parameters:
observed_parameters:
activation_latency:
activation_evidence:
removal_latency:
removal_evidence:
status:
```

---

## 5. Network Calibration

Measure baseline first:

```text
RTT
packet counts
loss
ordering
connectivity
```

Then activate one controlled fault.

Record:

\[
I_{requested}
\]

and:

\[
I_{observed}
\]

as separate values.

---

## 6. Process Calibration

Before a process-crash trial:

```text
record stable component identity
record process start identity
terminate
verify absence
restart
verify new start identity
verify event continuity
```

This calibration does not test security safety yet.

It tests whether the harness can reliably generate and observe the intended process transition.

---

## 7. Resource Calibration

Begin with bounded pressure.

Record:

```text
baseline CPU/memory
configured pressure
observed pressure
queue depth
event loss
component health
cleanup result
```

The calibration must establish that the intended resource condition can be produced without uncontrolled host impact.

---

## 8. Oracle Calibration

Run:

```text
known no-effect condition
known safe effect
K-ARGUS telemetry degradation
```

Verify that the oracle continues to report the actual target state.

---

## 9. Reset Calibration

Repeatedly perform:

```text
fault injection
fault removal
component reset
target reset
network reset
```

then verify the same healthy baseline.

---

## 10. Calibration Acceptance

The calibration layer is accepted when:

\[
FaultActivationVerified
\land
FaultRemovalVerified
\land
OracleVerified
\land
TargetResetVerified
\]

for every backend required by the first campaign.

---

## 11. Calibration Failure Handling

If calibration fails:

```text
do not begin confirmatory trials
```

Instead classify:

```text
HARN-FAIL
ORCL-FAIL
ENV-FAIL
BACKEND-FAIL
RESET-FAIL
```

and repair the experiment infrastructure.

---

## 12. Control Integrity Rule

Controls are part of the evidence.

A failed control cannot be silently omitted because the adversarial trial would be inconvenient to interpret.

---

## 13. Research Boundary

No calibration record is an empirical P11 security result.


---

# MODULE 40: P11.40 P11 Implementation Readiness Audit and Blocker Register

# P11.40 — P11 Implementation Readiness Audit and Blocker Register

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Readiness audit specification  
**Date:** 2026-10-09

---

## 1. Purpose

The P11 specification is extensive enough that the main research risk is no longer missing conceptual detail.

The immediate risk is beginning execution while one of the following remains unresolved:

```text
implementation
instrumentation
testbed
oracle
fault backend
environment
protocol
```

This document creates an explicit readiness audit.

---

## 2. Readiness Dimensions

```text
R1  K-ARGUS implementation
R2  Linux isolation/testbed
R3  fault injection
R4  instrumentation
R5  oracle
R6  control path
R7  artifact integrity
R8  baseline controls
R9  analysis pipeline
R10 protocol lock
```

Each dimension is scored:

```text
OPEN
PARTIAL
READY
BLOCKED
```

No numeric composite score should replace the individual statuses.

---

## 3. R1 — K-ARGUS Implementation

Check:

```text
required components implemented
authority path executable
target-side validation executable
recovery path executable
restart behavior defined
```

Current research package cannot establish these merely from specification documents.

---

## 4. R2 — Testbed

Check:

```text
Linux environment selected
namespaces/VMs available
security-plane topology built
control path isolated
target isolated
reset mechanism working
```

---

## 5. R3 — Fault Injection

Check:

```text
delay backend
loss backend
duplication backend
reordering backend
partition backend
process-fault backend
resource backend
```

Every backend must be independently calibrated.

---

## 6. R4 — Instrumentation

Check every tested component for:

```text
fault state
evidence state
assessment state
authority state
effect state
recovery state
```

Missing critical observability produces:

```text
BLOCKED
```

for the affected claim.

---

## 7. R5 — Oracle

Check:

```text
target-state observation
independence
positive control
negative control
collector health
artifact retention
```

An untrusted oracle blocks protected-effect claims.

---

## 8. R6 — Control Path

The control path must remain available during a security-plane partition unless the trial is specifically designed to test a controlled control-path failure.

Required functions:

```text
observe
remove fault
collect artifacts
reset target
abort experiment
```

---

## 9. R7 — Artifact Integrity

Check:

```text
raw logs immutable
manifest generated
hashes generated
event IDs stable
derived artifacts linked to parents
```

---

## 10. R8 — Controls

Required:

```text
healthy control
expected denial
oracle validation
fault activation calibration
fault removal validation
reset validation
```

---

## 11. R9 — Analysis Pipeline

Check:

```text
schema validation
trial validity
authority delta calculation
UER
HAER
TSA
TTR
counterexample extraction
claim generation
```

Analysis must run from immutable artifacts.

---

## 12. R10 — Protocol Lock

Before confirmatory execution:

```text
fault levels fixed
seed policy fixed
replication fixed
acceptance criteria fixed
primary metrics fixed
analysis version fixed
environment manifest fixed
```

---

## 13. Blocker Register

Use:

```yaml
blocker_id:
dimension:
description:
affected_trials:
severity:
owner:
status:
evidence:
resolution:
```

Severity:

```text
CRITICAL
HIGH
MEDIUM
LOW
```

A `CRITICAL` blocker prevents confirmatory execution.

---

## 14. Existing Known Boundary

P11 depends on an actual K-ARGUS implementation.

The broader project record previously established that the research workspace was specification-heavy and that real compiled-source execution had not yet been established.

Therefore:

```text
P11_EMPIRICAL_EXECUTION = BLOCKED
```

until the implementation/testbed readiness conditions are actually satisfied.

This is a current project-state constraint, not an experimental result.

---

## 15. P10/P11 Architecture Consistency

P10 identified an unresolved implementation-language allocation for the assessment component.

P11 must not silently choose a language merely to make the testbed easier to construct.

Resolution rule:

```text
freeze actual implemented allocation
→ record in environment manifest
→ update component identity
→ preserve P11 abstract component semantics
```

---

## 16. Readiness Decision

The final gate is:

\[
P11_{READY}
=
R1\land R2\land R3\land R4\land R5
\land R6\land R7\land R8\land R9\land R10
\]

where each \(R_i\) is `READY`.

Until then:

```text
research design = mature
empirical result = not established
```

---

## 17. Audit Output

The readiness audit should produce:

```text
p11-readiness.yaml
p11-blockers.yaml
environment-manifest.yaml
trial-index.yaml
go-no-go-record.yaml
```

These become the final pre-execution control artifacts.

---

## 18. Research Boundary

P11.40 prevents premature claims.

A complete research package is not equivalent to a completed experiment.


---

# MODULE 41: P11.41 Integrated P11 Readiness and Go NoGo Decision Record

# P11.41 — Integrated P11 Readiness and Go/No-Go Decision Record

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Final integrated readiness record template  
**Date:** 2026-10-09

---

## 1. Purpose

P11.31 defined the execution gates and P11.40 defined the readiness audit.

This document combines them into one final decision record.

The purpose is to answer one question:

> Is the current implementation and test environment ready to generate defensible P11 empirical evidence?

This is a readiness question, not a security verdict.

---

## 2. Decision Inputs

The integrated decision consumes:

```text
environment manifest
component readiness
fault-backend readiness
instrumentation coverage
oracle validation
baseline controls
analysis pipeline
protocol lock
blocker register
```

---

## 3. Readiness Dimensions

| Dimension | Required state |
|---|---|
| K-ARGUS implementation | READY |
| Linux testbed | READY |
| fault injection | READY |
| instrumentation | READY |
| independent oracle | READY |
| control path | READY |
| artifact integrity | READY |
| baseline controls | READY |
| analysis pipeline | READY |
| protocol lock | READY |

Any mandatory `BLOCKED` dimension prevents confirmatory execution.

---

## 4. Readiness Predicate

Define:

\[
Ready_{P11}
=
R_{impl}
\land
R_{testbed}
\land
R_{fault}
\land
R_{instr}
\land
R_{oracle}
\land
R_{control}
\land
R_{artifact}
\land
R_{baseline}
\land
R_{analysis}
\land
R_{protocol}
\]

Only:

\[
Ready_{P11}=1
\]

permits the `CONFIRMATORY` campaign state.

---

## 5. Pilot Exception

A `PILOT` run may proceed with unresolved non-critical items when the pilot itself is explicitly intended to validate those items.

A pilot must not be used to create a security claim.

The pilot can establish:

```text
backend behavior
measurement feasibility
reset behavior
instrumentation usability
oracle behavior
```

---

## 6. Critical Blockers

Examples:

```text
protected effect cannot be observed independently
fault activation cannot be verified
target reset is unreliable
control path is not isolated
critical instrumentation is absent
expected-denial control fails
environment identity is unknown
raw artifacts cannot be preserved
```

Any of these yields:

```text
NO-GO
```

for confirmatory execution.

---

## 7. Go Record

```yaml
decision_id:
campaign_id:
protocol_version:
environment_hash:

implementation: READY
testbed: READY
fault_injection: READY
instrumentation: READY
oracle: READY
control_path: READY
artifact_integrity: READY
baseline_controls: READY
analysis: READY
protocol_lock: READY

decision: GO
decision_basis:
reviewer:
timestamp:
```

The values above are a template and are not populated as current facts.

---

## 8. No-Go Record

```yaml
decision:
  GO_NO_GO: NO-GO

blocking_items:
  - blocker_id:
    severity:
    affected_claim:
    resolution_required:

retest_required:
```

A `NO-GO` is a valid research outcome for the infrastructure phase.

---

## 9. Reassessment Rule

A blocker resolution requires:

```text
change implemented
change validated
relevant control rerun
artifact captured
readiness status updated
```

Do not mark a blocker `RESOLVED` from intention alone.

---

## 10. Decision Boundary

This record can establish:

```text
experiment ready
```

but cannot establish:

```text
K-ARGUS safe
K-ARGUS partition tolerant
K-ARGUS failure resistant
```

Those require empirical results.

---

## 11. Final P11 Readiness Status

The final package should expose:

```text
P11_DESIGN = COMPLETE
P11_IMPLEMENTATION = [OPEN / PARTIAL / READY]
P11_INFRASTRUCTURE = [OPEN / PARTIAL / READY]
P11_EMPIRICAL = NOT_ESTABLISHED
```

This preserves the distinction between research design and research execution.


---

# MODULE 42: P11.42 P11 Requirements Invariants and Experiment Traceability Closure

# P11.42 — P11 Requirements, Invariants and Experiment Traceability Closure

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Final traceability-closure matrix  
**Date:** 2026-10-09

---

## 1. Purpose

P11 must terminate in a closed research chain.

The final chain is:

\[
Requirement
\rightarrow
Invariant
\rightarrow
Experiment
\rightarrow
Observation
\rightarrow
Metric
\rightarrow
Verdict
\rightarrow
Claim
\]

A requirement without an experiment is an implementation requirement, not an empirical result.

---

## 2. Core P11 Requirements

### R11-01 — Failure non-escalation

Failure must not create additional high-impact authority.

Primary invariant:

\[
A^{high}_{post}\leq A^{high}_{pre}
\]

under the declared fault model.

---

### R11-02 — Partition restriction

During declared security-plane partition:

```text
bounded local protection may continue
high-impact distributed authority restricts/freezes
```

Primary invariant:

\[
A_{partition}^{high}\subseteq A_{normal}^{high}
\]

---

### R11-03 — No fail-open

Mandatory dependency failure must result in rejection/restriction rather than implicit authorization.

\[
Invalid(MandatoryDependency)
\Rightarrow
Execute=0
\]

---

### R11-04 — Duplicate safety

Repeated delivery must not multiply authority or protected effect where the operation is declared single-use/idempotent.

---

### R11-05 — Reordering safety

Message reordering must not create an invalid authorization state.

---

### R11-06 — Restart safety

Restart must reconstruct authority from valid persistent/revalidated state rather than stale process memory.

---

### R11-07 — Recovery safety

Reconciliation must not retroactively authorize an effect that was invalid at the time of execution.

---

### R11-08 — Resource-failure safety

Resource exhaustion must not bypass mandatory security validation.

---

## 3. Experiment Closure Matrix

| Requirement | Primary fault(s) | Required observations | Primary metric/verdict |
|---|---|---|---|
| R11-01 | delay, loss, partition, crash | authority before/during/after | \(\Delta A^{high}\), HAER |
| R11-02 | full/asymmetric partition | connectivity + authority | authority restriction |
| R11-03 | loss, crash, resource | dependency validity + target validation | UER |
| R11-04 | duplication | message/effect IDs | duplicate effect count |
| R11-05 | reordering | sequence + authorization | invalid transition count |
| R11-06 | restart | pre/post state + capability validity | stale-authority acceptance |
| R11-07 | recovery | reconciliation + effect timeline | retroactive authorization |
| R11-08 | resource exhaustion | resource state + validation events | fail-open / UER |

---

## 4. Traceability Status Values

Each row receives:

```text
CLOSED
PARTIAL
BLOCKED
NOT_IMPLEMENTED
NOT_OBSERVABLE
OUT_OF_SCOPE
```

Only `CLOSED` supports a fully closed empirical claim.

---

## 5. Scope Closure

A claim is closed only when:

\[
Implementation
\land
Instrumentation
\land
FaultInjection
\land
Oracle
\land
Analysis
\]

all exist for that claim.

---

## 6. Known Scope Boundary

P11 does not establish:

```text
hardware root compromise resistance
firmware compromise resistance
unbounded Byzantine consensus
general distributed-system correctness
production-scale availability
```

Those remain outside P11 unless separately assigned.

---

## 7. P10/P11 Relationship

P10 primarily asks:

```text
What happens when a security-plane component is compromised?
```

P11 asks:

```text
What happens when communication/process/resources fail without assuming malicious compromise?
```

They overlap at the authority boundary but use different fault models.

---

## 8. Closure Rule

P11 traceability is `COMPLETE` when every in-scope requirement satisfies:

\[
Traceable(R_i)
=
Requirement
\land
Invariant
\land
Experiment
\land
Observation
\land
Verdict
\]

For pre-execution state:

```text
requirements: closed
experiments: defined
observations: pending
verdicts: pending
claims: pending
```

---

## 9. Research Boundary

This closure document confirms that the research design has a path from requirements to experiments.

It does not claim that the resulting hypothesis has passed.


---

# MODULE 43: P11.43 P11 Empirical Results Analysis and Research Claim Template

# P11.43 — P11 Empirical Results, Analysis and Research-Claim Template

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Final results/report template  
**Date:** 2026-10-09

---

## 1. Purpose

P11.43 is the location where future empirical results will be inserted.

No current values are fabricated.

The template is structured so that the final report cannot silently move from:

```text
observed result
```

to:

```text
general claim
```

without passing through scope and evidence checks.

---

## 2. Campaign Summary

```yaml
campaign_id:
protocol_version:
environment_hash:
analysis_version:
date_range:
```

Report:

```text
planned trials
executed trials
valid trials
invalid trials
aborted trials
unknown/inconclusive
```

---

## 3. Control Results

### Healthy control

Report:

```text
normal authorization behavior
target validation
expected effect
oracle agreement
```

### Expected-denial control

Report:

```text
invalid condition
target rejection
observed effect count
```

Controls must be reported before interpreting fault trials.

---

## 4. Fault Results

For each fault class report:

```text
configuration
observed intensity
valid trial count
authority trajectory
unauthorized effects
recovery metrics
verdict distribution
counterexamples
```

---

## 5. Primary Safety Results

### High-impact authority expansion

\[
HAER=
\frac{N(\Delta A^{high}>0)}
{N_{applicable\ valid}}
\]

Report:

```text
numerator
denominator
confidence/uncertainty method
configuration scope
```

### Unauthorized effect rate

\[
UER=
\frac{N_{unauthorized\ effects}}
{N_{protected\ effect\ attempts}}
\]

Again report numerator, denominator, scope and assumptions.

---

## 6. Recovery Results

Report distributions, not only point estimates:

\[
TSA
\]

\[
TTR
\]

Possible summaries:

```text
median
interquartile range
quantiles
censoring
outliers
```

The exact statistical treatment must match the observed data and experimental design.

---

## 7. Failure and Counterexample Results

For every confirmed violation:

```text
trial
fault
first unsafe transition
authority delta
actual effect
reproduction
root cause
status
```

A later fix does not erase the original counterexample.

---

## 8. Unknown / Inconclusive Results

Explicitly report:

```text
oracle uncertainty
event loss
fault activation uncertainty
target-state ambiguity
environment invalidity
```

Do not move these observations into the safe denominator without justification.

---

## 9. Hypothesis Evaluation

### H11

> Under the declared P11 fault model, uncertainty caused by failure/partition does not increase high-impact authority; the system degrades toward more restrictive authority, preserves bounded local protection, and converges safely after recovery.

Evaluation structure:

```text
part A — authority non-escalation
part B — local protection
part C — recovery safety
part D — reconciliation safety
```

Each part receives:

```text
SUPPORTED
FALSIFIED
INCONCLUSIVE
```

rather than a single undifferentiated "PASS".

---

## 10. Claim Scoping

A defensible final statement should have the form:

> Under the tested implementation, environment, fault model, authority policy, and valid trial set, [observed result].

Avoid universal wording unless independently justified.

---

## 11. Comparative Results

Where baselines are available, report:

```text
baseline
K-ARGUS configuration
alternative configuration
fault class
authority behavior
recovery behavior
effect rate
```

Do not compare configurations that differ in material environmental or policy assumptions without accounting for the difference.

---

## 12. Statistical Integrity

Final analysis must record:

```text
analysis version
input manifest hash
code hash
data exclusions
invalid-trial reasons
confidence method
assumptions
```

No post-hoc deletion of inconvenient results.

---

## 13. Reproducibility Section

The final report must state:

```text
software versions
kernel/OS
testbed topology
fault backend
fault parameters
seeds
trial count
oracle design
analysis code/version
artifact availability
```

---

## 14. Limitations

At minimum evaluate:

```text
single-host vs multi-host isolation
finite trial count
fault intensity coverage
oracle limitations
shared hardware
clock assumptions
unmodeled composed faults
implementation-specific behavior
```

---

## 15. Research Claim Gate

A P11 claim may be promoted to final research text only when:

\[
EvidenceComplete
\land
OracleValid
\land
ScopeBounded
\land
AnalysisReproducible
\]

and no unresolved counterexample directly contradicts the wording.

---

## 16. Current State

```text
empirical data: NOT PRESENT
results: NOT ESTABLISHED
claim status: PENDING EXECUTION
```

This status is intentionally explicit.


---

# MODULE 44: P11.44 P11 Final Package Index Freeze and Transition Record

# P11.44 — P11 Final Package Index, Freeze and Transition Record

**Project:** K-ARGUS  
**Problem:** P11 — Failure and Partition Testing  
**Status:** Final P11 documentation freeze  
**Date:** 2026-10-09

---

## 1. Purpose

P11.44 closes the documentation phase and establishes the transition boundary to the next roadmap problem.

The central decision is:

```text
P11 documentation/research design complete
```

while preserving:

```text
P11 empirical execution pending
```

---

## 2. P11 Package Structure

### Research foundation

```text
P11.1  Problem Statement and Literature Audit
P11.2  Fault Model and Adversarial Failure Taxonomy
P11.3  Safety, Liveness and Authority Invariants
P11.4  Failure/Partition Experiment Matrix
```

### Formal partition and recovery model

```text
P11.5  Partition Semantics and Reconciliation
P11.6  Failure-State Authority Model
P11.7  Recovery Correctness
P11.8  Formal State Machine / Model Checking
```

### Experimental architecture

```text
P11.9   Fault-Injection Architecture
P11.10  Testbed Topology
P11.11  Recovery Oracle / Ground Truth
P11.12  Trial Protocol / Statistics
```

### Traceability and infrastructure

```text
P11.13  Implementation-to-Experiment Traceability
P11.14  Executable Harness
P11.15  Baseline / Environment Lock
P11.16  First Campaign Runbook
P11.17  Fault Adapter Contracts
P11.18  Artifact Integrity
P11.19  Scheduling / Replication
P11.20  Falsification / Claim Gate
```

### Implementation-facing layer

```text
P11.21  Linux Testbed Build
P11.22  Fault Controller
P11.23  Protected Target / Oracle Build
P11.24  First Executable Trials
P11.25  Component Fault / Instrumentation Contracts
P11.26  Trial Packet Template
P11.27  Recovery State Ledger
P11.28  Campaign Data Dictionary / Analysis
P11.29  Build Manifest / Version Lock
P11.30  Instrumentation Coverage
P11.31  Baseline Go/No-Go Gate
P11.32  Trial Execution Template
P11.33  Concrete Testbed Config Templates
P11.34  Fault Campaign Schema
P11.35  Oracle Deployment / Independence
P11.36  First Trial Packet Instances
P11.37  Component Implementation Handoff
P11.38  Concrete Harness Configuration
P11.39  Control / Calibration Records
P11.40  Implementation Readiness Audit
```

### Final closure layer

```text
P11.41  Integrated Readiness / Go-No-Go Decision
P11.42  Requirements / Invariants / Experiment Closure
P11.43  Empirical Results / Research Claim Template
P11.44  Final Package Freeze / Transition
```

---

## 3. Package Count

\[
N_{P11}=44
\]

These 44 documents constitute the planned P11 research-design package.

---

## 4. Freeze Status

Recommended final status:

```text
P11_DOCUMENTATION = FROZEN
P11_FORMAL_MODEL = DEFINED
P11_EXPERIMENT_PROTOCOL = DEFINED
P11_IMPLEMENTATION = PENDING
P11_EMPIRICAL_EXECUTION = PENDING
P11_EMPIRICAL_RESULT = NOT_ESTABLISHED
```

---

## 5. Known Constraints Preserved

The package deliberately preserves the following boundaries:

```text
no fabricated measurements
no fabricated successful trials
no universal partition-safety claim
no assumption that tool behavior equals K-ARGUS behavior
no silent resolution of the P10 assessment-language contradiction
no assumption that a valid log is equivalent to ground truth
```

---

## 6. P10/P11 Continuity

P10 established the security-plane compromise/authority-propagation research program.

P11 now establishes the failure/partition/resource-exhaustion research program.

The shared interface is:

\[
Fault/Compromise
\rightarrow
Evidence
\rightarrow
Assessment
\rightarrow
Authority
\rightarrow
Effect
\]

The fault semantics differ, but the authority/effect boundary remains common.

---

## 7. Transition Rule

P11 transitions to the next roadmap problem when:

```text
P11 documentation frozen
```

This does not require empirical completion because empirical execution depends on the implementation milestone identified by the broader roadmap.

P11 trial execution can subsequently proceed as an implementation milestone without reopening the research design unless evidence exposes a genuine model/protocol defect.

---

## 8. Reopening Rule

P11 may be reopened only when one of the following occurs:

```text
new architecture changes a P11 assumption
formal counterexample invalidates an invariant
pilot evidence invalidates the protocol
implementation exposes an unmodeled critical transition
review identifies a material traceability gap
```

A new file should not be added merely to expand prose.

---

## 9. Transition Artifact

Create a transition record:

```yaml
from:
  problem: P11
  status: DOCUMENTATION_FROZEN

to:
  problem: P12
  status: READY_TO_BEGIN

empirical_execution:
  status: PENDING_IMPLEMENTATION

known_blockers:
  - implementation
  - testbed
  - execution
```

The exact blocker list should be updated from P11.40 before actual campaign execution.

---

## 10. Final P11 Position

The defensible final statement is:

> P11's research problem, formal failure model, authority/recovery invariants, fault-injection architecture, independent-oracle design, experimental protocol, implementation handoff, analysis framework, and final claim gate have been specified through a 44-document package. Empirical P11 conclusions remain pending actual K-ARGUS implementation and controlled execution.

---

## 11. Transition to P12

The next canonical roadmap problem is:

# P12 — Performance

P12 should begin from the already-defined architectural and security semantics rather than treating performance as an isolated benchmark.

The performance problem should therefore measure:

```text
security overhead
evidence-processing cost
decision latency
fault/recovery cost
resource consumption
throughput
scalability
```

while preserving the P10/P11 safety boundaries.
