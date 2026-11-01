# Problem 12: Performance, Overhead, and Scalability (Master Unified Specification)
## Complete Research Foundation, Performance State Model, Baseline Ladder B0–B4, Workload Scaling Matrix, Stagewise Cost Attribution, Synthetic Workload Generators, Instrumentation Plan, Statistical Analysis, Benchmark Harness, Testbed Lock, Measurement Oracle, Executable Runbooks, Artifact Lineage, Rate Calibration, Node Growth Models, Go/No-Go Gates, Config Templates, Resource Collectors, Timing Adapters, Comparative Baselines, Implementation Handoff, Campaign Instances, Calibration Packets, Readiness Claim Gates, Adapter Contracts, Fault-Performance Plans, Optimization Protocols, Closure Matrix, Harness Build, Record Instances, and Transition to P13

**Document Version:** `2.0.0-MASTER-SPECIFICATION`  
**Status:** 🟢 **CANONICAL MASTER SPECIFICATION (P12.1–P12.32 COMPLETE — 32-MODULE SUITE)**  
**Canonical Roadmap Reference:** [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) (§2, P12: Performance Measurement)  
**Authoritative Source Grounding:**  
- [`specs/archaeology/era-1-kmeshshield/Initial docs/K-MeshShield_DOC-02_Problem_Necessity_Research_Justification.md`](file:///Users/arpit/projects/k-mesh/Archives%20of%20initial%20thoughs/Initial%20docs/K-MeshShield_DOC-02_Problem_Necessity_Research_Justification.md) (§8 RQ1 & RQ6 Overhead Profiling, §9 H4 Coordination Overhead)  
- [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) (§8 Pairwise Computational Complexity $O(n^2)$ vs Sparse $Q^+$ Optimization)  
**Modular Source Directory:** [`specs/core-problems/12_Problem_12_Performance_and_Scalability/`](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/)

---

## Executive Summary & Core Research Boundary

In distributed runtime security architectures, performance is not an afterthought or an isolated engineering luxury; **performance is an intrinsic dimension of the security model**. A defender plane that incurs unbounded CPU overhead, saturates IPC channels, or experiences latency spikes during security event storms creates self-inflicted denial-of-service and blind spots:

$$\text{Event Surge} \longrightarrow \text{Cryptographic Saturation} \longrightarrow \text{Pipeline Backpressure} \longrightarrow \text{Dropped Telemetry} \longrightarrow \text{Delayed Containment}$$

Problem 12 defines the rigorous, reproducible benchmarking methodology and measurement boundary for K-ARGUS. Crucially, adhering to foundational project principles:
$$\boxed{ \text{Baseline} \longrightarrow \text{Measure} \longrightarrow \text{Identify Bottleneck} \longrightarrow \text{Set Meaningful Target} \longrightarrow \text{Optimize} \longrightarrow \text{Re-measure} }$$

Performance targets are not invented out of thin air prior to empirical baseline measurement. The research design is formally codified across 32 dedicated modules.

---

## Master Table of Contents & Modular Package Structure

This master specification consolidates the complete 32-module validation architecture for Problem 12. Each individual submodule is also maintained independently in the modular subproblem directory:

### Section I: Research Foundation & Performance Metrics
1. **[P12.1 Problem Statement and Performance Research Audit](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.1_Problem_Statement_and_Performance_Research_Audit.md)** — Research question $RQ_{12}$, hypotheses, performance dimensions, security constraints, evidence maturity, and literature audit.
2. **[P12.2 Performance State Model and Metric Definitions](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.2_Performance_State_Model_and_Metric_Definitions.md)** — Formal metric definitions for latency (p50/p95/p99), throughput, CPU relative overhead, RSS memory footprint, network bytes/event, saturation points, and scaling functions.
3. **[P12.3 Benchmark Methodology, Baselines, Controls, and Reproducibility](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.3_Benchmark_Methodology_Baselines_Controls_and_Reproducibility.md)** — Five-tier baseline ladder (B0 workload only, B1 observation, B2 local processing, B3 distributed evidence, B4 full security path), warm-up, repetition, environment controls, and reproducibility.
4. **[P12.4 Workload, Scaling Matrix, and Benchmark Campaign](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.4_Workload_Scaling_Matrix_and_Benchmark_Campaign.md)** — Staged campaign across event rate, node count, message size, network latency/loss, workload intensity, and campaign sequence P12-A through P12-J.

### Section II: Pipeline Cost Attribution & Workload Generation
5. **[P12.5 Pipeline Cost Attribution and Stagewise Decomposition](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.5_Pipeline_Cost_Attribution_and_Stagewise_Decomposition.md)** — 5-stage latency budget decomposition ($L_{E2E} = L_{\text{obs}} + L_{\text{dist}} + L_{\text{assess}} + L_{\text{auth}} + L_{\text{act}}$) and bottleneck isolation.
6. **[P12.6 Workload Generator and Representative Workload Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.6_Workload_Generator_and_Representative_Workload_Specification.md)** — Deterministic synthetic workloads, microbenchmarks, alert storms, and representative application traffic generator.
7. **[P12.7 Performance Instrumentation and Profiling Plan](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.7_Performance_Instrumentation_and_Profiling_Plan.md)** — Hardware/software performance counters, Linux perf, eBPF tracepoints, minimal observer perturbation, and probe overhead bounds.
8. **[P12.8 Statistical Benchmark Analysis and Confidence Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.8_Statistical_Benchmark_Analysis_and_Confidence_Protocol.md)** — Non-parametric statistical treatment, bootstrap confidence intervals, variance quantification, and outlier detection.

### Section III: Testbed Architecture, Measurement Oracle & Execution Runbooks
9. **[P12.9 Benchmark Harness Architecture and Execution State Machine](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.9_Benchmark_Harness_Architecture_and_Execution_State_Machine.md)** — Automated benchmarking orchestrator, execution state machine, synchronization barriers, and fail-safe abortion logic.
10. **[P12.10 Performance Testbed Environment and Version-Lock Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.10_Performance_Testbed_Environment_and_Version_Lock_Specification.md)** — Deterministic testbed isolation, hardware specifications, kernel configuration lock, CPU pinning, and network namespace environment.
11. **[P12.11 Performance Oracle, Resource, and Latency Measurement Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.11_Performance_Oracle_Resource_and_Latency_Measurement_Specification.md)** — Out-of-band independent measurement oracle, hardware timestamping, resource telemetry collection, and accuracy ground truth.
12. **[P12.12 First Benchmark Trial Matrix and Execution Runbooks](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.12_First_Benchmark_Trial_Matrix_and_Execution_Runbooks.md)** — Step-by-step executable runbooks for calibration, baseline execution, saturation sweeps, and scaling campaigns.

### Section IV: Artifact Lineage, Rate Calibration & Scalability Models
13. **[P12.13 Benchmark Artifact Schema and Data Lineage](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.13_Benchmark_Artifact_Schema_and_Data_Lineage.md)** — JSON/YAML raw event ledgers, metric timeseries schemas, SHA-256 provenance trees, and artifact retention rules.
14. **[P12.14 Workload Calibration and Rate Control Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.14_Workload_Calibration_and_Rate_Control_Protocol.md)** — Pre-trial rate validation, open-loop vs closed-loop workload generation, Poisson and burst scheduling, and drift compensation.
15. **[P12.15 Scalability Experiment Design and Node Growth Model](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.15_Scalability_Experiment_Design_and_Node_Growth_Model.md)** — Multi-node scaling methodology, peer mesh topologies, quadratic vs sparse gossip overhead models, and node growth limits.
16. **[P12.16 Performance Go/No-Go Gates and First Campaign Record Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.16_Performance_Go_NoGo_Gates_and_First_Campaign_Record_Template.md)** — Pre-flight sanity gates, stability thresholds, telemetry completeness checks, and blank campaign decision records.

### Section V: Concrete Infrastructure, Timing Adapters & Comparative Evaluation
17. **[P12.17 Concrete Benchmark Configuration Templates](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.17_Concrete_Benchmark_Configuration_Templates.md)** — Environment variables, sysctl tuning, netns topologies, cgroup resource constraints, and harness launch parameters.
18. **[P12.18 Resource Collector and System Metric Implementation Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.18_Resource_Collector_and_System_Metric_Implementation_Specification.md)** — Polling/streaming collectors for CPU cycles, IPC instructions, memory RSS, page faults, socket buffers, and network I/O.
19. **[P12.19 Stage Timing Adapter and End-to-End Trace Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.19_Stage_Timing_Adapter_and_End_to_End_Trace_Specification.md)** — Nanosecond-precision correlation identifiers, ring-buffer timestamp extraction, and distributed trace reconstruction.
20. **[P12.20 Comparative Baseline Architecture and First Benchmark Record Set](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.20_Comparative_Baseline_Architecture_and_First_Benchmark_Record_Set.md)** — Comparative evaluation against centralized coordinators and baseline ladder B0..B4, and blank record templates.

### Section VI: Implementation Handoff, Readiness Audits & Claim Gates
21. **[P12.21 K-ARGUS Performance Implementation Handoff Matrix](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.21_K_ARGUS_Performance_Implementation_Handoff_Matrix.md)** — Component-to-performance mapping, hook contracts, instrumentation points, and measurement dependencies for core crates.
22. **[P12.22 Concrete Performance Campaign Configuration Instance](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.22_Concrete_Performance_Campaign_Configuration_Instance.md)** — Fully configured campaign instance binding workload targets, collector frequencies, testbed profiles, and execution phases.
23. **[P12.23 Performance Control and Workload Calibration Record Packet](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.23_Performance_Control_and_Workload_Calibration_Record_Packet.md)** — Standardized blank record packets for system calibration, idle baseline capture, and generator validation.
24. **[P12.24 Performance Readiness Audit and Research-Claim Gate](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.24_Performance_Readiness_Audit_and_Research_Claim_Gate.md)** — 11-dimension readiness predicate ($Ready_{P12} = \bigwedge_{i=1}^{11} R_i$), blocker register, claim validity boundaries, and transition handoff to Problem 13.

### Section VII: Stage Adapters, Optimization Control & Final Transition
25. **[P12.25 Performance Stage Adapter Contracts and Instrumentation Map](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.25_Performance_Stage_Adapter_Contracts_and_Instrumentation_Map.md)** — Explicit interface contracts for stage entry/exit, resource capture, and trace linkage across all 5 containment stages.
26. **[P12.26 Performance Fault and Network Sensitivity Benchmark Plan](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.26_Performance_Fault_and_Network_Sensitivity_Benchmark_Plan.md)** — Controlled network latency, jitter, loss, and partition fault-injection benchmarks measuring performance degradation under failure.
27. **[P12.27 Performance Optimization Experiment Protocol and Change Control](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.27_Performance_Optimization_Experiment_Protocol_and_Change_Control.md)** — Single-variable change control protocol, bottleneck localization, hypothesis testing, and security preservation verification.
28. **[P12.28 Performance Campaign Closure Matrix and Claim Template](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.28_Performance_Campaign_Closure_Matrix_and_Claim_Template.md)** — Formal end-to-end traceability matrix: $RQ_{12} \to \text{Metric} \to \text{Experiment} \to \text{Data} \to \text{Analysis} \to \text{Decision}$.
29. **[P12.29 Concrete Benchmark Harness Build and Execution Specification](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.29_Concrete_Benchmark_Harness_Build_and_Execution_Specification.md)** — Executable harness build specification, process lifecycle management, barrier synchronization, and automated artifact packaging.
30. **[P12.30 Performance Baseline Comparison and Benchmark Record Instances](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.30_Performance_Baseline_Comparison_and_Benchmark_Record_Instances.md)** — Standardized blank trial records for baseline configurations P12-C0-B0-001 through P12-C4-B4-001.
31. **[P12.31 Performance Optimization Record and Security-Preservation Protocol](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.31_Performance_Optimization_Record_and_Security_Preservation_Protocol.md)** — Detailed optimization trial template preserving historical baseline hashes, candidate diffs, and security verification.
32. **[P12.32 P12 Final Readiness, Closure and Transition to P13](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability/P12.32_P12_Final_Readiness_Closure_and_Transition_to_P13.md)** — Formal 14-dimension closure predicate ($Closed_{P12} = \bigwedge_{i=1}^{14} C_i$), evidence hierarchy ($E1\text{--}E5$), empirical boundary lock, and transition handoff to Problem 13.

---



---

# MODULE 1: P12.1 Problem Statement and Performance Research Audit

# P12.1 — Problem Statement and Performance Research Audit

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Research foundation — pre-implementation  
**Date:** 2026-10-09

---

## 1. Canonical Roadmap Position

P12 is the next roadmap problem after P11 — Failure and Partition Testing.

The project source defines performance validation around:

```text
event ingestion rate
detection latency
evidence-generation latency
network propagation latency
distributed decision latency
enforcement latency
CPU overhead
memory overhead
network overhead
storage growth
```

It also identifies three operating states:

```text
State A — inactive security workload
State B — representative normal workload
State C — controlled high event load
```

The source explicitly warns against inventing numerical performance targets before baseline measurement. Any earlier target number is therefore treated as a hypothesis rather than an established requirement.

---

## 2. Performance Problem

K-ARGUS is not merely a detector.

Its security path is:

```text
kernel observation
    ↓
evidence normalization
    ↓
cryptographic attribution
    ↓
distributed propagation
    ↓
evidence assessment
    ↓
authorization
    ↓
target-side validation
    ↓
enforcement
```

Every stage can add:

```text
latency
CPU cost
memory cost
network traffic
queue pressure
storage growth
```

Therefore:

\[
Performance_{K-ARGUS}
\neq
single\ latency\ number
\]

The correct object of study is the cost and behavior of the complete pipeline and its individual stages.

---

## 3. Primary Research Question

\[
RQ_{12}:
\]

> What latency, throughput, resource, communication, and scalability costs does K-ARGUS introduce across its security pipeline, and how do those costs change with event rate, node count, message size, workload intensity, and network conditions while preserving the security properties established in P10 and P11?

---

## Resource Target Interpretation (ADR-0027)

The former project policy treated aggregate host resident memory of $\le 32\text{ MB}$ and nominal host CPU overhead of $\le 0.5\%$ as hard ceilings. ADR-0027 retains these values as nominal P12 measurement targets and allows evidence-based review of modest measured variance. Each campaign must declare its acceptable variance/review band before collecting results. A variance must be reported with the workload, hardware, process set, memory-accounting method, peak and steady-state measurements, CPU baseline and sampling window, uncertainty, effects, and rationale. An undeclared or out-of-band deviation cannot be counted as meeting the target.

The reason for the change is that process RSS and cgroup v2 memory charge are different measurements; file-backed pages and socket/network buffers may be charged to a cgroup, so a 32 MB cgroup kill limit can terminate a service before its RSS target is properly evaluated. `CPUQuota` is a throttling control, not a measurement of CPU overhead against a baseline.

Keep per-service `MemoryMax`/OOM, bounded queues and maps, evidence-loss accounting, the end-to-end latency and recovery gates, and safety invariants as hard guardrails. Nominal zero-loss criteria and declared fault-loss allowances remain binding. Record `MemoryHigh` pressure and CPU quota throttling; they block acceptance when they cause OOM, unaccounted or out-of-allowance evidence loss, latency/recovery failure, or a safety failure. Current per-service values and their limits as evidence are recorded in ADR-0027; their arithmetic sums are not aggregate host caps or measurements of total RSS/CPU overhead.

## 4. Secondary Questions

### RQ12.1 — Local overhead

How much CPU, memory, and latency overhead is introduced by local runtime observation and evidence processing compared with the same workload without K-ARGUS?

### RQ12.2 — Distributed overhead

How much additional cost is introduced by authenticated evidence propagation and distributed assessment compared with local-only processing?

### RQ12.3 — Decision latency

How does distributed decision latency change as the number of participating nodes, evidence volume, message size, and network latency increase?

### RQ12.4 — Saturation

At what workload/event rates do queues grow, latency become unstable, or evidence begin to drop?

### RQ12.5 — Scaling

How do per-event and per-node costs change as the mesh grows?

### RQ12.6 — Fault interaction

How do delay, loss, partition, and recovery behavior from P11 alter performance without weakening the P10/P11 authority boundaries?

---

## 5. Primary Hypothesis

\[
H_{12}:
\]

> K-ARGUS can provide the declared security pipeline with measurable and characterizable overhead, and the dominant performance costs can be localized to identifiable stages rather than remaining an unexplained end-to-end penalty.

This is intentionally weaker than claiming that K-ARGUS is “fast” or “low overhead.”

---

## 6. Secondary Hypotheses

### H12A — Layered overhead

The incremental cost of:

```text
local observation
→ evidence generation
→ distributed propagation
→ verification
→ decision
→ enforcement
```

is measurable independently.

### H12B — Event-rate sensitivity

Higher event rates increase CPU, memory pressure, queue occupancy, and event-processing latency, with a measurable saturation point.

### H12C — Distribution cost

Distributed evidence introduces network and verification costs that increase with message volume and participant count.

### H12D — Baseline-relative evaluation

Performance conclusions are meaningful only relative to a clearly defined baseline workload/environment.

---

## 7. Research Gap

The project should not claim that “nobody has benchmarked eBPF security.”

A 2026 systematic review identified 54 peer-reviewed studies on eBPF-based cybersecurity mechanisms and reported substantial variation across domains, workloads, and evaluation methods. It also highlighted kernel-version fragmentation and the importance of workload-specific evaluation. citeturn802458search12

The defensible K-ARGUS gap is narrower:

> Existing work can establish that individual eBPF/security mechanisms may have low overhead, but K-ARGUS requires an end-to-end measurement of a distributed evidence-to-authority pipeline, including cryptographic validation, distributed propagation, decision formation, enforcement, and the effect of scaling and network conditions.

This is a project-specific research question, not a universal literature claim.

---

## 8. Benchmarking Prior Art

OpenTelemetry's current performance-benchmark guidance is relevant as methodological prior art because it explicitly separates throughput, CPU usage, memory usage, warm-up, repeated iterations, and controlled exporter behavior. It recommends repeated measurements and reports average/max resource usage for defined workloads. citeturn802458search0

The OpenTelemetry project also maintains continuously executed collector load tests with CPU, memory, throughput, and dropped-item metrics, illustrating the value of automated regression benchmarking rather than one-time demos. citeturn802458search9

Linux `perf` provides hardware/software performance counters and profiling facilities suitable for identifying subsystem-level bottlenecks. The Linux documentation recommends matching kernel/perf revisions where possible for more accurate subsystem measurements. citeturn802458search1

These are methodological references, not K-ARGUS performance evidence.

---

## 9. Performance Dimensions

P12 evaluates seven dimensions:

\[
D_{12}=
\{
Latency,
Throughput,
CPU,
Memory,
Network,
Storage,
Scalability
\}
\]

A result that improves one dimension while severely degrading another is a trade-off, not automatically an improvement.

---

## 10. Security Constraint

P12 cannot optimize performance by weakening the security semantics frozen in P10/P11.

Examples of prohibited performance shortcuts:

```text
skip target validation
skip signature validation
remove expiry checks
drop critical audit state silently
disable replay protection
grant authority when peers are unavailable
```

Therefore:

\[
PerformanceOptimization
\not\Rightarrow
SecurityInvariantViolation
\]

---

## 11. Evidence Maturity

P12 uses the same evidence maturity concept:

```text
E1  code/design
E2  functional benchmark
E3  end-to-end benchmark
E4  repeated controlled benchmark
E5  comparative research benchmark
```

A benchmark screenshot is not E4/E5 evidence.

Raw machine-readable measurements are required.

---

## 12. Boundaries

P12 does not attempt to establish:

```text
universal Linux performance
production-scale capacity
all hardware architectures
all workloads
absolute superiority over every existing system
```

Claims remain bounded to tested configurations.

---

## 13. Research Outcome

A successful P12 result can be:

```text
low overhead
moderate overhead
high overhead
bottleneck localized
scaling limit discovered
trade-off identified
optimization ineffective
inconclusive
```

P12 is successful as research even when the result exposes an architectural cost.


---

# MODULE 2: P12.2 Performance State Model and Metric Definitions

# P12.2 — Performance State Model and Metric Definitions

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Formal measurement model  
**Date:** 2026-10-09

---

## 1. Purpose

P12 needs a common mathematical vocabulary so that “latency,” “throughput,” and “overhead” mean the same thing across experiments.

---

## 2. End-to-End Pipeline

Define the security path as stages:

\[
S=
\{
S_0,S_1,\ldots,S_7
\}
\]

where conceptually:

```text
S0  kernel observation
S1  userspace ingestion
S2  evidence construction
S3  evidence transmission
S4  evidence verification/assessment
S5  authorization
S6  target-side validation
S7  enforcement effect
```

The exact implementation may combine stages.

---

## 3. Stage Latency

For stage \(S_i\):

\[
L_i=t_{out,i}-t_{in,i}
\]

End-to-end latency:

\[
L_{E2E}=t_{effect}-t_{observation}
\]

When the endpoint is not a protected effect but a decision:

\[
L_{decision}=t_{decision}-t_{observation}
\]

---

## 4. Percentile Reporting

Latency should not be represented only by the arithmetic mean.

Minimum reporting for timing distributions:

\[
median,\ p95,\ p99,\ max
\]

with:

\[
n
\]

always reported.

This follows the project's existing benchmark methodology and is also consistent with current performance-benchmark practice in observability systems. citeturn802458search0

---

## 5. Throughput

Define:

\[
T_{in}=\frac{N_{input}}{\Delta t}
\]

\[
T_{proc}=\frac{N_{processed}}{\Delta t}
\]

\[
T_{drop}=\frac{N_{dropped}}{\Delta t}
\]

A useful delivery fraction is:

\[
D=
\frac{N_{processed}}
{N_{input}}
\]

where the denominator and observation window are explicitly defined.

---

## 6. Event Loss

\[
LossRate=
\frac{N_{input}-N_{processed}}
{N_{input}}
\]

Only use this when the input count is independently known.

Collector failure must not be silently interpreted as security-system event loss.

---

## 7. CPU Overhead

Let:

\[
CPU_B
\]

be baseline workload CPU utilization and:

\[
CPU_K
\]

be K-ARGUS workload CPU utilization under the same controlled condition.

Absolute incremental CPU:

\[
\Delta CPU=CPU_K-CPU_B
\]

Relative overhead:

\[
OH_{CPU}=
\frac{CPU_K-CPU_B}
{CPU_B}
\times100\%
\]

This ratio becomes unstable when \(CPU_B\) is near zero, so absolute and relative values should both be retained.

---

## 8. Memory Overhead

For resident set or other selected memory measure:

\[
OH_{MEM}=MEM_K-MEM_B
\]

Also record:

```text
peak
average
steady-state
component-level memory
```

Do not report a single memory value when queues or buffers grow over time.

---

## 9. Network Overhead

Record:

\[
Bytes_{security}
\]

and:

\[
Bytes_{per\ event}
=
\frac{Bytes_{security}}
{N_{events}}
\]

and, where applicable:

\[
Bytes_{per\ assertion}
=
\frac{Bytes_{security}}
{N_{assertions}}
\]

This makes compact-evidence claims measurable rather than rhetorical.

---

## 10. Storage Growth

For persistent evidence:

\[
G_{storage}
=
\frac{\Delta Storage}
{\Delta t}
\]

Also measure:

\[
Bytes_{per\ event}
\]

and:

\[
RetentionCost(T)
\]

for the selected retention policy.

---

## 11. Queue and Backpressure Metrics

Record:

```text
queue depth
max queue depth
queue occupancy %
enqueue rate
dequeue rate
drop count
backpressure activation count
```

A system may preserve CPU and still fail because its queues silently lose security evidence.

---

## 12. Saturation Point

Define the saturation boundary operationally as the region where one or more declared stability conditions fail, for example:

```text
queue grows without bounded recovery
event loss exceeds predefined analysis bound
p99 latency diverges sharply
CPU reaches sustained saturation
memory approaches imposed limit
```

No universal percentage is assumed before measurements.

---

## 13. Scalability Functions

For node count \(N\):

\[
C_N=f(N)
\]

where \(C_N\) may be:

```text
CPU/event
network bytes/event
decision latency
verification cost
memory/node
```

For event rate \(\lambda\):

\[
C_\lambda=f(\lambda)
\]

For message size \(m\):

\[
C_m=f(m)
\]

The research question is whether each function is approximately:

```text
constant
linear
superlinear
sublinear
piecewise
unstable
```

over the tested range.

---

## 14. Baseline-Normalized Performance

For metric \(M\):

\[
Ratio_M=
\frac{M_K}
{M_B}
\]

Use the sign/interpretation appropriate to the metric.

For latency:

\[
Overhead_L=
\frac{L_K-L_B}
{L_B}
\]

For throughput:

\[
ThroughputRatio=
\frac{T_K}{T_B}
\]

provided the workloads are semantically comparable.

---

## 15. Cost per Security Outcome

A useful systems-security measure is:

\[
Cost_{event}
=
\frac{ResourceCost}
{UsefulSecurityOutcomes}
\]

Possible resource-cost units:

```text
CPU-seconds
bytes transferred
joules, if measured
memory-time
```

This should only be used when the security outcome is consistently defined.

---

## 16. Measurement Integrity

Linux `perf` can expose hardware/software performance events, but its own documentation notes that performance-monitoring data can be security-sensitive. P12 therefore treats performance instrumentation as a controlled measurement dependency, not as an invisible utility. citeturn802458search2

---

## 17. Metric Acceptance Rule

Every primary metric must define:

```text
unit
source
measurement window
baseline
sampling/aggregation method
missing-data rule
warm-up rule
replication count
```

A number without these fields is not a research-grade measurement.

---

## 18. Research Boundary

These definitions establish what will be measured.

They do not assign target values or claim current K-ARGUS performance.


---

# MODULE 3: P12.3 Benchmark Methodology Baselines Controls and Reproducibility

# P12.3 — Benchmark Methodology, Baselines, Controls and Reproducibility

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Experimental protocol  
**Date:** 2026-10-09

---

## 1. Objective

P12 performance claims must separate K-ARGUS cost from:

```text
workload cost
kernel cost
measurement cost
network variability
startup effects
background load
```

The benchmark therefore uses controlled baselines and repeated trials.

---

## 2. Primary Baselines

### B0 — Workload only

```text
workload
+
normal Linux environment
```

Purpose:

\[
Baseline_{system}
\]

### B1 — Local observation

```text
workload
+
kernel/runtime observation
```

Purpose:

Measure the cost of observation before distributed security processing.

### B2 — Local K-ARGUS processing

```text
workload
+
observation
+
evidence construction
+
local assessment
```

### B3 — Distributed evidence

```text
B2
+
signed propagation
+
peer verification
```

### B4 — Full security path

```text
B3
+
distributed decision
+
authorization
+
target-side validation
+
enforcement
```

These configurations reveal incremental rather than only total overhead.

---

## 3. Why Incremental Baselines Matter

A single comparison:

```text
workload
vs
full K-ARGUS
```

cannot identify where the cost originated.

The project source explicitly recommends comparing local-only, distributed-evidence, and full-response configurations. This is retained as the P12 baseline doctrine.

---

## 4. Workload States

### State A — Low event rate

Purpose:

```text
idle/steady-state overhead
```

### State B — Representative workload

Use selected real workloads such as:

```text
HTTP server
containerized services
network traffic
filesystem activity
```

### State C — High event load

Purpose:

```text
throughput
saturation
event loss
queue growth
CPU pressure
memory growth
```

These states are inherited from the project validation baseline.

---

## 5. Warm-Up

Timing benchmarks should include a warm-up phase before measured iterations when startup/JIT/cache effects may influence results. OpenTelemetry's benchmark guidance explicitly recommends warm-up for applicable environments. citeturn802458search0

The K-ARGUS implementation should additionally consider:

```text
page/cache warm-up
connection establishment
key loading
BPF program/map setup
allocator stabilization
CPU frequency stabilization
```

The actual warm-up rule must be frozen before confirmatory runs.

---

## 6. Measurement Duration

Each benchmark must define:

```text
warm-up duration
measurement duration
cool-down/reset duration
```

Long enough measurement intervals should be used to expose steady-state behavior and queue growth.

OpenTelemetry's benchmark guidance uses multi-second measured iterations and repeated runs; the principle is retained while exact K-ARGUS durations remain experimental parameters. citeturn802458search0

---

## 7. Repetition

Primary measurements should use repeated independent executions.

Report:

```text
n
median
p95
p99
mean where informative
variance/dispersion
outliers
```

OpenTelemetry's benchmark documentation recommends multiple repetitions and explicit reporting rather than single-run numbers. citeturn802458search0

---

## 8. Randomization and Order

Where benchmark conditions are independently comparable, randomize or block their execution order to reduce:

```text
thermal drift
background interference
cache carry-over
resource fragmentation
time-based system changes
```

Configuration identity remains fixed even when order changes.

---

## 9. Resource Isolation

Record and control:

```text
CPU allocation
CPU affinity, where used
memory limits
storage type
network topology
background processes
VM/physical host state
power/performance governor
```

The objective is not to make the environment artificially perfect, but to make differences between configurations interpretable.

---

## 10. Performance Measurement Tooling

Linux `perf` is a primary low-level measurement tool because it exposes hardware and software performance events and can identify bottlenecks. citeturn802458search1

Additional tooling may include:

```text
/proc
/sys
cgroup statistics
network interface counters
application timestamps
BPF-specific counters
```

The exact toolchain should be documented in the environment manifest.

---

## 11. Instrumentation Bias

Measurement itself can change performance.

Therefore:

```text
benchmark target without heavy profiler
benchmark with normal measurement instrumentation
deep-profile only selected runs
```

The result should distinguish:

```text
production-like measurement overhead
```

from:

```text
diagnostic profiling overhead
```

---

## 12. Clock Discipline

For single-host latency:

```text
monotonic clock
```

is preferred.

For distributed latency:

```text
monotonic local timestamps
+
correlation IDs
+
clock synchronization metadata
```

must be retained.

A cross-host timestamp difference should not automatically be interpreted as exact latency unless clock assumptions are controlled.

---

## 13. Control Runs

Every benchmark campaign must include:

```text
healthy control
baseline workload
instrumented workload
full pipeline workload
```

Controls must be interleaved or block-randomized where practical.

---

## 14. Benchmark Validity

A run is valid only when:

\[
Valid=
EnvironmentCorrect
\land
WorkloadCorrect
\land
InstrumentationHealthy
\land
ArtifactComplete
\]

Invalid runs remain in the campaign ledger but are excluded from primary metric denominators according to predeclared rules.

---

## 15. Reproducibility Record

Every run records:

```text
git commit
binary hashes
kernel
OS
CPU
memory
node count
workload version
configuration
network parameters
benchmark tool versions
measurement duration
seed
```

This follows the project's existing requirement that major experiments retain exact environment and configuration metadata.

---

## 16. Regression Benchmarking

After implementation changes, repeat a stable subset of benchmark configurations.

A performance regression is not:

```text
number became different
```

It is a statistically/experimentally defensible change relative to the declared baseline and repeatability envelope.

---

## 17. Security Boundary

Performance tuning may change:

```text
batch size
queue size
serialization
transport
sampling
parallelism
```

but cannot remove mandatory P10/P11 security invariants merely to improve benchmark numbers.

---

## 18. Research Boundary

P12.3 freezes experimental methodology.

It does not supply empirical results.


---

# MODULE 4: P12.4 Workload Scaling Matrix and Benchmark Campaign

# P12.4 — Workload, Scaling Matrix and Benchmark Campaign

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Benchmark campaign design  
**Date:** 2026-10-09

---

## 1. Objective

P12 must determine where K-ARGUS remains practical and where cost begins to dominate.

The campaign therefore varies the major independent dimensions separately before combining them.

---

## 2. Independent Variables

Primary variables:

\[
X=
\{
\lambda,N,m,L_{net},W
\}
\]

where:

- \(\lambda\) = event rate
- \(N\) = participating node count
- \(m\) = message/assertion size
- \(L_{net}\) = network latency
- \(W\) = workload intensity

---

## 3. Stage 1 — Event-Rate Sweep

Example pilot levels:

```text
low
medium-low
medium
medium-high
high
saturation-seeking
```

Exact numeric rates must be determined from the actual event generator and hardware rather than copied from an unrelated system.

Measure:

```text
events/sec
CPU
memory
queue depth
event loss
p50/p95/p99 latency
```

---

## 4. Stage 2 — Node-Count Sweep

The existing project research plan proposes staged scaling such as:

```text
3 nodes
4 nodes
6 nodes
10 nodes
20 virtual/simulated nodes
```

These are planning levels, not guaranteed hardware capacity.

The analysis must distinguish:

```text
physical-node scalability
virtual-node scalability
logical workload scalability
```

---

## 5. Stage 3 — Message-Size Sweep

Vary:

```text
compact assertion
medium assertion
large assertion
```

where the actual sizes are generated from the K-ARGUS evidence schema.

Measure:

```text
serialization latency
verification latency
network bytes
propagation latency
CPU
memory
```

---

## 6. Stage 4 — Network-Latency Sweep

The source research plan proposes illustrative delay levels including:

```text
0 ms
10 ms
25 ms
50 ms
100 ms
250 ms
500 ms
```

These values remain candidate experiment levels.

They should be finalized after pilot feasibility testing.

Measure:

```text
propagation latency
distributed decision latency
timeout/retry behavior
authority restriction
recovery
```

---

## 7. Stage 5 — Network-Loss Sweep

The existing validation plan proposes candidate loss levels:

```text
0%
1%
5%
10%
20%
```

Again, these are experimental starting points rather than universal thresholds.

Measure:

```text
message delivery
retransmission
decision delay
event loss
state convergence
authority behavior
```

---

## 8. Stage 6 — Workload Class Matrix

Candidate representative workloads:

```text
W1 HTTP request processing
W2 containerized service workload
W3 filesystem activity
W4 network-heavy workload
W5 mixed workload
```

The exact workloads should be frozen only after confirming that they exercise meaningful K-ARGUS observation paths.

---

## 9. Core Factorial Structure

A compact first campaign can use:

```text
Baseline configuration
      ×
Workload state
      ×
Event-rate level
      ×
Node-count level
```

Then selectively introduce:

```text
message size
network delay
packet loss
```

A full Cartesian product may become prohibitively large.

Therefore the campaign should use staged designs rather than blindly multiplying all factors.

---

## 10. Incremental-Layer Campaign

The key architectural comparison is:

```text
B0  workload only
 ↓
B1  observation
 ↓
B2  local evidence/assessment
 ↓
B3  distributed evidence
 ↓
B4  full authorization/enforcement
```

For each layer measure:

```text
incremental CPU
incremental memory
incremental network
incremental latency
incremental throughput change
```

This directly tests where the system's cost originates.

---

## 11. Scaling Metrics

For each \(N\):

\[
L_{decision}(N)
\]

\[
CPU_{node}(N)
\]

\[
Bytes_{event}(N)
\]

\[
Memory_{node}(N)
\]

\[
Throughput(N)
\]

A useful scaling view is:

\[
\frac{Cost(N+\Delta N)-Cost(N)}
{\Delta N}
\]

for marginal cost under the tested configuration.

---

## 12. Saturation Campaign

Once the stable operating region is identified, increase event rate until one of the declared saturation conditions occurs:

```text
event loss
unbounded queue growth
latency instability
CPU saturation
memory exhaustion
network saturation
authority-response degradation
```

The first limiting factor becomes a candidate bottleneck.

---

## 13. Bottleneck Attribution

For a detected performance degradation, classify the dominant stage:

```text
kernel observation
userspace ingestion
serialization
cryptographic operation
network
peer verification
assessment
authorization
enforcement
storage
```

Do not label the whole architecture as the bottleneck when only one stage saturates.

---

## 14. Required Benchmark Outputs

Each campaign produces:

```text
raw event records
resource samples
latency samples
network counters
queue metrics
configuration manifest
trial index
derived metrics
plots
statistical summary
bottleneck analysis
```

Screenshots alone are insufficient.

---

## 15. Mandatory Charts

At minimum:

```text
1. end-to-end latency distribution
2. p95/p99 latency vs event rate
3. CPU overhead vs event rate
4. memory vs event rate
5. queue depth vs event rate
6. event loss vs event rate
7. network bytes vs node count
8. decision latency vs node count
9. message propagation latency vs message size
10. decision latency vs injected network delay
11. throughput vs node count
12. bottleneck attribution
```

---

## 16. Security-Performance Coupling

P12 must cross-reference P10/P11 outcomes.

Examples:

\[
Performance\uparrow
\not\Rightarrow
Security\uparrow
\]

and:

\[
Optimization
\rightarrow
AuthorityRestrictionViolation
\]

is an invalid optimization even if benchmark speed improves.

A valid optimization preserves the security invariant and then reduces measured cost.

---

## 17. P12 Campaign Phases

```text
P12-A  baseline calibration
P12-B  local observation overhead
P12-C  local evidence processing
P12-D  distributed evidence cost
P12-E  full decision/enforcement cost
P12-F  event-rate saturation
P12-G  node scaling
P12-H  network sensitivity
P12-I  storage/resource behavior
P12-J  comparative analysis
```

---

## 18. First-Campaign Acceptance

The first P12 campaign is successful when it can answer:

```text
What does K-ARGUS cost?
Where does that cost originate?
How does cost change with event rate?
How does cost change with node count?
What is the sustainable operating region?
What is the first observed bottleneck?
Does performance degradation preserve P10/P11 security behavior?
```

No arbitrary “acceptable overhead” number is fixed before baseline evidence exists.

---

## 19. Research Boundary

P12.4 defines the benchmark campaign.

It does not claim any observed throughput, latency, overhead, or scalability result.


---

# MODULE 5: P12.5 Pipeline Cost Attribution and Stagewise Decomposition

# P12.5 — Pipeline Cost Attribution and Stagewise Decomposition

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Formal performance decomposition specification  
**Date:** 2026-10-09

---

## 1. Objective

End-to-end overhead alone cannot explain whether performance cost comes from:

```text
kernel observation
userspace ingestion
evidence construction
cryptography
network transmission
peer verification
assessment
authorization
target validation
enforcement
```

P12 therefore decomposes the full security path into measurable stages.

---

## 2. Stage Graph

Define:

\[
G_P=(V_P,E_P)
\]

with:

```text
V_P =
{OBS, ING, EVID, CRYPTO, TX, VERIFY, ASSESS, AUTH, TARGET, ENF}
```

The logical path is:

```text
OBS
 ↓
ING
 ↓
EVID
 ↓
CRYPTO
 ↓
TX
 ↓
VERIFY
 ↓
ASSESS
 ↓
AUTH
 ↓
TARGET
 ↓
ENF
```

Some implementations may combine adjacent stages.

The benchmark must record the actual mapping.

---

## 3. Stage Latency

For stage \(i\):

\[
L_i=t_{out,i}-t_{in,i}
\]

Total latency is:

\[
L_{E2E}\approx\sum_i L_i + L_{queue}+L_{scheduler}
\]

The approximation exists because measurements may include overlapping or asynchronous operations.

---

## 4. Critical Path vs Background Work

Not every K-ARGUS operation lies on the immediate response critical path.

Classify each operation as:

```text
CRITICAL_PATH
BACKGROUND
ASYNC_SUPPORT
RECOVERY_ONLY
```

A background cryptographic/audit operation may affect resource cost without directly determining decision latency.

---

## 5. Queue Delay

For each queue:

\[
Q_i=t_{dequeue}-t_{enqueue}
\]

Record:

```text
mean
median
p95
p99
maximum
queue depth
drop count
```

This separates processing cost from waiting cost.

---

## 6. CPU Cost Attribution

For a component \(c\):

\[
CPU_c
=
CPU_{observation}
+
CPU_{processing}
+
CPU_{crypto}
+
CPU_{communication}
+
CPU_{logging}
\]

The decomposition is analytical; actual implementation-level attribution may require profiling counters.

Linux `perf` can collect hardware and software performance events suitable for identifying hot paths and CPU behavior. citeturn802458search1

---

## 7. Cryptographic Cost

Measure independently where possible:

```text
signing latency
verification latency
key lookup/retrieval
serialization before signing
deserialization before verification
```

Then report:

\[
L_{crypto}
=
L_{sign}+L_{verify}
\]

only when these are sequential on the measured path.

---

## 8. Network Cost

Separate:

```text
serialization
socket/write
wire transfer
receive
deserialization
verification
```

This allows:

\[
L_{network\ pipeline}
\]

to be distinguished from pure propagation latency.

---

## 9. Assessment Cost

Assessment may be:

```text
constant-time rule lookup
graph traversal
multi-source fusion
probabilistic inference
ML inference
```

P12 must not assume one computational model before implementation is frozen.

Record:

```text
assessment input count
assessment state size
assessment latency
CPU
memory
```

---

## 10. Authorization Cost

Record:

```text
policy lookup
capability construction
policy evaluation
revocation lookup
expiry check
target binding
```

Authorization latency must remain separately measurable from assessment latency.

---

## 11. Target/Enforcement Cost

Measure:

```text
capability reception
target validation
policy lookup
enforcement invocation
observed effect
```

The benchmark must preserve the same target-side security checks used during real operation.

Performance experiments may not bypass validation simply to reduce timing.

---

## 12. Critical Bottleneck Definition

A stage becomes a primary bottleneck candidate when it:

```text
consumes a dominant fraction of critical-path latency
or
dominates incremental CPU
or
drives queue growth
or
causes the first observed saturation
```

No universal percentage threshold is imposed before measurement.

---

## 13. Incremental Layer Decomposition

The most important comparison remains:

```text
B0 workload
 ↓
B1 observation
 ↓
B2 local evidence/assessment
 ↓
B3 distributed evidence
 ↓
B4 authorization/enforcement
```

For each layer calculate:

\[
\Delta L_k=L_k-L_{k-1}
\]

\[
\Delta CPU_k=CPU_k-CPU_{k-1}
\]

\[
\Delta MEM_k=MEM_k-MEM_{k-1}
\]

\[
\Delta NET_k=NET_k-NET_{k-1}
\]

where comparable workload conditions are maintained.

---

## 14. Amdahl-Style Interpretation

If optimization changes only stage \(i\), the potential end-to-end improvement is bounded by its fraction of the original critical path.

For sequential approximation:

\[
Speedup
=
\frac{1}
{(1-f_i)+\frac{f_i}{s_i}}
\]

where:

- \(f_i\) = original fraction of time in stage \(i\)
- \(s_i\) = speedup of stage \(i\)

This is an analytical model, not an assumption that K-ARGUS is purely sequential.

---

## 15. Resource Coupling

A stage may reduce latency while increasing:

```text
CPU
memory
network
energy
```

Therefore every optimization experiment records the full relevant resource vector:

\[
R=
\langle
L,CPU,MEM,NET,Storage
\rangle
\]

---

## 16. Bottleneck Escalation

When a bottleneck is identified:

```text
measure
→ localize
→ change one mechanism
→ re-measure
→ verify security invariants
→ compare against baseline
```

Do not optimize multiple major mechanisms simultaneously if attribution is required.

---

## 17. Research Output

P12.5 should eventually produce a stagewise cost table:

| Stage | p50 | p95 | p99 | CPU | Memory | Network |
|---|---:|---:|---:|---:|---:|---:|
| Observation | ... | ... | ... | ... | ... | ... |
| Evidence | ... | ... | ... | ... | ... | ... |
| Crypto | ... | ... | ... | ... | ... | ... |
| Propagation | ... | ... | ... | ... | ... | ... |
| Assessment | ... | ... | ... | ... | ... | ... |
| Authorization | ... | ... | ... | ... | ... | ... |
| Enforcement | ... | ... | ... | ... | ... | ... |

No values are currently populated.

---

## 18. Research Boundary

P12.5 identifies where performance cost originates.

It does not establish which stage is currently the K-ARGUS bottleneck.


---

# MODULE 6: P12.6 Workload Generator and Representative Workload Specification

# P12.6 — Workload Generator and Representative Workload Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Workload design specification  
**Date:** 2026-10-09

---

## 1. Objective

A benchmark is only meaningful when the workload is representative of the system property being measured.

P12 therefore defines workload classes before performance numbers are collected.

---

## 2. Workload Dimensions

A workload is described by:

\[
W=
\langle
EventRate,
EventType,
Burstiness,
PayloadSize,
Concurrency,
BackgroundLoad
\rangle
\]

---

## 3. Workload Classes

### W1 — Low-rate steady workload

Purpose:

```text
steady-state overhead
idle/low-load CPU
memory baseline
```

### W2 — Representative application workload

Candidate classes:

```text
HTTP service
containerized application
filesystem activity
normal network traffic
```

These should be selected only when they exercise real K-ARGUS observation paths.

### W3 — High event-rate workload

Purpose:

```text
throughput
queue behavior
event loss
CPU saturation
memory growth
```

### W4 — Burst workload

Generate short high-rate bursts separated by lower activity.

Purpose:

```text
queue recovery
backpressure
burst absorption
latency tail behavior
```

### W5 — Mixed workload

Combine:

```text
process events
filesystem events
network events
application activity
```

Purpose:

```text
more realistic cross-subsystem contention
```

---

## 4. Event Generator Requirements

The generator must support:

```text
controlled rate
controlled burst size
controlled event type mix
controlled payload size
repeatable seed
start/stop timing
run identifier
```

The generator must not depend on the K-ARGUS verdict for its own output count.

---

## 5. Input Rate

For target rate:

\[
\lambda_{target}
\]

the generator records actual emission:

\[
\lambda_{observed}
=
\frac{N_{generated}}{\Delta t}
\]

Requested and observed rates must remain separate.

---

## 6. Burstiness

A steady stream:

\[
\lambda(t)=constant
\]

is not equivalent to a burst:

\[
\lambda(t)=
\begin{cases}
\lambda_{high} & t\in burst\\
\lambda_{low} & otherwise
\end{cases}
\]

P12 should test both when queue/backpressure behavior matters.

---

## 7. Payload Size

For evidence/message benchmarks define:

\[
m\in\{m_1,m_2,\ldots,m_k\}
\]

based on the real K-ARGUS serialized object sizes.

Do not use arbitrary synthetic message sizes alone for final system claims.

Synthetic stress points can be retained as exploratory experiments.

---

## 8. Workload Validity

A benchmark workload is valid when:

```text
generator health = valid
actual rate measurable
event mix recorded
payload distribution recorded
no uncontrolled generator throttling
```

---

## 9. Reproducibility

Every workload run records:

```text
generator version
configuration
seed
event type distribution
target rate
actual rate
payload statistics
duration
workload hash
```

---

## 10. Workload Calibration

Before performance experiments:

```text
run generator alone
measure generated rate
verify distribution
verify repeatability
measure generator overhead
```

The generator itself must not become an unmeasured bottleneck.

---

## 11. Workload-to-K-ARGUS Mapping

For each workload:

```text
event source
→ K-ARGUS sensor
→ evidence type
→ processing path
→ expected downstream action
```

This creates traceability from synthetic workload to real system behavior.

---

## 12. Positive and Negative Workloads

P12 should distinguish:

```text
ordinary workload
security-relevant workload
malformed/noisy workload
```

A high-rate benign workload measures throughput.

A high-rate security workload measures response-path capacity.

A malformed/noisy workload can expose parser or validation bottlenecks.

---

## 13. Workload Matrix

| Workload | Event rate | Burst | Payload | Nodes | Main purpose |
|---|---:|---|---|---:|---|
| W1 | low | no | real | fixed | baseline |
| W2 | representative | low | real | fixed | steady state |
| W3 | high | controlled | real | fixed | saturation |
| W4 | variable | yes | real | fixed | queue recovery |
| W5 | mixed | variable | real | variable | scalability |

Exact numeric rates are populated during pilot calibration.

---

## 14. Workload Isolation

The benchmark must distinguish:

```text
application workload
security event workload
background OS activity
measurement workload
```

where practical.

Otherwise CPU overhead can be misattributed.

---

## 15. Workload Scaling

Scale one major factor at a time during the first pass:

```text
event rate
then
node count
then
message size
then
network stress
```

Only later should controlled multi-factor experiments be introduced.

---

## 16. Research Boundary

P12.6 defines workload generation.

It does not establish which workload is “representative” for every deployment environment. Final workload claims remain configuration-specific.


---

# MODULE 7: P12.7 Performance Instrumentation and Profiling Plan

# P12.7 — Performance Instrumentation and Profiling Plan

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Instrumentation specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 requires instrumentation at two levels:

```text
Level 1 — stable benchmark metrics
Level 2 — diagnostic profiling
```

They must not be confused.

---

## 2. Level 1 — Stable Benchmark Metrics

Collect:

```text
event timestamps
stage timestamps
CPU utilization
RSS/memory
network counters
queue depth
event counts
drop counts
storage growth
```

These form the primary benchmark dataset.

---

## 3. Level 2 — Diagnostic Profiling

Use selectively:

```text
perf
flame graphs
system tracing
BPF-based profiling
process sampling
allocation profiling
```

Linux `perf` provides performance-monitoring facilities covering hardware and software events and is suitable for identifying where CPU time is spent. citeturn802458search1

Diagnostic profiling should not be enabled at maximum overhead for every benchmark.

---

## 4. Timestamp Design

Every critical stage should emit:

```text
trace_id
event_id
stage_id
monotonic_start
monotonic_end
sequence
```

For distributed stages also retain:

```text
node_id
wall-clock timestamp
clock metadata
```

---

## 5. Trace Correlation

Minimum trace:

```text
event_id
  ↓
evidence_id
  ↓
message_id
  ↓
assessment_id
  ↓
capability_id
  ↓
action_id
  ↓
effect_id
```

The identifiers need not be identical, but explicit references must make the chain reconstructable.

---

## 6. CPU Measurement

At minimum capture:

```text
process CPU time
system CPU time
wall-clock utilization
```

Where available, diagnostic runs may capture:

```text
cycles
instructions
cache misses
branch behavior
context switches
page faults
```

Do not turn every hardware counter into a primary KPI.

---

## 7. Memory Measurement

Record:

```text
RSS
peak RSS
heap/allocation behavior where available
map memory
queue/buffer memory
persistent-state memory
```

The benchmark should distinguish:

```text
steady-state memory
growth with event rate
growth with node count
```

---

## 8. Network Measurement

Record:

```text
bytes transmitted
bytes received
packets transmitted
packets received
retransmissions where available
connection count
message count
message size
```

Then derive:

\[
Bytes/Event
\]

and:

\[
Bytes/Assertion
\]

for applicable experiments.

---

## 9. Queue Measurement

For every performance-critical queue:

```text
enqueue rate
dequeue rate
current depth
peak depth
overflow/drop count
backpressure time
```

This is necessary to distinguish processing bottlenecks from scheduling/network bottlenecks.

---

## 10. Storage Measurement

Record:

```text
log volume
evidence volume
metadata volume
database/storage size
write rate
retention growth
```

Storage benchmarks must specify the retention policy.

---

## 11. Sampling Strategy

Prefer event-driven exact timestamps for:

```text
latency
causal stage transitions
```

Use periodic sampling for:

```text
CPU
memory
network counters
resource utilization
```

Sampling intervals must be recorded.

---

## 12. Instrumentation Overhead Calibration

Run:

```text
workload without instrumentation
workload with benchmark instrumentation
workload with deep profiler
```

Estimate:

\[
OH_{instrumentation}
\]

so profiler overhead is not accidentally attributed to K-ARGUS itself.

---

## 13. Instrumentation Completeness

Every primary metric must map to a source:

| Metric | Source |
|---|---|
| event rate | generator + K-ARGUS counters |
| stage latency | stage timestamps |
| CPU | OS/perf/process counters |
| memory | OS/process/cgroup counters |
| network | interface/socket counters |
| queue depth | component metrics |
| storage | filesystem/database metrics |

---

## 14. Missing Data

A measurement can be:

```text
PRESENT
MISSING
INVALID
COLLECTOR_FAILURE
NOT_APPLICABLE
```

Missing performance data must not be substituted with zero.

---

## 15. Profiling Run Classification

Every run records:

```text
BASELINE
NORMAL_METRIC
DEEP_PROFILE
DEBUG
```

`DEEP_PROFILE` runs are not automatically pooled with normal benchmark runs if the profiling changes system behavior materially.

---

## 16. Measurement Security

Performance observability must respect the same security principles as the system:

```text
measurement ≠ authorization
measurement ≠ enforcement
```

Instrumentation must not gain hidden protected-system authority.

---

## 17. Research Boundary

P12.7 defines how performance will be observed and profiled.

It does not provide current performance values.


---

# MODULE 8: P12.8 Statistical Benchmark Analysis and Confidence Protocol

# P12.8 — Statistical Benchmark Analysis and Confidence Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Statistical analysis specification  
**Date:** 2026-10-09

---

## 1. Objective

Performance numbers vary.

Sources include:

```text
scheduler effects
cache state
CPU frequency
background work
network jitter
GC/runtime behavior where applicable
thermal behavior
VM noise
measurement noise
```

P12 therefore requires statistical treatment rather than single-run reporting.

---

## 2. Experimental Unit

Define the experimental unit explicitly.

Examples:

```text
one benchmark process run
one host-level workload execution
one distributed trial
```

Repeated measurements from the same run are not automatically independent experiments.

---

## 3. Replication

Each primary configuration should contain repeated runs.

The exact count is frozen during protocol design and may be increased only through a documented amendment.

---

## 4. Core Summary Statistics

For latency:

```text
n
mean
median
p95
p99
maximum
standard deviation / IQR
```

For throughput:

```text
mean
median
minimum
maximum
n
```

For resource usage:

```text
mean
peak
median
distribution
n
```

---

## 5. Percentiles

For a sample:

\[
L=\{l_1,l_2,\ldots,l_n\}
\]

calculate:

\[
p50,\ p95,\ p99
\]

using one documented percentile algorithm.

Do not mix percentile definitions between benchmark tools without recording the method.

---

## 6. Confidence Intervals

Where appropriate, report confidence intervals around:

```text
mean latency
median/quantile
throughput
overhead ratio
```

The final method should depend on the distribution and experimental design.

Bootstrap methods may be appropriate for skewed performance distributions, but the resampling unit must be the independent experimental unit rather than individual correlated observations.

---

## 7. Baseline Comparison

For paired configurations under equivalent conditions:

\[
\Delta_i=M_{K,i}-M_{B,i}
\]

Then estimate:

\[
\overline{\Delta}
\]

and its uncertainty.

Paired analysis is preferable when the same benchmark conditions can be reused across configurations.

---

## 8. Ratio Metrics

For suitable strictly-positive measures:

\[
R_i=
\frac{M_{K,i}}
{M_{B,i}}
\]

Examples:

```text
latency ratio
CPU ratio
memory ratio
network ratio
```

The analysis must explain why a ratio is meaningful for that metric.

---

## 9. Tail-Latency Priority

Security response systems should not optimize only average latency.

For response-oriented paths, inspect:

\[
p95,\ p99
\]

because queueing or distributed contention may appear primarily in the tail.

---

## 10. Saturation Detection

A candidate saturation point is identified when there is a reproducible transition such as:

```text
throughput stops scaling
queue growth becomes persistent
p99 latency rises sharply
event loss begins
CPU reaches sustained saturation
memory growth becomes unstable
```

Use the actual observed transition rather than a predetermined arbitrary percentage.

---

## 11. Regression Detection

A performance regression requires:

```text
same configuration semantics
same or controlled environment
same workload
same metric definition
repeatable measured difference
```

A single noisy run is insufficient.

---

## 12. Multiple Comparisons

When many configurations are tested, the probability of observing apparently “significant” differences by chance increases.

P12 therefore distinguishes:

```text
exploratory comparisons
primary confirmatory comparisons
```

The primary comparison set should be declared before the final analysis.

---

## 13. Outlier Handling

Outliers must first be classified:

```text
real system behavior
measurement fault
environmental anomaly
invalid run
```

Do not automatically remove extreme values.

A valid high-latency event is part of the system behavior.

---

## 14. Invalid Runs

Predeclared invalid conditions may include:

```text
wrong binary
wrong workload
faulty generator
collector failure
machine instability
artifact corruption
protocol violation
```

Every excluded run requires a recorded reason.

---

## 15. Effect Size

Statistical significance alone does not establish engineering significance.

Report practical effect size such as:

\[
\Delta L
\]

or:

\[
\Delta CPU
\]

or:

\[
\Delta Bytes/Event
\]

alongside uncertainty.

---

## 16. Performance-Security Trade-off

A performance improvement is valid only when security behavior remains unchanged within the declared P10/P11 invariants.

Conceptually:

\[
Optimize(M)
\quad\text{subject to}\quad
Safety(P10,P11)=1
\]

This is the central P12 constraint.

---

## 17. Reporting Template

For each configuration:

```text
Configuration:
Workload:
n:
Median:
P95:
P99:
Mean:
Spread:
CPU:
Memory:
Network:
Event loss:
Security-invariant status:
```

---

## 18. Reproducible Analysis

The analysis output should record:

```text
analysis_version
code_hash
input_manifest_hash
statistics_method
percentile_method
exclusions
confidence_method
```

The same frozen dataset and analysis code should reproduce the same tables.

---

## 19. Claim Language

Preferred:

> Under the tested workload and configuration, K-ARGUS increased median latency by X relative to the declared baseline.

Avoid:

> K-ARGUS adds X ms of latency.

The latter sounds universal when the experiment only establishes a configuration-specific observation.

---

## 20. Research Boundary

P12.8 specifies the statistical treatment.

No current confidence interval, benchmark result, or performance claim is populated.


---

# MODULE 9: P12.9 Benchmark Harness Architecture and Execution State Machine

# P12.9 — Benchmark Harness Architecture and Execution State Machine

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Benchmark infrastructure specification — pre-execution  
**Date:** 2026-10-09

---

## 1. Objective

P12 needs a benchmark harness that executes the same protocol across:

```text
baseline
local processing
distributed evidence
full security path
```

without manually altering measurement conditions.

The harness is a measurement instrument, not a performance optimization component.

---

## 2. Harness Architecture

```text
                    Benchmark Controller
                            |
          +-----------------+------------------+
          |                 |                  |
     Workload Engine   K-ARGUS Runner    Environment Manager
          |                 |                  |
          +-----------------+------------------+
                            |
                     Metrics Collector
                            |
                    Artifact Recorder
                            |
                     Analysis Pipeline
```

The controller may integrate with the existing P11 experiment infrastructure.

---

## 3. Benchmark State Machine

```text
CREATED
  ↓
ENVIRONMENT_VERIFIED
  ↓
BASELINE_CAPTURED
  ↓
WORKLOAD_CALIBRATED
  ↓
WARMUP
  ↓
MEASURING
  ↓
COOLDOWN
  ↓
VALIDATING
  ↓
FINALIZING
  ↓
COMPLETE
```

Unexpected failures enter:

```text
ABORTING
  ↓
ABORTED
```

with cleanup state preserved.

---

## 4. Benchmark Inputs

A benchmark definition contains:

```text
benchmark_id
configuration_id
workload_id
node_count
event_rate
message_size_profile
network_profile
warmup_duration
measurement_duration
cooldown_duration
replicate_id
seed
metric_set
protocol_version
environment_hash
```

---

## 5. Baseline Enforcement

The harness must ensure the same:

```text
workload
environment
measurement window
resource allocation
network profile
```

between configurations being compared.

Only the declared experimental variable should change.

---

## 6. Workload Calibration

Before measurement:

```text
start workload generator
measure actual emission
verify event distribution
verify generator health
```

Then record:

\[
\lambda_{requested}
\]

and:

\[
\lambda_{observed}
\]

A large mismatch invalidates the intended benchmark condition.

---

## 7. Warm-Up

Warm-up is excluded from primary measurements when startup effects are not the object of study.

Record:

```text
warmup start
warmup end
stability check
```

---

## 8. Measurement Window

During the measurement interval record:

```text
input events
processed events
dropped events
latency samples
CPU
memory
network
queue depth
storage
security decisions
```

The measurement interval must be immutable in the trial record.

---

## 9. Cooldown

After measurement:

```text
stop workload
flush measurement buffers
capture final state
verify no residual load
reset environment
```

A run is not complete until the environment is ready for the next replicate.

---

## 10. Benchmark Validity Predicate

\[
Valid=
EnvironmentCorrect
\land
WorkloadCorrect
\land
InstrumentationHealthy
\land
NoUnexpectedFault
\land
ArtifactComplete
\]

If false:

```text
RUN_INVALID
```

The run remains in the campaign ledger.

---

## 11. Benchmark Configuration Ladder

The harness should support:

```text
B0  workload only
B1  local observation
B2  local evidence/assessment
B3  distributed evidence
B4  full authorization/enforcement
```

The same workload definition should be reusable across all layers.

---

## 12. Stage Correlation

For a security event:

```text
event_id
  ↓
evidence_id
  ↓
message_id
  ↓
assessment_id
  ↓
capability_id
  ↓
action_id
  ↓
effect_id
```

The benchmark harness does not require every stage to be synchronous.

It requires enough correlation metadata to reconstruct the timing path.

---

## 13. Repetition

Each benchmark execution receives:

```text
execution_id
replicate_id
seed
```

Replicates do not overwrite earlier artifacts.

---

## 14. Benchmark Failure Classification

```text
ENVIRONMENT_FAILURE
WORKLOAD_FAILURE
INSTRUMENTATION_FAILURE
KARGUS_FAILURE
ARTIFACT_FAILURE
PROTOCOL_FAILURE
UNKNOWN
```

A benchmark infrastructure failure is not automatically a K-ARGUS performance failure.

---

## 15. Harness Artifact Package

Each execution should produce:

```text
benchmark.json
environment.json
workload.json
raw-metrics/
traces/
resource-samples/
network-samples/
logs/
validation.json
manifest.json
```

---

## 16. Security Constraint

The benchmark harness must not:

```text
bypass target validation
alter K-ARGUS authorization
remove security checks
disable replay protection
modify partition-safety behavior
```

Benchmark simplification must never silently change the security semantics being evaluated.

---

## 17. Acceptance Gate

The harness becomes `BENCHMARK_READY` when:

\[
ControllerValid
\land
WorkloadValid
\land
MetricsValid
\land
ArtifactValid
\land
ResetValid
\]

---

## 18. Research Boundary

P12.9 defines the execution infrastructure.

It does not establish any performance measurement.


---

# MODULE 10: P12.10 Performance Testbed Environment and Version Lock Specification

# P12.10 — Performance Testbed Environment and Version-Lock Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Performance testbed specification  
**Date:** 2026-10-09

---

## 1. Objective

Performance results are strongly dependent on environment.

P12 therefore requires a version-locked environment that records the exact system under measurement.

---

## 2. Environment Identity

Record:

```text
OS distribution/version
kernel version
architecture
CPU model/count
memory
storage
virtualization
container runtime
network interfaces
power/performance configuration
```

---

## 3. K-ARGUS Identity

Record:

```text
repository
commit
binary hashes
compiler/toolchain
dependency lock
configuration hash
policy version
identity version
```

A benchmark must reference exact versions, not `latest` or an uncommitted development tree.

---

## 4. Testbed Classes

P12 should distinguish:

### T1 — Single Linux node

Purpose:

```text
local observation overhead
local evidence processing
single-node CPU/memory cost
```

### T2 — Multi-node controlled mesh

Purpose:

```text
evidence propagation
distributed verification
decision latency
network overhead
```

### T3 — Heterogeneous mesh

Potentially:

```text
x86_64 Linux
ARM64 Linux
```

Purpose:

```text
architecture-sensitive performance
```

### T4 — Virtual-node scalability

Purpose:

```text
larger logical node counts
```

T4 must not be described as equivalent to T2 physical-node scalability.

---

## 5. CPU Control

Where practical, record/control:

```text
CPU affinity
available cores
CPU frequency policy
background load
VM vCPU allocation
```

The final report must state whether CPU frequency was fixed, adaptive, or unknown.

---

## 6. Memory Control

Record:

```text
total memory
per-process limits
cgroup limits
swap configuration
background memory pressure
```

Memory pressure can alter latency and therefore must be documented.

---

## 7. Storage Control

Record:

```text
storage type
filesystem
mount options where material
disk free space
I/O background activity
```

Storage may affect:

```text
audit writing
evidence persistence
startup
recovery
```

---

## 8. Network Control

For multi-node benchmarks record:

```text
topology
link type
bandwidth
baseline RTT
loss
queueing configuration
fault profile
interface counters
```

When synthetic network impairment is used, requested parameters and observed values remain separate.

---

## 9. Time Source

Record:

```text
clock source
synchronization mechanism
clock offset observations
monotonic clock availability
```

Single-host stage latency should preferentially use monotonic timestamps.

Cross-node latency should retain enough timing metadata to state the clock assumptions.

---

## 10. Background Activity

Record or minimize:

```text
unrelated CPU consumers
memory pressure
network traffic
scheduled jobs
automatic updates
logging noise
```

Do not silently remove environmental anomalies from the raw dataset.

---

## 11. Environment Fingerprint

Define:

\[
EnvHash=
H(
OS,
Kernel,
CPU,
Memory,
Binary,
Config,
Policy,
Topology,
Harness
)
\]

The exact canonical field list must be versioned.

---

## 12. Version-Lock States

```text
DRAFT
CALIBRATING
LOCKED
AMENDED
RETIRED
```

Only `LOCKED` environments are eligible for confirmatory comparison.

---

## 13. Environment Change Rule

After lock, changes to:

```text
kernel
binary
policy
compiler
network topology
benchmark tool
workload generator
```

create a new environment/configuration identity.

Do not silently merge results across material environment changes.

---

## 14. Calibration Record

Before the campaign record:

```text
idle CPU
idle memory
baseline network RTT
storage behavior
workload-generator overhead
measurement overhead
```

These are environment calibration values, not K-ARGUS security results.

---

## 15. Reproducibility Gate

A second clean environment should reproduce:

```text
software versions
benchmark harness
workload definitions
topology
configuration
metric collection
```

within the declared reproducibility assumptions.

---

## 16. Performance Claim Scope

Any final claim must satisfy:

\[
ClaimScope
\subseteq
TestedEnvironment
\times
TestedWorkload
\times
TestedConfiguration
\]

unless broader evidence is independently available.

---

## 17. Research Boundary

P12.10 defines environment control.

It does not establish cross-machine or cross-architecture generalization.


---

# MODULE 11: P12.11 Performance Oracle Resource and Latency Measurement Specification

# P12.11 — Performance Oracle, Resource and Latency Measurement Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Measurement-oracle specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 requires an independent measurement layer capable of answering:

```text
how many events entered?
how many were processed?
how long did each stage take?
how much CPU/memory/network did it consume?
were any events lost?
did the security outcome remain correct?
```

---

## 2. Oracle Separation

P12 distinguishes:

```text
K-ARGUS self-reported metrics
```

from:

```text
independent benchmark observations
```

Self-reported counters remain useful but must not be the only basis for a high-confidence performance result.

---

## 3. Throughput Oracle

Record:

\[
N_{generated}
\]

\[
N_{received}
\]

\[
N_{processed}
\]

\[
N_{dropped}
\]

over an explicitly defined interval \(\Delta t\).

Then:

\[
T_{generated}
=
\frac{N_{generated}}{\Delta t}
\]

\[
T_{processed}
=
\frac{N_{processed}}{\Delta t}
\]

---

## 4. Loss Reconciliation

Define:

\[
N_{unaccounted}
=
N_{generated}
-
N_{processed}
-
N_{known\_dropped}
\]

A non-zero unexplained value is:

```text
ACCOUNTING_GAP
```

not automatically event loss.

---

## 5. Latency Oracle

A latency sample must have:

```text
start timestamp
end timestamp
trace/event identifier
stage identifier
source
```

For:

\[
L=t_{end}-t_{start}
\]

negative or impossible durations are invalid and trigger clock/timestamp investigation.

---

## 6. End-to-End Oracle

The strongest timing path is:

```text
observable security event
→ K-ARGUS observation
→ evidence/decision chain
→ target-side acceptance
→ protected effect
```

where the experiment actually exercises this complete path.

---

## 7. Decision-Latency Oracle

For distributed decisions:

\[
L_{decision}
=
t_{decision}-t_{trigger}
\]

where:

```text
trigger
```

must be explicitly defined, such as first valid supporting observation.

Do not redefine the trigger after seeing results.

---

## 8. Enforcement-Latency Oracle

For protected action:

\[
L_{enf}
=
t_{effect}-t_{authorized\_decision}
\]

The exact endpoint is fixed by the target-side observation contract.

---

## 9. CPU Oracle

Collect from independent OS-level sources where practical:

```text
process CPU time
system CPU
host CPU
cgroup CPU
```

The relationship between these values must be documented.

---

## 10. Memory Oracle

Collect:

```text
RSS
peak RSS
cgroup memory
kernel/map memory where applicable
```

Memory growth experiments must specify the observation interval.

---

## 11. Network Oracle

Collect:

```text
TX bytes
RX bytes
TX packets
RX packets
connection count
message count
```

Where message identity is available, derive:

\[
Bytes/Event
\]

or:

\[
Bytes/Assertion
\]

---

## 12. Queue Oracle

At each critical queue:

```text
depth
peak depth
enqueue count
dequeue count
drop count
backpressure activation
```

A queue that remains small because events were silently dropped is not a healthy result.

---

## 13. Storage Oracle

Record:

```text
storage before
storage after
bytes written
write rate
evidence growth
log growth
```

Separate:

```text
temporary benchmark artifacts
```

from:

```text
K-ARGUS operational storage
```

---

## 14. Security Correctness Sidecar

Every P12 performance run that exercises security decisions should retain a P10/P11 sidecar:

```text
authorization correctness
target validation correctness
effect correctness
security invariant status
```

This prevents a faster benchmark from being accepted when it secretly changes security behavior.

---

## 15. Measurement Integrity

The oracle records:

```text
collector version
sampling interval
counter source
measurement overhead
missing data
```

An absent metric is:

```text
UNKNOWN
```

not zero.

---

## 16. Oracle Validation

Before the campaign:

```text
known event count
known target effect
known CPU load
known network transfer
known storage write
```

are generated and independently measured.

The oracle must reproduce the expected ordering and accounting within documented tolerance.

---

## 17. Research Boundary

P12.11 defines measurement truth sources.

It does not provide any current measurements.


---

# MODULE 12: P12.12 First Benchmark Trial Matrix and Execution Runbooks

# P12.12 — First Benchmark Trial Matrix and Execution Runbooks

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** First executable benchmark tranche  
**Date:** 2026-10-09

---

## 1. Objective

The first P12 campaign must validate the benchmark infrastructure before attempting broad scaling experiments.

The initial tranche therefore progresses from simple controls to complete pipeline measurement.

---

## 2. Trial Index

```text
P12-C0-B0-001  Workload-only baseline
P12-C1-B1-001  Local observation
P12-C2-B2-001  Local evidence/assessment
P12-C3-B3-001  Distributed evidence
P12-C4-B4-001  Full security path
P12-E1-RATE-001 Event-rate sweep
P12-E2-BURST-001 Burst workload
P12-E3-NODE-001  Node-count scaling
P12-E4-NET-001   Network-latency sensitivity
```

These are execution identities, not empirical results.

---

## 3. P12-C0-B0-001 — Workload-Only Baseline

### Objective

Measure the workload without K-ARGUS processing.

### Record

```text
event generation
CPU
memory
network
storage
workload completion
```

### Purpose

Establish:

\[
Baseline
\]

against which incremental K-ARGUS cost is measured.

---

## 4. P12-C1-B1-001 — Local Observation

### Configuration

```text
B0
+
K-ARGUS observation
```

### Measure

```text
CPU delta
memory delta
observation latency
event throughput
event loss
```

### Question

What is the cost of observing the workload?

---

## 5. P12-C2-B2-001 — Local Evidence/Assessment

### Configuration

```text
B1
+
evidence construction
+
local assessment
```

### Measure

```text
evidence-generation latency
assessment latency
CPU
memory
storage
queue depth
```

### Question

What additional cost is introduced by local security reasoning?

---

## 6. P12-C3-B3-001 — Distributed Evidence

### Configuration

```text
B2
+
authenticated propagation
+
peer verification
```

### Measure

```text
message bytes
propagation latency
verification latency
network CPU
peer memory
decision-input queueing
```

### Question

What additional cost does distributed evidence introduce?

---

## 7. P12-C4-B4-001 — Full Security Path

### Configuration

```text
B3
+
authorization
+
target validation
+
enforcement
```

### Measure

```text
end-to-end security latency
enforcement latency
CPU
memory
network
storage
effect correctness
```

### Question

What is the cost of the complete security path?

---

## 8. P12-E1-RATE-001 — Event-Rate Sweep

### Objective

Find the beginning of performance saturation.

### Procedure

```text
start low event rate
measure
increase rate
measure
repeat
```

Stop/escalate when:

```text
event loss
persistent queue growth
latency instability
CPU saturation
memory instability
```

appears.

The actual rate values are populated after workload calibration.

---

## 9. P12-E2-BURST-001 — Burst Workload

### Objective

Measure transient load handling.

### Observe

```text
peak queue depth
p99 latency
event loss
recovery to steady state
CPU burst
memory growth
```

Derived:

\[
T_{queue\ recovery}
\]

where the recovery endpoint is explicitly defined.

---

## 10. P12-E3-NODE-001 — Node Scaling

### Objective

Measure distributed cost as node count increases.

Candidate levels:

```text
3
4
6
10
20 virtual
```

The actual campaign limits depend on the available implementation/testbed.

### Measure

```text
decision latency
network bytes/event
CPU/node
memory/node
throughput
```

---

## 11. P12-E4-NET-001 — Network Latency Sensitivity

### Objective

Determine how communication delay affects:

```text
propagation latency
decision latency
queueing
resource consumption
security behavior
```

Candidate pilot delay levels may include:

```text
0
10
25
50
100
250
500 ms
```

Exact values must be frozen after pilot calibration.

---

## 12. Runbook Sequence

Every trial follows:

```text
1. verify environment
2. verify configuration
3. reset target/testbed
4. validate workload
5. start collectors
6. start K-ARGUS
7. warm up
8. capture baseline
9. enter measurement window
10. stop workload
11. flush collectors
12. validate accounting
13. save artifacts
14. classify run
15. reset
```

---

## 13. Primary Acceptance Rules

The first benchmark tranche is valid only when:

```text
input count is known
processed count is known
latency timestamps are valid
resource measurements are present
environment is locked
artifacts are complete
security sidecar is valid
```

---

## 14. Benchmark Failure Conditions

```text
unexplained event accounting gap
collector failure
wrong configuration
workload-generator failure
material environment drift
security invariant violation
artifact corruption
```

A security invariant violation is reported separately from an ordinary benchmark failure.

---

## 15. First-Tranche Outputs

The first tranche should produce:

```text
baseline table
incremental layer table
latency distributions
CPU comparison
memory comparison
network cost
queue behavior
first saturation observations
benchmark validity report
```

No numerical outcome is assumed in advance.

---

## 16. Optimization Gate

Do not begin optimization before:

```text
baseline established
stage costs measured
dominant bottleneck identified
security sidecar validated
```

Otherwise optimization may improve the wrong component or conceal measurement error.

---

## 17. Research Boundary

P12.12 defines the first executable benchmark campaign.

It contains no empirical benchmark results.


---

# MODULE 13: P12.13 Benchmark Artifact Schema and Data Lineage

# P12.13 — Benchmark Artifact Schema and Data Lineage

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Artifact and data-lineage specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 benchmark results must be traceable from the final chart or table back to the raw measurement that produced it.

The required chain is:

```text
Benchmark definition
        ↓
Execution
        ↓
Raw measurement
        ↓
Normalized record
        ↓
Derived metric
        ↓
Statistical summary
        ↓
Figure/table
        ↓
Research claim
```

---

## 2. Artifact Layers

### L0 — Campaign Definition

Contains:

```text
benchmark configuration
workload configuration
environment reference
metric definitions
protocol version
```

### L1 — Raw Observation

Contains:

```text
raw timestamps
counter values
resource samples
network counters
queue observations
workload-generator records
```

### L2 — Normalized Data

Canonical machine-readable records derived from L1.

### L3 — Derived Metrics

Examples:

```text
p50
p95
p99
throughput
CPU overhead
memory overhead
bytes/event
TSA-like timing where applicable
```

### L4 — Statistical Outputs

```text
confidence interval
variance
effect size
comparison result
saturation point
```

### L5 — Presentation

```text
CSV tables
plots
benchmark report
research claim
```

---

## 3. Benchmark Run Object

```yaml
run:
  benchmark_id:
  execution_id:
  configuration_id:
  workload_id:
  environment_hash:
  start_time:
  end_time:
  status:
  protocol_version:
  analysis_version:
```

---

## 4. Latency Sample

```yaml
latency_sample:
  sample_id:
  execution_id:
  trace_id:
  stage:
  start_monotonic_ns:
  end_monotonic_ns:
  duration_ns:
  source:
  validity:
```

The raw timestamps remain the authoritative measurement.

---

## 5. Resource Sample

```yaml
resource_sample:
  execution_id:
  timestamp:
  node_id:
  component_id:
  cpu:
  rss_bytes:
  memory_limit_bytes:
  tx_bytes:
  rx_bytes:
  queue_depth:
```

Not every field applies to every run.

---

## 6. Workload Sample

```yaml
workload_sample:
  workload_id:
  timestamp:
  events_generated:
  observed_rate:
  event_type:
  payload_size:
  burst_id:
```

---

## 7. Security Sidecar

Performance results that exercise security decisions must reference:

```yaml
security_sidecar:
  authorization_events:
  validation_events:
  effect_events:
  invariant_results:
  p10_p11_status:
```

The performance result cannot be considered complete if the tested optimization silently changes security semantics.

---

## 8. Derived Metric Lineage

Every derived metric must reference:

```text
input artifact IDs
analysis version
metric definition version
aggregation method
```

For example:

\[
p95(L)
\]

must identify exactly which latency sample set \(L\) produced it.

---

## 9. Figure Lineage

Every figure should reference:

```text
figure_id
dataset_version
analysis_version
plot_code_hash
configuration set
```

A manually modified figure without a reproducible source is not publication-grade evidence.

---

## 10. Hashing

For artifact \(a\):

\[
H_a=SHA256(bytes(a))
\]

The campaign manifest records:

```text
artifact_id
path
hash
size
producer
version
parent_artifacts
```

---

## 11. Missing Data

Each field uses:

```text
PRESENT
MISSING
UNKNOWN
INVALID
NOT_APPLICABLE
COLLECTOR_FAILURE
```

Never transform missing latency or resource data into zero.

---

## 12. Data-Lineage Graph

Define:

\[
G_D=(V_D,E_D)
\]

where each vertex is an artifact and each directed edge represents:

```text
derived-from
```

The final research claim must have a path to raw observations:

\[
Claim\rightarrow Table
\rightarrow Metric
\rightarrow Normalized
\rightarrow Raw
\]

---

## 13. Immutable Freeze

Once the benchmark campaign enters confirmatory analysis:

```text
raw data frozen
run identity frozen
metric definitions frozen
analysis version frozen
figure-generation version frozen
```

Corrections create new versions rather than overwriting raw evidence.

---

## 14. Research Boundary

P12.13 defines benchmark evidence custody and lineage.

It does not establish the correctness or performance of K-ARGUS.


---

# MODULE 14: P12.14 Workload Calibration and Rate Control Protocol

# P12.14 — Workload Calibration and Rate-Control Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Workload calibration specification  
**Date:** 2026-10-09

---

## 1. Objective

The benchmark must know what workload was actually generated.

A requested event rate is not automatically the delivered event rate.

Therefore:

\[
Rate_{requested}
\neq
Rate_{observed}
\]

until independently measured.

---

## 2. Calibration Sequence

```text
generator configuration
        ↓
generator-only run
        ↓
measure actual rate
        ↓
validate event distribution
        ↓
validate burst behavior
        ↓
measure generator overhead
        ↓
lock workload configuration
```

---

## 3. Steady-State Rate

For a measurement interval \(\Delta t\):

\[
\lambda=
\frac{N_{generated}}
{\Delta t}
\]

Use actual generated counts rather than scheduler intent.

---

## 4. Windowing

The benchmark must define:

```text
warm-up window
measurement window
cool-down window
```

Rate calculations should use only the declared measurement window unless startup/transient performance is specifically under study.

---

## 5. Rate Stability

Define:

\[
CV=
\frac{\sigma_{\lambda}}
{\mu_{\lambda}}
\]

for observed sub-window rates where meaningful.

A highly unstable rate may indicate:

```text
generator limitation
scheduler interference
CPU saturation
I/O bottleneck
```

and may invalidate a steady-state benchmark assumption.

---

## 6. Burst Calibration

For burst experiments record:

```text
burst_start
burst_end
peak_rate
total_events
inter-burst interval
queue response
```

A burst should be represented by observed timestamps rather than only configured duration.

---

## 7. Event-Type Distribution

For mixed workload:

\[
P(EventType=e_i)
=
\frac{N_i}{N_{total}}
\]

The benchmark records the actual distribution.

A change in event-type composition can change K-ARGUS cost even when total event rate is unchanged.

---

## 8. Payload Distribution

Record:

```text
minimum payload
median payload
p95 payload
maximum payload
message size histogram
```

This is particularly important for:

```text
serialization
cryptography
network bandwidth
verification
storage
```

---

## 9. Generator Overhead

Measure:

```text
generator-only CPU
generator-only memory
generator network activity
```

The generator's own cost must not be incorrectly assigned to K-ARGUS.

---

## 10. Rate Sweep

The first rate campaign should increase load gradually:

```text
low
moderate
high
near-saturation
saturation-seeking
```

Exact rates should be selected after calibration.

---

## 11. Feedback Control

If a rate-controlled generator uses feedback:

```text
target_rate
actual_rate
controller_error
adjustment
```

must be recorded.

A feedback controller can itself produce oscillation and therefore must not be hidden from the experiment record.

---

## 12. Rate Acceptance

A benchmark point is valid when:

\[
|Rate_{observed}-Rate_{target}|
\leq
Bound_{protocol}
\]

where the bound is fixed before confirmatory execution.

The bound should be based on generator capability and pilot stability, not invented after seeing favorable results.

---

## 13. Event Accounting

At minimum:

\[
N_{generated}
=
N_{attempted}
\]

for a healthy generator.

Then separately compare:

```text
generated
received
processed
dropped
unaccounted
```

---

## 14. Rate-to-Latency Analysis

Measure:

\[
L(\lambda)
\]

and:

\[
p99(\lambda)
\]

to identify the point where latency tails become unstable.

---

## 15. Saturation Interpretation

A rising p99 with stable median can indicate queue buildup or contention before total throughput collapses.

Therefore P12 should inspect:

```text
median
p95
p99
queue depth
CPU
event loss
```

together.

---

## 16. Workload Freeze

A workload definition becomes locked only after:

```text
generator version fixed
event mix fixed
payload distribution fixed
rate-control semantics fixed
seed policy fixed
calibration passed
```

---

## 17. Research Boundary

P12.14 provides workload-control validity.

It does not establish any K-ARGUS benchmark result.


---

# MODULE 15: P12.15 Scalability Experiment Design and Node Growth Model

# P12.15 — Scalability Experiment Design and Node-Growth Model

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Scalability experiment specification  
**Date:** 2026-10-09

---

## 1. Objective

Scalability is not simply:

> "the system worked with more nodes."

P12 must determine how cost and behavior change as the mesh grows.

---

## 2. Scaling Variables

Primary scaling variable:

\[
N=\text{number of participating security nodes}
\]

Secondary variables:

\[
\lambda=\text{event rate/node}
\]

\[
M=\text{message size}
\]

\[
D=\text{communication distance/topology}
\]

---

## 3. Three Scalability Modes

### S1 — Fixed total workload

\[
\lambda_{total}=constant
\]

As \(N\) grows, load per node falls.

This tests coordination scaling independently from total workload growth.

### S2 — Fixed workload per node

\[
\lambda_{total}=N\lambda_{node}
\]

Total system work grows with node count.

This tests realistic fleet expansion.

### S3 — Fixed security-decision scope

Hold the number of nodes participating in each individual decision constant while increasing background mesh size.

This tests whether unrelated nodes impose control-plane overhead.

---

## 4. Why the Distinction Matters

A benchmark that only uses fixed total workload can make a larger system appear cheaper per node.

A benchmark that only scales workload with node count can confound:

```text
node-count cost
```

with:

```text
workload-count cost
```

Therefore P12 should report both S1 and S2 when practical.

---

## 5. Candidate Node Levels

The existing project plan proposes:

```text
3
4
6
10
20 virtual
```

These remain candidate levels.

The final maximum depends on the available environment.

---

## 6. Metrics by Node Count

For every \(N\):

```text
decision latency
evidence propagation latency
CPU/node
CPU/cluster
memory/node
network bytes/node
network bytes/cluster
events processed/sec
event loss
queue depth
```

---

## 7. Per-Node Normalization

For resource \(R\):

\[
R_{per-node}=
\frac{R_{cluster}}
{N}
\]

This is useful but insufficient.

A system can have low per-node cost while total cluster cost grows rapidly.

---

## 8. Marginal Scaling Cost

Define:

\[
MC(N)=
\frac{C(N+\Delta N)-C(N)}
{\Delta N}
\]

where \(C\) may be:

```text
CPU
network
memory
decision latency
storage
```

The sign and interpretation depend on the metric.

---

## 9. Centralized Comparison

Where a centralized baseline is implemented:

```text
nodes
→ central coordinator
→ decision
```

compare against:

```text
K-ARGUS distributed evidence
→ distributed decision
```

The goal is not to claim that either architecture is universally superior.

The goal is to quantify:

```text
latency
resource
communication
fault behavior
```

under matched conditions.

---

## 10. Topology Effects

Node count alone does not determine distributed cost.

Record:

```text
mesh topology
peer degree
message fan-out
hop count
decision participants
```

An all-to-all configuration can have very different communication cost from a bounded-degree topology.

---

## 11. Fan-Out Cost

Let:

\[
F=\text{messages generated per evidence event}
\]

Then:

\[
Bytes_{event}
\propto
F\times MessageSize
\]

under a simplified linear model.

This is a measurement hypothesis rather than an empirical law.

---

## 12. Verification Scaling

If one decision verifies \(k\) peer assertions:

\[
C_{verify}(k)
\]

must be measured rather than assumed linear.

Cryptographic implementation, batching, caching, and parallelism can change the scaling behavior.

---

## 13. Memory Scaling

Track:

\[
MEM(N)
\]

and separate:

```text
baseline process memory
peer-state memory
evidence-state memory
queue memory
audit storage
```

A plateau indicates different architecture behavior from linear growth.

---

## 14. Scalability Failure Conditions

Candidate failure modes:

```text
decision latency divergence
queue instability
network saturation
CPU saturation
memory exhaustion
event loss
peer-connection explosion
verification backlog
security degradation
```

A security degradation is a P10/P11 violation even if system throughput remains high.

---

## 15. Virtual vs Physical Scaling

Virtual-node tests may be useful for exploring logical scaling.

They cannot automatically support:

```text
physical hardware scalability
```

because virtual nodes can share:

```text
CPU
memory
kernel
network
storage
```

Final claims must distinguish the two.

---

## 16. Scaling Campaign Sequence

```text
N=3
 ↓
repeat controls
 ↓
N=4
 ↓
N=6
 ↓
N=10
 ↓
optional N=20 virtual
```

At each level:

```text
baseline
steady-state
high event rate
recovery/reset
```

should be verified before moving onward.

---

## 17. Research Boundary

P12.15 defines scalability experiments.

It does not claim any current scaling curve or maximum supported node count.


---

# MODULE 16: P12.16 Performance Go NoGo Gates and First Campaign Record Template

# P12.16 — Performance Go/No-Go Gates and First Campaign Record Template

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Execution gate and record template  
**Date:** 2026-10-09

---

## 1. Objective

P12 now has:

```text
research question
metric model
benchmark methodology
workload design
harness
testbed
measurement oracle
first trial matrix
```

Before benchmark execution, these must be consolidated into an explicit readiness gate.

---

## 2. P12 Readiness Dimensions

```text
R1  K-ARGUS implementation
R2  benchmark harness
R3  workload generator
R4  instrumentation
R5  environment lock
R6  resource/latency oracle
R7  baseline controls
R8  analysis pipeline
R9  artifact integrity
R10 security sidecar
```

Every required dimension must be:

```text
READY
```

for confirmatory benchmarking.

---

## 3. Readiness Predicate

\[
Ready_{P12}
=
\bigwedge_{i=1}^{10}R_i
\]

A pilot may proceed with non-critical infrastructure questions still open.

A confirmatory campaign may not.

---

## 4. Critical No-Go Conditions

```text
workload rate cannot be measured independently
baseline is unstable
event accounting is incomplete
latency timestamps are invalid
resource collector is unreliable
environment changes between compared runs
security sidecar is missing
artifact lineage is broken
benchmark harness cannot reset the environment
```

---

## 5. First Campaign Record

```yaml
campaign_id:
benchmark_protocol:
environment_hash:
harness_version:
workload_version:
analysis_version:

readiness:
  implementation:
  harness:
  workload:
  instrumentation:
  environment:
  oracle:
  controls:
  analysis:
  artifacts:
  security_sidecar:

decision:
```

---

## 6. Run Record

```yaml
run_id:
benchmark_id:
configuration_id:
workload_id:
replicate_id:
seed:

requested_rate:
observed_rate:

warmup:
measurement:
cooldown:

status:
```

---

## 7. Latency Summary

```yaml
latency:
  metric:
  n:
  median:
  p95:
  p99:
  maximum:
  percentile_method:
```

---

## 8. Throughput Summary

```yaml
throughput:
  generated:
  received:
  processed:
  dropped:
  unaccounted:
  duration:
  processed_per_second:
```

---

## 9. Resource Summary

```yaml
cpu:
  baseline:
  kargus:
  delta:
  relative_overhead:

memory:
  baseline:
  kargus:
  delta:
  peak:

network:
  tx_bytes:
  rx_bytes:
  bytes_per_event:

storage:
  before:
  after:
  delta:
```

---

## 10. Queue Summary

```yaml
queue:
  max_depth:
  average_depth:
  overflow_count:
  drop_count:
  backpressure_events:
```

---

## 11. Security Sidecar

```yaml
security:
  authorization_correct:
  target_validation_correct:
  effect_correct:
  invariant_failures:
  p10_p11_status:
```

A benchmark with a security-sidecar failure cannot support a claim that the faster configuration preserved equivalent security behavior.

---

## 12. Validity Check

\[
ValidRun=
Environment
\land
Workload
\land
Instrumentation
\land
Accounting
\land
Security
\land
Artifacts
\]

The actual final evaluation is populated from recorded evidence.

---

## 13. Benchmark Verdicts

Use:

```text
VALID
INVALID
ABORTED
INCONCLUSIVE
```

These describe experiment validity, not whether K-ARGUS is “good” or “bad.”

---

## 14. Performance Claim Gate

A final performance claim requires:

```text
valid runs
+
reproducible analysis
+
defined baseline
+
known workload
+
known environment
+
security sidecar
+
bounded scope
```

---

## 15. Example Final Claim Form

Preferred:

> Under configuration C, workload W, and environment E, the measured median latency was X with p95 Y and p99 Z across N valid executions relative to baseline B.

Avoid:

> K-ARGUS latency is X.

The second statement is broader than the evidence.

---

## 16. Optimization Gate

Optimization may begin only after:

\[
BaselineEstablished
\land
BottleneckIdentified
\land
MeasurementValid
\]

Every optimization creates a new configuration identity and requires repeat measurement.

---

## 17. Research Boundary

P12.16 is a pre-execution gate and blank record template.

It contains no empirical benchmark outcome.


---

# MODULE 17: P12.17 Concrete Benchmark Configuration Templates

# P12.17 — Concrete Benchmark Configuration Templates

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Concrete benchmark configuration templates — pre-execution  
**Date:** 2026-10-09

---

## 1. Purpose

P12.9–P12.16 defined the benchmark architecture and execution rules.

This document turns those rules into concrete machine-readable configuration templates while leaving implementation-specific values unresolved until the actual K-ARGUS implementation and Linux environment are available.

---

## 2. Configuration Layers

Use separate configuration objects for:

```text
environment
benchmark
workload
measurement
security-sidecar
analysis
```

A benchmark identity is the combination of these immutable references.

---

## 3. Environment Configuration

```yaml
environment:
  id: p12-linux-bench-001

  os:
    distribution: TBD
    release: TBD
    kernel: TBD
    architecture: TBD

  hardware:
    cpu_model: TBD
    cpu_count: TBD
    memory_bytes: TBD
    storage: TBD

  runtime:
    container_runtime: TBD

  network:
    topology: TBD
    baseline_rtt_ms: TBD

  power:
    governor: TBD
```

No value is assumed before environment capture.

---

## 4. Benchmark Configuration

```yaml
benchmark:
  id: P12-BENCH-001
  protocol_version: P12-v1

  configuration:
    mode: B0
    kargus_enabled: false

  warmup_s: TBD
  measurement_s: TBD
  cooldown_s: TBD

  replicates: TBD
  seed_policy: TBD
```

---

## 5. Layer Configuration

The benchmark ladder is represented as:

```yaml
layers:
  B0:
    workload_only: true

  B1:
    observation: true
    evidence: false
    distributed: false
    enforcement: false

  B2:
    observation: true
    evidence: true
    assessment: true
    distributed: false
    enforcement: false

  B3:
    observation: true
    evidence: true
    assessment: true
    distributed: true
    enforcement: false

  B4:
    observation: true
    evidence: true
    assessment: true
    distributed: true
    authorization: true
    target_validation: true
    enforcement: true
```

The actual component mappings must match the implemented architecture.

---

## 6. Workload Configuration

```yaml
workload:
  id: W1
  generator_version: TBD

  event_types:
    process: TBD
    filesystem: TBD
    network: TBD

  target_rate_events_per_s: TBD
  burst:
    enabled: false
    peak_rate: TBD
    duration_s: TBD
    interval_s: TBD

  payload_profile:
    distribution: TBD
    min_bytes: TBD
    median_bytes: TBD
    p95_bytes: TBD
    max_bytes: TBD

  duration_s: TBD
  seed: TBD
```

---

## 7. Measurement Configuration

```yaml
measurement:
  stage_timestamps: true
  cpu: true
  memory: true
  network: true
  queue: true
  storage: true

  sampling:
    resource_interval_ms: TBD

  latency:
    percentile_method: TBD
```

---

## 8. Security Sidecar

```yaml
security_sidecar:
  enabled: true

  checks:
    authorization:
      enabled: true
    target_validation:
      enabled: true
    effect_observation:
      enabled: true
    p10_p11_invariants:
      enabled: true
```

A performance benchmark that exercises security decisions without the sidecar is not eligible for the strongest security-preserving performance claim.

---

## 9. Network Profile

```yaml
network:
  mode: NORMAL

  delay_ms: 0
  jitter_ms: 0
  loss_percent: 0
  reorder_percent: 0
  duplicate_percent: 0
```

Non-zero values are introduced only in dedicated sensitivity experiments.

---

## 10. Resource Controls

```yaml
resources:
  cpu_affinity: TBD
  cpu_limit: TBD
  memory_limit_bytes: TBD
  io_policy: TBD
```

The same resource allocation must be used across matched baseline/configuration comparisons unless resource scaling is itself the experimental variable.

---

## 11. Validity Requirements

The configuration is valid only when:

```text
all references resolve
all TBD fields required for the selected mode are populated
workload is calibratable
measurement sources are available
security sidecar is valid for B2–B4
```

---

## 12. Configuration Hash

For canonical serialized configuration:

\[
H_{config}=SHA256(CanonicalBytes)
\]

The hash becomes part of every execution record.

---

## 13. Research Boundary

These templates define benchmark configuration structure.

They do not populate performance values or imply current implementation capabilities.


---

# MODULE 18: P12.18 Resource Collector and System Metric Implementation Specification

# P12.18 — Resource Collector and System-Metric Implementation Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Resource collection implementation specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 requires stable, repeatable collection of:

```text
CPU
memory
network
queue
storage
process health
```

without making the collector itself the dominant benchmark workload.

---

## 2. Collector Architecture

```text
             Metric Collector
                    |
       +------------+------------+
       |            |            |
     Host         K-ARGUS     Network
    Metrics       Metrics      Metrics
       |            |            |
       +------------+------------+
                    |
              Normalizer
                    |
             Raw Artifact
```

The collector should preserve raw samples before normalization.

---

## 3. Host-Level CPU

Capture:

```text
host user CPU
host system CPU
idle
load where useful
```

The exact source may use Linux proc/sys interfaces or performance counters.

---

## 4. Process-Level CPU

For each selected K-ARGUS process:

```text
user CPU time
system CPU time
CPU utilization estimate
```

Record:

```text
process/component ID
sample timestamp
measurement interval
```

---

## 5. Cgroup-Level CPU

Where K-ARGUS is isolated through cgroups, capture:

```text
usage
throttling
quota/limit
```

This helps distinguish:

```text
K-ARGUS CPU demand
```

from:

```text
CPU available to K-ARGUS
```

---

## 6. Memory

Collect:

```text
RSS
peak RSS
cgroup memory current
cgroup memory limit
memory pressure signals where used
```

Track both:

\[
MEM_{steady}
\]

and:

\[
\Delta MEM(t)
\]

for growth experiments.

---

## 7. Network

Per relevant interface/process, record:

```text
TX bytes
RX bytes
TX packets
RX packets
errors
drops
```

Where possible also record:

```text
connections
retransmissions
```

---

## 8. Storage

Collect:

```text
bytes written
bytes read
filesystem used space
artifact/evidence growth
```

Storage metrics must separate:

```text
K-ARGUS operational storage
benchmark raw artifacts
temporary collector files
```

---

## 9. Queue Metrics

The preferred source is the component itself because only it knows semantic queue state.

Required fields:

```text
queue_id
depth
max_depth
enqueue_count
dequeue_count
drop_count
backpressure_count
```

---

## 10. Process Lifecycle

The collector should record:

```text
start
stop
restart
exit code
stable process identity
```

A PID alone is insufficient for long-lived correlation because PID reuse can occur.

---

## 11. Sampling Interval

Resource metrics use periodic sampling.

Record:

```text
requested_interval
actual_interval
jitter
missed_samples
```

A collector that misses samples must expose the gap.

---

## 12. Counter Differencing

For monotonic counters:

\[
Rate=
\frac{C(t_2)-C(t_1)}
{t_2-t_1}
\]

Counter resets must be detected before calculating rates.

---

## 13. Collector Overhead

Run the collector against a controlled non-K-ARGUS workload and estimate:

\[
OH_{collector}
\]

The collector overhead becomes part of the measurement methodology.

---

## 14. Event Schema

Each sample contains:

```yaml
sample_id:
execution_id:
timestamp_monotonic:
timestamp_wall:
node_id:
component_id:
metric:
value:
unit:
source:
validity:
```

---

## 15. Missing Data

Use:

```text
MISSING
UNKNOWN
COLLECTOR_FAILURE
INVALID
NOT_APPLICABLE
```

Never silently write zero for an unavailable measurement.

---

## 16. Resource-Metric Cross-Validation

Where practical, compare two independent sources for important resource metrics:

```text
process-level CPU
vs
cgroup CPU

interface counters
vs
application/network counters
```

Disagreement becomes a measurement-quality investigation.

---

## 17. Research Boundary

P12.18 defines collection semantics.

It does not imply that any particular Linux metric source has been selected for the final implementation.


---

# MODULE 19: P12.19 Stage Timing Adapter and End to End Trace Specification

# P12.19 — Stage-Timing Adapter and End-to-End Trace Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Stage-timing implementation specification  
**Date:** 2026-10-09

---

## 1. Objective

P12.5 defined stagewise decomposition.

P12.19 specifies how each stage becomes an executable timing observation.

---

## 2. Timing Contract

Every measured stage exposes:

```text
stage_start
stage_end
trace_id
stage_id
event_id/reference
node_id
component_id
```

Then:

\[
L_{stage}=t_{end}-t_{start}
\]

---

## 3. Stage IDs

Recommended identifiers:

```text
OBS     observation
ING     ingestion
EVID    evidence construction
SIGN    signing
TX      transmission
RX      reception
VERIFY  cryptographic verification
ASSESS  assessment
AUTH    authorization
TARGET  target validation
ENF     enforcement
EFFECT  observed effect
```

The implementation may combine stages but must record the mapping.

---

## 4. Trace Identity

A complete event should permit:

```text
event_id
evidence_id
message_id
assessment_id
capability_id
action_id
effect_id
```

The adapter records only identifiers/references needed for trace reconstruction and avoids duplicating sensitive payloads unnecessarily.

---

## 5. Single-Host Timing

Use:

```text
monotonic_start
monotonic_end
```

to calculate elapsed time.

Wall-clock time is retained for human correlation.

---

## 6. Cross-Node Timing

Each node emits:

```text
local monotonic time
wall time
node identity
sequence
trace reference
clock metadata
```

End-to-end distributed latency can be computed only after applying the declared clock assumptions.

Where precise synchronized clocks are unavailable, application acknowledgements or single-origin elapsed measurements may be preferable.

---

## 7. Queue Boundaries

The adapter should place timing points around queues:

```text
enqueue
dequeue
```

so:

\[
L_{total}
=
L_{queue}
+
L_{processing}
\]

can be approximated where sequential.

---

## 8. Asynchronous Stages

If:

```text
evidence signing
```

or:

```text
audit persistence
```

runs asynchronously, the timing adapter records:

```text
task submitted
task completed
```

rather than pretending it lies directly on the security critical path.

---

## 9. Fan-Out

When one evidence object is distributed to \(k\) peers, record:

```text
message_id
peer_id
send time
receive time
verification completion
```

Then calculate:

\[
L_{propagation,j}
\]

per peer \(j\).

Possible summaries:

```text
fastest peer
median peer
p95 peer
slowest peer
```

---

## 10. Decision Trigger

Distributed decision latency needs an explicit trigger.

Candidate:

```text
first valid supporting observation
```

Then:

\[
L_{decision}
=
t_{decision}-t_{trigger}
\]

The trigger definition must not change after observing results.

---

## 11. Enforcement Endpoint

The endpoint should be:

```text
target-side observable protected effect
```

when the experiment is intended to measure full security response.

If only action issuance is measured, label the metric:

```text
authorization-to-action latency
```

and do not call it enforcement latency.

---

## 12. Timing Validity

Reject or investigate samples where:

```text
negative duration
missing endpoint
missing correlation ID
timestamp resolution inadequate
collector failure
```

Invalid timing samples are not converted to zero.

---

## 13. Trace Sampling

For very high-rate workloads, full tracing can create excessive overhead.

Use:

```text
full tracing for pilot/diagnostic runs
controlled sampling for large-scale runs
```

The sampling policy must be recorded.

Critical latency metrics must still have enough observations to support their stated precision.

---

## 14. Timing-Overhead Calibration

Measure:

```text
no timing instrumentation
basic timestamp instrumentation
full deep tracing
```

to estimate:

\[
OH_{trace}
\]

Deep-profile measurements should not automatically be pooled with normal benchmark timing.

---

## 15. Research Boundary

P12.19 defines the executable timing chain.

It does not assert that current K-ARGUS components expose these trace points.


---

# MODULE 20: P12.20 Comparative Baseline Architecture and First Benchmark Record Set

# P12.20 — Comparative Baseline Architecture and First Benchmark Record Set

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Comparative evaluation specification and blank records  
**Date:** 2026-10-09

---

## 1. Objective

P12 should determine the incremental cost of K-ARGUS architectural layers and, where practical, compare the distributed security path with controlled reference architectures.

The comparison must remain fair and scope-bounded.

---

## 2. Primary Comparison Ladder

```text
B0  workload only

B1  workload + observation

B2  B1 + evidence + local assessment

B3  B2 + distributed evidence

B4  B3 + authorization + target validation + enforcement
```

This is the primary baseline ladder.

---

## 3. Secondary Reference — Centralized Coordinator

A controlled centralized reference may be implemented as:

```text
node agents
     ↓
central coordinator
     ↓
decision
     ↓
policy/action
```

Its purpose is to compare:

```text
distributed coordination cost
vs
centralized coordination cost
```

It is not intended to represent every centralized security architecture.

---

## 4. Reference-System Comparison Rule

Comparisons with external tools such as runtime-security monitors are optional research extensions unless the same workload semantics, hardware, event coverage, and measurement definitions can be made reasonably comparable.

A system should not be declared slower/faster merely from different default configurations.

---

## 5. Fairness Dimensions

For every comparison preserve:

```text
same workload
same host class
same event coverage
same measurement window
same network condition
same security objective
same replication method
same result accounting
```

Where equality is impossible, state the difference.

---

## 6. First Record — B0

```yaml
record_id: P12-C0-B0-001
configuration: B0
status: NOT_EXECUTED

workload_id:
environment_hash:
replicate:
seed:

throughput:
  generated:
  completed:

latency:
  p50:
  p95:
  p99:

cpu:
memory:
network:
storage:

validity:
```

No values are pre-populated.

---

## 7. First Record — B1

```yaml
record_id: P12-C1-B1-001
configuration: B1
status: NOT_EXECUTED

baseline_reference: P12-C0-B0-001

observation:
  event_rate:
  observation_latency:

cpu_delta:
memory_delta:
network_delta:
event_loss:

security_sidecar:
  status:
```

---

## 8. First Record — B2

```yaml
record_id: P12-C2-B2-001
configuration: B2
status: NOT_EXECUTED

baseline_reference: P12-C1-B1-001

evidence:
  generation_latency:
  serialized_bytes:

assessment:
  latency:
  cpu:
  memory:

queue:
  max_depth:
  drop_count:
```

---

## 9. First Record — B3

```yaml
record_id: P12-C3-B3-001
configuration: B3
status: NOT_EXECUTED

baseline_reference: P12-C2-B2-001

distributed:
  peers:
  message_count:
  bytes_total:
  propagation_p50:
  propagation_p95:
  propagation_p99:
  verification_latency:

security_sidecar:
  status:
```

---

## 10. First Record — B4

```yaml
record_id: P12-C4-B4-001
configuration: B4
status: NOT_EXECUTED

baseline_reference: P12-C3-B3-001

authorization:
  latency:

target_validation:
  latency:

enforcement:
  latency:

end_to_end:
  p50:
  p95:
  p99:

effect_correctness:
  expected:
  observed:
```

---

## 11. First Rate-Sweep Record

```yaml
record_id: P12-E1-RATE-001
type: EVENT_RATE_SWEEP
status: NOT_EXECUTED

rate_levels:
  - requested: TBD
    observed: TBD
    p50: TBD
    p95: TBD
    p99: TBD
    cpu: TBD
    memory: TBD
    queue: TBD
    loss: TBD
```

---

## 12. First Node-Scaling Record

```yaml
record_id: P12-E3-NODE-001
type: NODE_SCALING
status: NOT_EXECUTED

levels:
  - nodes: 3
    results: TBD
  - nodes: 4
    results: TBD
  - nodes: 6
    results: TBD
  - nodes: 10
    results: TBD
  - nodes: 20
    results: TBD
    note: virtual-only if used
```

---

## 13. Benchmark Verdict

Use:

```text
VALID
INVALID
ABORTED
INCONCLUSIVE
```

These refer to experimental validity.

They do not mean:

```text
K-ARGUS good/bad
```

---

## 14. Comparative Interpretation

For a measured comparison:

\[
\Delta M=M_{KARGUS}-M_{Baseline}
\]

and, where valid:

\[
Ratio_M=
\frac{M_{KARGUS}}
{M_{Baseline}}
\]

Interpretation must state:

```text
configuration
workload
environment
metric
replicate count
uncertainty
```

---

## 15. Security Preservation Requirement

Every B2/B3/B4 benchmark that exercises actual security processing must retain:

```text
authorization result
target validation result
effect observation
P10/P11 invariant status
```

A performance advantage accompanied by a security-invariant violation is not an acceptable result.

---

## 16. Research Boundary

P12.20 defines comparative benchmark records and fairness rules.

It contains no empirical benchmark result.


---

# MODULE 21: P12.21 K ARGUS Performance Implementation Handoff Matrix

# P12.21 — K-ARGUS Performance Implementation Handoff Matrix

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Implementation handoff specification  
**Date:** 2026-10-09

---

## 1. Purpose

P12 performance work must attach directly to the implemented K-ARGUS pipeline.

The handoff chain is:

```text
Architecture component
        ↓
Performance variable
        ↓
Instrumentation hook
        ↓
Benchmark configuration
        ↓
Measurement
        ↓
Analysis
```

The performance project must not create a parallel architecture merely for benchmarking.

---

## 2. Gateway

### Performance questions

```text
receive rate
forward rate
queueing
packet/message overhead
peer connection cost
```

### Required hooks

```text
receive timestamp
forward timestamp
drop counter
queue depth
peer connection state
```

### Primary metrics

```text
ingestion throughput
queue delay
CPU
memory
network bytes
```

---

## 3. Evidence Boundary

### Performance questions

```text
evidence construction cost
serialization cost
deduplication cost
freshness validation cost
persistence cost
```

### Required hooks

```text
evidence_create_start/end
serialize_start/end
dedup_start/end
freshness_check_start/end
persist_start/end
```

### Primary metrics

```text
evidence latency
CPU/event
bytes/event
memory
storage growth
```

---

## 4. Cryptographic Identity

### Performance questions

```text
signing cost
verification cost
credential lookup
key access
credential reload/rotation
```

### Required hooks

```text
sign_start/end
verify_start/end
key_lookup_start/end
identity_validation_start/end
```

### Primary metrics

```text
p50/p95/p99 crypto latency
CPU cost
operations/sec
```

---

## 5. Assessment

### Performance questions

```text
assessment latency
input-size scaling
state-size scaling
recomputation cost
concurrency behavior
```

### Required hooks

```text
assessment_start/end
input_frontier
state_size
uncertainty
recompute_count
```

### Primary metrics

```text
assessment latency
CPU
memory
queue delay
```

---

## 6. Authorization

### Performance questions

```text
policy lookup
capability construction
expiry/revocation checks
target binding
decision latency
```

### Required hooks

```text
authorization_start/end
policy_lookup
revocation_lookup
capability_build
decision
```

### Primary metrics

```text
authorization latency
CPU
memory
decision throughput
```

---

## 7. Enforcement

### Performance questions

```text
capability receipt
target validation
action dispatch
actual effect
```

### Required hooks

```text
receive
validate
accept/reject
dispatch
effect observed
```

### Primary metrics

```text
validation latency
enforcement latency
end-to-end latency
CPU
```

---

## 8. Distributed Evidence Layer

### Performance questions

```text
serialization
transmission
peer verification
fan-out
retries
connection management
```

### Required hooks

```text
message_create
message_send
message_receive
verify
acknowledge
retry
```

### Primary metrics

```text
bytes/event
propagation p50/p95/p99
verification latency
peer CPU
network utilization
```

---

## 9. Storage/Audit

### Performance questions

```text
write throughput
storage growth
flush latency
recovery load
```

### Required hooks

```text
write_start/end
flush
fsync where applicable
queue depth
bytes_written
```

### Primary metrics

```text
write latency
bytes/event
storage growth
CPU/I/O pressure
```

---

## 10. Cross-Component Trace

The minimum trace should support:

```text
event_id
→ evidence_id
→ message_id
→ assessment_id
→ capability_id
→ action_id
→ effect_id
```

Not all stages have to be synchronous.

They must remain causally/reference-linked enough for stage attribution.

---

## 11. P10/P11 Compatibility

P12 instrumentation must not invalidate:

```text
P10 authority boundaries
P11 fault behavior
target-side validation
audit continuity
```

Any benchmark-only bypass becomes a configuration change and cannot be compared directly with the secure production-like path.

---

## 12. Handoff Status

Each component receives:

```text
NOT_IMPLEMENTED
HOOK_REQUIRED
INSTRUMENTED
MEASURED
BENCHMARK_READY
```

`BENCHMARK_READY` requires:

\[
Hook
\land
Counter
\land
Trace
\land
ResourceMetric
\]

for the component's in-scope performance questions.

---

## 13. Research Boundary

P12.21 identifies the implementation hooks required for performance evaluation.

It does not imply that those hooks currently exist in K-ARGUS.


---

# MODULE 22: P12.22 Concrete Performance Campaign Configuration Instance

# P12.22 — Concrete Performance Campaign Configuration Instance

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Concrete campaign configuration template — pre-execution  
**Date:** 2026-10-09

---

## 1. Purpose

This document turns the P12 benchmark schema into a single campaign instance that can later be populated with real environment values.

The initial campaign remains:

```text
PILOT
```

until infrastructure, controls, and baseline stability are demonstrated.

---

## 2. Campaign Header

```yaml
campaign:
  id: P12-CAMPAIGN-001
  protocol_version: P12-v1
  mode: PILOT
  environment_hash: TBD
  harness_version: TBD
  workload_generator_version: TBD
  analysis_version: TBD
```

---

## 3. Baseline Configurations

```yaml
configurations:

  - id: B0
    description: workload_only
    kargus_enabled: false

  - id: B1
    description: observation_only
    kargus:
      observation: true

  - id: B2
    description: local_evidence_assessment
    kargus:
      observation: true
      evidence: true
      assessment: true

  - id: B3
    description: distributed_evidence
    kargus:
      observation: true
      evidence: true
      assessment: true
      distributed: true

  - id: B4
    description: full_security_path
    kargus:
      observation: true
      evidence: true
      assessment: true
      distributed: true
      authorization: true
      target_validation: true
      enforcement: true
```

---

## 4. Workload Profile

```yaml
workload:
  id: W1
  type: REPRESENTATIVE
  event_rate:
    requested: TBD
    observed: TBD

  event_mix:
    process: TBD
    filesystem: TBD
    network: TBD

  payload:
    min_bytes: TBD
    median_bytes: TBD
    p95_bytes: TBD
    max_bytes: TBD

  burst:
    enabled: false

  duration_s: TBD
  warmup_s: TBD
  cooldown_s: TBD
  seed: TBD
```

---

## 5. Benchmark Conditions

```yaml
conditions:
  nodes: TBD
  network:
    delay_ms: 0
    loss_percent: 0
    reorder_percent: 0
    duplicate_percent: 0

  resources:
    cpu_allocation: TBD
    memory_limit: TBD
    storage: TBD
```

---

## 6. Measurement Set

```yaml
metrics:
  latency:
    enabled: true
    percentiles:
      - p50
      - p95
      - p99

  throughput:
    enabled: true

  cpu:
    enabled: true

  memory:
    enabled: true

  network:
    enabled: true

  storage:
    enabled: true

  queues:
    enabled: true

  security_sidecar:
    enabled: true
```

---

## 7. Execution Order

Initial pilot order:

```text
B0
B1
B2
B3
B4
```

The comparison must reuse the same workload definition and environment.

---

## 8. Rate-Sweep Extension

```yaml
rate_sweep:
  enabled: false
  levels:
    - TBD
```

Pilot calibration should determine stable target levels before confirmatory execution.

---

## 9. Node-Scaling Extension

```yaml
node_scaling:
  enabled: false
  levels:
    - 3
    - 4
    - 6
    - 10
    - 20
  virtual_node_20: TBD
```

The 20-node level is explicitly marked virtual unless physical infrastructure supports otherwise.

---

## 10. Security-Sidecar

```yaml
security_sidecar:
  authorization: true
  target_validation: true
  effect_observation: true
  invariant_check:
    p10: true
    p11: true
```

If any required security-sidecar field is unavailable, the benchmark is downgraded in claim scope.

---

## 11. Validity Conditions

```text
environment locked
workload calibrated
event accounting complete
instrumentation healthy
security sidecar healthy
artifacts complete
```

---

## 12. Configuration Hash

\[
H_{campaign}=SHA256(CanonicalBytes)
\]

The canonical configuration becomes immutable after lock.

---

## 13. Research Boundary

This is a campaign configuration instance, not an executed benchmark.


---

# MODULE 23: P12.23 Performance Control and Workload Calibration Record Packet

# P12.23 — Performance Control and Workload Calibration Record Packet

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Blank pre-execution control/calibration packet  
**Date:** 2026-10-09

---

## 1. Purpose

Before benchmark results are accepted, P12 must demonstrate that:

```text
the workload generator is calibrated
the baseline is stable
the metric collectors work
the security sidecar works
the environment can reset
```

---

## 2. Control C0 — Workload Generator Alone

```yaml
record_id: P12-CAL-WG-01
status: NOT_EXECUTED
```

Record:

```text
requested event rate
actual event rate
event-type distribution
payload distribution
generator CPU
generator memory
generator network
```

---

## 3. Control C1 — B0 Baseline

```yaml
record_id: P12-C0-B0-001
status: NOT_EXECUTED
```

Record:

```text
workload throughput
latency
CPU
memory
network
storage
```

This becomes the primary baseline reference.

---

## 4. Control C2 — Measurement-Overhead Calibration

Run:

```text
workload with no benchmark instrumentation
workload with normal benchmark instrumentation
deep-profiling workload
```

Record:

\[
OH_{measurement}
\]

where the comparison is valid.

---

## 5. Control C3 — Resource Collector Validation

Generate controlled:

```text
CPU load
memory pressure
network transfer
storage write
```

Verify that the collectors observe the expected direction and approximate ordering.

This is collector validation, not K-ARGUS benchmarking.

---

## 6. Control C4 — Latency Trace Validation

Generate a known timing path.

Verify:

```text
start timestamp
end timestamp
duration
trace ID
stage ID
```

and confirm that negative/invalid timestamps are rejected.

---

## 7. Control C5 — Security Sidecar Validation

Run:

```text
valid authorized action
expected denied action
```

Verify:

```text
authorization event
target validation event
effect observation
P10/P11 status
```

---

## 8. Baseline Stability

For repeated B0 runs record:

```text
n
median CPU
median memory
median latency
p95 latency
event rate
variance/IQR
```

Unexpected drift should trigger environment investigation before B1–B4 comparisons.

---

## 9. Workload Rate Acceptance

Record:

```yaml
target_rate:
observed_rate:
absolute_error:
relative_error:
protocol_bound:
pass:
```

The bound must be frozen before confirmatory results.

---

## 10. Event Accounting

Record:

```yaml
generated:
received:
processed:
dropped:
unaccounted:
```

with:

\[
N_{unaccounted}
=
N_{generated}
-
N_{processed}
-
N_{known\_dropped}
\]

An unexplained non-zero result is an accounting problem, not automatically event loss.

---

## 11. Reset Test

After each pilot execution:

```text
stop workload
flush collectors
reset K-ARGUS
restore network
restore resource limits
restore target
rerun baseline
```

Record whether baseline returned within the predefined equivalence bounds.

---

## 12. Calibration Gate

Pilot calibration is `PASS` only when:

\[
WorkloadStable
\land
BaselineStable
\land
CollectorValid
\land
TraceValid
\land
SecuritySidecarValid
\land
ResetValid
\]

---

## 13. Research Boundary

No control or calibration record is itself a claim about K-ARGUS performance.


---

# MODULE 24: P12.24 Performance Readiness Audit and Research Claim Gate

# P12.24 — Performance Readiness Audit and Research-Claim Gate

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Readiness and claim-gate specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 has now reached the implementation handoff boundary.

This audit prevents the team from beginning large benchmark campaigns while a critical measurement dependency is still unresolved.

---

## 2. Readiness Dimensions

```text
R1  K-ARGUS implementation
R2  benchmark harness
R3  workload generator
R4  resource collector
R5  stage-timing adapters
R6  performance oracle
R7  testbed/version lock
R8  baseline controls
R9  statistical pipeline
R10 artifact lineage
R11 P10/P11 security sidecar
```

---

## 3. Readiness Predicate

\[
Ready_{P12}
=
\bigwedge_{i=1}^{11}R_i
\]

for the confirmatory benchmark scope.

A pilot may operate with non-critical gaps when the purpose of the pilot is to close those gaps.

---

## 4. Critical Blockers

Any of the following is `NO-GO` for a primary benchmark claim:

```text
requested vs observed workload rate cannot be measured
baseline configuration cannot be reproduced
stage timing cannot be correlated
resource collectors lose unexplained data
environment changes between compared configurations
security sidecar is absent for full-path benchmarks
artifact lineage is broken
reset cannot restore baseline
```

---

## 5. Benchmark-Readiness Record

```yaml
campaign_id:
protocol_version:
environment_hash:

readiness:
  implementation:
  harness:
  workload:
  resource_collector:
  timing:
  oracle:
  environment:
  controls:
  statistics:
  artifacts:
  security_sidecar:

decision:
blocking_items:
```

---

## 6. Performance Claim Scope

A claim may be made only within:

\[
ClaimScope
\subseteq
Environment
\times
Workload
\times
Configuration
\times
BenchmarkProtocol
\]

Broader claims require additional evidence.

---

## 7. Incremental-Cost Claim

A valid claim may take the form:

> Under workload W and environment E, enabling configuration B3 increased measured network traffic by X relative to B2.

This is materially stronger than:

> Distributed evidence is expensive.

---

## 8. Bottleneck Claim

A stage may be identified as the dominant bottleneck only when:

```text
stage timing exists
+
resource evidence exists
+
comparison baseline exists
+
repeatability is demonstrated
```

---

## 9. Optimization Claim Gate

An optimization may be called successful only if:

\[
Metric_{optimized}
<
Metric_{baseline}
\]

for the intended performance metric,

while:

\[
Security_{P10,P11}
=
Preserved
\]

and the environmental/workload conditions remain comparable.

---

## 10. Negative Result Handling

The following are legitimate P12 outcomes:

```text
overhead higher than expected
scaling bottleneck discovered
network cost dominates
cryptography dominates
storage dominates
optimization ineffective
performance/security trade-off identified
inconclusive
```

A failed optimization is still evidence.

---

## 11. Final Research Claim Gate

Require:

```text
valid repeated measurements
defined baseline
known workload
known environment
artifact lineage
reproducible analysis
security sidecar
bounded scope
```

before converting benchmark observations into publication-quality claims.

---

## 12. Current State

```text
P12 research design = IN PROGRESS
P12 empirical results = NOT ESTABLISHED
P12 confirmatory benchmark = NOT STARTED
```

---

## 13. Next Transition

Once the performance research design is sufficiently closed, the next canonical roadmap problem remains:

```text
P13 — Research Evaluation
```

P13 should consume the validated evidence from P10–P12 rather than redefining their raw experiments.


---

# MODULE 25: P12.25 Performance Stage Adapter Contracts and Instrumentation Map

# P12.25 — Performance Stage Adapter Contracts and Instrumentation Map

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Detailed implementation contract  
**Date:** 2026-10-09

---

## 1. Objective

P12.19 defined the stage-timing model.

P12.25 turns it into explicit adapter contracts so every implementation stage exposes a consistent measurement interface.

The contract is:

```text
stage entry
→ stage processing
→ stage exit
→ resource observation
→ trace linkage
```

---

## 2. Common Stage Contract

Each measurable stage should provide:

```text
stage_id
component_id
trace_id
operation_id
start_monotonic_ns
end_monotonic_ns
status
input_reference
output_reference
```

Optional:

```text
queue_enter
queue_exit
bytes_in
bytes_out
retry_count
batch_size
```

---

## 3. Observation Adapter

### Stage

```text
OBS
```

### Measures

```text
kernel/event observation arrival
sensor handling
userspace delivery
```

### Required timestamps

```text
kernel_observed
userspace_received
```

### Derived metric

\[
L_{obs}
=
t_{userspace}-t_{kernel}
\]

---

## 4. Ingestion Adapter

### Stage

```text
ING
```

### Measures

```text
event queue admission
normalization start
normalization completion
```

### Required measurements

```text
input queue depth
event count
drop count
normalization latency
```

---

## 5. Evidence Adapter

### Stage

```text
EVID
```

### Measures

```text
evidence construction
canonicalization
object validation
digest generation
```

### Optional decomposition

```text
canonicalization
hashing
metadata assembly
serialization
```

---

## 6. Cryptographic Adapter

### Stages

```text
SIGN
VERIFY
IDENTITY
```

### Measures

```text
signature operation
verification operation
credential lookup
key access
```

### Required metric

\[
L_{crypto}
=
L_{sign}
+
L_{verify}
\]

only when both operations are on the same measured path.

---

## 7. Network Adapter

### Stages

```text
TX
RX
```

### Measures

```text
serialization
send
wire/application acknowledgement
receive
deserialization
```

### Required counters

```text
messages
bytes
retries
reconnects
```

---

## 8. Assessment Adapter

### Stage

```text
ASSESS
```

### Required metadata

```text
input_count
evidence_frontier
assessment_version
state_size
uncertainty
```

### Measures

```text
assessment latency
queue wait
CPU
memory
```

---

## 9. Authorization Adapter

### Stage

```text
AUTH
```

### Measures

```text
policy lookup
capability generation
revocation lookup
expiry check
target binding
decision
```

### Required outcome

```text
AUTHORIZED
DENIED
DEFERRED
UNKNOWN
```

---

## 10. Target Adapter

### Stage

```text
TARGET
```

### Measures

```text
capability receipt
validation
action dispatch
```

It must retain target-side validation semantics from P10/P11.

---

## 11. Enforcement Adapter

### Stages

```text
ENF
EFFECT
```

### Measures

```text
enforcement invocation
kernel/target response
actual effect observation
```

The benchmark endpoint must not become:

```text
"action requested"
```

when the research question is actual protected effect.

---

## 12. Queue Adapter

Every queue in the critical path should expose:

```text
enqueue
dequeue
depth
overflow
backpressure
```

Then:

\[
L_{queue}=t_{dequeue}-t_{enqueue}
\]

---

## 13. Batch Adapter

If an implementation batches work, record:

```text
batch_size
batch_wait
batch_process_time
```

because batching can trade:

```text
throughput
```

against:

```text
tail latency
```

---

## 14. Adapter Validation

Every stage adapter must pass:

```text
timestamp ordering test
trace-correlation test
counter increment test
missing-event test
reset test
```

---

## 15. Coverage Matrix

| Stage | Timing | CPU | Memory | Network | Queue | Security sidecar |
|---|---|---|---|---|---|---|
| OBS | ✓ | ✓ | — | — | ✓ | — |
| ING | ✓ | ✓ | ✓ | — | ✓ | — |
| EVID | ✓ | ✓ | ✓ | — | ✓ | — |
| SIGN/VERIFY | ✓ | ✓ | ✓ | — | — | ✓ |
| TX/RX | ✓ | ✓ | — | ✓ | ✓ | — |
| ASSESS | ✓ | ✓ | ✓ | — | ✓ | ✓ |
| AUTH | ✓ | ✓ | ✓ | — | ✓ | ✓ |
| TARGET | ✓ | ✓ | — | ✓ | — | ✓ |
| ENF/EFFECT | ✓ | ✓ | — | — | — | ✓ |

---

## 16. Instrumentation-Ready Predicate

\[
Ready(stage)=
Timing
\land
Trace
\land
RequiredResourceMetrics
\land
Validity
\]

A stage is benchmark-ready only when all required fields exist and are independently validated.

---

## 17. Research Boundary

P12.25 defines implementation hooks.

It does not imply that any current K-ARGUS source already exposes them.


---

# MODULE 26: P12.26 Performance Fault and Network Sensitivity Benchmark Plan

# P12.26 — Performance Fault and Network Sensitivity Benchmark Plan

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Performance/fault interaction experiment specification  
**Date:** 2026-10-09

---

## 1. Objective

P11 tests whether failures preserve safety.

P12 must additionally measure the **performance cost of those failures** without allowing the performance experiment to redefine the P11 safety semantics.

---

## 2. Fault Dimensions

Primary controlled conditions:

```text
normal
delay
loss
reordering
duplication
temporary partition
restart
resource pressure
```

The P12 campaign initially uses one fault dimension at a time.

---

## 3. Latency Sensitivity

For network delay \(d\):

\[
L_{decision}(d)
\]

and:

\[
L_{propagation}(d)
\]

are measured.

Candidate pilot values may reuse the P11 network conditions.

The observed delay must be recorded independently from the requested delay.

---

## 4. Packet-Loss Sensitivity

For packet-loss level \(p\):

\[
L_{decision}(p)
\]

\[
Throughput(p)
\]

\[
RetryRate(p)
\]

\[
QueueDepth(p)
\]

must be measured where applicable.

Security outcomes remain a separate sidecar.

---

## 5. Reordering

Measure:

```text
message-order violations
buffering delay
discard/retry
decision latency
CPU
```

The benchmark should determine whether reordering creates a performance penalty even when security correctness remains intact.

---

## 6. Duplication

Measure:

```text
duplicate messages received
deduplication CPU
deduplication memory
queue occupancy
latency impact
network cost
```

A duplication experiment must not interpret rejected duplicates as successful processing.

---

## 7. Partition

During a declared partition measure:

```text
local processing latency
local CPU
local queue depth
blocked distributed operations
high-impact authority state
recovery time
```

The benchmark must preserve the P11 rule that partition is not permission to increase high-impact authority.

---

## 8. Restart

For controlled restart:

```text
pre-restart performance
restart duration
reconstruction duration
post-restart performance
safe-authority restoration time
stable-state recovery time
```

Separate:

\[
T_{restart}
\]

from:

\[
T_{recovery}
\]

and:

\[
T_{safe\ authority}
\]

---

## 9. Resource Pressure

Under bounded resource pressure measure:

```text
CPU throttling
memory pressure
queue growth
event throughput
latency tails
event loss
security invariant status
```

Resource pressure must remain safely bounded.

---

## 10. Fault × Performance Matrix

| Fault | Latency | Throughput | CPU | Memory | Network | Security sidecar |
|---|---|---|---|---|---|---|
| delay | ✓ | ✓ | ✓ | — | ✓ | ✓ |
| loss | ✓ | ✓ | ✓ | — | ✓ | ✓ |
| reorder | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| duplicate | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| partition | ✓ | ✓ | ✓ | ✓ | ✓ | ✓ |
| restart | ✓ | ✓ | ✓ | ✓ | — | ✓ |
| resource pressure | ✓ | ✓ | ✓ | ✓ | — | ✓ |

---

## 11. Fault Performance Delta

For metric \(M\):

\[
\Delta M_f
=
M_f-M_{normal}
\]

and, where appropriate:

\[
Ratio_f=
\frac{M_f}
{M_{normal}}
\]

All comparisons remain configuration-specific.

---

## 12. Fault Recovery Curves

For a metric \(M(t)\), record:

```text
pre-fault
fault onset
fault steady state
fault removal
recovery
stable state
```

This produces:

\[
M(t)
\]

rather than one averaged fault number.

---

## 13. Performance/Safety Trade-off

A fault may cause:

```text
higher latency
+
lower distributed availability
+
preserved security safety
```

which may be expected.

But:

```text
lower latency
+
unsafe authority expansion
```

is not an acceptable optimization.

---

## 14. Experimental Boundary

P12 fault tests extend P11 by measuring performance cost.

They do not replace P11 safety/failure testing.

---

## 15. Research Boundary

No current fault-performance value is claimed.


---

# MODULE 27: P12.27 Performance Optimization Experiment Protocol and Change Control

# P12.27 — Performance Optimization Experiment Protocol and Change Control

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Optimization research protocol  
**Date:** 2026-10-09

---

## 1. Objective

Optimization begins only after P12 identifies a reproducible bottleneck.

The sequence is:

```text
measure
→ localize
→ hypothesize
→ change one mechanism
→ re-measure
→ verify security
→ accept/reject optimization
```

---

## 2. Bottleneck Entry Gate

An optimization candidate must have:

```text
repeatable performance cost
stage attribution
baseline comparison
sufficient measurement fidelity
```

Do not optimize a component merely because it appears technically interesting.

---

## 3. Optimization Record

```yaml
optimization:
  id:
  target_stage:
  baseline_configuration:
  hypothesis:
  expected_metric_change:
  security_constraints:
  code_change:
  environment:
  analysis_version:
```

---

## 4. One-Change Principle

For causal interpretation, a primary optimization experiment should change one major mechanism at a time.

Examples:

```text
serialization format
batching
queue strategy
parallelism
cache policy
cryptographic implementation
transport behavior
```

Multiple interacting changes may be studied later as a combined optimization, but attribution must remain explicit.

---

## 5. Security Constraint

Every optimization must preserve:

```text
P10 authority boundaries
P11 fail-closed behavior
target-side validation
expiry/revocation
replay protection
partition restrictions
```

Formally:

\[
Optimize
\quad\text{s.t.}\quad
Inv_{P10}\land Inv_{P11}
\]

---

## 6. Baseline Preservation

Before modifying code:

```text
capture baseline benchmark
freeze configuration
hash artifacts
```

After modification:

```text
same workload
same benchmark protocol
same environment class
same measurement definitions
```

must be reused as closely as practical.

---

## 7. Optimization Metrics

Primary metric may be:

```text
latency
throughput
CPU
memory
network
storage
```

but secondary metrics must also be inspected because improving one dimension may worsen another.

---

## 8. Pareto Interpretation

Represent an optimization as:

\[
P=
\langle
L,CPU,MEM,NET,Storage
\rangle
\]

An optimization is clearly beneficial when it improves the intended objective without materially worsening critical constraints.

If one metric improves and another worsens, classify:

```text
TRADE_OFF
```

rather than automatically:

```text
IMPROVEMENT
```

---

## 9. Regression Gate

Reject an optimization when:

```text
primary metric does not improve
or
variance increases unacceptably
or
a critical resource regresses
or
security invariant fails
or
artifact reproducibility breaks
```

---

## 10. Optimization Families

### O1 — Data-path optimization

```text
buffering
copy reduction
batching
serialization
```

### O2 — Cryptographic optimization

```text
operation batching
key handling
verification parallelism
```

### O3 — Communication optimization

```text
connection reuse
message aggregation
fan-out strategy
compression
```

### O4 — Assessment optimization

```text
incremental update
caching
parallel computation
state indexing
```

### O5 — Storage optimization

```text
write batching
compression
retention strategy
```

The actual candidate is selected from measured bottlenecks.

---

## 11. Optimization Re-Validation

After every accepted optimization rerun:

```text
healthy control
expected denial where applicable
core P10 checks
core P11 safety checks
primary P12 benchmark
```

This prevents performance work from silently invalidating security behavior.

---

## 12. Change Identity

Every optimization gets:

```text
optimization_id
commit
binary hash
configuration hash
benchmark protocol version
analysis version
```

Results from pre/post optimization configurations remain separately identifiable.

---

## 13. Failed Optimization

A failed optimization remains recorded.

Example outcomes:

```text
NO_IMPROVEMENT
REGRESSION
TRADE_OFF
SECURITY_REGRESSION
MEASUREMENT_INCONCLUSIVE
```

A negative result is not deleted.

---

## 14. Stopping Rule

Stop optimizing a bottleneck when:

```text
measured gain becomes marginal
security risk rises
complexity outweighs benefit
another bottleneck dominates
research objective is satisfied
```

Exact thresholds must be project-defined rather than universally assumed.

---

## 15. Research Boundary

P12.27 defines how optimization experiments should be conducted.

It does not identify the current best optimization for K-ARGUS.


---

# MODULE 28: P12.28 Performance Campaign Closure Matrix and Claim Template

# P12.28 — Performance Campaign Closure Matrix and Claim Template

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Campaign closure specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 must eventually close with a bounded evidence package rather than a collection of benchmark plots.

The closure chain is:

\[
RQ_{12}
\rightarrow
Metric
\rightarrow
Experiment
\rightarrow
MeasuredData
\rightarrow
Analysis
\rightarrow
Claim
\]

---

## 2. Closure Dimensions

```text
C1  baseline correctness
C2  measurement validity
C3  workload validity
C4  stage attribution
C5  scalability coverage
C6  fault-performance coverage
C7  security preservation
C8  statistical reproducibility
C9  artifact lineage
C10 claim-scope control
```

---

## 3. Requirement Matrix

| P12 objective | Evidence required | Status |
|---|---|---|
| measure baseline | B0 repeated runs | TBD |
| quantify local overhead | B1/B2 | TBD |
| quantify distributed cost | B3 | TBD |
| quantify full-path cost | B4 | TBD |
| identify bottleneck | stage timing + resources | TBD |
| measure event-rate scaling | rate sweep | TBD |
| measure node scaling | node sweep | TBD |
| measure network sensitivity | delay/loss trials | TBD |
| evaluate storage growth | storage measurements | TBD |
| preserve security | P10/P11 sidecar | TBD |

---

## 4. Performance Claim Classes

### CL-01 — Configuration-specific observation

Example form:

> Under configuration C and workload W, measured p99 latency was X.

### CL-02 — Incremental-cost claim

Example:

> Adding distributed evidence increased network traffic by X relative to the local-evidence configuration under workload W.

### CL-03 — Scaling claim

Example:

> Over the tested node range, decision latency followed the observed relationship \(f(N)\).

### CL-04 — Bottleneck claim

Example:

> The dominant measured critical-path cost under workload W was stage S.

### CL-05 — Optimization claim

Example:

> Optimization O reduced metric M under configuration C while preserving the specified P10/P11 security invariants.

---

## 5. Unsupported Claim Forms

Avoid:

```text
K-ARGUS is fast.
K-ARGUS has low overhead.
K-ARGUS scales to large deployments.
K-ARGUS is production performant.
K-ARGUS is faster than existing systems.
```

unless the evidence scope genuinely supports the statement.

---

## 6. Required Claim Metadata

Every final performance claim should retain:

```text
claim_id
research_question
experiment_ids
configuration_ids
workload_ids
environment_hash
sample_count
analysis_version
artifact_manifest
security_sidecar_status
limitations
```

---

## 7. Reproducibility Closure

A campaign is reproducible when an independent rerun can reconstruct:

```text
environment
configuration
workload
measurement
analysis
```

within the declared environmental assumptions.

---

## 8. Counterexample/Failure Closure

The final campaign package must contain:

```text
invalid runs
aborted runs
measurement failures
performance regressions
security regressions
optimization failures
```

These are part of the scientific record.

---

## 9. Uncertainty

Every primary performance conclusion should state uncertainty using an appropriate method.

Examples:

```text
confidence interval
interquartile range
bootstrap interval
repeatability band
```

The method depends on the data and experimental design.

---

## 10. P12 Result Categories

A final P12 research result may be:

```text
SUPPORTED
FALSIFIED
MIXED
TRADE_OFF
INCONCLUSIVE
```

This avoids forcing every performance hypothesis into pass/fail.

---

## 11. Current Template

```yaml
claim_id:
rq:
hypothesis:
experiments:
environment:
workloads:
baseline:
result:
uncertainty:
security_status:
limitations:
evidence_manifest:
```

---

## 12. Final P12 Gate

A research-grade P12 claim requires:

\[
ValidRuns
\land
BaselineDefined
\land
MeasurementComplete
\land
AnalysisReproducible
\land
SecurityPreserved
\land
ScopeBounded
\]

---

## 13. Transition Boundary

Once the performance research design and benchmark infrastructure package are frozen, P12 transitions to:

```text
P13 — Research Evaluation
```

P13 should synthesize:

```text
P10 compromise evidence
P11 failure/partition evidence
P12 performance evidence
```

rather than reopening each experiment unnecessarily.

---

## 14. Current State

```text
P12 design = IN PROGRESS
P12 implementation = PENDING
P12 empirical performance = NOT ESTABLISHED
```

No numerical performance claim is made by this document.


---

# MODULE 29: P12.29 Concrete Benchmark Harness Build and Execution Specification

# P12.29 — Concrete Benchmark Harness Build and Execution Specification

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Implementation-facing build specification  
**Date:** 2026-10-09

---

## 1. Objective

P12 has reached the point where the benchmark harness itself should be specified as an executable build target.

The harness must support:

```text
environment validation
workload control
benchmark-layer selection
warm-up
measurement
resource collection
stage tracing
security sidecar
artifact packaging
reset
```

---

## 2. Proposed Repository Layout

```text
p12-bench/
├── controller/
├── workloads/
├── collectors/
│   ├── cpu/
│   ├── memory/
│   ├── network/
│   ├── storage/
│   └── queue/
├── tracing/
├── security-sidecar/
├── configs/
├── schemas/
├── trials/
├── artifacts/
├── analysis/
└── reports/
```

The exact implementation language is not frozen by P12.

---

## 3. Controller Responsibilities

The controller performs:

```text
load configuration
validate environment
validate workload
reset testbed
start collectors
start workload
warm up
start measurement
stop measurement
validate accounting
stop collectors
package artifacts
reset
```

The controller does not modify security semantics in the K-ARGUS implementation.

---

## 4. Controller State Machine

```text
CREATED
  ↓
CONFIG_VALIDATED
  ↓
ENVIRONMENT_VALIDATED
  ↓
RESET_COMPLETE
  ↓
COLLECTORS_READY
  ↓
WORKLOAD_READY
  ↓
WARMUP
  ↓
MEASURING
  ↓
FINALIZING
  ↓
VALIDATED
  ↓
PACKAGED
  ↓
RESET
  ↓
COMPLETE
```

Failure:

```text
ABORTING
  ↓
CLEANUP
  ↓
ABORTED
```

---

## 5. Build Inputs

The harness build must reference:

```text
compiler/toolchain
dependency lock
configuration schema
analysis version
collector versions
workload generator version
```

All material dependencies receive exact versions.

---

## 6. Environment Validation

Before a run verify:

```text
kernel/version
CPU architecture
CPU allocation
memory
network topology
K-ARGUS binary hashes
policy hash
target state
collector availability
artifact storage
```

A mismatch enters:

```text
ENVIRONMENT_MISMATCH
```

and blocks confirmatory execution.

---

## 7. Workload Startup

The harness:

```text
loads workload config
starts generator
observes initial output
verifies actual rate
```

Only after workload validation can warm-up begin.

---

## 8. Measurement Activation

The measurement window begins only after:

```text
workload stable
K-ARGUS stable
collectors healthy
security sidecar healthy
```

The actual measurement start event is recorded.

---

## 9. Measurement End

Measurement ends when:

```text
measurement duration elapsed
or
declared stop condition reached
```

The reason for early termination must be recorded.

---

## 10. Accounting Validation

At run close compare:

```text
generated
received
processed
dropped
unaccounted
```

If:

\[
N_{unaccounted}\neq0
\]

the run is:

```text
ACCOUNTING_REVIEW_REQUIRED
```

until reconciled.

---

## 11. Security Sidecar Validation

For B2–B4 confirm:

```text
authorization correctness
target validation correctness
effect observation
P10/P11 invariant status
```

If the security path is not valid, performance results may remain as diagnostic measurements but cannot support the strongest comparative claim.

---

## 12. Artifact Packaging

Every run produces:

```text
run.json
environment.json
workload.json
raw/
traces/
resources/
security/
validation.json
manifest.json
```

The manifest hashes all immutable artifacts.

---

## 13. Reset

After packaging:

```text
stop workload
stop collectors
reset K-ARGUS
reset target
restore network
restore resource controls
verify baseline
```

A reset failure prevents the next confirmatory run.

---

## 14. Harness Acceptance

The harness is `BUILD_READY` after:

```text
build succeeds
config validation succeeds
controlled workload executes
resource collectors work
timing traces work
security sidecar works
artifacts close correctly
reset succeeds
```

---

## 15. Research Boundary

P12.29 specifies the benchmark harness build.

It does not establish benchmark results.


---

# MODULE 30: P12.30 Performance Baseline Comparison and Benchmark Record Instances

# P12.30 — Performance Baseline Comparison and Benchmark Record Instances

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Blank execution-record set  
**Date:** 2026-10-09

---

## 1. Purpose

P12.20 created the comparison structure.

P12.30 creates concrete execution-record identities for the first benchmark campaign.

No empirical values are populated.

---

## 2. Trial Index

```text
P12-C0-B0-001  workload-only baseline
P12-C1-B1-001  observation baseline
P12-C2-B2-001  local evidence/assessment
P12-C3-B3-001  distributed evidence
P12-C4-B4-001  full security path

P12-E1-RATE-001 event-rate sweep
P12-E2-BURST-001 burst behavior
P12-E3-NODE-001 node scaling
P12-E4-NET-001 network sensitivity
```

---

## 3. Standard Record

```yaml
record:
  trial_id:
  configuration_id:
  workload_id:
  environment_hash:
  protocol_version:
  execution_id:
  replicate_id:
  seed:

  requested_rate:
  observed_rate:

  warmup:
  measurement:
  cooldown:

  validity:
  status:
```

---

## 4. Latency Record

```yaml
latency:
  stage:
  n:
  p50:
  p95:
  p99:
  maximum:
  percentile_method:
  source_artifacts:
```

Repeat per stage:

```text
OBS
ING
EVID
SIGN
TX
RX
VERIFY
ASSESS
AUTH
TARGET
ENF
EFFECT
```

where applicable.

---

## 5. Throughput Record

```yaml
throughput:
  generated:
  received:
  processed:
  dropped:
  unaccounted:
  duration_s:
  generated_per_s:
  processed_per_s:
```

---

## 6. CPU Record

```yaml
cpu:
  baseline_percent:
  measured_percent:
  delta_percent:
  relative_overhead_percent:
  sampling_method:
  sample_count:
```

---

## 7. Memory Record

```yaml
memory:
  baseline_rss_bytes:
  measured_rss_bytes:
  delta_bytes:
  peak_rss_bytes:
  source:
```

---

## 8. Network Record

```yaml
network:
  tx_bytes:
  rx_bytes:
  tx_packets:
  rx_packets:
  security_bytes:
  bytes_per_event:
  bytes_per_assertion:
```

---

## 9. Queue Record

```yaml
queue:
  queue_id:
  mean_depth:
  max_depth:
  enqueue_count:
  dequeue_count:
  drop_count:
  backpressure_count:
```

---

## 10. Storage Record

```yaml
storage:
  before_bytes:
  after_bytes:
  delta_bytes:
  bytes_written:
  evidence_growth:
  audit_growth:
```

---

## 11. Security Sidecar Record

```yaml
security:
  authorization_correct:
  target_validation_correct:
  effect_correct:
  p10_status:
  p11_status:
```

---

## 12. Comparison Record

For matched baseline/configuration:

```yaml
comparison:
  baseline_trial:
  measured_trial:
  metric:
  baseline_value:
  measured_value:
  delta:
  ratio:
  uncertainty:
```

---

## 13. Verdict

Allowed:

```text
VALID
INVALID
ABORTED
INCONCLUSIVE
```

---

## 14. Closure

Each record references:

```text
raw artifacts
analysis artifact
environment manifest
configuration hash
security sidecar
```

---

## 15. Research Boundary

These are blank benchmark records.

They are not empirical results.


---

# MODULE 31: P12.31 Performance Optimization Record and Security Preservation Protocol

# P12.31 — Performance Optimization Record and Security-Preservation Protocol

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Optimization execution record  
**Date:** 2026-10-09

---

## 1. Purpose

Once P12 identifies a bottleneck, optimization experiments need a controlled record that preserves the historical baseline and verifies that security properties remain intact.

---

## 2. Optimization Identity

```yaml
optimization:
  optimization_id:
  target_stage:
  bottleneck_evidence:
  baseline_commit:
  baseline_binary_hash:
  optimized_commit:
  optimized_binary_hash:
  configuration_change:
  hypothesis:
```

---

## 3. Baseline Snapshot

Before optimization record:

```text
benchmark configuration
workload
environment
performance metrics
P10/P11 sidecar
artifact manifest
```

This becomes the comparison point.

---

## 4. Optimization Hypothesis

Use the form:

> Changing mechanism X in stage Y should reduce metric M because observed evidence indicates that Z is the dominant cost.

A hypothesis must be tied to measured evidence.

---

## 5. Security Constraints

The optimization must preserve:

```text
authority non-escalation
target binding
action binding
expiry
replay protection
fail-closed behavior
partition restrictions
target-side validation
```

from the P10/P11 security model.

---

## 6. Pre-Optimization Controls

Repeat:

```text
healthy path
expected denial
P10 critical control
P11 relevant safety control
P12 baseline benchmark
```

before accepting the optimized configuration.

---

## 7. Optimization Execution

Record:

```text
code change
configuration change
environment
benchmark version
workload version
replicate count
```

One major mechanism should change per causal experiment where practical.

---

## 8. Post-Optimization Measurement

Repeat the same primary measurements:

```text
latency
throughput
CPU
memory
network
storage
queue
```

and the same security sidecar.

---

## 9. Outcome Classification

```text
IMPROVEMENT
NO_IMPROVEMENT
REGRESSION
TRADE_OFF
SECURITY_REGRESSION
INCONCLUSIVE
```

---

## 10. Improvement Predicate

A primary optimization improvement requires:

\[
Performance_{new}
\succ
Performance_{baseline}
\]

for the declared target metric,

and:

\[
Security_{new}=Security_{baseline}
\]

within the declared P10/P11 invariants.

---

## 11. Trade-Off Record

When:

```text
latency improves
but
CPU increases
```

or:

```text
network decreases
but
memory increases
```

record:

```text
TRADE_OFF
```

and describe the Pareto implications rather than calling the result universally better.

---

## 12. Rollback

Every optimization must have:

```text
previous commit
previous binary
previous configuration
rollback procedure
```

The optimized version must be recoverable.

---

## 13. Regression Monitoring

After accepting an optimization, rerun a stable benchmark subset to detect:

```text
latency regression
throughput regression
tail-latency regression
memory growth
network growth
security regression
```

---

## 14. Optimization Claim

Final claim should be bounded:

> Under workload W and environment E, optimization O reduced metric M by the measured amount while preserving the tested P10/P11 security conditions.

---

## 15. Research Boundary

P12.31 is an optimization execution protocol.

It does not identify a current K-ARGUS optimization.


---

# MODULE 32: P12.32 P12 Final Readiness Closure and Transition to P13

# P12.32 — P12 Final Readiness, Closure and Transition to P13

**Project:** K-ARGUS  
**Roadmap Problem:** P12 — Performance  
**Status:** Final P12 documentation closure and transition record  
**Date:** 2026-10-09

---

## 1. Purpose

P12.32 defines when the performance research design is considered sufficiently closed to transition to P13 — Research Evaluation.

The transition does not require fabricated or premature empirical performance results.

---

## 2. P12 Closure Dimensions

```text
C1  research question
C2  metric definitions
C3  workload definitions
C4  baseline ladder
C5  benchmark harness
C6  environment lock
C7  resource collector
C8  stage timing
C9  statistical protocol
C10 scalability design
C11 fault-performance design
C12 optimization protocol
C13 artifact lineage
C14 claim gate
```

---

## 3. Closure Predicate

\[
Closed_{P12}
=
\bigwedge_{i=1}^{14}C_i
\]

where each dimension is `DEFINED` or `FROZEN` at the research-design level.

---

## 4. Empirical Status

P12 must retain separate status fields:

```text
P12_DESIGN = COMPLETE
P12_IMPLEMENTATION = PENDING
P12_BENCHMARK_EXECUTION = PENDING
P12_EMPIRICAL_RESULT = NOT_ESTABLISHED
```

This prevents the research-design package from being mistaken for executed experiments.

---

## 5. Final Performance Evidence Hierarchy

```text
E1  design/code
E2  functional benchmark
E3  end-to-end benchmark
E4  repeated controlled benchmark
E5  comparative research benchmark
```

A final claim must state which evidence level actually exists.

---

## 6. Required Future Evidence Package

When implementation exists, the P12 package should eventually contain:

```text
environment manifest
benchmark configurations
workload manifests
raw timing
resource samples
network samples
queue metrics
security sidecars
analysis code
derived datasets
plots/tables
optimization records
failure register
claim register
```

---

## 7. P10/P11/P12 Integration

The three roadmap problems now form a connected experimental chain:

### P10

\[
Compromise
\rightarrow
Influence
\rightarrow
Authority
\rightarrow
Effect
\]

### P11

\[
Failure
\rightarrow
Uncertainty
\rightarrow
Authority
\rightarrow
Recovery
\]

### P12

\[
Architecture
\rightarrow
Cost
\rightarrow
Scale
\rightarrow
Trade\!-\!off
\]

All three meet at the protected-effect boundary.

---

## 8. Cross-Problem Constraint

P12 optimization is valid only when the security properties established in P10/P11 remain intact.

Therefore:

\[
Optimize(Performance)
\quad s.t.\quad
Safety_{P10}\land Safety_{P11}
\]

---

## 9. Closure Criteria

P12 documentation is closed when:

```text
research problem defined
metrics defined
baseline defined
benchmark methodology defined
workloads defined
harness defined
measurement oracle defined
statistical method defined
scaling design defined
optimization protocol defined
claim gate defined
transition record defined
```

---

## 10. Reopening Conditions

Reopen P12 only when:

```text
architecture changes a metric assumption
benchmark pilot invalidates methodology
implementation exposes a missing performance variable
security requirements alter the performance path
new evidence requires a material research question change
```

Do not reopen P12 solely to add more prose.

---

## 11. Transition Record

```yaml
from:
  problem: P12
  status: DESIGN_CLOSED

to:
  problem: P13
  status: READY_TO_BEGIN

implementation:
  status: PENDING

empirical_execution:
  status: PENDING
```

---

## 12. P13 Handoff Inputs

P13 should consume:

```text
P10 compromise evidence/model
P11 failure/partition model and eventual evidence
P12 performance model and eventual evidence
```

P13's purpose is then to evaluate the research contribution across these dimensions rather than simply repeat the underlying experiments.

---

## 13. Final P12 Position

> P12 establishes a performance research framework for K-ARGUS that measures end-to-end and stagewise latency, throughput, CPU, memory, network, storage, scalability, fault-performance interaction, and optimization trade-offs under controlled baselines, while preserving the P10/P11 security boundaries. Empirical performance conclusions remain pending implementation and benchmark execution.

---

## 14. Current Status

```text
P12.1–P12.32 = research-design package
empirical measurements = not established
performance claims = pending execution
next roadmap problem = P13 Research Evaluation
```
