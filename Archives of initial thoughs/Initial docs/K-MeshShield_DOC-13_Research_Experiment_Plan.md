# K-MeshShield — DOC-13
## Research Experiment Plan

**Document ID:** KM-DOC-13  
**Project:** K-MeshShield  
**Status:** Research Methodology Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Research Supervisor, Project Team, Evaluation Panel, Future Paper/Dissertation Authors  
**Depends On:** DOC-01 through DOC-12  
**Primary Purpose:** Define the research methodology that will determine whether K-MeshShield produces measurable security, distributed-systems, resilience, or performance contributions beyond being a working implementation.

---

# 1. Purpose

DOC-13 is the research layer of K-MeshShield.

Earlier documents establish:

```text
what the system is
what it should do
how it communicates
what data it stores
how it is deployed
how it is tested
```

This document establishes:

```text
what we are trying to learn
how we will learn it
what variables matter
what evidence supports a conclusion
what evidence weakens a conclusion
```

The objective is not to force a "research result."

The objective is to make the project capable of producing a **defensible result**, including:

```text
positive
negative
mixed
inconclusive
```

outcomes.

---

# 2. Research Position

K-MeshShield should initially be treated as:

> A systems-security research prototype investigating distributed runtime-security evidence, trust-aware security decisions, and resilient containment across Linux nodes.

This wording intentionally avoids claiming that the concept is already novel or superior to existing systems.

Novelty must be established through:

```text
literature review
prior-art review
implementation comparison
controlled experiments
```

---

# 3. Research Problem

The research problem is framed as:

> How can distributed Linux infrastructure collaborate on runtime-security evidence and containment while maintaining useful security behavior during compromised-node scenarios and degraded network conditions, without introducing unacceptable performance or operational overhead?

This is broader than a single implementation feature.

The research space contains at least four dimensions:

```text
Security
Distributed trust
Resilience
Performance
```

---

# 4. Research Questions

## RQ-01 — Security Continuity

Can local autonomous security enforcement maintain useful containment when distributed communication is unavailable?

---

## RQ-02 — Distributed Evidence

Can compact, authenticated security assertions be distributed between nodes without requiring propagation of all raw kernel telemetry?

---

## RQ-03 — Trust and Authority

Can K-MeshShield distinguish evidence credibility from authorization to execute high-impact security actions?

---

## RQ-04 — Partition Resilience

How does a network partition affect:

- local detection;
- local containment;
- evidence propagation;
- distributed decision latency;
- state convergence?

---

## RQ-05 — Performance

What performance and resource overhead is introduced by:

```text
local monitoring
+
evidence generation
+
signed propagation
+
distributed decision
```

relative to simpler architectures?

---

## RQ-06 — Scalability

How does the cost of distributed security evidence change as:

```text
event rate
node count
message size
network latency
```

increase?

---

## RQ-07 — Malicious Security Nodes

How does the system behave when authenticated security agents provide false or conflicting evidence?

---

## RQ-08 — Architecture Trade-offs

What trade-off exists between:

```text
stronger distributed agreement
```

and:

```text
security-response latency
```

if stronger agreement mechanisms are introduced?

---

# 5. Research Objectives

### RO-01

Demonstrate that K-MeshShield can observe and enforce security controls on real Linux systems.

### RO-02

Demonstrate authenticated security evidence propagation.

### RO-03

Measure local-vs-distributed response characteristics.

### RO-04

Evaluate behavior during partitions and node failures.

### RO-05

Measure system overhead.

### RO-06

Evaluate false-evidence handling.

### RO-07

Determine whether any experimentally observed result supports a meaningful research contribution.

---

# 6. Research Hypotheses

These are hypotheses, not predetermined conclusions.

---

## H1 — Local Security Continuity

> Local enforcement can maintain useful security containment during temporary loss of distributed connectivity.

### Expected direction

Under partition:

```text
local containment success
≈
healthy-network local containment success
```

while:

```text
global coordination
```

may degrade.

This hypothesis does not require global action to remain available during partition.

---

## H2 — Assertion Compression

> Distributing compact security assertions rather than raw kernel events can materially reduce network overhead while preserving sufficient information for the evaluated distributed decisions.

### Comparison

```text
Raw event propagation
vs
Normalized event propagation
vs
Evidence/assertion propagation
```

---

## H3 — Evidence/Authority Separation

> Separating authenticated evidence submission from high-impact action authorization reduces unauthorized security actions caused by a dishonest authenticated node.

### Comparison

A simplified reference mechanism:

```text
single trusted authenticated node → action
```

versus:

```text
authenticated evidence
        ↓
defined authorization policy
        ↓
high-impact action
```

The reference architecture must be implemented and documented carefully before comparison.

---

## H4 — Distributed Coordination Trade-off

> Increasing the strength of distributed agreement increases security confidence for selected global actions but also increases communication and response latency.

This hypothesis is relevant only if the project implements multiple agreement strengths.

---

## H5 — Graceful Partition Degradation

> A security architecture that separates local actions from distributed actions can preserve local protective capability while intentionally reducing global decision authority during a partition.

---

# 7. Null Hypotheses

The research must allow the opposite conclusion.

Examples:

### H0-1

Distributed evidence does not provide a measurable benefit over the selected centralized baseline.

### H0-2

Assertion compression does not materially reduce network overhead for the tested workloads.

### H0-3

The authority-separation mechanism does not reduce unauthorized high-impact actions under the tested malicious-node model.

### H0-4

The overhead of distributed operation is too large to justify the additional resilience/security capability for the tested deployment class.

A result failing a hypothesis is not a project failure.

---

# 8. Research Variables

## Independent Variables

Potential variables:

```text
node count
event rate
assertion rate
message size
network latency
packet loss
partition duration
malicious-node count
malicious evidence rate
agreement mechanism
evidence representation
workload type
architecture
```

---

## Dependent Variables

Potential measurements:

```text
detection latency
containment latency
distributed decision latency
network bandwidth
CPU overhead
memory overhead
event loss
false positives
false negatives
unauthorized actions
duplicate actions
state convergence time
recovery time
availability
```

---

# 9. Control Variables

Where a comparison is intended, hold constant:

```text
hardware
kernel
software version
workload
attack scenario
event rate
policy
configuration
message schema
experiment duration
```

unless the experiment explicitly studies one of them.

---

# 10. Confounding Factors

Potential confounders:

- CPU frequency scaling;
- background OS processes;
- VM scheduling;
- network contention;
- different kernel versions;
- different CPU architectures;
- container runtime differences;
- thermal throttling;
- clock differences;
- unrelated system logging;
- changing workload behavior.

These must be documented.

---

# 11. Experimental Units

Depending on the experiment, the unit may be:

```text
event
assertion
action
node
network condition
experiment run
incident/correlation case
```

The experimental unit must be defined before data analysis.

---

# 12. Baseline Architectures

K-MeshShield should be compared to baselines appropriate to the research question.

## B0 — No Security Agent

Purpose:

Measure pure system/workload overhead.

---

## B1 — Local Runtime Detection

A representative local runtime-security configuration.

Candidate examples include:

```text
Falco
Tetragon
```

The exact version, configuration, and scope must be documented before benchmarking.

---

## B2 — Centralized Security Coordination

A controlled reference architecture:

```text
Node agents
    ↓
central coordinator
    ↓
decision
    ↓
response distribution
```

Purpose:

Compare distributed coordination against a centralized reference under network degradation.

---

## B3 — Local + Standard Cluster Policy

Where Kubernetes is used, a conventional cluster-policy setup can serve as a relevant enforcement baseline.

The baseline should be selected for the specific function being compared rather than presented as a universal replacement target.

---

# 13. Baseline Fairness Rules

A baseline comparison is valid only when:

1. the compared systems perform the same defined task;
2. the attack scenario is identical;
3. the workload is equivalent;
4. hardware/configuration are controlled;
5. the measurement method is identical;
6. the version and configuration are recorded.

Do not compare a feature-rich configuration of K-MeshShield against an unrelated minimal baseline.

---

# 14. Experiment Groups

The research program is organized into:

```text
RG-01 Local Security Continuity
RG-02 Evidence Representation
RG-03 Distributed Trust/Authority
RG-04 Partition Resilience
RG-05 Performance
RG-06 Scalability
RG-07 Malicious Node Behavior
RG-08 Heterogeneous Hardware
RG-09 Protocol/Agreement Trade-offs
RG-10 Reproducibility
```

---

# 15. RG-01 — Local Security Continuity

## Research Question

Does local containment remain useful when peer communication is unavailable?

### Configurations

```text
C1 — normal connected mesh
C2 — partitioned mesh
C3 — isolated node
```

### Stimulus

Identical controlled security scenario.

### Measurements

```text
detection success
local containment success
local containment latency
distributed notification latency
```

### Expected evidence

The key comparison is:

```text
C1 vs C2 vs C3
```

---

# 16. RG-01 Experimental Matrix

| Condition | Network | Local security | Distributed security |
|---|---|---:|---:|
| C1 | connected | yes | available |
| C2 | partitioned | yes | degraded/unavailable |
| C3 | isolated | yes | unavailable |

### Primary result

Does local containment continue?

### Secondary result

How much capability is lost?

---

# 17. RG-02 — Evidence Representation

## Research Question

Does distributing higher-level security assertions reduce communication cost?

### Configurations

```text
C1 raw-event propagation
C2 normalized-event propagation
C3 evidence/assertion propagation
```

### Variables

```text
event rate
```

### Measurements

```text
bytes/sec
bytes/event
CPU
latency
decision accuracy
```

---

# 18. RG-02 Control Requirement

All three configurations must represent the same underlying security information.

The comparison is about representation/propagation cost, not about allowing one configuration to have less security information.

---

# 19. RG-02 Expected Analysis

Plot:

```text
Network overhead
      vs
Event rate
```

and:

```text
Decision latency
      vs
Event rate
```

Potential finding:

```text
assertion model reduces communication
```

or:

```text
compression benefit is small
```

Both are acceptable findings.

---

# 20. RG-03 — Evidence/Authority Separation

## Research Question

Does separating evidence from action authority reduce unsafe global decisions?

### Scenario

A subset of nodes is simulated as dishonest.

They send false evidence.

### Configurations

```text
C1 single-node authority
C2 evidence + rule-based authorization
C3 evidence + multi-source authorization
```

Only implement configurations the project can safely and fairly define.

---

# 21. RG-03 Variables

Independent:

```text
malicious node count
false assertion rate
supporting evidence count
```

Dependent:

```text
unauthorized global action count
correct global action count
decision latency
deferred decisions
```

---

# 22. RG-03 Primary Metric

## Unauthorized Action Rate

```text
unauthorized high-impact actions
---------------------------------
high-impact action attempts
```

Target direction:

```text
as low as possible
```

The benchmark must define exactly what counts as unauthorized before collection begins.

---

# 23. RG-03 Secondary Metrics

Measure:

```text
false global blocks
correct containment
decision delay
evidence processing overhead
```

---

# 24. RG-04 — Partition Resilience

## Research Question

How does network partition affect K-MeshShield's security function?

### Independent variables

```text
partition duration
partition topology
packet loss
network delay
```

### Dependent variables

```text
local containment
global decision availability
state divergence
state recovery time
```

---

# 25. RG-04 Partition Topologies

## P1 — Single node isolated

```text
A B C
  X
  D
```

---

## P2 — Split cluster

```text
A B  |  C D
```

---

## P3 — Sequential connectivity loss

```text
A ↔ B ↔ C
```

with selected links removed.

---

# 26. RG-04 Recovery Measurement

Define:

```text
T_partition
T_attack
T_reconnect
T_state_converged
```

Then:

```text
recovery time =
T_state_converged - T_reconnect
```

---

# 27. RG-05 — Performance

## Objective

Quantify overhead at each architecture stage.

### Configurations

```text
B0 no agent
C1 local eBPF
C2 + local correlation
C3 + signed evidence
C4 + distributed decision
C5 + enforcement
```

---

# 28. RG-05 Metrics

### CPU

```text
absolute CPU usage
percentage overhead
```

### Memory

```text
RSS
kernel/BPF map usage where measurable
```

### Network

```text
bytes/sec
packets/sec
messages/sec
```

### Latency

```text
detection
propagation
decision
enforcement
```

---

# 29. RG-05 Load Levels

Suggested:

```text
L1 low
L2 medium
L3 high
L4 saturation
```

Exact event rates should be established using observed system capacity.

Do not use arbitrary rates that cannot be generated reliably.

---

# 30. RG-05 Overhead Calculation

For a metric such as CPU:

```text
overhead % =
(KMesh - Baseline)
------------------
Baseline
× 100
```

Always report:

```text
Baseline
KMesh
difference
```

not just the derived percentage.

---

# 31. RG-06 — Scalability

## Research Question

How does distributed security cost change with node count?

### Node counts

```text
3
4
6
10
```

Optionally:

```text
20+
```

using simulated or virtual nodes.

---

# 32. RG-06 Measurements

For every node count:

```text
message count
bytes/sec
median propagation latency
p95 propagation latency
decision latency
CPU/node
memory/node
```

---

# 33. RG-06 Scaling Models

Where useful, analyze:

```text
O(N)
O(N²)
```

or another empirical growth model.

Do not infer asymptotic complexity solely from a small benchmark.

Use the architecture/protocol to motivate a theoretical expectation and the measurements to test it.

---

# 34. RG-07 — Malicious Security Agent

## Objective

Characterize the effect of compromised authenticated nodes.

### Scenarios

```text
M0 no malicious node
M1 one malicious node
M2 multiple malicious nodes
```

Only evaluate node counts that are consistent with the implemented authority model.

---

# 35. RG-07 Malicious Behaviors

A controlled malicious test node can:

```text
send false evidence
send conflicting evidence
flood assertions
propose unauthorized actions
disconnect/reconnect
send stale messages
```

No uncontrolled exploit or real compromise is required.

---

# 36. RG-07 Measurements

```text
false actions
correct actions
deferred actions
decision latency
CPU overhead
network overhead
peer-risk changes
```

---

# 37. RG-08 — Heterogeneous Hardware

## Objective

Evaluate whether the protocol remains functional across:

```text
ARM64
x86_64
```

### Candidate environment

```text
Mac-hosted Linux VM
Raspberry Pi 5
x86_64 Linux
```

---

# 38. RG-08 Control

Do not directly compare hardware performance as if architectures were identical.

Instead report:

```text
architecture
CPU model
clock/configuration
memory
kernel
workload
```

Then distinguish:

```text
protocol functionality
```

from:

```text
raw hardware performance
```

---

# 39. RG-09 — Agreement Trade-off

This experiment group is optional.

It becomes relevant if the project implements multiple authorization/coordination models.

Possible configurations:

```text
A — local authority
B — simple multi-source rule
C — quorum-based authorization
D — stronger consensus mechanism
```

---

# 40. RG-09 Metrics

Measure:

```text
security action acceptance
unauthorized action rate
latency
messages
CPU
availability during partition
```

---

# 41. RG-10 — Reproducibility

## Objective

Determine whether key results can be reproduced across:

```text
different runs
different machines
different team members
```

### Minimum standard

At least three repeated runs for major experiments under stable conditions.

---

# 42. Statistical Methodology

The project should choose analysis methods according to data characteristics.

For timing data:

```text
median
p95
p99
IQR
```

are often more informative than mean alone.

For repeated independent measurements:

```text
mean
standard deviation
confidence interval
```

may also be appropriate.

The exact statistical test should be chosen after examining the data distribution.

---

# 43. Avoiding Pseudoreplication

Repeated measurements from the same exact run are not automatically independent experiments.

For example:

```text
1000 events from one run
```

does not necessarily equal:

```text
1000 independent experimental runs
```

The analysis must distinguish:

```text
within-run samples
between-run repetitions
```

---

# 44. Confidence Intervals

Where scientifically useful, report:

```text
estimate
95% confidence interval
sample size
```

For example:

```text
median latency
p95 latency
n = 20 runs
```

The chosen statistical method must match the metric.

---

# 45. Effect Size

When comparing systems, report the magnitude of the difference.

Example:

```text
KMesh network overhead:
2.8 MB/min

Baseline:
1.1 MB/min

Difference:
+1.7 MB/min
```

A percentage alone may hide the practical scale.

---

# 46. Practical Significance

A statistically detectable difference is not automatically operationally important.

Interpret results using:

```text
security benefit
performance cost
deployment feasibility
```

---

# 47. Benchmark Warm-Up

Before timing:

```text
start system
wait for steady state
run warm-up workload
discard warm-up measurements
```

This reduces startup artifacts.

---

# 48. Repeated Trial Protocol

Recommended:

```text
1. reset environment
2. start baseline
3. warm up
4. run trial
5. collect
6. clean
7. repeat
```

Do not run every test repeatedly without resetting relevant state.

---

# 49. Randomization

Where appropriate, randomize:

```text
trial order
workload order
attack-case order
```

to reduce systematic ordering bias.

Do not randomize security-critical setup in a way that makes the experiment irreproducible.

---

# 50. Blinding

Full blinding is not always realistic for systems research.

However, where manual labeling is required:

```text
separate data collection
from
result interpretation
```

to reduce subjective bias.

---

# 51. Data Cleaning

Define data-cleaning rules before analysis.

Examples:

```text
discard warm-up samples
mark failed runs
exclude corrupted measurements
do not silently delete outliers
```

Every excluded run should have a documented reason.

---

# 52. Outlier Handling

Do not automatically remove large values.

First determine whether an outlier was:

```text
measurement error
system failure
legitimate tail latency
fault condition
```

If it is legitimate, retain it.

---

# 53. Failed Experiments

A failed experiment is data about the system.

Classify:

```text
implementation defect
environment defect
test defect
expected system limitation
unknown
```

Do not silently replace failed runs with successful ones.

---

# 54. Missing Data

If a metric is unavailable:

```text
NA
```

with a reason.

Do not use zero as a substitute for missing data.

---

# 55. Experiment Configuration Hash

Every experiment should compute a hash over relevant configuration.

Include:

```text
policy
node count
network conditions
workload
event rate
protocol configuration
software version
```

This creates a reproducibility anchor.

---

# 56. Research Result Record

Each completed experiment should store:

```markdown
Experiment:
Research Question:
Hypothesis:
Configuration:
Independent Variables:
Controls:
Runs:
Measurements:
Raw Data:
Derived Data:
Statistical Summary:
Result:
Interpretation:
Limitations:
Conclusion:
```

---

# 57. Research Data Package

Recommended:

```text
research/
├── experiments/
├── raw/
├── processed/
├── figures/
├── tables/
├── scripts/
├── configs/
└── reports/
```

---

# 58. Figure Generation

All research figures should be generated from raw/processed data by scripts rather than manual spreadsheet editing.

Suggested outputs:

```text
fig_detection_latency.png
fig_network_overhead.png
fig_partition_recovery.png
fig_scalability.png
fig_false_actions.png
```

---

# 59. Required Research Figures

At least:

1. Local detection latency
2. Local containment latency
3. Evidence propagation latency
4. Network overhead vs event rate
5. CPU overhead vs event rate
6. Memory overhead
7. Partition/recovery behavior
8. Scaling with node count
9. Unauthorized action rate under dishonest-node scenarios
10. Comparison against selected baseline

---

# 60. Required Research Tables

At least:

1. Environment configuration
2. Experiment matrix
3. Performance summary
4. Security outcome summary
5. Fault-recovery summary
6. Baseline comparison
7. Limitations
8. Threat-model coverage

---

# 61. Expected Result Matrix

For every research question:

| RQ | Hypothesis | Primary metric | Baseline | Expected evidence |
|---|---|---|---|---|
| RQ-01 | H1 | local containment success | connected vs partitioned | attack runs |
| RQ-02 | H2 | network bytes/event | raw vs assertion | traffic measurements |
| RQ-03 | H3 | unauthorized action rate | authority models | malicious-node runs |
| RQ-04 | H5 | recovery time | fault matrix | partition runs |
| RQ-05 | performance hypothesis | CPU/latency | B0/B1 | benchmark suite |
| RQ-06 | scalability | decision latency | node counts | scaling runs |
| RQ-07 | resilience | false-action rate | malicious-node levels | adversarial runs |
| RQ-08 | trade-off | latency/security | agreement configurations | agreement experiments |

---

# 62. Research Decision Rules

For each hypothesis, define:

```text
SUPPORTED
NOT SUPPORTED
MIXED
INCONCLUSIVE
```

before final analysis.

Do not create a success threshold after seeing the results merely to make the hypothesis pass.

---

# 63. Example Decision Rule — H1

Potential rule:

> H1 is supported if the tested partitioned configurations retain successful local containment for the defined attack set without requiring distributed connectivity.

This does not require global decision success.

---

# 64. Example Decision Rule — H2

Potential rule:

> H2 is supported if assertion propagation reduces measured network payload per security decision while maintaining the same predefined decision outcome for the selected experiment set.

This is better than simply saying "uses less data."

---

# 65. Example Decision Rule — H3

Potential rule:

> H3 is supported if the selected authority-separation design produces fewer unauthorized high-impact actions than the reference architecture under the same controlled malicious-node scenarios, without an unacceptable increase in false legitimate actions.

The phrase "unacceptable" must be operationalized before the final analysis.

---

# 66. Example Decision Rule — H5

Potential rule:

> H5 is supported if local containment remains operational during defined partitions while global action capabilities enter the documented restricted mode and recover after reconnection.

---

# 67. Baseline Comparison Report

The final research report should include:

```text
System
Version
Configuration
Purpose of comparison
What function is compared
What is not compared
Results
Limitations
```

Avoid phrases such as:

```text
"K-MeshShield is better than X"
```

unless the experiment actually establishes that claim.

Prefer:

```text
"K-MeshShield configuration X produced lower/higher latency
than baseline configuration Y under condition Z."
```

---

# 68. Threats to Validity

Every final research report should contain a dedicated section.

---

## 68.1 Internal Validity

Potential problems:

- workload variability;
- uncontrolled background processes;
- measurement overhead;
- clock issues;
- inconsistent configurations.

---

## 68.2 External Validity

Potential limitations:

- small number of nodes;
- laboratory workloads;
- limited kernel versions;
- limited architectures;
- synthetic attacks;
- simplified Kubernetes deployment.

---

## 68.3 Construct Validity

Example:

```text
"confidence = 0.94"
```

may be an internal rule score rather than a calibrated probability.

Do not describe it as statistically calibrated probability unless demonstrated.

---

## 68.4 Conclusion Validity

Potential risks:

- too few independent trials;
- insufficient statistical power;
- large measurement noise;
- multiple comparisons;
- inappropriate statistical methods.

---

# 69. Research Scope Boundary

The project should focus on:

```text
runtime security
distributed evidence
distributed authorization
partition resilience
security enforcement
performance
```

Do not allow expansion into:

```text
full SIEM
full EDR
malware reverse engineering
complete threat-intelligence platform
enterprise SOC replacement
```

unless a separate project scope is approved.

---

# 70. Literature-to-Experiment Bridge

The research workflow should be:

```text
Existing paper/system
        ↓
Claim / limitation
        ↓
K-MeshShield design choice
        ↓
Experiment
        ↓
Result
        ↓
Comparison
```

The team should maintain a literature matrix:

```text
paper/system
problem
assumption
method
result
limitation
relevance to KMesh
experiment inspired
```

---

# 71. Prior-Art Verification

Before making novelty claims:

```text
search literature
search patents where relevant
search open-source systems
search conference papers
search dissertations
search technical reports
```

The exact search corpus and date must be recorded.

---

# 72. Novelty Statement Rules

The final project may say:

```text
"we investigate"
"we propose"
"we evaluate"
```

before novelty is established.

Use:

```text
"to the best of our literature review..."
```

only when the review is actually systematic enough to support the statement.

---

# 73. Research Contribution Categories

The project may yield one or more:

## C1 — Systems artifact

A functioning real prototype.

## C2 — Empirical result

A measured trade-off or behavior.

## C3 — Architecture contribution

A new design composition or mechanism.

## C4 — Algorithm/protocol contribution

A new decision or trust mechanism.

## C5 — Formal result

A proven/verified system property.

## C6 — Evaluation methodology

A new reproducible test method or benchmark suite.

The team should not assume C3/C4/C5 before results exist.

---

# 74. Research Maturity Ladder

```text
R0 Concept
 ↓
R1 Working local prototype
 ↓
R2 Working distributed prototype
 ↓
R3 Reproducible evaluation
 ↓
R4 Comparative experimental result
 ↓
R5 Research contribution
```

---

# 75. Minimum Research Standard

A meaningful research result requires:

```text
defined question
+
defined variables
+
controlled environment
+
repeatable experiment
+
measurement
+
comparison
+
limitations
```

---

# 76. Recommended Experiment Order

Do not begin with the most sophisticated experiment.

Recommended sequence:

```text
E1 kernel correctness
E2 local security
E3 distributed messaging
E4 evidence pipeline
E5 action authorization
E6 partition behavior
E7 performance
E8 malicious-node behavior
E9 scaling
E10 cross-architecture
```

---

# 77. Research Freeze Points

After each major stage:

```text
prototype freeze
benchmark freeze
research configuration freeze
final-result freeze
```

A freeze records:

```text
commit
configuration
environment
schema
protocol
policy
```

---

# 78. Result Integrity

Research result files should be immutable after publication/freezing.

Corrections should create:

```text
revision
```

rather than silent editing.

---

# 79. Experiment Naming

Recommended:

```text
RG01-E01-R01
```

meaning:

```text
Research Group 01
Experiment 01
Run 01
```

---

# 80. Research Configuration Example

```yaml
research_group: RG-04
experiment: RG-04-E02
run: 03

nodes: 3
partition_duration_s: 30
network_delay_ms: 50
packet_loss_percent: 5

workload: kmesh-demo-frontend
attack: T-LOC-002

protocol_version: "1.0"
schema_version: "1.0"
policy_version: 17

git_commit: abc123
```

---

# 81. Run Rejection Rules

A run should be marked invalid if:

- environment setup failed;
- test stimulus did not execute;
- instrumentation was unavailable;
- required measurements were missing;
- configuration changed unexpectedly;
- severe external interference occurred.

It may be re-run, but the rejected run should remain recorded.

---

# 82. Research Notebook

The team should maintain a research notebook containing:

```text
date
hypothesis
experiment
unexpected observation
decision
bug
architecture change
literature note
result
```

This helps reconstruct why design decisions changed.

---

# 83. Architecture Change Control

If an experiment demonstrates that an architecture choice is poor:

```text
document result
      ↓
create design decision record
      ↓
change architecture
      ↓
increment version
      ↓
repeat affected experiments
```

Research should influence the architecture.

The architecture should not be preserved merely because it appeared in the first design document.

---

# 84. Negative Result Handling

Examples:

```text
distributed approach too expensive
```

or:

```text
assertion compression provides little benefit
```

should be documented honestly.

A negative result can still produce a valuable engineering conclusion.

---

# 85. Research Data Storage

Maintain:

```text
raw/
    never modified

processed/
    generated from raw

figures/
    generated from processed

reports/
    human-authored interpretation
```

This provides a clear provenance chain.

---

# 86. Data Provenance

Every processed dataset should identify:

```text
source experiment
processing script version
git commit
date
```

---

# 87. Figure Provenance

Every figure should be reproducible through a script.

Example:

```bash
python research/plots/plot_partition_recovery.py \
  --input research/processed/RG-04-E02.csv \
  --output research/figures/partition_recovery.png
```

The exact tooling can change.

---

# 88. Research Automation

Long-term:

```text
run experiment
   ↓
collect data
   ↓
process
   ↓
generate plots
   ↓
generate summary
```

This dramatically reduces manual mistakes.

---

# 89. Recommended Final Research Repository

```text
research/
├── literature/
├── hypotheses/
├── experiment-definitions/
├── configs/
├── scripts/
├── raw/
├── processed/
├── statistics/
├── figures/
├── tables/
├── notebooks/
└── reports/
```

---

# 90. Research Questions to Architecture Mapping

| Research question | Architecture areas |
|---|---|
| RQ-01 | Local enforcement |
| RQ-02 | Evidence model / protocol |
| RQ-03 | Identity / authorization |
| RQ-04 | State / partition handling |
| RQ-05 | eBPF / agent / mesh |
| RQ-06 | mesh architecture |
| RQ-07 | trust / security state |
| RQ-08 | authorization / distributed agreement |

---

# 91. Research Questions to Test Mapping

```text
RQ-01 → RG-01
RQ-02 → RG-02
RQ-03 → RG-03
RQ-04 → RG-04
RQ-05 → RG-05
RQ-06 → RG-06
RQ-07 → RG-07
RQ-08 → RG-09
```

---

# 92. Research Questions to Metrics Mapping

| RQ | Primary metrics |
|---|---|
| RQ-01 | containment success, local latency |
| RQ-02 | bytes/event, decision latency |
| RQ-03 | unauthorized action rate |
| RQ-04 | recovery time, state divergence |
| RQ-05 | CPU, memory, latency |
| RQ-06 | network and decision scaling |
| RQ-07 | false-action rate, decision delay |
| RQ-08 | action latency, message count |

---

# 93. Minimum Level-4 Research Campaign

At the end of Level 4, the team should have completed:

```text
RG-01
RG-02
RG-03
RG-04
RG-05
RG-06
RG-07
RG-08
```

RG-09 is conditional on implementing multiple agreement/authorization mechanisms.

RG-10 reproducibility is mandatory for final research claims.

---

# 94. Recommended Run Counts

For timing and performance experiments:

```text
≥ 3 independent runs
```

is an absolute practical minimum for reporting variability.

Prefer:

```text
10+
```

for major benchmark configurations where resources permit.

For high-noise latency experiments, substantially more samples within each run may be needed.

The correct number should be determined from:

```text
variance
effect size
desired precision
available resources
```

rather than a universal number.

---

# 95. Statistical Review Before Final Report

Before publishing results, check:

```text
sample size
distribution
outliers
missing data
run independence
configuration consistency
baseline fairness
multiple comparisons
```

If uncertain, seek methodological review rather than choosing statistics merely because they produce a favorable result.

---

# 96. Expected Final Research Outputs

At minimum:

```text
1 research methodology document
1 experiment matrix
1 reproducibility package
1 benchmark dataset
1 performance report
1 security evaluation report
1 limitations report
```

Potentially:

```text
research paper
poster
conference presentation
artifact package
open-source release
```

---

# 97. Paper Structure

If the project later becomes a paper:

```text
1. Abstract
2. Introduction
3. Problem / Motivation
4. Existing Systems
5. Threat Model
6. Design
7. Implementation
8. Experimental Methodology
9. Results
10. Security Analysis
11. Limitations
12. Related Work
13. Discussion
14. Conclusion
```

The exact venue determines final organization.

---

# 98. Research Result Writing Rules

Separate:

```text
Observation
```

from:

```text
Interpretation
```

Example:

```text
Observation:
partition increased global decision latency.

Interpretation:
the distributed response path depends on connectivity
for this class of action.
```

Do not mix the two.

---

# 99. Claim Strength Ladder

Weak:

> "The system is highly secure."

Better:

> "The system rejected all tested forged and replayed messages under the defined test scenarios."

Strongest defensible:

> "Across N repeated runs under configuration X, the system rejected Y/Y forged-message attempts and Z/Z replayed high-impact action attempts."

Use the strongest form only when supported.

---

# 100. Research Limitations to Predeclare

Likely limitations include:

- small lab cluster;
- limited attack diversity;
- synthetic workloads;
- limited kernel versions;
- simplified trust assumptions;
- no production-scale data;
- limited cross-cloud testing;
- possible VM noise;
- no formal security proof unless separately developed;
- no universal guarantee against Byzantine behavior unless actually implemented and analyzed.

---

# 101. Generalization Rule

Do not generalize:

```text
3 nodes
```

to:

```text
large enterprise infrastructure
```

without additional evidence.

Do not generalize:

```text
one Linux kernel
```

to:

```text
all Linux kernels
```

without testing.

---

# 102. Research Ethics

The project should preserve:

- safe testing;
- no unauthorized targets;
- synthetic credentials;
- privacy-aware logging;
- accurate reporting;
- transparent limitations;
- reproducibility.

---

# 103. Research Milestone Schedule

## Phase R1

Problem/literature validation.

## Phase R2

Local prototype experiments.

## Phase R3

Distributed prototype experiments.

## Phase R4

Level-3 evaluation.

## Phase R5

Level-4 benchmark campaign.

## Phase R6

Research analysis.

## Phase R7

Optional publication artifact.

---

# 104. Research Gantt-Like Sequence

```text
Weeks 1–3
Literature + baseline + instrumentation

Weeks 4–6
Local experiments

Weeks 7–9
Distributed experiments

Weeks 10–12
Panel validation + initial benchmark

Weeks 13–16
Fault + adversarial + scalability

Weeks 17–20
Cross-architecture + deeper comparison

Weeks 21+
Research analysis / publication / enhancement
```

Actual schedule depends on the project calendar.

---

# 105. Research Stop Conditions

Stop adding complexity when:

```text
research question answered
```

or:

```text
experiment no longer discriminates between hypotheses
```

Do not extend a research mechanism merely because it is technically interesting.

---

# 106. Research Escalation Conditions

Escalate into more advanced research when:

```text
baseline comparison reveals meaningful gap
AND
system is stable
AND
measurement is reliable
AND
the extension addresses the gap
```

Examples:

```text
CRDT
quorum
Byzantine trust
formal verification
cross-cluster federation
```

---

# 107. Research Enhancement Decision Tree

```text
Level 3 complete?
     │
     NO → finish core system
     │
    YES
     ↓
Level 4 critical experiments complete?
     │
     NO → validate
     │
    YES
     ↓
Interesting unresolved question?
     │
    NO → freeze
     │
    YES
     ↓
Can enhancement test the question?
     │
    NO → document future work
     │
    YES
     ↓
Implement smallest useful extension
     ↓
Experiment
     ↓
Evaluate
```

---

# 108. Final Research Acceptance Criteria

A research campaign is considered complete when:

1. research questions are explicit;
2. hypotheses are explicit;
3. variables are defined;
4. controls are defined;
5. baselines are documented;
6. experiments are reproducible;
7. raw data is preserved;
8. analysis is scripted where practical;
9. limitations are documented;
10. conclusions match evidence;
11. negative/inconclusive results are preserved;
12. novelty claims are separated from assumptions.

---

# 109. Final Research Principle

The project should never begin with:

> "We need to prove that K-MeshShield is better."

It should begin with:

> "We have a defined question. We will build the smallest system that can answer it, measure the result fairly, and accept whatever the data shows."

That principle protects the project from confirmation bias and turns the implementation into a credible research artifact.

---

# 110. Final Research Chain

```text
Literature / Existing Systems
          ↓
Research Gap Candidate
          ↓
Research Question
          ↓
Hypothesis
          ↓
Variables
          ↓
Controlled Experiment
          ↓
Measurement
          ↓
Statistical Analysis
          ↓
Baseline Comparison
          ↓
Interpretation
          ↓
Limitations
          ↓
Conclusion
          ↓
Research Contribution
```

K-MeshShield becomes a research project only when this chain is demonstrated with actual evidence.