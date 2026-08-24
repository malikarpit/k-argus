# K-MeshShield — DOC-08
## Validation, Benchmarking, Research & Enhancement Plan

**Document ID:** KM-DOC-08  
**Project:** K-MeshShield  
**Status:** Validation Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Student Development Team, Technical Evaluators, Research Supervisor  
**Depends On:** DOC-01 through DOC-07  
**Primary Purpose:** Define how K-MeshShield will be experimentally verified, benchmarked, compared, evaluated, and extended.

---

# 1. Purpose

DOC-08 converts the K-MeshShield architecture and implementation plan into a measurable validation program.

The central principle is:

> **A feature is not considered successful because it exists in source code or appears correctly on a dashboard. It is successful only when a repeatable experiment demonstrates that the implemented system produces the intended behavior under defined conditions.**

The validation program therefore evaluates five progressively stronger dimensions:

```text
Functional correctness
        ↓
Security correctness
        ↓
Distributed-system correctness
        ↓
Performance and resource cost
        ↓
Resilience under faults and adversarial conditions
```

The document defines:

- what must be demonstrated at each project level;
- what experiments will be run;
- what metrics will be collected;
- how metrics will be measured;
- what constitutes a passing result;
- what baselines must be compared;
- how attack scenarios will be reproduced;
- how failures will be classified;
- how research questions will be evaluated;
- how results will be presented to the evaluation panel;
- how Level-4 evidence differs from Level-3 demonstration evidence;
- how early completion unlocks considerable enhancements;
- how the project can become a research artifact rather than merely a software demo.

---

# 2. Validation Philosophy

K-MeshShield has three simultaneous identities:

1. **A working cybersecurity system**
2. **A distributed systems engineering project**
3. **An experimental research platform**

Validation must therefore avoid focusing only on one of these.

A project that detects an attack but consumes excessive CPU is incomplete.

A project that communicates between nodes but cannot resist false evidence is incomplete.

A project that demonstrates sophisticated distributed logic without genuine kernel interaction is incomplete.

The evaluation philosophy is:

```text
                K-MeshShield Validation

                       ┌─────────────┐
                       │ Works       │
                       └──────┬──────┘
                              │
                    Does it enforce security?
                              │
                              ▼
                       ┌─────────────┐
                       │ Secure      │
                       └──────┬──────┘
                              │
                Does it behave correctly when
                 multiple machines participate?
                              │
                              ▼
                       ┌─────────────┐
                       │ Distributed │
                       └──────┬──────┘
                              │
                   Does it remain practical?
                              │
                              ▼
                       ┌─────────────┐
                       │ Efficient   │
                       └──────┬──────┘
                              │
                   Does it survive faults?
                              │
                              ▼
                       ┌─────────────┐
                       │ Resilient   │
                       └─────────────┘
```

---

# 3. Validation Objectives

## VO-001 — Functional correctness

Verify that every mandatory subsystem performs its intended function.

Examples:

- event is captured;
- event is normalized;
- assertion is generated;
- message is signed;
- message is transmitted;
- peer validates it;
- state is updated;
- authorized action is produced;
- enforcement occurs;
- audit record is created.

---

## VO-002 — Security correctness

Verify that K-MeshShield:

- detects defined attack patterns;
- refuses malformed messages;
- rejects forged signatures;
- rejects replayed messages;
- does not treat authentication as unquestioned trust;
- does not permit unauthorized distributed actions;
- contains local threats correctly;
- resists false-evidence inputs within the defined threat model.

---

## VO-003 — Distributed correctness

Verify:

- state propagation;
- duplicate handling;
- out-of-order message handling;
- convergence;
- partition behavior;
- reconnection;
- node restart;
- policy-version consistency;
- action authorization.

---

## VO-004 — Performance

Measure:

- event ingestion rate;
- detection latency;
- evidence-generation latency;
- network propagation latency;
- distributed decision latency;
- enforcement latency;
- CPU overhead;
- memory overhead;
- network overhead;
- storage growth.

---

## VO-005 — Resilience

Determine whether the system continues to provide safe behavior during:

- node failure;
- network delay;
- packet loss;
- temporary partition;
- service restart;
- malformed peer input;
- high event volume;
- malicious event flooding.

---

## VO-006 — Research validity

Determine whether the final implementation supports meaningful research conclusions.

This means:

- experiments are repeatable;
- variables are controlled;
- baselines are documented;
- measurements are collected consistently;
- claims are restricted to what the experiments support.

---

# 4. Validation Levels

The five project evolution levels are mapped to increasingly rigorous evidence.

| Level | Validation objective | Required evidence |
|---|---|---|
| Level 0 | Architectural feasibility | Design proof and limited prototype |
| Level 1 | Real local security | Real Linux/eBPF experiments |
| Level 2 | Real distributed operation | Multi-node experiments |
| Level 3 | Evaluation-panel system | Repeatable end-to-end demonstration |
| Level 4 | Real experimental system | Extensive security, performance, fault, and reproducibility testing |
| Level 5 | Research extension | New hypothesis-driven experiments |

---

# 5. What Counts as a Real Result?

The team shall distinguish four evidence categories.

## E1 — Code evidence

The feature exists in the repository.

This is the weakest evidence.

---

## E2 — Functional evidence

A controlled test shows the feature works.

Example:

```text
Input:
execve("/bin/bash")

Expected:
security event generated
```

---

## E3 — End-to-end system evidence

The complete chain works.

Example:

```text
Linux process
    ↓
eBPF
    ↓
agent
    ↓
assertion
    ↓
peer communication
    ↓
distributed decision
    ↓
policy
    ↓
real enforcement
```

This is the minimum level expected for major Level-3 claims.

---

## E4 — Experimental evidence

The system is exercised repeatedly under controlled conditions and compared with baselines.

This is required for Level 4 and research claims.

---

# 6. Core Experiment Families

The validation program shall be divided into ten experiment families.

```text
EXP-01 Functional
EXP-02 Kernel/eBPF
EXP-03 Local Security
EXP-04 Distributed Communication
EXP-05 Evidence Integrity
EXP-06 Distributed Decision
EXP-07 Fault/Partition
EXP-08 Performance
EXP-09 Adversarial
EXP-10 Reproducibility
```

---

# 7. EXP-01 — Functional Validation

## Objective

Verify every major component independently before end-to-end experiments are attempted.

---

## EXP-01-A — Node startup

### Test

Start K-MeshShield on a clean Linux node.

### Expected

- agent starts;
- configuration loads;
- eBPF subsystem initializes;
- node identity is loaded;
- control API becomes available;
- health endpoint reports ready.

### Evidence

```text
startup log
health response
process status
loaded eBPF program evidence
```

### Pass condition

No critical initialization error and all mandatory components report ready.

---

## EXP-01-B — Graceful shutdown

### Test

Stop the agent normally.

### Expected

- event processing stops cleanly;
- network connections close;
- state is flushed if required;
- no corrupted persistent state is produced.

---

## EXP-01-C — Restart

### Test

Kill and restart the agent.

### Expected

- node identity remains stable where intended;
- persisted state reloads;
- peer communication reconnects;
- duplicate messages are not blindly re-executed.

---

# 8. EXP-02 — eBPF and Kernel Validation

This is one of the most important experiment families because it proves the project is not a dashboard simulation.

## EXP-02-A — Process execution observation

### Scenario

A test process launches:

```text
/bin/sh
```

### Expected path

```text
process
  ↓
kernel event
  ↓
eBPF hook
  ↓
ring buffer / map
  ↓
K-MeshShield userspace
  ↓
normalized security event
```

### Evidence

- event timestamp;
- PID;
- executable;
- process/container identity;
- event type.

---

## EXP-02-B — Sensitive file access

A controlled test workload accesses a designated test credential.

Expected:

```text
file-access event
       ↓
security classification
       ↓
assertion or local decision
```

The experiment must use a purpose-built synthetic credential.

No real personal credentials, private keys, or production secrets shall be used.

---

## EXP-02-C — Network connection observation

A workload attempts:

```text
allowed destination
```

and then:

```text
designated restricted destination
```

The system must distinguish the two.

---

## EXP-02-D — Real enforcement

The system shall demonstrate at least one genuine kernel-enforced action.

Examples include:

- blocking a designated process action;
- terminating a process;
- preventing a selected network operation;
- quarantining a test workload.

The exact mechanism shall be selected in DOC-07 implementation work and documented before the Level-3 demonstration.

### Minimum proof

The evaluator must be able to observe:

```text
action attempted
        ↓
action denied / process contained
        ↓
audit record created
```

---

# 9. EXP-03 — Local Security Validation

## EXP-03-A — Single-event detection

Test one intentionally suspicious event.

Measure:

```text
event occurrence
        →
event capture
        →
event classification
        →
local response
```

Primary metric:

**Local detection latency**

```text
T_local_detection =
time(local decision)
-
time(kernel event occurred)
```

---

## EXP-03-B — Multi-event correlation

Example sequence:

```text
unexpected shell
      +
credential access
      +
unusual outbound connection
```

Expected:

```text
multiple raw events
        ↓
correlation engine
        ↓
single high-level security assertion
```

This experiment validates that the system does not need to broadcast every low-level kernel event.

---

## EXP-03-C — False-positive control

Run normal workload behavior.

Examples:

```text
normal web traffic
normal process execution
normal package access
normal service-to-service communication
```

Measure how often the security engine generates alerts for expected activity.

---

# 10. EXP-04 — Distributed Communication Validation

## EXP-04-A — Node discovery/enrollment

Test:

```text
Node A
Node B
Node C
```

Verify:

- identity exchange;
- authentication;
- authorization;
- peer registration;
- rejection of unknown peer.

---

## EXP-04-B — Message propagation

Node A generates a controlled assertion.

Measure:

```text
T_propagation =
time(peer accepts valid assertion)
-
time(origin node commits assertion)
```

Measure:

- A→B;
- A→C;
- A→B→C;
- mesh-wide propagation for the supported topology.

---

## EXP-04-C — Duplicate messages

Send the same message multiple times.

Expected:

```text
first message → accepted
duplicate     → ignored / deduplicated
```

No duplicate high-impact action may be executed.

---

## EXP-04-D — Out-of-order messages

Send:

```text
E3
E1
E2
```

The receiving node must follow the documented ordering/state semantics.

---

# 11. EXP-05 — Evidence Integrity Validation

## EXP-05-A — Signature forgery

Modify a security assertion after signing.

Expected:

```text
signature verification = FAIL
assertion = REJECT
```

---

## EXP-05-B — Sender impersonation

Attempt to create a message claiming to come from another node.

Expected:

```text
identity/authentication failure
```

---

## EXP-05-C — Replay

Capture a valid historical message and transmit it again.

Expected:

```text
nonce/timestamp/sequence/identity
validation failure
```

The exact replay-defense mechanism shall follow the implementation finalized under DOC-05/DOC-07.

---

## EXP-05-D — Tampered evidence

Modify:

- event type;
- confidence;
- timestamp;
- node identity;
- evidence hash.

Expected:

```text
tampered assertion → rejected
```

---

# 12. EXP-06 — Distributed Decision Validation

This experiment family evaluates the central architectural concept.

## Goal

Demonstrate that:

> **A security node can contribute evidence without automatically obtaining authority to trigger arbitrary cluster-wide containment.**

---

## EXP-06-A — Valid distributed evidence

Scenario:

```text
Node A → suspicious event
Node B → related authentication anomaly
Node C → related network observation
```

Expected:

```text
evidence correlation
        ↓
confidence increases
        ↓
approved distributed action
```

---

## EXP-06-B — Single malicious assertion

Scenario:

```text
Node A:
"Node C is compromised."
```

but Nodes B and C have no supporting evidence.

Expected:

```text
assertion retained as evidence
but no unauthorized high-impact global action
```

The exact trust and quorum mechanism will depend on the architecture decision gates.

---

## EXP-06-C — Conflicting evidence

Example:

```text
Node A: threat confidence = HIGH
Node B: threat confidence = LOW
Node C: no observation
```

Expected behavior must be explicitly defined before implementation.

The experiment shall measure whether the system:

- waits;
- requests more evidence;
- takes local action only;
- takes limited distributed action;
- or invokes a defined escalation procedure.

---

## EXP-06-D — Local-vs-global action distinction

Demonstrate:

```text
Local dangerous event
        ↓
Immediate local containment

Insufficient distributed confidence
        ↓
No global containment
```

This is one of the most important Level-3 demonstrations.

---

# 13. EXP-07 — Fault and Partition Validation

## EXP-07-A — Single-node failure

Node B is stopped.

Expected:

- remaining nodes stay operational;
- local security continues;
- no invalid global actions occur because B disappeared;
- recovery is possible.

---

## EXP-07-B — Temporary network partition

Create:

```text
Group 1:
Node A
Node B

Group 2:
Node C
Node D
```

The system must enter the documented partition behavior.

The project must **not** claim arbitrary strong global consistency under partition.

The validation goal is to demonstrate safe degradation.

---

## EXP-07-C — Reconnection

Restore connectivity.

Measure:

```text
T_recovery =
time(connectivity restored)
        →
system reaches intended healthy state
```

Check:

- duplicate events;
- missed evidence;
- stale policy;
- version conflicts;
- action re-execution.

---

## EXP-07-D — Delayed network

Introduce artificial delay.

Example test series:

```text
0 ms
10 ms
25 ms
50 ms
100 ms
250 ms
500 ms
```

Measure how distributed security response changes.

---

## EXP-07-E — Packet loss

Introduce increasing loss.

Example:

```text
0%
1%
5%
10%
20%
```

Measure:

- propagation;
- retransmissions;
- decision delay;
- false failures;
- convergence.

---

# 14. EXP-08 — Performance Benchmarking

Performance should be measured under three operating states.

## State A — Inactive security workload

```text
normal machine
low event rate
```

Purpose:

Measure baseline overhead.

---

## State B — Normal workload

Run representative workloads:

```text
HTTP server
containerized services
normal network traffic
filesystem activity
```

Purpose:

Measure realistic steady-state overhead.

---

## State C — High event load

Generate controlled high event rates.

Purpose:

Measure:

- throughput;
- CPU saturation;
- memory growth;
- event loss;
- queue backpressure.

---

# 15. Required Performance Metrics

## 15.1 Event throughput

```text
events_processed / second
```

Measure:

```text
input events
processed events
dropped events
```

---

## 15.2 Local detection latency

```text
kernel event
     ↓
agent decision
```

Measure:

```text
median
p95
p99
maximum
```

---

## 15.3 Evidence propagation latency

```text
Node A assertion
       ↓
Node B receives
```

Again collect:

```text
median
p95
p99
maximum
```

---

## 15.4 Distributed decision latency

```text
first supporting observation
        ↓
decision committed
```

---

## 15.5 Enforcement latency

```text
policy/action committed
        ↓
kernel enforcement observed
```

---

## 15.6 CPU overhead

Measure separately:

```text
baseline Linux host CPU
K-MeshShield active CPU
difference
```

Report both:

```text
absolute CPU utilization
percentage overhead relative to baseline
```

---

## 15.7 Memory overhead

Measure:

- agent RSS;
- eBPF map memory;
- auxiliary processes;
- persistent state.

---

## 15.8 Network overhead

Measure:

```text
security messages/sec
bytes/sec
bytes/event
bytes/assertion
```

---

# 16. Do Not Invent Performance Targets Before Baseline Measurement

A critical rule:

> **K-MeshShield shall not claim an arbitrary target such as "<50 μs" or "<12% overhead" merely because an earlier conceptual document mentioned it.**

The original blueprint proposed aggressive performance targets, but those targets are hypotheses, not established facts. fileciteturn0file0L155-L166

The correct sequence is:

```text
Build baseline
    ↓
Measure system
    ↓
Identify bottlenecks
    ↓
Set realistic target
    ↓
Optimize
    ↓
Re-measure
```

This prevents benchmark numbers from becoming marketing claims.

---

# 17. Baseline Systems

The evaluation should compare K-MeshShield against components that represent the current ecosystem.

The project should not attempt to claim it replaces all of them.

## Baseline B1 — No security agent

Purpose:

Measure pure application/system overhead.

---

## Baseline B2 — Local runtime-security detector

A representative runtime-security system may be used for comparison of:

- event visibility;
- local detection latency;
- resource overhead.

Examples that may be considered include Falco or Tetragon, subject to exact version and configuration documentation.

---

## Baseline B3 — Kubernetes/Cilium-style policy control

Useful when evaluating:

- network restriction;
- policy propagation;
- cluster control-plane dependency;
- enforcement semantics.

---

## Baseline B4 — Centralized response architecture

Construct a controlled reference architecture:

```text
Node agents
    ↓
central coordinator
    ↓
decision
    ↓
policy distribution
```

This is important because the primary research comparison is not:

```text
K-MeshShield vs product X
```

but:

```text
distributed evidence/containment
vs
centralized security coordination
```

---

# 18. Comparison Dimensions

| Dimension | Centralized reference | K-MeshShield |
|---|---|---|
| Local detection | Yes | Yes |
| Local containment | Possible | Required |
| Distributed evidence | Central aggregation | Peer propagation |
| Central dependency | Yes | Reduced for defined functions |
| Evidence authentication | Design dependent | Required |
| Compromised-node consideration | Varies | Explicit |
| Partition behavior | Usually centralized failure-sensitive | Explicitly evaluated |
| Global action authorization | Central | Distributed/defined authority model |
| Auditability | Yes | Required |
| Kernel enforcement | Depends on implementation | Required for target path |

The table is conceptual and must be backed by actual implemented benchmark configurations.

---

# 19. Security Accuracy Metrics

K-MeshShield should not be evaluated only by "alerted or not."

Use:

## True Positive

The system correctly identifies a defined malicious test scenario.

---

## False Positive

The system flags an allowed activity as malicious.

---

## False Negative

The system fails to identify a defined test attack within the documented detection scope.

---

## Detection Rate

```text
TP / (TP + FN)
```

---

## False Positive Rate

```text
FP / (FP + TN)
```

Use these only where the experiment setup creates a meaningful labeled population.

Do not manufacture statistical certainty from tiny demonstration counts.

---

# 20. Containment Metrics

## Containment Success Rate

```text
successful intended containment
--------------------------------
attempted containment scenarios
```

---

## Unauthorized Action Rate

Most important for distributed containment.

```text
unauthorized high-impact actions
--------------------------------
high-impact action attempts
```

Desired direction:

```text
→ 0
```

---

## Duplicate Action Rate

A replayed or duplicated assertion must not cause repeated destructive action.

Desired:

```text
0 duplicate high-impact executions
```

---

# 21. Distributed Integrity Metrics

## Evidence acceptance correctness

Measure:

```text
valid evidence accepted
invalid evidence rejected
```

---

## Replay rejection

```text
replayed messages rejected
--------------------------
replayed messages attempted
```

---

## Tamper rejection

```text
tampered assertions rejected
----------------------------
tampered assertions attempted
```

---

## State convergence

After network recovery:

```text
Nodes with intended common state
--------------------------------
participating nodes
```

The experiment must define which state is expected to converge and which state is intentionally local.

---

# 22. Fault-Resilience Metrics

The following measurements should be collected:

| Metric | Meaning |
|---|---|
| MTTD | Mean time to detection |
| MTTC | Mean time to containment |
| Recovery time | Time to return to intended state |
| Availability | Security service availability |
| Evidence loss | Evidence that could not be recovered/processed |
| Decision degradation | Increase in decision latency under faults |
| State divergence duration | Time nodes remain intentionally inconsistent |
| Restart recovery | Time to recover after agent restart |

These metrics should be reported with the test conditions, not as isolated numbers.

---

# 23. Research Questions

The final research direction should be built around explicit questions.

## RQ-01

**Can distributed security evidence improve response continuity when centralized control or connectivity is degraded?**

### Variables

- network availability;
- node count;
- event severity;
- topology.

### Outcome

- local containment success;
- global decision availability;
- response latency.

---

## RQ-02

**How much overhead is introduced by distributing security assertions compared with local-only enforcement?**

### Variables

- event rate;
- assertion size;
- number of peers;
- network latency.

### Outcome

- CPU;
- memory;
- network;
- latency.

---

## RQ-03

**Can authenticated evidence be separated effectively from authority to trigger high-impact actions?**

### Variables

- number of supporting nodes;
- conflicting evidence;
- malicious node percentage.

### Outcome

- correct actions;
- unauthorized actions;
- delayed actions.

---

## RQ-04

**How does K-MeshShield behave under network partition and subsequent recovery?**

### Variables

- partition duration;
- percentage of disconnected nodes;
- message delay/loss.

### Outcome

- local security availability;
- state convergence;
- false global decisions.

---

## RQ-05

**What is the trade-off between stronger distributed agreement and security-response latency?**

This becomes relevant if later levels introduce CRDTs, quorum logic, or consensus.

---

# 24. Hypotheses

The following are research hypotheses, not guaranteed results.

## H1

A locally autonomous security mechanism can maintain useful containment even when centralized coordination is temporarily unavailable.

---

## H2

Distributing compact security assertions rather than raw kernel events can reduce network overhead substantially while preserving the information required for higher-level correlation.

---

## H3

Separating evidence submission from authorization of high-impact security actions can reduce the impact of compromised security nodes.

---

## H4

Stronger distributed agreement mechanisms improve confidence in global actions at the cost of additional latency and communication.

---

# 25. Hypothesis Testing Method

Each hypothesis shall follow:

```text
Hypothesis
    ↓
Independent variables
    ↓
Controlled test environment
    ↓
Measurements
    ↓
Repeated trials
    ↓
Statistical summary
    ↓
Interpretation
    ↓
Accept / reject / inconclusive
```

The project shall permit the outcome:

```text
INCONCLUSIVE
```

A negative or inconclusive result is preferable to an unsupported claim.

---

# 26. Repeatability Requirements

Every major experiment must record:

- git commit;
- operating-system version;
- kernel version;
- CPU architecture;
- node count;
- CPU/memory allocation;
- K-MeshShield configuration;
- network conditions;
- workload;
- attack script/version;
- timestamp;
- experiment duration;
- raw metrics;
- derived metrics.

---

# 27. Experiment Naming Convention

Use:

```text
EXP-<family>-<number>
```

Examples:

```text
EXP-02-01
EXP-05-03
EXP-07-04
```

Each experiment should have:

```text
ID
Objective
Environment
Prerequisites
Procedure
Expected result
Measurements
Pass criteria
Evidence
Observations
Conclusion
```

---

# 28. Level-3 Evaluation Panel Demonstration

Level 3 should use a carefully controlled scenario.

## Demo topology

```text
                 K-MeshShield Dashboard
                          │
                          ▼
                  ┌─────────────┐
                  │ Coordinator │
                  └──────┬──────┘
                         │
        ┌────────────────┼────────────────┐
        ▼                ▼                ▼
     Node A            Node B            Node C
     Linux             Linux              Linux
     eBPF              eBPF               eBPF
```

At least one node should preferably be a separate physical/virtual Linux host so the network interaction is demonstrably real.

---

## Demo sequence

### Step 1 — Normal state

Display:

```text
3 healthy nodes
0 active incidents
normal state
```

---

### Step 2 — Start workload

Launch a controlled test application.

---

### Step 3 — Trigger attack

Run one pre-approved attack simulation.

Examples:

- unexpected shell execution;
- sensitive test credential access;
- unauthorized network connection.

No destructive or real credential theft is needed.

---

### Step 4 — Kernel observation

Show:

```text
real process
        ↓
real kernel event
        ↓
eBPF
```

---

### Step 5 — Local action

Show:

```text
suspicious process
        ↓
local containment
```

The process/workload must actually be restricted.

---

### Step 6 — Evidence creation

Show:

```text
security assertion
+
node identity
+
timestamp
+
evidence metadata
+
signature
```

---

### Step 7 — Distributed propagation

Show:

```text
Node A
   ↓
Node B
Node C
```

---

### Step 8 — Correlated evidence

Introduce supporting evidence from one or more additional nodes.

---

### Step 9 — Distributed decision

Show the security decision with an explanation of:

- evidence received;
- evidence accepted/rejected;
- action authority;
- resulting state.

---

### Step 10 — Global or scoped containment

Execute the defined approved response.

---

### Step 11 — Recovery

Restore normal state and show audit trail.

---

# 29. Panel Demonstration Rule

The dashboard is **supporting evidence**, not the primary proof.

A panel member should be able to inspect:

```text
Linux process
Linux kernel
K-MeshShield agent
network messages
policy/action logs
actual enforcement
```

without depending on visual animation.

---

# 30. Level-3 Acceptance Criteria

Level 3 is passed only if all critical conditions are satisfied.

### AC-L3-01

At least one real Linux node executes the eBPF security path.

### AC-L3-02

A real workload generates the observed event.

### AC-L3-03

At least one real security enforcement action occurs.

### AC-L3-04

At least three K-MeshShield nodes communicate using the implemented protocol.

### AC-L3-05

At least one signed security assertion is transmitted and validated.

### AC-L3-06

A forged or altered assertion is rejected.

### AC-L3-07

A replayed assertion does not cause duplicate high-impact action.

### AC-L3-08

The system demonstrates local action independently of global coordination.

### AC-L3-09

The system demonstrates the distributed evidence path.

### AC-L3-10

All critical actions appear in an auditable record.

### AC-L3-11

The demonstration can be reproduced from documented setup instructions.

### AC-L3-12

The panel can distinguish the real security mechanism from dashboard visualization.

---

# 31. Level-4 Validation Standard

Level 4 should move from:

```text
"Can we demonstrate it?"
```

to:

```text
"Can we characterize it?"
```

Required evidence should include:

- repeated trials;
- multiple workloads;
- multiple attack scenarios;
- resource benchmarks;
- network fault experiments;
- node failure experiments;
- adversarial-message experiments;
- recovery measurements;
- baseline comparisons;
- architecture limitations.

---

# 32. Minimum Level-4 Experiment Matrix

| Category | Minimum scenario count |
|---|---:|
| Functional | 10 |
| eBPF/kernel | 8 |
| Local security | 10 |
| Communication | 8 |
| Evidence integrity | 8 |
| Distributed decisions | 10 |
| Network faults | 8 |
| Node faults | 5 |
| Performance configurations | 12 |
| Adversarial scenarios | 10 |
| Reproducibility runs | 3+ per major benchmark |

These are planning minima, not a claim that any particular number automatically establishes research validity.

---

# 33. Benchmark Repetition

For timing benchmarks:

- warm up the system;
- discard startup artifacts;
- run multiple repetitions;
- report median;
- report p95/p99 where meaningful;
- record outliers;
- keep configuration constant between comparisons.

For throughput:

- measure several event rates;
- identify saturation;
- report dropped events.

For fault experiments:

- repeat both with and without the fault.

---

# 34. Performance Experiment Example

## Experiment

Compare:

```text
Baseline
vs
K-MeshShield local monitoring
vs
K-MeshShield + distributed evidence
vs
K-MeshShield + distributed evidence + enforcement
```

### Variables

- events/sec;
- node count;
- message size;
- network latency.

### Measurements

```text
CPU %
RAM
events/sec
median latency
p95 latency
network bytes/sec
```

### Goal

Quantify the incremental cost of each layer.

This is much more useful than reporting only one overall benchmark.

---

# 35. Scalability Plan

The project shall scale in stages.

```text
3 nodes
 ↓
4 nodes
 ↓
6 nodes
 ↓
10 nodes
 ↓
20 simulated/virtual nodes
```

The exact upper limit depends on available hardware.

The team shall distinguish:

```text
Physical-node scalability
Virtual-node scalability
Application-event scalability
```

These are not interchangeable.

---

# 36. Heterogeneous Hardware Experiment

Because K-MeshShield is designed for heterogeneous infrastructure, Level 4 should ideally include:

```text
Apple Silicon Linux VM
        +
Raspberry Pi ARM64
        +
x86_64 Linux VM/cloud node
```

Record:

- architecture;
- kernel;
- CPU;
- event rate;
- overhead;
- response latency.

This experiment should answer whether the security protocol remains operational across different CPU architectures and machine classes.

---

# 37. Attack Catalogue Validation Mapping

The DOC-06 attack catalogue should map into experiments.

Example:

| Attack type | Validation family |
|---|---|
| Process abuse | EXP-02 / EXP-03 |
| Sensitive-file access | EXP-02 / EXP-03 |
| Network abuse | EXP-02 / EXP-03 |
| Replay | EXP-05 |
| Tampering | EXP-05 |
| Impersonation | EXP-05 |
| False evidence | EXP-06 |
| Malicious security node | EXP-06 / EXP-09 |
| Partition | EXP-07 |
| Flooding | EXP-07 / EXP-08 / EXP-09 |
| Node failure | EXP-07 |
| Recovery | EXP-07 |

---

# 38. EXP-09 — Adversarial Evaluation

This family tests the security mesh itself.

## A-01 — Forged identity

Attacker attempts to appear as another node.

Expected:

```text
rejected
```

---

## A-02 — Modified valid message

Expected:

```text
signature failure
```

---

## A-03 — Replay

Expected:

```text
duplicate/replayed message rejected
```

---

## A-04 — Fake attack report

One node emits intentionally false evidence.

Expected:

```text
evidence may be recorded,
but high-impact action follows defined trust rules
```

---

## A-05 — Message flooding

One node attempts to send excessive assertions.

Measure:

- queue growth;
- CPU;
- memory;
- other-node impact;
- rate limiting;
- system availability.

---

## A-06 — Malicious node restart

Node repeatedly disconnects/reconnects.

Measure:

- identity handling;
- state recovery;
- duplicate messages;
- trust-state changes.

---

# 39. EXP-10 — Reproducibility

A clean machine shall be able to execute:

```text
clone repository
        ↓
install prerequisites
        ↓
build
        ↓
deploy testbed
        ↓
run experiment
        ↓
collect results
```

A reproducibility package should contain:

```text
scripts/
configs/
attack-scenarios/
benchmarks/
experiment-runner/
result-parser/
dashboard/
documentation/
```

---

# 40. Result Storage

Results should be stored in a structured format.

Recommended:

```text
experiments/
├── EXP-02-01/
│   ├── config.json
│   ├── raw.json
│   ├── stdout.log
│   ├── stderr.log
│   └── summary.md
│
├── EXP-08-01/
│   ├── config.json
│   ├── raw.csv
│   ├── metrics.json
│   └── summary.md
```

Never store only screenshots of benchmark results.

---

# 41. Visualization

Dashboard/plots should show:

### Security

- event timeline;
- attack graph;
- active assertions;
- containment status.

### Distributed system

- node topology;
- message flow;
- state versions;
- peer health.

### Performance

- latency;
- CPU;
- memory;
- throughput;
- network volume.

### Reliability

- partition interval;
- recovery;
- state convergence.

---

# 42. Required Benchmark Charts

At minimum:

1. Detection latency distribution
2. Propagation latency distribution
3. Decision latency distribution
4. CPU overhead vs event rate
5. Memory overhead vs event rate
6. Network overhead vs assertion rate
7. Response time under packet loss
8. Response time under network delay
9. Recovery time after node failure
10. Detection/false-positive summary
11. Unauthorized-action count
12. State convergence time

---

# 43. Statistical Reporting

Results should distinguish:

```text
average
median
p95
p99
standard deviation
sample count
```

when appropriate.

Do not report an average without sample count.

Example:

```text
Detection latency:
median = 4.8 ms
p95 = 8.2 ms
p99 = 13.7 ms
n = 1000
```

---

# 44. Security Success Criteria

The following are directional goals.

## Mandatory Level-3 goals

- valid security evidence is accepted;
- invalid/tampered evidence is rejected;
- replay does not create duplicate high-impact action;
- local containment works;
- distributed evidence transmission works;
- unauthorized global action is prevented in the defined test;
- audit trail is generated.

---

## Level-4 improvement targets

The team should aim to minimize:

```text
false negatives
false positives
event loss
unauthorized actions
duplicate actions
recovery time
resource overhead
```

Exact numerical targets should be set after baseline measurements.

---

# 45. Research Contribution Assessment

At the end of Level 4, the team shall evaluate whether the project supports one of three outcomes.

## Outcome A — Engineering contribution

The system is useful as:

> A functioning experimental distributed runtime-security platform.

---

## Outcome B — Research prototype

The experiments reveal a measurable trade-off or behavior worthy of formal analysis.

Examples:

```text
partition-aware response trade-off
evidence propagation cost
trust-vs-latency trade-off
distributed action authorization model
```

---

## Outcome C — Publishable research direction

A deeper literature review plus strong experiments identify:

- a specific gap;
- a defined novelty claim;
- measurable advantage;
- strong limitations analysis.

The project shall not label itself "publishable" until these conditions exist.

---

# 46. Enhancement Policy

Enhancements are **not automatically added because they sound impressive**.

An enhancement is admitted only when:

1. Level-3 acceptance criteria are complete;
2. Level-4 critical path is not endangered;
3. documentation is updated;
4. a test strategy exists;
5. the feature directly improves research or engineering value.

---

# 47. Considerable Enhancement Catalogue

## E-01 — CRDT Security State

### Goal

Provide convergent distributed security knowledge.

### Value

Tests eventual consistency under partition.

### Research potential

State convergence and security responsiveness.

---

## E-02 — Quorum-Based High-Impact Actions

### Goal

Require defined peer support before certain global containment actions.

### Value

Reduces the authority of a single potentially compromised node.

---

## E-03 — Byzantine Security-Node Model

### Goal

Explicitly model malicious security agents.

### Value

Moves the project from fault tolerance toward adversarial distributed security.

---

## E-04 — Adaptive Trust Scores

### Goal

Track node behavior over time.

### Possible inputs

- evidence accuracy;
- message behavior;
- uptime;
- validation history;
- policy violations.

### Risk

Trust scoring can become a new attack surface and must be evaluated carefully.

---

## E-05 — Partition-Aware Security Mode

### Goal

Define different actions when the cluster is disconnected.

Example:

```text
CONNECTED
→ normal distributed policy

PARTITIONED
→ local-only enforcement + restricted global actions

RECOVERING
→ reconcile + validate + restore
```

---

## E-06 — Cross-Cluster Federation

```text
Cluster A
    ↕
K-MeshShield Federation
    ↕
Cluster B
```

Potential use:

- multi-cluster security evidence;
- data-center coordination;
- edge federation.

---

## E-07 — Formal Verification

Potential tools:

- TLA+;
- model checking;
- SMT-based state validation.

Use only for a clearly bounded state machine.

---

## E-08 — Kubernetes Operator

Turn K-MeshShield into a Kubernetes-native package.

Potential components:

```text
CRD
Controller
DaemonSet
Policy resources
Status objects
```

---

## E-09 — Advanced Attack Graph

Convert assertions into:

```text
Initial access
      ↓
Execution
      ↓
Credential access
      ↓
Lateral movement
      ↓
Persistence
```

This is particularly useful for demonstration and investigation.

---

## E-10 — ML-Assisted Correlation

Only consider after rule-based correlation is stable.

The ML system should never silently replace deterministic security enforcement in the core Level-3 path.

---

# 48. Enhancement Priority Matrix

| Enhancement | Engineering value | Research value | Difficulty | Priority |
|---|---:|---:|---:|---:|
| CRDT state | High | High | High | P1 |
| Quorum actions | High | High | Medium | P1 |
| Byzantine model | Very high | Very high | Very high | P1 |
| Adaptive trust | High | High | High | P2 |
| Partition mode | Very high | High | Medium | P1 |
| Cross-cluster | Medium | High | High | P3 |
| Formal verification | Medium | Very high | High | P2 |
| Kubernetes operator | High | Medium | Medium | P2 |
| Attack graph | High | Medium | Medium | P2 |
| ML correlation | Medium | High | High | P3 |

Priority is contingent on core-system completion.

---

# 49. Enhancement Time Budget

Enhancements should consume only surplus schedule.

Recommended rule:

```text
Available spare time
        ↓
50% research/architecture enhancement
30% reliability/hardening
20% presentation/documentation
```

This prevents a visually impressive feature from taking priority over reliability.

---

# 50. Project Completion Decision Tree

```text
Level 3 complete?
      │
     NO
      │
      └── Continue core implementation

      YES
      │
      ▼
Critical Level-4 experiments complete?
      │
     NO
      │
      └── Continue validation

      YES
      │
      ▼
Time remaining?
      │
     NO
      │
      └── Freeze + document + present

      YES
      │
      ▼
Choose highest-value enhancement
      │
      ▼
Implement
      │
      ▼
Test
      │
      ▼
Benchmark
      │
      ▼
Document
```

---

# 51. Validation Schedule

## Weeks 1–2

- establish test harness;
- establish baseline measurements;
- validate Linux/eBPF instrumentation;
- create experiment scripts.

---

## Weeks 3–4

- local detection;
- local enforcement;
- event normalization;
- initial security scenarios.

---

## Weeks 5–6

- node communication;
- authentication;
- signed assertions;
- replay/tampering tests.

---

## Weeks 7–8

- distributed evidence;
- decision engine;
- multi-node containment;
- dashboard evidence.

---

## Weeks 9–10

- partition tests;
- node failure;
- recovery;
- fault injection.

---

## Weeks 11–12

- performance benchmarks;
- baseline comparison;
- Level-3 demonstration freeze.

---

## Weeks 13–16+

If continuing toward Level 4:

- larger test matrix;
- heterogeneous hardware;
- adversarial node experiments;
- repeated benchmark campaigns;
- research analysis.

---

# 52. Three-Person Team Validation Allocation

## Member A — Kernel / Security

Responsible for:

- eBPF instrumentation;
- kernel events;
- local enforcement;
- attack scenarios;
- security measurements.

---

## Member B — Distributed Systems

Responsible for:

- peer communication;
- identity;
- evidence propagation;
- distributed state;
- partition/failure experiments.

---

## Member C — Platform / Evaluation

Responsible for:

- API;
- dashboard;
- testbed orchestration;
- benchmark harness;
- experiment automation;
- result visualization;
- reproducibility packaging.

All members must understand the complete security flow.

No component may become a single-person "black box."

---

# 53. Evidence Package for Final Evaluation

The final repository should contain:

```text
artifacts/
├── architecture/
├── source/
├── eBPF/
├── deployment/
├── attacks/
├── experiments/
├── benchmarks/
├── dashboards/
├── screenshots/
├── videos/
└── reports/
```

The exact file layout may evolve with implementation.

---

# 54. Final Evaluation Report Structure

The final experimental report should follow:

```text
1. Problem
2. Existing systems
3. K-MeshShield motivation
4. Threat model
5. Architecture
6. Implementation
7. Experimental methodology
8. Security experiments
9. Distributed-system experiments
10. Performance experiments
11. Fault experiments
12. Baseline comparison
13. Results
14. Limitations
15. Research interpretation
16. Enhancements
17. Future work
18. Conclusion
19. Reproducibility appendix
```

---

# 55. What We Must Never Claim Without Evidence

The team shall not claim:

- production readiness;
- enterprise-grade protection;
- complete zero-day detection;
- protection against every attack;
- Byzantine fault tolerance unless actually implemented and tested;
- formal verification unless a formal model has been created and checked;
- better performance than a named system unless directly benchmarked;
- research novelty without literature verification;
- universal partition tolerance;
- universal compatibility across Linux distributions or kernels;
- "real-time" performance merely because the system reacts quickly in one demo.

---

# 56. What a Strong Successful Result Looks Like

A strong Level-3 result is:

```text
A real Linux workload
        ↓
real kernel behavior
        ↓
real eBPF observation
        ↓
real K-MeshShield assertion
        ↓
real cryptographic validation
        ↓
real peer-to-peer communication
        ↓
real distributed decision
        ↓
real enforcement
        ↓
real audit evidence
```

A strong Level-4 result goes further:

```text
Same system
+
controlled attack matrix
+
fault injection
+
performance measurements
+
baseline comparison
+
repeated trials
+
reproducible experiments
+
limitations analysis
```

---

# 57. Final Validation Standard

K-MeshShield shall be considered a **real working experimental system** only when:

1. Linux kernel interaction is real.
2. eBPF observation is real.
3. At least one security action is genuinely enforced.
4. Multiple nodes genuinely communicate.
5. Security assertions are authenticated.
6. Invalid evidence is rejected.
7. Replay is controlled.
8. Distributed decisions follow explicit authority rules.
9. Node/network faults are tested.
10. The complete path is repeatable.
11. Results are measurable.
12. Claims remain inside the demonstrated scope.

---

# 58. Coordinator Approval Checklist

Before approving the project as ready for final implementation, the coordinator should be able to answer "yes" to:

- Is the security problem clearly defined?
- Is the distinction from existing runtime-security tooling documented?
- Is the research question measurable?
- Is the Level-3 deliverable achievable within the academic schedule?
- Is there a working Linux/eBPF path?
- Is the Mac's role clearly defined?
- Is the Raspberry Pi role clear?
- Is the distributed system testable with available hardware?
- Are security claims bounded?
- Are attack experiments safe and controlled?
- Are performance metrics defined?
- Are comparison baselines defined?
- Is there an early-completion enhancement path?
- Can the project still succeed if Level 5 research ideas are not completed?

---

# 59. Final Status Gates

## Gate V0 — Validation Infrastructure Ready

Required:

- test harness;
- metrics collection;
- logging;
- baseline machine;
- experiment naming;
- reproducibility script.

---

## Gate V1 — Local Security Proven

Required:

- real eBPF events;
- local detection;
- local containment;
- audit trail.

---

## Gate V2 — Distributed Security Proven

Required:

- ≥3 nodes;
- authenticated communication;
- evidence propagation;
- evidence validation;
- distributed decision.

---

## Gate V3 — Evaluation Demonstration Proven

Required:

- repeatable end-to-end attack scenario;
- real enforcement;
- distributed evidence;
- panel-visible architecture;
- documented reproduction.

---

## Gate V4 — Experimental System Proven

Required:

- fault experiments;
- performance experiments;
- baseline comparison;
- adversarial evaluation;
- heterogeneous testbed;
- result analysis.

---

## Gate V5 — Research Extension

Optional:

- new mechanism;
- formal model;
- stronger fault assumptions;
- stronger adversarial model;
- publication-grade evaluation.

---

# 60. Final Principle

The project's validation strategy is summarized by one rule:

> **K-MeshShield must be demonstrated from the kernel upward, not from the dashboard downward.**

The strongest demonstration is therefore not:

```text
"Look at our dashboard."
```

It is:

```text
"Here is a real Linux process.
Here is the kernel event it generated.
Here is the eBPF observation.
Here is the authenticated evidence.
Here is the message arriving at another machine.
Here is the distributed decision.
Here is the actual enforcement.
Here is the audit trail.
Here are the measurements.
Here is the experiment that reproduced it."
```

That is the standard required for the project to credibly progress from a student prototype to a serious experimental security system.