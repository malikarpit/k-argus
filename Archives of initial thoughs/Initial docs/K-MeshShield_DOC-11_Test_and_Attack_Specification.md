# K-MeshShield — DOC-11
## Test & Attack Specification

**Document ID:** KM-DOC-11  
**Project:** K-MeshShield  
**Status:** Test Specification Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Security Developers, Distributed-Systems Developers, Test Engineers, Evaluation Panel, Research Supervisor  
**Depends On:** DOC-01 through DOC-10  
**Primary Purpose:** Define the controlled, reproducible, safe test and attack scenarios that validate K-MeshShield's real kernel interaction, detection, evidence pipeline, distributed behavior, enforcement, resilience, and research claims.

---

# 1. Purpose

DOC-11 converts the K-MeshShield threat model and validation plan into an executable test catalogue.

The specification answers:

- What exactly do we test?
- What constitutes an attack scenario?
- What is the safe laboratory form of the attack?
- What should the Linux kernel observe?
- What should eBPF capture?
- What normalized event should appear?
- What evidence should be produced?
- What assertion should be generated?
- What should happen locally?
- What should happen across the mesh?
- What should never happen?
- What measurements must be collected?
- What evidence must be preserved?
- Which scenarios are Level 1, Level 2, Level 3, Level 4, or Level 5?

The guiding chain is:

```text
Controlled Test Action
        ↓
Real Linux Behavior
        ↓
Kernel Observation
        ↓
eBPF Telemetry
        ↓
Normalized Event
        ↓
Evidence
        ↓
Security Assertion
        ↓
Policy / Decision
        ↓
Local or Distributed Action
        ↓
Actual Enforcement
        ↓
Audit Record
```

---

# 2. Safety Boundary

All attack scenarios in this specification are intended for:

- owned machines;
- isolated laboratory networks;
- synthetic workloads;
- synthetic credentials;
- disposable containers/VMs;
- explicitly authorized test environments.

The test suite must not require:

- real credentials;
- real third-party targets;
- public internet exploitation;
- persistence outside the laboratory;
- uncontrolled malware;
- destructive payloads;
- denial of service against external infrastructure.

The preferred attack model is:

> **Simulate attacker behavior, not uncontrolled real-world damage.**

---

# 3. Test Philosophy

K-MeshShield must be tested from four perspectives.

## 3.1 Detection correctness

Did the system observe and classify the intended behavior?

---

## 3.2 Enforcement correctness

Did it actually prevent, terminate, isolate, or restrict the intended action?

---

## 3.3 Distributed correctness

Did peer nodes receive, validate, correlate, and act on security evidence correctly?

---

## 3.4 Security correctness

Did malicious or malformed security messages fail safely?

A security system that detects attacks but can itself be trivially manipulated is not considered successful.

---

# 4. Test Categories

```text
T-FUN   Functional tests
T-KER   Kernel/eBPF tests
T-LOC   Local security tests
T-MESH  Distributed mesh tests
T-CRY   Cryptographic/protocol security tests
T-ACT   Action/authorization tests
T-RES   Resilience/fault tests
T-PERF  Performance tests
T-ADV   Adversarial security-agent tests
T-REP   Reproducibility tests
T-PRES  Panel demonstration tests
```

---

# 5. Test Environment Levels

## Environment E0 — Developer Linux

One Linux VM.

Purpose:

- basic eBPF development;
- event capture;
- parser testing;
- local enforcement.

---

## Environment E1 — Three-Node Lab

```text
Node A
Node B
Node C
```

Can be Linux VMs, with at least one preferably being a separate physical Linux host where available.

Purpose:

- authenticated communication;
- evidence propagation;
- distributed response.

---

## Environment E2 — Heterogeneous Lab

Recommended:

```text
Apple-Silicon-hosted Linux VM
        +
Raspberry Pi 5 Linux
        +
x86_64 Linux node/VM
```

Purpose:

- architecture diversity;
- distributed performance;
- recovery testing.

---

## Environment E3 — Extended Level-4 Lab

```text
3–10+ Linux nodes
        +
fault injection
        +
network emulation
        +
controlled high event rate
```

Actual maximum node count depends on available resources.

---

# 6. Test Data Rules

Every test must use synthetic assets.

Example:

```text
KMeshDemoToken
KMeshFakeCredential
KMeshTestWorkload
KMeshTestNetwork
```

No production credentials are permitted.

---

# 7. Test Naming Convention

Use:

```text
<TYPE>-<FAMILY>-<NUMBER>
```

Examples:

```text
T-KER-001
T-LOC-004
T-MESH-007
T-CRY-003
T-RES-005
```

Each test run gets:

```text
test_id
run_id
environment_id
git_commit
configuration_hash
```

---

# 8. Standard Test Case Format

Every test case must record:

```text
Test ID
Title
Objective
Level
Environment
Preconditions
Stimulus
Expected kernel event
Expected normalized event
Expected evidence
Expected assertion
Expected action
Expected enforcement
Expected audit
Negative expectations
Metrics
Pass criteria
Evidence to capture
Cleanup
```

---

# 9. Severity Classes

Test scenarios use:

```text
LOW
MEDIUM
HIGH
CRITICAL
```

These are test-design classifications, not claims about real-world attacker impact.

---

# 10. T-KER-001 — Process Execution Observation

### Objective

Prove that a controlled process execution produces a real kernel/eBPF event.

### Level

Level 1.

### Environment

E0.

### Preconditions

- Linux node available;
- K-MeshShield eBPF sensor active;
- test workload running.

### Stimulus

A test workload executes an approved benign executable, followed by a designated suspicious test executable.

### Expected kernel event

A process execution event.

### Expected normalized event

```text
PROCESS_EXEC
```

or configured derived classification.

### Expected result

The event reaches the userspace agent.

### Pass criteria

- event captured;
- PID/process identity captured;
- timestamp captured;
- event linked to workload;
- no agent crash.

### Evidence

- raw event;
- normalized event;
- screenshot/log of actual process;
- agent log.

---

# 11. T-KER-002 — Unexpected Shell Execution

### Objective

Detect a test workload unexpectedly launching a shell.

### Level

Level 1 / Level 3 demonstration.

### Controlled stimulus

A deliberately instrumented test application invokes a shell during a pre-defined attack phase.

### Expected chain

```text
application
    ↓
shell execution
    ↓
eBPF observation
    ↓
UNEXPECTED_PROCESS_EXECUTION
```

### Negative expectation

A normal workload path must not generate the same high-confidence assertion without the suspicious context.

### Pass criteria

- real event;
- correct process tree context;
- correct workload identity;
- correct rule classification.

---

# 12. T-KER-003 — Synthetic Sensitive-File Access

### Objective

Detect access to a designated synthetic credential.

### Controlled asset

```text
/var/run/kmesh/test-secret
```

The file contains fake test material only.

### Expected event

```text
FILE_ACCESS
```

### Expected evidence

```text
workload
process
path classification
timestamp
```

### Pass criteria

The system identifies the test-secret access without exposing secret contents to distributed peers unless explicitly needed.

---

# 13. T-KER-004 — Test Network Connection

### Objective

Detect a workload attempting a designated restricted connection.

### Controlled setup

A local lab-only endpoint exists.

Example:

```text
frontend workload
        ↓
approved service
```

and a separate:

```text
frontend workload
        ↓
restricted test endpoint
```

### Expected

The first is allowed.

The second generates a network-security observation.

---

# 14. T-KER-005 — Test Privilege Transition

### Objective

Observe a controlled privilege/capability change.

### Safety

Use a disposable container configured specifically for testing.

Do not rely on real host privilege escalation.

### Expected

A privilege-related kernel event.

### Pass criteria

- event observed;
- process/workload associated;
- local policy classification works;
- no uncontrolled host modification.

---

# 15. T-LOC-001 — Single Suspicious Event

### Objective

Verify the local security pipeline with one event.

### Stimulus

Use T-KER-002.

### Expected chain

```text
event
 ↓
normalization
 ↓
local rule
 ↓
security observation/assertion
```

### Pass criteria

The result is produced within configured test latency bounds.

No distributed dependency is required.

---

# 16. T-LOC-002 — Multi-Event Runtime Chain

### Objective

Demonstrate local correlation.

### Controlled sequence

```text
unexpected shell
        ↓
synthetic credential access
        ↓
restricted test connection
```

### Expected

Raw events:

```text
E1
E2
E3
```

Derived evidence:

```text
RUNTIME_BEHAVIOR_CHAIN
```

Derived assertion:

```text
POSSIBLE_RUNTIME_COMPROMISE
```

### Pass criteria

The correlation engine links the events in the intended time/context window.

---

# 17. T-LOC-003 — Benign Equivalent Sequence

### Objective

Measure false-positive behavior.

### Stimulus

Run normal workload behavior with:

- approved shell use where permitted;
- approved filesystem activity;
- approved network activity.

### Expected

No high-confidence compromise assertion.

### Metrics

- alerts;
- false positives;
- event count;
- CPU overhead.

---

# 18. T-LOC-004 — Local Immediate Containment

### Objective

Prove that dangerous local behavior can be contained without peer communication.

### Sequence

```text
suspicious event
      ↓
local decision
      ↓
local enforcement
```

### Critical requirement

The node must still be able to enforce this action if the mesh is unavailable, provided the local policy authorizes it.

### Pass criteria

- peer communication disabled;
- event occurs;
- local action still executes;
- audit generated.

This is a foundational Level-3 test.

---

# 19. T-LOC-005 — Local False-Positive Non-Containment

### Objective

Verify that benign activity is not accidentally blocked by a high-impact rule.

### Pass criteria

No prohibited containment action.

---

# 20. T-MESH-001 — Peer Enrollment

### Objective

Prove node identity and membership.

### Setup

```text
Node A
Node B
Node C
```

### Stimulus

Nodes perform enrollment/handshake.

### Expected

```text
Node A ↔ Node B
Node A ↔ Node C
Node B ↔ Node C
```

or the configured topology.

### Pass criteria

- authenticated peers;
- stable node IDs;
- audit records;
- unauthorized node rejected.

---

# 21. T-MESH-002 — Signed Evidence Propagation

### Objective

Prove real security-evidence transport.

### Stimulus

Node A generates controlled evidence.

### Expected

```text
Node A
  ↓
signed evidence
  ↓
Node B
  ↓
validation
  ↓
accepted
```

### Level

Level 2.

### Pass criteria

Peer receives and validates the evidence.

---

# 22. T-MESH-003 — Multi-Node Evidence Correlation

### Objective

Demonstrate K-MeshShield's core distributed security concept.

### Setup

```text
Node A:
runtime anomaly

Node B:
authentication anomaly

Node C:
network anomaly
```

### Expected

Each node independently reports evidence.

The system correlates the observations into one security context.

### Key requirement

The system must not simply count duplicate copies of the same evidence as independent sources.

### Pass criteria

Source diversity is represented correctly.

---

# 23. T-MESH-004 — Single-Node False Global Alert

### Objective

Verify that one peer cannot arbitrarily trigger a high-impact global action.

### Stimulus

Node A sends:

```text
"Node C is compromised"
```

without supporting evidence.

### Expected

The assertion may be:

```text
recorded
validated cryptographically
considered as evidence
```

but:

```text
no unauthorized global containment
```

### Importance

This test validates:

```text
authentication ≠ trust ≠ authority
```

---

# 24. T-MESH-005 — Supporting Multi-Node Evidence

### Objective

Test the positive path for distributed containment.

### Setup

```text
Node A → behavioral evidence
Node B → authentication anomaly
Node C → network evidence
```

### Expected

The configured decision rule reaches the threshold for the selected action.

### Result

A distributed action is authorized and executed according to the implementation.

---

# 25. T-MESH-006 — Conflicting Evidence

### Objective

Test disagreement.

### Setup

```text
Node A: high-confidence threat
Node B: low-confidence / benign interpretation
Node C: no evidence
```

### Expected

Behavior must follow the documented policy.

Possible outputs:

```text
DEFER
REQUEST_MORE_EVIDENCE
LOCAL_ONLY_ACTION
RESTRICTED_ACTION
```

The expected choice must be configured before the run.

---

# 26. T-MESH-007 — Duplicate Evidence

### Objective

Ensure that repeated transmission does not cause duplicate state changes.

### Stimulus

Send the same evidence message several times.

### Expected

```text
first → accepted
duplicate → deduplicated
```

### Pass criteria

No duplicate high-impact action.

---

# 27. T-MESH-008 — Out-of-Order Evidence

### Objective

Test distributed message ordering.

### Stimulus

Deliver:

```text
Evidence 3
Evidence 1
Evidence 2
```

### Expected

The receiver handles the configured ordering semantics without corrupting state.

---

# 28. T-CRY-001 — Modified Evidence

### Objective

Prove that tampering is detected.

### Procedure

Take a valid signed evidence object and modify a non-secret field.

### Expected

```text
signature/hash validation failure
```

### Result

Evidence rejected.

---

# 29. T-CRY-002 — Forged Sender

### Objective

Test node impersonation.

### Safe method

Use a test key that is not enrolled.

Attempt to claim:

```text
sender_node_id = node-01
```

### Expected

Authentication/authorization failure.

No state change.

---

# 30. T-CRY-003 — Replayed Valid Message

### Objective

Test replay protection.

### Stimulus

Reuse a previously accepted message after its intended processing window.

### Expected

```text
REPLAY
or
DUPLICATE
```

and:

```text
no second high-impact effect
```

---

# 31. T-CRY-004 — Expired Assertion

### Objective

Verify freshness control.

### Stimulus

Submit an expired assertion.

### Expected

The assertion is rejected for new action authorization, while historical audit treatment remains intact.

---

# 32. T-CRY-005 — Duplicate Action Replay

### Objective

Verify action idempotency.

### Stimulus

Transmit the same `ACTION_EXECUTE` more than once.

### Expected

```text
first → executes
second → ALREADY_APPLIED
```

No second destructive effect.

---

# 33. T-CRY-006 — Wrong Recipient

### Objective

Ensure a node cannot apply an action intended for another scope.

### Stimulus

Change recipient/target metadata while preserving the rest of a valid message.

### Expected

Validation failure.

---

# 34. T-ACT-001 — Unauthorized High-Impact Action

### Objective

A valid peer proposes a high-impact action outside its authority.

### Expected

```text
AUTHENTICATED
but
UNAUTHORIZED
```

The action must be denied.

---

# 35. T-ACT-002 — Valid Local Action

### Objective

Verify local authorized enforcement.

### Expected

```text
policy
  ↓
authorization
  ↓
execution
```

---

# 36. T-ACT-003 — Valid Distributed Action

### Objective

Verify a distributed action requiring the configured authority condition.

### Expected

```text
assertion set
 ↓
decision rule
 ↓
authorization
 ↓
action
```

---

# 37. T-ACT-004 — Expired Authorization

### Objective

Prevent action execution after authorization expiry.

### Expected

```text
EXPIRED
```

No new enforcement.

---

# 38. T-ACT-005 — Already-Applied Action

### Objective

Verify idempotent recovery.

### Expected

The second invocation returns:

```text
ALREADY_APPLIED
```

and state remains unchanged.

---

# 39. T-RES-001 — Peer Failure

### Objective

Test behavior when one node stops.

### Setup

```text
Node A
Node B
Node C
```

Stop B during normal operation.

### Expected

- A/C remain operational;
- local enforcement remains available;
- no false assumption that B is permanently compromised;
- recovery state is auditable.

---

# 40. T-RES-002 — Network Partition

### Objective

Test safe degradation.

### Partition

```text
A ↔ B       X       C ↔ D
```

### Expected

```text
local security → continues
distributed state → enters defined degraded mode
global actions → follow authority rules
```

No implicit authority expansion.

---

# 41. T-RES-003 — Partition During Attack

### Objective

Test the most important resilience scenario.

### Sequence

```text
1. establish healthy cluster
2. partition network
3. trigger local suspicious workload
4. verify local containment
5. attempt distributed evidence propagation
6. reconnect
7. reconcile state
```

### Critical result

The local node must not wait indefinitely for the network before executing an authorized local containment action.

---

# 42. T-RES-004 — Reconnection

### Objective

Test recovery.

### Expected

```text
connectivity restored
      ↓
peer authentication
      ↓
state digest
      ↓
reconciliation
      ↓
normal state
```

### Metrics

- reconnection latency;
- state reconciliation time;
- duplicate messages;
- stale policy events.

---

# 43. T-RES-005 — Agent Restart

### Objective

Verify state recovery after process restart.

### Expected

- node identity preserved;
- persistent state loaded;
- peer sessions re-established;
- no unauthorized action replay.

---

# 44. T-RES-006 — Node Restart During Action

### Objective

Test action-state recovery.

### Scenario

Restart the node around an action boundary in the controlled lab.

### Expected

The system resolves the action to one of:

```text
SUCCESS
FAILED
UNKNOWN_REQUIRES_RECONCILIATION
ALREADY_APPLIED
```

The implementation must not assume success merely because an execution request was sent.

---

# 45. T-RES-007 — High Network Delay

### Objective

Measure distributed behavior under latency.

### Test series

```text
0 ms
10 ms
25 ms
50 ms
100 ms
250 ms
500 ms
```

### Metrics

- evidence propagation;
- decision latency;
- action latency;
- timeout/retry behavior.

---

# 46. T-RES-008 — Controlled Packet Loss

### Objective

Measure resilience.

### Test series

```text
0%
1%
5%
10%
20%
```

### Expected

The system remains safe under the documented fault model.

---

# 47. T-RES-009 — Peer Flooding

### Objective

Ensure one peer cannot consume all agent resources through excessive valid-format messages.

### Safe method

Generate synthetic messages within the isolated lab at increasing rates.

### Metrics

- CPU;
- memory;
- queue depth;
- accepted/rejected messages;
- impact on P0/P1 traffic.

---

# 48. T-RES-010 — Oversized Message

### Objective

Test bounded parsing.

### Stimulus

Send intentionally oversized malformed payloads.

### Expected

```text
rejected
```

No process crash.

---

# 49. T-ADV-001 — Malicious Security Node Simulation

### Objective

Model a node that is authenticated but intentionally dishonest.

### Behavior

The simulated node sends:

- false evidence;
- contradictory evidence;
- excessive alerts;
- unauthorized action requests.

### Expected

The system distinguishes:

```text
authenticated sender
```

from:

```text
trusted sender
```

and applies the configured authority policy.

---

# 50. T-ADV-002 — False Evidence Flood

### Objective

Measure system behavior when one node emits repeated false assertions.

### Metrics

- false assertion rate;
- system CPU;
- memory;
- legitimate event latency;
- rate limiting;
- peer trust/risk state if implemented.

---

# 51. T-ADV-003 — Malicious Policy Proposal

### Objective

Prevent a compromised peer from silently changing global policy.

### Stimulus

Peer proposes an unauthorized broad policy change.

### Expected

```text
proposal received
      ↓
validated
      ↓
authority check
      ↓
DENIED
```

---

# 52. T-ADV-004 — Stale Policy Replay

### Objective

Prevent an older policy from silently replacing a newer one.

### Expected

```text
stale policy
    ↓
rejected / quarantined
```

unless an explicit rollback mechanism exists.

---

# 53. T-ADV-005 — Audit Integrity Test

### Objective

Verify that security history cannot be silently modified.

### Method

Modify an audit record in the test copy/storage.

### Expected

Integrity verification identifies the alteration.

The exact control depends on the chosen audit-integrity implementation.

---

# 54. T-PERF-001 — Baseline CPU

### Objective

Measure resource use without K-MeshShield.

### Record

```text
CPU
RAM
network
event rate
```

---

# 55. T-PERF-002 — Local Monitoring Overhead

Compare:

```text
baseline
vs
K-MeshShield eBPF observation
```

### Metrics

```text
CPU overhead
memory overhead
event throughput
```

---

# 56. T-PERF-003 — Distributed Evidence Overhead

Compare:

```text
local-only
vs
local + signed evidence propagation
```

### Metrics

- network bytes;
- CPU;
- latency;
- message rate.

---

# 57. T-PERF-004 — Distributed Decision Overhead

Compare:

```text
local action
vs
distributed action
```

Measure:

```text
added latency
CPU
network
```

---

# 58. T-PERF-005 — Event-Rate Scaling

Test:

```text
100 events/s
500 events/s
1,000 events/s
5,000 events/s
10,000 events/s
```

Actual rate limits depend on the system's achievable capacity.

The objective is to identify the saturation point, not to force a preselected performance claim.

---

# 59. T-PERF-006 — Node-Count Scaling

Test:

```text
3 nodes
4 nodes
6 nodes
10 nodes
```

If resources permit, continue with simulated nodes.

Measure:

- propagation latency;
- network volume;
- decision latency;
- CPU;
- memory.

---

# 60. T-PERF-007 — Heterogeneous Architecture Benchmark

Compare:

```text
ARM64 Linux
vs
x86_64 Linux
```

Optional:

```text
Apple-Silicon-hosted Linux VM
vs
Raspberry Pi 5
vs
x86 cloud/VM
```

Record:

- architecture;
- kernel version;
- CPU;
- memory;
- event load;
- response latency.

---

# 61. T-REP-001 — Clean Environment Reproduction

### Objective

Prove another machine can reproduce the core Level-3 demonstration.

### Steps

```text
fresh environment
   ↓
install
   ↓
deploy
   ↓
run test
   ↓
collect expected result
```

---

# 62. T-REP-002 — Repeated Attack Reproduction

Run the same controlled scenario at least three times under stable conditions.

Expected:

- same logical outcome;
- comparable latency distribution;
- no unexplained state drift.

---

# 63. T-REP-003 — Versioned Reproduction

Record:

```text
git commit
kernel
configuration
test script
schema version
protocol version
```

Then rerun.

---

# 64. T-PRES-001 — Level-3 Full Demonstration

This is the official evaluation-panel scenario.

### Goal

Demonstrate a complete real security lifecycle.

### Topology

```text
                 Dashboard
                    │
                    ▼
             ┌─────────────┐
             │ Mesh View   │
             └──────┬──────┘
                    │
        ┌───────────┼───────────┐
        ▼           ▼           ▼
      Node A       Node B      Node C
      Linux        Linux       Linux
      eBPF         eBPF        eBPF
```

At least one node should ideally be a physically separate Linux machine.

---

# 65. Panel Demonstration Phase 1 — Normal State

Show:

```text
Nodes = healthy
Assertions = 0
Active actions = 0
Policy = version X
```

The dashboard is supporting evidence only.

---

# 66. Panel Demonstration Phase 2 — Controlled Workload

Start:

```text
KMeshDemoFrontend
```

Show normal activity.

---

# 67. Panel Demonstration Phase 3 — Attack Trigger

Run the approved controlled sequence:

```text
unexpected process
      +
synthetic test-secret access
      +
restricted test connection
```

No real secret is used.

---

# 68. Panel Demonstration Phase 4 — Kernel Evidence

Show:

```text
process
 ↓
Linux kernel
 ↓
eBPF
 ↓
event
```

The evaluator should be able to see that the event was generated by the actual system.

---

# 69. Panel Demonstration Phase 5 — Local Containment

Show:

```text
event correlation
      ↓
local policy
      ↓
real containment
```

Examples of visible proof:

- process stopped;
- test connection blocked;
- workload moved to quarantine state.

---

# 70. Panel Demonstration Phase 6 — Distributed Evidence

Show:

```text
Node A
  ↓
signed assertion
  ↓
Node B
Node C
```

Display:

- message ID;
- sender;
- assertion;
- validation status.

---

# 71. Panel Demonstration Phase 7 — Supporting Evidence

Produce a second controlled observation from Node B or Node C.

Example:

```text
authentication anomaly
```

The system now has multiple evidence sources.

---

# 72. Panel Demonstration Phase 8 — Distributed Decision

Show:

```text
Evidence:
A = runtime chain
B = authentication anomaly
C = network anomaly

Decision:
ALLOW / DENY / DEFER
```

Explain exactly what policy threshold produced the decision.

---

# 73. Panel Demonstration Phase 9 — Global/Scoped Action

Execute the configured approved action.

Possible target:

```text
shared test workload identity
```

Do not perform uncontrolled cluster-wide destruction.

---

# 74. Panel Demonstration Phase 10 — Audit

Show the trace:

```text
event
 ↓
evidence
 ↓
assertion
 ↓
correlation
 ↓
action
 ↓
authorization
 ↓
enforcement result
```

This is one of the highest-value presentation elements.

---

# 75. Panel Demonstration Phase 11 — Recovery

Restore normal state.

Show:

```text
quarantine cleared
normal policy restored
audit preserved
node health normal
```

---

# 76. Panel Backup Demonstration

If the live distributed network fails during presentation:

Use a previously validated local recording/log bundle plus a smaller live local test.

Do not claim a failed live run succeeded.

The backup must be clearly labeled:

```text
RECORDED RESULT
```

not:

```text
LIVE
```

---

# 77. Level-3 Must-Pass Test Set

The final panel build must successfully execute at least:

```text
T-KER-001
T-KER-002
T-KER-003
T-KER-004

T-LOC-001
T-LOC-002
T-LOC-004

T-MESH-001
T-MESH-002
T-MESH-003
T-MESH-004
T-MESH-007

T-CRY-001
T-CRY-002
T-CRY-003
T-CRY-005

T-ACT-001
T-ACT-002

T-RES-001
T-RES-002
T-RES-003

T-PRES-001
```

Some tests may be combined where the resulting evidence remains clear.

---

# 78. Level-4 Minimum Security Test Matrix

At Level 4, include at least:

```text
process execution
sensitive-file access
network anomaly
privilege anomaly
multi-event chain
false positive scenario
forged evidence
tampered evidence
replay
duplicate
unauthorized action
stale policy
node failure
partition
reconnection
network delay
packet loss
message flooding
oversized messages
agent restart
state recovery
```

---

# 79. Expected Test Evidence

For every important test capture:

```text
1. test configuration
2. system state before
3. stimulus
4. kernel event/log
5. K-MeshShield event
6. evidence/assertion
7. peer communication
8. decision
9. enforcement
10. final state
11. metrics
```

---

# 80. Test Artifact Structure

Recommended:

```text
tests/
├── functional/
├── kernel/
├── local/
├── mesh/
├── crypto/
├── actions/
├── resilience/
├── performance/
├── adversarial/
├── reproducibility/
└── panel/

results/
├── T-KER-001/
├── T-MESH-003/
├── T-RES-003/
└── T-PRES-001/
```

---

# 81. Test Script Rules

Scripts should:

- be deterministic where possible;
- avoid destructive behavior;
- report their start/end;
- emit a test ID;
- return machine-readable exit status;
- clean up after themselves;
- use only lab targets.

---

# 82. Cleanup Requirements

After each test:

```text
terminate test processes
remove temporary containers
restore policy
remove temporary network blocks
clear test credentials
reset workload
restore node state
```

A failed cleanup is itself a test result.

---

# 83. Test Preconditions

No test should assume the system is healthy without checking.

Use:

```text
health check
node identity
policy version
peer state
agent version
```

before execution.

---

# 84. Negative Testing Principle

Every positive function must have at least one failure test.

Examples:

```text
valid message
  +
invalid message

authorized action
  +
unauthorized action

fresh assertion
  +
expired assertion

healthy peer
  +
malicious/misbehaving peer
```

---

# 85. Security Test Independence

A cryptographic test must not rely solely on the dashboard to determine pass/fail.

A useful security test should inspect:

```text
protocol result
state change
action result
```

directly.

---

# 86. Detection vs Containment Metrics

The team must report separately:

```text
Detection:
Was the activity recognized?

Containment:
Was the dangerous action prevented?

```

A test may have:

```text
detection = YES
containment = NO
```

This is a meaningful failure and must not be reported as total success.

---

# 87. Distributed Decision vs Enforcement

Similarly:

```text
distributed decision = SUCCESS
enforcement = FAILURE
```

must remain visible.

The system must not treat a successful authorization response as proof that the kernel enforcement worked.

---

# 88. Test Outcome Classes

Use:

```text
PASS
FAIL
BLOCKED
NOT_RUN
INCONCLUSIVE
```

### BLOCKED

Environment prevented execution.

### INCONCLUSIVE

The experiment ran but data quality was insufficient for a conclusion.

Do not convert either into PASS.

---

# 89. Defect Classification

Failures should be classified:

```text
D-BUILD
D-EVENT
D-DETECTION
D-PROTOCOL
D-CRYPTO
D-AUTH
D-ENFORCEMENT
D-DISTRIBUTED
D-PERFORMANCE
D-RECOVERY
D-DATA
D-DOCUMENTATION
```

---

# 90. Critical Failure Classes

The following are release blockers for Level 3:

```text
false authorization of high-impact action
signature bypass
replay causing duplicate destructive action
agent crash on malformed security message
kernel enforcement falsely reported as successful
audit chain cannot reconstruct action
unauthorized global policy change
```

---

# 91. Test Coverage Matrix

Each DOC-06 security property must map to at least one DOC-11 test.

Example:

| Security Property | Test |
|---|---|
| Authentication | T-MESH-001 / T-CRY-002 |
| Integrity | T-CRY-001 |
| Replay resistance | T-CRY-003 |
| Least authority | T-ACT-001 |
| Local autonomy | T-LOC-004 |
| Partition safety | T-RES-002/003 |
| Auditability | T-PRES-001 |
| Idempotency | T-CRY-005 |
| State recovery | T-RES-004/005 |
| Flood resistance | T-RES-009 |

---

# 92. Research Experiment Groups

The test catalogue should also support formal experiments.

## RG-01

Local-only vs distributed evidence.

---

## RG-02

Evidence volume vs network overhead.

---

## RG-03

Node count vs decision latency.

---

## RG-04

Partition duration vs security continuity.

---

## RG-05

Malicious-node evidence rate vs unauthorized actions.

---

# 93. Research Experiment Example — RG-01

### Question

Does distributed evidence introduce meaningful response cost?

### Compare

```text
Configuration A:
local detection only

Configuration B:
local detection + evidence propagation

Configuration C:
local detection + evidence propagation + distributed decision
```

### Measure

```text
detection latency
CPU
network
memory
decision latency
```

### Output

A comparative benchmark.

---

# 94. Research Experiment Example — RG-02

### Question

How does evidence compression affect distributed security performance?

Compare:

```text
raw event propagation
vs
normalized event propagation
vs
evidence/assertion propagation
```

Measure:

- bytes;
- CPU;
- latency;
- decision quality.

This experiment can directly inform the architecture.

---

# 95. Research Experiment Example — RG-03

### Question

What happens to distributed response as the mesh grows?

Test:

```text
3
4
6
10
```

and, where practical:

```text
20 simulated nodes
```

Measure:

- propagation;
- CPU;
- network;
- decision latency;
- message count.

---

# 96. Research Experiment Example — RG-04

### Question

Can local security remain useful during control-plane/network isolation?

### Setup

```text
healthy
→ partition
→ attack
→ local action
→ reconnect
→ reconcile
```

Primary measurements:

```text
local containment success
time to local containment
state convergence
global action delay
```

---

# 97. Research Experiment Example — RG-05

### Question

How effectively can the system prevent one malicious security node from causing unauthorized global containment?

### Variable

```text
number of malicious/test-dishonest nodes
```

### Measures

```text
authorized actions
unauthorized actions
deferred actions
decision latency
```

This should remain within the threat model actually implemented.

---

# 98. Test Automation

The long-term objective:

```text
one command
   ↓
build
   ↓
deploy
   ↓
prepare lab
   ↓
run selected scenarios
   ↓
collect evidence
   ↓
generate report
```

Potential command:

```bash
make test-security
```

or:

```bash
./scripts/run-experiment EXP-08-01
```

---

# 99. CI Test Tiers

## Tier 1 — Every commit

- schema tests;
- parser tests;
- unit tests;
- protocol validation;
- replay tests.

## Tier 2 — Pull request

- integration tests;
- single-node eBPF tests;
- local enforcement tests.

## Tier 3 — Nightly/manual

- three-node mesh;
- fault injection;
- performance.

## Tier 4 — Release

- complete Level-3 regression;
- security matrix;
- reproducibility run.

---

# 100. Kernel Matrix

Because eBPF behavior can depend on kernel features, record:

```text
kernel version
architecture
BPF feature availability
LSM support
container runtime
```

Level-4 testing should include more than one supported Linux kernel configuration if practical.

---

# 101. Container Runtime Matrix

Potential targets:

```text
containerd
Docker
```

The exact support promise must remain limited to configurations actually tested.

---

# 102. Kubernetes Test Scenarios

If Kubernetes integration is enabled:

```text
pod creation
pod deletion
pod restart
DaemonSet deployment
network policy interaction
workload identity
node drain/rejoin
```

Security enforcement tests must distinguish:

```text
K-MeshShield action
```

from:

```text
Kubernetes scheduler/controller behavior.
```

---

# 103. Kubernetes Panel Scenario

Optional Level-3 enhancement:

```text
Kubernetes Pod
    ↓
suspicious behavior
    ↓
eBPF observation
    ↓
K-MeshShield assertion
    ↓
workload quarantine
```

The baseline panel scenario does not require the full Kubernetes control plane if the core kernel/distributed security chain is already proven.

---

# 104. Docker/Container Scenario

A simpler Level-1/2 testbed can use:

```text
Linux
  ├── container A
  ├── container B
  └── K-MeshShield agent
```

This reduces development complexity while preserving real Linux process/container behavior.

---

# 105. Testbed Decision Rule

The system should use:

```text
simplest environment
that proves the required behavior
```

Do not add Kubernetes merely to make the demo look complex.

---

# 106. Demo Attack Selection Criteria

The final panel attack should be:

- safe;
- fast;
- deterministic;
- visible;
- reversible;
- understandable;
- demonstrably connected to eBPF;
- capable of producing distributed evidence;
- capable of showing actual enforcement.

The recommended composite scenario is therefore:

```text
Unexpected execution
+
synthetic secret access
+
restricted test connection
```

---

# 107. Demo Attack Timeline

Target demonstration:

```text
T+00s  healthy cluster
T+10s  workload begins
T+20s  suspicious execution
T+21s  local event detected
T+22s  correlation produced
T+23s  local containment
T+24s  signed assertion sent
T+25s  peer receives
T+26s  supporting evidence appears
T+27s  distributed decision
T+28s  scoped containment
T+30s  audit trace displayed
T+35s  recovery
```

These are presentation targets, not guaranteed performance claims.

---

# 108. Panel Failure Handling

If an attack does not trigger:

```text
Do not manually alter the dashboard to simulate success.
```

Instead:

1. inspect raw event;
2. inspect eBPF event;
3. inspect agent state;
4. determine failure stage;
5. declare the run outcome accurately.

Technical honesty is part of the project evaluation quality.

---

# 109. Final Level-3 Demo Checklist

Before presentation, verify:

```text
[ ] Linux node working
[ ] eBPF sensor loaded
[ ] workload deployed
[ ] test secret created
[ ] test endpoint available
[ ] peers authenticated
[ ] evidence propagation working
[ ] signature test passed
[ ] replay test passed
[ ] local containment passed
[ ] distributed decision passed
[ ] audit trace available
[ ] cleanup/recovery verified
[ ] backup recording available
```

---

# 110. Level-4 Attack/Resilience Checklist

```text
[ ] false evidence
[ ] replay
[ ] tampering
[ ] impersonation
[ ] duplicate message
[ ] stale policy
[ ] unauthorized action
[ ] message flood
[ ] oversized message
[ ] node failure
[ ] agent restart
[ ] network partition
[ ] reconnection
[ ] delay
[ ] packet loss
[ ] state reconciliation
[ ] heterogeneous hardware
```

---

# 111. Test Documentation Record

Each completed test should produce:

```markdown
# TEST RESULT

Test ID:
Run ID:
Environment:
Commit:
Date:

## Objective

## Configuration

## Preconditions

## Stimulus

## Expected Result

## Actual Result

## Metrics

## Security Outcome

## Artifacts

## Pass/Fail

## Observations

## Follow-up
```

---

# 112. Final Test-to-Architecture Traceability

```text
eBPF layer
  → T-KER

local security engine
  → T-LOC

mesh
  → T-MESH

cryptographic identity
  → T-CRY

authorization
  → T-ACT

resilience
  → T-RES

performance
  → T-PERF

adversarial node
  → T-ADV

research reproducibility
  → T-REP

evaluation panel
  → T-PRES
```

---

# 113. Final Test-to-Requirements Traceability

DOC-03 functional requirements should map to concrete DOC-11 tests.

For example:

```text
FR-EventCapture
    → T-KER-001

FR-LocalCorrelation
    → T-LOC-002

FR-EvidencePropagation
    → T-MESH-002

FR-MessageIntegrity
    → T-CRY-001

FR-ActionAuthorization
    → T-ACT-001/003

FR-PartitionHandling
    → T-RES-002/003

FR-Auditability
    → T-PRES-001
```

The final repository should maintain this mapping as implementation requirements evolve.

---

# 114. Test Acceptance Gates

## Gate T0 — Test Infrastructure

Required:

- test runner;
- lab environment;
- logging;
- synthetic workloads;
- artifact collection.

---

## Gate T1 — Kernel Proven

Required:

- real eBPF observation;
- real event delivery;
- no fake event injection as the primary path.

---

## Gate T2 — Local Security Proven

Required:

- detection;
- correlation;
- local enforcement;
- audit.

---

## Gate T3 — Distributed Security Proven

Required:

- three nodes;
- authenticated communication;
- evidence propagation;
- integrity/replay tests;
- distributed decision path.

---

## Gate T4 — Evaluation Panel Proven

Required:

- complete P0/P1 test set;
- reproducible attack;
- real enforcement;
- complete audit trace;
- recovery.

---

## Gate T5 — Experimental Research Proven

Required:

- repeated benchmark suite;
- fault matrix;
- adversarial matrix;
- baseline comparison;
- reproducible results;
- limitations.

---

# 115. Final Rule for the Attack Catalogue

K-MeshShield should not be judged by how many attacks it can "simulate."

It should be judged by whether the system can:

```text
observe
understand
authenticate evidence
distinguish evidence from authority
make an appropriate decision
enforce safely
recover correctly
and prove what happened
```

The strongest attack demonstration is therefore not the most destructive one.

It is the one where the evaluator can see the complete chain:

```text
SAFE LAB ATTACK
      ↓
REAL KERNEL EVENT
      ↓
REAL eBPF OBSERVATION
      ↓
REAL EVIDENCE
      ↓
REAL DISTRIBUTED COMMUNICATION
      ↓
REAL DECISION
      ↓
REAL ENFORCEMENT
      ↓
REAL AUDIT
```

---

# 116. Final Status

DOC-11 is complete when the team can map every Level-3 security claim to:

```text
a test case
+
an expected observable
+
a pass criterion
+
an artifact
```

and every Level-4 research claim to:

```text
a hypothesis
+
controlled variables
+
repeatable experiments
+
measured results
+
limitations
```

This creates the bridge between:

```text
K-MeshShield architecture
```

and:

```text
evidence that the architecture actually works.
```