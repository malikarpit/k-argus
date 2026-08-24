---

# 10. Sensor Implementation Approaches

M0 requires comparison of several approaches before the implementation is frozen.

The relevant options are:

```text
A. Linux audit/log consumption
B. Polling process state
C. ptrace-based observation
D. Kernel tracepoints
E. eBPF attached to tracepoints
F. Other supported kernel instrumentation paths
```

The purpose of comparing these options is not to find the most sophisticated technology.

The purpose is to select the approach that best supports:

```text
real observation;
repeatability;
future extensibility;
student feasibility;
low implementation risk.
```

---

# 11. Approach A — Linux Audit or Existing Log Consumption

Concept:

```text
Operating-system auditing/logging
        ↓
K-MeshShield consumes resulting records
```

## Advantages

```text
potentially simpler initial implementation;
uses existing OS facilities;
may avoid writing kernel-side code initially.
```

## Limitations

```text
dependency on external audit configuration;
possible event-format complexity;
not the intended primary eBPF research direction;
less direct control over the observation pipeline.
```

## M0 Assessment

Useful as:

```text
fallback;
comparison baseline;
environment troubleshooting tool.
```

Not currently preferred as the primary K-MeshShield sensor architecture.

---

# 12. Approach B — Polling Process State

Concept:

```text
Userspace repeatedly inspects process state
        ↓
attempts to infer new executions.
```

## Advantages

```text
simple;
no kernel instrumentation;
easy to prototype.
```

## Major Limitations

```text
events can be missed;
timing accuracy is weaker;
continuous polling adds overhead;
execution detection becomes inference rather than direct observation.
```

## Decision

Not recommended for the primary sensor.

It may be useful only as:

```text
development fixture;
comparison experiment;
fallback diagnostic mechanism.
```

---

# 13. Approach C — ptrace-Based Observation

Concept:

```text
Userspace traces another process
```

## Advantages

```text
real system interaction;
well-known debugging/tracing model.
```

## Limitations

```text
does not naturally scale to system-wide observation;
permission and process-management complexity;
high overhead relative to the desired architecture;
not aligned with the intended distributed host sensor.
```

## Decision

Not recommended for the M0 primary path.

---

# 14. Approach D — Traditional Kernel Tracepoints

Concept:

```text
kernel exposes a tracepoint
        ↓
instrumentation attaches
        ↓
event becomes observable.
```

## Advantages

```text
kernel-level visibility;
stable conceptual event source;
often easier to reason about than arbitrary kernel function hooks.
```

## Limitations

A traditional tracepoint mechanism alone does not define:

```text
how K-MeshShield transports data to userspace;
how data is filtered;
how the project integrates its runtime.
```

Tracepoints are therefore more accurately understood as:

```text
event attachment points
```

rather than a complete sensor architecture.

---

# 15. Approach E — eBPF + Tracepoint

## Conceptual Path

```text
Process execution
        ↓
Linux kernel event
        ↓
Tracepoint
        ↓
eBPF program
        ↓
event buffer/map
        ↓
userspace program
        ↓
K-MeshShield event adapter
```

This is the current preferred conceptual direction.

## Why

It supports:

```text
kernel-level observation;
event-driven processing;
kernel-side filtering potential;
userspace delivery;
future expansion;
modern Linux observability/security relevance.
```

## Important Qualification

This document does not claim that every Linux VM and every macOS-hosted virtualization configuration will support the required path.

That is exactly why:

```text
FE-02
```

exists.

---

# 16. Approach F — Alternative Kernel Instrumentation

Depending on feasibility, alternative attachment or observation mechanisms may be evaluated.

The project should compare them using:

```text
availability;
event semantics;
stability;
implementation complexity;
performance;
permission requirements;
future extensibility.
```

The team must not select a mechanism merely because it appears advanced.

---

# 17. Recommended M0 Selection Hierarchy

Current recommendation:

```text
PRIMARY
eBPF + stable process-execution-related kernel event source

SECONDARY
another supported real kernel observation mechanism

FALLBACK
existing Linux audit/event facility

TEST ONLY
synthetic fixture generator
```

The synthetic generator is useful for:

```text
unit tests;
protocol development;
integration tests without kernel access.
```

It must never be presented as proof of real M0 sensor functionality.

---

# 18. Raw Event Design

The kernel/userspace boundary should initially expose the smallest event structure necessary for M0.

Conceptually:

```text
RawExecEvent
├── timestamp
├── process_id
├── parent_process_id
├── user_id
├── command/context
└── optional executable reference
```

The exact fields depend on what the selected kernel event source safely provides.

M0 must not delay completion merely to collect every possible forensic field.

---

# 19. Minimal Data Principle

The sensor should initially collect:

```text
only what is necessary
```

for:

```text
identifying the event;
demonstrating the pipeline;
supporting the next detection step.
```

This reduces:

```text
kernel complexity;
serialization complexity;
privacy exposure;
debugging difficulty.
```

---

# 20. Raw Event vs SecurityEvent

The project should distinguish:

## Raw Event

Represents:

```text
what the sensor observed.
```

Example:

```text
RawExecEvent {
    pid,
    ppid,
    timestamp,
    ...
}
```

## SecurityEvent

Represents:

```text
K-MeshShield's normalized domain interpretation.
```

Example:

```text
SecurityEvent {
    event_id,
    node_id,
    timestamp,
    event_type = PROCESS_EXECUTION,
    subject,
    context
}
```

The adapter creates the transition:

```text
RawExecEvent
        ↓
EventAdapter
        ↓
SecurityEvent
```

---

# 21. M0 SecurityEvent Schema

The initial normalized event should conceptually contain:

```text
event_id
schema_version
node_id
timestamp
event_type
subject
context
source
```

A possible representation:

```text
SecurityEvent
├── event_id
├── schema_version
├── node_id
├── timestamp
├── event_type
│   └── PROCESS_EXECUTION
├── subject
│   ├── pid
│   └── executable/command reference
├── context
│   └── optional parent/process metadata
└── source
    └── sensor identifier
```

The exact serialization format should be selected later.

The internal domain model should be established before network serialization is finalized.

---

# 22. Event ID Strategy for M0

M0 needs unique correlation but does not yet need a globally distributed database.

A generated unique event identifier is sufficient.

The requirements are:

```text
unique enough for the deployment;
safe for logs;
serializable;
traceable through later pipeline stages.
```

---

# 23. Timestamp Requirements

The event pipeline should distinguish where possible between:

```text
event observation time
```

and:

```text
userspace processing time.
```

These values may later support:

```text
latency experiments;
event ordering analysis;
clock-skew studies.
```

M0 may begin with one recorded timestamp if the sensor interface does not yet expose both cleanly.

---

# 24. Node Identity in M0

The initial SecurityEvent must identify its origin node.

M0 can use a configured development node identifier such as:

```text
kms-node-a
```

This is not the final cryptographic identity implementation.

The purpose is to establish the event-origin field before distributed assertions are introduced.

---

# 25. Sensor Interface Contract

The rest of the project should conceptually depend on an interface similar to:

```text
Sensor
├── start()
├── stop()
└── receive_event() → RawEvent
```

The exact Rust trait design may evolve.

The important architectural property is:

```text
sensor implementation
can change
without changing detection semantics.
```

---

# 26. Event Adapter Contract

The adapter should:

```text
validate required fields;
convert raw types;
attach node context;
assign event identity where appropriate;
produce SecurityEvent.
```

It should not:

```text
perform detection;
make policy decisions;
execute enforcement.
```

---

# 27. M0 Module Plan

Recommended minimum modules:

```text
kms-core
    └── shared identifiers/errors

kms-event
    ├── RawEvent
    ├── SecurityEvent
    └── EventAdapter

sensor
    ├── kernel program
    └── userspace receiver

kms-node
    └── M0 orchestration
```

Do not create every planned Level-3 crate before M0 requires it.

---

# 28. Proposed Repository Additions for M0

```text
crates/
├── kms-core/
│   └── src/
│
├── kms-event/
│   ├── src/
│   │   ├── raw.rs
│   │   ├── security_event.rs
│   │   └── adapter.rs
│   └── tests/
│
└── kms-node/
    └── src/

sensor/
├── ebpf/
│   └── ...
│
├── userspace/
│   └── ...
│
└── tests/
```

The precise sensor directory is framework-dependent and should be finalized after ADR-002.

---

# 29. M0 Execution Flow

The M0 runtime should perform:

```text
1. Load development configuration.

2. Initialize node context.

3. Initialize sensor.

4. Begin receiving raw events.

5. Trigger controlled process execution.

6. Receive matching RawExecEvent.

7. Adapt event into SecurityEvent.

8. Print structured result.

9. Optionally append audit-style development record.

10. Exit or continue listening depending on experiment mode.
```

---

# 30. Controlled Event Generator

M0 should contain a reproducible trigger.

Conceptual options:

```text
run a known command;
run a dedicated test executable;
run a dedicated scenario script.
```

Recommended principle:

> The event trigger should be controlled by the repository whenever practical.

Possible structure:

```text
tools/
└── demo/
    └── trigger-m0-event.sh
```

The exact command should be finalized after the selected event source is verified.

---

# 31. M0 Test Modes

M0 should support at least two modes.

## Mode A — Real Sensor Mode

```text
real Linux activity
→ real sensor
→ real event.
```

Required for M0 acceptance.

## Mode B — Fixture Mode

```text
test fixture
→ adapter
→ SecurityEvent.
```

Useful for:

```text
unit tests;
CI;
development on unsupported environments.
```

These modes must be visibly distinguishable.

---

# 32. M0 Unit Tests

At minimum:

```text
UT-M0-01
Valid RawExecEvent converts successfully.

UT-M0-02
Missing required field is rejected.

UT-M0-03
Invalid event type is rejected.

UT-M0-04
Normalized SecurityEvent contains origin node.

UT-M0-05
Normalized SecurityEvent preserves required source information.
```

These tests do not prove real sensor operation.

They prove event-domain correctness.

---

# 33. M0 Integration Tests

Required:

```text
IT-M0-01
Start real sensor.

IT-M0-02
Trigger controlled execution.

IT-M0-03
Observe event.

IT-M0-04
Receive event in userspace.

IT-M0-05
Normalize event.

IT-M0-06
Verify normalized output.
```

The test result should record:

```text
environment;
kernel;
sensor implementation;
event trigger;
actual output.
```

---

# 34. M0 Negative Tests

The project should test failure states where feasible.

Examples:

```text
sensor cannot start;
insufficient permission;
invalid raw payload;
userspace receiver disconnects;
event timeout.
```

The purpose is to ensure failure is explicit rather than silently interpreted as:

```text
no activity.
```

---

# 35. M0 Acceptance Criteria

M0 passes only if all required criteria are met.

```text
AC-01
A real controlled process execution occurs.

AC-02
The selected sensor observes it.

AC-03
The event reaches K-MeshShield userspace.

AC-04
The event is transformed into SecurityEvent.

AC-05
The resulting event includes node origin and event type.

AC-06
The experiment is repeatable.

AC-07
The source and environment are documented.

AC-08
A fixture was not substituted for the real observation path.
```

---

# 36. M0 Evidence Package

The final M0 evidence package should contain:

```text
README.md
environment.md
source/
configuration/
run instructions
test output
sample structured event
known limitations
commit identifier
```

A screenshot may be useful but is not the primary proof.

The primary proof is:

```text
reproducible execution.
```

---

# 37. M0 Demonstration Script

The ideal demonstration should be:

```text
Terminal 1:
Start K-MeshShield sensor runtime.

Terminal 2:
Run controlled event trigger.

Terminal 1:
Display received RawEvent / SecurityEvent.
```

The presentation should explicitly explain:

```text
This event was not manually injected.
It originated from actual Linux process activity.
```

---

# 38. Example M0 Presentation Flow

```text
[1] Show Linux Node A.

[2] Show K-MeshShield runtime listening.

[3] Trigger controlled execution.

[4] Show sensor-derived event appearing.

[5] Show normalized SecurityEvent.

[6] Explain that this is the first real stage of the later chain:
    sensor → event → detection → enforcement → evidence → mesh.
```

This is sufficient for M0.

Do not artificially expand the milestone during the demonstration.

---

# 39. Sensor Framework Selection Criteria

ADR-002 should score candidate frameworks/approaches using:

| Criterion | Importance |
|---|---:|
| Works in selected environment | Critical |
| Real event observation | Critical |
| Rust integration | High |
| Documentation | High |
| Debuggability | High |
| Stable userspace communication | High |
| Build complexity | Medium |
| Cross-architecture potential | Medium |
| Future event expansion | High |

A technically elegant framework that cannot be reliably built by the team is not the correct student-project choice.

---

# 40. Recommended ADR-002 Decision Process

The team should:

```text
1. Select two candidate sensor approaches.

2. Run the smallest supported example on Node A.

3. Measure setup difficulty.

4. Attempt one process-execution observation.

5. Attempt userspace delivery.

6. Record blockers.

7. Select the approach that provides the strongest combination of:
   feasibility + maintainability + future value.
```

Do not select purely from online popularity.

---

# 41. Framework Selection Must Not Block Architecture Work

While sensor framework selection is being tested:

```text
kms-core
kms-event
fixture-based tests
```

can still be implemented.

This permits parallel development.

However:

```text
detection assumptions
```

should not become deeply coupled to a raw event schema until the sensor path is known.

---

# 42. M0 Work Breakdown

## W0.1 — Repository Baseline

Deliverable:

```text
workspace builds.
```

---

## W0.2 — Environment Record

Deliverable:

```text
Node A environment baseline.
```

---

## W0.3 — Sensor Candidate A

Deliverable:

```text
minimal example runs or documented failure.
```

---

## W0.4 — Sensor Candidate B

Deliverable:

```text
minimal example runs or documented failure.
```

---

## W0.5 — ADR-002

Deliverable:

```text
selected approach and rationale.
```

---

## W0.6 — Raw Event Definition

Deliverable:

```text
RawExecEvent model.
```

---

## W0.7 — SecurityEvent Definition

Deliverable:

```text
versioned normalized event model.
```

---

## W0.8 — Adapter

Deliverable:

```text
RawExecEvent → SecurityEvent.
```

---

## W0.9 — Real Event Trigger

Deliverable:

```text
reproducible controlled execution.
```

---

## W0.10 — Integration Test

Deliverable:

```text
end-to-end M0 test.
```

---

## W0.11 — Evidence Record

Deliverable:

```text
M0 experiment package.
```

---

# 43. Estimated M0 Timeline

For a three-member team:

## Optimistic

```text
2–4 days
```

Conditions:

```text
environment supports selected approach immediately;
team finds working example quickly;
event source behaves as expected.
```

## Realistic

```text
5–10 days
```

This is the recommended planning estimate.

## Pessimistic

```text
2–3 weeks
```

Possible causes:

```text
VM/BPF incompatibility;
toolchain issues;
permission issues;
architecture mismatch;
framework debugging.
```

---

# 44. Team Assignment for M0

## Member A — Sensor Lead

```text
environment;
sensor candidates;
real event observation;
kernel/userspace path.
```

## Member B — Event Architecture Lead

```text
RawEvent;
SecurityEvent;
adapter;
event tests.
```

## Member C — Integration and Evidence Lead

```text
runtime orchestration;
test trigger;
experiment documentation;
reproducibility;
initial output/visualization.
```

All members should witness the final real M0 run.

---

# 45. M0 Daily Stand-Up Questions

During M0, the team should answer:

```text
What real assumption did we test today?

What evidence proves the result?

What failed?

Is the failure environmental, architectural, or implementation-related?

What is the smallest next experiment?
```

Avoid reporting progress only as:

```text
hours worked;
lines of code;
folders created.
```

---

# 46. M0 Risk: Virtualization

The largest initial infrastructure risk is:

```text
BPF capability under the selected virtualization environment.
```

Mitigation order:

```text
verify;
reconfigure;
change virtualization approach;
test physical Linux hardware;
select compatible observation mechanism.
```

Do not spend excessive time attempting to force an unsupported configuration.

---

# 47. M0 Risk: Event Semantics

A process-execution event source may provide:

```text
different fields;
different timing;
different semantics
```

than initially expected.

Mitigation:

```text
define minimum required fields;
avoid depending on optional fields;
document the exact event semantics.
```

---

# 48. M0 Risk: Overengineering

The team may be tempted to collect:

```text
full process tree;
all command arguments;
file hashes;
network context;
container metadata;
user history.
```

This is unnecessary for M0.

The milestone should prove:

```text
one event
correctly.
```

---

# 49. M0 Risk: Privacy and Sensitive Data

Process execution context can contain sensitive information depending on what is collected.

The experiment should therefore:

```text
use controlled test commands;
avoid collecting unnecessary arguments;
avoid publishing raw personal command histories;
sanitize public experiment artifacts.
```

---

# 50. M0 Fallback Plan A — Different Linux Environment

If the Mac-hosted Linux environment cannot support the selected sensor path:

```text
move Node A to another Linux-capable environment.
```

The event and domain architecture should remain unchanged.

---

# 51. M0 Fallback Plan B — Raspberry Pi 5

If suitable:

```text
Raspberry Pi 5
→ ARM64 Linux
→ physical kernel
→ sensor feasibility target.
```

The Pi is particularly useful for proving that the project is not inherently dependent on one virtual machine configuration.

---

# 52. M0 Fallback Plan C — Alternate Real Observation Mechanism

If the preferred eBPF path is blocked within the available project timeline, evaluate another real Linux observation mechanism.

The revised architecture must document:

```text
what changed;
why;
what capability is preserved;
what limitation is introduced.
```

---

# 53. M0 Failure Boundary

M0 should not be declared failed merely because:

```text
candidate framework A fails.
```

M0 fails only after the defined decision hierarchy has been evaluated.

The distinction is:

```text
tool failure
≠
project concept failure.
```

---

# 54. M0 Completion Checklist

```text
[ ] Node A environment is recorded.

[ ] At least one candidate observation mechanism was tested.

[ ] Selected mechanism is documented in ADR-002.

[ ] Controlled process execution is reproducible.

[ ] Real event is observed.

[ ] Userspace receives event data.

[ ] RawExecEvent is defined.

[ ] SecurityEvent is defined.

[ ] Adapter works.

[ ] Unit tests pass.

[ ] Real integration test passes.

[ ] Failure behavior is documented.

[ ] Evidence package exists.

[ ] M0 demonstration can be repeated.
```

---

# 55. M0 Exit Decision

At M0 completion, the project should make one of three decisions.

## Decision A — Proceed

```text
Real sensor path works.
```

Action:

```text
begin M1 local detection implementation.
```

## Decision B — Proceed With Environment Revision

```text
Architecture works but current environment is unsuitable.
```

Action:

```text
move official baseline.
```

## Decision C — Revise Sensor Scope

```text
Preferred sensor path is not feasible within project constraints.
```

Action:

```text
activate documented fallback;
update architecture status;
continue only with transparent capability claims.
```

---

# 56. Relationship to M1

M0 produces:

```text
SecurityEvent
```

M1 consumes:

```text
SecurityEvent
    ↓
Detection
```

Therefore, M0 should leave behind a clean, tested event contract.

The next milestone should not need to understand:

```text
BPF map internals;
kernel tracepoint APIs;
sensor framework code.
```

---

# 57. M0 Definition of Done

M0 is complete when:

> A reproducible controlled process execution on a supported Linux node produces a real sensor-derived event that enters K-MeshShield userspace and is converted into the project's normalized `SecurityEvent` representation, with the environment, implementation, tests, and evidence documented.

Anything less should be labeled:

```text
PROTOTYPE
```

rather than:

```text
M0 COMPLETE.
```

---

# 58. Immediate Next Actions

After DOC-19 approval, the first engineering session should be:

```text
1. Create/verify repository baseline.

2. Prepare Linux Node A.

3. Record environment details.

4. Choose two sensor candidates.

5. Run minimal feasibility examples.

6. Trigger one controlled process execution.

7. Attempt observation.

8. Record results.

9. Select or revise sensor path.

10. Only then implement the final M0 integration path.
```

---

# 59. Recommended Next Document

After M0 planning, the next document should specify the next vertical slice:

```text
DOC-20 — Local Detection, Bounded Enforcement & M1 Implementation Specification
```

DOC-20 should define:

```text
M1 threat scenario;
detection rule design;
local action options;
safety boundaries;
independent verification;
module interfaces;
test cases;
demo sequence;
time estimate.
```

The complete engineering progression becomes:

```text
M0
Real Observation
        ↓
M1
Detection + Local Response
        ↓
M2
Signed Evidence
        ↓
M3
Peer Validation + Policy
        ↓
M4
Distributed Response
        ↓
Level-3
Integrated Demonstration
```

---

# 60. Document Completion State

DOC-19 is complete as the proposed sensor architecture and M0 implementation specification.

The following items remain intentionally subject to real feasibility testing:

```text
exact Linux event source;
exact eBPF framework;
exact kernel attachment mechanism;
exact raw event fields;
exact userspace transport mechanism.
```

The architectural commitment is not to one library.

The architectural commitment is to this boundary:

```text
REAL LINUX ACTIVITY
        ↓
REAL OBSERVATION
        ↓
RAW SENSOR EVENT
        ↓
NORMALIZED SECURITY EVENT
```

This boundary is the foundation on which the remainder of K-MeshShield should be built.
