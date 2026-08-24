# K-MeshShield — DOC-16
## Development Roadmap, Work Breakdown Structure & Time Estimation

**Document ID:** KM-DOC-16  
**Project:** K-MeshShield  
**Document Type:** Development Planning, Work Breakdown Structure, Timeline, Estimation and Delivery Control  
**Status:** Planning Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Faculty Mentor, Project Team  
**Depends On:** DOC-01 through DOC-15  
**Primary Purpose:** Convert the K-MeshShield architecture and requirements into an executable development plan with phases, modules, dependencies, team allocation, time estimates, critical-path analysis, scope control, and enhancement decision gates.

---

# 1. Purpose

K-MeshShield has been defined across multiple architectural, engineering, testing, research, and demonstration documents.

However, a specification set does not automatically produce a buildable project.

The project must now answer:

```text
What do we build first?
What depends on what?
What can three people build in parallel?
What must work before integration?
How long will each stage realistically take?
What is the minimum defensible project?
What is the target evaluation build?
What should be deferred?
When do we stop adding features?
```

DOC-16 is the execution bridge:

```text
Architecture
    ↓
Work Packages
    ↓
Dependencies
    ↓
Team Ownership
    ↓
Milestones
    ↓
Integration
    ↓
Testing
    ↓
Level-3 Demonstration
    ↓
Level-4 Evaluation
    ↓
Optional Enhancements
```

---

# 2. Planning Assumptions

All estimates in this document are estimates, not guarantees.

The planning baseline assumes:

```text
Team size: 3 members
Project type: Academic software/security systems project
Primary implementation target: Linux-capable execution environments
Development model: Parallel workstreams with integration milestones
Primary milestone: Real Level-3 demonstration
Secondary milestone: Level-4 experimental evaluation
```

---

# 3. Important Estimation Rule

A project with three people does not become three times faster.

The actual project duration depends on:

```text
parallelizable work
+
integration dependencies
+
learning time
+
debugging uncertainty
+
environment failures
+
testing
+
documentation
```

Therefore:

```text
Person-hours
≠
Calendar duration ÷ number of people
```

Example:

```text
300 person-hours / 3 people = 100 theoretical hours

but dependencies may still force
6–10 weeks of calendar time.
```

---

# 4. Delivery Levels

K-MeshShield is planned as a progressive system.

## Level 0 — Architecture and Environment

Goal:

```text
Development environment exists.
Repository structure exists.
Nodes can communicate.
Basic architecture contracts exist.
```

---

## Level 1 — Local Security Prototype

Goal:

```text
Real monitored event
→
Detection
→
Local response
```

This is the first proof that the project is more than a UI.

---

## Level 2 — Distributed Security Prototype

Goal:

```text
Node A detects
→
Node A produces assertion
→
Node B receives assertion
→
Node B validates it
```

---

## Level 3 — Evaluation-Ready Working System

Goal:

```text
Real monitoring
+
local detection
+
local containment
+
secure evidence assertion
+
peer communication
+
validation
+
policy decision
+
distributed action
+
audit
```

**Level 3 is the primary project completion target.**

---

## Level 4 — Experimentally Evaluated System

Adds:

```text
benchmarks
baseline comparison
fault experiments
partition experiments
adversarial experiments
reproducibility
```

---

## Level 5 — Research Extensions

Possible additions:

```text
quorum mechanisms
advanced trust models
CRDT state
formal verification
multi-domain federation
Byzantine resilience
adaptive policies
advanced detection
```

Level 5 must never delay Level 3.

---

# 5. Delivery Strategy

The recommended strategy is:

```text
BUILD VERTICAL SLICES
```

Not:

```text
Build all backend
→
then all sensor
→
then all network
→
then UI
```

The preferred approach is:

```text
Small real event
    ↓
small real detection
    ↓
small real containment
    ↓
small real assertion
    ↓
small real transmission
    ↓
small real peer validation
    ↓
small real action
```

Then expand each layer.

---

# 6. Master Development Phases

| Phase | Name | Main Output | Target Level |
|---|---|---|---|
| P0 | Project Initialization | reproducible development baseline | 0 |
| P1 | Local Security Vertical Slice | real local detect/respond | 1 |
| P2 | Evidence and Identity | signed assertions | 2 |
| P3 | Secure Mesh | real node-to-node propagation | 2 |
| P4 | Distributed Decision and Action | policy-bounded response | 3 |
| P5 | Integration and Observability | full system visibility | 3 |
| P6 | Hardening and Demonstration | stable evaluation build | 3 |
| P7 | Experimental Evaluation | measured Level-4 system | 4 |
| P8 | Enhancement Window | selected advanced work | 5 |

---

# 7. High-Level Timeline Estimate

The recommended realistic calendar plan is:

```text
Minimum aggressive:
8–10 weeks

Realistic:
12–16 weeks

Comfortable:
16–22 weeks
```

These estimates assume a three-person team with sustained work.

The **primary planning baseline** should be:

```text
12–16 weeks to reach a stable Level-3 system
```

Then:

```text
3–6 additional weeks for Level-4 experiments
```

The actual schedule must be adjusted to the academic submission deadline.

---

# 8. Work Breakdown Structure Overview

```text
0. Project Control
1. Development Environment
2. Kernel/Sensor Layer
3. Event Pipeline
4. Detection Layer
5. Local Enforcement
6. Identity and Cryptography
7. Evidence Assertion Layer
8. Secure Mesh Transport
9. Peer Validation
10. Policy and Authority
11. Distributed Action
12. State and Audit
13. API
14. Dashboard
15. Integration
16. Testing
17. Benchmarking
18. Demonstration
19. Research Evaluation
20. Enhancement Work
```

---

# 9. WBS 0 — Project Control

## 0.1 Repository Governance

Deliverables:

```text
repository structure
branch strategy
commit conventions
issue tracking
release tags
```

Estimate:

```text
6–10 person-hours
```

---

## 0.2 Architecture Decision Control

Deliverables:

```text
decision log
architecture change process
interface change review
```

Estimate:

```text
4–8 person-hours
```

---

## 0.3 Development Coordination

Recurring work:

```text
weekly planning
integration review
blocker review
scope review
```

Estimate:

```text
2–4 team-hours per week
```

This is project overhead and must be included in planning.

---

# 10. WBS 1 — Development Environment

## 1.1 Linux Node Environment

Tasks:

```text
select Linux distribution
create reproducible installation process
configure dependencies
verify kernel/eBPF capability
```

Estimate:

```text
12–24 person-hours
```

Risk:

```text
Kernel/toolchain incompatibility
```

---

## 1.2 Multi-Node Environment

Tasks:

```text
create Node A
create Node B
optional Node C
configure networking
verify reachability
```

Estimate:

```text
8–16 person-hours
```

---

## 1.3 Development Toolchain

Tasks:

```text
Rust toolchain
Python/other support tools if used
container/runtime setup
test framework
logging
build automation
```

Estimate:

```text
8–20 person-hours
```

---

# 11. WBS 2 — Kernel/Sensor Layer

This is one of the highest-risk modules.

## 2.1 Sensor Feasibility Spike

Goal:

```text
Prove that the selected Linux environment can produce
the required real event.
```

Deliverable:

```text
Minimal sensor
→
event reaches userspace
```

Estimate:

```text
20–40 person-hours
```

This task should occur early.

---

## 2.2 Event Selection

Tasks:

```text
choose minimal event set
define event schema
avoid premature broad monitoring
```

Estimate:

```text
8–16 person-hours
```

---

## 2.3 Production Prototype Sensor

Tasks:

```text
attach programs
extract required metadata
handle errors
handle lifecycle
userspace event transport
```

Estimate:

```text
30–70 person-hours
```

---

# 12. WBS 3 — Event Pipeline

## 3.1 Event Normalization

Tasks:

```text
kernel event
→
internal event
→
structured security event
```

Estimate:

```text
12–24 person-hours
```

---

## 3.2 Event Validation

Tasks:

```text
schema validation
timestamp handling
node identity attachment
deduplication where needed
```

Estimate:

```text
8–20 person-hours
```

---

## 3.3 Event Persistence/Audit Interface

Estimate:

```text
12–24 person-hours
```

---

# 13. WBS 4 — Detection Layer

## 4.1 Initial Rule Engine

The first version should use deterministic rules.

Tasks:

```text
rule definition
rule matching
severity classification
reason output
```

Estimate:

```text
16–32 person-hours
```

---

## 4.2 Multi-Event Correlation

Optional Level-3/Level-4 depending on scope.

Estimate:

```text
20–50 person-hours
```

---

## 4.3 Detection Testing

Estimate:

```text
12–24 person-hours
```

---

# 14. WBS 5 — Local Enforcement

## 5.1 Action Abstraction

Tasks:

```text
define allowed actions
define action interface
define result model
```

Estimate:

```text
8–16 person-hours
```

---

## 5.2 Real Enforcement Mechanism

Possible actions depend on the chosen architecture.

Tasks:

```text
implement action
verify result independently
handle failure
audit result
```

Estimate:

```text
20–50 person-hours
```

---

## 5.3 Safety Guardrails

Tasks:

```text
test-only boundaries
allowlists
rollback where appropriate
action severity controls
```

Estimate:

```text
10–20 person-hours
```

---

# 15. WBS 6 — Identity and Cryptography

## 6.1 Node Identity

Tasks:

```text
identity generation
key storage strategy
node identifier
registration/bootstrap
```

Estimate:

```text
12–24 person-hours
```

---

## 6.2 Assertion Signing

Tasks:

```text
canonical representation
signature generation
signature verification
failure handling
```

Estimate:

```text
16–32 person-hours
```

---

## 6.3 Replay/Freshness Protection

Tasks:

```text
timestamp window
nonce/sequence strategy
duplicate tracking
```

Estimate:

```text
12–24 person-hours
```

---

# 16. WBS 7 — Evidence Assertion Layer

## 7.1 Assertion Schema

Estimate:

```text
8–16 person-hours
```

---

## 7.2 Assertion Builder

Estimate:

```text
12–24 person-hours
```

---

## 7.3 Assertion Validator

Estimate:

```text
16–32 person-hours
```

---

# 17. WBS 8 — Secure Mesh Transport

## 8.1 Transport Selection

Deliverable:

```text
documented choice
```

Estimate:

```text
6–12 person-hours
```

---

## 8.2 Peer Connection

Tasks:

```text
connect
disconnect
reconnect
peer lifecycle
```

Estimate:

```text
16–40 person-hours
```

---

## 8.3 Message Transmission

Estimate:

```text
12–30 person-hours
```

---

## 8.4 Failure Handling

Tasks:

```text
timeouts
unreachable peers
reconnection
duplicate handling
```

Estimate:

```text
16–40 person-hours
```

---

# 18. WBS 9 — Peer Validation

## 9.1 Identity Validation

Estimate:

```text
8–16 person-hours
```

---

## 9.2 Signature Validation

Estimate:

```text
8–16 person-hours
```

---

## 9.3 Freshness and Replay Validation

Estimate:

```text
8–20 person-hours
```

---

## 9.4 Policy Context Validation

Estimate:

```text
8–20 person-hours
```

---

# 19. WBS 10 — Policy and Authority

## 10.1 Policy Model

Tasks:

```text
conditions
actions
authority scope
severity
constraints
```

Estimate:

```text
16–32 person-hours
```

---

## 10.2 Evidence vs Authority Separation

This is a core project requirement.

Tasks:

```text
represent evidence
represent action authority
ensure valid evidence does not equal unlimited permission
test authorization boundaries
```

Estimate:

```text
20–40 person-hours
```

---

## 10.3 Policy Evaluation

Estimate:

```text
16–32 person-hours
```

---

# 20. WBS 11 — Distributed Action

## 11.1 Action Request/Instruction

Estimate:

```text
12–24 person-hours
```

---

## 11.2 Remote Policy-Bounded Response

Estimate:

```text
20–50 person-hours
```

---

## 11.3 End-to-End Verification

Estimate:

```text
16–32 person-hours
```

---

# 21. WBS 12 — State and Audit

## 12.1 Local Audit Store

Estimate:

```text
12–24 person-hours
```

---

## 12.2 Distributed Timeline Correlation

Estimate:

```text
16–40 person-hours
```

---

## 12.3 Recovery/Reconciliation

Level-3 basic version:

```text
16–40 person-hours
```

Advanced version:

```text
40–100+ person-hours
```

---

# 22. WBS 13 — API

## 13.1 Node Status API

Estimate:

```text
8–16 person-hours
```

## 13.2 Alert API

Estimate:

```text
8–16 person-hours
```

## 13.3 Audit API

Estimate:

```text
8–20 person-hours
```

## 13.4 Demonstration API Integration

Estimate:

```text
12–24 person-hours
```

---

# 23. WBS 14 — Dashboard

The dashboard should be developed after or alongside stable APIs.

## 14.1 Mesh Overview

Estimate:

```text
12–24 person-hours
```

---

## 14.2 Security Timeline

Estimate:

```text
16–32 person-hours
```

---

## 14.3 Evidence Detail

Estimate:

```text
12–24 person-hours
```

---

## 14.4 Action/Audit View

Estimate:

```text
12–24 person-hours
```

---

## 14.5 Demo UX Polish

Estimate:

```text
16–40 person-hours
```

---

# 24. WBS 15 — Integration

Integration is not a final-week activity.

## 15.1 First Vertical Slice Integration

```text
sensor
→ event
→ detection
→ local action
```

Estimate:

```text
20–40 person-hours
```

---

## 15.2 Distributed Slice Integration

```text
assertion
→ mesh
→ validation
→ policy
→ peer action
```

Estimate:

```text
30–70 person-hours
```

---

## 15.3 Full System Integration

Estimate:

```text
30–80 person-hours
```

Integration estimates contain high uncertainty.

---

# 25. WBS 16 — Testing

## Unit Testing

Estimate:

```text
20–50 person-hours
```

## Integration Testing

Estimate:

```text
30–70 person-hours
```

## Security/Negative Testing

Estimate:

```text
20–50 person-hours
```

## Failure Testing

Estimate:

```text
20–50 person-hours
```

---

# 26. WBS 17 — Benchmarking

Level-4 primarily.

## Performance Harness

Estimate:

```text
16–40 person-hours
```

## Baseline Environment

Estimate:

```text
12–30 person-hours
```

## Experiment Execution

Estimate:

```text
20–60 person-hours
```

## Analysis and Figures

Estimate:

```text
20–50 person-hours
```

---

# 27. WBS 18 — Demonstration Preparation

## Demo Environment

Estimate:

```text
12–30 person-hours
```

## Runbook

Estimate:

```text
6–12 person-hours
```

## Rehearsal

Estimate:

```text
10–30 person-hours
```

## Backup/Fallback

Estimate:

```text
6–16 person-hours
```

---

# 28. WBS 19 — Research Evaluation

Estimate:

```text
40–120 person-hours
```

This range depends heavily on:

```text
number of experiments
node count
baseline complexity
data quality
statistical depth
```

---

# 29. Team Structure

For a three-person team, use **primary ownership**, not isolated silos.

Recommended workstreams:

## Team Member A — Local Security and Kernel Path

Primary ownership:

```text
Linux environment
sensor
event pipeline
detection
local enforcement
```

Secondary ownership:

```text
local performance testing
```

---

## Team Member B — Distributed Systems and Security Protocol

Primary ownership:

```text
node identity
cryptography
assertion schema
mesh transport
peer validation
```

Secondary ownership:

```text
distributed fault testing
```

---

## Team Member C — Policy, Integration and Evaluation Surface

Primary ownership:

```text
policy engine
distributed action integration
audit
API
dashboard
demo environment
```

Secondary ownership:

```text
benchmark tooling
documentation integration
```

---

# 30. Shared Responsibilities

All members must understand:

```text
overall architecture
threat model
protocol
main demo path
limitations
testing results
```

The project must not depend on one person being the only individual capable of running a critical module.

---

# 31. Dependency Graph

The critical conceptual dependency is:

```text
Linux Environment
    ↓
Sensor Feasibility
    ↓
Real Event Pipeline
    ↓
Detection
    ↓
Local Enforcement
    ↓
Vertical Slice Proven
```

In parallel:

```text
Node Environment
    ↓
Identity
    ↓
Assertion Schema
    ↓
Signing
    ↓
Transport
    ↓
Peer Validation
```

Then:

```text
Local Security Slice
+
Distributed Evidence Slice
    ↓
Policy/Authority
    ↓
Distributed Action
    ↓
Full Level-3 Integration
```

Then:

```text
Full System
    ↓
Hardening
    ↓
Repeatable Demo
    ↓
Level-3 Freeze
```

Only after this:

```text
Level-4 Experiments
```

---

# 32. Critical Path

The likely critical path is:

```text
Environment
→
Sensor Feasibility
→
Event Pipeline
→
Detection
→
Local Enforcement
→
First Vertical Slice
→
Integration with Distributed Layer
→
Policy/Authority
→
Distributed Action
→
Hardening
→
Demonstration
```

The sensor feasibility task is therefore a **Week-1 priority**.

Do not postpone it.

---

# 33. Parallel Work Opportunities

While Team Member A works on the real sensor:

```text
Member B:
identity
assertion schema
signature tests
transport prototype

Member C:
policy model
audit schema
API contracts
dashboard shell
test harness
```

This allows productive parallel development without waiting for the sensor.

---

# 34. Recommended 14-Week Roadmap

This is the primary planning baseline.

---

## Week 1 — Feasibility and Environment

### Goals

```text
Linux nodes running
repository initialized
sensor feasibility spike
basic network verified
```

### Mandatory exit criteria

```text
[ ] At least one real event reaches userspace.
[ ] Node A and Node B communicate.
[ ] Toolchains build reproducibly.
```

### Decision Gate G1

If the sensor approach fails:

```text
change sensor implementation approach
or
narrow monitored event scope
```

Do not continue assuming it will solve itself later.

---

## Week 2 — First Local Pipeline

```text
real event
→ normalized event
→ simple rule
→ alert/audit
```

Exit criteria:

```text
[ ] Repeatable detection.
[ ] No manual dashboard alert insertion.
```

---

## Week 3 — Local Containment

```text
detection
→ enforcement action
→ independent verification
```

Exit criteria:

```text
[ ] At least one real action is blocked/contained.
```

**Level-1 milestone.**

---

## Week 4 — Identity and Assertion

```text
node identity
assertion schema
sign
verify
replay/freshness prototype
```

Exit criteria:

```text
[ ] Valid assertion accepted.
[ ] Modified assertion rejected.
```

---

## Week 5 — Mesh Transport

```text
Node A
→ real assertion transmission
→ Node B
```

Exit criteria:

```text
[ ] Peer receives valid assertion.
[ ] Basic reconnect behavior tested.
```

---

## Week 6 — Peer Validation

```text
receive
→ identity
→ signature
→ freshness
→ validation result
```

Exit criteria:

```text
[ ] Invalid evidence rejected.
```

**Level-2 milestone.**

---

## Week 7 — Policy and Authority

```text
valid evidence
≠
automatic unlimited authority
```

Exit criteria:

```text
[ ] Policy produces deterministic allow/deny/defer decision.
```

---

## Week 8 — Distributed Action

```text
Node A event
→ assertion
→ Node B validation
→ policy
→ Node B action
```

Exit criteria:

```text
[ ] At least one real distributed response.
```

---

## Week 9 — Audit and Observability

```text
cross-node timeline
node status
alerts
actions
```

Exit criteria:

```text
[ ] Full demonstration chain inspectable.
```

---

## Week 10 — First Full Integration

Run:

```text
normal scenario
+
security scenario
+
local response
+
distributed response
```

Exit criteria:

```text
[ ] Complete chain succeeds at least once.
```

---

## Week 11 — Testing and Hardening

Focus:

```text
restarts
invalid evidence
network failure
action failure
repeatability
```

Exit criteria:

```text
[ ] Core chain succeeds repeatedly.
```

---

## Week 12 — Demonstration Freeze Candidate

Perform:

```text
5 consecutive demonstration rehearsals
```

Exit criteria:

```text
[ ] Repeatable Level-3 system.
```

---

## Week 13 — Benchmark and Evaluation Start

Only after Level-3 freeze.

Begin:

```text
latency
CPU
memory
network
baseline
```

---

## Week 14 — Experimental Campaign

Run selected research experiments.

Output:

```text
raw data
processed data
figures
results record
```

---

# 35. 16-Week Comfortable Roadmap

Weeks 1–12:

```text
Same Level-3 plan
```

Weeks 13–14:

```text
benchmarking
partition experiments
malicious-node scenarios
baseline comparison
```

Week 15:

```text
analysis
documentation
demo refinement
```

Week 16:

```text
selected enhancement
or
risk buffer
```

The final week should preferably remain partially uncommitted.

---

# 36. 10-Week Aggressive Roadmap

If academic time is limited:

## Weeks 1–2

```text
environment
sensor feasibility
event pipeline
detection
```

## Weeks 3–4

```text
local enforcement
identity
assertion
```

## Weeks 5–6

```text
transport
validation
policy
```

## Weeks 7–8

```text
distributed action
audit
integration
```

## Weeks 9–10

```text
testing
demo
documentation
```

In this plan:

```text
Level-4 becomes optional.
```

---

# 37. Effort Estimate by Delivery Level

## Level 1

Estimated:

```text
100–220 person-hours
```

---

## Level 2

Cumulative:

```text
180–360 person-hours
```

---

## Level 3

Cumulative:

```text
350–650 person-hours
```

---

## Level 4

Additional:

```text
120–300 person-hours
```

---

## Level 5

Variable:

```text
50–500+ additional person-hours
```

These ranges intentionally include uncertainty.

---

# 38. Realistic Weekly Commitment

For a three-person student team:

## Moderate commitment

```text
8 hours/person/week
= 24 team-hours/week
```

A 14-week period provides:

```text
336 theoretical person-hours
```

This is risky for the full Level-3 scope.

---

## Strong commitment

```text
12 hours/person/week
= 36 team-hours/week
```

Over 14 weeks:

```text
504 theoretical person-hours
```

This aligns better with the Level-3 estimate.

---

## High commitment

```text
18 hours/person/week
= 54 team-hours/week
```

Over 14 weeks:

```text
756 theoretical person-hours
```

This creates buffer for Level-4 or integration failures but may not be sustainable.

---

# 39. Recommended Commitment Baseline

For planning:

```text
12–15 productive hours/person/week
```

This gives approximately:

```text
36–45 team-hours/week
```

The team should track actual effort for the first two weeks and revise estimates.

---

# 40. Estimation Confidence

| Workstream | Confidence | Reason |
|---|---|---|
| Dashboard | Medium-high | conventional application work |
| API | Medium-high | conventional application work |
| Audit | Medium | integration dependent |
| Policy | Medium | scope dependent |
| Mesh transport | Medium | failure behavior uncertainty |
| Cryptography integration | Medium | canonicalization/key lifecycle risk |
| Sensor/eBPF | Low-medium | environment and kernel uncertainty |
| Enforcement | Low-medium | mechanism and safety uncertainty |
| Full integration | Low | emergent system behavior |
| Research evaluation | Low | depends on implemented system |

---

# 41. Risk-Based Scheduling

High-risk unknowns must be addressed early.

Priority order:

```text
1. Sensor feasibility
2. Real enforcement feasibility
3. Multi-node communication
4. Assertion validation
5. Distributed action
6. Integration
7. UI polish
8. Advanced research enhancements
```

This ordering prevents a polished dashboard from hiding an unproven core.

---

# 42. Mandatory Decision Gates

## G1 — Sensor Feasibility

Question:

```text
Can the selected environment observe the required real event?
```

If no:

```text
pivot implementation approach.
```

---

## G2 — Local Enforcement

Question:

```text
Can a detected event cause a real, independently verifiable action?
```

If no:

```text
narrow enforcement scope before building distributed complexity.
```

---

## G3 — Assertion Integrity

Question:

```text
Can valid evidence be accepted and tampered evidence rejected?
```

If no:

```text
do not proceed to authority decisions.
```

---

## G4 — Mesh Reliability

Question:

```text
Can two nodes exchange assertions repeatedly?
```

---

## G5 — Distributed Action

Question:

```text
Can validated evidence lead to a policy-bounded action on another node?
```

This is the primary Level-3 architectural gate.

---

## G6 — Level-3 Freeze

Question:

```text
Can the complete system survive repeated rehearsals?
```

If yes:

```text
freeze core scope.
```

---

# 43. Scope Cut Rules

When time is limited, cut features in this order:

```text
Advanced ML detection
→
complex consensus
→
CRDT state
→
large-scale simulation
→
heterogeneous scaling
→
complex dashboard visualization
→
advanced correlation
```

Do **not** cut:

```text
real event
real detection
real local action
real evidence integrity
real peer communication
real validation
real policy boundary
real distributed action
```

Those define the project.

---

# 44. Enhancement Entry Rule

An enhancement may start only when:

```text
Level-3 core is frozen
+
all critical tests pass
+
demo succeeds repeatedly
+
time buffer exists
```

Suggested threshold:

```text
at least 2–3 weeks of available time
```

before accepting a major enhancement.

---

# 45. Enhancement Prioritization Matrix

Score each candidate from 1–5.

| Criterion | Meaning |
|---|---|
| Research value | improves contribution |
| Demo value | improves evaluation |
| Reuse value | useful beyond project |
| Complexity | engineering cost |
| Risk | probability of destabilization |
| Time | calendar cost |

Suggested priority:

```text
High value
+
Low/medium complexity
+
Low destabilization risk
```

---

# 46. Candidate Enhancement Priority

Initial suggested order:

## Priority E1

```text
Improved experiment automation
```

Reason:

```text
Improves research quality without changing core architecture.
```

---

## Priority E2

```text
Heterogeneous ARM64/x86_64 testing
```

Reason:

```text
Strengthens real-world system relevance.
```

---

## Priority E3

```text
Advanced multi-event correlation
```

Reason:

```text
Improves detection sophistication.
```

---

## Priority E4

```text
Partition reconciliation improvements
```

Reason:

```text
Strengthens resilience research.
```

---

## Priority E5

```text
Quorum-based distributed action
```

High value, but significantly higher complexity.

---

## Priority E6

```text
CRDT/shared distributed state
```

Potential research value but should not be introduced without a defined state problem.

---

## Priority E7

```text
Byzantine/fault-tolerant consensus
```

Highest complexity and should normally remain outside the core academic timeline.

---

# 47. Milestone Definition

## M0 — Environment Ready

```text
Two Linux-capable nodes operational.
```

## M1 — Real Local Detection

```text
Real event detected.
```

## M2 — Real Local Containment

```text
Action independently verified.
```

## M3 — Signed Evidence

```text
Tampered evidence rejected.
```

## M4 — Peer Validation

```text
Remote node validates real assertion.
```

## M5 — Distributed Action

```text
Validated assertion causes bounded peer action.
```

## M6 — Full Level-3 Chain

```text
End-to-end scenario succeeds.
```

## M7 — Stable Demonstration

```text
Repeated rehearsals succeed.
```

## M8 — Level-4 Results

```text
Selected experiments complete.
```

---

# 48. Progress Tracking

Use milestone-based progress.

Do not report:

```text
"80% complete"
```

unless completion is tied to verified milestones.

Preferred:

```text
M0 COMPLETE
M1 COMPLETE
M2 COMPLETE
M3 IN PROGRESS
```

A module is not complete because code exists.

It is complete when:

```text
implemented
+
tested
+
integrated as required
+
documented
```

---

# 49. Weekly Status Template

```text
# Week [N]

## Completed
- [ ]

## Demonstrated
- [ ]

## In Progress
- [ ]

## Blocked
- [ ]

## Risks
- [ ]

## Hours Spent
- Member A:
- Member B:
- Member C:

## Next Week
- [ ]

## Scope Changes
- [ ]

## Decision Needed
- [ ]
```

---

# 50. Burn-Down Interpretation

Track:

```text
remaining critical work
```

rather than:

```text
number of files created
number of lines of code
number of UI screens
```

The best progress metric is:

```text
unverified critical capabilities remaining.
```

---

# 51. Integration Cadence

Recommended:

```text
Daily:
individual work

2–3 times/week:
short integration sync

Weekly:
full integrated build

Every 2 weeks:
milestone demonstration
```

Never allow separate branches to diverge for several weeks without integration.

---

# 52. Definition of Done

A task is done only if appropriate:

```text
[ ] code implemented
[ ] automated test exists
[ ] negative test considered
[ ] logs/errors handled
[ ] interface documented
[ ] integration verified
[ ] relevant documents updated
```

---

# 53. Schedule Risk Register

| Risk | Probability | Impact | Mitigation |
|---|---|---|---|
| eBPF feasibility issue | Medium | High | Week-1 spike |
| enforcement limitation | Medium | High | early proof |
| mesh instability | Medium | High | early two-node tests |
| integration delay | High | High | frequent integration |
| scope creep | High | High | Level-3 freeze |
| dashboard consumes time | High | Medium | delay polish |
| academic workload | High | Medium | realistic weekly commitments |
| environment failure | Medium | High | reproducible setup |
| member dependency | Medium | High | shared knowledge |

---

# 54. Critical Buffer

The final 15–20% of calendar time should not be assigned to new core features.

It should absorb:

```text
integration defects
kernel issues
network instability
test failures
demo failures
documentation gaps
```

A project with no buffer is not realistically scheduled.

---

# 55. Minimum Viable Level-3

If time becomes critical, the minimum Level-3 demonstration should be:

```text
Two Linux nodes

Node A:
real monitored event
→ deterministic detection
→ local containment
→ signed assertion

Node B:
receive assertion
→ verify identity/signature/freshness
→ evaluate policy
→ perform bounded local action

Both:
audit timeline
```

This is the minimum core that should remain intact.

---

# 56. Explicitly Deferred from Core

Unless time permits, do not require:

```text
production-scale deployment
full EDR feature set
AI/ML detection
blockchain ledger
global consensus
Byzantine fault tolerance
multi-cluster federation
large fleet management
full mobile support
commercial-grade UI
```

These may be future work.

---

# 57. Recommended First Build Sprint

The first sprint should contain only:

```text
SP-001 Create reproducible Linux node environment
SP-002 Verify kernel/eBPF feasibility
SP-003 Produce one real security-relevant event
SP-004 Transport event to userspace
SP-005 Normalize event
SP-006 Trigger one deterministic detection rule
SP-007 Record audit output
SP-008 Create Node A ↔ Node B connectivity
```

Estimated duration:

```text
1–2 weeks
```

Sprint success is more important than the amount of code written.

---

# 58. First Demonstrable Artifact

The first artifact should show:

```text
Terminal A:
real test activity

Terminal B / K-MeshShield:
event observed
→ rule triggered
→ alert generated
```

At this stage:

```text
No dashboard required.
No distributed action required.
No advanced protocol required.
```

This validates the foundation.

---

# 59. Core Project Calendar

The project should evolve:

```text
W1–W3
Prove local security

W4–W6
Prove secure evidence exchange

W7–W10
Prove distributed policy and action

W11–W12
Integrate and stabilize

W13+
Measure and enhance
```

This is the central roadmap of K-MeshShield.

---

# 60. Time Estimation Summary

| Level | Calendar estimate | Person-hour estimate |
|---|---:|---:|
| Level 0 | 1 week | 30–60 |
| Level 1 | 2–4 weeks cumulative | 100–220 |
| Level 2 | 4–7 weeks cumulative | 180–360 |
| Level 3 | 10–16 weeks cumulative | 350–650 |
| Level 4 | +3–6 weeks | +120–300 |
| Level 5 | variable | +50–500+ |

The recommended coordinator-facing commitment is:

> **Target a stable Level-3 implementation in approximately 12–16 weeks for a three-member team, with Level-4 evaluation performed afterward if the academic calendar and implementation stability permit.**

---

# 61. Final Planning Principle

K-MeshShield should not be planned as:

```text
"We will build everything we designed."
```

It should be planned as:

```text
"We will prove the core architecture with the smallest real system,
freeze that system once it is reliable,
measure it,
and only then spend remaining time on enhancements."
```

The development success chain is:

```text
FEASIBILITY
    ↓
LOCAL REALITY
    ↓
DISTRIBUTED REALITY
    ↓
INTEGRATION
    ↓
STABILITY
    ↓
DEMONSTRATION
    ↓
MEASUREMENT
    ↓
ENHANCEMENT
```

---

# 62. Immediate Next Action

Before beginning full implementation, the team should perform the following in order:

```text
1. Freeze the Level-3 minimum scope.
2. Create the repository structure.
3. Establish two Linux-capable nodes.
4. Run the sensor feasibility spike.
5. Define the first real event.
6. Build the first vertical slice.
7. Review results at Gate G1/G2.
```

No advanced enhancement should begin before these actions.

---

# 63. Document Completion State

DOC-16 is complete as the planning baseline.

The following values should be revised when real development begins:

```text
actual academic deadline
actual team weekly availability
actual hardware inventory
actual sensor feasibility outcome
actual module complexity
actual measured velocity
actual Level-3 completion date
```

The roadmap must be treated as a living execution document.

The architecture documents define what K-MeshShield should become.

DOC-16 defines how the team should realistically get there.