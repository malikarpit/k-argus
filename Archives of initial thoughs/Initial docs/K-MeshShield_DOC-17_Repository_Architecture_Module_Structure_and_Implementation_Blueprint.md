# K-MeshShield — DOC-17
## Repository Architecture, Module Structure & Implementation Blueprint

**Document ID:** KM-DOC-17  
**Project:** K-MeshShield  
**Document Type:** Repository Architecture and Implementation Blueprint  
**Status:** Planning Baseline  
**Format:** Markdown  
**Audience:** Project Team, Faculty Mentor, Technical Coordinator  
**Depends On:** DOC-01 through DOC-16  
**Primary Purpose:** Define the proposed repository structure, implementation modules, service boundaries, ownership model, interfaces, configuration layout, build order, and first implementation sequence for K-MeshShield.

---

# 1. Purpose

DOC-01 through DOC-16 define:

```text
why K-MeshShield exists;
what problem it addresses;
what the architecture should do;
how the system should be tested;
how the system should be demonstrated;
and how development should be scheduled.
```

The next engineering question is:

> What repository do we actually create, and what code do we write first?

DOC-17 answers that question.

It converts the conceptual system into:

```text
repository
    ↓
packages/crates/services
    ↓
module boundaries
    ↓
interfaces
    ↓
configuration
    ↓
execution order
    ↓
vertical slices
```

This document is intentionally an **implementation blueprint**, not source code.

The actual repository may evolve after feasibility experiments, especially around:

```text
kernel observation;
eBPF tooling;
enforcement;
transport;
```

However, module boundaries should not be changed casually because unnecessary restructuring creates integration cost.

---

# 2. Repository Design Principles

The repository should satisfy the following principles.

## P1 — Core Before Presentation

The repository must make it possible to run:

```text
sensor
→ event
→ detection
→ action
```

without requiring the dashboard.

---

## P2 — Distributed Logic Must Be Independently Testable

The following must be testable without the kernel sensor:

```text
identity
assertion creation
signing
validation
replay rejection
transport
policy decision
distributed action
```

---

## P3 — Hardware-Specific Code Must Be Isolated

Kernel-specific functionality must not spread across the project.

The rest of the system should interact with the sensor through stable event interfaces.

---

## P4 — Replaceable Boundaries

The implementation should permit future replacement of:

```text
sensor implementation
transport
storage
policy engine
dashboard
```

without rewriting the entire system.

---

## P5 — Demonstration Path Must Be Simple

The command path for the primary demo should eventually resemble:

```text
start-node
start-node
run-demo
```

Complex orchestration should be automated.

---

# 3. Recommended Primary Technology Direction

The implementation blueprint recommends a hybrid stack.

## Security-critical and systems components

Primary language:

```text
Rust
```

Candidate responsibilities:

```text
node runtime
event pipeline
identity
cryptography
assertion handling
mesh communication
peer validation
policy integration
audit core
sensor userspace integration
```

---

## Kernel observation

Primary direction:

```text
Linux eBPF
+
Rust userspace integration where practical
```

The exact eBPF framework must be selected after feasibility testing.

Candidate implementation paths may include:

```text
Rust-oriented eBPF tooling
or
C/BPF program + Rust userspace
```

This is a deliberate decision point rather than a claim that one framework is already selected.

---

## Dashboard

Recommended:

```text
TypeScript
React
Vite
```

Responsibilities:

```text
mesh overview
node status
security timeline
alerts
evidence inspection
actions
audit visualization
```

---

## API

Preferred first direction:

```text
Rust API layer
```

This avoids creating an unnecessary second backend if the node runtime already exposes the required state.

A separate Python service should only be introduced if it provides a clear benefit, such as:

```text
experimental analysis;
specialized data processing;
ML enhancement;
research tooling.
```

---

## Data/Experiment Analysis

Recommended:

```text
Python
pandas
matplotlib
Jupyter notebooks or reproducible scripts
```

These are primarily Level-4 research tools and should remain separate from the real-time security path.

---

# 4. Top-Level Repository Structure

Recommended structure:

```text
k-meshshield/
│
├── README.md
├── LICENSE
├── CONTRIBUTING.md
├── SECURITY.md
│
├── docs/
│   ├── architecture/
│   ├── protocol/
│   ├── security/
│   ├── testing/
│   ├── research/
│   ├── demonstration/
│   └── decisions/
│
├── crates/
│   ├── kms-core/
│   ├── kms-event/
│   ├── kms-detection/
│   ├── kms-enforcement/
│   ├── kms-identity/
│   ├── kms-assertion/
│   ├── kms-policy/
│   ├── kms-mesh/
│   ├── kms-audit/
│   ├── kms-node/
│   └── kms-api/
│
├── sensor/
│   ├── ebpf/
│   ├── userspace/
│   └── fixtures/
│
├── apps/
│   ├── kms-cli/
│   └── dashboard/
│
├── tools/
│   ├── demo/
│   ├── experiments/
│   ├── generators/
│   └── scripts/
│
├── tests/
│   ├── integration/
│   ├── security/
│   ├── scenarios/
│   └── fixtures/
│
├── deployments/
│   ├── local/
│   ├── vm/
│   └── raspberry-pi/
│
├── configs/
│   ├── examples/
│   ├── policies/
│   └── scenarios/
│
└── Cargo.toml
```

The exact names may change, but responsibilities should remain clear.

---

# 5. Repository Ownership Map

| Area | Primary Owner | Secondary Owner |
|---|---|---|
| `sensor/` | Member A | Member B |
| `kms-event` | Member A | Member C |
| `kms-detection` | Member A | Member C |
| `kms-enforcement` | Member A | Member C |
| `kms-identity` | Member B | Member A |
| `kms-assertion` | Member B | Member C |
| `kms-mesh` | Member B | Member C |
| `kms-policy` | Member C | Member B |
| `kms-audit` | Member C | Member B |
| `kms-node` | Shared | All |
| `kms-api` | Member C | Shared |
| `dashboard` | Member C | Shared |
| experiments | Member C | All |
| integration tests | Shared | All |

Ownership means:

```text
primary implementation responsibility
```

It does not mean other members cannot modify the module.

---

# 6. Cargo Workspace

The Rust backend should preferably use a workspace.

Conceptual root configuration:

```text
Cargo workspace
│
├── kms-core
├── kms-event
├── kms-detection
├── kms-enforcement
├── kms-identity
├── kms-assertion
├── kms-policy
├── kms-mesh
├── kms-audit
├── kms-node
└── kms-api
```

Benefits:

```text
shared dependency management;
clear package boundaries;
independent unit tests;
controlled dependency direction;
easier integration.
```

---

# 7. Dependency Direction

The project should avoid circular architecture.

Recommended conceptual direction:

```text
                    kms-core
                        │
        ┌───────────────┼───────────────┐
        ↓               ↓               ↓
    kms-event       kms-identity    kms-policy
        │               │               │
        ↓               ↓               ↓
  kms-detection    kms-assertion   kms-enforcement
        │               │               │
        └───────────────┼───────────────┘
                        ↓
                     kms-mesh
                        ↓
                    kms-audit
                        ↓
                     kms-node
                        ↓
                      kms-api
```

This is conceptual.

The important rule is:

> High-level orchestration depends on lower-level abstractions; low-level packages must not depend on the dashboard or API.

---

# 8. `kms-core`

## Purpose

Contain shared domain primitives.

Examples:

```text
NodeId
EventId
AssertionId
ActionId
PolicyId
Timestamp
Severity
Result types
Error types
```

It should **not** contain:

```text
database queries;
HTTP handlers;
UI models;
kernel-specific logic.
```

---

# 9. `kms-event`

## Purpose

Represent normalized security-relevant events.

Conceptual flow:

```text
Raw Sensor Event
        ↓
Normalization
        ↓
SecurityEvent
```

Possible structure:

```text
SecurityEvent
├── event_id
├── node_id
├── timestamp
├── event_type
├── subject
├── context
└── metadata
```

The schema must be versionable.

---

# 10. `kms-detection`

## Purpose

Transform normalized events into security decisions.

Initial interface concept:

```text
SecurityEvent
    ↓
DetectionEngine
    ↓
DetectionResult
```

Example result:

```text
DetectionResult
├── detection_id
├── matched
├── severity
├── rule_id
├── reason
└── evidence_reference
```

The first implementation should prioritize:

```text
deterministic rules
```

over advanced ML.

---

# 11. `kms-enforcement`

## Purpose

Apply local bounded security actions.

Conceptual flow:

```text
AuthorizedAction
    ↓
EnforcementEngine
    ↓
EnforcementResult
```

Example result:

```text
EnforcementResult
├── action_id
├── status
├── started_at
├── completed_at
└── verification
```

A critical design rule:

> Detection should request an action; enforcement should execute only an action that has passed the required authorization boundary.

---

# 12. `kms-identity`

## Purpose

Manage node identity and cryptographic material.

Responsibilities:

```text
node identifier;
key generation;
public key representation;
key loading;
identity verification.
```

It should not automatically own:

```text
policy authority;
global trust decisions;
UI authentication.
```

---

# 13. `kms-assertion`

## Purpose

Represent portable security evidence.

Conceptual assertion:

```text
SecurityAssertion
├── assertion_id
├── version
├── issuer_node
├── issued_at
├── evidence
├── context
├── digest
└── signature
```

Core operations:

```text
build
canonicalize
digest
sign
verify
validate
```

Canonicalization is security-sensitive.

Therefore:

```text
same semantic assertion
must produce
same signable representation
```

under the defined protocol rules.

---

# 14. `kms-policy`

## Purpose

Decide what a node is allowed to do.

Input:

```text
validated assertion
+
local context
+
policy
```

Output:

```text
ALLOW
DENY
DEFER
ESCALATE
```

or equivalent domain decisions.

The policy engine should not assume:

```text
valid signature
=
authorized action
```

That separation is fundamental.

---

# 15. `kms-mesh`

## Purpose

Provide peer communication.

Responsibilities:

```text
peer management;
connection lifecycle;
message framing;
send;
receive;
timeouts;
reconnect.
```

The transport should expose domain messages rather than UI concepts.

Example:

```text
MeshMessage
├── SecurityAssertion
├── ActionRequest
├── ActionResult
└── HealthMessage
```

---

# 16. `kms-audit`

## Purpose

Record significant system decisions and outcomes.

Suggested events:

```text
EVENT_OBSERVED
DETECTION_TRIGGERED
LOCAL_ACTION_REQUESTED
LOCAL_ACTION_APPLIED
ASSERTION_CREATED
ASSERTION_SENT
ASSERTION_RECEIVED
ASSERTION_VALIDATED
POLICY_DECISION
DISTRIBUTED_ACTION_REQUESTED
DISTRIBUTED_ACTION_APPLIED
ERROR
```

Audit should support:

```text
chronological reconstruction;
cross-node correlation;
demonstration timeline;
experiment extraction.
```

---

# 17. `kms-node`

## Purpose

Act as the main orchestration runtime.

It should wire:

```text
sensor
event pipeline
detection
enforcement
identity
assertion
mesh
policy
audit
```

Conceptual lifecycle:

```text
load configuration
    ↓
initialize identity
    ↓
initialize audit
    ↓
initialize policy
    ↓
initialize mesh
    ↓
initialize sensor
    ↓
start event loop
```

---

# 18. `kms-api`

## Purpose

Expose read-oriented system state to the dashboard and tools.

Recommended first APIs:

```text
GET /health
GET /nodes
GET /nodes/{id}
GET /alerts
GET /assertions
GET /actions
GET /audit
GET /timeline
```

Sensitive actions should not be exposed casually through an unrestricted API.

If operator actions are implemented later, they require explicit authorization.

---

# 19. Sensor Directory

Recommended:

```text
sensor/
├── ebpf/
│   ├── src/
│   └── build/
│
├── userspace/
│   ├── src/
│   └── tests/
│
└── fixtures/
```

The final structure depends on the chosen eBPF framework.

---

# 20. Sensor Abstraction Boundary

The rest of K-MeshShield should not need to know whether the event originated from:

```text
eBPF;
test generator;
simulation fixture;
future alternative sensor.
```

All should produce the normalized domain object:

```text
SecurityEvent
```

This enables:

```text
unit testing without kernel dependencies;
demo fixtures;
alternative sensor implementations.
```

---

# 21. Important Distinction: Test Fixtures vs Fake System

A fixture may generate a `SecurityEvent` for isolated testing.

However:

```text
fixture-generated event
≠
proof of real monitoring
```

The final Level-3 demonstration must include the real sensor path where claimed.

---

# 22. Node Runtime Configuration

Recommended configuration categories:

```text
node
identity
sensor
detection
enforcement
mesh
policy
audit
api
logging
```

Example conceptual file:

```text
node:
  id: node-a

mesh:
  listen_address: ...
  peers: ...

policy:
  file: ...

audit:
  storage: ...

sensor:
  enabled: true
```

Actual secrets must not be stored in committed configuration files.

---

# 23. Configuration Structure

Recommended:

```text
configs/
├── examples/
│   ├── node-a.example.yaml
│   └── node-b.example.yaml
│
├── policies/
│   ├── development.yaml
│   ├── demo.yaml
│   └── test.yaml
│
└── scenarios/
    ├── normal.yaml
    ├── suspicious.yaml
    └── partition.yaml
```

---

# 24. Policy Structure

A policy should be human-reviewable.

Conceptual form:

```text
rule:
  id: distributed-response-001

when:
  assertion_type: ...
  severity: high

authority:
  required: ...

action:
  type: ...

constraints:
  target_scope: ...
  expiry: ...
```

The exact policy language should remain deliberately simple for Level 3.

Do not build a general-purpose policy programming language unless research requires it.

---

# 25. Application Commands

Recommended CLI structure:

```text
kms node start
kms node status
kms identity init
kms peer list
kms policy validate
kms audit tail
kms demo run
```

These commands may be implemented progressively.

---

# 26. Development Profiles

The project should support separate modes.

## Development

```text
verbose logs;
local fixtures permitted;
relaxed demonstration setup;
safe enforcement.
```

---

## Test

```text
deterministic;
isolated;
temporary storage;
repeatable.
```

---

## Demo

```text
real sensor where required;
known nodes;
known policy;
controlled test scenario;
presentation-friendly output.
```

---

## Experimental

```text
measurement enabled;
minimal UI influence;
metrics preserved;
controlled parameters.
```

---

# 27. End-to-End Data Flow

The primary flow should eventually be:

```text
Linux Activity
    ↓
eBPF/Sensor
    ↓
Raw Event
    ↓
SecurityEvent
    ↓
DetectionEngine
    ↓
DetectionResult
    ├───────────────────────────────┐
    ↓                               │
Local Enforcement                   │
    ↓                               │
EnforcementResult                   │
    ↓                               │
SecurityAssertion                   │
    ↓                               │
Sign                               │
    ↓                               │
Mesh Transport                      │
                                    ↓
                              Peer Receives
                                    ↓
                              Validate Identity
                                    ↓
                              Verify Signature
                                    ↓
                              Verify Freshness
                                    ↓
                              Policy Evaluation
                                    ↓
                              Authorized Action
                                    ↓
                              Peer Enforcement
                                    ↓
                              Audit
```

Audit records should be generated at important transitions rather than only at the end.

---

# 28. First Vertical Slice

The first implementation target is deliberately small.

```text
Real test activity
    ↓
Sensor observes one event
    ↓
SecurityEvent generated
    ↓
Rule matches
    ↓
Audit entry created
```

This slice should not depend on:

```text
dashboard;
distributed action;
advanced cryptography;
large storage layer.
```

---

# 29. Second Vertical Slice

```text
Real test activity
    ↓
Sensor
    ↓
SecurityEvent
    ↓
Detection
    ↓
Local enforcement
    ↓
Independent verification
```

This completes the first meaningful local security proof.

---

# 30. Third Vertical Slice

```text
DetectionResult
    ↓
SecurityAssertion
    ↓
Sign
    ↓
Node B receives
    ↓
Verify
    ↓
Audit
```

---

# 31. Fourth Vertical Slice

```text
Validated Assertion
    ↓
Policy
    ↓
Decision
    ↓
Bounded Action
    ↓
Independent Verification
```

At this point, the Level-3 architecture is represented end-to-end.

---

# 32. Interface-First Development

Before connecting modules, define domain contracts.

Examples:

```text
SecurityEvent
DetectionResult
SecurityAssertion
ValidationResult
PolicyDecision
ActionRequest
ActionResult
AuditRecord
```

Each interface should define:

```text
required fields;
validation requirements;
versioning;
failure representation.
```

---

# 33. Error Handling Model

Errors should not be represented only as arbitrary strings.

Conceptual categories:

```text
ConfigurationError
IdentityError
SensorError
EventError
DetectionError
AssertionError
ValidationError
TransportError
PolicyError
EnforcementError
AuditError
```

Every major failure should produce enough context for:

```text
debugging;
audit;
testing;
demo diagnosis.
```

Sensitive secrets must not appear in logs.

---

# 34. Logging Model

Recommended categories:

```text
TRACE
DEBUG
INFO
WARN
ERROR
```

Important domain transitions should also include structured fields such as:

```text
node_id
event_id
assertion_id
action_id
peer_id
result
```

This enables cross-component correlation.

---

# 35. Correlation IDs

The implementation should propagate identifiers.

Example:

```text
event_id
    ↓
detection_id
    ↓
assertion_id
    ↓
action_id
```

Audit records should link these entities.

This is essential for reconstructing:

```text
one event
→
all resulting decisions.
```

---

# 36. Storage Strategy

Level-3 should avoid premature database complexity.

Possible initial strategy:

```text
structured local storage
```

Requirements:

```text
append audit records;
query recent state;
extract experiment data;
preserve evidence references.
```

A more advanced distributed state store can remain future work unless the implementation requires it.

---

# 37. API-to-Dashboard Boundary

The dashboard should consume API representations.

It must not:

```text
directly parse node internal files;
own policy decisions;
construct fake security state;
be required for node operation.
```

The system should continue operating if the dashboard stops.

---

# 38. Dashboard Development Order

Implement in this order:

```text
1. Static shell
2. Node status
3. Security timeline
4. Alerts
5. Evidence detail
6. Actions
7. Demo polish
```

Do not begin advanced visualization before the APIs contain real state.

---

# 39. Test Repository Structure

Recommended:

```text
tests/
├── integration/
│   ├── local_detection/
│   ├── local_enforcement/
│   ├── assertion/
│   ├── mesh/
│   └── distributed_action/
│
├── security/
│   ├── tampering/
│   ├── replay/
│   ├── unauthorized_action/
│   └── invalid_identity/
│
├── scenarios/
│   ├── normal/
│   ├── suspicious/
│   ├── partition/
│   └── recovery/
│
└── fixtures/
```

---

# 40. Required Early Tests

Before UI work becomes significant:

```text
[ ] Valid assertion verifies.
[ ] Modified assertion fails.
[ ] Expired assertion fails.
[ ] Replay is rejected.
[ ] Unknown identity is rejected.
[ ] Policy can deny valid evidence.
[ ] Local enforcement failure is recorded.
```

These tests protect the core security model.

---

# 41. Scenario Runner

A scenario runner should eventually automate:

```text
prepare environment
→ trigger scenario
→ wait for expected events
→ collect audit
→ validate expected outcome
```

Conceptual commands:

```text
kms-scenario normal
kms-scenario suspicious
kms-scenario replay
kms-scenario partition
```

The implementation may initially use shell/Python tooling.

---

# 42. Demo Tooling

Recommended directory:

```text
tools/demo/
├── start-all.sh
├── reset.sh
├── verify.sh
├── run-primary-scenario.sh
└── collect-evidence.sh
```

The goal is to reduce human error during evaluation.

---

# 43. Experiment Tooling

Recommended:

```text
tools/experiments/
├── run_latency.py
├── run_resource_profile.py
├── run_partition.py
├── run_adversarial.py
├── collect.py
└── analyze.py
```

These scripts should eventually map directly to DOC-13/DOC-14 experiment records.

---

# 44. Deployment Layout

## Local Development

```text
Mac
├── Linux VM A
└── Linux VM B
```

## Physical Demonstration Option

```text
Mac
+
Raspberry Pi
+
Linux VM or second physical node
```

## Heterogeneous Evaluation Option

```text
x86_64 Linux
+
ARM64 Linux
```

---

# 45. Environment Files

Do not commit secrets.

Recommended:

```text
.env.example
config.example.yaml
```

Ignored:

```text
.env
keys/
certificates/private/
runtime/
```

---

# 46. Security of the Repository

The repository must not contain:

```text
private keys;
tokens;
credentials;
personal network addresses unless intentionally documented;
captured sensitive evidence.
```

Pre-commit checks should eventually detect obvious secret patterns.

---

# 47. CI Direction

Initial CI should validate:

```text
formatting;
build;
unit tests;
protocol tests;
integration tests where environment permits.
```

Sensor-specific integration tests may require a dedicated Linux environment.

Do not block the entire repository on platform-specific tests that cannot run in every CI environment.

---

# 48. Recommended Branch Strategy

For a student team:

```text
main
development
feature/<name>
fix/<name>
```

Recommended rule:

```text
main
=
demonstration-capable or known-stable baseline.
```

Do not merge incomplete experimental work into the main demonstration path without a rollback strategy.

---

# 49. Pull Request Expectations

A change affecting a core interface should include:

```text
description;
affected modules;
tests;
breaking changes;
migration notes.
```

Core changes should be reviewed by at least one other team member.

---

# 50. Architecture Decision Records

Store decisions in:

```text
docs/decisions/
```

Suggested naming:

```text
ADR-001-implementation-language.md
ADR-002-sensor-framework.md
ADR-003-mesh-transport.md
ADR-004-identity-and-signing.md
ADR-005-audit-storage.md
```

Each ADR should contain:

```text
Context
Decision
Alternatives
Consequences
Status
```

---

# 51. First ADRs Required

Before major implementation, resolve:

## ADR-001

```text
Primary systems language
```

Recommended initial decision:

```text
Rust
```

---

## ADR-002

```text
Linux sensor/eBPF framework
```

Status:

```text
Deferred pending feasibility spike
```

---

## ADR-003

```text
Initial mesh transport
```

Status:

```text
Select after requirements and feasibility review
```

---

## ADR-004

```text
Identity and signature primitive/library strategy
```

Status:

```text
Select established cryptographic libraries; avoid custom cryptography
```

---

# 52. Module Completion Order

Recommended exact order:

```text
1. kms-core
2. Development environment
3. sensor feasibility
4. kms-event
5. kms-audit minimal
6. kms-detection
7. local enforcement
8. integration test for local slice
9. kms-identity
10. kms-assertion
11. assertion tests
12. kms-mesh
13. peer validation
14. kms-policy
15. distributed action
16. kms-node integration
17. API
18. dashboard
19. benchmark tooling
20. enhancements
```

---

# 53. Why Dashboard Comes Late

The dashboard is useful but dangerous as an early priority.

If built first, it can create the illusion:

```text
UI exists
=
system exists
```

Therefore:

```text
real event path first
```

The dashboard should visualize a system already capable of producing real state.

---

# 54. Why Advanced Detection Comes Late

The project can prove its architecture with deterministic detection.

The difficult contribution is not necessarily:

```text
"Can we build another classifier?"
```

It is:

```text
"Can independent nodes observe, validate, and coordinate bounded security responses correctly?"
```

Therefore, ML is an enhancement unless the research question changes.

---

# 55. Why Distributed State Comes Late

Do not introduce:

```text
global distributed database
CRDT
consensus
blockchain
```

until a concrete state synchronization problem requires it.

The Level-3 architecture should first prove:

```text
message
→ validation
→ decision
→ action
```

---

# 56. Repository Bootstrap Sequence

The first actual repository creation should follow:

```text
mkdir k-meshshield
git init

create Cargo workspace
create docs skeleton
create sensor skeleton
create dashboard shell
create tests skeleton

build empty workspace
run initial CI
```

Then immediately move to:

```text
sensor feasibility
```

rather than spending days on repository cosmetics.

---

# 57. First Week Repository Deliverables

At the end of Week 1, the repository should contain:

```text
[ ] README with setup status
[ ] workspace builds
[ ] two-node environment instructions
[ ] first ADRs
[ ] sensor feasibility prototype
[ ] one event fixture
[ ] one normalized event type
[ ] minimal audit output
```

This is a stronger Week-1 result than:

```text
[ ] beautiful dashboard
[ ] many empty modules
[ ] dozens of architecture files
```

---

# 58. Minimal README Structure

```text
# K-MeshShield

## What It Is

## Current Implementation Status

## Quick Start

## Architecture

## Supported Environments

## Development Setup

## Running a Node

## Running Tests

## Demo Scenario

## Limitations

## Security

## Documentation
```

The implementation status section should be continuously updated.

---

# 59. Implementation Status Labels

Use explicit labels:

```text
PLANNED
PROTOTYPE
IMPLEMENTED
TESTED
INTEGRATED
DEMO-READY
EXPERIMENTALLY EVALUATED
DEFERRED
```

Example:

| Capability | Status |
|---|---|
| Sensor | PROTOTYPE |
| Detection | IMPLEMENTED |
| Local enforcement | TESTED |
| Assertion signing | IMPLEMENTED |
| Peer validation | PROTOTYPE |
| Distributed action | DEFERRED |

This prevents documentation from overstating progress.

---

# 60. Level-3 Repository Freeze

Before final evaluation:

```text
tag: v0.3-level3
```

The frozen release should contain:

```text
source;
configuration;
tests;
demo scripts;
environment instructions;
known limitations.
```

No major architecture changes should occur after freeze without an explicit reason.

---

# 61. Level-4 Research Branch

Research experiments may continue after Level-3 freeze.

Recommended conceptual branch:

```text
research/level4
```

The stable Level-3 demo must remain recoverable.

---

# 62. Final Repository Success Criteria

The repository architecture is successful if a technically competent reviewer can:

```text
clone repository
    ↓
understand module boundaries
    ↓
prepare supported environment
    ↓
run tests
    ↓
start two nodes
    ↓
execute the defined scenario
    ↓
observe the real security chain
```

without requiring undocumented personal knowledge from the original developers.

---

# 63. Immediate Implementation Sequence

The actual next technical sequence should be:

```text
STEP 1
Create repository and workspace.

STEP 2
Create Linux Node A and Node B.

STEP 3
Run sensor/eBPF feasibility experiment.

STEP 4
Select the smallest real event.

STEP 5
Implement Raw Event → SecurityEvent.

STEP 6
Implement deterministic rule.

STEP 7
Record audit event.

STEP 8
Verify first local vertical slice.

STEP 9
Implement one local enforcement action.

STEP 10
Only then begin identity/assertion/mesh work.
```

---

# 64. Final Blueprint Principle

K-MeshShield should be implemented as a collection of independently testable security components connected through explicit domain contracts.

The repository should support this engineering progression:

```text
REAL OBSERVATION
    ↓
NORMALIZED EVENT
    ↓
DETECTION
    ↓
LOCAL ACTION
    ↓
SIGNED EVIDENCE
    ↓
PEER VALIDATION
    ↓
POLICY DECISION
    ↓
DISTRIBUTED ACTION
    ↓
AUDIT
```

The repository structure must serve this flow.

It must not become a collection of folders created merely to look architecturally sophisticated.

---

# 65. Document Completion State

DOC-17 is complete as the proposed implementation and repository blueprint.

The following decisions remain intentionally subject to feasibility and ADR review:

```text
exact eBPF framework;
exact transport implementation;
exact storage engine;
exact cryptographic library;
exact API framework;
exact deployment orchestration.
```

These must be selected based on:

```text
real feasibility;
maintainability;
security;
team capability;
academic timeline.
```

The next implementation action is therefore not to build every crate.

It is to create the repository baseline and immediately prove the sensor path.