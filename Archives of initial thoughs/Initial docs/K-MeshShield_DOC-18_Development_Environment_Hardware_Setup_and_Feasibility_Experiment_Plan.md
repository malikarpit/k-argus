# K-MeshShield — DOC-18
## Development Environment, Hardware Setup & Feasibility Experiment Plan

**Document ID:** KM-DOC-18  
**Project:** K-MeshShield  
**Document Type:** Development Environment and Feasibility Plan  
**Status:** Implementation Preparation Baseline  
**Format:** Markdown  
**Audience:** Project Team, Faculty Mentor, Technical Coordinator  
**Depends On:** DOC-01 through DOC-17  
**Primary Purpose:** Define the practical development environment, machine roles, operating-system requirements, network topology, feasibility experiments, decision gates, and go/no-go criteria required before full implementation of K-MeshShield.

---

# 1. Purpose

The K-MeshShield architecture contains several components that are easy to describe but must be proven in practice before the team commits significant development time.

The highest-risk assumptions include:

```text
Can the chosen Linux sensor observe the required real activity?

Can userspace reliably receive and normalize those events?

Can a local security response be applied and independently verified?

Can two heterogeneous Linux-capable nodes exchange and validate security assertions?

Can the complete path operate within student-project hardware constraints?
```

DOC-18 exists to answer these questions experimentally.

This document therefore defines:

```text
development machine roles;
virtual-machine topology;
physical-device topology;
network setup;
software preparation;
feasibility experiments;
success criteria;
failure criteria;
decision gates;
fallback paths.
```

The purpose is not merely to install tools.

The purpose is to reduce the probability of discovering a fundamental technical limitation after weeks of implementation.

---

# 2. Core Environment Strategy

The recommended environment strategy is:

```text
Mac
=
primary development and orchestration machine

Linux VM A
=
primary sensor/detection node

Linux VM B
=
primary peer/receiver node

Raspberry Pi 5
=
optional ARM64 heterogeneous node and physical deployment target
```

This gives the project three increasingly realistic environments.

---

# 3. Environment Levels

## Level E0 — Local Development

```text
Mac
└── source code
    ├── editor
    ├── Git
    ├── Rust
    ├── frontend development
    └── experiment orchestration
```

Purpose:

```text
fast iteration;
code writing;
repository management;
cross-platform components.
```

---

## Level E1 — Virtual Two-Node System

```text
Mac Host
│
├── Linux VM A
│   └── K-MeshShield Node A
│
└── Linux VM B
    └── K-MeshShield Node B
```

Purpose:

```text
primary Level-3 development environment.
```

This environment allows:

```text
real Linux processes;
real networking;
real process isolation;
real sensor feasibility;
real peer communication.
```

---

## Level E2 — Physical/Heterogeneous System

```text
Mac
│
├── Linux VM
│
└── Raspberry Pi 5
    └── ARM64 Linux Node
```

Purpose:

```text
heterogeneous architecture testing;
physical-device demonstration;
ARM64 validation;
resource profiling.
```

---

# 4. Why the Mac Is Not the Primary Sensor Target

The primary architecture under consideration relies on Linux-specific capabilities, particularly for kernel-level event observation.

Therefore:

```text
macOS host
≠
primary production-equivalent sensor target
```

The Mac remains highly valuable for:

```text
development;
Rust compilation;
frontend work;
repository management;
VM orchestration;
dashboard display;
demo coordination.
```

The actual sensor feasibility work should occur inside a real Linux kernel environment.

---

# 5. Important Virtualization Constraint

Not every Linux VM configuration provides equivalent kernel or eBPF capabilities.

The team must therefore treat:

```text
"Linux VM boots successfully"
```

and:

```text
"Required eBPF capability works correctly"
```

as separate facts.

The feasibility phase must explicitly verify:

```text
kernel version;
BPF support;
required privileges;
tracepoint availability;
program loading;
userspace event delivery.
```

---

# 6. Recommended Initial Operating-System Target

The project should select a stable Linux distribution and kernel environment suitable for:

```text
development;
BPF experimentation;
Rust tooling;
network testing.
```

The exact distribution/version should be recorded in an ADR after environment validation.

Selection criteria:

```text
stable kernel;
documentation quality;
package availability;
virtual-machine compatibility;
Raspberry Pi support if possible;
team familiarity.
```

The project should avoid using an experimental operating-system build as the primary baseline unless a specific requirement justifies it.

---

# 7. Machine Role Definitions

## 7.1 Mac Development Host

Primary responsibilities:

```text
source editing;
Git;
code review;
frontend development;
documentation;
dashboard;
VM control;
test orchestration;
experiment analysis.
```

The Mac should not be treated as the only node in distributed tests.

---

## 7.2 Node A — Observation and Origin Node

Primary initial responsibilities:

```text
sensor execution;
event generation;
event normalization;
detection;
local enforcement;
assertion generation;
assertion signing;
assertion transmission.
```

This is the most important node for the initial feasibility phase.

---

## 7.3 Node B — Validation and Response Node

Primary initial responsibilities:

```text
peer communication;
assertion reception;
identity validation;
signature verification;
freshness validation;
policy evaluation;
bounded distributed response;
audit.
```

---

## 7.4 Raspberry Pi 5 — Optional Node C

The Raspberry Pi is not required to complete the first virtual Level-3 system.

However, it can provide substantial value after the basic architecture works.

Possible roles:

```text
ARM64 peer;
physical demonstration node;
resource-constrained node;
heterogeneous architecture target;
continuous test node.
```

---

# 8. Recommended Network Topology

Initial topology:

```text
                 Host Development Machine
                           │
                     Development Network
                           │
             ┌─────────────┴─────────────┐
             │                           │
        Node A                        Node B
        Linux                         Linux
        Origin                        Peer
```

The two nodes should be able to:

```text
ping each other;
resolve configured peer addresses;
open only required test ports;
operate without dependence on public internet during the core demo.
```

---

# 9. Local Network Isolation

The project should distinguish:

```text
development traffic
```

from:

```text
public network exposure.
```

The primary prototype should preferably operate inside a controlled local network.

This reduces:

```text
accidental exposure;
environment instability;
demo dependence on internet access.
```

---

# 10. Naming Convention

Use stable development names:

```text
kms-dev-host
kms-node-a
kms-node-b
kms-node-pi
```

Avoid using personal device names inside protocol logic.

---

# 11. Addressing Strategy

For development:

```text
configured local addresses
```

are acceptable.

However, addresses should be abstracted through configuration rather than embedded into source code.

Example conceptual configuration:

```text
node:
  id: kms-node-a

mesh:
  listen: 0.0.0.0:<port>
  peers:
    - kms-node-b:<port>
```

---

# 12. Required Software Categories

The exact commands depend on the chosen environment, but the following categories are required.

## Development Host

```text
Git
Rust toolchain
Node.js
package manager
editor/IDE
VM tooling
terminal tools
```

---

## Linux Nodes

```text
Git
Rust toolchain or runtime binaries
compiler/build dependencies
kernel/BPF development dependencies
network tools
system inspection tools
logging tools
```

---

# 13. Development Environment Reproducibility

Every team member should be able to reproduce the environment.

Therefore, the repository should eventually contain:

```text
docs/environment/
├── mac-development.md
├── linux-node.md
├── raspberry-pi.md
└── troubleshooting.md
```

The team should not depend on:

```text
"it works on my machine"
```

as the only environment documentation.

---

# 14. Feasibility Phase Philosophy

The feasibility phase does not attempt to build K-MeshShield.

It attempts to invalidate or validate critical assumptions as cheaply as possible.

Each experiment should answer one concrete question.

Bad experiment:

```text
Try building the entire sensor system.
```

Good experiment:

```text
Can a program attach to the selected kernel event source and deliver one event to userspace?
```

---

# 15. Feasibility Experiment Sequence

The recommended sequence is:

```text
FE-01
Linux environment validation

FE-02
Kernel/BPF capability validation

FE-03
Minimal event observation

FE-04
Userspace event delivery

FE-05
Event normalization

FE-06
Local detection

FE-07
Bounded local enforcement

FE-08
Independent enforcement verification

FE-09
Node-to-node communication

FE-10
Identity and assertion validation

FE-11
Distributed policy decision

FE-12
End-to-end feasibility slice
```

The team should not skip directly to FE-12.

---

# 16. FE-01 — Linux Environment Validation

## Question

Can the selected Linux environments support the planned development and execution workflow?

## Setup

Prepare:

```text
Node A
Node B
```

Verify:

```text
operating system;
kernel version;
architecture;
available storage;
available memory;
network interface;
inter-node connectivity.
```

## Record

```text
distribution;
release;
kernel;
architecture;
CPU;
memory;
storage;
network mode.
```

## Success Criteria

```text
Both nodes boot reliably.

Both nodes can communicate.

Development tooling can execute.

The environment can be recreated.
```

## Failure Criteria

```text
VM instability;
network failure;
unsupported architecture;
unreproducible setup.
```

## Output

```text
Environment Baseline Record
```

---

# 17. FE-02 — Kernel/BPF Capability Validation

## Question

Can the selected Linux environment load and execute the required class of BPF program?

## Verify

At minimum:

```text
BPF capability exists;
required kernel interfaces are available;
program loading is possible;
permissions are understood.
```

The experiment must not assume success based only on package installation.

## Success

```text
A minimal BPF program can be loaded or the chosen framework's smallest supported example runs successfully.
```

## Failure

```text
Required program cannot be loaded due to virtualization or kernel limitations.
```

## Decision

If failure occurs:

```text
1. change VM configuration;
2. change VM technology;
3. test physical Raspberry Pi;
4. select a different supported event-observation approach;
5. revise scope.
```

---

# 18. FE-03 — Minimal Real Event Observation

## Question

Can Node A observe one real security-relevant operating-system event?

The initial event must be selected for:

```text
availability;
repeatability;
low ambiguity;
safe triggering.
```

The event should not initially require complex behavioral classification.

The experiment should produce:

```text
real system activity
→
observable kernel event.
```

---

# 19. Initial Event Selection Criteria

The first event should be:

```text
easy to trigger;
easy to identify;
repeatable;
available through the selected sensor path;
safe;
not dependent on destructive behavior.
```

Candidate categories may include:

```text
process execution;
file access;
network connection;
other supported system events.
```

The final selection should be recorded after FE-02.

---

# 20. FE-04 — Kernel-to-Userspace Event Delivery

## Question

Can the observed event reliably reach the K-MeshShield userspace process?

Target flow:

```text
real activity
    ↓
kernel observation
    ↓
BPF event
    ↓
userspace receiver
    ↓
structured output
```

The userspace output should contain enough information to demonstrate that the event was real and identifiable.

Example conceptual output:

```text
timestamp
event type
process identifier
relevant subject
```

The exact fields depend on the selected event.

---

# 21. FE-05 — Event Normalization

## Question

Can the raw sensor output be transformed into the K-MeshShield domain event?

Target:

```text
RawEvent
    ↓
Event Adapter
    ↓
SecurityEvent
```

The normalized object should be serializable and testable.

Success means:

```text
one real event
can be represented by
one stable SecurityEvent schema.
```

---

# 22. FE-06 — Deterministic Detection

## Question

Can a normalized event trigger a deterministic detection result?

Initial target:

```text
SecurityEvent
    ↓
one rule
    ↓
DetectionResult
```

The rule should be intentionally simple.

The purpose is to validate:

```text
pipeline;
not intelligence.
```

Example conceptual logic:

```text
if event matches configured condition:
    generate alert
```

---

# 23. FE-07 — Bounded Local Enforcement

## Question

Can a local action be applied safely in response to a detection?

The first action should be:

```text
reversible;
bounded;
easy to verify;
safe in the lab environment.
```

The enforcement experiment should prove:

```text
DetectionResult
    ↓
Action Request
    ↓
Action Execution
```

The action must be separated from detection logic.

---

# 24. Enforcement Safety Requirement

The feasibility environment must not use a first action that could:

```text
destroy data;
lock the team out of the machine;
break the VM irreversibly;
disrupt unrelated networks;
create uncontrolled persistence.
```

The project should begin with a controlled laboratory action.

---

# 25. FE-08 — Independent Enforcement Verification

## Question

Can the project prove that the requested local action actually occurred?

The flow must be:

```text
system requests action
    ↓
action executes
    ↓
independent state check
    ↓
verification result
```

A log line claiming:

```text
"action successful"
```

is insufficient by itself.

The verification should inspect the relevant resulting system state.

---

# 26. FE-09 — Node-to-Node Communication

## Question

Can Node A send a structured message to Node B and receive a meaningful result?

Initial target:

```text
Node A
    ↓
test message
    ↓
Node B
    ↓
validate structure
    ↓
audit receipt
```

Cryptographic security may be introduced in the next experiment.

The purpose here is to validate:

```text
network path;
message framing;
connection lifecycle;
basic interoperability.
```

---

# 27. FE-10 — Identity and Assertion Validation

## Question

Can one node generate a security assertion that another node can verify and reject if modified?

Minimum tests:

```text
valid assertion → accepted

modified assertion → rejected

unknown identity → rejected

expired assertion → rejected

replayed assertion → rejected
```

This experiment is one of the most important feasibility gates because it validates the evidence-sharing model.

---

# 28. FE-11 — Distributed Policy Decision

## Question

Can Node B distinguish:

```text
cryptographically valid
```

from:

```text
authorized for action?
```

Target flow:

```text
Valid Assertion
    ↓
Policy Evaluation
    ├── ALLOW
    ├── DENY
    ├── DEFER
    └── ESCALATE
```

At minimum, demonstrate:

```text
valid + allowed
```

and:

```text
valid + denied.
```

---

# 29. FE-12 — End-to-End Feasibility Slice

## Question

Can the minimum architecture work as a complete chain?

Target:

```text
Real Activity on Node A
    ↓
Sensor
    ↓
SecurityEvent
    ↓
Detection
    ↓
Local Action
    ↓
Verification
    ↓
Signed Assertion
    ↓
Transmission
    ↓
Node B Validation
    ↓
Policy
    ↓
Bounded Response
    ↓
Verification
    ↓
Audit
```

This experiment is not yet the final project.

It is the strongest early proof that the Level-3 project is technically viable.

---

# 30. Feasibility Decision Gates

## G0 — Environment Ready

Required:

```text
Node A works;
Node B works;
network works;
environment documented.
```

---

## G1 — Sensor Feasible

Required:

```text
real event observed;
event delivered to userspace.
```

If G1 fails, full implementation should pause.

---

## G2 — Local Security Loop Feasible

Required:

```text
event;
detection;
bounded action;
independent verification.
```

---

## G3 — Evidence Exchange Feasible

Required:

```text
signed assertion;
peer receipt;
verification;
tamper rejection.
```

---

## G4 — Distributed Decision Feasible

Required:

```text
policy distinction;
authorized response;
denied response.
```

---

## G5 — Level-3 Path Feasible

Required:

```text
complete end-to-end slice.
```

---

# 31. Go / No-Go Matrix

| Gate | Result | Recommended Action |
|---|---|---|
| G0 pass | Environment stable | Continue |
| G0 fail | Environment unstable | Fix environment |
| G1 pass | Real sensor works | Continue |
| G1 fail | VM limitation | Change environment |
| G1 fail repeatedly | Sensor approach unsuitable | Evaluate fallback |
| G2 pass | Local loop works | Continue |
| G3 pass | Evidence model works | Continue |
| G4 pass | Distributed response works | Build Level-3 |
| G5 pass | Full path proven | Begin integration/polish |

---

# 32. Sensor Fallback Hierarchy

If the preferred sensor implementation encounters a blocker, use this decision hierarchy:

```text
Preferred BPF implementation
        ↓
Alternative supported BPF implementation
        ↓
Different Linux kernel environment
        ↓
Physical Raspberry Pi validation
        ↓
Alternative real Linux observation mechanism
        ↓
Scope revision
```

The project should not silently replace real observation with a permanently fake event generator while continuing to claim real monitoring.

---

# 33. Mac Demonstration Role

The Mac can serve as the demonstration control station.

Recommended setup:

```text
Mac Screen
├── Terminal: Node A logs
├── Terminal: Node B logs
├── Browser: Dashboard
└── Optional Terminal: Scenario Runner
```

This can provide a clear presentation even though the primary sensor executes on Linux.

---

# 34. Recommended Initial Demonstration Topology

For the first public demonstration:

```text
┌──────────────────────────────────────┐
│                 Mac                  │
│                                      │
│  Dashboard / Scenario Control / Logs │
└───────────────────┬──────────────────┘
                    │
          ┌─────────┴─────────┐
          │                   │
┌─────────▼─────────┐ ┌───────▼──────────┐
│ Node A Linux      │ │ Node B Linux     │
│ Sensor + Detect   │ │ Validate + Policy│
│ + Local Action    │ │ + Response       │
└───────────────────┘ └──────────────────┘
```

This is suitable for:

```text
development;
panel demonstration;
integration testing.
```

---

# 35. Recommended Physical Demonstration Upgrade

After the virtual system works:

```text
Mac
├── Dashboard / Control
│
├── Linux VM
│   └── Node A
│
└── Raspberry Pi 5
    └── Node B
```

Advantages:

```text
real heterogeneous hardware;
visible physical node;
ARM64 execution;
stronger architecture demonstration.
```

---

# 36. Raspberry Pi Integration Criteria

Do not move critical project work to the Raspberry Pi immediately.

Integrate it when:

```text
G2 is passed
```

preferably after:

```text
G3
```

This prevents the team from debugging:

```text
hardware architecture;
networking;
cryptography;
sensor behavior
```

all simultaneously.

---

# 37. Development Environment Security

Because K-MeshShield is a security project, the test environment should be separated from personal data where practical.

Recommendations:

```text
use VMs;
use snapshots;
avoid testing on the host OS;
use dedicated test files/directories;
use controlled credentials;
avoid real sensitive data.
```

---

# 38. VM Snapshot Strategy

Create snapshots at:

```text
S0 — Clean OS

S1 — Development dependencies installed

S2 — Sensor feasibility baseline

S3 — Local security loop working

S4 — Two-node mesh working

S5 — Demo-ready baseline
```

This allows rollback after failed experiments.

---

# 39. Reproducibility Record

For each feasibility experiment, record:

```text
Experiment ID
Date
Operator
Commit
Machine
OS
Kernel
Architecture
Configuration
Input
Expected Result
Actual Result
Logs/Evidence
Decision
```

This is necessary for later research credibility.

---

# 40. Experiment Folder Convention

Recommended:

```text
experiments/
├── FE-01-environment/
├── FE-02-bpf-capability/
├── FE-03-event-observation/
├── FE-04-userspace-delivery/
├── FE-05-normalization/
├── FE-06-detection/
├── FE-07-local-enforcement/
├── FE-08-enforcement-verification/
├── FE-09-node-communication/
├── FE-10-assertion-validation/
├── FE-11-distributed-policy/
└── FE-12-end-to-end/
```

Each folder should contain:

```text
README.md
config/
scripts/
results/
```

where appropriate.

---

# 41. Time Estimate for Feasibility Phase

For a three-member team:

| Activity | Estimated Team Calendar Time |
|---|---:|
| Environment setup | 1–3 days |
| VM/network stabilization | 1–2 days |
| BPF feasibility | 2–7 days |
| Real event observation | 1–4 days |
| Local security loop | 2–5 days |
| Assertion prototype | 2–5 days |
| Two-node validation | 2–5 days |
| End-to-end slice | 3–7 days |

Because several tasks can overlap, the recommended feasibility window is:

```text
2–3 weeks
```

The realistic uncertainty lies primarily in:

```text
sensor/kernel tooling;
enforcement mechanism;
cross-node integration.
```

---

# 42. Recommended Three-Week Feasibility Schedule

## Week 1 — Environment and Sensor

```text
Day 1
Environment baseline

Day 2
Node networking

Day 3–4
BPF capability

Day 5–6
Real event observation

Day 7
Userspace delivery review
```

Goal:

```text
Pass G1.
```

---

## Week 2 — Local Security Loop

```text
Day 8
Normalize event

Day 9
Detection rule

Day 10–11
Local enforcement

Day 12
Independent verification

Day 13
Audit integration

Day 14
G2 review
```

Goal:

```text
Pass G2.
```

---

## Week 3 — Distributed Feasibility

```text
Day 15–16
Node communication

Day 17
Identity prototype

Day 18
Assertion signing

Day 19
Peer validation

Day 20
Policy distinction

Day 21
End-to-end experiment and G5 review
```

Goal:

```text
Prove or revise the Level-3 path.
```

---

# 43. Team Allocation During Feasibility

## Member A — Sensor and Local Path

Primary:

```text
Linux environment;
sensor;
event observation;
normalization;
local enforcement.
```

---

## Member B — Distributed Trust Path

Primary:

```text
identity;
assertion;
signing;
validation;
communication.
```

---

## Member C — Integration and Evidence

Primary:

```text
policy prototype;
audit;
experiment automation;
dashboard shell;
environment documentation.
```

---

# 44. Shared Daily Integration Requirement

Every working day during the feasibility phase should include a short shared integration review.

Questions:

```text
What assumption did we test?

What actually happened?

What evidence proves the result?

What changed in our risk assessment?

What is the next smallest experiment?
```

---

# 45. Evidence Required Before Claiming Feasibility

The team should preserve:

```text
terminal output;
structured logs;
test results;
configuration;
commit identifiers;
screenshots where useful;
performance measurements where relevant.
```

Claims such as:

```text
"eBPF works"
```

should be backed by an experiment record.

---

# 46. Primary Risk Register

| Risk | Probability | Impact | Mitigation |
|---|---|---|---|
| VM BPF limitation | Medium | High | Change VM / physical Linux |
| Sensor complexity | High | High | Start with one event |
| Unsafe enforcement | Medium | High | Reversible bounded action |
| Crypto integration complexity | Medium | High | Use established libraries |
| Distributed debugging cost | High | Medium | Build single-node first |
| Dashboard distraction | High | Medium | Delay until core path |
| Hardware divergence | Medium | Medium | Integrate Pi later |
| Environment drift | Medium | Medium | Document versions/snapshots |

---

# 47. Definition of Feasibility Success

The feasibility phase is successful when the team can demonstrate:

```text
1. a real event occurred on Node A;

2. the sensor observed it;

3. userspace received it;

4. K-MeshShield normalized it;

5. a detection decision occurred;

6. a bounded local response occurred;

7. the response was independently verified;

8. evidence was represented and signed;

9. Node B received and validated it;

10. Node B applied policy;

11. Node B either responded or rejected the request correctly;

12. the entire sequence produced an auditable trail.
```

Not every advanced feature must exist.

The architectural chain must exist.

---

# 48. Definition of Feasibility Failure

The feasibility phase should be considered unsuccessful if, after reasonable environment alternatives, the team cannot prove one of the core architectural assumptions.

For example:

```text
No supported environment can provide the required observation path.
```

or:

```text
The enforcement model cannot safely produce a meaningful, verifiable action.
```

Failure is not necessarily project failure.

It may trigger:

```text
architecture revision;
scope reduction;
sensor replacement;
research reframing.
```

Early failure is cheaper than late failure.

---

# 49. Post-Feasibility Architecture Review

After FE-12, hold a formal review.

The review must answer:

```text
What worked exactly as planned?

What required architectural changes?

What assumptions were wrong?

What environment should become the official baseline?

Which components are genuinely real?

Which remain simulated?

Which enhancements should be removed?

Can Level 3 be completed within the remaining time?
```

The answers should update:

```text
DOC-16 roadmap;
DOC-17 repository blueprint;
relevant ADRs;
implementation status.
```

---

# 50. Official Environment Baseline

After the feasibility review, freeze one primary supported environment.

Example conceptual baseline:

```text
Development:
Mac + supported virtualization

Primary Node Environment:
Linux distribution X
Kernel Y

Secondary Node:
same Linux environment

Optional Physical Node:
Raspberry Pi 5 / ARM64 Linux
```

Exact versions should be filled only after real validation.

---

# 51. Immediate Action Checklist

The first actual implementation actions should be:

```text
[ ] Create K-MeshShield Git repository.

[ ] Create documentation/ADR structure.

[ ] Prepare Linux Node A.

[ ] Prepare Linux Node B.

[ ] Verify networking.

[ ] Record OS/kernel/architecture baseline.

[ ] Create clean snapshots.

[ ] Run FE-01.

[ ] Run FE-02.

[ ] Select first observable event.

[ ] Run FE-03.

[ ] Do not begin large-scale feature development until G1 is evaluated.
```

---

# 52. Recommended First Practical Milestone

The first milestone should be called:

```text
M0 — Sensor Reality Check
```

Success condition:

```text
A real event generated inside the selected Linux environment is observed through the selected sensor mechanism and delivered to a userspace program controlled by the K-MeshShield repository.
```

Evidence:

```text
source code;
environment record;
reproducible instructions;
event output;
experiment result.
```

---

# 53. Final Recommendation

The project should proceed with a real implementation path.

However, the team should not currently commit to the entire architecture as technically proven.

The correct engineering sequence is:

```text
CONCEPT
    ↓
ENVIRONMENT
    ↓
FEASIBILITY
    ↓
DECISION
    ↓
IMPLEMENTATION
    ↓
INTEGRATION
    ↓
LEVEL-3 DEMONSTRATION
    ↓
RESEARCH/ENHANCEMENT
```

The most important next step is not:

```text
building the dashboard
```

or:

```text
writing all distributed modules.
```

It is:

```text
M0 — Sensor Reality Check.
```

Once a real Linux event travels successfully through:

```text
kernel observation
→ userspace
→ normalized event
```

the team will have crossed the first major boundary between a conceptual architecture and a real K-MeshShield system.

---

# 54. Document Completion State

DOC-18 is complete as the development environment and feasibility baseline.

The exact choices that remain intentionally open are:

```text
virtualization platform;
Linux distribution/version;
kernel version;
eBPF framework;
first observed event;
first enforcement action;
mesh transport implementation.
```

These are not documentation gaps.

They are controlled engineering decisions that should be resolved through the experiments defined in this document.

The next document should therefore specify the first real implementation work in detail:

```text
DOC-19 — Sensor Architecture, Event Selection & M0 Implementation Specification
```

DOC-19 should define:

```text
the exact first event to observe;
sensor architecture options;
selection criteria;
userspace event pipeline;
M0 source/module plan;
test cases;
acceptance criteria;
fallback paths.
```