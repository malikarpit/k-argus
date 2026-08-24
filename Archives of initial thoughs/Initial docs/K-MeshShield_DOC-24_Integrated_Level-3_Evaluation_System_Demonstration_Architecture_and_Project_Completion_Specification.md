# K-MeshShield — DOC-24
## Integrated Level-3 Evaluation System, Demonstration Architecture & Project Completion Specification

**Document ID:** KM-DOC-24  
**Project:** K-MeshShield  
**Document Type:** Integrated Project Completion and Evaluation Specification  
**Status:** Proposed Master Baseline for Level-3 Evaluation Build  
**Format:** Markdown  
**Audience:** Project Coordinator, Faculty Mentor, Development Team, Evaluation Panel  
**Depends On:** DOC-01 through DOC-23  
**Primary Purpose:** Convert the M0–M4 architecture into one finite, buildable, demonstrable Level-3 project with explicit scope, machine topology, mandatory implementation boundaries, demonstration scenarios, fallback plans, timeline, and completion criteria.

---

# 1. Why This Document Exists

DOC-01 through DOC-23 progressively defined K-MeshShield.

The architecture now contains enough layers that a major project risk appears:

> The team may continue designing indefinitely without deciding exactly what must actually be built for the evaluation.

DOC-24 freezes the **Level-3 evaluation system**.

It answers:

```text
What exactly are we building now?

What is mandatory?

What is optional?

What does not need to be built yet?

Which machine runs which role?

What is the shortest path to a real demonstration?

What does the evaluation panel actually see?

What proves the project is real rather than a simulated UI?

What happens if a distributed component fails during the demonstration?

How much time is realistically required?

When can the team declare Level 3 complete?
```

---

# 2. The Level System

K-MeshShield should not be treated as one giant binary project:

```text
unfinished
or
complete.
```

Instead, the project is divided into increasing levels of maturity.

## Level 0 — Concept and Architecture

```text
Problem identified
        ↓
Threat model
        ↓
Architecture
        ↓
Design documents
```

## Level 1 — Real Local Security Primitive

```text
Real host activity
        ↓
Real detection
        ↓
Real bounded response
```

## Level 2 — Trustworthy Distributed Evidence

```text
Local evidence
        ↓
Canonical representation
        ↓
Identity
        ↓
Signature
        ↓
Independent peer validation
```

## Level 3 — Evaluation-Ready Integrated Distributed System

```text
Real event
        ↓
Real evidence
        ↓
Independent peer decisions
        ↓
Quorum
        ↓
Bounded authorization
        ↓
Real target enforcement
        ↓
Independent verification
```

## Level 4 — Research and Real-World Expansion

```text
More nodes
Dynamic membership
Richer policies
More sensors
Heterogeneous systems
Resilience experiments
Scalability
Research evaluation
```

DOC-24 defines **Level 3**.

---

# 3. Exact Level-3 Definition

Level 3 is complete when the following integrated chain works reliably:

```text
A controlled real security-relevant event occurs
                ↓
A source node observes it through a real mechanism
                ↓
A detection rule generates real security evidence
                ↓
Evidence is represented canonically
                ↓
Evidence is cryptographically protected
                ↓
Independent peer nodes receive and verify it
                ↓
Peers apply their own configured policy
                ↓
Peers issue attributable decisions/votes
                ↓
A quorum rule evaluates sufficient support
                ↓
A bounded authorization is created
                ↓
A target node independently validates authorization
                ↓
A real bounded local response is executed
                ↓
The response outcome is independently verified
                ↓
The complete chain is reconstructable through audit records.
```

The Level-3 project is therefore **not**:

```text
a dashboard prototype;
a simulated blockchain mesh;
a fake cybersecurity animation;
a remote shell;
a generic command-and-control system.
```

It is a real, controlled distributed security prototype.

---

# 4. One-Sentence Project Definition

> K-MeshShield is a distributed security prototype in which real security evidence generated on one node is independently verified by peer nodes, evaluated through a configurable quorum policy, converted into a narrow and time-bounded authorization only when sufficient support exists, and independently revalidated by a target node before a real bounded local response is executed and verified.

This sentence should remain consistent across:

```text
project proposal;
coordinator discussion;
evaluation presentation;
README;
final report;
research framing.
```

---

# 5. Level-3 Project Goal

The primary goal is:

> Demonstrate that a security event on one machine can produce trustworthy distributed evidence and trigger a bounded response on another machine without allowing the originating machine or a single peer to directly and arbitrarily control the target.

---

# 6. Mandatory Level-3 Capabilities

The following are mandatory.

## M0/M1

```text
[MANDATORY]
Real observable event.

[MANDATORY]
Real detection.

[MANDATORY]
Real bounded local enforcement primitive.

[MANDATORY]
Independent verification that enforcement changed the intended state.
```

## M2

```text
[MANDATORY]
SecurityAssertion.

[MANDATORY]
Stable canonical representation.

[MANDATORY]
Node identity.

[MANDATORY]
Digital signature.

[MANDATORY]
Signature verification.

[MANDATORY]
Assertion freshness/replay handling appropriate to scope.
```

## M3

```text
[MANDATORY]
Real node-to-node transport.

[MANDATORY]
Trusted-peer configuration.

[MANDATORY]
Independent peer validation.

[MANDATORY]
Local policy decision.

[MANDATORY]
ACCEPT / REJECT / DEFER or equivalent decision semantics.
```

## M4

```text
[MANDATORY]
AuthorizationRequest.

[MANDATORY]
At least two independent validator roles.

[MANDATORY]
Attributable peer votes.

[MANDATORY]
Unique-validator counting.

[MANDATORY]
Configurable or explicitly defined quorum.

[MANDATORY]
Insufficient quorum prevents authorization.

[MANDATORY]
Bounded ActionAuthorization.

[MANDATORY]
Target-side independent validation.

[MANDATORY]
Authorization expiry.

[MANDATORY]
Authorization replay prevention.

[MANDATORY]
Allowlisted action execution.

[MANDATORY]
Post-action verification.
```

---

# 7. Explicitly Non-Mandatory Level-3 Features

The following must **not** block Level-3 completion:

```text
Dynamic node discovery.

Blockchain.

Smart contracts.

Token economics.

AI-based detection.

Machine-learning anomaly detection.

Full enterprise PKI.

Internet-wide deployment.

Mobile application.

Complex web dashboard.

Container orchestration.

Kubernetes.

Cloud deployment.

High availability.

Byzantine consensus.

Dynamic reputation.

100+ node testing.

Automatic policy learning.

Arbitrary cross-platform enforcement.

Zero-trust production identity infrastructure.
```

These may be Level-4 research directions.

---

# 8. The Most Important Scope Freeze

The team must build:

```text
ONE event
ONE evidence path
ONE peer-validation path
ONE quorum path
ONE bounded action
ONE target verification path
```

before attempting:

```text
many sensors;
many actions;
many dashboards;
many protocols;
many machine types.
```

The project succeeds by proving one complete security loop, not by collecting the largest number of features.

---

# 9. Recommended Level-3 Vertical Slice

The recommended complete vertical slice is:

```text
Controlled connection / network-flow event
                ↓
Source sensor detects configured condition
                ↓
SecurityEvent
                ↓
SecurityAssertion
                ↓
Canonical serialization
                ↓
Digital signature
                ↓
AuthorizationRequest
                ↓
Node B validates and votes
                ↓
Node C validates and votes
                ↓
2 approvals satisfy configured threshold
                ↓
ActionAuthorization
                ↓
Target node validates
                ↓
Target blocks/denies controlled test flow
                ↓
Verification confirms block
```

The exact sensor and enforcement mechanism remain implementation decisions, but the end-to-end behavior must stay narrow.

---

# 10. Recommended Physical Topology

The recommended final Level-3 topology is:

```text
                         ┌───────────────────┐
                         │       Mac         │
                         │ Development Host  │
                         └─────────┬─────────┘
                                   │
                  ┌────────────────┼────────────────┐
                  │                │                │
                  ▼                ▼                ▼
          ┌─────────────┐  ┌─────────────┐  ┌─────────────┐
          │ Linux VM A  │  │ Linux VM B  │  │ Linux VM C  │
          │ Source Node │  │ Validator B │  │ Validator C │
          └──────┬──────┘  └──────┬──────┘  └──────┬──────┘
                 │                │                │
                 └────────────────┼────────────────┘
                                  ▼
                       Authorization Aggregation
                                  │
                                  ▼
                         ┌──────────────────┐
                         │ Target Node T    │
                         │ VM or Raspberry  │
                         │ Pi if practical  │
                         └──────────────────┘
```

---

# 11. Recommended Development Topology

During development, physical separation is not required for every role.

A development configuration may be:

```text
Mac
├── Node A process
├── Node B process
├── Node C process
├── Coordinator process
└── Target process
```

The logical identities and trust boundaries must remain separate.

The progression should be:

```text
1. Same-host processes
        ↓
2. Separate network namespaces/VMs where useful
        ↓
3. Final demonstration topology
```

---

# 12. Recommended Final Demonstration Topology

The strongest practical configuration is:

```text
Mac
├── VM A — Source Node
├── VM B — Validator B
└── VM C — Validator C

Raspberry Pi or isolated VM
└── Target Node
```

If the Raspberry Pi creates unnecessary instability, use:

```text
four isolated Linux VMs.
```

A reliable demonstration is more important than adding hardware.

---

# 13. Can the Mac Be Used?

Yes.

The Mac can serve as:

```text
development machine;
orchestrator;
VM host;
demonstration controller;
source of logs and visual output.
```

The Mac does not need to itself be the protected endpoint for Level 3.

Using isolated Linux nodes provides a cleaner demonstration and reduces platform-specific enforcement complexity.

---

# 14. Real System vs Fake Demo

The Level-3 project should be a **real prototype**, not a fake demo.

The following must be real:

```text
real process or network activity;
real detection input;
real node-to-node communication;
real cryptographic verification;
real peer identities;
real policy decisions;
real quorum computation;
real authorization validation;
real local enforcement;
real verification.
```

The following may be simplified:

```text
event complexity;
number of nodes;
number of rules;
number of actions;
dashboard sophistication;
membership lifecycle.
```

This distinction is essential.

---

# 15. What the Evaluation Panel Must Be Able to Observe

The panel should observe a sequence similar to:

```text
STEP 1
Controlled activity begins.

STEP 2
Source node detects event.

STEP 3
Evidence object is created and signed.

STEP 4
Evidence reaches independent validators.

STEP 5
Validators show their independent decisions.

STEP 6
Quorum result is displayed.

STEP 7
Authorization is generated.

STEP 8
Target validates authorization.

STEP 9
Target action executes.

STEP 10
Independent test proves action changed system behavior.

STEP 11
Audit timeline reconstructs entire path.
```

The demonstration should visually prove transitions rather than expecting the panel to trust narration.

---

# 16. Recommended Demonstration Architecture

Use three synchronized views:

```text
View A — System / Node Status

View B — Security Event Timeline

View C — Verification / Test Console
```

A sophisticated UI is optional.

Even:

```text
terminal windows + structured logs + a minimal local web view
```

can be sufficient.

The important requirement is clarity.

---

# 17. Suggested Demonstration Layout

```text
┌────────────────────────────────────────────────────────────┐
│                 K-MeshShield Demonstration                 │
├──────────────────┬──────────────────┬──────────────────────┤
│ SOURCE NODE      │ DISTRIBUTED      │ TARGET NODE          │
│                  │ AUTHORIZATION    │                      │
│ Event            │ Node B: APPROVE  │ Authorization: VALID │
│ Assertion: SIGNED│ Node C: APPROVE  │ Action: EXECUTED     │
│ Transport: SENT  │ Quorum: 2 / 2    │ Verification: PASS   │
├──────────────────┴──────────────────┴──────────────────────┤
│ CORRELATED AUDIT TIMELINE                                  │
│ EVENT → ASSERT → VERIFY → VOTE → QUORUM → AUTHORIZE → ACT  │
└────────────────────────────────────────────────────────────┘
```

This is an interface concept, not a mandatory UI specification.

---

# 18. Mandatory Demonstration Scenario A — Success

Name:

```text
DEMO-A — Distributed Authorization Success
```

Sequence:

```text
1. Establish healthy baseline.

2. Show target allows controlled test flow.

3. Trigger controlled event on source node.

4. Source node detects event.

5. Source creates signed evidence.

6. Validators independently verify evidence.

7. Both validators vote APPROVE.

8. Quorum threshold is reached.

9. Authorization is issued.

10. Target validates authorization.

11. Target executes bounded action.

12. Re-run controlled test.

13. Show that expected flow is now blocked/denied.

14. Display complete audit correlation.
```

This scenario proves the project works.

---

# 19. Mandatory Demonstration Scenario B — Insufficient Quorum

Name:

```text
DEMO-B — No Unilateral Remote Control
```

Sequence:

```text
1. Reset environment.

2. Trigger same controlled event.

3. Source evidence is generated.

4. Validator B approves.

5. Validator C defers/rejects or is intentionally unavailable.

6. Threshold is not reached.

7. No ActionAuthorization is issued.

8. Target receives no executable instruction.

9. Controlled test remains unaffected.
```

The security message is:

```text
one node or one approval cannot force the target action.
```

This scenario is mandatory because it proves the architecture is not merely a remote command system.

---

# 20. Mandatory Demonstration Scenario C — Target Rejects Invalid Authorization

Name:

```text
DEMO-C — Final Target Trust Boundary
```

Sequence:

```text
1. Produce a valid authorization path or use a controlled captured authorization.

2. Modify a protected field,
   OR replay an already executed authorization,
   OR send it to the wrong target.

3. Target independently validates it.

4. Target rejects.

5. No additional enforcement occurs.

6. Audit records show reason code.
```

This proves:

```text
quorum success
≠
blind target obedience.
```

---

# 21. Optional Demonstration Scenario D — Unknown Validator

```text
A fabricated/unknown node submits APPROVE.
        ↓
Vote is rejected.
        ↓
Not counted toward quorum.
```

---

# 22. Optional Demonstration Scenario E — Duplicate Vote

```text
Validator B submits the same approval twice.
        ↓
Unique validator count remains 1.
        ↓
Threshold not falsely reached.
```

This is an excellent technical demonstration if time permits.

---

# 23. Demonstration Rule: Never Depend on Live Typing

The core demonstration must not depend on manually entering a complex command sequence.

Prepare:

```text
./demo_success.sh

./demo_insufficient_quorum.sh

./demo_invalid_authorization.sh

./reset_demo.sh
```

The scripts should orchestrate the scenario while still exercising the real system.

This is not faking the demonstration.

It improves reproducibility.

---

# 24. Demonstration Rule: Baseline First

Before each scenario:

```text
reset state;
verify nodes reachable;
verify clocks/health if required;
verify target baseline behavior;
clear previous test identifiers.
```

The panel should first see:

```text
BEFORE enforcement.
```

Then:

```text
AFTER enforcement.
```

Without a baseline, the result is less convincing.

---

# 25. Demonstration Rule: Show Failure as a Security Feature

A mature cybersecurity demonstration should intentionally show:

```text
tampering;
insufficient authorization;
replay;
unknown identity.
```

The project becomes stronger when it visibly refuses unsafe behavior.

---

# 26. Mandatory Pre-Demo Health Check

Create one command:

```text
./kms-healthcheck
```

Expected checks:

```text
[ ] Node A reachable.

[ ] Node B reachable.

[ ] Node C reachable.

[ ] Target reachable.

[ ] Required identities loaded.

[ ] Trust registries loaded.

[ ] Test policy loaded.

[ ] Target enforcement primitive available.

[ ] Audit store writable.

[ ] No stale demo authorization remains active.
```

The output should be human-readable.

---

# 27. Recommended Reset Strategy

Create:

```text
./kms-reset-demo
```

It should restore:

```text
target baseline state;
test data;
replay registries;
temporary authorization state;
scenario-specific logs if desired.
```

The reset process must itself be safe and deterministic.

---

# 28. What Happens If Networking Fails During Demo?

The project must define failure behavior.

If:

```text
Node C is unavailable
```

then:

```text
quorum may fail.
```

The system should not silently substitute an approval.

The expected security behavior is:

```text
PENDING
or
NOT_AUTHORIZED after expiry.
```

For demonstration resilience:

```text
keep a known-good backup network configuration;
have a preflight health check;
use isolated local networking rather than public Wi-Fi;
avoid depending on internet access.
```

---

# 29. What Happens If the UI Fails?

The security system must remain demonstrable without the dashboard.

Prepare:

```text
terminal/log demonstration fallback.
```

This is critical.

The project should be architected:

```text
Security Engine
        ≠
Dashboard.
```

The UI is an observer of the system, not the system itself.

---

# 30. What Happens If One Validator Fails?

For a 2-of-2 baseline:

```text
validator failure
        ↓
quorum unavailable
        ↓
no authorization.
```

This is correct behavior.

If availability is required as an enhancement:

```text
move to 2-of-3.
```

Do not hide this limitation.

---

# 31. Recommended Quorum for Evaluation

There are two practical options.

## Option A — 2-of-2

Advantages:

```text
simpler;
fewer machines;
easy explanation.
```

Disadvantages:

```text
one validator unavailable = no authorization.
```

## Option B — 2-of-3

Advantages:

```text
demonstrates tolerance of one unavailable/rejecting validator;
stronger distributed story.
```

Disadvantages:

```text
one additional node;
more integration complexity.
```

### Recommendation

Start implementation with:

```text
2-of-2.
```

If the core system stabilizes early:

```text
extend to 2-of-3 as a considerable enhancement.
```

---

# 32. Exact Mandatory Machine Roles

For Level 3:

| Role | Mandatory | Description |
|---|---:|---|
| Source | Yes | Observes and reports controlled security evidence |
| Validator B | Yes | Independently validates and votes |
| Validator C | Yes | Independently validates and votes |
| Coordinator | Logical Yes | Aggregates validated votes and evaluates quorum |
| Target | Yes | Independently validates authorization and executes bounded action |
| Dashboard | No | Observes and presents state |

The coordinator may be physically colocated but should remain logically separate.

---

# 33. Mandatory Software Boundaries

The Level-3 codebase should visibly separate:

```text
event acquisition;
detection;
assertion;
identity;
signature;
transport;
peer validation;
policy;
authorization;
quorum;
target validation;
enforcement;
verification;
audit.
```

The project should not collapse everything into:

```text
main.rs
```

or:

```text
one giant controller class.
```

---

# 34. Recommended Technology Stack

The stack should prioritize:

```text
correctness;
type safety;
security boundaries;
reproducibility;
cross-platform development.
```

Recommended core:

```text
Rust
```

Recommended roles:

```text
Rust
    → core security logic
    → node runtime
    → identity
    → signatures
    → assertions
    → quorum
    → authorization
    → enforcement abstraction
```

Possible supporting stack:

```text
Python
    → scenario automation
    → experiment analysis
    → test harnesses if useful
```

Optional interface:

```text
minimal React / web UI
or
Rust-served local UI
or
terminal-only demonstration initially.
```

---

# 35. Why Rust Remains the Recommended Core Language

K-MeshShield is centered around:

```text
security-sensitive data;
identity;
state transitions;
network messages;
concurrency;
bounded actions;
cross-node protocols.
```

Rust is appropriate because it encourages explicit:

```text
ownership;
error handling;
data modeling;
state separation.
```

However, the project should not claim that using Rust automatically makes the system secure.

Security comes from:

```text
architecture;
validation;
cryptography;
policy;
testing;
scope control.
```

---

# 36. Recommended Rust Workspace

Conceptual structure:

```text
kmeshshield/
├── Cargo.toml
├── README.md
│
├── crates/
│   ├── kms-core/
│   ├── kms-event/
│   ├── kms-detection/
│   ├── kms-identity/
│   ├── kms-assertion/
│   ├── kms-transport/
│   ├── kms-peer/
│   ├── kms-policy/
│   ├── kms-authorization/
│   ├── kms-enforcement/
│   ├── kms-target/
│   └── kms-audit/
│
├── nodes/
│   ├── source-node/
│   ├── validator-node/
│   ├── coordinator/
│   └── target-node/
│
├── configs/
├── scripts/
├── tests/
├── experiments/
├── demo/
└── docs/
```

This is a recommended logical direction, not a requirement to create every crate immediately.

---

# 37. Build Order

The team must not implement the final topology first.

Use this order.

## Phase A — Local Vertical Slice

```text
event
→ detection
→ evidence
→ signature
→ local verification
```

## Phase B — M3

```text
transport
→ peer validation
→ peer decision.
```

## Phase C — M4

```text
authorization request
→ vote
→ quorum
→ authorization.
```

## Phase D — Target Integration

```text
authorization validation
→ bounded action
→ verification.
```

## Phase E — Demonstration Hardening

```text
negative tests
→ scripts
→ health checks
→ reset
→ logs/UI.
```

---

# 38. Minimum Real Security Event

The exact event should satisfy:

```text
safe;
controlled;
repeatable;
observable;
reversible;
detectable.
```

Do not choose a complex real-world intrusion merely because it sounds more impressive.

The panel does not need malware.

The project needs a trustworthy end-to-end security event.

---

# 39. Minimum Real Enforcement Action

The action should satisfy:

```text
bounded;
allowlisted;
reversible;
observable;
safe in an isolated environment.
```

The action should have a clear verification predicate:

```text
before:
    test operation succeeds.

after:
    test operation fails/denies.
```

---

# 40. Verification Must Be Independent

Do not verify enforcement by reading only:

```text
"Action executed successfully."
```

Instead:

```text
attempt the controlled operation again.
```

For example:

```text
before authorization:
    controlled connection succeeds.

after target enforcement:
    same controlled connection is denied.
```

This is much stronger evidence.

---

# 41. Minimum Audit Requirements

Every Level-3 scenario must permit reconstruction of:

```text
event_id;
assertion_id;
request_id;
vote_id(s);
authorization_id;
source node;
validator identities;
target node;
timestamps;
decision/reason codes;
enforcement result.
```

The audit format can initially be:

```text
structured JSON lines.
```

A database is not mandatory.

---

# 42. Recommended Correlation Model

Use one root:

```text
correlation_id
```

and propagate it through:

```text
SecurityEvent
        ↓
SecurityAssertion
        ↓
AuthorizationRequest
        ↓
PeerVote
        ↓
QuorumDecision
        ↓
ActionAuthorization
        ↓
EnforcementResult.
```

This enables one coherent timeline.

---

# 43. Evaluation-Level Dashboard Scope

The dashboard should answer only:

```text
What happened?

Where is it now?

Who approved/rejected?

Was quorum reached?

What did the target do?

Was the action verified?
```

Avoid spending weeks building:

```text
login systems;
complex user management;
animations;
graph editors;
multi-page analytics.
```

---

# 44. Recommended UI Status States

Use explicit states:

```text
OBSERVED
DETECTED
ASSERTED
SIGNED
SENT
VERIFIED
ACCEPTED
REJECTED
DEFERRED
VOTED
QUORUM_PENDING
QUORUM_REACHED
NOT_AUTHORIZED
AUTHORIZED
TARGET_VALIDATED
ENFORCING
ENFORCED
VERIFIED
FAILED
```

The exact set may be simplified, but the transitions must be understandable.

---

# 45. Level-3 Demonstration Timeline

A good presentation sequence:

```text
Minute 0–2
Problem.

Minute 2–4
Architecture.

Minute 4–7
Successful distributed authorization demo.

Minute 7–9
Insufficient quorum demo.

Minute 9–11
Tamper/replay/wrong-target rejection.

Minute 11–13
Code and architecture boundaries.

Minute 13–15
Results, limitations and Level-4 scope.
```

Adjust for actual allotted evaluation time.

---

# 46. Suggested Panel Explanation

Begin with:

> "Traditional centralized response can allow one authority to make a response decision. Our project explores a different boundary: the node observing an event does not automatically gain authority to control another node. It produces verifiable evidence. Independent peers evaluate that evidence, and only a configured quorum can authorize a narrow action. The target then independently validates the authorization before acting."

Then demonstrate rather than continue explaining.

---

# 47. Level-3 Completion Plan

The project should be tracked through gates.

## Gate 1 — Real Local Event

```text
PASS only if:
real event → detection → real verification.
```

## Gate 2 — Signed Evidence

```text
PASS only if:
tampering or invalid signature is rejected.
```

## Gate 3 — Peer Validation

```text
PASS only if:
a separate node independently validates evidence.
```

## Gate 4 — Quorum

```text
PASS only if:
unique eligible approvals are required and insufficient support fails.
```

## Gate 5 — Target Boundary

```text
PASS only if:
invalid/wrong/replayed authorization cannot cause action.
```

## Gate 6 — Full Vertical Slice

```text
PASS only if:
real event reaches real verified target effect.
```

## Gate 7 — Demonstration Reliability

```text
PASS only if:
all mandatory scenarios run repeatedly after reset.
```

---

# 48. Definition of "Works"

The team must avoid saying:

```text
"It works because the code ran once."
```

For Level 3:

```text
works
=
success scenario reproducible
+
failure scenarios reproducible
+
real effect independently verified
+
audit chain available.
```

---

# 49. Reliability Target

Before evaluation, each mandatory scenario should be repeated multiple times.

Recommended minimum internal target:

```text
Success scenario:
5 consecutive successful runs.

Insufficient quorum:
5 consecutive correct refusals.

Invalid authorization:
5 consecutive correct rejections.
```

If this cannot be achieved, the demonstration architecture is not yet stable enough.

---

# 50. Performance Evaluation Scope

Do not optimize prematurely.

Measure:

```text
event-to-detection latency;
detection-to-assertion latency;
peer validation latency;
quorum decision latency;
authorization delivery latency;
target enforcement latency;
end-to-end latency.
```

Report:

```text
minimum;
median/typical;
maximum
```

for repeated controlled runs if feasible.

---

# 51. Level-3 Success Metrics

The final project should be able to report:

```text
Detection success rate.

Signature validation success/failure behavior.

Peer verification success rate.

Quorum success under valid conditions.

False quorum prevention under duplicate/invalid vote conditions.

Target authorization rejection rate for negative tests.

Replay prevention correctness.

End-to-end response latency.
```

The project does not need an enormous dataset.

The methodology must be honest.

---

# 52. Testing Priority Order

When time is limited:

```text
1. Security boundary tests.

2. End-to-end integration tests.

3. Replay/duplicate tests.

4. Demonstration automation.

5. UI.

6. Additional features.
```

Never reverse this order.

---

# 53. Level-3 Security Test Matrix

| Test | Expected Result |
|---|---|
| Valid assertion | Peer may accept |
| Tampered assertion | Reject |
| Unknown source identity | Reject |
| Expired assertion | Reject |
| Replay assertion | Reject/ignore according to policy |
| Valid approval | Count once |
| Duplicate approval | Count once only |
| Unknown validator | Do not count |
| Wrong request vote | Do not count |
| Insufficient quorum | No authorization |
| Valid quorum | Authorization may be created |
| Wrong target | Target rejects |
| Expired authorization | Target rejects |
| Replay authorization | No second execution |
| Unsupported action | Target rejects |
| Valid bounded authorization | Allowed action executes |

This matrix is a mandatory project artifact.

---

# 54. Recommended Project Timeline

Assuming the architecture documents exist but the integrated implementation is still ahead:

## Phase 0 — Repository and Foundations

```text
2–4 days
```

## Phase 1 — M0/M1 Real Local Vertical Slice

```text
5–10 days
```

## Phase 2 — M2 Identity and Signed Evidence

```text
5–10 days
```

## Phase 3 — M3 Peer Validation

```text
7–14 days
```

## Phase 4 — M4 Quorum and Target Authorization

```text
10–21 days
```

## Phase 5 — Integration, Tests and Demo Hardening

```text
7–14 days
```

### Realistic total

```text
36–73 active development days.
```

For a focused team of three:

```text
approximately 6–10 weeks
```

depending on experience and available weekly hours.

---

# 55. Recommended 8-Week Plan

## Week 1

```text
repository;
core types;
event/detection;
local test.
```

## Week 2

```text
bounded enforcement;
independent verification;
M1 complete.
```

## Week 3

```text
identity;
assertions;
canonical serialization;
signatures;
M2 tests.
```

## Week 4

```text
transport;
trusted peers;
independent peer validation;
M3.
```

## Week 5

```text
authorization request;
peer votes;
quorum.
```

## Week 6

```text
ActionAuthorization;
target validation;
real enforcement integration;
M4.
```

## Week 7

```text
negative tests;
replay;
duplicate votes;
audit;
automation.
```

## Week 8

```text
UI/log presentation;
demo rehearsal;
measurements;
buffer;
documentation.
```

---

# 56. What Must Happen Before UI Work

The UI should begin only after the system can already demonstrate:

```text
DEMO-A from terminal/log output.
```

The UI should then consume existing structured state.

Do not build a second parallel fake state model solely for visualization.

---

# 57. Team Working Model

A three-member team should work by interfaces.

## Member A — Evidence Path

```text
event;
sensor;
detection;
assertion;
source runtime.
```

## Member B — Distributed Decision Path

```text
peer validation;
policy;
vote;
quorum;
authorization.
```

## Member C — Target and Demonstration Path

```text
target validation;
execution registry;
bounded enforcement;
verification;
audit/demo automation.
```

Integration ownership is shared.

---

# 58. Mandatory Interface Contracts

Before parallel development expands, freeze interfaces for:

```text
SecurityEvent

SecurityAssertion

PeerDecision

AuthorizationRequest

PeerVote

ActionAuthorization

EnforcementResult

AuditEvent
```

Each team member should not continuously redesign another member's internal implementation.

---

# 59. Recommended ADR Topics

Create short Architecture Decision Records for:

```text
ADR-01
Core language and workspace.

ADR-02
Identity and key model.

ADR-03
Canonical serialization.

ADR-04
Transport.

ADR-05
Peer trust registry.

ADR-06
Quorum baseline.

ADR-07
Bounded target action.

ADR-08
Replay registry strategy.

ADR-09
Final demonstration topology.
```

ADRs should capture:

```text
context;
decision;
alternatives;
consequences.
```

---

# 60. Level-3 Limitations Statement

The final project must openly state:

> K-MeshShield Level 3 is a controlled distributed security prototype. It demonstrates evidence verification, peer trust boundaries, quorum-based authorization and bounded target enforcement. It is not yet a production distributed security platform and does not claim Byzantine fault tolerance, large-scale consensus, enterprise PKI or internet-scale deployment.

This improves credibility.

---

# 61. Level-4 Boundary

Level 4 begins only after Level 3 is stable.

Possible Level-4 branches:

```text
Branch A — More nodes and quorum experiments.

Branch B — Heterogeneous operating systems.

Branch C — More sensors and enforcement types.

Branch D — Risk-aware quorum policies.

Branch E — Coordinator resilience.

Branch F — Research experiments and datasets.

Branch G — Deployment architecture.
```

Level 3 must not absorb all of them.

---

# 62. Considerable Enhancements

These should be integrated only after all Level-3 exit criteria are satisfied.

## E-01 — 2-of-3 Quorum

Add a third validator.

## E-02 — Heterogeneous Target

Move target to Raspberry Pi.

## E-03 — Multiple Action Severities

```text
low-risk → smaller threshold
high-risk → larger threshold.
```

## E-04 — Evidence Diversity

Require support from different sensor categories.

## E-05 — Dynamic Peer Availability

Handle temporary validator loss more gracefully.

## E-06 — Experiment Dashboard

Automate repeated scenarios and performance graphs.

## E-07 — Policy Language

Replace fixed rules with a bounded declarative policy configuration.

## E-08 — Multiple Coordinators

Explore aggregator failure and redundancy.

---

# 63. What Not to Do Before Evaluation

Do not start:

```text
blockchain implementation;
machine-learning model training;
mobile app;
cloud mesh;
Kubernetes;
large web dashboard;
dynamic node discovery;
complex reputation score;
full Linux endpoint agent;
Windows/macOS enforcement parity.
```

unless the mandatory vertical slice is already complete and repeatedly tested.

---

# 64. Final Level-3 Exit Checklist

```text
[ ] Real controlled event exists.

[ ] Detection uses real input.

[ ] Detection produces SecurityEvent.

[ ] Evidence becomes SecurityAssertion.

[ ] Assertion is canonically represented.

[ ] Assertion is signed.

[ ] Signature verification works.

[ ] Tampered assertion fails.

[ ] Separate peers receive evidence.

[ ] Peer trust boundary exists.

[ ] Peer independently evaluates evidence.

[ ] Peer decisions are attributable.

[ ] AuthorizationRequest binds evidence, target and action.

[ ] At least two validators can vote.

[ ] Validator eligibility is checked.

[ ] Duplicate validator votes cannot inflate quorum.

[ ] Invalid votes are rejected.

[ ] Quorum policy is explicit.

[ ] Insufficient quorum prevents authorization.

[ ] Successful quorum creates bounded authorization.

[ ] Authorization is target-bound.

[ ] Authorization is action-bound.

[ ] Authorization expires.

[ ] Target independently validates authorization.

[ ] Wrong target rejects.

[ ] Expired authorization rejects.

[ ] Replay cannot cause repeated execution.

[ ] Target action is allowlisted.

[ ] Real local enforcement executes.

[ ] Independent verification confirms effect.

[ ] Audit chain reconstructs scenario.

[ ] Success demo is reproducible.

[ ] Insufficient quorum demo is reproducible.

[ ] Invalid authorization demo is reproducible.

[ ] Health check exists.

[ ] Reset process exists.

[ ] Terminal/log fallback demonstration exists.

[ ] Level-3 limitations are documented.
```

---

# 65. Final Level-3 Definition of Done

K-MeshShield Level 3 is complete when:

> A controlled real security event can be observed on one node, transformed into cryptographically verifiable evidence, independently evaluated by multiple authorized peers, aggregated under an explicit quorum policy, converted into a narrow and expiring authorization only when sufficient support exists, independently revalidated by a separate target node, and used to execute and verify a real bounded local security response, while invalid, insufficient, duplicate, tampered, expired and replayed authorization paths are demonstrably refused.

---

# 66. Final Coordinator Summary

For the project coordinator, the Level-3 project can be understood as five proofs.

## Proof 1 — Observation

```text
Can the system observe something real?
```

## Proof 2 — Trustworthy Evidence

```text
Can another node verify that evidence was not silently modified and is attributable?
```

## Proof 3 — Independent Judgment

```text
Can other nodes independently decide whether the evidence should support an action?
```

## Proof 4 — Distributed Authorization

```text
Can a configured threshold prevent one participant from unilaterally authorizing a response?
```

## Proof 5 — Bounded Real Effect

```text
Can the target execute a real action only after independently validating a narrow authorization?
```

If all five are proven, the project is substantially stronger than a conventional cybersecurity dashboard demonstration.

---

# 67. Final Architecture Summary

```text
┌─────────────────────────────────────────────────────────────┐
│                    REAL SECURITY WORLD                      │
│                                                             │
│   Controlled Event → Sensor → SecurityEvent                 │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                    SOURCE TRUST BOUNDARY                    │
│                                                             │
│   Detection → Assertion → Canonicalization → Signature      │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                  DISTRIBUTED TRUST BOUNDARY                 │
│                                                             │
│   Validator B → Verify → Policy → Vote                      │
│   Validator C → Verify → Policy → Vote                      │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                DISTRIBUTED AUTHORIZATION                    │
│                                                             │
│   Validate Votes → Deduplicate → Quorum → Authorization     │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                     TARGET TRUST BOUNDARY                   │
│                                                             │
│   Validate → Freshness → Replay → Allowlist → Execute       │
└───────────────────────────┬─────────────────────────────────┘
                            │
                            ▼
┌─────────────────────────────────────────────────────────────┐
│                     REAL SYSTEM EFFECT                      │
│                                                             │
│              Enforcement → Independent Verification         │
└─────────────────────────────────────────────────────────────┘
```

---

# 68. Final Principle

The integrated Level-3 system must preserve:

```text
OBSERVATION
        ↓
does not automatically imply
        ↓
AUTHORITY

AUTHORITY
        ↓
does not automatically imply
        ↓
UNBOUNDED EXECUTION

EXECUTION
        ↓
does not automatically imply
        ↓
SUCCESS
```

Therefore K-MeshShield repeatedly requires independent validation:

```text
observe
→ verify evidence
→ verify peer
→ verify quorum
→ verify authorization
→ verify action result.
```

This repeated verification architecture is the central idea connecting M0 through M4.

---

# 69. Document Completion State

DOC-24 freezes the proposed Level-3 project boundary.

The next phase should no longer be another broad architecture document.

The next document should move directly into implementation preparation:

```text
DOC-25 — Level-3 Implementation Roadmap, Repository Blueprint & Sprint-0 Execution Plan
```

DOC-25 should define:

```text
exact repository creation sequence;
crate/module creation order;
configuration files;
environment setup;
first executable;
Sprint 0 tasks;
first-week task assignments;
dependency order;
definition of the first working end-to-end prototype.
```

The transition is now:

```text
ARCHITECTURE
        ↓
LEVEL-3 SCOPE FREEZE
        ↓
IMPLEMENTATION ROADMAP
        ↓
REPOSITORY
        ↓
SPRINT 0
        ↓
REAL CODE
```

No further major capability should be added before the implementation roadmap is established.
