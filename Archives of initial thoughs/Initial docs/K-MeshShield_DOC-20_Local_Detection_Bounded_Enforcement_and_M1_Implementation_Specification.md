# K-MeshShield — DOC-20
## Local Detection, Bounded Enforcement & M1 Implementation Specification

**Document ID:** KM-DOC-20  
**Project:** K-MeshShield  
**Document Type:** Local Detection and Response Implementation Specification  
**Status:** Proposed Technical Baseline  
**Format:** Markdown  
**Audience:** Development Team, Faculty Mentor, Technical Coordinator  
**Depends On:** DOC-01 through DOC-19  
**Primary Milestone:** M1 — Local Detection and Bounded Response  
**Primary Purpose:** Define the first meaningful local security scenario, deterministic detection model, bounded enforcement architecture, independent verification mechanism, audit requirements, implementation modules, test plan, demonstration flow, risks, and time estimate.

---

# 1. Purpose

M0 proves:

```text
REAL ACTIVITY
    ↓
REAL SENSOR OBSERVATION
    ↓
RAW EVENT
    ↓
SECURITY EVENT
```

That proves that K-MeshShield can see something happening on a machine.

However, observation alone is not yet a security response system.

M1 introduces the next chain:

```text
SecurityEvent
    ↓
Detection
    ↓
DetectionResult
    ↓
Authorized Local Action
    ↓
Enforcement
    ↓
Independent Verification
    ↓
Audit
```

The central M1 question is:

> Can K-MeshShield take a real observed event, classify it according to an explicit deterministic rule, apply a safe and bounded local response, and independently prove whether that response actually changed the intended system state?

---

# 2. M1 Exact Objective

The required M1 vertical slice is:

```text
Controlled Linux activity
        ↓
Real sensor observes process execution
        ↓
SecurityEvent
        ↓
Detection rule matches
        ↓
DetectionResult
        ↓
Local action request
        ↓
Bounded enforcement
        ↓
Independent verification
        ↓
Audit records full sequence
```

M1 is not complete merely when:

```text
a warning appears.
```

It is also not complete merely when:

```text
an enforcement function returns success.
```

M1 requires a verifiable system-state transition.

---

# 3. M1 Design Philosophy

The first local response scenario should be selected according to:

```text
safety;
reproducibility;
demonstration clarity;
independent verifiability;
future architectural usefulness.
```

The project should not start with an ambitious autonomous response such as:

```text
system-wide process killing;
network isolation of the host;
firewall rewriting across all interfaces;
automatic account lockdown.
```

Those actions may have value later, but they create unnecessary risk during the first response milestone.

---

# 4. Recommended M1 Scenario

## Proposed Scenario

```text
Observation of a specifically designated controlled test executable
```

The system detects execution of a known test subject that has been deliberately designated as prohibited or suspicious by the active development policy.

Conceptual rule:

```text
IF

event_type == PROCESS_EXECUTION

AND

subject matches configured protected test target

THEN

generate detection

AND

request bounded response.
```

The test target must be:

```text
controlled;
safe;
reproducible;
clearly distinguishable from unrelated system processes.
```

---

# 5. Why a Designated Test Subject?

The first M1 scenario must separate:

```text
security architecture validation
```

from:

```text
research-grade threat classification.
```

Using a controlled designated executable allows the project to prove:

```text
real observation;
rule evaluation;
decision creation;
response authorization;
enforcement;
verification.
```

without making a scientifically unsupported claim such as:

```text
K-MeshShield can reliably detect malware.
```

---

# 6. Threat Semantics for M1

The M1 event should be described as:

```text
Policy-defined prohibited execution
```

rather than:

```text
malware detection.
```

This terminology is important.

K-MeshShield is detecting:

```text
an execution that matches an explicit local security rule.
```

The architecture is real even if the initial rule is intentionally simple.

---

# 7. Recommended Detection Rule Model

The first rule should be deterministic.

Conceptually:

```text
Rule ID: KM-RULE-M1-001

WHEN:
    event.type == PROCESS_EXECUTION

AND:
    event.subject matches configured target

THEN:
    severity = HIGH
    detection = PROHIBITED_EXECUTION
    action = TERMINATE_TARGET_PROCESS
```

The exact action remains subject to enforcement safety checks.

---

# 8. Why Deterministic Detection First

M1 should not begin with:

```text
machine learning;
anomaly detection;
behavioral baselining;
large signature databases.
```

Those approaches introduce:

```text
training data requirements;
false-positive analysis;
model lifecycle complexity;
explainability issues;
evaluation burden.
```

M1 must first prove the architecture:

```text
event
→ rule
→ detection
→ action.
```

A deterministic rule is:

```text
transparent;
testable;
repeatable;
easy to demonstrate.
```

---

# 9. M1 Detection Architecture

Recommended flow:

```text
SecurityEvent
        ↓
DetectionEngine
        ↓
Rule Evaluation
        ↓
DetectionDecision
        ↓
DetectionResult
```

The detection engine should not directly execute system actions.

---

# 10. Separation of Detection and Enforcement

This separation is mandatory.

Detection asks:

```text
What happened, and does it match a security condition?
```

Enforcement asks:

```text
What action is permitted, how is it applied, and did it actually occur?
```

Therefore:

```text
DetectionResult
        ↓
ActionRequest
        ↓
EnforcementEngine
```

and not:

```text
if suspicious:
    directly run OS command
```

inside the detection module.

---

# 11. DetectionResult Model

Conceptual structure:

```text
DetectionResult
├── detection_id
├── event_id
├── rule_id
├── detected_at
├── classification
├── severity
├── confidence
├── reason
└── recommended_action
```

For deterministic M1 detection:

```text
confidence
```

may simply represent rule certainty and should not pretend to be statistical confidence.

For example:

```text
confidence = RULE_MATCH
```

or an equivalent explicit deterministic representation may be clearer than a fabricated percentage.

---

# 12. Detection Classification

Initial classification:

```text
PROHIBITED_EXECUTION
```

Future classifications may include:

```text
UNUSUAL_EXECUTION
UNAUTHORIZED_NETWORK_ACTIVITY
PROTECTED_FILE_ACCESS
POLICY_VIOLATION
MULTI_EVENT_CORRELATION
```

These are future directions and are not required for M1.

---

# 13. Rule Definition Strategy

The first implementation should use a deliberately simple rule representation.

Possible conceptual configuration:

```text
rules:
  - id: KM-RULE-M1-001
    enabled: true
    event_type: PROCESS_EXECUTION
    subject_match: controlled-test-target
    severity: HIGH
    action: TERMINATE_TARGET_PROCESS
```

The final serialization format should be selected based on the implementation language and configuration conventions.

Do not build a full policy/rule language for M1.

---

# 14. Detection Interface Contract

Conceptually:

```text
DetectionEngine
    evaluate(SecurityEvent)
        ↓
    Result<Option<DetectionResult>>
```

Possible outcomes:

```text
NO_MATCH
MATCH
ERROR
```

These outcomes should remain distinguishable.

A detection-engine error must not silently become:

```text
NO_MATCH.
```

---

# 15. M1 Detection Module

Recommended module:

```text
crates/kms-detection/
├── src/
│   ├── lib.rs
│   ├── engine.rs
│   ├── rule.rs
│   ├── result.rs
│   └── errors.rs
│
└── tests/
    ├── matching.rs
    ├── non_matching.rs
    └── invalid_rule.rs
```

The exact file names may evolve.

The architectural responsibilities should remain stable.

---

# 16. M1 Enforcement Objective

The first enforcement action must satisfy:

```text
E1 — Local.

E2 — Bounded.

E3 — Reversible or naturally terminating.

E4 — Target-specific.

E5 — Independently verifiable.

E6 — Safe for a controlled laboratory.

E7 — Triggered only from an authorized action request.
```

---

# 17. Recommended Initial Enforcement Action

The preferred conceptual M1 action is:

```text
Terminate only the specific controlled target process associated with the detection.
```

This action is bounded because it targets:

```text
one identified process
```

rather than:

```text
the entire host;
all network access;
arbitrary system processes.
```

---

# 18. Important Process Identity Requirement

A process action must not be authorized solely by a weak name match at enforcement time.

The enforcement request should contain enough context to identify the intended process instance.

Conceptually:

```text
target
├── pid
├── observed event identity
└── optional process-start identity/context
```

The exact identity mechanism depends on the Linux implementation and available event fields.

The important principle is:

> Do not blindly terminate whichever process currently has a matching name.

This reduces process-identifier reuse and target ambiguity risks.

---

# 19. ActionRequest Model

Conceptually:

```text
ActionRequest
├── action_id
├── source_detection_id
├── source_event_id
├── action_type
├── target
├── requested_at
├── authorization_context
├── expiry
└── constraints
```

For M1:

```text
action_type
=
TERMINATE_TARGET_PROCESS
```

---

# 20. Bounded Enforcement Architecture

Recommended flow:

```text
DetectionResult
        ↓
ActionPlanner
        ↓
ActionRequest
        ↓
EnforcementAuthorizer
        ↓
EnforcementEngine
        ↓
EnforcementResult
```

For the initial implementation, `ActionPlanner` and `EnforcementAuthorizer` may be simple components.

They should still be conceptually separated.

---

# 21. Enforcement Authorization

The M1 implementation should verify:

```text
action type is supported;
target is present;
target belongs to allowed test scope;
request has not expired;
request originates from a valid local detection path.
```

M1 does not yet require distributed cryptographic authorization.

That is introduced in later milestones.

---

# 22. Laboratory Scope Constraint

M1 should operate only on a controlled test target.

Recommended constraint concept:

```text
allowed_target_group = kmeshshield-test
```

or another implementation-specific mechanism that ensures the project does not accidentally act on arbitrary host processes.

The exact OS-level isolation mechanism should be selected during implementation.

---

# 23. Why Process Termination Is Still a Real Action

Terminating a controlled target process is not a fake response.

It is a real operating-system state change if:

```text
the target was running;
K-MeshShield caused it to stop;
the resulting state can be independently verified.
```

The response is intentionally narrow, not artificial.

---

# 24. Independent Verification Requirement

The enforcement pipeline must not trust only its own return value.

Required model:

```text
Action Attempt
        ↓
OS-level execution result
        ↓
Independent state inspection
        ↓
VerificationResult
```

For the M1 process action, verification asks:

```text
Does the identified target process still exist in the expected running state?
```

---

# 25. Verification States

Recommended conceptual states:

```text
VERIFIED_SUCCESS
VERIFIED_FAILURE
INDETERMINATE
```

The distinction between:

```text
failure
```

and:

```text
unable to determine
```

is important.

---

# 26. EnforcementResult Model

Conceptually:

```text
EnforcementResult
├── action_id
├── action_type
├── target
├── attempted_at
├── execution_status
├── execution_details
└── verification
```

Possible execution statuses:

```text
APPLIED
REJECTED
FAILED
EXPIRED
UNSUPPORTED
```

Verification remains a separate field or object.

---

# 27. M1 Audit Requirements

M1 should record at least:

```text
EVENT_OBSERVED
DETECTION_EVALUATED
DETECTION_TRIGGERED
ACTION_REQUESTED
ACTION_AUTHORIZED
ACTION_APPLIED
ACTION_VERIFIED
```

The records should contain correlation identifiers.

Target flow:

```text
event_id
    ↓
detection_id
    ↓
action_id
```

---

# 28. M1 End-to-End Flow

```text
Controlled Test Process Starts
        ↓
Real Linux Event
        ↓
Sensor
        ↓
RawExecEvent
        ↓
SecurityEvent
        ↓
DetectionEngine
        ↓
KM-RULE-M1-001 matches
        ↓
DetectionResult
        ↓
ActionRequest
        ↓
Authorization/Constraint Check
        ↓
EnforcementEngine
        ↓
Target Process Stops
        ↓
Independent Verification
        ↓
Audit Records Result
```

This is the first complete K-MeshShield security loop.

---

# 29. M1 Sequence Diagram

Conceptually:

```text
Test Target      Sensor       Event        Detection      Enforcement      Verifier       Audit
    │               │            │              │               │              │             │
    │ execute       │            │              │               │              │             │
    ├──────────────►│            │              │               │              │             │
    │               │ observe    │              │               │              │             │
    │               ├───────────►│              │               │              │             │
    │               │            │ normalize    │               │              │             │
    │               │            ├─────────────►│               │              │             │
    │               │            │              │ match rule    │              │             │
    │               │            │              ├──────────────►│              │             │
    │               │            │              │               │ terminate    │             │
    │               │            │              │               ├─────────────►│             │
    │               │            │              │               │              │ inspect     │
    │               │            │              │               │              ├────────────►│
```

The actual implementation may combine some runtime components, but the logical separation should remain clear.

---

# 30. M1 Test Scenario Design

The project should implement at least four scenario categories.

## Scenario A — Expected Detection

```text
controlled prohibited target executes
```

Expected:

```text
detection;
action;
verified termination.
```

---

## Scenario B — Non-Matching Execution

```text
different allowed process executes
```

Expected:

```text
no detection;
no enforcement.
```

---

## Scenario C — Detection Without Authorized Target

A malformed or incomplete action request should be rejected.

Expected:

```text
detection may exist;
action rejected;
no unintended process affected.
```

---

## Scenario D — Enforcement Failure

The target should become unavailable or the action should be made unable to execute under controlled conditions.

Expected:

```text
failure recorded accurately;
verification not falsely reported as success.
```

---

# 31. M1 Unit Tests

## Detection

```text
UT-M1-DET-01
Matching event triggers rule.

UT-M1-DET-02
Non-matching event does not trigger rule.

UT-M1-DET-03
Disabled rule does not trigger.

UT-M1-DET-04
Invalid rule is rejected.

UT-M1-DET-05
Detection error is distinguishable from no match.
```

## Action Planning

```text
UT-M1-ACT-01
Detection creates expected action type.

UT-M1-ACT-02
Missing target is rejected.

UT-M1-ACT-03
Expired request is rejected.

UT-M1-ACT-04
Unsupported action is rejected.
```

## Verification

```text
UT-M1-VER-01
Absent target produces verified success when absence is expected.

UT-M1-VER-02
Present target produces verified failure.

UT-M1-VER-03
Inspection error produces indeterminate.
```

---

# 32. M1 Integration Tests

Required real integration path:

```text
IT-M1-01
Start sensor.

IT-M1-02
Start controlled target.

IT-M1-03
Observe real execution.

IT-M1-04
Normalize event.

IT-M1-05
Match detection rule.

IT-M1-06
Create action request.

IT-M1-07
Apply local action.

IT-M1-08
Verify resulting state.

IT-M1-09
Check complete audit sequence.
```

M1 is not complete until this path succeeds on a supported Linux environment.

---

# 33. M1 Negative Integration Tests

The project should also demonstrate:

```text
IT-M1-N-01
Allowed process is not terminated.

IT-M1-N-02
Malformed action request does not cause enforcement.

IT-M1-N-03
Expired request does not cause enforcement.

IT-M1-N-04
Verification failure is visible.

IT-M1-N-05
Sensor failure does not produce false detection.
```

---

# 34. M1 Safety Tests

Before demonstrating enforcement, explicitly test:

```text
ST-M1-01
Only the configured controlled target can be acted upon.

ST-M1-02
Unrelated process cannot be targeted through a simple name substitution.

ST-M1-03
Missing authorization context causes rejection.

ST-M1-04
Repeated enforcement request does not create uncontrolled behavior.

ST-M1-05
Failure to identify target safely results in refusal.
```

---

# 35. Fail-Safe Principle

When K-MeshShield cannot confidently satisfy the constraints of a bounded action, the default should be:

```text
DO NOT ACT
```

and:

```text
RECORD WHY.
```

For M1:

```text
uncertain target identity
=
reject action.
```

This principle becomes increasingly important in later distributed response stages.

---

# 36. Idempotency Consideration

Repeated delivery of an action request should not cause unpredictable repeated behavior.

For example:

```text
Action A
already completed
```

A repeated request should ideally produce a meaningful state such as:

```text
ALREADY_SATISFIED
```

rather than pretending a new independent enforcement occurred.

The exact idempotency mechanism may be simple for M1 but should preserve the architectural direction.

---

# 37. Detection and Enforcement Failure Matrix

| Stage | Failure | Required Behavior |
|---|---|---|
| Sensor | Event unavailable | Record sensor failure |
| Adapter | Invalid event | Reject event |
| Detection | Rule engine error | Record error, no action |
| Detection | No match | No action |
| Action planning | Invalid target | Reject |
| Authorization | Constraint failure | Reject |
| Enforcement | OS action fails | Record failure |
| Verification | Cannot inspect state | Indeterminate |
| Audit | Storage failure | Surface error according to runtime policy |

---

# 38. M1 Module Structure

Recommended additions:

```text
crates/
├── kms-core/
├── kms-event/
├── kms-detection/
│   ├── engine
│   ├── rules
│   └── results
│
├── kms-enforcement/
│   ├── action
│   ├── authorizer
│   ├── executor
│   ├── verifier
│   └── result
│
├── kms-audit/
│
└── kms-node/
```

The project should not require:

```text
kms-mesh;
kms-identity;
kms-assertion;
kms-policy
```

to complete the local M1 security loop.

---

# 39. `kms-enforcement` Responsibility Boundaries

The enforcement package should own:

```text
action validation;
local authorization constraints;
execution abstraction;
verification;
result generation.
```

It should not own:

```text
sensor code;
detection rule evaluation;
mesh transport;
dashboard state.
```

---

# 40. M1 Node Orchestration

The node runtime conceptually performs:

```text
receive SecurityEvent
        ↓
evaluate detection
        ↓
if no match:
    audit/continue
        ↓
if match:
    create ActionRequest
        ↓
authorize constraints
        ↓
execute
        ↓
verify
        ↓
audit
```

The orchestration layer should remain readable enough that a reviewer can follow the complete local response chain.

---

# 41. Configuration Structure for M1

Conceptual development configuration:

```text
node:
  id: kms-node-a

detection:
  rules:
    - id: KM-RULE-M1-001
      event_type: PROCESS_EXECUTION
      subject_match: <controlled-target>
      severity: HIGH
      action: TERMINATE_TARGET_PROCESS

enforcement:
  enabled: true
  allowed_targets:
    - <controlled-target>
  require_verification: true
```

The actual format and fields should be refined during implementation.

---

# 42. Controlled Target Strategy

The test target should be intentionally created for K-MeshShield testing.

Possible conceptual properties:

```text
unique executable identity;
known location;
predictable behavior;
safe execution;
long enough lifetime to observe and respond.
```

The exact test program is an implementation decision.

It should not be a disguised malicious sample.

---

# 43. Demonstration Clarity

The M1 demonstration should make three facts visually obvious:

```text
1. The controlled target is running.

2. K-MeshShield observes and detects it.

3. The target is no longer running after the bounded response.
```

A fourth visual element should show:

```text
verification result.
```

This is more persuasive than a complicated dashboard animation.

---

# 44. Recommended M1 Demo Layout

```text
┌─────────────────────────────────────────────────────┐
│ Mac Control Screen                                  │
│                                                     │
│ Terminal A: K-MeshShield Node                       │
│                                                     │
│ Terminal B: Controlled Target State                 │
│                                                     │
│ Browser/Optional Dashboard: Security Timeline       │
└─────────────────────────────────────────────────────┘
```

The Linux node may run inside a VM while the Mac presents the terminals and dashboard.

---

# 45. M1 Demonstration Script

Recommended sequence:

```text
STEP 1
Show active policy rule.

STEP 2
Show K-MeshShield node running.

STEP 3
Start controlled target.

STEP 4
Show sensor-derived process execution event.

STEP 5
Show rule match.

STEP 6
Show action request.

STEP 7
Show bounded enforcement.

STEP 8
Show independent verification.

STEP 9
Show audit trail.
```

---

# 46. Demonstration Claim Boundary

The team may accurately claim:

```text
K-MeshShield observed a real Linux execution event, applied an explicit local detection rule, initiated a bounded response against a controlled target, and independently verified the resulting state.
```

The team should not yet claim:

```text
autonomous malware protection;
general endpoint protection;
production-grade threat detection.
```

The distinction increases academic credibility.

---

# 47. M1 Work Breakdown

## W1.1 — Detection Domain

```text
DetectionResult
Rule
DetectionEngine
```

## W1.2 — Rule Configuration

```text
load and validate M1 rule.
```

## W1.3 — Matching Logic

```text
SecurityEvent → match/no match.
```

## W1.4 — Action Domain

```text
ActionRequest
ActionType
Target
Constraints
```

## W1.5 — Enforcement Authorization

```text
validate request and scope.
```

## W1.6 — Process Enforcement

```text
apply bounded process response.
```

## W1.7 — Verification

```text
inspect resulting process state.
```

## W1.8 — Audit

```text
record lifecycle.
```

## W1.9 — Integration

```text
connect real M0 event to M1 pipeline.
```

## W1.10 — Scenario Automation

```text
one-command or scripted reproducible test.
```

---

# 48. Estimated M1 Timeline

For a three-member team after M0:

## Optimistic

```text
4–6 calendar days
```

## Realistic

```text
1–2 weeks
```

## Pessimistic

```text
2–3 weeks
```

The largest uncertainty is:

```text
safe process identity and enforcement verification.
```

---

# 49. Recommended M1 Sprint

## Days 1–2

```text
DetectionResult;
rule model;
matching tests.
```

## Days 3–4

```text
ActionRequest;
authorization constraints;
controlled target design.
```

## Days 5–6

```text
enforcement implementation;
verification implementation.
```

## Days 7–8

```text
real integration with M0.
```

## Days 9–10

```text
negative tests;
safety tests;
audit.
```

## Remaining Buffer

```text
debugging;
reproducibility;
demo preparation.
```

---

# 50. Team Allocation

## Member A — Local Runtime and Sensor Integration

Primary:

```text
connect M0 SecurityEvent to M1 runtime;
controlled target environment;
integration tests.
```

## Member B — Detection and Action Contracts

Primary:

```text
DetectionResult;
rules;
ActionRequest;
correlation identifiers;
tests.
```

## Member C — Enforcement, Verification and Audit

Primary:

```text
bounded executor;
state verification;
audit timeline;
scenario automation.
```

Integration ownership remains shared.

---

# 51. M1 Research Value

Although the initial rule is intentionally simple, M1 establishes research-relevant questions for later work:

```text
How quickly can a real event produce a verified response?

What is the response latency distribution?

What overhead does observation introduce?

How reliable is target identification?

What failure modes occur during enforcement?

How should bounded local actions be represented for later distributed authorization?
```

M1 therefore creates an experimental baseline rather than being merely a demo trick.

---

# 52. Measurements Worth Recording

Even before Level 4, M1 should optionally record:

```text
event observation time;
detection completion time;
action request time;
enforcement completion time;
verification completion time.
```

This permits later calculation of:

```text
detection latency;
response latency;
end-to-end local response latency.
```

These measurements should not delay M1 completion.

---

# 53. M1 Risk Register

| Risk | Probability | Impact | Mitigation |
|---|---|---|---|
| Target process exits naturally before action | Medium | Medium | Use controlled long-lived target |
| PID reuse/ambiguity | Medium | High | Bind action to observed process context |
| Enforcement affects wrong target | Low/Medium | Critical | Strict allow-list and verification |
| Rule too broad | Medium | High | Exact controlled target match |
| Sensor event incomplete | Medium | Medium | Define minimum target identity fields |
| Verification race | Medium | Medium | Explicit state model and timing |
| Audit hides failure | Low | High | Test failure paths |
| Team overextends scope | High | Medium | Freeze M1 non-goals |

---

# 54. M1 Exit Criteria

M1 may proceed to M2 only when:

```text
[ ] M0 real event path is stable.

[ ] Matching event reliably triggers detection.

[ ] Non-matching event does not trigger action.

[ ] Action request contains bounded target.

[ ] Enforcement refuses invalid or out-of-scope target.

[ ] Controlled target response occurs.

[ ] Result is independently verified.

[ ] Full event → action chain is audited.

[ ] Failure cases are visible.

[ ] Scenario is reproducible.
```

---

# 55. M1 Definition of Done

M1 is complete when:

> K-MeshShield receives a real sensor-derived `SecurityEvent`, evaluates it against a deterministic local rule, produces a `DetectionResult`, creates a bounded action request against a controlled target, applies the permitted local response, independently verifies the resulting system state, and records the complete chain.

---

# 56. M1 Completion Status Labels

The team should distinguish:

```text
PROTOTYPE
=
individual components work.

INTEGRATED
=
real M0 event reaches detection and enforcement.

TESTED
=
positive and negative scenarios pass.

M1 COMPLETE
=
all exit criteria and evidence requirements satisfied.
```

---

# 57. Relationship to M2

M1 produces the first complete local security decision chain.

M2 will convert that chain into portable, signed evidence.

The transition is:

```text
M1
SecurityEvent
    ↓
DetectionResult
    ↓
Verified Local Response

M2
Detection/Response Evidence
    ↓
SecurityAssertion
    ↓
Canonicalization
    ↓
Signing
    ↓
Verification
```

The exact assertion contents should be based on the stable domain contracts proven by M0 and M1.

---

# 58. Recommended Next Document

The next document should be:

```text
DOC-21 — Security Assertion, Identity & M2 Implementation Specification
```

DOC-21 should define:

```text
node identity;
key lifecycle;
assertion schema;
canonicalization;
digesting;
signing;
signature verification;
freshness;
replay protection;
tamper tests;
M2 demonstration;
time estimate.
```

The project progression then becomes:

```text
M0
Real Observation
        ↓
M1
Detection + Verified Local Response
        ↓
M2
Signed Security Evidence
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

# 59. Final Engineering Principle

M1 should prove a complete local security loop, but it should remain intentionally narrow.

The system should demonstrate:

```text
REAL EVENT
    ↓
EXPLICIT DETECTION
    ↓
BOUNDED ACTION
    ↓
INDEPENDENT VERIFICATION
```

The project does not become more valuable by making the first action more destructive.

It becomes more valuable by making the first action:

```text
correct;
bounded;
verifiable;
reproducible.
```

---

# 60. Document Completion State

DOC-20 is complete as the proposed M1 implementation specification.

The following implementation details remain intentionally subject to environment testing:

```text
exact controlled target program;
exact process identity representation;
exact OS-level enforcement primitive;
exact verification mechanism;
exact configuration syntax.
```

These are implementation decisions.

The architectural commitments are:

```text
Detection is separated from enforcement.

Enforcement is bounded.

Invalid or uncertain actions are rejected.

Enforcement success is independently verified.

Every major transition is auditable.
```

These commitments form the foundation for the later distributed response system.
