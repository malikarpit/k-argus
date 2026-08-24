# K-MeshShield — DOC-23
## Distributed Authorization, Quorum & M4 Implementation Specification

**Document ID:** KM-DOC-23  
**Project:** K-MeshShield  
**Document Type:** Distributed Authorization, Quorum and M4 Implementation Specification  
**Status:** Proposed Technical Baseline  
**Format:** Markdown  
**Audience:** Development Team, Faculty Mentor, Technical Coordinator, Project Evaluation Panel  
**Depends On:** DOC-01 through DOC-22  
**Primary Milestone:** M4 — Multi-Peer Authorization and Bounded Distributed Response  
**Primary Purpose:** Define how multiple K-MeshShield nodes transform independently verified security evidence into a bounded distributed authorization decision, and how an authorized remote action is transmitted to a target node without allowing a single unverified or unauthorized participant to unilaterally control another node.

---

# 1. Purpose

M0 established:

```text
REAL HOST ACTIVITY
        ↓
REAL SENSOR
        ↓
SecurityEvent
```

M1 established:

```text
SecurityEvent
        ↓
Detection
        ↓
Bounded Local Action
        ↓
Independent Verification
```

M2 established:

```text
Local Security Evidence
        ↓
SecurityAssertion
        ↓
Canonical Representation
        ↓
Digital Signature
        ↓
Independent Verification
```

M3 established:

```text
Node A
        ↓
Signed Assertion
        ↓
Node B
        ↓
Independent Verification
        ↓
Trust Evaluation
        ↓
Local Policy
        ↓
ACCEPT / REJECT / DEFER
```

M4 introduces:

```text
Multiple Peer Decisions
        ↓
Evidence Aggregation
        ↓
Quorum / Threshold Evaluation
        ↓
Distributed Authorization
        ↓
Bounded Action Authorization
        ↓
Target Node
        ↓
Local Validation
        ↓
Bounded Enforcement
        ↓
Verification
```

M4 is the first milestone in which K-MeshShield's distributed-security architecture can produce a coordinated action based on more than one participating node.

---

# 2. M4 Exact Objective

The minimum required M4 vertical slice is:

```text
Node A
    produces signed security evidence
            ↓
Node B
    independently verifies and votes
            ↓
Node C
    independently verifies and votes
            ↓
Authorization Coordinator / Aggregator
    evaluates configured quorum
            ↓
AuthorizationDecision
            ↓
Signed / Protected Authorization
            ↓
Target Node
    validates authorization
            ↓
bounded local enforcement
            ↓
post-action verification
```

The central result is:

> No single source node should be able to directly force a protected target node to execute a distributed security action merely by sending a command.

---

# 3. The Core Problem M4 Solves

Without distributed authorization:

```text
Node A detects suspicious activity
        ↓
Node A sends "BLOCK THIS"
        ↓
Node B obeys
```

This creates a dangerous model:

```text
compromise of Node A
        ↓
potential remote control of Node B.
```

K-MeshShield instead attempts:

```text
Node A reports evidence
        ↓
Independent peers evaluate evidence
        ↓
Multiple decisions are collected
        ↓
Configured quorum determines authorization
        ↓
Target receives bounded authorization
        ↓
Target independently validates authorization
        ↓
Target executes only the authorized bounded action.
```

This distinction is the security rationale for M4.

---

# 4. M4 Central Question

> Can a group of independently identified and configured K-MeshShield nodes require sufficient validated peer support before authorizing a bounded security response on another node?

---

# 5. What M4 Is Not

M4 is not:

```text
a blockchain;
a cryptocurrency;
a consensus protocol equivalent to Paxos/Raft/PBFT;
a globally replicated database;
a general remote administration framework;
an unrestricted remote shell;
a production-ready distributed control plane.
```

M4 is a deliberately bounded distributed authorization prototype.

Its purpose is to demonstrate:

```text
evidence
        ↓
independent evaluation
        ↓
quorum
        ↓
bounded authorization
        ↓
local target-side enforcement.
```

---

# 6. M4 Security Principle

The core principle is:

> Evidence may originate remotely, but authority to act must be established through explicit distributed rules and independently revalidated by the target.

Therefore:

```text
Evidence
≠
Authorization
```

and:

```text
Authorization
≠
Unrestricted Execution.
```

---

# 7. M4 Architectural Layers

M4 contains six logical layers:

```text
Layer 1 — Security Evidence

What happened?
```

```text
Layer 2 — Independent Peer Evaluation

Do peers accept, reject or defer the evidence?
```

```text
Layer 3 — Evidence Aggregation

What decisions exist for this authorization request?
```

```text
Layer 4 — Quorum Evaluation

Has the configured threshold been satisfied?
```

```text
Layer 5 — Bounded Authorization

Exactly what action is authorized, against what target, for how long?
```

```text
Layer 6 — Local Target Enforcement

Does the target independently accept and execute the bounded authorization?
```

The end-to-end model is:

```text
SecurityAssertion
        ↓
PeerDecision × N
        ↓
AuthorizationRequest
        ↓
QuorumEvaluation
        ↓
AuthorizationDecision
        ↓
ActionAuthorization
        ↓
TargetValidation
        ↓
LocalEnforcement
        ↓
PostActionVerification
```

---

# 8. M4 Recommended Demonstration Topology

Minimum recommended topology:

```text
                    ┌───────────────┐
                    │    Node A     │
                    │ Evidence      │
                    │ Producer      │
                    └───────┬───────┘
                            │
                            │ SecurityAssertion
                            ▼
        ┌─────────────────────────────────────┐
        │ Authorization Evaluation Context    │
        └───────────────┬─────────────────────┘
                        │
              ┌─────────┴─────────┐
              ▼                   ▼
       ┌────────────┐       ┌────────────┐
       │   Node B   │       │   Node C   │
       │ Validator  │       │ Validator  │
       │ / Voter    │       │ / Voter    │
       └─────┬──────┘       └─────┬──────┘
             │                    │
             └─────────┬──────────┘
                       ▼
                Quorum Evaluator
                       │
                       ▼
              ActionAuthorization
                       │
                       ▼
                ┌────────────┐
                │   Node T   │
                │   Target   │
                │ Enforcement│
                └────────────┘
```

For a three-node minimum implementation, one logical role may be colocated with a node runtime if necessary.

However, the architectural roles must remain separate.

---

# 9. Minimum Practical M4 Topology

For student implementation, the recommended minimum is:

```text
Node A = Evidence Producer

Node B = Independent Validator / Approver

Node C = Independent Validator / Approver

Node T = Target
```

A dedicated coordinator process may run on one of the nodes for demonstration purposes, but it must not be allowed to fabricate peer approvals.

The coordinator's role is:

```text
collect;
correlate;
evaluate threshold;
construct authorization.
```

It does not create votes on behalf of peers.

---

# 10. Physical Demonstration Options

## Option 1 — Multi-VM

```text
Mac
├── Linux VM A — Producer
├── Linux VM B — Validator
├── Linux VM C — Validator
└── Linux VM T — Target
```

This is conceptually clean but may be resource-heavy.

## Option 2 — Three Runtime Processes + Target VM

```text
Mac / VM Host
├── Node A process
├── Node B process
├── Node C process
└── Target Node VM
```

Useful for development, weaker as a physical demonstration.

## Option 3 — Hybrid

```text
Mac
├── Linux VM A
├── Linux VM B
└── Raspberry Pi — Node T
```

with Node C or coordinator colocated where necessary.

## Recommended Progression

```text
Develop logical roles first
        ↓
Prove quorum
        ↓
Move target to isolated VM or Raspberry Pi
        ↓
Optimize physical separation only after correctness.
```

---

# 11. Why a Quorum Is Necessary

Suppose one compromised node can issue:

```text
BLOCK TARGET.
```

Then distributed architecture has added:

```text
network complexity
```

without adding meaningful distributed security.

A quorum requires:

```text
multiple independently accepted decisions
```

before authorization is produced.

Conceptually:

```text
1 malicious vote
        +
1 honest rejection
        +
1 honest acceptance
```

can be treated according to configured policy rather than giving any one participant unilateral control.

---

# 12. Quorum Is a Policy Choice

There is no universally correct threshold.

Possible policies include:

```text
1 of 1
2 of 2
2 of 3
3 of 3
weighted quorum
role-based quorum
unanimity for high-impact action.
```

For the first K-MeshShield M4 demonstration, the recommended baseline is:

```text
2 APPROVALS REQUIRED
FROM 2 INDEPENDENT AUTHORIZED VALIDATORS.
```

A richer experiment can use:

```text
2 of 3.
```

The implementation should make the threshold explicit rather than hard-coding the concept invisibly.

---

# 13. Recommended M4 Baseline

For clarity and feasibility:

```text
M4 Baseline:

Required approvals = 2

Maximum considered validators = 2

Any reject = does not itself authorize

Timeout = authorization not issued

Insufficient approvals = DEFER / NOT_AUTHORIZED
```

This proves quorum mechanics without requiring a large mesh.

---

# 14. Future Quorum Model

The architecture should permit:

```text
QuorumPolicy
├── policy_id
├── eligible_validators
├── minimum_approvals
├── reject_behavior
├── timeout_behavior
├── action_scope
└── authorization_ttl
```

M4 should implement only the minimum fields required by the selected experiment.

---

# 15. Vote Is Not Raw Trust

A validator must not vote merely because:

```text
the evidence arrived from a trusted node.
```

The validator's vote should derive from:

```text
independent M3 verification;
local policy evaluation;
action authorization policy.
```

Therefore:

```text
trusted producer
        ↓
valid evidence
        ↓
still may produce
DEFER or REJECT.
```

---

# 16. Peer Vote Model

Conceptually:

```text
PeerVote
├── vote_id
├── authorization_request_id
├── validator_node_id
├── assertion_id
├── outcome
├── reason_code
├── issued_at
├── expires_at
├── key_id
└── signature
```

Required outcomes:

```text
APPROVE
REJECT
DEFER
```

This is distinct from the M3 `PeerDecision`, although M3 decisions may be used to construct a vote.

---

# 17. Why Votes Must Be Signed

If the coordinator receives:

```text
APPROVE from Node B
```

but the approval is not attributable and tamper-evident, an attacker could fabricate or modify approval records.

Therefore, M4 should treat approvals as security-relevant evidence.

Recommended progression:

```text
Node B local decision
        ↓
PeerVote
        ↓
signed PeerVote
        ↓
coordinator / target validation.
```

The exact reuse of M2 assertion signing structures should be decided during implementation.

The architecture should avoid inventing a second incompatible signing framework.

---

# 18. Authorization Request Model

A distributed authorization must identify exactly what is being considered.

Conceptually:

```text
AuthorizationRequest
├── request_id
├── assertion_id
├── source_node_id
├── target_node_id
├── requested_action
├── requested_action_parameters
├── created_at
├── expires_at
├── quorum_policy_id
└── correlation_id
```

The key rule is:

> The action being approved must be explicit.

Do not allow a vote that says:

```text
"I approve whatever action is later selected."
```

---

# 19. Bounded Action Model

The initial action should be intentionally narrow.

Examples:

```text
BLOCK_TEST_CONNECTION

DENY_TEST_ENDPOINT

DISABLE_TEST_SERVICE

QUARANTINE_SIMULATED_TARGET
```

For the M4 evaluation milestone, the preferred action is one that:

```text
is real;
is observable;
is reversible;
has limited blast radius;
can be independently verified.
```

---

# 20. Recommended Demonstration Action

A strong baseline is:

```text
DENY_CONTROLLED_TEST_FLOW
```

or:

```text
BLOCK_CONTROLLED_TEST_CONNECTION
```

The target action should correspond to the real M1 enforcement capability rather than introducing an unrelated remote command.

This preserves the vertical slice:

```text
distributed authorization
        ↓
authorizes
        ↓
existing bounded local enforcement primitive.
```

---

# 21. Remote Authorization Is Not Remote Root Access

The target must never interpret:

```text
ActionAuthorization
```

as:

```text
arbitrary command execution.
```

Instead:

```text
action_type
```

must be selected from an allowlist.

For example:

```text
ALLOWED:
    BLOCK_TEST_CONNECTION
    QUARANTINE_TEST_PROCESS

NOT ALLOWED:
    execute arbitrary shell command
    arbitrary file deletion
    unrestricted process control.
```

---

# 22. Action Capability Boundary

Conceptually:

```text
ActionAuthorization
        ↓
ActionValidator
        ↓
AllowedAction Enum
        ↓
Bounded Local Executor
```

Do not implement:

```text
authorization.command = "sudo <anything>"
```

The project should model capabilities, not arbitrary shell instructions.

---

# 23. M4 Authorization Pipeline

Required sequence:

```text
1. Evidence exists.

2. AuthorizationRequest is created.

3. Request is sent to eligible validators.

4. Validator independently verifies underlying evidence.

5. Validator applies local authorization policy.

6. Validator creates APPROVE / REJECT / DEFER vote.

7. Vote is protected and attributable.

8. Coordinator aggregates eligible votes.

9. Coordinator validates vote/request binding.

10. Coordinator evaluates quorum.

11. If quorum succeeds, create ActionAuthorization.

12. ActionAuthorization is protected and bounded.

13. Target receives authorization.

14. Target validates issuer/authorization policy.

15. Target validates action scope and expiry.

16. Target detects duplicate/replay.

17. Target invokes local bounded enforcement.

18. Target verifies action outcome.

19. Entire flow is audited.
```

---

# 24. Request-to-Vote Binding

A vote must be bound to a specific authorization request.

Therefore:

```text
vote.authorization_request_id
```

must match the request being aggregated.

A vote for:

```text
Request X
```

must not be reusable to authorize:

```text
Request Y.
```

---

# 25. Vote-to-Action Binding

The authorization must be derived from the exact action described in the request.

Therefore:

```text
validators approve:
    action = BLOCK_TEST_CONNECTION
```

must not result in:

```text
authorization:
    action = DISABLE_NETWORK_INTERFACE.
```

The requested action is part of the protected authorization context.

---

# 26. Quorum Evaluation Model

Conceptually:

```text
QuorumEvaluation
├── request_id
├── policy_id
├── eligible_votes
├── approvals
├── rejections
├── deferrals
├── required_approvals
├── result
└── evaluated_at
```

Possible results:

```text
AUTHORIZED
NOT_AUTHORIZED
PENDING
EXPIRED
```

For M4, `AUTHORIZED` and `NOT_AUTHORIZED` are mandatory.

`PENDING` is recommended.

---

# 27. Recommended Quorum Algorithm

Conceptually:

```text
valid_approvals = count(
    votes where:
        validator eligible
        signature valid
        request binding valid
        vote fresh
        vote not replayed
        outcome == APPROVE
)

if valid_approvals >= required_approvals:
    AUTHORIZED
else if request expired:
    NOT_AUTHORIZED
else:
    PENDING
```

The implementation may additionally apply a reject-veto policy.

The chosen behavior must be documented explicitly.

---

# 28. Reject Behavior

Possible quorum policies:

```text
A. REJECT does not veto.
   Only insufficient approvals matter.

B. Any eligible REJECT vetoes.

C. REJECT matters only for high-confidence categories.
```

For the initial project baseline, choose one deterministic policy.

Recommended simple baseline:

```text
No single validator has universal veto power.

Authorization requires the threshold of valid approvals.

Expired or insufficient threshold means NOT_AUTHORIZED.
```

This makes quorum behavior easy to demonstrate.

A veto model can be evaluated as a research enhancement.

---

# 29. DEFER Behavior

`DEFER` means:

```text
this validator does not provide approval
but also does not assert definitive rejection.
```

A deferred vote contributes:

```text
0 approvals.
```

If sufficient other approvals exist, authorization may still succeed depending on policy.

This distinction will later permit richer evidence collection.

---

# 30. Quorum Timeout

Authorization requests require a bounded lifetime.

Conceptually:

```text
created_at
expires_at
```

If quorum is not reached before expiry:

```text
NOT_AUTHORIZED.
```

Old partial approvals must not remain indefinitely reusable.

---

# 31. ActionAuthorization Model

Conceptually:

```text
ActionAuthorization
├── authorization_id
├── request_id
├── target_node_id
├── action_type
├── action_parameters
├── quorum_policy_id
├── approved_by
├── issued_at
├── expires_at
├── correlation_id
├── issuer
└── signature/protection
```

The object must be sufficiently explicit that the target can determine:

```text
what;
for whom;
under which authorization;
within what time;
based on which policy.
```

---

# 32. What the Target Must Verify

The target must not blindly trust a coordinator message.

Before enforcement, it should verify:

```text
authorization structure;
authorization issuer/trust relationship;
authorization signature/protection;
target_node_id == self;
action_type is allowed;
action parameters are bounded;
authorization not expired;
authorization not replayed;
request/action binding;
quorum result represented according to target trust model.
```

Only then may local enforcement be invoked.

---

# 33. Defense in Depth

Even after distributed quorum:

```text
Target
    ↓
revalidates authorization.
```

Why?

Because:

```text
coordinator compromise;
transport tampering;
stale authorization;
wrong target;
replay
```

must not automatically become local enforcement.

Therefore:

```text
Distributed Authorization
        ↓
is an input to
        ↓
Local Target Authorization Boundary.
```

---

# 34. Target-Side Policy

The target should have a local policy such as:

```text
IF

authorization is valid

AND

target_node_id == self

AND

action_type is locally permitted

AND

authorization is fresh

AND

authorization has not been executed

THEN

invoke bounded enforcement.
```

This ensures the target retains a final local security boundary.

---

# 35. One Authorization, One Execution

The target must prevent a valid authorization from being executed repeatedly.

Recommended:

```text
authorization_id
```

is tracked in a target-side execution registry.

Conceptually:

```text
first receipt
    → eligible for execution.

second receipt with same authorization_id
    → duplicate / replay;
      no second enforcement.
```

---

# 36. Idempotency

Where possible, bounded actions should be designed so repeated internal attempts do not create uncontrolled effects.

However:

```text
idempotent action
```

does not eliminate:

```text
authorization replay risk.
```

Both should be handled.

---

# 37. M4 End-to-End Sequence

```text
Node A                    Node B        Node C       Coordinator       Target
  │                         │             │              │              │
  │ Evidence                │             │              │              │
  │──────── request ───────►│             │              │              │
  │──────── request ─────────────────────►│              │              │
  │                         │             │              │              │
  │                         │ verify       │ verify       │              │
  │                         ▼             ▼              │              │
  │                     APPROVE        APPROVE           │              │
  │                         │             │              │              │
  │                         └──── votes ──┴─────────────►│              │
  │                                                       │ validate
  │                                                       ▼
  │                                                   quorum met
  │                                                       ▼
  │                                                authorization
  │                                                       │
  │                                                       ├─────────────►
  │                                                       │              │
  │                                                       │          validate
  │                                                       │              ▼
  │                                                       │          enforce
  │                                                       │              ▼
  │                                                       │          verify
```

---

# 38. M4 Required Positive Demonstration

```text
TEST-M4-P-01

1. Trigger controlled real security event on Node A.

2. Produce signed SecurityAssertion.

3. Create AuthorizationRequest for bounded action.

4. Node B independently validates evidence.

5. Node B votes APPROVE.

6. Node C independently validates evidence.

7. Node C votes APPROVE.

8. Coordinator validates both votes.

9. Quorum threshold is satisfied.

10. Coordinator creates bounded ActionAuthorization.

11. Target independently validates authorization.

12. Target executes allowed local action.

13. Post-action verification confirms expected state.

Expected:

    AUTHORIZED
    ↓
    target action executed once
    ↓
    verified.
```

---

# 39. M4 Required Negative Demonstrations

## TEST-M4-N-01 — Insufficient Approvals

```text
Required = 2
Received valid approvals = 1
```

Expected:

```text
NOT_AUTHORIZED.
```

Target receives no executable authorization.

---

## TEST-M4-N-02 — Tampered Vote

Expected:

```text
vote invalid;
not counted toward quorum.
```

---

## TEST-M4-N-03 — Vote for Wrong Request

Expected:

```text
request binding mismatch;
vote not counted.
```

---

## TEST-M4-N-04 — Expired Vote

Expected:

```text
vote not counted.
```

---

## TEST-M4-N-05 — Unauthorized Validator

Expected:

```text
vote ignored/rejected;
not counted.
```

---

## TEST-M4-N-06 — Replay Vote

Expected:

```text
duplicate vote not counted twice.
```

This is essential.

Without it:

```text
one valid approval
```

could be replayed to simulate:

```text
two approvals.
```

---

## TEST-M4-N-07 — Wrong Target

```text
ActionAuthorization target_node_id ≠ receiving node.
```

Expected:

```text
target rejects.
```

---

## TEST-M4-N-08 — Expired Authorization

Expected:

```text
target rejects;
no enforcement.
```

---

## TEST-M4-N-09 — Replay Authorization

Expected:

```text
no second execution.
```

---

## TEST-M4-N-10 — Unauthorized Action Type

Expected:

```text
target rejects;
no arbitrary execution.
```

---

# 40. Duplicate Validator Counting

The quorum evaluator must count:

```text
unique eligible validator identities.
```

Not:

```text
number of received messages.
```

For example:

```text
Node B APPROVE
Node B APPROVE again
```

must produce:

```text
approval_count = 1.
```

This rule is mandatory.

---

# 41. Equivocation Consideration

A malicious validator might issue:

```text
APPROVE for Request X
```

and:

```text
REJECT for Request X.
```

M4 should define deterministic handling.

Recommended baseline:

```text
multiple conflicting votes from same validator
        ↓
validator contribution marked invalid/conflicted
        ↓
does not count toward approval threshold.
```

The conflict should be audited.

Full Byzantine fault handling is outside M4.

---

# 42. Coordinator Trust Boundary

The coordinator is a useful architectural convenience but must not become:

```text
an all-powerful trusted authority.
```

The coordinator should not be able to:

```text
invent approvals;
modify signed votes;
count one validator repeatedly;
change target/action after approval;
force target execution without valid authorization.
```

Therefore:

```text
Coordinator
=
aggregator / evaluator
```

not:

```text
unbounded remote controller.
```

---

# 43. Can the Coordinator Be Compromised?

Yes.

M4 does not solve all coordinator compromise risks.

The architecture mitigates selected risks by ensuring:

```text
votes are independently attributable;
target revalidates authorization;
action is bounded;
authorization expires;
replay is detected.
```

A production architecture might use:

```text
multiple coordinators;
leader election;
replicated state;
Byzantine-resistant consensus.
```

These are future research areas, not required for M4.

---

# 44. M4 Module Architecture

Recommended logical additions:

```text
crates/
├── kms-core/
├── kms-event/
├── kms-detection/
├── kms-enforcement/
├── kms-identity/
├── kms-assertion/
├── kms-peer/
├── kms-policy/
├── kms-transport/
├── kms-audit/
│
├── kms-authorization/
│   ├── request
│   ├── vote
│   ├── quorum
│   ├── decision
│   └── action_authorization
│
├── kms-target/
│   ├── authorization_validator
│   ├── execution_registry
│   └── action_dispatcher
│
└── kms-node/
```

The physical crate structure may be simplified.

Responsibilities should remain separate.

---

# 45. `kms-authorization` Responsibilities

Own:

```text
AuthorizationRequest;
PeerVote;
vote aggregation;
validator uniqueness;
quorum evaluation;
AuthorizationDecision;
ActionAuthorization construction.
```

Do not own:

```text
arbitrary network transport;
sensor logic;
shell execution.
```

---

# 46. `kms-target` Responsibilities

Own:

```text
target identity check;
authorization validation;
expiry/replay checks;
action allowlist;
execution registry;
bounded enforcement dispatch.
```

Do not own:

```text
quorum computation for unrelated requests;
vote generation for remote peers.
```

---

# 47. M4 State Progression

Conceptually:

```text
UntrustedEvidence
        ↓
VerifiedEvidence
        ↓
PeerDecision
        ↓
SignedPeerVote
        ↓
ValidatedVote
        ↓
QuorumSatisfiedRequest
        ↓
ProtectedActionAuthorization
        ↓
TargetValidatedAuthorization
        ↓
BoundedExecution
        ↓
VerifiedExecutionOutcome
```

The implementation does not need to encode every stage as a complex Rust type-state machine.

The architectural separation is mandatory.

---

# 48. Authorization Reason Codes

Recommended examples:

```text
QUORUM_REACHED
INSUFFICIENT_APPROVALS
REQUEST_EXPIRED
INVALID_VOTE_SIGNATURE
UNKNOWN_VALIDATOR
DUPLICATE_VALIDATOR_VOTE
VOTE_REQUEST_MISMATCH
CONFLICTING_VALIDATOR_VOTES
ACTION_NOT_ALLOWED
TARGET_MISMATCH
AUTHORIZATION_EXPIRED
AUTHORIZATION_REPLAYED
TARGET_VALIDATION_FAILED
```

Reason codes are valuable for:

```text
debugging;
evaluation demonstration;
research analysis;
audit reconstruction.
```

---

# 49. M4 Audit Chain

Node A:

```text
EVENT_OBSERVED
DETECTION_TRIGGERED
ASSERTION_SIGNED
AUTHORIZATION_REQUEST_CREATED
```

Node B / C:

```text
REQUEST_RECEIVED
ASSERTION_VERIFIED
TRUST_EVALUATED
POLICY_EVALUATED
VOTE_CREATED
VOTE_SIGNED
VOTE_SENT
```

Coordinator:

```text
VOTE_RECEIVED
VOTE_VALIDATED
VOTE_DEDUPLICATED
QUORUM_EVALUATED
AUTHORIZATION_CREATED
AUTHORIZATION_SENT
```

Target:

```text
AUTHORIZATION_RECEIVED
AUTHORIZATION_VALIDATED
ACTION_ALLOWED
ENFORCEMENT_STARTED
ENFORCEMENT_COMPLETED
POST_ACTION_VERIFIED
```

The complete correlation path should be reconstructable using:

```text
correlation_id
request_id
assertion_id
vote_id
authorization_id.
```

---

# 50. M4 Data Integrity Requirements

The following relationships must be validated:

```text
vote.request_id
    =
authorization request.request_id
```

```text
authorization.request_id
    =
original request.request_id
```

```text
authorization.target_node_id
    =
receiving target identity
```

```text
authorization.action
    =
approved request action
```

```text
approval identities
    =
unique eligible validators
```

These bindings are central to preventing substitution attacks.

---

# 51. M4 Replay Domains

Different objects require different replay tracking:

```text
SecurityAssertion
    → assertion replay registry.

PeerVote
    → vote identity/request uniqueness registry.

ActionAuthorization
    → target execution registry.
```

Do not use one generic "seen message" flag without object context.

---

# 52. Time and Clock Considerations

M4 introduces multiple timestamps across multiple nodes:

```text
event time;
assertion issue time;
vote issue time;
request expiry;
authorization issue time;
authorization expiry;
execution time.
```

The demonstration environment should use:

```text
reasonable clock synchronization
```

or a documented tolerance window.

Clock synchronization is not solved by M4.

---

# 53. Freshness Windows

Example conceptual values:

```text
assertion freshness:
    short-lived

vote freshness:
    valid only within request lifetime

authorization freshness:
    short-lived and action-specific
```

Exact durations should be configuration parameters.

The project should avoid embedding unexplained magic numbers.

---

# 54. M4 Test Categories

## Unit Tests

```text
authorization request validation;
vote validation;
validator uniqueness;
quorum threshold;
expiry;
action binding;
target binding.
```

## Integration Tests

```text
multiple node communication;
vote aggregation;
authorization delivery;
target execution.
```

## Security Tests

```text
tampering;
replay;
duplicate counting;
unknown validator;
wrong request;
wrong target;
expired authorization.
```

## Demonstration Tests

```text
reproducible ACCEPT path;
insufficient quorum path;
tampered authorization path.
```

---

# 55. Required Unit Tests

```text
UT-M4-Q-01
Two valid unique approvals satisfy threshold 2.

UT-M4-Q-02
One approval does not satisfy threshold 2.

UT-M4-Q-03
Duplicate approval from same validator counts once.

UT-M4-Q-04
Unknown validator counts zero.

UT-M4-Q-05
Expired vote counts zero.

UT-M4-Q-06
Invalid signature counts zero.

UT-M4-Q-07
Wrong request binding counts zero.

UT-M4-Q-08
Conflicting validator votes handled deterministically.
```

---

# 56. Required Target Tests

```text
UT-M4-T-01
Correct target accepts valid authorization.

UT-M4-T-02
Wrong target rejects.

UT-M4-T-03
Expired authorization rejects.

UT-M4-T-04
Replayed authorization does not execute twice.

UT-M4-T-05
Unsupported action rejects.

UT-M4-T-06
Malformed parameters reject.

UT-M4-T-07
Valid bounded action dispatches correctly.
```

---

# 57. Required Integration Test

```text
IT-M4-01 — Full Distributed Authorization

Node A:
    produces real detection evidence.

Node B:
    independently validates and approves.

Node C:
    independently validates and approves.

Coordinator:
    validates votes and reaches threshold.

Coordinator:
    creates authorization.

Target:
    validates authorization.

Target:
    executes bounded local response.

Verification:
    confirms response occurred.

Audit:
    reconstructs complete chain.
```

---

# 58. Strongest Evaluation Demonstration

The strongest M4 panel demonstration should show three scenarios.

## Scenario A — Quorum Success

```text
Evidence
        ↓
2 independent approvals
        ↓
QUORUM_REACHED
        ↓
Authorization
        ↓
Target action
        ↓
Verified success.
```

## Scenario B — Quorum Failure

```text
Evidence
        ↓
1 approval
        +
1 defer/reject
        ↓
INSUFFICIENT_APPROVALS
        ↓
No target action.
```

## Scenario C — Valid-Looking but Invalid Authorization

```text
Quorum succeeds
        ↓
authorization is modified or replayed
        ↓
target independently rejects
        ↓
No unauthorized action.
```

These three scenarios explain the project's security value much more effectively than simply showing successful communication.

---

# 59. Suggested Panel Narrative

The demonstration narrative can be:

> "A single machine detecting suspicious activity should not automatically gain authority over another machine. In K-MeshShield, the originating node produces signed evidence. Independent peers verify the evidence and apply their own policy. Only when the configured threshold of independent approvals is satisfied is a narrowly scoped, time-limited authorization created. Even then, the target machine independently validates that authorization and executes only an allowed bounded action."

This accurately describes the intended M4 model.

---

# 60. M4 Research Scope

M4 creates several genuine research directions.

## 60.1 Quorum Policy

Questions:

```text
What threshold minimizes harmful false actions?

When should unanimity be required?

Should action severity alter quorum size?
```

## 60.2 Evidence Quality

Questions:

```text
Should all approvals count equally?

Should evidence confidence be weighted?

Can sensor diversity improve authorization quality?
```

## 60.3 Adversarial Validators

Questions:

```text
How many malicious validators can the system tolerate?

How should equivocation be detected?

Should validators have reputation?
```

## 60.4 Coordinator Architecture

Questions:

```text
Can quorum aggregation be decentralized?

Can multiple coordinators improve resilience?
```

## 60.5 Action Risk

Questions:

```text
Should higher-impact actions require stronger evidence?
```

---

# 61. Research Limitation

The M4 implementation must not claim:

```text
Byzantine fault tolerance
```

unless the project actually implements and evaluates a formal Byzantine-resilient protocol.

Similarly, it must not claim:

```text
decentralized consensus
```

merely because multiple nodes vote.

The correct project terminology is:

```text
distributed authorization with configurable quorum.
```

---

# 62. M4 Performance Measurements

Recommended measurements:

```text
T_assertion_ready

T_validator_B_decision

T_validator_C_decision

T_quorum

T_authorization_delivery

T_target_validation

T_enforcement

T_post_action_verification
```

End-to-end:

```text
T_distributed_response
=
T_post_action_verified
-
T_source_event.
```

Results must account for clock limitations if timestamps originate on different machines.

---

# 63. Scalability Scope

M4 does not need to support:

```text
100 nodes;
1000 nodes;
internet-scale membership.
```

However, the design should not make future expansion impossible.

A practical first experiment is:

```text
2 validators
+
1 producer
+
1 target.
```

A later experiment may test:

```text
2 of 3;
3 of 5;
weighted policies.
```

---

# 64. M4 Work Breakdown

## W4.1 — Authorization Request

```text
data model;
validation;
request binding.
```

## W4.2 — Validator Vote

```text
APPROVE / REJECT / DEFER;
attribution;
protection/signing.
```

## W4.3 — Vote Validation

```text
signature;
eligibility;
freshness;
request binding.
```

## W4.4 — Vote Deduplication

```text
unique validator counting;
replay handling;
equivocation handling.
```

## W4.5 — Quorum Engine

```text
threshold evaluation;
pending/authorized/not-authorized states.
```

## W4.6 — Action Authorization

```text
bounded action;
target binding;
expiry;
protection.
```

## W4.7 — Target Authorization Boundary

```text
independent target validation.
```

## W4.8 — Bounded Action Dispatcher

```text
allowlisted action mapping to existing M1 enforcement.
```

## W4.9 — Execution Registry

```text
authorization one-time execution;
replay prevention.
```

## W4.10 — Cross-Node Audit

```text
full distributed correlation chain.
```

## W4.11 — Security Test Suite

```text
quorum and authorization attacks.
```

## W4.12 — Demonstration Automation

```text
success;
insufficient quorum;
tamper/replay failure.
```

---

# 65. Estimated M4 Timeline

After stable M3:

## Optimistic

```text
7–10 calendar days
```

## Realistic

```text
2–3 weeks
```

## Pessimistic

```text
3–5 weeks
```

The main implementation risk is not the threshold arithmetic.

The main risks are:

```text
object binding;
cross-node identity;
replay handling;
target-side validation;
integration with real enforcement;
environment orchestration.
```

---

# 66. Recommended M4 Sprint

## Days 1–2

```text
AuthorizationRequest;
PeerVote;
basic message flow.
```

## Days 3–4

```text
vote validation;
eligibility;
deduplication.
```

## Days 5–6

```text
quorum engine;
authorization decision.
```

## Days 7–8

```text
ActionAuthorization;
target validation.
```

## Days 9–11

```text
bounded action dispatch;
real M1 enforcement integration;
post-action verification.
```

## Days 12–14

```text
negative tests;
replay;
wrong target;
duplicate votes.
```

## Days 15–18

```text
demo automation;
audit visualization;
buffer.
```

---

# 67. Team Allocation

## Member A — Producer and Validator

Primary responsibilities:

```text
Node A evidence;
authorization request;
Node B validator implementation;
vote creation.
```

## Member B — Quorum and Authorization

Primary responsibilities:

```text
Node C validator;
vote aggregation;
deduplication;
quorum engine;
ActionAuthorization.
```

## Member C — Target and Verification

Primary responsibilities:

```text
target validation;
execution registry;
bounded action dispatcher;
post-action verification;
negative attack demonstrations.
```

All members jointly own:

```text
end-to-end integration;
security review;
demo.
```

---

# 68. M4 Risk Register

| Risk | Probability | Impact | Mitigation |
|---|---|---|---|
| Quorum logic appears as fake voting | Medium | High | Independent signed votes and real node runtimes |
| Duplicate votes counted | Medium | Critical | Unique validator identity registry |
| Coordinator becomes trusted superuser | Medium | Critical | Target revalidation and bounded authorization |
| Arbitrary remote command capability | Medium | Critical | Action allowlist and typed action model |
| Replay of authorization | High | Critical | Target execution registry |
| Wrong action substitution | Medium | Critical | Request-to-vote-to-authorization binding |
| Clock mismatch | Medium | Medium | Configurable tolerance and synchronized environment |
| Too many VM processes | Medium | Medium | Develop logical roles before physical expansion |
| M4 expands into full consensus research | High | Medium | Freeze scope at configurable quorum |
| Real enforcement breaks demo environment | Medium | Medium | Controlled reversible action and isolated target |

---

# 69. M4 Exit Criteria

M4 may be declared complete when:

```text
[ ] AuthorizationRequest exists and binds evidence, target and action.

[ ] At least two independent validator roles exist.

[ ] Validators independently verify underlying evidence.

[ ] Validators produce attributable APPROVE/REJECT/DEFER outcomes.

[ ] Unauthorized validator votes are not counted.

[ ] Duplicate validator votes are not counted twice.

[ ] Vote/request binding is verified.

[ ] Configured quorum threshold is evaluated.

[ ] Insufficient quorum prevents authorization.

[ ] Successful quorum produces bounded ActionAuthorization.

[ ] Authorization contains target binding.

[ ] Authorization contains action binding.

[ ] Authorization has bounded lifetime.

[ ] Target independently validates authorization.

[ ] Wrong-target authorization is rejected.

[ ] Expired authorization is rejected.

[ ] Replayed authorization does not execute twice.

[ ] Target action is allowlisted and bounded.

[ ] Real local enforcement executes on successful authorization.

[ ] Post-action verification confirms outcome.

[ ] Full distributed audit chain is reconstructable.

[ ] Positive and negative demonstrations are reproducible.
```

---

# 70. M4 Definition of Done

M4 is complete when:

> K-MeshShield can take real local security evidence produced by one node, obtain independent policy decisions from multiple eligible peer nodes, evaluate a configured quorum using unique validated peer votes, create a narrowly scoped and time-bounded authorization only when sufficient support exists, transmit that authorization to a target node, and require the target to independently validate and execute the permitted bounded action exactly once before verifying and auditing the result.

---

# 71. What M4 Means for the Project

At the end of M4, the project has moved through:

```text
M0
Real observation
```

```text
M1
Real detection + local response
```

```text
M2
Portable signed evidence
```

```text
M3
Independent peer verification
```

```text
M4
Multi-peer distributed authorization + bounded response
```

This is the first milestone that demonstrates the complete conceptual loop:

```text
OBSERVE
    ↓
DETECT
    ↓
ASSERT
    ↓
VERIFY
    ↓
DECIDE
    ↓
QUORUM
    ↓
AUTHORIZE
    ↓
ACT
    ↓
VERIFY AGAIN
```

---

# 72. Relationship to Evaluation-Level Project

The M4 integrated vertical slice is a strong candidate for the core of the **Level 3/4 evaluation project**, provided implementation quality and demonstration reliability are sufficient.

The panel-ready story becomes:

```text
A suspicious event occurs.

One node observes it.

The originating node does not directly control other machines.

It produces signed evidence.

Independent nodes validate the evidence.

Their decisions are counted under an explicit quorum rule.

Only after sufficient support is obtained is a narrow, expiring authorization produced.

The target independently validates that authorization.

The target executes only an allowed action.

The outcome is independently verified and auditable.
```

This demonstrates a coherent distributed security architecture rather than disconnected features.

---

# 73. Remaining Limitations After M4

Even with M4 complete, K-MeshShield would still not solve:

```text
large-scale membership management;
dynamic trust establishment;
production PKI;
certificate lifecycle;
full Byzantine fault tolerance;
distributed consensus;
secure internet-wide transport;
availability under DDoS;
large-scale telemetry;
automatic policy optimization;
formal verification;
enterprise deployment management.
```

These are not failures of M4.

They define the next research and engineering layers.

---

# 74. Considerable Enhancements After M4

If M4 is completed early, prioritize enhancements in this order.

## Enhancement E1 — Three-Validator 2-of-3 Quorum

```text
Add Node D.
```

Evaluate:

```text
one validator unavailable;
one rejects;
two approve.
```

---

## Enhancement E2 — Action Severity Matrix

Example:

```text
LOW impact
    → 1 approval.

MEDIUM impact
    → 2 approvals.

HIGH impact
    → 3 approvals or unanimity.
```

This gives the project a richer risk-aware authorization model.

---

## Enhancement E3 — Weighted Evidence

Example research direction:

```text
validator reliability weight;
sensor confidence;
evidence diversity.
```

The project must clearly distinguish this from proven trustworthiness.

---

## Enhancement E4 — Coordinator Redundancy

Explore:

```text
multiple aggregation nodes;
replicated authorization state.
```

---

## Enhancement E5 — Heterogeneous Node Demonstration

Run nodes across:

```text
Mac-hosted Linux VM;
Raspberry Pi;
second physical Linux machine.
```

This strengthens the claim that K-MeshShield can span heterogeneous systems.

---

## Enhancement E6 — Automated Experiment Framework

Automate:

```text
scenario setup;
event trigger;
fault injection;
latency collection;
result export.
```

This has strong research value.

---

# 75. Recommended Next Document

The next document should be:

```text
DOC-24 — Integrated Level-3 Evaluation System, Demonstration Architecture & Project Completion Specification
```

DOC-24 should consolidate:

```text
the exact Level 3 project scope;
minimum deployable topology;
evaluation-panel architecture;
end-to-end demonstration scenarios;
demo reliability requirements;
presentation flow;
measurement plan;
failure fallback plan;
Level 3 Definition of Done;
Level 4 expansion boundary;
final implementation timeline.
```

The project progression is:

```text
M0
        ↓
M1
        ↓
M2
        ↓
M3
        ↓
M4
        ↓
Integrated Evaluation System
        ↓
Level 3 Panel Demonstration
        ↓
Level 4 Real-World / Research Expansion
```

---

# 76. Final Engineering Principle

M4 must preserve three separate permissions:

```text
Permission to report
        ≠
permission to approve
        ≠
permission to execute.
```

A node that can:

```text
report evidence
```

does not automatically gain authority to:

```text
authorize an action.
```

A set of nodes that can:

```text
authorize an action
```

does not automatically gain authority to:

```text
execute arbitrary code on the target.
```

The target performs the final bounded authorization check.

This separation is the central architectural safeguard of K-MeshShield M4.

---

# 77. Document Completion State

DOC-23 is complete as the proposed M4 implementation specification.

The following remain implementation decisions subject to feasibility testing and ADRs:

```text
exact coordinator deployment model;
exact transport protocol;
whether PeerVote reuses SecurityAssertion serialization structures;
exact signing representation for ActionAuthorization;
initial quorum threshold;
reject-veto policy;
exact bounded target action;
final physical demonstration topology.
```

The architectural commitments are:

```text
Evidence is separate from authorization.

Authorization is separate from execution.

Validators independently evaluate evidence.

Votes are attributable and bound to one request.

A validator cannot be counted twice.

Quorum is explicit and configurable.

Insufficient support cannot create authorization.

Authorization is bounded by target, action and time.

The target independently validates authorization.

The target executes only allowlisted actions.

Replayed authorization cannot produce repeated execution.

The complete distributed security chain is auditable.
```

These commitments establish the first complete K-MeshShield distributed defense loop and form the technical foundation for an integrated evaluation-ready Level 3 system.
