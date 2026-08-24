# K-MeshShield — DOC-25
## Level-3 Implementation Roadmap, Repository Blueprint & Sprint-0 Execution Plan

**Document ID:** KM-DOC-25  
**Project:** K-MeshShield  
**Document Type:** Implementation Roadmap and Execution Blueprint  
**Status:** Proposed Implementation Baseline  
**Format:** Markdown  
**Audience:** Development Team, Project Coordinator, Faculty Mentor  
**Depends On:** DOC-01 through DOC-24  
**Primary Purpose:** Convert the frozen Level-3 architecture into an executable repository, dependency plan, sprint structure, and first working implementation sequence.

---

# 1. Purpose of This Document

DOC-24 answered:

```text
What exactly is the Level-3 project?
```

DOC-25 answers:

```text
How do we begin building it without getting lost?
```

This document defines:

```text
repository structure;
module boundaries;
development environments;
technology decisions;
dependency direction;
configuration model;
node processes;
Sprint 0;
first executable;
first integration milestone;
sprint sequence;
team allocation;
testing strategy;
definition of progress;
definition of a working vertical slice.
```

The implementation objective is not:

```text
create every module first;
then attempt integration at the end.
```

The objective is:

```text
build thin vertical slices;
integrate continuously;
prove each trust boundary before adding the next.
```

---

# 2. Implementation Principle

The Level-3 system should be built as:

```text
small working path
        ↓
tested boundary
        ↓
next working path
        ↓
integration
        ↓
negative test
        ↓
next boundary.
```

The forbidden approach is:

```text
Team A builds 10,000 lines.

Team B builds another 10,000 lines.

Team C builds a dashboard.

Six weeks later:
"Let's connect everything."
```

K-MeshShield must integrate from the beginning.

---

# 3. Final Implementation Target

The first complete Level-3 release target is:

```text
kms-demo
│
├── Source Node
│     └── generates controlled real event
│
├── Validator Node B
│     └── independently validates and votes
│
├── Validator Node C
│     └── independently validates and votes
│
├── Coordinator
│     └── verifies votes and evaluates quorum
│
└── Target Node
      └── independently validates authorization
          and performs bounded local action
```

The first implementation should support one:

```text
event class;
action class;
quorum policy;
demonstration topology.
```

---

# 4. Technology Baseline

## 4.1 Core Language

```text
Rust
```

Recommended baseline:

```text
stable Rust toolchain.
```

## 4.2 Primary Build Tool

```text
Cargo
```

## 4.3 Recommended Serialization

For the first implementation:

```text
serde
+
serde_json
```

The project must establish a deterministic canonicalization strategy rather than assuming arbitrary JSON byte order is safe for signatures.

## 4.4 Recommended Async Runtime

```text
Tokio
```

Use only where asynchronous networking or concurrent node runtime behavior requires it.

## 4.5 Recommended Cryptographic Direction

Use a well-maintained Rust cryptography implementation for the signature algorithm selected by the project architecture.

The implementation must not invent cryptographic algorithms.

## 4.6 Transport

The first transport should prioritize:

```text
clarity;
local reproducibility;
explicit identity;
testability.
```

The initial implementation may use a simple authenticated message transport abstraction before production-grade transport concerns are explored.

## 4.7 Logging

Use structured logs where practical:

```text
tracing
+
tracing-subscriber
```

---

# 5. Repository Naming

Recommended repository:

```text
k-meshshield
```

Recommended root package naming:

```text
kmeshshield
```

Recommended executable prefix:

```text
kms-
```

Examples:

```text
kms-source
kms-validator
kms-coordinator
kms-target
kms-demo
kms-healthcheck
```

---

# 6. Repository Blueprint

Recommended initial repository:

```text
k-meshshield/
│
├── Cargo.toml
├── Cargo.lock
├── rust-toolchain.toml
├── README.md
├── LICENSE
├── .gitignore
│
├── crates/
│   ├── kms-core/
│   ├── kms-identity/
│   ├── kms-protocol/
│   ├── kms-crypto/
│   ├── kms-policy/
│   ├── kms-quorum/
│   ├── kms-audit/
│   └── kms-enforcement/
│
├── apps/
│   ├── kms-source/
│   ├── kms-validator/
│   ├── kms-coordinator/
│   ├── kms-target/
│   └── kms-demo/
│
├── configs/
│   ├── demo/
│   ├── nodes/
│   └── policies/
│
├── scripts/
│   ├── setup/
│   ├── demo/
│   └── test/
│
├── tests/
│   ├── integration/
│   ├── security/
│   └── fixtures/
│
├── experiments/
│
└── docs/
```

Not every directory needs substantial content on day one.

---

# 7. Workspace Philosophy

The workspace should distinguish:

```text
reusable security logic
```

from:

```text
node-specific executable behavior.
```

Therefore:

```text
crates/
```

contains core implementation.

```text
apps/
```

contains binaries.

This separation makes it easier to test security logic without running complete processes.

---

# 8. Core Crate Responsibilities

## 8.1 `kms-core`

Contains:

```text
shared identifiers;
timestamps;
node roles;
correlation identifiers;
common error types;
basic state definitions.
```

This crate should have minimal dependencies.

---

## 8.2 `kms-identity`

Contains:

```text
NodeId;
NodeRole;
public identity metadata;
trusted-node lookup interfaces;
identity validation rules.
```

It should not own all networking logic.

---

## 8.3 `kms-protocol`

Contains the primary protocol objects:

```text
SecurityEvent;
SecurityAssertion;
AuthorizationRequest;
PeerVote;
ActionAuthorization;
EnforcementResult;
AuditEvent.
```

The protocol crate defines:

```text
what the messages mean.
```

It should avoid deciding:

```text
whether a message is trusted.
```

That belongs to validation logic.

---

## 8.4 `kms-crypto`

Contains:

```text
signing;
signature verification;
key loading abstraction;
canonical byte preparation;
cryptographic error mapping.
```

The rest of the system should not manually manipulate signatures in multiple locations.

---

## 8.5 `kms-policy`

Contains:

```text
evidence validation policy;
peer decision policy;
action eligibility policy.
```

The first implementation should use simple explicit configuration.

---

## 8.6 `kms-quorum`

Contains:

```text
vote validation;
validator eligibility checks;
duplicate detection;
unique-validator counting;
threshold evaluation;
quorum result.
```

The coordinator application calls this crate.

---

## 8.7 `kms-audit`

Contains:

```text
correlated audit records;
structured event emission;
audit sinks;
test-friendly in-memory sink if useful.
```

---

## 8.8 `kms-enforcement`

Contains:

```text
ActionType;
allowlist;
enforcement request abstraction;
platform-specific adapters;
verification interfaces.
```

This crate must prevent arbitrary command execution.

---

# 9. Dependency Direction

The dependency graph should approximately flow:

```text
kms-core
   ↑
kms-identity
   ↑
kms-protocol
   ↑
kms-crypto
   ↑
kms-policy
   ↑
kms-quorum
   ↑
kms-enforcement
   ↑
applications
```

Audit may be used broadly but should avoid becoming a dependency magnet.

A more important rule than the exact diagram is:

```text
core crates must not depend on applications.
```

---

# 10. Application Responsibilities

## `kms-source`

Responsible for:

```text
event acquisition;
detection;
SecurityEvent creation;
SecurityAssertion creation;
signature;
transmission.
```

## `kms-validator`

Responsible for:

```text
receive assertion/request;
verify source identity;
verify signature;
verify freshness;
apply local policy;
create signed PeerVote;
send vote.
```

## `kms-coordinator`

Responsible for:

```text
receive votes;
validate vote eligibility;
deduplicate;
evaluate quorum;
produce ActionAuthorization if threshold satisfied.
```

## `kms-target`

Responsible for:

```text
receive ActionAuthorization;
validate identity/signature;
validate target binding;
validate action binding;
validate expiry;
validate replay state;
validate allowlist;
execute bounded action;
verify result;
emit audit.
```

## `kms-demo`

Responsible for:

```text
scenario orchestration;
developer demonstration;
controlled event triggering;
optional local process spawning.
```

The demo binary must not bypass security validation.

---

# 11. First Protocol Object Set

The first code implementation should freeze a minimal set.

## 11.1 Identifier Types

```rust
EventId
AssertionId
RequestId
VoteId
AuthorizationId
NodeId
CorrelationId
```

Use strongly typed wrappers rather than passing unrelated strings everywhere.

---

## 11.2 Node Role

```text
SOURCE
VALIDATOR
COORDINATOR
TARGET
```

The first implementation may represent roles as an enum.

---

## 11.3 Security Event

Minimum conceptual fields:

```text
event_id
correlation_id
source_node_id
event_type
observed_at
subject
attributes
```

---

## 11.4 Security Assertion

Minimum conceptual fields:

```text
assertion_id
correlation_id
event_id
issuer_node_id
issued_at
expires_at
assertion_type
payload
signature
```

The exact field layout may evolve only through controlled versioning.

---

## 11.5 Peer Vote

Minimum conceptual fields:

```text
vote_id
correlation_id
request_id
validator_node_id
decision
reason_code
issued_at
expires_at
signature
```

Decision:

```text
APPROVE
REJECT
DEFER
```

---

## 11.6 Action Authorization

Minimum conceptual fields:

```text
authorization_id
correlation_id
request_id
target_node_id
action_type
action_parameters
issued_at
expires_at
quorum_reference
signature
```

The target must not execute an action if critical bindings do not match.

---

# 12. Canonicalization Sprint Requirement

Before connecting network nodes, the team must prove:

```text
object
        ↓
canonical bytes
        ↓
signature
        ↓
verification.
```

And:

```text
same logical object
        ↓
same canonical bytes.
```

The canonicalization test must be committed before distributed signature integration.

---

# 13. Configuration Strategy

The first system should use human-readable static configuration.

Example conceptual structure:

```text
configs/demo/
├── source.toml
├── validator-b.toml
├── validator-c.toml
├── coordinator.toml
└── target.toml
```

Configuration may include:

```text
node identity;
node role;
listen address;
trusted peers;
policy identifier;
quorum threshold;
target action allowlist.
```

Private key material must not be committed.

---

# 14. Development Key Strategy

For local development:

```text
development identities may be generated locally.
```

Store generated private keys outside version control.

Provide:

```text
scripts/setup/generate-dev-identities.sh
```

or an equivalent platform-compatible utility.

The script should clearly mark all generated identities:

```text
DEVELOPMENT ONLY.
```

---

# 15. Configuration Loading Requirements

At startup, every node should log:

```text
node_id;
node_role;
protocol version;
configured trusted peers;
policy identifier.
```

It must not log:

```text
private key material;
secret tokens;
full sensitive payloads.
```

---

# 16. First Executable

The first executable goal is not networking.

It is:

```text
kms-demo local-event
```

Expected behavior:

```text
1. Generate controlled event.

2. Pass event to detector.

3. Produce SecurityEvent.

4. Build SecurityAssertion.

5. Canonicalize.

6. Sign.

7. Verify locally.

8. Print:
   VALID_ASSERTION.
```

This is the first non-negotiable milestone.

---

# 17. Sprint-0 Objective

Sprint 0 establishes the project skeleton and proves the basic trust primitive.

Sprint 0 output:

```text
repository exists;
workspace compiles;
core types exist;
development identities exist;
one assertion can be signed;
the assertion can be verified;
tampering causes verification failure.
```

---

# 18. Sprint-0 Duration

Recommended:

```text
3–5 focused days.
```

Do not extend Sprint 0 indefinitely.

---

# 19. Sprint-0 Day 1 — Repository Foundation

Tasks:

```text
[ ] Create repository.

[ ] Initialize Rust workspace.

[ ] Add formatting and linting configuration.

[ ] Create README.

[ ] Create docs/ reference links.

[ ] Create crates directory.

[ ] Create apps directory.

[ ] Create test directory.

[ ] Confirm clean build.

[ ] Confirm test command runs.
```

Required commands:

```text
cargo build

cargo test

cargo fmt --check

cargo clippy
```

The exact CI workflow may be added later, but these commands define the baseline.

---

# 20. Sprint-0 Day 2 — Core Protocol Types

Implement:

```text
NodeId
NodeRole
CorrelationId
SecurityEvent
SecurityAssertion
```

Add:

```text
serialization tests;
identifier uniqueness tests where relevant;
basic validation tests.
```

Do not add transport yet.

---

# 21. Sprint-0 Day 3 — Identity and Signing

Implement:

```text
development key generation;
key loading abstraction;
sign assertion;
verify assertion.
```

Required tests:

```text
valid signature passes;
payload modification fails;
wrong public key fails.
```

---

# 22. Sprint-0 Day 4 — Canonicalization and CLI

Implement:

```text
canonical representation;
local assertion demonstration command.
```

Required output:

```text
EVENT_CREATED
ASSERTION_CREATED
ASSERTION_SIGNED
SIGNATURE_VALID
```

---

# 23. Sprint-0 Day 5 — Negative Testing and Freeze

Add:

```text
tampered assertion;
wrong identity;
expired assertion if expiry already implemented.
```

Then freeze:

```text
first protocol object shape.
```

Any major redesign must have a documented reason.

---

# 24. Sprint-0 Definition of Done

Sprint 0 passes only if:

```text
[ ] Fresh clone builds.

[ ] Tests run successfully.

[ ] Core protocol objects serialize.

[ ] Development identity can be generated.

[ ] Assertion is signed.

[ ] Valid signature verifies.

[ ] Tampered assertion fails.

[ ] Wrong key fails.

[ ] Demo command runs from documented steps.

[ ] No private development key is committed.
```

---

# 25. Sprint 1 — M0/M1 Real Local Security Slice

Goal:

```text
real controlled event
        ↓
real detection
        ↓
SecurityEvent
        ↓
bounded local response
        ↓
independent verification.
```

This sprint proves the project touches a real system.

---

# 26. Sprint 1 Deliverables

```text
event source;
detector;
event normalization;
controlled test harness;
bounded enforcement adapter;
independent verification;
audit records.
```

---

# 27. Sprint 1 Exit Test

The team must be able to show:

```text
TEST BEFORE:
controlled operation succeeds.

EVENT:
configured security-relevant condition occurs.

DETECTION:
detector records condition.

ACTION:
bounded local action executes.

TEST AFTER:
same controlled operation is denied.

VERIFY:
independent check confirms change.
```

---

# 28. Sprint 2 — M2 Trusted Evidence

Goal:

```text
SecurityEvent
        ↓
SecurityAssertion
        ↓
canonical bytes
        ↓
signature
        ↓
verification.
```

Required negative tests:

```text
payload tampering;
issuer mismatch;
invalid signature;
expiry;
replay behavior according to baseline.
```

---

# 29. Sprint 3 — M3 Peer Validation

Goal:

```text
Source
        ↓
transport
        ↓
Validator
        ↓
independent validation
        ↓
PeerDecision.
```

The validator must not simply echo:

```text
source says dangerous = approve.
```

It must apply its own validation/policy path.

---

# 30. Sprint 3 First Distributed Demo

Required:

```text
Node A starts.

Node B starts.

Node A sends assertion.

Node B verifies signature.

Node B applies policy.

Node B emits:
APPROVE / REJECT / DEFER.
```

At this point the project becomes visibly distributed.

---

# 31. Sprint 4 — M4 Quorum

Goal:

```text
AuthorizationRequest
        ↓
Validator B vote
+
Validator C vote
        ↓
eligibility
        ↓
deduplication
        ↓
quorum evaluation.
```

First baseline:

```text
2-of-2.
```

Required tests:

```text
two approvals → quorum;

one approval → no quorum;

duplicate same-validator approval → no false quorum;

unknown validator → no count.
```

---

# 32. Sprint 5 — Target Authorization

Goal:

```text
quorum
        ↓
ActionAuthorization
        ↓
Target validation
        ↓
allowlisted bounded action
        ↓
verification.
```

Required negative tests:

```text
wrong target;
expired authorization;
replayed authorization;
unsupported action;
tampered authorization.
```

---

# 33. Sprint 6 — Full Vertical Slice

Goal:

```text
real event
        ↓
source assertion
        ↓
two validators
        ↓
quorum
        ↓
authorization
        ↓
target
        ↓
real effect
        ↓
verification.
```

This is the most important integration sprint.

No major enhancement work should start before Sprint 6 passes.

---

# 34. Sprint 7 — Security Hardening and Reproducibility

Focus:

```text
negative tests;
audit correlation;
duplicate prevention;
replay tests;
failure handling;
health checks;
reset.
```

---

# 35. Sprint 8 — Demonstration and Evaluation Packaging

Focus:

```text
demo scripts;
minimal UI/log view;
measurement;
presentation architecture;
rehearsal;
documentation.
```

---

# 36. Development Workflow

Every implementation task should follow:

```text
Issue
        ↓
Branch
        ↓
Small implementation
        ↓
Unit tests
        ↓
Integration test where boundary changes
        ↓
Review
        ↓
Merge
```

Avoid long-lived branches containing entire subsystems.

---

# 37. Suggested Branch Naming

```text
feat/assertion-signing

feat/validator-policy

feat/quorum-engine

feat/target-replay-guard

fix/vote-deduplication

test/authorization-negative-cases

docs/demo-runbook
```

---

# 38. Commit Philosophy

Prefer:

```text
small coherent commits.
```

Examples:

```text
feat(protocol): add security assertion type

feat(crypto): sign canonical assertions

test(crypto): reject tampered assertion

feat(quorum): count unique eligible validators
```

Avoid:

```text
final changes
new code
fix everything
working version
```

---

# 39. Minimum CI Pipeline

When the repository is ready, CI should at least execute:

```text
format check;
build;
unit tests;
integration tests.
```

Conceptual pipeline:

```text
cargo fmt --check
        ↓
cargo build --workspace
        ↓
cargo test --workspace
        ↓
security/integration tests
```

More advanced supply-chain checks may be an enhancement.

---

# 40. Testing Pyramid

```text
                ┌───────────────┐
                │  End-to-End   │
                │  Demo Tests   │
                └───────▲───────┘
                        │
              ┌─────────┴─────────┐
              │ Integration Tests │
              └─────────▲─────────┘
                        │
            ┌───────────┴───────────┐
            │      Unit Tests       │
            └───────────────────────┘
```

The project needs all three.

---

# 41. Unit Test Ownership

Examples:

## `kms-crypto`

```text
sign/verify;
tamper rejection;
wrong key rejection.
```

## `kms-quorum`

```text
threshold;
unique identity;
duplicate;
unknown validator;
expired vote.
```

## `kms-enforcement`

```text
allowlist;
unsupported action;
parameter validation.
```

---

# 42. Integration Test Ownership

Examples:

```text
source → validator;

two validators → coordinator;

coordinator → target;

target → verification.
```

---

# 43. End-to-End Test Ownership

Examples:

```text
DEMO-A success.

DEMO-B insufficient quorum.

DEMO-C invalid authorization.
```

These must use the real application boundaries as much as practical.

---

# 44. Security Regression Tests

Every discovered security bug should ideally become:

```text
a permanent regression test.
```

For example:

```text
bug:
duplicate vote counted twice.

fix:
deduplication.

permanent test:
same validator sends two votes;
count remains one.
```

---

# 45. Development Environment Recommendation

Primary environment:

```text
macOS host
+
isolated Linux environments.
```

Possible progression:

```text
Stage 1:
same-host Rust processes.

Stage 2:
separate VM processes.

Stage 3:
final demonstration topology.
```

Do not require all developers to begin with the final physical topology.

---

# 46. Local Development Command Set

The project should eventually provide:

```text
make setup
make build
make test
make demo-success
make demo-no-quorum
make demo-invalid-auth
make reset
make health
```

If `make` is not desired, equivalent scripts are acceptable.

The important feature is:

```text
one obvious command per common workflow.
```

---

# 47. First Demo Script Plan

Create eventually:

```text
scripts/demo/
├── 01_success.sh
├── 02_insufficient_quorum.sh
├── 03_invalid_authorization.sh
└── reset.sh
```

Each script should:

```text
verify prerequisites;
run scenario;
wait for expected states;
perform verification;
exit non-zero on unexpected result.
```

---

# 48. Health Check Contract

Conceptual:

```text
kms-healthcheck
```

Checks:

```text
configuration loaded;
identity available;
required process reachable;
trust registry available;
audit sink writable;
target enforcement adapter ready.
```

A green UI indicator without an actual check is not sufficient.

---

# 49. State Storage Baseline

For Level 3, begin with the simplest storage compatible with correctness.

Potential categories:

```text
identity registry;
replay registry;
authorization execution registry;
audit log.
```

The first implementation may use:

```text
in-memory state for tests
+
local durable storage where restart persistence is required for the demo.
```

The exact storage engine should not become a project objective unless requirements demand it.

---

# 50. Replay Protection Implementation Sequence

Do not attempt an elaborate distributed replay database first.

First establish:

```text
authorization_id
        ↓
target-side consumed registry
        ↓
atomic check-and-mark
        ↓
second execution rejected.
```

Then test:

```text
same authorization delivered twice.
```

Expected:

```text
first → permitted if valid;

second → rejected as replay.
```

---

# 51. Bounded Enforcement Implementation Sequence

First define:

```text
ActionType::BlockControlledTestFlow
```

or equivalent narrow action.

Then implement:

```text
validate action type
        ↓
validate parameters
        ↓
execute only supported local operation
        ↓
return structured result.
```

Do not begin with:

```text
execute(command: String).
```

---

# 52. Target Action Interface

Conceptually:

```text
trait EnforcementAdapter {
    fn supports(&self, action: &ActionType) -> bool;

    fn enforce(
        &mut self,
        authorization: &ValidatedAuthorization
    ) -> Result<EnforcementResult, EnforcementError>;

    fn verify(
        &self,
        result: &EnforcementResult
    ) -> Result<VerificationResult, VerificationError>;
}
```

This is a conceptual contract; exact Rust signatures may differ.

The key boundary is:

```text
validated authorization
        →
bounded adapter
```

not:

```text
network message
        →
shell.
```

---

# 53. Team Allocation for Sprint 0–2

## Developer A

Primary:

```text
kms-core;
kms-protocol;
source event path.
```

## Developer B

Primary:

```text
kms-identity;
kms-crypto;
canonicalization.
```

## Developer C

Primary:

```text
test harness;
kms-audit;
bounded local enforcement exploration.
```

All members review shared protocol changes.

---

# 54. Team Allocation for Sprint 3–5

## Developer A

```text
source application;
transport;
source-to-peer integration.
```

## Developer B

```text
validator;
policy;
vote generation;
quorum.
```

## Developer C

```text
target;
authorization validation;
enforcement;
verification.
```

Integration tests rotate among team members.

---

# 55. Team Allocation for Sprint 6–8

All members share:

```text
integration;
negative testing;
demo stability;
measurement;
documentation.
```

At this stage no one should say:

```text
"my module works, so I am finished."
```

The product is the integrated security loop.

---

# 56. Definition of Meaningful Progress

Meaningful progress is not:

```text
lines written;
folders created;
UI pages completed.
```

Meaningful progress is a new verified capability.

Examples:

```text
MILESTONE:
tampered assertion is rejected.

MILESTONE:
second node independently validates assertion.

MILESTONE:
duplicate vote cannot create quorum.

MILESTONE:
target rejects replay.

MILESTONE:
real operation changes after valid authorization.
```

---

# 57. Weekly Review Format

Every weekly review should answer:

```text
1. What capability became demonstrably true?

2. Which boundary is still unproven?

3. What negative test was added?

4. What integration risk appeared?

5. What must be removed from scope to protect Level 3?
```

This prevents feature accumulation.

---

# 58. Sprint Risk Register

## Risk R1 — Canonicalization ambiguity

Mitigation:

```text
solve before distributed signing.
```

## Risk R2 — Enforcement too platform-specific

Mitigation:

```text
choose one Linux target baseline.
```

## Risk R3 — Networking delays

Mitigation:

```text
develop same-host protocol first.
```

## Risk R4 — UI consumes development time

Mitigation:

```text
terminal demonstration remains first-class.
```

## Risk R5 — Team integration failure

Mitigation:

```text
shared protocol contracts;
continuous integration;
vertical slices.
```

## Risk R6 — Scope expansion

Mitigation:

```text
DOC-24 mandatory checklist controls scope.
```

---

# 59. First Week End State

At the end of the first implementation week, the team should have something demonstrable:

```text
$ kms-demo local-assertion

[INFO] EVENT_CREATED
[INFO] ASSERTION_CREATED
[INFO] ASSERTION_CANONICALIZED
[INFO] ASSERTION_SIGNED
[INFO] SIGNATURE_VALID
```

Then:

```text
$ kms-demo tamper-assertion

[INFO] ASSERTION_CREATED
[INFO] ASSERTION_TAMPERED
[INFO] SIGNATURE_INVALID
```

This is a small result, but it proves the core evidence boundary is real.

---

# 60. First Month End State

At the end of approximately one month, the target is:

```text
Source Node
      │
      │ signed assertion
      ▼
Validator B
      │
      │ signed vote
      ▼
Coordinator
```

and ideally:

```text
Validator C
      │
      └──── second vote ────┐
                            ▼
                        Quorum
```

If the first month is spent mostly on UI, the implementation plan has failed.

---

# 61. First Complete End-to-End Milestone

The first full milestone should print or display:

```text
CORRELATION_ID: ...

SOURCE_EVENT: DETECTED

ASSERTION:
    SIGNATURE_VALID

VALIDATOR_B:
    APPROVE

VALIDATOR_C:
    APPROVE

QUORUM:
    REACHED

AUTHORIZATION:
    VALID

TARGET:
    AUTHORIZATION_ACCEPTED

ENFORCEMENT:
    EXECUTED

VERIFICATION:
    PASS
```

Then the same scenario should be run with:

```text
one missing approval.
```

Expected:

```text
QUORUM:
    NOT_REACHED

AUTHORIZATION:
    NOT_CREATED

TARGET:
    NO_ACTION.
```

---

# 62. Implementation Freeze Rules

The team may redesign a protocol object only if:

```text
a security ambiguity exists;
an integration requirement cannot be satisfied;
a test demonstrates incorrect behavior.
```

It should not be redesigned merely because:

```text
"a better architecture came to mind."
```

Record significant changes in an ADR.

---

# 63. Versioning Baseline

Introduce a protocol version early:

```text
protocol_version: 1
```

This avoids later ambiguity when serialized messages evolve.

The first version does not need a complex negotiation mechanism.

---

# 64. Error Model

Every security rejection should map to explicit categories.

Examples:

```text
INVALID_SIGNATURE

UNKNOWN_IDENTITY

EXPIRED_MESSAGE

REPLAY_DETECTED

INELIGIBLE_VALIDATOR

DUPLICATE_VOTE

REQUEST_MISMATCH

QUORUM_NOT_REACHED

INVALID_AUTHORIZATION

WRONG_TARGET

UNSUPPORTED_ACTION

ENFORCEMENT_FAILED

VERIFICATION_FAILED
```

These categories help:

```text
testing;
audit;
panel demonstration;
debugging.
```

---

# 65. Logging Policy

Every important state transition should be observable.

Example:

```text
event=peer_vote_received
validator=node-b
request_id=...
decision=approve
```

But logs should avoid exposing unnecessary sensitive raw data.

For Level 3, log clarity is more important than excessive verbosity.

---

# 66. Documentation Generated During Implementation

The following implementation documents should evolve with code:

```text
README.md

docs/BUILD.md

docs/DEMO.md

docs/PROTOCOL.md

docs/THREAT_MODEL.md

docs/TESTING.md

docs/ADRs/
```

Do not wait until evaluation week to write them.

---

# 67. Required README Content

The root README should eventually answer:

```text
What is K-MeshShield?

What problem does it address?

What does Level 3 implement?

What does it explicitly not implement?

How is the repository structured?

How do I build it?

How do I run the demos?
```

---

# 68. Build Documentation Requirement

`docs/BUILD.md` should define:

```text
host requirements;
Rust toolchain;
virtualization/network requirements;
configuration setup;
identity generation;
build commands;
test commands;
known limitations.
```

---

# 69. Demo Documentation Requirement

`docs/DEMO.md` should define:

```text
topology;
preflight;
success scenario;
insufficient quorum scenario;
invalid authorization scenario;
reset;
fallback terminal demonstration.
```

---

# 70. Sprint-0 Task Board

## Ready

```text
KM-001 Initialize repository.

KM-002 Create Cargo workspace.

KM-003 Create kms-core.

KM-004 Define identifier wrappers.

KM-005 Define NodeRole.

KM-006 Create SecurityEvent.

KM-007 Create SecurityAssertion.

KM-008 Define development identity interface.

KM-009 Implement development key generation.

KM-010 Implement assertion canonicalization.

KM-011 Implement signing.

KM-012 Implement verification.

KM-013 Add tampering test.

KM-014 Add wrong-key test.

KM-015 Build kms-demo local assertion command.

KM-016 Write Sprint-0 run instructions.
```

---

# 71. Recommended Sprint-0 Dependency Graph

```text
KM-001
   ↓
KM-002
   ↓
KM-003
   ↓
KM-004 ──┬── KM-005
         │
         ├── KM-006
         │      ↓
         │    KM-007
         │      ↓
         └── KM-010
                  ↓
KM-008 → KM-009 → KM-011 → KM-012
                             ↓
                    KM-013 / KM-014
                             ↓
                           KM-015
                             ↓
                           KM-016
```

---

# 72. Sprint-0 Acceptance Demonstration

The coordinator/team should be able to run:

```text
cargo test --workspace
```

Then:

```text
kms-demo local-assertion
```

Then:

```text
kms-demo tamper-assertion
```

And explain:

```text
the assertion is not trusted merely because it exists;

its protected representation is verified against the issuer identity;

changing protected content invalidates verification.
```

This is the first concrete K-MeshShield security property.

---

# 73. What Happens After DOC-25

After this document, architecture planning should stop temporarily.

The next artifact should be implementation-facing:

```text
DOC-26 — Sprint-0 Detailed Task Specification and Protocol Type Contract
```

DOC-26 should define the exact first code work:

```text
each crate to create;
Cargo dependencies;
exact Rust type boundaries;
field-level first protocol contract;
serialization/canonicalization test cases;
identity generation flow;
acceptance tests;
file creation order.
```

The transition is now:

```text
DOC-24
Scope Freeze
        ↓
DOC-25
Implementation Roadmap
        ↓
DOC-26
Exact Sprint-0 Contract
        ↓
Repository Creation
        ↓
First Code
```

---

# 74. Final Sprint-0 Principle

The first code must prove something security-relevant.

Therefore the first week should not end with:

```text
a dashboard;
a database;
a login page;
a network diagram;
a collection of empty modules.
```

It should end with:

```text
a real structured assertion
+
a real signature
+
real verification
+
real tamper rejection.
```

That creates the first trustworthy foundation on which every later K-MeshShield layer depends.

---

# 75. DOC-25 Completion State

DOC-25 establishes the implementation path from the Level-3 scope to the first executable security primitive.

The immediate next work is:

```text
freeze the Sprint-0 type contract
        ↓
create the repository
        ↓
implement the first assertion path
        ↓
run the first real tests.
```

No major new architecture should be introduced before this first executable baseline exists.
