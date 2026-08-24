# K-MeshShield — DOC-21
## Security Assertion, Identity & M2 Implementation Specification

**Document ID:** KM-DOC-21  
**Project:** K-MeshShield  
**Document Type:** Identity, Security Evidence and M2 Implementation Specification  
**Status:** Proposed Technical Baseline  
**Format:** Markdown  
**Audience:** Development Team, Faculty Mentor, Technical Coordinator  
**Depends On:** DOC-01 through DOC-20  
**Primary Milestone:** M2 — Signed Security Evidence  
**Primary Purpose:** Define the first portable K-MeshShield security assertion, node identity baseline, cryptographic signing and verification path, canonical representation rules, freshness and replay protections, tamper testing, audit requirements, implementation modules, demonstration flow, risks, and realistic build timeline.

---

# 1. Purpose

M0 proves:

```text
REAL ACTIVITY
        ↓
REAL OBSERVATION
        ↓
SecurityEvent
```

M1 proves:

```text
SecurityEvent
        ↓
DetectionResult
        ↓
Bounded Local Response
        ↓
Independent Verification
```

M2 introduces a new problem.

Until now, the output of K-MeshShield is primarily local runtime state.

A later peer cannot safely rely on statements such as:

```text
"Node A detected something."

"Node A terminated the process."

"Node A says the action succeeded."
```

Those are claims.

For a distributed system, K-MeshShield requires a portable object that can carry a claim together with evidence about:

```text
who produced it;
what was asserted;
when it was produced;
whether its contents changed;
whether the claimed producer authorized it.
```

M2 therefore introduces:

```text
SecurityAssertion
```

---

# 2. M2 Exact Objective

The required M2 vertical slice is:

```text
Real M0/M1 security event
        ↓
DetectionResult and/or verified response evidence
        ↓
SecurityAssertion construction
        ↓
Canonical representation
        ↓
Cryptographic digest/signing input
        ↓
Digital signature
        ↓
Serialized signed assertion
        ↓
Independent verification
        ↓
Tamper rejection
```

M2 is complete only if an independently executed verification path can distinguish:

```text
valid assertion
```

from:

```text
modified assertion.
```

---

# 3. M2 Central Question

> Can K-MeshShield produce a security-relevant assertion from a real local event/response chain and allow another verifier to independently determine whether the assertion was produced by the claimed identity and whether the signed contents have been altered?

---

# 4. What M2 Does Not Yet Prove

M2 does not yet prove:

```text
peer membership;
mesh-wide consensus;
quorum;
distributed authorization;
remote enforcement;
reputation;
production PKI;
enterprise certificate lifecycle.
```

M2 establishes the evidence primitive that those later mechanisms will consume.

---

# 5. The Assertion Concept

A K-MeshShield assertion should be understood as:

```text
A structured, attributable, time-bounded security statement whose protected contents can be independently verified.
```

Conceptually:

```text
SecurityAssertion
=
Claim
+
Context
+
Producer Identity
+
Freshness Data
+
Integrity Protection
```

---

# 6. Why Not Simply Sign JSON?

The project should not define M2 as:

```text
serialize object to arbitrary JSON
        ↓
sign bytes
```

without explicitly defining what those bytes mean.

The same logical data may have multiple textual representations.

For example, field ordering or formatting differences can produce different byte sequences while representing conceptually similar objects.

Therefore M2 must distinguish:

```text
logical assertion
```

from:

```text
protected canonical representation.
```

---

# 7. M2 Assertion Architecture

Recommended conceptual flow:

```text
M0/M1 Domain Objects
        ↓
Assertion Builder
        ↓
Unsigned Assertion
        ↓
Canonicalization
        ↓
Protected Bytes
        ↓
Signer
        ↓
Signature
        ↓
SignedAssertion
        ↓
Serializer / Transport
```

Verification performs:

```text
Serialized SignedAssertion
        ↓
Parse
        ↓
Schema Validation
        ↓
Canonicalization
        ↓
Resolve Verification Key
        ↓
Verify Signature
        ↓
Freshness / Replay Checks
        ↓
VerificationResult
```

---

# 8. SecurityAssertion vs Raw Event

A `SecurityAssertion` must not simply duplicate every raw sensor field.

The sensor layer may contain:

```text
implementation-specific fields;
platform-specific structures;
unnecessary local context.
```

The assertion should contain only information necessary to communicate the security claim and permit later verification.

This creates:

```text
sensor abstraction
        ↓
domain event
        ↓
security decision/evidence
        ↓
portable assertion.
```

---

# 9. Recommended M2 Assertion Types

The first implementation should support a small explicit set.

Recommended initial types:

```text
DETECTION_ASSERTION
```

and optionally:

```text
RESPONSE_ASSERTION
```

The minimum M2 requirement can be satisfied with one assertion type.

A practical progression is:

```text
M2-A
DETECTION_ASSERTION

M2-B
RESPONSE_ASSERTION
```

if time permits.

---

# 10. Recommended Primary M2 Assertion

The primary required M2 assertion should be:

```text
DETECTION_ASSERTION
```

Conceptually:

> Node A asserts that its local K-MeshShield runtime observed a specific normalized event and that a specified detection rule produced a detection result.

This is directly connected to M0 and M1.

---

# 11. Optional Response Assertion

A later M2 extension may state:

> Node A asserts that a specified local response was attempted and independently verified with a particular result.

This is valuable but introduces additional state semantics.

Therefore:

```text
DETECTION_ASSERTION
```

is the recommended minimum required M2 scope.

---

# 12. M2 Assertion Fields

A conceptual minimum schema:

```text
SecurityAssertion
├── assertion_id
├── schema_version
├── assertion_type
├── issuer
│   └── node_id
├── issued_at
├── expires_at / validity context
├── subject
├── claim
├── evidence_references
├── nonce / freshness component
└── signature metadata
```

The exact representation should remain compact enough for implementation and evaluation.

---

# 13. Assertion Identity

Every assertion requires an identifier:

```text
assertion_id
```

This supports:

```text
correlation;
audit;
deduplication;
replay tracking;
demonstration tracing.
```

The identifier should not itself be treated as cryptographic proof.

Its purpose is identity and correlation.

---

# 14. Schema Version

Every assertion should include:

```text
schema_version
```

This is required because the project is expected to evolve.

A verifier should know:

```text
which assertion interpretation rules apply.
```

For M2:

```text
schema_version = 1
```

is sufficient as an initial logical version.

---

# 15. Assertion Type

The type should be explicit.

Examples:

```text
DETECTION_ASSERTION
RESPONSE_ASSERTION
```

A verifier should not infer the meaning of an assertion solely from optional field presence.

---

# 16. Issuer Identity

The assertion must identify the producer.

Conceptually:

```text
issuer:
    node_id
    key_id
```

The identity layer should distinguish:

```text
human-readable node identifier
```

from:

```text
cryptographic key identifier.
```

These may be related but should not automatically be treated as the same value.

---

# 17. Subject

The assertion should identify what the claim concerns.

For M2, the subject may reference:

```text
the detected process/event;
a protected resource;
another defined security subject.
```

The M2 minimum should remain aligned with the M1 controlled execution scenario.

---

# 18. Claim

The claim is the semantic content.

For a detection assertion:

```text
claim:
    classification
    rule_id
    severity
    reason
```

The claim should be based on stable domain objects rather than directly on UI text.

---

# 19. Evidence References

The assertion may reference relevant local objects such as:

```text
event_id;
detection_id;
action_id (if applicable).
```

These references allow correlation without forcing every complete raw event into the signed assertion.

---

# 20. Freshness Data

A signed object can remain cryptographically valid long after it was produced.

Therefore signature validity alone does not establish:

```text
current relevance.
```

M2 should include explicit freshness information.

Minimum:

```text
issued_at
```

Recommended:

```text
issued_at
expires_at
nonce
```

The exact replay model is defined later in this document.

---

# 21. Identity Model for M2

The initial identity model should be intentionally small.

```text
Node Identity
        ↓
Node ID
        +
Signing Key Pair
        +
Key ID
```

M2 does not require a full certificate authority.

The project needs enough identity infrastructure to prove:

```text
this assertion was signed by the private key corresponding to the configured public verification key for Node A.
```

---

# 22. M2 Key Model

Each development node should have:

```text
private signing key
public verification key
key identifier
```

The private key:

```text
must remain local;
must not be committed to version control;
must not be included in demonstration artifacts.
```

The public key may be:

```text
configured;
distributed to test peers later;
included through an explicit trusted-key registry.
```

---

# 23. Recommended Cryptographic Direction

The project should use a modern, well-supported digital signature primitive through an established library.

The exact primitive and Rust crate should be frozen through an Architecture Decision Record after validating:

```text
Rust support;
key generation;
signing;
verification;
cross-platform build;
documentation;
maintenance.
```

The project must not implement its own signature algorithm.

---

# 24. Cryptographic Non-Goal

K-MeshShield is not researching novel cryptography.

The project uses established cryptography to study:

```text
security assertions;
distributed evidence;
verification;
trust decisions;
bounded response.
```

Therefore:

```text
DO NOT invent custom cryptographic primitives.
```

---

# 25. Key Generation

Development keys should be generated by an explicit tool or project command.

Conceptually:

```text
kmsctl identity generate
```

or:

```text
cargo run --bin kms-keygen
```

The final command is an implementation decision.

The generated artifacts should include conceptually:

```text
node-private-key
node-public-key
key-id
```

---

# 26. Key Storage Requirements

For development:

```text
private key:
    local file;
    restricted permissions;
    ignored by git.

public key:
    configuration or explicit test registry;
    safe to share for verification experiments.
```

For Level 3 and beyond, stronger key storage may be considered as an enhancement.

M2 does not claim production-grade hardware-backed key protection.

---

# 27. Key Identifier

The assertion should include:

```text
key_id
```

The verifier uses it to determine:

```text
which public key should verify this signature.
```

The project should not scan arbitrary public keys blindly.

Conceptually:

```text
key_id
        ↓
trusted key registry
        ↓
public key
        ↓
signature verification.
```

---

# 28. Trust Boundary for M2

M2 verification has two separate questions:

```text
Question 1:
Is the signature mathematically valid for the configured public key?

Question 2:
Is this public key trusted for the claimed node identity?
```

M2 minimum may use a configured trusted key registry.

Later milestones may add:

```text
peer identity exchange;
membership;
key rotation;
revocation.
```

---

# 29. Canonicalization Requirement

The signature must protect a deterministic byte representation.

Therefore the project should define:

```text
UnsignedAssertion
        ↓
Canonicalizer
        ↓
canonical_bytes
        ↓
Signer
```

and verification must reproduce the same:

```text
canonical_bytes.
```

---

# 30. Canonicalization Options

Possible implementation approaches include:

```text
A. Explicit binary serialization with fixed field ordering.

B. Deterministic structured serialization.

C. Canonical JSON with explicitly defined canonical rules.
```

The final choice should prioritize:

```text
correctness;
determinism;
debuggability;
team feasibility.
```

---

# 31. Recommended M2 Canonicalization Strategy

For the initial implementation, the strongest project-level principle is:

> Use one explicit canonical representation generated by project code and ensure signing and verification both invoke the same canonicalization implementation.

The exact format should be selected through ADR-003.

The architecture must not rely on:

```text
incidental serializer behavior
```

without an explicit contract.

---

# 32. Protected Field Boundary

M2 must explicitly define which fields are signed.

Recommended principle:

```text
all semantically relevant assertion fields
```

must be inside the protected canonical representation.

Fields added after signing for:

```text
display;
local transport;
debugging
```

must not be confused with protected claim content.

A simple implementation is:

```text
UnsignedAssertion
        ↓
sign entire canonical form
        ↓
SignedAssertion {
    assertion: UnsignedAssertion,
    signature_metadata,
    signature
}
```

---

# 33. Digesting

Some signature APIs internally handle hashing.

The project should therefore distinguish:

```text
message digest as a conceptual integrity component
```

from:

```text
manually hashing because it appears cryptographically sophisticated.
```

The exact cryptographic API must be followed correctly.

Do not add redundant hashing without understanding the selected signature library's expected input.

---

# 34. Signature Metadata

The signed package should identify:

```text
signature algorithm;
key_id;
signature encoding/version.
```

This supports explicit verification behavior and future evolution.

---

# 35. SignedAssertion Model

Conceptually:

```text
SignedAssertion
├── assertion
│   └── SecurityAssertion
│
├── signature_metadata
│   ├── algorithm
│   ├── key_id
│   └── version
│
└── signature
```

The verifier must validate metadata before attempting unsupported behavior.

---

# 36. Signing Pipeline

Required conceptual sequence:

```text
1. Construct valid SecurityAssertion.

2. Validate required semantic fields.

3. Produce canonical protected bytes.

4. Select signing key by local key configuration.

5. Sign according to approved algorithm.

6. Construct SignedAssertion.

7. Serialize for storage/output.

8. Audit assertion creation.
```

---

# 37. Verification Pipeline

Required conceptual sequence:

```text
1. Receive/parse SignedAssertion.

2. Validate schema version.

3. Validate assertion structure.

4. Validate supported signature metadata.

5. Resolve key_id.

6. Confirm key/node trust relationship.

7. Recreate canonical protected bytes.

8. Verify signature.

9. Evaluate freshness.

10. Evaluate replay state where applicable.

11. Produce VerificationResult.

12. Audit verification result.
```

---

# 38. VerificationResult Model

Conceptually:

```text
VerificationResult
├── assertion_id
├── signature_status
├── identity_status
├── freshness_status
├── replay_status
├── overall_status
└── reason
```

Suggested overall statuses:

```text
VALID
INVALID_SIGNATURE
UNKNOWN_KEY
IDENTITY_MISMATCH
EXPIRED
NOT_YET_VALID
REPLAYED
UNSUPPORTED
MALFORMED
ERROR
```

M2 may not require every status to be fully implemented initially, but unsupported or malformed input must remain distinguishable from valid evidence.

---

# 39. Freshness Model

M2 minimum freshness checks:

```text
issued_at must be parseable;
assertion must not exceed configured validity window;
assertion must not be from unreasonably far in the future.
```

This requires a configurable clock-skew tolerance.

Conceptually:

```text
now
+
allowed_clock_skew
```

must be considered before rejecting a future timestamp.

---

# 40. Expiry

Recommended M2 field:

```text
expires_at
```

Verification should reject an assertion when:

```text
now > expires_at
```

subject to explicit clock policy.

For a project demonstration, a relatively short test validity window can make expiry behavior easy to demonstrate.

---

# 41. Replay Problem

A perfectly valid signed assertion can be copied and resent.

Therefore:

```text
signature validity
≠
fresh delivery.
```

M2 must establish the architectural hooks for replay handling.

---

# 42. M2 Replay Strategy

Recommended initial replay key:

```text
issuer node_id
+
assertion_id
```

A verifier maintains a bounded development replay registry.

If the same valid assertion is received again within the relevant tracking window:

```text
REPLAYED
```

or:

```text
DUPLICATE
```

should be returned according to the operation semantics.

The exact distinction can be refined later.

---

# 43. Replay Registry Requirements

The initial registry should be:

```text
bounded;
time-aware;
simple;
replaceable.
```

M2 does not require distributed replay synchronization.

A local in-memory implementation may be sufficient for the first demonstration if the limitation is documented.

---

# 44. Nonce Role

A nonce can support uniqueness/freshness depending on the protocol context.

For a one-way broadcast assertion:

```text
assertion_id
+
issued_at
```

may be the primary demonstration mechanism.

For challenge-response or request-bound evidence later:

```text
request nonce
```

may become essential.

M2 should preserve a nonce/freshness extension point without overbuilding a protocol that M3/M4 has not yet specified.

---

# 45. Tamper Tests

M2 must contain deliberate tampering tests.

Required examples:

```text
TT-M2-01
Modify severity.

TT-M2-02
Modify subject.

TT-M2-03
Modify issued_at.

TT-M2-04
Modify rule_id.

TT-M2-05
Modify assertion_id.

TT-M2-06
Replace signature bytes.

TT-M2-07
Change key_id to unknown key.

TT-M2-08
Submit expired assertion.
```

Each modified protected field should fail verification for the correct reason.

---

# 46. Wrong-Key Test

Required:

```text
sign with Key A
verify against Key B
```

Expected:

```text
INVALID_SIGNATURE
```

or equivalent explicit signature failure.

---

# 47. Identity Mismatch Test

If configuration states:

```text
Node A
→ Key A
```

but the assertion claims:

```text
issuer = Node A
key_id = Key B
```

and Key B is not trusted for Node A:

```text
IDENTITY_MISMATCH
```

should be produced.

This prevents signature validity alone from being mistaken for authorization.

---

# 48. Unknown-Key Test

Input:

```text
valid-looking assertion
with unrecognized key_id.
```

Expected:

```text
UNKNOWN_KEY
```

The system must not automatically trust a supplied public key simply because the sender includes one.

---

# 49. M2 Test Matrix

| Test | Expected Result |
|---|---|
| Valid assertion | VALID |
| Modified protected field | INVALID_SIGNATURE |
| Corrupted signature | INVALID_SIGNATURE |
| Wrong public key | INVALID_SIGNATURE |
| Unknown key ID | UNKNOWN_KEY |
| Node/key mismatch | IDENTITY_MISMATCH |
| Expired assertion | EXPIRED |
| Excessively future assertion | NOT_YET_VALID / freshness failure |
| Repeated assertion | REPLAYED / DUPLICATE |
| Unsupported schema | UNSUPPORTED |
| Malformed assertion | MALFORMED |

---

# 50. M2 Module Plan

Recommended additions:

```text
crates/
├── kms-core/
├── kms-event/
├── kms-detection/
├── kms-enforcement/
├── kms-audit/
│
├── kms-identity/
│   ├── node_id
│   ├── key_id
│   ├── key management
│   └── trusted key registry
│
├── kms-assertion/
│   ├── assertion model
│   ├── canonicalization
│   ├── signing
│   ├── verification
│   ├── freshness
│   └── replay
│
└── kms-node/
```

---

# 51. `kms-identity` Responsibilities

Own:

```text
node identity;
key identifiers;
development key loading;
trusted public-key lookup.
```

Do not own:

```text
detection;
enforcement;
network transport.
```

---

# 52. `kms-assertion` Responsibilities

Own:

```text
assertion construction;
schema validation;
canonical representation;
signing orchestration;
verification orchestration;
freshness checks;
replay hooks.
```

Do not own:

```text
sensor implementation;
private-key generation algorithms;
mesh routing.
```

---

# 53. M2 Interface Contracts

Conceptually:

```text
AssertionBuilder
    build(domain evidence)
        ↓
    SecurityAssertion
```

```text
AssertionSigner
    sign(SecurityAssertion)
        ↓
    SignedAssertion
```

```text
AssertionVerifier
    verify(SignedAssertion, VerificationContext)
        ↓
    VerificationResult
```

These interfaces should remain independent from a future transport implementation.

---

# 54. M2 Assertion Builder Inputs

The builder should consume stable domain evidence.

For the required detection assertion:

```text
SecurityEvent
+
DetectionResult
+
IssuerContext
+
FreshnessContext
```

It should produce:

```text
SecurityAssertion.
```

The builder should not directly read arbitrary sensor state.

---

# 55. M2 Correlation Model

Recommended chain:

```text
event_id
    ↓
detection_id
    ↓
assertion_id
```

If a response assertion is implemented:

```text
event_id
    ↓
detection_id
    ↓
action_id
    ↓
assertion_id
```

This chain is essential for later audit and distributed validation.

---

# 56. M2 Audit Events

At minimum:

```text
ASSERTION_BUILT
ASSERTION_SIGNED
ASSERTION_SERIALIZED
ASSERTION_RECEIVED
ASSERTION_VERIFICATION_STARTED
ASSERTION_VALID
ASSERTION_REJECTED
REPLAY_DETECTED
```

Audit records should avoid exposing private key material or full sensitive payloads unnecessarily.

---

# 57. M2 Demonstration Architecture

The minimum M2 demonstration can run on one Linux node with an independent verifier process.

Conceptually:

```text
Node Runtime
    ↓
Real M0/M1 Evidence
    ↓
Signed Assertion File / Message
    ↓
Verifier Process
    ↓
VALID
```

Then:

```text
Modify Protected Field
    ↓
Verifier Process
    ↓
INVALID_SIGNATURE
```

This is sufficient to prove independent verification logic.

---

# 58. Stronger M2 Demonstration

If time permits:

```text
Node A
    ↓ signed assertion
Node B / separate verifier environment
    ↓
independent verification.
```

This is preferable because it demonstrates that verification is not merely the same function trusting its own in-memory state.

However, M2 does not require full mesh networking.

---

# 59. M2 Demonstration Script

Recommended:

```text
STEP 1
Show Node A key identity and public verification identity.

STEP 2
Trigger the controlled M1 security scenario.

STEP 3
Show DetectionResult.

STEP 4
Build SecurityAssertion.

STEP 5
Sign assertion.

STEP 6
Show signed assertion identifier.

STEP 7
Verify using independent verifier.

STEP 8
Show VALID.

STEP 9
Modify one protected field.

STEP 10
Verify modified assertion.

STEP 11
Show INVALID_SIGNATURE.

STEP 12
Optionally demonstrate expiry or duplicate handling.
```

---

# 60. What Makes M2 Real

M2 is real when:

```text
the signature is generated using an actual private key;

verification uses the corresponding public key;

verification fails after protected data is modified;

the assertion derives from a real project security chain.
```

M2 is not real if:

```text
signature = hash(JSON) stored beside JSON
```

and the system merely compares the hash without an asymmetric identity proof.

A simple integrity hash is not a replacement for an attributable digital signature.

---

# 61. M2 Unit Tests

## Assertion Construction

```text
UT-M2-01
Valid event and detection build assertion.

UT-M2-02
Missing issuer context is rejected.

UT-M2-03
Unsupported assertion type is rejected.

UT-M2-04
Schema version is included.
```

## Canonicalization

```text
UT-M2-05
Equivalent object construction produces identical protected bytes.

UT-M2-06
Protected field modification changes protected bytes.

UT-M2-07
Canonicalization failure is explicit.
```

## Signing

```text
UT-M2-08
Valid assertion signs successfully.

UT-M2-09
Missing private key fails safely.

UT-M2-10
Signature metadata is populated.
```

## Verification

```text
UT-M2-11
Valid signed assertion verifies.

UT-M2-12
Modified field fails.

UT-M2-13
Wrong key fails.

UT-M2-14
Unknown key is distinguished.

UT-M2-15
Expired assertion is rejected.

UT-M2-16
Replay state is detected.
```

---

# 62. M2 Integration Tests

Required end-to-end path:

```text
IT-M2-01
Trigger real M1 scenario.

IT-M2-02
Obtain DetectionResult.

IT-M2-03
Build assertion.

IT-M2-04
Sign assertion.

IT-M2-05
Serialize assertion.

IT-M2-06
Load assertion in independent verifier.

IT-M2-07
Resolve trusted public key.

IT-M2-08
Verify signature.

IT-M2-09
Verify freshness.

IT-M2-10
Return VALID.
```

---

# 63. M2 Negative Integration Tests

Required:

```text
IT-M2-N-01
Tampered assertion rejected.

IT-M2-N-02
Unknown key rejected.

IT-M2-N-03
Expired assertion rejected.

IT-M2-N-04
Duplicate/replay assertion detected.

IT-M2-N-05
Malformed serialization rejected.

IT-M2-N-06
Identity/key mismatch rejected.
```

---

# 64. M2 Security Boundaries

M2 does not guarantee:

```text
that the issuer's underlying sensor was correct;
that the private key was never compromised;
that the local machine was uncompromised;
that the assertion is true in an absolute sense.
```

M2 proves a narrower property:

> The protected assertion content was signed by the holder of the corresponding private key and has not been altered after signing, subject to correct key trust and verification configuration.

This distinction must be preserved in all future documentation and presentations.

---

# 65. M2 Threat Model

M2 should explicitly consider:

```text
Tampering
    → modify protected claim.

Impersonation
    → sign as another node.

Replay
    → resend old valid assertion.

Unknown Identity
    → present untrusted key.

Key Substitution
    → associate wrong key with trusted node.

Serialization Ambiguity
    → exploit inconsistent byte representation.

Clock Manipulation
    → influence freshness evaluation.
```

Not every threat is fully solved at M2, but each should have an explicit treatment or limitation.

---

# 66. Key Compromise Limitation

If an attacker's access includes:

```text
the issuer's active private signing key,
```

then M2 signatures alone cannot distinguish attacker-generated assertions from legitimate assertions.

This is a fundamental reason why later architecture may consider:

```text
key rotation;
revocation;
hardware-backed storage;
attestation;
peer reputation.
```

These are enhancements, not M2 requirements.

---

# 67. Canonicalization Risk

A critical M2 risk is:

```text
signing one representation
while verifying another.
```

Mitigation:

```text
single canonicalization implementation;
golden test vectors;
explicit schema version;
cross-process verification tests.
```

The project should include test vectors such as:

```text
input assertion
canonical bytes representation
expected verification result.
```

Private key material must never be included in public test fixtures.

---

# 68. Replay Registry Risk

An in-memory replay registry:

```text
does not survive restart.
```

Therefore the M2 demonstration may accurately claim:

```text
runtime-local replay detection.
```

It should not claim durable distributed replay prevention unless persistence and synchronization are actually implemented.

---

# 69. Clock Risk

Distributed systems may have clock differences.

M2 should therefore:

```text
configure clock skew tolerance;
record observed verification time;
distinguish future assertion from malformed assertion.
```

Long-term:

```text
time synchronization and logical ordering
```

may become research topics.

---

# 70. M2 Work Breakdown

## W2.1 — Identity Domain

```text
NodeId
KeyId
IssuerContext
```

## W2.2 — Development Key Tooling

```text
generate/load development keys.
```

## W2.3 — Assertion Model

```text
SecurityAssertion
AssertionType
Claim
Evidence references.
```

## W2.4 — Canonicalization

```text
deterministic protected bytes.
```

## W2.5 — Signing

```text
private-key signature generation.
```

## W2.6 — Trusted Key Registry

```text
key_id → public key → node trust context.
```

## W2.7 — Verification

```text
signature and identity validation.
```

## W2.8 — Freshness

```text
issued_at;
expiry;
clock tolerance.
```

## W2.9 — Replay

```text
bounded local replay registry.
```

## W2.10 — Integration

```text
M1 → assertion → independent verification.
```

## W2.11 — Tamper Demonstration

```text
automated mutation and rejection tests.
```

---

# 71. Estimated M2 Timeline

For a three-member team after stable M0 and M1:

## Optimistic

```text
5–7 calendar days
```

## Realistic

```text
1–2 weeks
```

## Pessimistic

```text
2–3 weeks
```

The main uncertainty is not signature generation itself.

The main uncertainty is:

```text
clean schema;
canonicalization;
identity/key association;
freshness/replay semantics.
```

---

# 72. Recommended M2 Sprint

## Days 1–2

```text
identity model;
key generation/loading;
assertion schema.
```

## Days 3–4

```text
canonicalization;
signing;
basic verification.
```

## Days 5–6

```text
trusted key registry;
identity validation;
tamper tests.
```

## Days 7–8

```text
freshness;
expiry;
replay registry.
```

## Days 9–10

```text
M1 integration;
independent verifier;
demo automation.
```

## Remaining Buffer

```text
test vectors;
cross-node verification;
documentation;
debugging.
```

---

# 73. Team Allocation

## Member A — Identity and Cryptographic Integration

```text
key generation;
key loading;
signing;
trusted key lookup.
```

## Member B — Assertion Architecture

```text
SecurityAssertion;
canonicalization;
schema validation;
test vectors.
```

## Member C — Verification and Runtime Integration

```text
verification;
freshness;
replay;
M1-to-M2 integration;
tamper demonstration.
```

All members should review the cryptographic boundary before freezing the implementation.

---

# 74. M2 Exit Criteria

```text
[ ] Node identity model exists.

[ ] Development key pair generation works.

[ ] Private key is not committed.

[ ] SecurityAssertion schema exists.

[ ] Assertion derives from real M0/M1 output.

[ ] Protected canonical representation is deterministic.

[ ] Assertion signs successfully.

[ ] Independent verifier validates authentic assertion.

[ ] Protected-field tampering fails.

[ ] Wrong key fails.

[ ] Unknown key is rejected.

[ ] Identity/key mismatch is rejected.

[ ] Expired assertion is rejected or explicitly handled.

[ ] Duplicate/replay behavior is demonstrated.

[ ] Audit records major assertion lifecycle transitions.
```

---

# 75. M2 Definition of Done

M2 is complete when:

> K-MeshShield can construct a versioned security assertion from its real local security pipeline, bind that assertion to a configured node identity through an established digital signature mechanism, and allow an independent verifier to validate the trusted key association, protected contents, freshness conditions, and configured replay behavior.

---

# 76. M2 Completion Status Labels

```text
PROTOTYPE
=
objects can be signed.

INTEGRATED
=
real M1 evidence produces signed assertions.

VERIFIED
=
independent process verifies valid assertions.

SECURITY-TESTED
=
tamper, wrong-key, unknown-key, freshness and replay tests pass.

M2 COMPLETE
=
all required exit criteria and evidence package requirements are satisfied.
```

---

# 77. Relationship to M3

M2 creates:

```text
signed, verifiable security evidence.
```

M3 asks:

```text
What should another node do with that evidence?
```

The transition becomes:

```text
Node A
    ↓
SecurityAssertion
    ↓
SignedAssertion
    ↓
Node B
    ↓
Verification
    ↓
Policy Evaluation
    ↓
Validation Decision
```

M3 therefore builds on the M2 trust object rather than inventing a new transport-specific evidence format.

---

# 78. Recommended Next Document

The next document should be:

```text
DOC-22 — Peer Validation, Trust Boundaries & M3 Implementation Specification
```

DOC-22 should define:

```text
Node A and Node B roles;
trusted peer registry;
assertion reception;
verification context;
accept/reject/defer states;
policy inputs;
cross-node experiment;
message transport minimum;
M3 tests;
failure cases;
time estimate.
```

The progression becomes:

```text
M0
Real Observation
        ↓
M1
Local Detection + Verified Response
        ↓
M2
Signed Security Assertion
        ↓
M3
Peer Verification + Policy Decision
        ↓
M4
Distributed Coordinated Response
        ↓
Level-3
Integrated Evaluation Demonstration
```

---

# 79. Final Engineering Principle

M2 must not confuse:

```text
cryptographic validity
```

with:

```text
truth;
trust;
authorization;
freshness.
```

Instead, M2 should explicitly establish the layers:

```text
SIGNATURE VALIDITY
        ↓
KEY TRUST
        ↓
IDENTITY ASSOCIATION
        ↓
FRESHNESS
        ↓
REPLAY STATUS
        ↓
ASSERTION ACCEPTANCE
```

Only after these distinctions exist can K-MeshShield build meaningful peer validation.

---

# 80. Document Completion State

DOC-21 is complete as the proposed M2 implementation specification.

The following remain implementation decisions subject to ADR and feasibility testing:

```text
exact signature primitive;
exact Rust cryptography library;
exact canonical serialization format;
exact public-key registry representation;
exact replay-registry persistence strategy.
```

The architectural commitments are:

```text
Security claims become explicit assertions.

Assertions are versioned.

Protected bytes are deterministic.

Digital signatures use established cryptographic libraries.

Private keys remain local.

Key trust is distinct from signature mathematics.

Freshness is evaluated separately.

Replay behavior is explicit.

Tampering is tested deliberately.

Verification is independent from the signing runtime.
```

These commitments create the evidence layer required for K-MeshShield to move from local response toward genuine peer-based validation.
