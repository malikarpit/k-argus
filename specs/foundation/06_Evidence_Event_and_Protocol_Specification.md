# PROJECT-CODENAME
## Evidence, Event, Identity, and Protocol Specification

**Document ID:** DOC-06  
**Status:** Implementation-Level Specification — Version 1  
**Technical Codename:** `PROJECT-CODENAME`  
**Final Project Name:** Undecided  
**Owner Placeholder:** `PROJECT_OWNER`  
**Project Mark:** `PROJECT_MARK_PLACEHOLDER`  
**Date:** 2026-08-26  

**Depends on:**
- DOC-00 — Ownership / Provenance / Authorship
- DOC-01 — Project Foundation / Problem Definition / System Vision
- DOC-02 — System Architecture / Trust Model / Technical Design
- DOC-03 — Implementation / Validation / Research / Enhancements
- DOC-04 — Security / Trust / Threat / Containment
- DOC-05 — Evidence Independence Formal Model

**Precedence:** DOC-01 defines what the project is. DOC-02 defines component architecture. DOC-04 defines security constraints. DOC-06 defines the logical data and protocol contracts used by those components. DOC-06 MUST NOT silently change the trust model or scope established by the higher-level documents.

---

# 0. Purpose

DOC-06 defines the first implementation-level contracts for:

```text
Raw observation
    ↓
Observation
    ↓
Normalized event
    ↓
Evidence
    ↓
Claim
    ↓
Assessment
    ↓
Action proposal
    ↓
Authorization
    ↓
Enforcement result
```

It also defines:

```text
identity references
provenance references
time/freshness semantics
sequence/replay metadata
message envelopes
local IPC contracts
peer protocol concepts
resource limits
validation rules
versioning rules
error semantics
```

The purpose is to prevent C, Rust, and C++ components from independently inventing incompatible meanings for the same object.

This document is deliberately **schema-first and protocol-first**.

It does not yet freeze:

- final serialization library;
- final transport library;
- final public-key algorithm;
- final hash algorithm;
- final database;
- final IPC library;
- complete kernel hook set;
- final evidence-dependence formula.

Those are implementation decisions that must remain consistent with this document.

---

# 1. Protocol Design Principles

## P-01 — Semantic objects before wire formats

The system first defines:

```text
what a message means
```

and only then:

```text
how the bytes are encoded
```

A binary serialization format MUST NOT redefine semantics.

---

## P-02 — IDs are opaque

Identifiers must be treated as opaque byte/string values.

A component must not assume:

```text
ID contains timestamp
ID contains IP address
ID is UUID
ID is sortable
```

unless the specific identifier type says so.

---

## P-03 — Source and target are separate

Every evidence object distinguishes:

```text
source_identity
target_identity
```

Example:

```text
source = network-observer-A
target = node-X
```

versus:

```text
source = node-X
target = node-X
```

The second is self-observed evidence.

---

## P-04 — Authentication is not trust

A message may be:

```text
cryptographically authentic
```

while still being:

```text
low-trust
stale
conflicting
source-compromised
```

Therefore protocol processing has separate stages.

---

## P-05 — Evidence is not authority

No evidence message may directly encode unrestricted host execution.

The protocol distinguishes:

```text
Evidence
Claim
Assessment
ActionProposal
Authorization
```

---

## P-06 — Bounded messages

Every externally received message MUST have a bounded maximum size.

Large or malformed inputs MUST be rejected before expensive processing.

---

## P-07 — Explicit versions

Every message type MUST carry a protocol/schema version.

Receivers MUST NOT infer semantics from omitted versions.

---

## P-08 — Unknown extensions must fail safely

An implementation may encounter a newer field or extension.

The protocol must specify which unknown fields can be ignored and which require rejection.

If using Protocol Buffers, field numbers are stable protocol identifiers and should not be reused; reserved fields should be used when definitions are removed. The official protobuf documentation also notes that wire field order is not guaranteed to be stable and that deterministic serialization must not be assumed by default. [Protocol Buffers encoding guide](https://protobuf.dev/programming-guides/encoding/) and [Proto3 language guide](https://protobuf.dev/programming-guides/proto3/).

If using deterministic CBOR, RFC 8949 defines deterministic encoding requirements that can be used as a basis for stable cryptographic representations.

---

# 2. Semantic Type Hierarchy

The project uses the following object hierarchy:

```text
RAW_SIGNAL
    ↓
OBSERVATION
    ↓
NORMALIZED_EVENT
    ↓
EVIDENCE
    ↓
CLAIM
    ↓
ASSESSMENT
    ↓
ACTION_PROPOSAL
    ↓
AUTHORIZATION
    ↓
ENFORCEMENT_RESULT
```

These are not interchangeable.

---

# 3. RAW_SIGNAL

A raw signal is the lowest-level source output.

Examples:

```text
eBPF hook invocation
packet metadata
process execution context
LSM event
service event
control-plane event
attestation result
```

A raw signal may be:

```text
binary
kernel-native
source-specific
high volume
short-lived
```

Raw signals SHOULD NOT be sent directly over the public distributed protocol.

---

# 4. OBSERVATION

An Observation is a source-attributed assertion that a source observed a particular occurrence or state.

Conceptual structure:

```text
Observation
{
    observation_id
    source_identity
    target_identity

    source_type
    observation_type

    payload
    observed_at

    local_sequence
    local_epoch

    sensor_identity
    sensor_version

    environment_context

    schema_version
}
```

---

# 5. Observation Semantics

An Observation means:

> **The identified source asserts that it observed the specified data in its observation environment.**

It does NOT mean:

```text
the observation is objectively true
the target is compromised
the target is benign
an action is authorized
```

---

# 6. NORMALIZED_EVENT

A NormalizedEvent provides platform-neutral semantic interpretation while retaining source provenance.

Conceptual:

```text
NormalizedEvent
{
    event_id

    event_type
    subject
    object

    source_observation_refs[]

    event_time

    process_context
    workload_context
    network_context
    identity_context

    normalization_version
}
```

Examples:

```text
PROCESS_EXECUTION
NETWORK_CONNECTION
PRIVILEGE_CHANGE
FILE_ACCESS
WORKLOAD_STATE_CHANGE
AUTHENTICATION_EVENT
SENSOR_HEALTH_EVENT
```

The exact event taxonomy will evolve.

---

# 7. Event Categories

Initial category families:

```text
EVENT_PROCESS
EVENT_NETWORK
EVENT_FILE
EVENT_PRIVILEGE
EVENT_IDENTITY
EVENT_WORKLOAD
EVENT_CONTROL_PLANE
EVENT_SENSOR_HEALTH
EVENT_ATTESTATION
EVENT_SECURITY_POLICY
```

The project SHOULD begin with a deliberately small subset.

---

# 8. Evidence Object

Evidence is a protected representation of one or more observations relevant to security assessment.

Candidate structure:

```text
Evidence
{
    evidence_id

    source_identity
    target_identity

    evidence_type
    evidence_scope

    observation_refs[]
    event_refs[]

    payload
    payload_hash

    observation_time
    collection_time
    evidence_time

    freshness_context
    sequence_context

    provenance_refs[]
    dependency_metadata

    schema_version
    normalization_version

    cryptographic_protection

    expiration
}
```

---

# 9. Evidence Types

Initial evidence types:

```text
RUNTIME_EVIDENCE
EXTERNAL_OBSERVATION
CONTROL_PLANE_EVIDENCE
ATTESTED_EVIDENCE
META_EVIDENCE
```

---

# 10. Runtime Evidence

Generated by local runtime/security sensors.

Examples:

```text
process execution
process lineage
privilege change
credential transition
selected file activity
selected network activity
selected LSM events
```

---

# 11. External Observation Evidence

Generated by a source that does not depend entirely on the target's local security agent.

Examples:

```text
network observer
service observer
gateway observer
peer workload observer
```

---

# 12. Control-Plane Evidence

Examples:

```text
Kubernetes state
identity provider state
deployment state
scheduler state
policy state
```

The source domain MUST identify the control-plane origin.

Multiple observations from one control plane MUST NOT automatically be treated as independent sources.

---

# 13. Attested Evidence

Potential future examples:

```text
TPM quote
measured boot result
TEE report
remote attestation result
```

The evidence protocol should support an attestation payload without requiring attestation for the BTech core.

---

# 14. Meta-Evidence

Meta-evidence describes the health or integrity of the observation pipeline.

Examples:

```text
sensor heartbeat
sequence gap
ring-buffer drop
collector restart
BPF program mismatch
configuration mismatch
signature failure
peer communication degradation
resource pressure
```

Meta-evidence is essential because:

```text
missing telemetry
```

may mean:

```text
inactivity
failure
overload
partition
suppression
compromise
```

---

# 15. Evidence Scope

Evidence scope defines what the evidence is about.

Allowed conceptual scopes:

```text
PROCESS
WORKLOAD
CONTAINER
HOST
NODE
SERVICE
NETWORK_FLOW
IDENTITY
SECURITY_AGENT
CLUSTER_RESOURCE
```

An evidence object MUST NOT silently change target scope during processing.

---

# 16. Evidence Provenance

Every derived evidence object SHOULD retain references to its upstream objects.

Example:

```text
Evidence E3
    ↓
depends on Observation O7
    ↓
generated by component C2
    ↓
from sensor S1
```

Candidate provenance structure:

```text
ProvenanceLink
{
    parent_object_id
    parent_object_type

    transformation_type

    component_identity
    component_version

    transformation_time
    input_digest
    output_digest
}
```

---

# 17. Transformation Types

Initial:

```text
NORMALIZE
FILTER
AGGREGATE
CORRELATE
DERIVE
DEDUPE
REDACT
ENRICH
```

A transformation MUST NOT silently claim more certainty than its input supports.

---

# 18. Claims

A Claim is a proposition about an entity.

Conceptual:

```text
Claim
{
    claim_id

    subject_identity
    predicate
    scope

    supporting_evidence_refs[]
    conflicting_evidence_refs[]

    assessment_context_ref

    created_at
    expires_at

    schema_version
}
```

Example:

```text
subject = node-X
predicate = POSSIBLE_RUNTIME_COMPROMISE
scope = workload/process
```

---

# 19. Claim Semantics

A claim means:

> **The issuing assessment system asserts the specified proposition based on the referenced evidence and context.**

A claim is not itself proof.

A claim can be:

```text
supported
conflicted
expired
rejected
superseded
```

---

# 20. Assessment

An Assessment is the current evaluated security hypothesis.

Conceptual:

```text
Assessment
{
    assessment_id

    subject_identity

    state
    scope

    evidence_refs[]
    claim_refs[]

    support_summary
    conflict_summary
    dependence_summary

    trust_context

    created_at
    valid_until

    assessor_identity
    policy_version

    schema_version
}
```

---

# 21. Assessment States

Initial enumeration:

```text
NORMAL
SUSPICIOUS
ASSESSMENT_PENDING
INSUFFICIENT_EVIDENCE
CONFLICTED
LIKELY_COMPROMISED
ACCEPTED_COMPROMISE
REJECTED_HYPOTHESIS
EXPIRED
UNKNOWN
UNAVAILABLE
```

"ACCEPTED_COMPROMISE" must always be interpreted under its:

```text
scope
policy
evidence
time
```

It does not mean the machine is proven malicious in every respect.

---

# 22. Confidence Is Not Truth

The protocol may carry a confidence or support representation.

However:

```text
confidence = 0.90
```

does not mean:

```text
90% mathematically proven true
```

unless the underlying statistical model actually gives that interpretation.

The protocol should therefore prefer names such as:

```text
support_score
assessment_strength
confidence_context
```

until the formal probabilistic meaning is validated.

---

# 23. Dependency Metadata

Candidate:

```text
DependencyMetadata
{
    source_domain
    sensor_family
    host_domain
    administrative_domain
    causal_root_refs[]
    shared_dependency_refs[]
    control_plane_domain
    network_domain
    deployment_domain
}
```

This metadata is advisory evidence about dependence.

It is not itself proof of independence.

---

# 24. Evidence Freshness

The protocol distinguishes:

```text
observed_at
collected_at
created_at
received_at
expires_at
```

A receiver MUST NOT infer freshness from `created_at` alone.

Candidate sequence structure:

```text
epoch
sequence
```

Candidate streaming freshness:

```text
timestamp
+
epoch
+
sequence
+
receiver replay window
```

Candidate high-value on-demand verification:

```text
challenge nonce
```

RFC 9334 discusses timestamp, nonce, and epoch-based freshness approaches and notes that freshness requirements have protocol-level consequences.

---

# 25. Identity References

Every security-significant object may reference:

```text
node_id
workload_id
component_id
sensor_id
key_id
authorization_issuer_id
```

These are different namespaces.

For example:

```text
node_id = node://alpha/17

component_id =
component://project/evidence-boundary/v1

key_id =
key://node-alpha-17/2026-08
```

Exact URI syntax is a candidate convention, not yet mandatory.

---

# 26. Authorization Identity

An Evidence source is not automatically an Authorization issuer.

Example:

```text
sensor:
    may produce evidence

assessment engine:
    may propose

authorization service:
    may authorize

enforcer:
    may execute bounded actions
```

The protocol must represent these identity roles separately.

---

# 27. ActionProposal

An ActionProposal is a non-authoritative request.

Conceptual:

```text
ActionProposal
{
    proposal_id

    subject_identity
    target_identity

    action_type
    target_scope
    parameters

    assessment_refs[]
    evidence_refs[]

    requested_duration

    proposer_identity

    created_at
    expires_at

    policy_context
    schema_version
}
```

A proposal MUST NOT be executable by itself.

---

# 28. Action Types

Initial:

```text
INCREASE_MONITORING
RESTRICT_MANAGED_FLOW
SUSPEND_MANAGED_PROCESS
ISOLATE_MANAGED_WORKLOAD
REMOVE_NODE_FROM_PROJECT
```

The action set is deliberately small.

New action types require security review.

---

# 29. Authorization

Authorization is the cryptographically and policy-bound permission to execute a specific bounded action.

Conceptual:

```text
Authorization
{
    authorization_id

    action_type

    target_identity
    target_scope
    constraints

    evidence_refs[]
    assessment_refs[]

    issuer_identity

    policy_id
    policy_version

    issued_at
    effective_at
    expires_at

    nonce

    authorization_proof

    schema_version
}
```

---

# 30. Authorization Constraints

Examples:

```text
maximum_duration
allowed_target_type
allowed_target_id
network_scope
process_scope
workload_scope
maximum_retries
rollback_mode
```

An authorization must not create broader authority than the issuer is allowed to grant.

---

# 31. Target-Side Validation

Every high-impact authorization is independently checked by the target-side security boundary.

Checks:

```text
authorization identity valid?
issuer authorized?
target matches?
action type allowed?
scope allowed?
policy compatible?
evidence references valid?
not expired?
nonce unused?
not already executed?
```

Failure:

```text
REJECT
```

not:

```text
best-effort execute
```

---

# 32. EnforcementResult

An EnforcementResult reports what the executor actually did.

Conceptual:

```text
EnforcementResult
{
    result_id
    authorization_id

    target_identity
    action_type

    status

    started_at
    finished_at

    affected_scope

    rollback_available
    rollback_state

    error_code
    error_detail_ref

    executor_identity
    executor_version

    schema_version
}
```

---

# 33. Enforcement States

```text
ACCEPTED
REJECTED
STARTED
COMPLETED
PARTIALLY_COMPLETED
ROLLED_BACK
ROLLBACK_FAILED
EXPIRED
ALREADY_APPLIED
FAILED
```

---

# 34. Audit Object

A security-significant transition should produce an audit object.

Conceptual:

```text
AuditRecord
{
    audit_id

    operation_type

    actor_identity
    target_identity

    input_refs[]
    output_refs[]

    policy_version

    timestamp

    result

    error_code

    component_identity
    component_version

    schema_version
}
```

Audit records should preserve references to evidence and authorizations instead of duplicating unlimited raw data.

---

# 35. Envelope

All protocol messages use an outer envelope.

Conceptual:

```text
MessageEnvelope
{
    protocol_version
    message_type
    message_id

    sender_identity
    receiver_identity

    created_at
    expires_at

    correlation_id
    causation_id

    payload

    payload_digest

    security_protection

    flags
}
```

---

# 36. Message Type Registry

Initial:

```text
OBSERVATION
EVIDENCE
CLAIM
ASSESSMENT
ACTION_PROPOSAL
AUTHORIZATION
ENFORCEMENT_RESULT
AUDIT_RECORD
HEARTBEAT
IDENTITY_UPDATE
KEY_STATUS_UPDATE
POLICY_UPDATE
ERROR
```

Implementations MUST reject unknown critical message types.

---

# 37. Correlation IDs

`correlation_id` groups messages belonging to one operation or workflow.

Example:

```text
CORRELATION C123
    Observation O1
    Evidence E1
    Claim C1
    Assessment A1
    Proposal P1
    Authorization Z1
    EnforcementResult R1
```

`causation_id` points to the immediate logical parent.

This permits reconstruction of:

```text
why did this action happen?
```

---

# 38. Message Size Limits

Every message family must have a maximum size.

Suggested initial engineering ceilings:

```text
Heartbeat:
    4 KiB

Observation:
    16 KiB

Evidence:
    64 KiB

Claim:
    32 KiB

Assessment:
    64 KiB

ActionProposal:
    32 KiB

Authorization:
    32 KiB

EnforcementResult:
    32 KiB

AuditRecord:
    64 KiB
```

These are **starting implementation limits**, not immutable standards.

An implementation may lower them.

Increasing them requires a resource/security review.

---

# 39. Collection and Payload Limits

Any untrusted length field MUST be checked before allocation.

Rules:

```text
declared_length <= protocol_max
```

and:

```text
nested_depth <= configured_max
array_length <= configured_max
string_length <= configured_max
```

This protects against decompression/parser/allocation attacks.

---

# 40. Error Model

Errors should be typed.

Initial:

```text
INVALID_FRAME
UNKNOWN_PROTOCOL_VERSION
UNKNOWN_MESSAGE_TYPE
MESSAGE_TOO_LARGE
SCHEMA_INVALID
IDENTITY_INVALID
SIGNATURE_INVALID
FRESHNESS_INVALID
REPLAY_DETECTED
POLICY_REJECTED
TARGET_MISMATCH
ACTION_NOT_ALLOWED
AUTHORIZATION_EXPIRED
NONCE_REUSED
RESOURCE_LIMIT
UNSUPPORTED_OPERATION
INTERNAL_FAILURE
```

Errors should not disclose sensitive internal state to remote peers.

---

# 41. Local IPC Contract

Initial local path:

```text
Rust Evidence Boundary
        ↕
C++ Assessment
```

Allowed messages:

```text
NormalizedEvent
EvidenceReady
EvidencePipelineStatus
AssessmentRequest
AssessmentResult
```

Forbidden through the collector→analytics interface:

```text
ExecuteAction
LoadBPF
RotateRootKey
ModifyHostPolicy
```

This is a protocol-level expression of privilege separation.

---

# 42. Assessment IPC

C++ may send:

```text
Assessment
ActionProposal
EvidenceQuery
```

It MUST NOT send:

```text
RawShellCommand
ArbitraryKernelOperation
UnboundedHostModification
```

---

# 43. Authorization IPC

The authorization service receives:

```text
ActionProposal
Evidence references
Assessment references
Policy context
```

It returns:

```text
Authorization
or
PolicyRejected
```

The authorization service is not allowed to silently broaden proposal scope.

---

# 44. Enforcer IPC

The enforcer receives only:

```text
Authorization
```

plus the minimum local context needed to validate the managed target.

It must not receive arbitrary proposal objects as executable instructions.

---

# 45. Peer Protocol

The peer protocol should support:

```text
HELLO
AUTHENTICATE
CAPABILITY_NEGOTIATION
EVIDENCE_PUSH
EVIDENCE_REQUEST
ASSESSMENT_CONTEXT
KEY_STATUS
HEARTBEAT
ERROR
GOODBYE
```

The exact handshake is a separate protocol specification to be produced after the initial implementation contract is validated.

---

# 46. Peer Session States

```text
DISCONNECTED
CONNECTING
AUTHENTICATING
AUTHENTICATED
ACTIVE
DEGRADED
REAUTH_REQUIRED
CLOSING
REJECTED
```

---

# 47. Peer HELLO

Conceptual:

```text
Hello
{
    protocol_version
    node_identity
    implementation_version

    supported_message_versions[]
    supported_features[]

    current_key_ids[]
    timestamp
}
```

Hello does not grant security authority.

It only starts capability/session negotiation.

---

# 48. Peer Capability Negotiation

Capabilities may include:

```text
EVIDENCE_PUSH
EVIDENCE_QUERY
ASSESSMENT_EXCHANGE
ATTESTATION_SUPPORT
KEY_STATUS
POLICY_VERSION_SUPPORT
```

A capability declaration is not itself proof that the peer is trustworthy.

---

# 49. Evidence Push

Conceptual:

```text
EvidencePush
{
    batch_id
    evidence_objects[]
    sender_sequence
    epoch
}
```

A batch may reduce protocol overhead.

The cryptographic batching strategy remains open.

---

# 50. Evidence Request

A peer MAY request evidence by:

```text
evidence_id
target
time_range
event_type
correlation_id
```

Requests must have bounded:

```text
result count
time range
payload size
processing cost
```

A peer must not be able to query arbitrary sensitive host data merely through the evidence API.

---

# 51. Privacy and Data Minimization

Evidence may contain:

```text
process names
command lines
paths
identities
network endpoints
workload metadata
```

Therefore protocol fields should be classified:

```text
PUBLIC_TO_PEERS
TRUST_DOMAIN_ONLY
LOCAL_ONLY
SENSITIVE
```

The first BTech protocol can use coarse classification.

Production requires stronger field-level policy.

---

# 52. Serialization Decision

The semantic protocol is encoding-neutral.

Two leading implementation candidates are:

### Candidate A — Protocol Buffers

Advantages:

```text
multi-language support
schema tooling
compact binary representation
code generation
versioning conventions
```

Protocol Buffers assign stable numeric field identifiers and support unknown fields, but default serialization output should not be treated as a cryptographically canonical byte representation. Official protobuf documentation explicitly warns that field serialization order is not guaranteed and that deterministic serialization has specific scope. [Protocol Buffers encoding guide](https://protobuf.dev/programming-guides/encoding/) and [Proto3 language guide](https://protobuf.dev/programming-guides/proto3/).

### Candidate B — Deterministic CBOR + COSE

Advantages:

```text
compact binary format
direct binary data
defined deterministic-encoding framework
standard object signing/encryption structures
```

RFC 8949 defines deterministic CBOR encoding requirements, while RFC 9052 defines COSE structures for signatures, MACs, encryption, and key representation over CBOR. [RFC 8949](https://www.rfc-editor.org/rfc/rfc8949.html) [RFC 9052](https://www.rfc-editor.org/rfc/rfc9052.html).

### Current recommendation

Use:

```text
Protocol Buffers
```

for internal high-throughput typed IPC and service-to-service messages **unless implementation benchmarks show a strong reason otherwise**.

Use a deterministic, cryptographically specified representation for evidence objects that require portable object-level signatures.

A CBOR/COSE path is therefore a particularly strong candidate for signed evidence envelopes.

This remains a **candidate implementation decision**, not a locked cryptographic architecture.

---

# 53. Canonicalization Rule

If an object is signed, every security-relevant field must map to one deterministic byte representation.

The project MUST NOT sign:

```text
non-deterministic JSON serialization
```

without an explicitly defined canonicalization scheme.

For deterministic CBOR, RFC 8949 provides a standards-based deterministic encoding framework.

For COSE, the signed structure must be constructed according to the COSE signing procedure rather than inventing a project-specific signature envelope. RFC 9052 defines COSE signing structures and processing.

---

# 54. Evidence Signature Boundary

Candidate signed content:

```text
evidence_id
schema_version
source_identity
target_identity
evidence_type
payload_hash
observation_time
evidence_time
provenance_root
dependency_metadata_digest
freshness_context
expiration
```

The signature must bind every field that can alter:

```text
meaning
identity
scope
provenance
freshness
authorization relevance
```

The exact algorithm remains open.

---

# 55. Transport Security

Peer communications require:

```text
peer authentication
confidentiality
integrity
replay/session protection
session expiry
```

Candidate production mechanism:

```text
mutually authenticated TLS
```

The transport protects the channel.

Object-level evidence protection remains independently useful when evidence is persisted, forwarded, or processed across multiple trust domains.

---

# 56. Replay Model

A receiver maintains:

```text
sender identity
epoch
sequence window
accepted IDs/nonces
expiration
```

A message is rejected when:

```text
already seen
outside valid window
expired
wrong epoch
invalid sender/session context
```

Historical evidence may remain valuable for forensics even after it is no longer operationally fresh.

---

# 57. Historical vs Operational Validity

An evidence object can be:

```text
historically authentic
```

but:

```text
operationally stale
```

Key revocation must therefore distinguish:

```text
was key valid when evidence was created?
```

from:

```text
is key currently valid for new evidence?
```

---

# 58. Protocol Versioning

Every message includes:

```text
protocol_version
schema_version
message_type
```

Version changes must define:

```text
compatible
backward-compatible
forward-incompatible
migration-required
```

Field numbers/names must never be silently reused in a wire protocol.

For Protocol Buffers, official guidance explicitly requires careful treatment of deleted field numbers and recommends reserving them instead of reusing them.

---

# 59. Schema Evolution

New fields:

```text
additive where possible
```

Removed fields:

```text
reserved
```

Semantic changes:

```text
new version
```

A field cannot silently change from:

```text
"seconds"
```

to:

```text
"milliseconds"
```

without a version/schema change.

---

# 60. Security-Critical Field Rules

The following fields are immutable once protected:

```text
source_identity
target_identity
evidence_id
evidence_type
scope
observation_time
evidence_time
payload/payload_hash
provenance
expiration
authorization target
authorization scope
authorization action type
```

Any transformation creates a new object/reference rather than mutating a protected historical object.

---

# 61. Object Lifecycle

## Observation

```text
CREATED
→ ACCEPTED
→ NORMALIZED
```

## Evidence

```text
DRAFT
→ PROTECTED
→ STORED
→ SHARED
→ EXPIRED
→ RETAINED/ARCHIVED
```

## Claim

```text
CREATED
→ SUPPORTED
→ CONFLICTED
→ SUPERSEDED
→ EXPIRED
```

## Assessment

```text
ACTIVE
→ UPDATED
→ CONFLICTED
→ RESOLVED
→ EXPIRED
```

## Authorization

```text
ISSUED
→ ACTIVE
→ EXECUTED
or
→ REJECTED
or
→ EXPIRED
or
→ REVOKED
```

---

# 62. Object Immutability

Once an Evidence object is cryptographically protected:

```text
MUST NOT be mutated
```

Corrections create:

```text
new evidence object
```

linked through provenance.

This preserves forensic history.

---

# 63. Error and Recovery Rules

Malformed remote input:

```text
reject
log bounded diagnostic
possibly degrade peer trust
```

Signature failure:

```text
reject evidence
record security event
```

Replay:

```text
reject
record meta-evidence
```

Unknown optional field:

```text
ignore if schema rules permit
```

Unknown critical field/message:

```text
reject
```

Protocol version unsupported:

```text
session negotiation failure or capability downgrade
```

---

# 64. Resource Exhaustion Protection

Each component must enforce:

```text
max message size
max queue depth
max evidence batch
max peer requests/sec
max concurrent sessions
max stored evidence
max graph expansion per request
```

Remote peers must never be able to cause unbounded allocation.

---

# 65. Evidence Query Security

Evidence queries require authorization.

A peer cannot request:

```text
all raw filesystem paths
all command lines
all sensitive identities
```

unless policy explicitly allows it.

Query responses should be:

```text
bounded
filtered
redacted
audited
```

---

# 66. Example: Normal Process Execution

```text
1. Linux process executes /usr/bin/demo.
2. C eBPF program captures the event.
3. Event enters BPF ring buffer.
4. Rust boundary validates and assigns source/sensor context.
5. C++ receives normalized event.
6. No suspicious relationship is established.
7. No distributed evidence is generated.
```

This is the cheap path.

---

# 67. Example: Suspicious Event

```text
1. Workload starts unexpected shell.
2. eBPF observes process lineage.
3. Rust produces protected evidence E1.
4. C++ correlates E1 with prior network evidence E0.
5. Assessment becomes SUSPICIOUS.
6. No automatic host-wide action.
```

---

# 68. Example: Distributed Corroboration

```text
Node X self evidence:
E1 = unexpected shell

Network observer:
E2 = unusual outbound flow

Service observer:
E3 = protocol deviation

Evidence graph:
E1 supports E2
E2 supports E3
sources belong to distinct observation domains
```

Assessment:

```text
LIKELY_COMPROMISED
```

No action yet.

---

# 69. Example: Action Proposal

```text
Assessment A1:
Node X likely compromised.

C++ proposes:
ISOLATE_MANAGED_WORKLOAD
target = workload-X
duration = 300 seconds
```

Proposal is sent to authorization.

It is not executable.

---

# 70. Example: Authorization

Authorization checks:

```text
target enrolled?
action allowed?
scope valid?
evidence references valid?
policy satisfied?
issuer authorized?
not expired?
nonce unused?
```

If all pass:

```text
Authorization Z1 issued
```

---

# 71. Example: Enforcement

Enforcer receives Z1.

Target-side validation succeeds.

```text
ISOLATE_MANAGED_WORKLOAD
duration = 300s
```

The enforcer records:

```text
started
completed
expiry
rollback state
```

---

# 72. Example: False/Compromised Proposal

Compromised C++ sends:

```text
DELETE_HOST_FILESYSTEM
```

Enforcer checks:

```text
action type unknown/prohibited
```

Result:

```text
REJECTED
```

The C++ component cannot expand its own authority through its proposal.

---

# 73. Example: Replay

Attacker replays:

```text
Authorization Z1
```

Receiver finds:

```text
nonce already used
```

Result:

```text
REJECTED
```

---

# 74. Example: Partition

Peer evidence becomes unavailable.

System state becomes:

```text
peer = DEGRADED
evidence source = UNAVAILABLE
```

Local evidence continues.

High-impact distributed authorization may become unavailable or require stronger local conditions.

The system must not translate:

```text
peer unavailable
```

into:

```text
peer compromised
```

without separate evidence.

---

# 75. Example: Key Revocation

Key K1 is suspected compromised.

System publishes:

```text
KEY_STATUS_UPDATE
status = REVOKED
effective_time = T
```

New evidence from K1 after the effective point is rejected.

Historical evidence is preserved with:

```text
key_validity_at_creation
current_key_status
```

---

# 76. Example: Sensor Failure

Sensor heartbeat stops.

System produces:

```text
META_EVIDENCE
type = SENSOR_HEALTH
state = DEGRADED
```

It must not emit:

```text
claim = target normal
```

merely because no suspicious events are arriving.

---

# 77. Example: Contradictory Evidence

```text
E1:
target normal

E2:
network anomaly

E3:
service anomaly
```

Assessment becomes:

```text
CONFLICTED
```

or:

```text
LIKELY_COMPROMISED
```

depending on the validated assessment algorithm.

The protocol itself preserves the conflict.

---

# 78. Interface Ownership

## C/eBPF owns

```text
raw observation structures
```

## Rust evidence boundary owns

```text
trusted transport into userspace
evidence envelope construction
identity/protection context
```

## C++ owns

```text
normalized analytical domain
graph
assessment
proposal
```

## Rust authorization owns

```text
authority decision
```

## Enforcer owns

```text
bounded execution
```

---

# 79. Language Interoperability

The shared protocol layer should use:

```text
versioned explicit schema
```

rather than sharing native:

```text
C structs
C++ classes
Rust structs
```

across process boundaries.

This avoids:

```text
ABI coupling
padding mismatch
endianness assumptions
lifetime mismatch
unsafe pointer sharing
```

---

# 80. BPF-to-Rust Boundary

For kernel/userspace event transport:

```text
fixed/explicit event representation
```

should be preferred over leaking unstable native internal structures.

Kernel-native event layout is translated at the Rust boundary.

---

# 81. Rust-to-C++ Boundary

The Rust boundary emits:

```text
NormalizedEvent
Evidence
MetaEvidence
```

through a controlled IPC channel.

C++ should not receive arbitrary pointers into Rust-owned memory.

---

# 82. C++-to-Rust Authorization Boundary

C++ sends:

```text
ActionProposal
```

as a validated logical object.

Rust creates:

```text
Authorization
```

only after independent checks.

---

# 83. Protocol Security Labels

Every message SHOULD eventually support:

```text
sensitivity
integrity requirement
trust domain
retention class
```

Initial BTech implementation can begin with:

```text
NORMAL
SENSITIVE
LOCAL_ONLY
```

and expand later.

---

# 84. Logging Requirements

Do not log:

```text
private keys
full secrets
unbounded command-line arguments
full sensitive payloads
```

Audit logs should record references/hashes where possible.

---

# 85. Testing Requirements

Every message type requires:

```text
valid message
missing required field
wrong type
oversized field
oversized message
unknown extension
wrong version
wrong identity
invalid signature
expired message
replay
duplicate
truncated frame
malformed encoding
```

---

# 86. Fuzzing Requirements

Fuzz targets should include:

```text
MessageEnvelope parser
Evidence parser
Claim parser
Assessment parser
ActionProposal parser
Authorization parser
peer handshake parser
```

The fuzzing boundary should be Rust/network-facing first.

C++ parsing of untrusted data should be minimized.

---

# 87. Compatibility Test Matrix

Every protocol implementation should be tested against:

```text
same version / same version
new producer / old consumer
old producer / new consumer
unknown optional field
reserved field
invalid critical field
```

Results must be explicit:

```text
ACCEPT
ACCEPT_WITH_EXTENSION_IGNORE
DOWNGRADE
REJECT
```

---

# 88. Protocol Registry

A future repository file should maintain:

```text
protocol/
├── message-types
├── schemas
├── version-history
├── reserved-fields
├── error-codes
└── compatibility-matrix
```

No developer should invent a new numeric/message code ad hoc.

---

# 89. Initial Message IDs

Suggested names:

```text
MSG_HELLO
MSG_CAPABILITIES
MSG_EVIDENCE_PUSH
MSG_EVIDENCE_REQUEST
MSG_CLAIM
MSG_ASSESSMENT
MSG_ACTION_PROPOSAL
MSG_AUTHORIZATION
MSG_ENFORCEMENT_RESULT
MSG_AUDIT_RECORD
MSG_HEARTBEAT
MSG_KEY_STATUS
MSG_ERROR
```

The exact numeric registry is deferred until serialization format is selected.

---

# 90. Serialization Selection Procedure

Before freezing the wire format, benchmark at least:

```text
Protocol Buffers
deterministic CBOR
```

Measure:

```text
encoding latency
decoding latency
message size
allocation behavior
C++ support
Rust support
C support at boundary
deterministic signing suitability
schema evolution
tooling
```

For signed evidence, test:

```text
canonical deterministic representation
```

separately from high-throughput service serialization.

---

# 91. Recommended Initial Direction

Provisional:

```text
Local typed IPC:
    Protocol Buffers or equivalent schema-driven binary protocol

Peer transport:
    authenticated secure stream carrying versioned messages

Signed evidence object:
    deterministic representation suitable for object-level signatures
    with CBOR/COSE as a strong candidate

Human/debug display:
    JSON representation only
    never treated as the canonical signed bytes
```

This separation prevents the common mistake:

```text
JSON log
→ hash JSON
→ assume byte-stable
```

without defining canonicalization.

---

# 92. Protocol Invariants

```text
PI-01:
A message never grants more authority than its semantic type permits.

PI-02:
Evidence messages cannot be executed as commands.

PI-03:
ActionProposal cannot be executed as Authorization.

PI-04:
Authorization is scoped and expires.

PI-05:
Every security-significant object has a version.

PI-06:
Protected objects are immutable.

PI-07:
Every derived object references its provenance where feasible.

PI-08:
Untrusted message size is bounded before expensive processing.

PI-09:
Replay protection is distinct from authentication.

PI-10:
Unknown critical protocol semantics are rejected.

PI-11:
Serialization format is not treated as semantic authority.

PI-12:
Wire schemas never share native process memory ownership.
```

---

# 93. Implementation Checklist

Before implementing the first production-like protocol:

```text
[ ] object taxonomy accepted
[ ] ID namespaces defined
[ ] timestamp semantics defined
[ ] sequence/epoch semantics defined
[ ] evidence provenance rules defined
[ ] claim/assessment distinction implemented
[ ] proposal/authorization distinction implemented
[ ] action enum defined
[ ] message-size limits encoded
[ ] error registry encoded
[ ] schema versioning rules encoded
[ ] replay strategy implemented
[ ] peer session state machine implemented
[ ] fuzz targets created
[ ] compatibility tests created
[ ] serialization benchmark planned
```

---

# 94. What Is Still Deliberately Open

```text
O1 final serialization library
O2 final evidence canonicalization
O3 final signature algorithm
O4 final hash algorithm
O5 final key management system
O6 final workload identity provider
O7 exact freshness implementation
O8 exact evidence-dependence algorithm
O9 exact graph database/storage
O10 exact peer transport implementation
```

These remain downstream decisions.

---

# 95. First Vertical-Slice Contract

The first actual implementation should implement only:

```text
EVENT_PROCESS_EXECUTION
        ↓
NormalizedEvent
        ↓
Evidence
        ↓
EvidencePush
        ↓
Evidence verification
        ↓
C++ assessment
        ↓
Assessment
```

No containment yet.

This isolates the correctness of the protocol before adding authority.

---

# 96. Second Vertical-Slice Contract

Then:

```text
Assessment
    ↓
ActionProposal
    ↓
Authorization
    ↓
managed-workload restriction
    ↓
EnforcementResult
```

This creates the first complete:

```text
observe → assess → authorize → act → verify
```

path.

---

# 97. Third Vertical-Slice Contract

Then attack it:

```text
replay
tampering
malicious proposal
wrong target
expired authorization
wrong scope
duplicate action
partition
```

Only after these pass should additional event families be added.

---

# 98. Final Protocol Philosophy

The protocol is designed so that a compromised component can produce:

```text
bad data
bad assessment
bad proposal
```

without automatically being able to produce:

```text
unbounded host action
```

The security boundary is therefore embedded in the **semantics of the protocol**, not merely in process names or programming languages.

---

# 99. Reference Standards Used for This Specification

- RFC 8949 — Concise Binary Object Representation (CBOR), including deterministic encoding requirements.  
  https://www.rfc-editor.org/rfc/rfc8949.html

- RFC 9052 — CBOR Object Signing and Encryption (COSE): structures and signing/processing model.  
  https://www.rfc-editor.org/rfc/rfc9052.html

- Protocol Buffers encoding and schema evolution documentation.  
  https://protobuf.dev/programming-guides/encoding/  
  https://protobuf.dev/programming-guides/proto3/

- RFC 9334 — Remote ATtestation procedureS (RATS) Architecture, used for evidence/claims/freshness concepts rather than as a mandatory dependency.  
  https://www.rfc-editor.org/rfc/rfc9334.html

---

# 100. Document Status

DOC-06 defines the first protocol-level contract.

It should be treated as:

```text
SEMANTIC CONTRACT = strong
WIRE FORMAT       = provisional
CRYPTO PRIMITIVES = provisional
TRANSPORT         = provisional
```

Any implementation decision that changes the meaning of an object requires a DOC-06 revision.

**End — DOC-06**
