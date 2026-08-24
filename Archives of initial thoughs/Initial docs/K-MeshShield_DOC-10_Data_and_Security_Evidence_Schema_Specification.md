# K-MeshShield — DOC-10
## Data & Security-Evidence Schema Specification

**Document ID:** KM-DOC-10  
**Project:** K-MeshShield  
**Status:** Data Model & Schema Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Backend/Security Developers, Distributed-Systems Developers, Test Engineers, Research Supervisor  
**Depends On:** DOC-01 through DOC-09  
**Primary Purpose:** Define the canonical data model for K-MeshShield, including raw kernel observations, normalized events, evidence objects, security assertions, node identities, trust metadata, policies, actions, audit records, state snapshots, hashes, relationships, storage, retention, versioning, and integrity requirements.

---

# 1. Purpose

DOC-10 defines the information model underneath the K-MeshShield protocol.

The protocol in DOC-09 explains:

```text
how information moves
```

This document explains:

```text
what that information is
how it is represented
how it is related
how it is protected
how long it is retained
how it changes state
```

The central data lineage is:

```text
Linux Kernel
    ↓
Raw Observation
    ↓
Normalized Event
    ↓
Evidence Object
    ↓
Security Assertion
    ↓
Decision Context
    ↓
Action Proposal
    ↓
Authorization
    ↓
Enforcement Result
    ↓
Audit Record
```

The system must preserve sufficient linkage to move backward through this chain.

For example:

```text
action_id
   ↓
assertion_id
   ↓
evidence_id
   ↓
event_id
   ↓
kernel observation metadata
```

This enables:

- incident reconstruction;
- debugging;
- benchmark analysis;
- security auditing;
- research experiments;
- reproducibility.

---

# 2. Data-Model Principles

## DM-001 — Immutable historical evidence

Once an evidence object has been accepted into the audit/security record, its core historical content must not be silently rewritten.

Corrections should create a new object or superseding relation.

---

## DM-002 — Explicit identity

Every security-relevant object must have a stable identifier.

---

## DM-003 — Versioned schemas

Objects must identify their schema version.

---

## DM-004 — Canonical hashing

Security-sensitive objects must have a canonical representation before hashing or signing.

---

## DM-005 — Separate raw data from interpreted data

A kernel event is not the same as a security conclusion.

The data model must preserve this distinction.

---

## DM-006 — Minimal necessary disclosure

Distributed evidence should contain only data needed for the security function.

---

## DM-007 — Strong object relationships

Every derived object should reference its parent evidence or event objects.

---

## DM-008 — Time semantics must be explicit

Use separate concepts for:

```text
occurred_at
observed_at
created_at
received_at
effective_at
expires_at
```

Do not overload a single timestamp.

---

## DM-009 — Local vs distributed scope

Objects must identify whether they are:

```text
LOCAL
PEER
CLUSTER
FEDERATED
```

---

## DM-010 — Security classification

Data sensitivity must be explicit.

---

# 3. Canonical Object Inventory

Initial object model:

```text
01 NodeIdentity
02 PeerMembership
03 RawKernelObservation
04 NormalizedEvent
05 EvidenceObject
06 SecurityAssertion
07 CorrelationContext
08 SecurityPolicy
09 ActionProposal
10 ActionAuthorization
11 EnforcementResult
12 AuditEvent
13 SecurityState
14 StateSnapshot
15 StateDelta
16 Heartbeat
17 ExperimentRun
18 BenchmarkRecord
19 ErrorRecord
20 TrustObservation
```

Not every object must exist in persistent storage at Level 1.

---

# 4. Object Relationship Graph

```text
NodeIdentity
    │
    ├──────────────► PeerMembership
    │
    ├──────────────► RawKernelObservation
    │                         │
    │                         ▼
    │                 NormalizedEvent
    │                         │
    │                         ▼
    │                  EvidenceObject
    │                         │
    │                         ▼
    │                 SecurityAssertion
    │                         │
    │                         ▼
    │                 CorrelationContext
    │                         │
    │                         ▼
    │                 ActionProposal
    │                         │
    │                         ▼
    │                 ActionAuthorization
    │                         │
    │                         ▼
    │                 EnforcementResult
    │                         │
    │                         ▼
    │                    AuditEvent
    │
    └────────────────────────► TrustObservation
```

Parallel state path:

```text
SecurityAssertion
      ↓
SecurityState
      ↓
StateSnapshot
      ↓
StateDelta
```

---

# 5. Global Identifier Strategy

Recommended human-debuggable prefixes:

```text
node-
peer-
obs-
evt-
ev-
asr-
corr-
pol-
act-
auth-
res-
audit-
state-
snap-
delta-
exp-
bench-
err-
trust-
```

Examples:

```text
node-01
obs-000123
evt-000123
ev-000089
asr-000031
act-000044
```

Identifiers should be globally unique enough for the scope in which they are used.

For distributed systems, UUID/ULID-like identifiers are preferable over sequential IDs alone.

Sequential counters may still exist separately for ordering.

---

# 6. Identifier Requirements

Every security-sensitive identifier should be:

- unique;
- stable;
- non-reusable;
- auditable;
- safe to serialize;
- safe to log.

An identifier must not itself be treated as a secret.

---

# 7. Time Model

Every object that carries time should identify the semantics.

## `occurred_at`

When the event actually occurred on the source system, to the extent the system can determine it.

---

## `observed_at`

When K-MeshShield observed the event.

---

## `created_at`

When the K-MeshShield object was created.

---

## `received_at`

When another node received it.

---

## `effective_at`

When a policy/action becomes effective.

---

## `expires_at`

When the object is no longer valid for its intended operation.

---

# 8. Clock Requirements

Distributed clocks cannot be assumed to be perfectly synchronized.

Therefore:

```text
timestamp
```

must not be the sole basis for:

- replay protection;
- event ordering;
- authorization.

Where ordering matters, combine timestamps with:

- sequence;
- message ID;
- causal reference;
- session context.

---

# 9. Data Classification

Initial classification levels:

```text
PUBLIC
INTERNAL
SECURITY_SENSITIVE
RESTRICTED
```

## PUBLIC

Safe for project-level documentation/demo.

---

## INTERNAL

Normal operational information.

---

## SECURITY_SENSITIVE

Information about active security events, node state, policies, and evidence.

---

## RESTRICTED

Secrets or highly sensitive diagnostic information.

Examples:

- private keys;
- credentials;
- raw secret material.

Restricted data should never be unnecessarily included in distributed security messages.

---

# 10. NodeIdentity

Represents a K-MeshShield node's logical identity.

## Logical schema

```json
{
  "node_id": "node-01",
  "schema_version": "1.0",
  "identity_version": 1,
  "key_algorithm": "Ed25519",
  "public_key": "<encoded>",
  "created_at": "2026-08-23T12:00:00Z",
  "status": "ACTIVE",
  "architecture": "aarch64",
  "os": "Linux",
  "kernel_version": "6.x"
}
```

---

# 11. NodeIdentity Required Fields

| Field | Required | Description |
|---|---|---|
| node_id | Yes | Logical node identifier |
| schema_version | Yes | Object schema |
| identity_version | Yes | Identity version |
| key_algorithm | Yes | Public-key algorithm |
| public_key | Yes | Public identity key |
| created_at | Yes | Identity creation time |
| status | Yes | Identity state |
| architecture | Optional | CPU architecture |
| os | Optional | Operating system |
| kernel_version | Optional | Linux kernel |

---

# 12. Node Status

Recommended:

```text
ENROLLING
ACTIVE
DEGRADED
SUSPECT
QUARANTINED
REVOKED
OFFLINE
```

The security system must distinguish:

```text
OFFLINE
```

from:

```text
REVOKED
```

and:

```text
SUSPECT
```

---

# 13. PeerMembership

Describes the relationship between a node and a peer.

```json
{
  "peer_id": "node-02",
  "membership_version": 3,
  "status": "ACTIVE",
  "role": "SECURITY_AGENT",
  "joined_at": "2026-08-23T12:00:00Z",
  "last_seen_at": "2026-08-23T12:03:12Z",
  "capabilities": [
    "EVIDENCE_RECEIVE",
    "ASSERTION_RECEIVE",
    "LOCAL_ACTION_PROPOSE"
  ]
}
```

Capabilities must be explicitly scoped.

---

# 14. RawKernelObservation

Represents a low-level observation received from the eBPF subsystem.

Example:

```json
{
  "observation_id": "obs-000123",
  "schema_version": "1.0",
  "node_id": "node-01",
  "source": "EBPF",
  "event_type": "PROCESS_EXEC",
  "occurred_at": "2026-08-23T12:01:03.123Z",
  "observed_at": "2026-08-23T12:01:03.124Z",
  "process": {
    "pid": 3812,
    "ppid": 3801,
    "comm": "sh",
    "executable": "/bin/sh"
  },
  "context": {
    "container_id": "container-01",
    "workload_id": "frontend"
  }
}
```

---

# 15. Raw Observation Requirements

Raw observations should contain enough context to support:

- normalization;
- local correlation;
- forensic debugging.

They should not automatically be distributed to every peer.

---

# 16. NormalizedEvent

Converts heterogeneous low-level observations into a canonical K-MeshShield event model.

Example:

```json
{
  "event_id": "evt-000123",
  "schema_version": "1.0",
  "node_id": "node-01",
  "event_type": "UNEXPECTED_PROCESS_EXECUTION",
  "occurred_at": "2026-08-23T12:01:03.123Z",
  "observed_at": "2026-08-23T12:01:03.124Z",
  "subject": {
    "workload_id": "frontend",
    "process_id": 3812
  },
  "attributes": {
    "executable": "/bin/sh",
    "parent": "nginx"
  },
  "source_observation": "obs-000123",
  "classification": "SECURITY_SENSITIVE"
}
```

---

# 17. Event Type Taxonomy

Initial event types:

```text
PROCESS_EXEC
PROCESS_EXIT
PRIVILEGE_CHANGE
CAPABILITY_CHANGE
FILE_ACCESS
FILE_WRITE
NETWORK_CONNECT
NETWORK_BIND
AUTHENTICATION_EVENT
IDENTITY_EVENT
CONTAINER_EVENT
POLICY_EVENT
NODE_HEALTH_EVENT
```

Higher-level classifications can be derived from combinations of these.

---

# 18. EvidenceObject

An evidence object is a security-relevant set of observations that supports a claim.

Example:

```json
{
  "evidence_id": "ev-000089",
  "schema_version": "1.0",
  "producer_node_id": "node-01",
  "created_at": "2026-08-23T12:01:05Z",
  "evidence_type": "RUNTIME_BEHAVIOR_CHAIN",
  "subject": {
    "workload_id": "frontend"
  },
  "source_events": [
    "evt-000123",
    "evt-000126",
    "evt-000127"
  ],
  "observations_summary": [
    "unexpected shell execution",
    "test credential access",
    "unexpected network connection"
  ],
  "confidence": 0.94,
  "severity": "HIGH",
  "classification": "SECURITY_SENSITIVE",
  "content_hash": "<hash>"
}
```

---

# 19. Evidence vs Raw Event

The distinction:

```text
Raw Event:
"Process executed /bin/sh."

Evidence:
"An unexpected shell execution occurred immediately
before a test credential access and an unusual connection."
```

Evidence is already an interpretation/aggregation layer.

---

# 20. Evidence Independence

The model should identify when two pieces of evidence originate from:

- the same node;
- the same process;
- the same event;
- different nodes;
- different telemetry sources.

This becomes important later for distributed confidence calculations.

Example:

```json
{
  "source_diversity": {
    "nodes": 3,
    "event_sources": 2
  }
}
```

Do not treat multiple copies of the same event as independent evidence.

---

# 21. Evidence Freshness

Evidence should carry:

```text
created_at
expires_at
freshness_class
```

Recommended freshness classes:

```text
IMMEDIATE
SHORT_LIVED
MEDIUM_LIVED
HISTORICAL
```

The policy engine determines how freshness affects action eligibility.

---

# 22. SecurityAssertion

Represents a claim derived from evidence.

Example:

```json
{
  "assertion_id": "asr-000031",
  "schema_version": "1.0",
  "producer_node_id": "node-01",
  "assertion_type": "POSSIBLE_RUNTIME_COMPROMISE",
  "subject": {
    "node_id": "node-01",
    "workload_id": "frontend"
  },
  "confidence": 0.94,
  "severity": "HIGH",
  "evidence_refs": [
    "ev-000089"
  ],
  "recommended_action": "QUARANTINE_LOCAL_WORKLOAD",
  "action_authority": "LOCAL",
  "created_at": "2026-08-23T12:01:05Z",
  "expires_at": "2026-08-23T12:06:05Z",
  "content_hash": "<hash>"
}
```

---

# 23. Assertion Types

Initial taxonomy:

```text
POSSIBLE_RUNTIME_COMPROMISE
POSSIBLE_CREDENTIAL_THEFT
UNEXPECTED_PRIVILEGE_ESCALATION
UNEXPECTED_LATERAL_MOVEMENT
POLICY_VIOLATION
NODE_BEHAVIOR_ANOMALY
PEER_PROTOCOL_ANOMALY
POSSIBLE_SECURITY_AGENT_COMPROMISE
```

These are project-defined classifications, not universally standardized threat labels.

---

# 24. Assertion State

```text
CREATED
SIGNED
DISTRIBUTED
VALIDATED
ACCEPTED
CORRELATED
ACTIONABLE
EXPIRED
REJECTED
SUPERSEDED
```

---

# 25. CorrelationContext

Groups related evidence/assertions into one security case.

```json
{
  "correlation_id": "corr-0008",
  "schema_version": "1.0",
  "created_at": "2026-08-23T12:01:06Z",
  "subjects": [
    {
      "workload_id": "frontend"
    }
  ],
  "evidence_refs": [
    "ev-000089",
    "ev-000091"
  ],
  "assertion_refs": [
    "asr-000031",
    "asr-000032"
  ],
  "current_risk": "HIGH",
  "status": "OPEN"
}
```

---

# 26. Correlation Relationships

The system must preserve relationships such as:

```text
caused_by
supports
contradicts
duplicates
supersedes
related_to
observed_by
derived_from
```

Example:

```text
assertion B
    └── supports → assertion A
```

---

# 27. Confidence Model

Confidence is an application-level interpretation.

It should be represented as:

```text
confidence_value
confidence_method
confidence_version
```

Example:

```json
{
  "confidence_value": 0.94,
  "confidence_method": "RULE_CORRELATION_V1",
  "confidence_version": 1
}
```

This allows future versions to be compared.

---

# 28. Severity Model

Recommended:

```text
INFO
LOW
MEDIUM
HIGH
CRITICAL
```

Severity represents potential impact.

Confidence represents certainty.

They must remain separate fields.

---

# 29. SecurityPolicy

A policy defines what K-MeshShield is allowed to observe, infer, or enforce.

Example:

```json
{
  "policy_id": "pol-runtime-01",
  "schema_version": "1.0",
  "version": 17,
  "scope": "NODE",
  "status": "ACTIVE",
  "rules": [
    {
      "rule_id": "rule-001",
      "match": {
        "event_type": "UNEXPECTED_PROCESS_EXECUTION",
        "subject": "frontend"
      },
      "action": "LOCAL_QUARANTINE"
    }
  ],
  "created_at": "2026-08-23T12:00:00Z",
  "effective_at": "2026-08-23T12:00:00Z",
  "expires_at": null,
  "issuer": "node-authority",
  "content_hash": "<hash>"
}
```

---

# 30. Policy Scope

Possible:

```text
LOCAL
NODE_GROUP
CLUSTER
FEDERATION
```

Policy scope determines how far its effect can extend.

---

# 31. Policy Rule Structure

Each rule should define:

```text
rule_id
priority
match condition
evidence requirements
action
action scope
authorization requirements
effective period
```

Example:

```json
{
  "rule_id": "rule-001",
  "priority": 100,
  "match": {
    "assertion_type": "POSSIBLE_RUNTIME_COMPROMISE",
    "severity": ["HIGH", "CRITICAL"]
  },
  "evidence_requirements": {
    "minimum_confidence": 0.90
  },
  "action": "QUARANTINE_LOCAL_WORKLOAD",
  "scope": "LOCAL"
}
```

---

# 32. ActionProposal

```json
{
  "action_id": "act-000044",
  "schema_version": "1.0",
  "action_type": "QUARANTINE_WORKLOAD",
  "scope": "LOCAL",
  "target": {
    "node_id": "node-01",
    "workload_id": "frontend"
  },
  "reason_refs": {
    "correlation_id": "corr-0008",
    "assertion_refs": [
      "asr-000031"
    ]
  },
  "requested_by": "node-01",
  "policy_version": 17,
  "created_at": "2026-08-23T12:01:07Z",
  "expires_at": "2026-08-23T12:06:07Z"
}
```

---

# 33. Action Type Taxonomy

Initial types:

```text
BLOCK_PROCESS
TERMINATE_PROCESS
BLOCK_NETWORK
QUARANTINE_WORKLOAD
INCREASE_MONITORING
MARK_SUSPICIOUS
REQUEST_EVIDENCE
REVOKE_IDENTITY
UPDATE_POLICY
GLOBAL_QUARANTINE
```

Only a subset is permitted at Level 3.

---

# 34. ActionAuthorization

Represents explicit permission for execution.

```json
{
  "authorization_id": "auth-00013",
  "action_id": "act-000044",
  "decision": "ALLOW",
  "authorized_by": [
    "node-02",
    "node-03"
  ],
  "authorization_policy": "policy-auth-v1",
  "created_at": "2026-08-23T12:01:07Z",
  "expires_at": "2026-08-23T12:02:07Z",
  "decision_reason": "DISTRIBUTED_EVIDENCE_THRESHOLD"
}
```

For local actions, `authorized_by` may be the local policy engine subject to its authority model.

---

# 35. Authorization Context

An authorization decision may reference:

```text
action
policy
evidence
assertions
node identities
peer status
security state
```

This context should be auditable.

---

# 36. EnforcementResult

Represents what actually happened at the enforcement layer.

```json
{
  "result_id": "res-000008",
  "action_id": "act-000044",
  "status": "SUCCESS",
  "enforcement_method": "NETWORK_QUARANTINE",
  "target": {
    "workload_id": "frontend"
  },
  "started_at": "2026-08-23T12:01:07.100Z",
  "completed_at": "2026-08-23T12:01:07.180Z",
  "details": {
    "policy_version": 17
  }
}
```

---

# 37. Enforcement Status

```text
PENDING
STARTED
SUCCESS
PARTIAL
FAILED
DENIED
EXPIRED
ALREADY_APPLIED
UNSUPPORTED
TARGET_NOT_FOUND
```

---

# 38. AuditEvent

The canonical historical security trail.

Example:

```json
{
  "audit_id": "audit-000051",
  "schema_version": "1.0",
  "timestamp": "2026-08-23T12:01:07.200Z",
  "event_type": "ACTION_EXECUTED",
  "actor_node_id": "node-01",
  "object_refs": {
    "action_id": "act-000044",
    "authorization_id": "auth-00013",
    "result_id": "res-000008",
    "correlation_id": "corr-0008"
  },
  "result": "SUCCESS"
}
```

---

# 39. Audit Event Types

Initial:

```text
NODE_ENROLLED
NODE_REVOKED
PEER_CONNECTED
PEER_DISCONNECTED
EVIDENCE_CREATED
ASSERTION_CREATED
ASSERTION_ACCEPTED
ASSERTION_REJECTED
ACTION_PROPOSED
ACTION_AUTHORIZED
ACTION_DENIED
ACTION_EXECUTED
ACTION_FAILED
POLICY_UPDATED
STATE_RECONCILED
SECURITY_ERROR
TRUST_CHANGED
```

---

# 40. Audit Integrity

The implementation should support integrity protection.

Possible mechanisms:

```text
hash chaining
signed audit records
append-only storage
periodic state digest
```

The exact mechanism is a Level-4 decision unless required earlier.

---

# 41. SecurityState

Represents a node's current operational security view.

Example:

```json
{
  "state_id": "state-node-01",
  "schema_version": "1.0",
  "node_id": "node-01",
  "state_version": 42,
  "policy_version": 17,
  "active_assertions": [
    "asr-000031"
  ],
  "quarantined_workloads": [
    "frontend"
  ],
  "peer_status": {
    "node-02": "ACTIVE",
    "node-03": "ACTIVE"
  },
  "updated_at": "2026-08-23T12:01:08Z"
}
```

---

# 42. State Categories

Do not place all state into one synchronization model.

Separate:

```text
LOCAL_TRANSIENT_STATE
LOCAL_SECURITY_STATE
REPLICATED_ADVISORY_STATE
GLOBAL_AUTHORIZED_STATE
AUDIT_STATE
```

This distinction is important for future CRDT/consensus design.

---

# 43. StateSnapshot

Represents a point-in-time security state.

```json
{
  "snapshot_id": "snap-0042",
  "node_id": "node-01",
  "state_version": 42,
  "created_at": "2026-08-23T12:01:10Z",
  "state_hash": "<hash>",
  "policy_version": 17
}
```

---

# 44. StateDelta

Represents a change from one known state to another.

```json
{
  "delta_id": "delta-0043",
  "node_id": "node-01",
  "from_state_version": 42,
  "to_state_version": 43,
  "changes": [
    {
      "type": "ADD_ASSERTION",
      "reference": "asr-000032"
    }
  ],
  "content_hash": "<hash>"
}
```

---

# 45. State Delta Rules

A delta must identify:

- source state;
- target state;
- changes;
- creator;
- schema version;
- integrity hash.

A node must not apply a delta if the declared base state is incompatible with the local state without reconciliation.

---

# 46. Heartbeat

```json
{
  "heartbeat_id": "hb-0010",
  "node_id": "node-01",
  "created_at": "2026-08-23T12:01:11Z",
  "state_version": 43,
  "policy_version": 17,
  "status": "HEALTHY"
}
```

A heartbeat is liveness metadata.

It is not evidence of security correctness.

---

# 47. TrustObservation

A trust observation records an observation about peer behavior.

```json
{
  "trust_observation_id": "trust-001",
  "observer_node_id": "node-02",
  "subject_node_id": "node-03",
  "observation_type": "PROTOCOL_ANOMALY",
  "severity": "MEDIUM",
  "created_at": "2026-08-23T12:01:20Z",
  "evidence_refs": [
    "ev-000095"
  ]
}
```

Trust observations are not automatically final trust decisions.

---

# 48. Trust State

Possible node-level states:

```text
NORMAL
WATCH
SUSPECT
RESTRICTED
QUARANTINED
REVOKED
```

The system must distinguish:

```text
Trust state
```

from:

```text
Liveness state
```

A node can be alive but restricted.

---

# 49. ExperimentRun

Represents one controlled experimental execution.

```json
{
  "experiment_id": "EXP-08-01-R03",
  "experiment_definition": "EXP-08-01",
  "run_number": 3,
  "started_at": "2026-08-23T13:00:00Z",
  "ended_at": "2026-08-23T13:15:00Z",
  "git_commit": "abc123",
  "environment_id": "env-03",
  "configuration_hash": "<hash>",
  "status": "COMPLETED"
}
```

---

# 50. BenchmarkRecord

```json
{
  "benchmark_id": "bench-0007",
  "experiment_id": "EXP-08-01-R03",
  "metric": "DETECTION_LATENCY_MS",
  "sample_count": 1000,
  "median": 4.8,
  "p95": 8.2,
  "p99": 13.7,
  "unit": "ms"
}
```

This supports DOC-08's reproducibility requirements.

---

# 51. ErrorRecord

```json
{
  "error_id": "err-0012",
  "code": "E140",
  "message_type": "SECURITY_ASSERTION",
  "node_id": "node-02",
  "peer_id": "node-01",
  "created_at": "2026-08-23T12:01:30Z",
  "severity": "SECURITY",
  "retryable": false,
  "correlation_id": "corr-0008"
}
```

---

# 52. Canonical Object Hashing

Any object used for cryptographic integrity should be converted to a canonical form before hashing.

The implementation must define:

- field ordering;
- encoding;
- omitted/null semantics;
- number representation;
- Unicode normalization;
- binary encoding.

This prevents different serializations of the same logical object from producing unexpected hashes.

---

# 53. Content Hash

Use a cryptographic hash for:

```text
evidence
assertions
policies
state snapshots
state deltas
audit blocks if applicable
```

The exact hash algorithm may be chosen in the implementation decision record.

---

# 54. Signature Binding

Where signatures are required, the signature should bind at minimum:

```text
protocol version
message type
message ID
sender identity
sequence
timestamp/expiry where applicable
payload hash
```

This prevents an attacker from moving a valid payload into a different context.

---

# 55. Nested Object Integrity

An action should be traceable to the content that justified it.

For example:

```text
ACTION
  ├── policy_version
  ├── assertion_refs
  └── correlation_id
```

The action does not need to embed the entire evidence payload.

References plus integrity hashes are preferable.

---

# 56. Reference vs Embedded Data

Use references when:

```text
object is large
object already exists locally
privacy dictates minimization
data is intentionally local-only
```

Embed when:

```text
object is small
message must remain self-contained
```

---

# 57. Evidence Privacy

Distributed evidence should avoid unnecessary:

```text
user data
credentials
raw packet contents
private application payloads
secret values
```

Instead use:

```text
event type
hash
identifier
metadata
classification
minimal context
```

---

# 58. Retention Classes

Initial retention model:

```text
EPHEMERAL
SHORT
MEDIUM
LONG
AUDIT
```

Example conceptual policy:

```text
raw kernel observations → EPHEMERAL/SHORT
normalized events       → SHORT
evidence                → SHORT/MEDIUM
assertions              → MEDIUM
actions                 → LONG
audit                   → AUDIT
benchmarks              → RESEARCH
```

Exact durations are deployment/configuration decisions.

---

# 59. Raw Event Retention

Raw kernel observations can be high volume.

Therefore the default system should not retain unlimited raw events.

A ring buffer or bounded store may be used.

---

# 60. Evidence Retention

Evidence should remain long enough to:

- support active investigations;
- explain security actions;
- reproduce benchmark scenarios.

After expiry, evidence may be compacted or deleted according to policy.

---

# 61. Audit Retention

Audit records should have the strongest retention/integrity requirements.

They must support:

```text
"Why did the system take this action?"
```

long after the underlying raw event has expired.

---

# 62. Benchmark Data Retention

Benchmark datasets should preserve:

- raw measurements;
- configuration;
- environment;
- code commit;
- experiment ID;
- derived results.

This enables reproducibility.

---

# 63. Data Lifecycle

Generic evidence lifecycle:

```text
CREATED
   ↓
VALIDATING
   ↓
ACCEPTED
   ↓
ACTIVE
   ↓
EXPIRED
   ↓
ARCHIVED / DELETED
```

Historical audit records may instead follow:

```text
CREATED
   ↓
SEALED
   ↓
RETAINED
```

---

# 64. Deletion Rules

Deleting evidence must not silently break audit relationships.

Where an object is removed:

```text
reference becomes:
EXPIRED
REDACTED
DELETED
UNAVAILABLE
```

depending on policy.

---

# 65. Schema Versioning

Every top-level object should include:

```text
schema_version
```

Example:

```text
Evidence 1.0
Evidence 1.1
Evidence 2.0
```

---

# 66. Schema Compatibility

Minor version changes should preferably be backward compatible.

Major versions may introduce breaking changes.

The protocol message must also specify the protocol version as defined in DOC-09.

---

# 67. Event-to-Evidence Cardinality

Possible relationships:

```text
1 event → 1 evidence

multiple events → 1 evidence

1 evidence → multiple assertions
```

The system should not assume:

```text
1 event = 1 assertion
```

---

# 68. Assertion-to-Action Cardinality

Possible:

```text
1 assertion → 0 actions
1 assertion → 1 action
multiple assertions → 1 action
1 assertion → multiple scoped actions
```

All actions must be independently authorized.

---

# 69. Action-to-Result Cardinality

Recommended:

```text
1 action → 1 final result
```

but multiple internal execution attempts may occur.

Track retries separately.

---

# 70. Audit Correlation Cardinality

A single security incident may generate:

```text
many events
many evidence objects
many assertions
several actions
several audit records
```

Use `correlation_id` to group them without collapsing their individual histories.

---

# 71. Data Model Example — Complete Incident

```text
evt-123
  │
  ├──> ev-01
  │
evt-124
  │
  └──> ev-01
             │
             ▼
          asr-77
             │
evt-125 ──> ev-02
             │
             └──────┐
                    ▼
                 corr-9
                    │
                    ▼
                 act-55
                    │
                    ▼
                 auth-12
                    │
                    ▼
                 res-31
                    │
                    ▼
                audit-44
```

This graph should be queryable.

---

# 72. Data Query Requirements

The backend should eventually support queries such as:

```text
Find all events for workload X.

Find evidence supporting assertion Y.

Find all assertions that contributed to action Z.

Find actions executed under policy version P.

Find failed action executions.

Find evidence produced by node N.

Find state changes during experiment E.
```

---

# 73. Dashboard Data Model

The dashboard should consume derived views rather than directly exposing raw internal storage where possible.

Suggested views:

```text
NodeView
IncidentView
AssertionView
ActionView
PolicyView
TopologyView
PerformanceView
AuditView
```

---

# 74. Incident View

An incident view can expose:

```text
correlation_id
severity
current_state
affected workload
affected nodes
supporting assertions
actions
timeline
```

---

# 75. Timeline Representation

A security timeline should represent:

```text
12:01:03.123 event
12:01:03.140 evidence created
12:01:03.200 assertion created
12:01:03.310 peer received assertion
12:01:03.500 action proposed
12:01:03.620 authorized
12:01:03.700 enforced
```

This will be valuable for the Level-3 demonstration.

---

# 76. Data Integrity Test Requirements

Every security object class must have tests for:

- serialization;
- deserialization;
- required field validation;
- schema version;
- canonical hashing;
- signature binding where applicable;
- malformed input;
- duplicate object handling.

---

# 77. Data Privacy Test Requirements

Verify that distributed evidence does not accidentally expose:

- secret values;
- private keys;
- real credentials;
- unnecessary process arguments;
- confidential application content.

The test environment should use synthetic sensitive values.

---

# 78. Storage Backends

The initial implementation can use:

```text
SQLite
```

for local development.

Alternative later:

```text
PostgreSQL
```

for multi-node experimentation if needed.

A raw event stream may remain in-memory/ring-buffer based.

The database should not be a mandatory distributed consensus system.

---

# 79. Storage Separation

Logical stores:

```text
Event Store
Evidence Store
State Store
Action Store
Audit Store
Experiment Store
```

The first implementation may physically combine them into one database while keeping schemas/logical boundaries separate.

---

# 80. Database Integrity

Database records should not be treated as cryptographically trustworthy merely because a database says they exist.

Security-sensitive records may additionally use:

- content hashes;
- signatures;
- append-only records;
- state roots.

---

# 81. State vs History

Important distinction:

```text
Current security state
```

answers:

> What is true now?

Whereas:

```text
Audit/history
```

answers:

> What happened?

Do not reconstruct the entire current state solely from an unbounded audit table unless explicitly designed for event sourcing.

---

# 82. Event Sourcing Decision Gate

A full event-sourced architecture is not required initially.

Evaluate only if it becomes useful for:

- replaying experiments;
- forensic reconstruction;
- deterministic testing.

Otherwise a simpler state + audit model is preferable.

---

# 83. Caching

Potential caches:

```text
peer identity cache
replay cache
policy cache
assertion deduplication cache
authorization cache
```

Caches must have explicit expiry/invalidating behavior.

Security-sensitive stale cache state must not silently override current authorization.

---

# 84. Replay Cache Data

Minimum:

```text
message_id
sender_id
sequence
received_at
expiry
```

Avoid storing full messages unnecessarily.

---

# 85. Data-Consistency Categories

Every object should be assigned a consistency requirement:

```text
EVENTUAL
BOUNDED_STALENESS
STRONG
LOCAL_ONLY
IMMUTABLE_HISTORY
```

Examples:

```text
raw observations → LOCAL_ONLY
security indicators → EVENTUAL
global authorization → STRONG candidate
audit → IMMUTABLE_HISTORY
metrics → EVENTUAL
```

The exact classification may evolve.

---

# 86. This Classification Drives Distributed Design

Instead of saying:

> "Use CRDT everywhere."

We ask:

```text
What consistency does this object actually need?
```

Then choose:

```text
CRDT
gossip
state replication
quorum
consensus
local-only storage
```

accordingly.

This is a major architectural decision principle for K-MeshShield.

---

# 87. Data Schema Decision Gates

Before Level-3 protocol freeze, decide:

### DG-01

Canonical serialization format.

### DG-02

Cryptographic hash.

### DG-03

Signature algorithm.

### DG-04

Persistent storage.

### DG-05

State-version semantics.

### DG-06

Event retention.

### DG-07

Evidence schema version.

### DG-08

Policy representation.

---

# 88. Recommended Initial Serialization

For Level 1–2:

```text
JSON
```

Reason:

- human-readable;
- easy debugging;
- easy dashboard integration;
- easy experiment inspection.

For Level 4:

Benchmark:

```text
JSON
vs
binary schema
```

and choose based on measured need.

---

# 89. Recommended Initial Database

For Level 1:

```text
SQLite
```

For Level 2:

```text
SQLite per node
```

For Level 4:

evaluate:

```text
PostgreSQL
```

or another appropriate backend if the workload justifies it.

---

# 90. Recommended Initial Hash

A modern cryptographic hash should be selected and standardized early.

The implementation decision record should consider:

```text
SHA-256
BLAKE3
```

based on:

- Rust support;
- portability;
- interoperability;
- benchmark results;
- ecosystem maturity.

Do not use non-cryptographic hashes for integrity/security decisions.

---

# 91. Recommended Initial Signature

For the first implementation:

```text
Ed25519
```

is a practical candidate for node identity and message signatures, subject to the final cryptographic review and implementation ecosystem.

---

# 92. Secret Material

Private keys must:

- never be logged;
- never be transmitted as normal evidence;
- have restricted filesystem permissions;
- be excluded from repositories;
- use secure configuration mechanisms where practical.

The Level-3 demo may use locally generated test keys.

Level 4 should document key lifecycle more rigorously.

---

# 93. Synthetic Data Requirement

All demonstration sensitive data should be synthetic.

Examples:

```text
test-token
demo-secret
fake-api-key
synthetic-user
```

Never design demonstrations around real credentials.

---

# 94. Schema Documentation Format

Each production schema should eventually exist in a machine-readable form:

```text
schemas/
├── node/
├── events/
├── evidence/
├── assertions/
├── policies/
├── actions/
├── audit/
├── state/
└── experiments/
```

Formats can be:

```text
JSON Schema
Protobuf
Serde models
```

or the final chosen representation.

---

# 95. Rust Representation

Suggested initial pattern:

```rust
struct EvidenceObject {
    evidence_id: EvidenceId,
    schema_version: SchemaVersion,
    producer_node_id: NodeId,
    created_at: Timestamp,
    evidence_type: EvidenceType,
    subject: SubjectRef,
    source_events: Vec<EventId>,
    confidence: Confidence,
    severity: Severity,
    content_hash: ContentHash,
}
```

This is illustrative and not a final implementation contract.

---

# 96. Validation Layers

Data validation should operate in stages:

```text
1. Syntax
2. Schema
3. Required fields
4. Type validation
5. Referential validation
6. Freshness
7. Cryptographic integrity
8. Authorization semantics
```

Do not combine all validation into one opaque function.

---

# 97. Referential Integrity

Examples:

```text
Evidence → source event must exist or be explicitly marked unavailable.

Assertion → evidence references must resolve or be verifiably external.

Action → assertion/correlation references must exist.

Result → action must exist.

Authorization → action must exist.

Audit → referenced security objects must be resolvable.
```

---

# 98. Handling Missing References

A missing historical reference should produce explicit state:

```text
REFERENCE_UNAVAILABLE
```

not:

```text
silently ignored
```

This preserves audit honesty.

---

# 99. Supersession

When an object is corrected:

```text
old assertion
    ↓
SUPERSEDED_BY
    ↓
new assertion
```

Do not modify the old object as though it always had the new value.

---

# 100. Contradiction

If nodes disagree:

```text
assertion A
   ↕
CONTRADICTS
   ↕
assertion B
```

Both should remain historically available.

The decision engine determines what to do.

---

# 101. Object Immutability

Recommended immutable after issuance:

```text
NodeIdentity
EvidenceObject
SecurityAssertion
ActionAuthorization
EnforcementResult
AuditEvent
ExperimentRun result
BenchmarkRecord
```

Mutable/current-state objects:

```text
PeerMembership
SecurityState
Policy status
Node runtime status
```

Mutations should create audit trails when security-relevant.

---

# 102. Data Integrity Chain

The target integrity relationship is:

```text
Raw Observation
     │
     ▼
Normalized Event
     │
     ▼
Evidence Hash
     │
     ▼
Assertion Hash
     │
     ▼
Action Reference
     │
     ▼
Authorization Reference
     │
     ▼
Result Reference
     │
     ▼
Audit Record
```

This does not mean every object must cryptographically embed every previous object.

References + hashes should be sufficient where appropriate.

---

# 103. Data Security Invariants

## DATA-INV-001

A security object ID must not be reused.

## DATA-INV-002

Historical evidence content cannot be silently mutated.

## DATA-INV-003

A security action must reference a valid action context.

## DATA-INV-004

An enforcement result must reference an existing action.

## DATA-INV-005

A rejected assertion cannot be treated as accepted evidence for a high-impact action.

## DATA-INV-006

A stale policy cannot overwrite an active policy without explicit authorization.

## DATA-INV-007

Secrets must not appear in distributed evidence.

## DATA-INV-008

A replayed object must not create a new security effect.

## DATA-INV-009

Missing references must be explicit.

## DATA-INV-010

Schema version must be validated before security interpretation.

---

# 104. Data Validation Test Matrix

| Object | Syntax | Schema | Hash | Signature | Freshness | Reference checks |
|---|---:|---:|---:|---:|---:|---:|
| NodeIdentity | Yes | Yes | Optional | Yes | Yes | No |
| Event | Yes | Yes | Optional | Local | Yes | Yes |
| Evidence | Yes | Yes | Yes | Yes | Yes | Yes |
| Assertion | Yes | Yes | Yes | Yes | Yes | Yes |
| Policy | Yes | Yes | Yes | Yes | Yes | Yes |
| Action | Yes | Yes | Yes | Yes | Yes | Yes |
| Authorization | Yes | Yes | Yes | Yes | Yes | Yes |
| Result | Yes | Yes | Yes | Yes | Yes | Yes |
| Audit | Yes | Yes | Yes | Yes | Context-dependent | Yes |
| StateDelta | Yes | Yes | Yes | Yes | Yes | Yes |

---

# 105. Data Volume Model

K-MeshShield should distinguish:

```text
High-volume:
raw observations, telemetry

Medium-volume:
normalized events, evidence

Low-volume:
assertions, actions, authorizations, audits
```

This affects storage design and distributed propagation.

---

# 106. Backpressure

If event volume exceeds processing capacity:

```text
Raw event buffer
      ↓
backpressure
      ↓
prioritize security-relevant events
      ↓
bounded loss for lower-value telemetry
```

The system must explicitly record when event loss occurs.

Security claims must not silently assume that all observations were processed if the system was overloaded.

---

# 107. Event Loss Record

If events are dropped:

```json
{
  "event_type": "EVENT_DROP_SUMMARY",
  "reason": "BUFFER_LIMIT",
  "count": 120,
  "start_time": "...",
  "end_time": "..."
}
```

This is important for experiment interpretation.

---

# 108. Evidence Compression

When multiple related low-level events are aggregated into one evidence object, preserve:

```text
event count
event types
time range
representative references
source node
aggregation method
```

Example:

```json
{
  "aggregation": {
    "method": "RULE_CORRELATION_V1",
    "source_event_count": 17,
    "time_window_ms": 820
  }
}
```

---

# 109. Distributed Evidence Storage

A remote node should not necessarily persist another node's full raw evidence.

Preferred distributed representation:

```text
assertion
+
evidence metadata
+
hash
+
reference
```

Full raw data can remain at the origin unless needed and authorized.

---

# 110. Data Exposure Principle

The security mesh should exchange:

```text
minimum sufficient evidence
```

rather than:

```text
maximum available telemetry
```

This supports:

- privacy;
- bandwidth efficiency;
- compartmentalization;
- reduced attack surface.

---

# 111. Experiment/Production Separation

The schema must distinguish:

```text
production/security state
```

from:

```text
experiment metadata
```

A benchmark run should not accidentally modify production audit semantics.

Use explicit:

```text
environment_id
experiment_id
run_id
```

for experimental context.

---

# 112. EnvironmentIdentity

Recommended:

```json
{
  "environment_id": "env-03",
  "type": "LAB",
  "architecture_mix": [
    "aarch64",
    "x86_64"
  ],
  "kernel_versions": [
    "6.x"
  ],
  "created_at": "..."
}
```

---

# 113. Benchmark Traceability

Every benchmark should be traceable to:

```text
experiment
configuration
software commit
environment
hardware
raw measurement
derived result
```

This is mandatory for research-grade claims.

---

# 114. Data Migration

If schemas change:

```text
schema 1.0
   ↓
migration
   ↓
schema 1.1
```

Migration scripts must be versioned.

Do not manually edit historical security data.

---

# 115. Data Recovery

After node restart:

```text
persistent current state
+
replay-safe incoming messages
+
state reconciliation
```

must restore the intended security state.

---

# 116. Data Corruption

If stored state fails integrity validation:

```text
detect
   ↓
mark corrupted
   ↓
do not silently trust
   ↓
recover from snapshot/peer/known-good state
   ↓
audit recovery
```

Exact recovery path will depend on Level-4 state architecture.

---

# 117. Storage Failure

A local storage failure must not cause the security agent to silently assume:

```text
no security events exist
```

A safe degraded mode should be defined.

---

# 118. Degraded Data Mode

Potential behavior:

```text
storage unavailable
      ↓
continue bounded local detection
      ↓
retain minimal in-memory security state
      ↓
raise health/degradation event
      ↓
recover persistence
```

The exact policy is implementation-specific.

---

# 119. Data Schema Decision Gates

Before Level-3 freeze:

### DG-D01

Finalize event taxonomy.

### DG-D02

Finalize evidence schema.

### DG-D03

Finalize assertion schema.

### DG-D04

Finalize action schema.

### DG-D05

Finalize audit schema.

### DG-D06

Finalize canonical serialization.

### DG-D07

Finalize hashing/signature representation.

### DG-D08

Finalize local persistence layout.

---

# 120. Level-3 Minimum Data Model

Level 3 must support at minimum:

```text
NodeIdentity
RawKernelObservation
NormalizedEvent
EvidenceObject
SecurityAssertion
SecurityPolicy
ActionProposal
ActionAuthorization
EnforcementResult
AuditEvent
```

State synchronization can remain limited to the required operational subset.

---

# 121. Level-4 Data Model Expansion

Add:

```text
PeerMembership
TrustObservation
StateSnapshot
StateDelta
ExperimentRun
BenchmarkRecord
ErrorRecord
```

and stronger storage/integrity mechanisms.

---

# 122. Level-5 Research Data Model

Potential additions:

```text
ByzantineEvidenceVote
QuorumCertificate
TrustTransition
FederationMembership
FormalInvariantCheck
ProofReference
CrossClusterAssertion
```

These are optional research extensions.

---

# 123. Data Model Non-Goals

The K-MeshShield schema is not intended to become:

- a complete SIEM schema;
- a universal threat-intelligence standard;
- a replacement for Kubernetes API objects;
- a full application tracing standard;
- a general-purpose log database.

It should remain focused on distributed runtime-security decisions.

---

# 124. Recommended Repository Structure

```text
schemas/
├── node/
│   ├── identity.schema.json
│   └── membership.schema.json
│
├── events/
│   ├── raw-observation.schema.json
│   └── normalized-event.schema.json
│
├── evidence/
│   └── evidence-object.schema.json
│
├── assertions/
│   └── security-assertion.schema.json
│
├── policy/
│   └── policy.schema.json
│
├── actions/
│   ├── proposal.schema.json
│   ├── authorization.schema.json
│   └── result.schema.json
│
├── audit/
│   └── audit-event.schema.json
│
├── state/
│   ├── snapshot.schema.json
│   └── delta.schema.json
│
└── experiments/
    ├── experiment.schema.json
    └── benchmark.schema.json
```

---

# 125. Data Testing Strategy

Each schema should have:

```text
valid examples
invalid examples
boundary examples
old-version examples
future-version examples
malicious examples
```

Example:

```text
tests/schemas/evidence/
├── valid_basic.json
├── valid_multiple_events.json
├── invalid_missing_id.json
├── invalid_bad_hash.json
├── invalid_expired.json
├── malicious_oversized.json
```

---

# 126. Data Fuzzing Strategy

Fuzz:

```text
JSON parsing
schema fields
identifiers
timestamps
numeric confidence
arrays/references
hash strings
policy rules
action targets
```

The parser must not panic or crash on malformed input.

---

# 127. Data Metrics

Monitor:

```text
events_created_total
events_dropped_total
evidence_created_total
assertions_created_total
assertions_rejected_total
actions_created_total
actions_authorized_total
actions_denied_total
audit_records_total
state_deltas_total
state_reconciliations_total
```

Data quality:

```text
invalid_object_total
missing_reference_total
schema_version_mismatch_total
hash_mismatch_total
```

---

# 128. Research Use of the Data Model

The data model enables experiments around:

```text
evidence compression
evidence independence
distributed confidence
state convergence
trust evolution
action latency
audit completeness
```

It therefore acts as a research instrument, not merely a storage format.

---

# 129. Important Experimental Requirement

Whenever K-MeshShield changes a schema or object relationship that could affect measurements:

```text
increment schema version
record implementation commit
rerun affected experiments
```

Otherwise benchmark comparisons may become invalid.

---

# 130. Data Model Completion Criteria

DOC-10 is considered implementation-ready when:

1. mandatory object classes are implemented;
2. schemas validate expected examples;
3. IDs are generated safely;
4. object relationships are enforceable;
5. security-sensitive objects can be hashed;
6. signed objects can be verified;
7. references are traceable;
8. retention behavior is defined;
9. malformed objects are rejected;
10. Level-3 data flow can be reconstructed end-to-end.

---

# 131. Final Data Lineage

The canonical K-MeshShield lineage is:

```text
┌─────────────────────┐
│ Linux Kernel        │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Raw Observation     │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Normalized Event    │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Evidence Object     │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Security Assertion  │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Correlation Context │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Action Proposal     │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Authorization       │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Enforcement Result  │
└──────────┬──────────┘
           │
           ▼
┌─────────────────────┐
│ Audit Record        │
└─────────────────────┘
```

The data model must preserve this chain without collapsing distinct concepts into one object.

---

# 132. Final Principle

The core data-model rule is:

> **Every important security decision must be traceable to the evidence that caused it, the policy that permitted it, the authority that approved it, and the enforcement result that actually occurred.**

That traceability is required for:

- security;
- debugging;
- evaluation;
- benchmarking;
- research;
- future production hardening.