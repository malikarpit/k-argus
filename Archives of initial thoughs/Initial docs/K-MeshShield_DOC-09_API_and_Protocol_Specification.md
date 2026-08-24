# K-MeshShield — DOC-09
## API & Protocol Specification

**Document ID:** KM-DOC-09  
**Project:** K-MeshShield  
**Status:** Protocol Baseline  
**Format:** Markdown  
**Audience:** Project Coordinator, Systems/Security Developers, Distributed-Systems Developers, Test Engineers, Research Supervisor  
**Depends On:** DOC-01 through DOC-08  
**Primary Purpose:** Define the externally visible APIs, node-to-node protocol, message contracts, security assertions, action requests, acknowledgements, sequencing, replay protection, error handling, and protocol state transitions.

---

# 1. Purpose

DOC-09 defines how K-MeshShield components communicate.

The document sits between:

```text
System Architecture
        ↓
Component responsibilities
        ↓
THIS DOCUMENT
        ↓
Concrete protocol/API behavior
        ↓
Implementation
```

The protocol must make the following distinctions explicit:

1. **Observation** is not the same as **evidence**.
2. **Evidence** is not the same as **assertion**.
3. **Assertion** is not the same as **authorization**.
4. **Authorization** is not the same as **enforcement**.
5. **Enforcement** is not the same as **successful containment**.

The protocol therefore models the security pipeline as:

```text
Kernel Observation
      ↓
Normalized Event
      ↓
Evidence
      ↓
Security Assertion
      ↓
Distributed Evaluation
      ↓
Action Proposal
      ↓
Action Authorization
      ↓
Enforcement Command
      ↓
Enforcement Result
      ↓
Audit Record
```

This separation is a foundational design requirement.

---

# 2. Protocol Design Principles

## P-001 — Explicit trust boundaries

Every message must have a defined sender identity and message purpose.

---

## P-002 — Least authority

Receiving a message does not automatically grant authority to execute the operation described by that message.

---

## P-003 — Fail safely

Malformed, unauthenticated, expired, replayed, or unauthorized messages must fail closed for high-impact operations.

---

## P-004 — Deterministic validation

A node should be able to determine whether a message is syntactically and cryptographically valid without relying on dashboard logic or human interpretation.

---

## P-005 — Idempotent high-impact operations

Retries must not produce repeated destructive actions.

---

## P-006 — Replay resistance

Historical messages must not be reusable to trigger a new security action.

---

## P-007 — Versioned contracts

Messages and APIs must carry protocol/schema version information.

---

## P-008 — Bounded payloads

Messages must have explicit maximum sizes to limit memory-exhaustion attacks.

---

## P-009 — Auditability

Every security-relevant protocol transition must produce an auditable identifier.

---

## P-010 — Extensibility

The protocol must permit new evidence types and action types without requiring a redesign of the entire wire format.

---

# 3. Protocol Scope

The protocol has four communication planes.

```text
┌──────────────────────────────────────────────────────┐
│                 K-MeshShield                         │
├──────────────────────────────────────────────────────┤
│ 1. Local Security Plane                              │
│    eBPF ↔ Agent                                      │
│                                                      │
│ 2. Node Mesh Plane                                   │
│    Agent ↔ Agent                                     │
│                                                      │
│ 3. Control/API Plane                                 │
│    Dashboard/API ↔ Agent/Coordinator                 │
│                                                      │
│ 4. Audit/Telemetry Plane                             │
│    Agent → local/centralized observability            │
└──────────────────────────────────────────────────────┘
```

The first implementation may combine some services into one process, but the logical boundaries remain distinct.

---

# 4. Communication Actors

## 4.1 Kernel/eBPF subsystem

Produces low-level observations.

It is not a trusted distributed authority.

---

## 4.2 K-MeshShield Agent

Primary node-resident component.

Responsibilities:

- ingest observations;
- normalize events;
- correlate local events;
- generate evidence;
- generate assertions;
- validate peer messages;
- maintain local security state;
- request or execute permitted actions;
- produce audit records.

---

## 4.3 Peer Agent

A remote K-MeshShield node participating in the security mesh.

---

## 4.4 Policy/Decision Engine

Determines whether an observation or distributed assertion satisfies a configured response rule.

It may initially be part of the local agent.

---

## 4.5 Dashboard/API Client

Provides human or automation-facing access to:

- status;
- evidence;
- policy;
- node state;
- action history;
- metrics.

It does not directly bypass agent authorization.

---

## 4.6 Test/Attack Harness

Produces controlled test events and network conditions.

It is not part of the production trust domain.

---

# 5. Node Identity

Each K-MeshShield node must have a stable logical identity.

Recommended initial structure:

```text
node_id
identity_version
public_key
key_algorithm
created_at
status
```

Example:

```json
{
  "node_id": "km-node-01",
  "identity_version": 1,
  "key_algorithm": "Ed25519",
  "public_key": "<encoded-public-key>",
  "created_at": "2026-01-01T00:00:00Z",
  "status": "active"
}
```

The exact serialization format may be JSON during early development and moved to a binary schema later.

---

# 6. Identity vs Trust

The protocol must explicitly separate:

```text
Authentication:
"Who sent this?"

Trust:
"How much authority should this sender receive?"

```

A valid signature proves possession of the corresponding signing key under the configured cryptographic model.

It does not prove:

- that the node is uncompromised;
- that the evidence is truthful;
- that the node should trigger a global action;
- that the requested action is permitted.

This distinction is mandatory.

---

# 7. Peer Enrollment

A node may participate in the mesh only after enrollment under the configured trust model.

## Enrollment sequence

```text
New Node
   │
   │ enrollment request
   ▼
Enrollment Authority / Existing Mesh
   │
   │ identity validation
   ▼
Peer Admission Decision
   │
   ▼
Peer Credentials / Membership
   │
   ▼
Secure Session
```

The first prototype may use an explicitly configured static peer list.

Dynamic enrollment is a Level-4/extension capability unless it is required earlier.

---

# 8. Secure Transport

The protocol requires an authenticated transport between agents.

Candidate implementations:

```text
TLS 1.3 / mTLS
or
QUIC with authenticated peer identity
```

The final choice is governed by DOC-07 decision gates.

The application-layer protocol must not assume that transport authentication alone is sufficient for message authorization.

---

# 9. Session Lifecycle

A peer session has the logical states:

```text
DISCONNECTED
    ↓
CONNECTING
    ↓
AUTHENTICATING
    ↓
AUTHENTICATED
    ↓
ACTIVE
    ↓
DEGRADED
    ↓
DISCONNECTING
    ↓
DISCONNECTED
```

Possible failure:

```text
AUTHENTICATING
      ↓
AUTH_FAILED
      ↓
DISCONNECTED
```

A node in `AUTH_FAILED` must not process high-impact peer commands.

---

# 10. Session Handshake

Recommended sequence:

```text
Node A                        Node B
  │                             │
  │ ---- HELLO ---------------->│
  │                             │
  │ <--- HELLO_ACK -------------│
  │                             │
  │ ---- AUTH ----------------->│
  │                             │
  │ <--- AUTH_ACK --------------│
  │                             │
  │ ---- SESSION_READY -------->│
  │                             │
  │ <--- SESSION_READY_ACK -----│
  │                             │
  │====== ACTIVE SESSION =======│
```

The final cryptographic handshake details depend on the selected transport.

---

# 11. Protocol Envelope

Every application-layer message should use a common envelope.

Recommended logical schema:

```json
{
  "protocol_version": "1.0",
  "message_type": "SECURITY_ASSERTION",
  "message_id": "msg-...",
  "sender_node_id": "km-node-01",
  "recipient_node_id": "km-node-02",
  "created_at": "2026-08-23T12:00:00Z",
  "expires_at": "2026-08-23T12:01:00Z",
  "sequence": 1042,
  "correlation_id": "corr-...",
  "payload_hash": "<hash>",
  "payload": {},
  "signature": "<signature>"
}
```

The precise field encoding may change during implementation, but the semantic requirements should remain.

---

# 12. Mandatory Envelope Fields

## `protocol_version`

Identifies the protocol contract.

---

## `message_type`

Identifies the payload schema.

---

## `message_id`

Globally unique within the relevant identity scope.

Used for:

- deduplication;
- audit;
- replay detection;
- correlation.

---

## `sender_node_id`

Identifies the sender.

---

## `recipient_node_id`

May be:

- a specific node;
- a logical group;
- broadcast scope;
- mesh scope.

Broadcast semantics must be explicit.

---

## `created_at`

Used as part of freshness validation.

It must not be the sole replay protection mechanism.

---

## `expires_at`

Defines message validity window when applicable.

---

## `sequence`

Monotonic sequence associated with the sender/session or protocol stream.

The exact sequencing scope must be specified during implementation.

---

## `correlation_id`

Associates related protocol messages and actions.

Example:

```text
security assertion
   ↓
action proposal
   ↓
authorization
   ↓
enforcement result
```

All may share a correlation identifier.

---

## `payload_hash`

Integrity binding between envelope and payload.

---

## `signature`

Cryptographic authentication/integrity field.

---

# 13. Message Types

Initial protocol family:

```text
NODE_HELLO
NODE_HELLO_ACK
NODE_AUTH
NODE_AUTH_ACK
SESSION_READY
SESSION_READY_ACK

HEARTBEAT
HEARTBEAT_ACK

EVIDENCE_REPORT
SECURITY_ASSERTION
ASSERTION_ACK
ASSERTION_REJECT

STATE_DIGEST_REQUEST
STATE_DIGEST_RESPONSE
STATE_DELTA

ACTION_PROPOSAL
ACTION_ACK
ACTION_REJECT
ACTION_AUTHORIZATION
ACTION_EXECUTE
ACTION_RESULT

POLICY_UPDATE
POLICY_ACK

NODE_STATUS
RESYNC_REQUEST
RESYNC_RESPONSE

ERROR
```

The implementation may begin with a smaller subset.

---

# 14. Message Priority Classes

Security messages should have explicit priority.

## Priority P0 — Safety critical

Examples:

```text
local enforcement result
high-confidence containment state
critical peer compromise signal
```

---

## Priority P1 — Security operational

Examples:

```text
security assertion
evidence report
action proposal
policy update
```

---

## Priority P2 — State synchronization

Examples:

```text
state digest
state delta
peer status
```

---

## Priority P3 — Observability

Examples:

```text
metrics
debug events
telemetry
```

A P3 flood must not prevent P0/P1 processing.

---

# 15. EVIDENCE_REPORT

Purpose:

> Send structured observations or correlated evidence from one node to another.

Example logical payload:

```json
{
  "evidence_id": "ev-1038",
  "source_node_id": "km-node-01",
  "evidence_type": "PROCESS_NETWORK_CHAIN",
  "observed_at": "2026-08-23T12:00:03Z",
  "subject": {
    "workload_id": "frontend",
    "process_id": 3812
  },
  "observations": [
    {
      "type": "UNEXPECTED_EXECUTION",
      "value": "/bin/sh"
    },
    {
      "type": "SENSITIVE_TEST_TOKEN_ACCESS",
      "value": "/var/run/secrets/kmesh-test-token"
    },
    {
      "type": "UNEXPECTED_CONNECTION",
      "value": "10.20.30.40:443"
    }
  ],
  "evidence_hash": "<hash>"
}
```

The schema must avoid transmitting unnecessary sensitive data.

---

# 16. Evidence Classification

Evidence should carry a type and sensitivity class.

Example:

```text
EVIDENCE_TYPE:
PROCESS_EXECUTION
FILE_ACCESS
NETWORK_CONNECTION
PRIVILEGE_CHANGE
IDENTITY_ANOMALY
AUTHENTICATION_ANOMALY
MULTI_EVENT_CHAIN
NODE_HEALTH_ANOMALY
```

Sensitivity:

```text
PUBLIC
INTERNAL
SECURITY_SENSITIVE
RESTRICTED
```

The system must transmit the minimum information needed for distributed security decisions.

---

# 17. SECURITY_ASSERTION

A security assertion is a higher-level claim derived from evidence.

Example:

```json
{
  "assertion_id": "asr-00017",
  "assertion_type": "POSSIBLE_CREDENTIAL_THEFT",
  "subject": {
    "node_id": "km-node-01",
    "workload_id": "frontend"
  },
  "confidence": 0.94,
  "severity": "HIGH",
  "evidence_refs": [
    "ev-1038",
    "ev-1039",
    "ev-1041"
  ],
  "recommended_action": "LOCAL_QUARANTINE",
  "action_authority": "LOCAL",
  "reason_code": "CORRELATED_RUNTIME_CHAIN"
}
```

Important:

```text
recommended_action
≠
authorized_action
```

The assertion is evidence-bearing input to the decision process.

---

# 18. Assertion Lifecycle

```text
LOCAL_CREATED
      ↓
VALIDATING
      ↓
VALID
      ↓
DISTRIBUTED
      ↓
ACKNOWLEDGED
      ↓
CORRELATED
      ↓
CONSIDERED_FOR_ACTION
      ↓
ACTION_PROPOSED
```

Alternative states:

```text
INVALID
EXPIRED
DUPLICATE
REJECTED
SUPERSEDED
```

---

# 19. ACTION_PROPOSAL

Purpose:

> Request a specific security action based on one or more accepted assertions.

Example:

```json
{
  "action_id": "act-00021",
  "action_type": "QUARANTINE_WORKLOAD",
  "target": {
    "node_id": "km-node-01",
    "workload_id": "frontend"
  },
  "reason_assertions": [
    "asr-00017",
    "asr-00022"
  ],
  "requested_by": "km-node-02",
  "requested_scope": "LOCAL",
  "risk_level": "HIGH"
}
```

---

# 20. Action Classes

Actions are divided into:

## A — Local autonomous

Examples:

```text
BLOCK_PROCESS
BLOCK_NETWORK_DESTINATION
QUARANTINE_LOCAL_WORKLOAD
INCREASE_LOCAL_MONITORING
```

No distributed agreement is necessarily required.

---

## B — Distributed advisory

Examples:

```text
MARK_WORKLOAD_SUSPICIOUS
RAISE_TRUST_RISK
INCREASE_MONITORING
REQUEST_ADDITIONAL_EVIDENCE
```

May propagate through eventually consistent state.

---

## C — Distributed high-impact

Examples:

```text
REVOKE_SHARED_IDENTITY
GLOBAL_QUARANTINE
CLUSTER-WIDE_BLOCK
GLOBAL_POLICY_TRANSITION
```

Require explicit authorization semantics.

---

# 21. Action Authorization

A message requesting an action must be evaluated against:

```text
sender identity
sender authority
action type
target
evidence
policy
current system state
action scope
action freshness
```

Conceptually:

```text
ACTION_PROPOSAL
      ↓
Validate message
      ↓
Validate sender
      ↓
Validate evidence
      ↓
Check authority
      ↓
Check policy
      ↓
Check action freshness
      ↓
Determine:
ALLOW / DENY / DEFER
```

---

# 22. ACTION_EXECUTE

Execution must occur only after the appropriate authorization state exists.

Example:

```json
{
  "action_id": "act-00021",
  "authorization_id": "auth-00013",
  "action_type": "QUARANTINE_WORKLOAD",
  "target": "frontend",
  "policy_version": 17,
  "expires_at": "2026-08-23T12:05:00Z"
}
```

The execution command itself must be authenticated and bound to the specific action identifier.

---

# 23. ACTION_RESULT

After attempting enforcement, the agent returns an explicit result.

Example:

```json
{
  "action_id": "act-00021",
  "result": "SUCCESS",
  "enforcement_type": "NETWORK_QUARANTINE",
  "started_at": "2026-08-23T12:01:01Z",
  "completed_at": "2026-08-23T12:01:01.120Z",
  "details": {
    "policy_version": 17
  }
}
```

Possible results:

```text
SUCCESS
PARTIAL
FAILED
DENIED
EXPIRED
ALREADY_APPLIED
TARGET_NOT_FOUND
UNSUPPORTED
```

`ALREADY_APPLIED` is important for idempotent recovery.

---

# 24. Idempotency

Every high-impact action must have an idempotency key.

Recommended:

```text
idempotency_key = action_id
```

Behavior:

```text
ACTION_EXECUTE(act-21)
       ↓
executed

ACTION_EXECUTE(act-21) again
       ↓
ALREADY_APPLIED
```

No second destructive action occurs.

---

# 25. Replay Protection

Replay defenses operate at multiple levels:

```text
Transport/session
       +
message_id
       +
sequence
       +
created_at/expires_at
       +
action-idempotency
```

The implementation should not rely on only one layer.

---

# 26. Duplicate Handling

If a node receives a previously processed `message_id`:

```text
known + same payload
        ↓
return previous result / idempotent response
```

If:

```text
known message_id + different payload
```

Treat as a security anomaly.

Expected:

```text
reject
audit
possibly raise peer-risk signal
```

---

# 27. Sequence Handling

Sequences must support:

```text
in-order
out-of-order
duplicate
future
stale
```

Example:

```text
Current sequence = 100

98 → stale
99 → possibly replay/stale
100 → duplicate
101 → expected
105 → future gap
```

The implementation must define whether gaps are:

- buffered;
- requested;
- accepted under unordered semantics;
- or rejected.

---

# 28. State Synchronization

Three initial message types:

```text
STATE_DIGEST_REQUEST
STATE_DIGEST_RESPONSE
STATE_DELTA
```

Purpose:

- detect divergence;
- identify missing state;
- support recovery after partition.

The state model must explicitly distinguish:

```text
local-only state
replicated advisory state
strongly authorized global state
```

---

# 29. State Digest

A digest should summarize relevant state without necessarily transmitting the entire state.

Example:

```json
{
  "state_epoch": 17,
  "policy_version": 42,
  "assertion_root": "<hash>",
  "action_root": "<hash>",
  "trust_state_root": "<hash>"
}
```

The exact root structure depends on the final state architecture.

---

# 30. Resynchronization

After reconnection:

```text
RECONNECTED
    ↓
STATE_DIGEST_REQUEST
    ↓
STATE_DIGEST_RESPONSE
    ↓
COMPARE
    ↓
NO DIVERGENCE
OR
STATE_DELTA
    ↓
VALIDATE
    ↓
APPLY
    ↓
NEW DIGEST
```

The node must not automatically execute historical high-impact actions simply because they appear in a synchronization response.

---

# 31. Policy Update Protocol

Policy updates must be versioned.

Example:

```json
{
  "policy_id": "runtime-policy",
  "version": 17,
  "effective_at": "2026-08-23T12:05:00Z",
  "rules": [],
  "scope": "cluster",
  "issuer": "km-authority"
}
```

A policy update must identify:

- issuer;
- version;
- scope;
- effective time;
- expiration if applicable;
- hash;
- authorization.

---

# 32. Policy Version Ordering

Nodes should reject or quarantine stale policy transitions according to the defined policy semantics.

Conceptually:

```text
policy 17
     ↓
policy 18
     ↓
policy 19
```

A replayed update:

```text
policy 18
```

must not silently roll the node backward unless an explicit rollback authorization exists.

---

# 33. Heartbeats

Peers periodically exchange lightweight health information.

Example:

```json
{
  "node_id": "km-node-02",
  "timestamp": "...",
  "sequence": 1920,
  "agent_version": "0.1.0",
  "status": "HEALTHY"
}
```

Heartbeat health is not proof that a node is trustworthy.

It is liveness information.

---

# 34. Error Protocol

Every error should use structured codes.

Recommended categories:

```text
E100 — malformed message
E110 — unsupported protocol version
E120 — authentication failure
E130 — authorization failure
E140 — signature failure
E150 — replay detected
E160 — expired message
E170 — duplicate message
E180 — sequence violation
E190 — invalid payload
E200 — state conflict
E210 — action denied
E220 — enforcement failure
E230 — rate limited
E240 — peer unavailable
E250 — internal error
```

Errors must not leak sensitive internal information.

---

# 35. ERROR Message

Logical form:

```json
{
  "error_code": "E140",
  "message_id": "msg-...",
  "correlation_id": "corr-...",
  "retryable": false,
  "severity": "SECURITY",
  "details": {}
}
```

Human-readable `details` must be carefully constrained.

---

# 36. Retry Policy

Retryable operations:

```text
temporary transport failure
peer unavailable
temporary state synchronization failure
```

Non-retryable examples:

```text
invalid signature
unauthorized action
expired action
invalid schema
```

Automatic retries must use:

- bounded retry count;
- exponential backoff;
- jitter;
- idempotency where applicable.

---

# 37. Rate Limiting

Rate limits are required for:

- evidence reports;
- action proposals;
- state synchronization;
- heartbeat;
- enrollment attempts.

A peer exceeding limits may receive:

```text
E230 — RATE_LIMITED
```

Repeated abusive behavior should be observable to the trust/risk subsystem.

---

# 38. Message Size Limits

Initial conservative limits should be configured for:

```text
heartbeat
evidence
assertion
state delta
action
policy
```

Large evidence should be referenced rather than embedded when practical.

Example:

```text
evidence_ref
artifact_hash
metadata
```

instead of transmitting a large raw artifact.

---

# 39. Large Evidence Handling

K-MeshShield should not become a telemetry transport for arbitrary packet captures or logs.

Preferred:

```text
event summary
+
hash
+
reference
+
minimal necessary metadata
```

If an experiment requires raw data, it should use the dedicated test/telemetry path.

---

# 40. API Plane

The API provides local administration and observation.

Recommended initial endpoints:

```text
GET  /health
GET  /ready
GET  /node
GET  /peers
GET  /events
GET  /evidence
GET  /assertions
GET  /actions
GET  /policies
GET  /metrics

POST /peers
POST /policies
POST /actions/test
POST /experiments/start
```

High-impact administrative endpoints must have explicit authorization and should not be publicly exposed.

---

# 41. API Security

The API must support:

- authentication;
- authorization;
- role separation;
- request validation;
- rate limiting;
- audit logging.

At minimum distinguish:

```text
READ_ONLY
OPERATOR
SECURITY_ADMIN
SYSTEM
```

The exact role set can evolve.

---

# 42. Human API vs Mesh API

These are logically different.

```text
Human/API client
       ↓
Control API
       ↓
Agent
```

versus:

```text
Agent
       ↓
Mesh protocol
       ↓
Agent
```

A dashboard/API client must not be able to impersonate a peer simply because it has operator privileges.

---

# 43. Audit Event Schema

Every protocol-security transition should generate an audit event.

Example:

```json
{
  "audit_id": "audit-001",
  "timestamp": "...",
  "actor": "km-node-02",
  "event_type": "ACTION_AUTHORIZED",
  "object_id": "act-00021",
  "result": "ALLOW",
  "reason": "QUORUM_POLICY_1"
}
```

---

# 44. Correlation Model

A major security event should have a chain:

```text
event_id
   ↓
evidence_id
   ↓
assertion_id
   ↓
action_id
   ↓
authorization_id
   ↓
enforcement_result
   ↓
audit_id
```

This creates traceability from:

```text
kernel event
```

to:

```text
actual security effect
```

---

# 45. Example Complete Transaction

## Phase 1 — Observation

```text
frontend executes /bin/sh
```

---

## Phase 2 — Evidence

```text
ev-101
```

---

## Phase 3 — Assertion

```text
asr-201
POSSIBLE_RUNTIME_COMPROMISE
confidence=0.90
```

---

## Phase 4 — Distribution

```text
Node A → Node B
Node A → Node C
```

---

## Phase 5 — Correlation

Node B contributes:

```text
authentication anomaly
```

Node C contributes:

```text
unexpected network behavior
```

---

## Phase 6 — Action proposal

```text
act-301
QUARANTINE_WORKLOAD
```

---

## Phase 7 — Authorization

```text
auth-401
ALLOW
```

---

## Phase 8 — Execution

```text
Node A applies quarantine
```

---

## Phase 9 — Result

```text
act-301 → SUCCESS
```

---

## Phase 10 — Audit

```text
audit-501
```

Complete chain:

```text
EVENT
  ↓
EVIDENCE
  ↓
ASSERTION
  ↓
CORRELATION
  ↓
ACTION
  ↓
AUTHORIZATION
  ↓
ENFORCEMENT
  ↓
AUDIT
```

---

# 46. Protocol State Machine

A security assertion can be modeled as:

```text
CREATED
  │
  ▼
SIGNED
  │
  ▼
SENT
  │
  ├──> DELIVERY_FAILED
  │
  ▼
RECEIVED
  │
  ▼
VALIDATED
  │
  ├──> INVALID
  ├──> REPLAY
  ├──> EXPIRED
  └──> DUPLICATE
  │
  ▼
ACCEPTED
  │
  ▼
CORRELATED
  │
  ├──> NO_ACTION
  │
  ▼
ACTION_PROPOSED
  │
  ▼
AUTHORIZED
  │
  ▼
EXECUTED
  │
  ▼
RESULT_RECORDED
```

---

# 47. Action State Machine

```text
PROPOSED
   ↓
VALIDATING
   ↓
AUTHORIZED
   ├──> DENIED
   └──> EXPIRED
   ↓
EXECUTING
   ↓
SUCCESS
   ├──> PARTIAL
   └──> FAILED
```

Duplicate:

```text
RECEIVED AGAIN
       ↓
ALREADY_APPLIED
```

---

# 48. Local Emergency Action Path

Local high-confidence threats must not depend on mesh round trips.

```text
Kernel event
     ↓
Local detector
     ↓
Local policy
     ↓
Immediate enforcement
     ↓
Evidence generated
     ↓
Distributed notification
```

Not:

```text
Kernel event
     ↓
Network
     ↓
Peer agreement
     ↓
Local enforcement
```

This distinction is essential for response latency and availability.

---

# 49. Distributed High-Impact Action Path

When the action scope is global:

```text
Evidence
   ↓
Assertion
   ↓
Distributed validation
   ↓
Authorization rule
   ↓
Action proposal
   ↓
Required agreement
   ↓
Action authorization
   ↓
Execution
```

The exact agreement method is intentionally deferred to the decision gates defined in earlier architecture documents.

---

# 50. Partition Semantics

During a partition, a node must know:

```text
Is this action local?
Is this action advisory?
Is this action global?
```

Recommended default:

```text
LOCAL HIGH-CONFIDENCE RESPONSE
→ allowed

DISTRIBUTED ADVISORY UPDATE
→ locally record + propagate when possible

GLOBAL HIGH-IMPACT ACTION
→ require configured authority condition
```

The system must not assume that a partition automatically grants nodes broader authority.

---

# 51. Reconnection Semantics

When a peer reconnects:

```text
handshake
  ↓
identity validation
  ↓
state digest exchange
  ↓
divergence assessment
  ↓
synchronization
  ↓
post-sync validation
```

Historical evidence may be synchronized.

Historical high-impact actions must not automatically be re-executed.

---

# 52. Security Assertion Expiry

Not every assertion remains valid indefinitely.

Example:

```text
POSSIBLE_ACTIVE_COMPROMISE
→ short validity window

HISTORICAL_INDICATOR
→ longer reference validity

NODE_CERTIFICATE
→ membership-specific validity
```

The protocol must define semantics per assertion type.

---

# 53. Confidence Semantics

Confidence values are not cryptographic truth.

A value such as:

```text
0.94
```

means:

> The local detection/correlation engine estimates high confidence under its configured model.

It does not mean:

> There is a 94% mathematical probability that the host is compromised.

Documentation must preserve this distinction.

---

# 54. Severity Semantics

Recommended:

```text
INFO
LOW
MEDIUM
HIGH
CRITICAL
```

Severity and confidence are independent.

Example:

```text
HIGH confidence + LOW severity
LOW confidence + CRITICAL potential impact
```

The policy engine may combine them.

---

# 55. Evidence Weighting

For distributed correlation, evidence may have properties such as:

```text
source
freshness
reliability
independence
specificity
severity
```

The research implementation may experiment with evidence weighting later.

The Level-3 system should preferably start with deterministic rules.

---

# 56. Why Deterministic Rules First?

The project needs to prove:

```text
distributed evidence transport
+
trust separation
+
action authorization
```

before introducing machine learning.

Otherwise:

```text
Detection uncertainty
+
distributed uncertainty
+
ML uncertainty
=
difficult-to-debug system
```

ML-assisted correlation is therefore an enhancement, not a Level-3 dependency.

---

# 57. Protocol Versioning

Use:

```text
major.minor
```

Example:

```text
1.0
1.1
2.0
```

Major version:

```text
breaking protocol change
```

Minor version:

```text
backward-compatible addition
```

Nodes must expose supported versions during handshake.

---

# 58. Backward Compatibility

For a prototype:

```text
same-version compatibility
```

is sufficient.

For Level 4:

```text
N and N-1 minor protocol compatibility
```

may be considered.

Do not add backward compatibility machinery before it is required.

---

# 59. Schema Evolution

New fields should be optional unless they alter security semantics.

Security-critical unknown fields should not be silently ignored if their semantics could change authorization.

---

# 60. API Endpoint Behavior

Example:

```text
GET /assertions/{id}
```

Returns:

```json
{
  "assertion_id": "asr-201",
  "status": "ACCEPTED",
  "severity": "HIGH",
  "confidence": 0.94,
  "evidence_refs": ["ev-101", "ev-102"],
  "actions": ["act-301"]
}
```

---

# 61. API Error Behavior

Example:

```http
HTTP 401
```

for failed authentication.

```http
HTTP 403
```

for authenticated but unauthorized operation.

```http
HTTP 404
```

for unknown object.

```http
HTTP 409
```

for a state conflict.

```http
HTTP 422
```

for structurally valid but semantically invalid request.

```http
HTTP 429
```

for rate limiting.

```http
HTTP 500
```

for unexpected internal failure.

Exact framework mapping can be finalized during implementation.

---

# 62. Protocol Testing Requirements

Every message type must have:

### Positive tests

- valid message accepted;
- valid message processed.

### Negative tests

- invalid signature;
- malformed payload;
- wrong recipient;
- expired timestamp;
- bad sequence;
- duplicate;
- replay;
- unauthorized action;
- oversized message.

### Compatibility tests

- expected protocol version;
- unsupported version;
- schema evolution.

---

# 63. Property-Based Testing Candidates

Good candidates:

- envelope parsing;
- canonical serialization;
- message-ID handling;
- replay cache;
- sequence handling;
- state merge logic;
- action idempotency.

Example property:

```text
Applying the same authorized idempotent action twice
must produce the same effective security state as applying it once.
```

---

# 64. Fuzzing Candidates

Protocol parsers should be fuzzed before Level 4 claims.

Targets:

```text
message parser
JSON/Protobuf decoder
envelope validator
signature metadata parser
state-delta parser
policy parser
action parser
```

Malformed network data must not crash the security agent.

---

# 65. Security Logging Rules

Never log:

- private keys;
- raw credentials;
- authentication secrets;
- unnecessary personal information.

Prefer:

```text
hash
identifier
classification
reason code
metadata
```

---

# 66. Observability Fields

Every message-processing log should preferably include:

```text
timestamp
node_id
message_id
message_type
correlation_id
peer_id
validation_result
action_id if applicable
latency
error_code if failed
```

---

# 67. Metrics

Protocol metrics should include:

```text
messages_received_total
messages_sent_total
messages_rejected_total
messages_replayed_total
messages_duplicate_total
signature_failures_total
authorization_denials_total
action_executions_total
action_failures_total
state_sync_total
peer_disconnects_total
peer_reconnects_total
```

Latency metrics:

```text
message_validation_latency
assertion_propagation_latency
action_authorization_latency
enforcement_latency
state_reconciliation_latency
```

---

# 68. Rate-Limit Telemetry

Track:

```text
peer_id
message_type
allowed_rate
observed_rate
rejected_count
```

This can help identify compromised or noisy nodes.

---

# 69. Audit Correlation

A security investigation should be able to query:

```text
action_id
```

and retrieve:

```text
authorization
assertions
evidence
sender
policy
execution result
audit trail
```

This should become one of the final demonstration features.

---

# 70. Example End-to-End API/Protocol Trace

```text
Node A
│
│ EVIDENCE_REPORT
├──────────────────────────────► Node B
│
│ SECURITY_ASSERTION
├──────────────────────────────► Node B
│                               │
│                               ├── validate
│                               ├── correlate
│                               └── state update
│
│ ACTION_PROPOSAL
◄───────────────────────────────┤
│
│ ACTION_AUTHORIZATION
├──────────────────────────────► Node B
│
│ ACTION_EXECUTE
├──────────────────────────────► Node A
│
│ ACTION_RESULT
├──────────────────────────────► Node B
│
│ AUDIT EVENT
└───────────────────────────────► Audit store
```

This exact direction may differ depending on which node is proposing vs authorizing, but the semantic lifecycle remains.

---

# 71. Recommended Initial Protocol Subset for Level 1

Do not implement the entire protocol immediately.

Level 1 minimum:

```text
LOCAL_EVENT
LOCAL_ASSERTION
ACTION_EXECUTE
ACTION_RESULT
AUDIT_EVENT
```

No distributed mesh required.

---

# 72. Recommended Level 2 Protocol Subset

Add:

```text
NODE_HELLO
NODE_AUTH
HEARTBEAT
EVIDENCE_REPORT
SECURITY_ASSERTION
ASSERTION_ACK
ERROR
```

Goal:

```text
real authenticated evidence propagation
```

---

# 73. Recommended Level 3 Protocol Subset

Add:

```text
ACTION_PROPOSAL
ACTION_AUTHORIZATION
ACTION_EXECUTE
ACTION_RESULT

STATE_DIGEST_REQUEST
STATE_DIGEST_RESPONSE
STATE_DELTA

POLICY_UPDATE
POLICY_ACK
```

Goal:

```text
complete distributed security lifecycle
```

---

# 74. Recommended Level 4 Protocol Extensions

Potential:

```text
dynamic enrollment
peer trust updates
CRDT state
quorum/consensus messages
cross-cluster federation
formal state validation
```

Only implement these if justified by experiment or research scope.

---

# 75. Transport Decision Gate

Before freezing implementation, benchmark at least two viable transport choices if practical.

Candidate:

```text
TCP + TLS
QUIC
```

Evaluation:

- implementation complexity;
- connection recovery;
- latency;
- message ordering semantics;
- resource use;
- library maturity;
- debugging ease.

The selected transport should be based on project needs, not on perceived sophistication.

---

# 76. Serialization Decision Gate

Candidates:

```text
JSON
MessagePack
Protobuf
```

For Level 1:

```text
JSON is acceptable
```

because developer visibility is valuable.

For Level 4:

```text
binary serialization may be evaluated
```

if performance or message size becomes a measured bottleneck.

---

# 77. Consensus Decision Gate

The protocol intentionally does not hard-code:

```text
Raft
PBFT
HotStuff
BFT
```

into the initial contract.

First determine:

```text
Which states actually require strong agreement?
```

Then evaluate:

```text
Do we need:
CRDT?
quorum?
leader-based consensus?
BFT?
or a simpler authenticated state machine?
```

This avoids unnecessary complexity.

---

# 78. CRDT Decision Gate

CRDT is appropriate only for state where:

```text
multiple nodes may make concurrent updates
+
eventual convergence is acceptable
```

It is not automatically appropriate for:

```text
irreversible high-impact security actions
```

Those require stronger action semantics.

---

# 79. Distributed Authority Model Decision Gate

Before Level 3 freeze, define:

```text
Who can propose?
Who can approve?
Who can execute?
Who can revoke?
What happens under disagreement?
```

This must be explicit.

---

# 80. Minimum Security Protocol Invariants

The following must always hold.

## INV-001

An unauthenticated node cannot issue authenticated peer actions.

## INV-002

A valid identity does not automatically authorize high-impact actions.

## INV-003

A rejected message cannot change security state.

## INV-004

A replayed high-impact action cannot create a second effective execution.

## INV-005

A stale policy cannot silently overwrite a newer authorized policy.

## INV-006

A partition cannot grant implicit extra authority.

## INV-007

An enforcement result must correspond to a known action ID.

## INV-008

An audit record must preserve the action/evidence correlation chain.

---

# 81. Protocol Threat Catalogue

Protocol-specific threats include:

```text
T-P01 Message forgery
T-P02 Message tampering
T-P03 Replay
T-P04 Duplicate flooding
T-P05 Sequence manipulation
T-P06 Expired-message use
T-P07 Identity impersonation
T-P08 Unauthorized action request
T-P09 False evidence
T-P10 Message amplification
T-P11 Oversized payload
T-P12 State divergence
T-P13 Stale policy replay
T-P14 Session hijacking
T-P15 Peer enrollment abuse
T-P16 Protocol downgrade
T-P17 Parser vulnerability
T-P18 Audit tampering
```

Each must map into DOC-06 threat controls and DOC-08 experiments.

---

# 82. Protocol Security Test Matrix

| Threat | Primary control | Experiment |
|---|---|---|
| Forgery | Signature verification | EXP-05 |
| Tampering | Signature + hash | EXP-05 |
| Replay | Freshness + sequence + idempotency | EXP-05 |
| Impersonation | Authenticated identity | EXP-05 |
| False evidence | Authority separation | EXP-06/09 |
| Flooding | Rate limiting | EXP-09 |
| Oversized payload | Message limits | EXP-09 |
| State divergence | Digest/resync | EXP-07 |
| Stale policy | Versioning | EXP-07 |
| Downgrade | Version negotiation | Protocol tests |
| Parser attack | Validation/fuzzing | Level 4 |
| Audit tampering | Protected audit storage | Level 4 |

---

# 83. Protocol Implementation Modules

Recommended Rust module boundaries:

```text
protocol/
├── envelope.rs
├── message_type.rs
├── serialization.rs
├── version.rs
├── validation.rs
├── replay.rs
├── sequence.rs
├── errors.rs
│
├── identity/
│   ├── node_id.rs
│   ├── keys.rs
│   └── enrollment.rs
│
├── evidence/
│   ├── schema.rs
│   ├── validation.rs
│   └── correlation.rs
│
├── assertion/
│   ├── schema.rs
│   ├── lifecycle.rs
│   └── validation.rs
│
├── action/
│   ├── proposal.rs
│   ├── authorization.rs
│   ├── execution.rs
│   └── result.rs
│
├── state/
│   ├── digest.rs
│   ├── delta.rs
│   └── reconciliation.rs
│
└── api/
    ├── routes.rs
    ├── auth.rs
    └── models.rs
```

Exact module structure may change with repository implementation.

---

# 84. Protocol Library Responsibilities

A shared protocol library should provide:

```text
serialize
deserialize
validate
sign
verify
deduplicate
sequence-check
replay-check
correlate
error-map
```

It should not directly execute arbitrary kernel actions.

That separation keeps protocol parsing and enforcement logic independently testable.

---

# 85. Separation of Concerns

The following must remain logically separate:

```text
Protocol validation
        ≠
Threat detection
        ≠
Decision policy
        ≠
Kernel enforcement
        ≠
Dashboard
```

A dashboard should never be the only component capable of determining whether a message is valid.

---

# 86. API/Protocol Decision Records

Every architecture decision that affects wire behavior should be recorded.

Examples:

```text
ADR-09-01 — Transport choice
ADR-09-02 — Serialization choice
ADR-09-03 — Signature format
ADR-09-04 — Sequence semantics
ADR-09-05 — Replay cache
ADR-09-06 — Action idempotency
ADR-09-07 — State synchronization
ADR-09-08 — Distributed authorization
```

---

# 87. Minimum Level-3 Protocol Acceptance Criteria

The protocol layer passes Level 3 only when:

1. ≥3 real nodes can authenticate.
2. Nodes can exchange signed security assertions.
3. Invalid signatures are rejected.
4. Replay is rejected or safely deduplicated.
5. Assertions can be correlated to actions.
6. High-impact actions require explicit authorization semantics.
7. Actions are idempotent.
8. Action results are returned and audited.
9. A controlled partition/reconnect sequence works.
10. Protocol messages are versioned.
11. malformed messages do not crash the agent.
12. the complete protocol trace is observable.

---

# 88. Level-4 Protocol Acceptance Criteria

Level 4 should additionally demonstrate:

- protocol fuzzing;
- load testing;
- message-rate limiting;
- state reconciliation under faults;
- heterogeneous nodes;
- stronger adversarial tests;
- schema/version handling;
- reproducible protocol benchmarks.

---

# 89. Protocol Performance Metrics

Required:

```text
handshake latency
message validation latency
signature verification latency
serialization latency
deserialization latency
message propagation latency
action authorization latency
state reconciliation latency
```

Resource metrics:

```text
CPU
memory
network bytes
connection count
queue depth
replay-cache size
```

---

# 90. Protocol Limits

The initial implementation must define configurable limits for:

```text
max message size
max evidence observations/message
max assertions/sec/peer
max action proposals/sec/peer
max state-delta size
max concurrent peers
max outstanding requests
max replay-cache size
```

These must be documented and benchmarked.

---

# 91. Final Protocol Principle

The protocol must preserve this security chain:

```text
"Something happened."
        ↓
"What exactly happened?"
        ↓
"Who observed it?"
        ↓
"Can I authenticate the observer?"
        ↓
"Do I trust this evidence enough?"
        ↓
"What action does policy permit?"
        ↓
"Who is authorized to approve it?"
        ↓
"Can the action be executed safely?"
        ↓
"Did enforcement actually succeed?"
        ↓
"Can the complete chain be audited?"
```

K-MeshShield is successful only if these questions can be answered programmatically and audibly.

---

# 92. Final Protocol Summary

The initial K-MeshShield protocol is therefore:

```text
                    K-MESHSHIELD PROTOCOL

Kernel
  │
  ▼
Observation
  │
  ▼
Evidence
  │
  ▼
Assertion
  │
  ├──────────────► Local response
  │
  ▼
Authenticated mesh propagation
  │
  ▼
Peer validation
  │
  ▼
Distributed correlation
  │
  ▼
Action proposal
  │
  ▼
Action authorization
  │
  ▼
Action execution
  │
  ▼
Enforcement result
  │
  ▼
Audit trail
```

The protocol is deliberately designed so that:

```text
Observation ≠ Evidence
Evidence ≠ Trust
Trust ≠ Authority
Authority ≠ Execution
Execution ≠ Success
```

Those distinctions are the foundation on which the later distributed-security research extensions can be built.