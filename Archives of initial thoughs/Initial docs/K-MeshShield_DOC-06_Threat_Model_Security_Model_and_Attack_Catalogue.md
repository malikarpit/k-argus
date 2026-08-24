# K-MeshShield — DOC-06
## Threat Model, Security Model & Attack Catalogue

**Document Type:** Threat Model, Security Architecture, Adversary Analysis, Attack Catalogue, Security Guarantees, and Security Validation Specification  
**Project:** K-MeshShield  
**Status:** Engineering / Research Baseline  
**Parent Document:** DOC-01 — Master Project Specification  
**Related Documents:**  
- DOC-02 — Problem, Necessity & Research Justification  
- DOC-03 — System Requirements & Scope Specification  
- DOC-04 — Multi-Level System Evolution & Deliverable Specification  
- DOC-05 — System Architecture & Technical Design Specification  

---

# 0. Executive Security Statement

K-MeshShield is a distributed runtime-security system in which individual Linux nodes observe local runtime behavior, construct security evidence, exchange authenticated evidence with authorized peers, maintain distributed security context, and perform security actions subject to explicit authority.

The central security problem is not simply whether malicious activity can be detected. The system must also answer a harder question:

> **When security information is distributed between potentially untrusted machines, how can a node determine what information it may trust, what actions it may execute, and what should happen when another node, the network, or the security agent itself is compromised?**

This document therefore treats K-MeshShield as both:

1. a **runtime security system protecting workloads**, and
2. a **distributed system that itself requires protection**.

The second point is critical. A compromised node must not automatically gain the ability to command every other node. A false security assertion must not become a trusted global command. A network partition must not force the local security layer to become blind or inoperative. A replayed message must not be interpreted as a new observation. A legitimate security event must not be converted into an uncontrolled cluster-wide denial of service.

The security architecture therefore uses several distinct concepts:

```text
Observation
    ↓
Evidence
    ↓
Assertion
    ↓
Corroboration / Interpretation
    ↓
Authorized Security Action
    ↓
Enforcement
```

These objects and transitions are deliberately separated.

---

# 1. Security Objectives

## 1.1 Primary Objectives

### SO-001 — Workload Protection

Detect and contain selected malicious or anomalous runtime behavior on Linux hosts.

### SO-002 — Evidence Integrity

Ensure that security evidence received from a node has not been modified in transit and can be associated with an authenticated source.

### SO-003 — Evidence Freshness

Prevent stale or replayed observations from being treated as new security information.

### SO-004 — Action Authorization

Prevent security evidence from being confused with authorization to perform a high-impact action.

### SO-005 — Compromised-Node Resilience

Limit the damage a compromised K-MeshShield node can cause to the rest of the system.

### SO-006 — Partition-Aware Security

Preserve local defensive capability when a node cannot reach some or all peers.

### SO-007 — Auditability

Maintain sufficient provenance to reconstruct why an action occurred.

### SO-008 — Fail-Safe Behavior

Prefer controlled containment, degraded operation, or explicit denial over silent security failure where practical.

### SO-009 — Separation of Privilege

The component that observes a security event should not automatically possess unrestricted authority to execute arbitrary cluster-wide actions.

### SO-010 — Research Measurement

Every major security claim must be associated with an experimentally testable condition.

---

# 2. Security Scope

## 2.1 In-Scope Assets

The following assets are explicitly protected by the core system.

| Asset ID | Asset | Security Importance |
|---|---|---|
| A-01 | Workload process | Primary runtime asset |
| A-02 | Container / sandbox identity | Determines security scope |
| A-03 | Host runtime | Controls multiple workloads |
| A-04 | Service-account or workload credentials | Potential privilege-escalation target |
| A-05 | Network access policy | Controls lateral movement |
| A-06 | Security assertion | Represents distributed security evidence |
| A-07 | Security-state record | Influences future decisions |
| A-08 | Node cryptographic identity | Establishes peer authenticity |
| A-09 | Security policy | Defines permitted actions |
| A-10 | Security action record | Determines containment behavior |
| A-11 | Audit trail | Supports investigation and accountability |
| A-12 | Mesh membership information | Determines trusted communication relationships |

## 2.2 Security-Critical Internal Assets

K-MeshShield must also protect itself.

These include:

- private node keys;
- peer authorization information;
- action authorization state;
- policy configuration;
- replay-protection state;
- evidence sequence state;
- local quarantine state;
- security-state database;
- integrity of the agent binary and configuration;
- eBPF program integrity;
- audit records;
- administrative credentials.

---

# 3. Trust Boundaries

The architecture contains multiple independent trust boundaries.

```text
┌─────────────────────────────────────────────────────────────┐
│                    Host / Workload                         │
│                                                             │
│   Application ── Container ── Namespace ── Host Kernel     │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    Kernel Observation
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                    eBPF Boundary                           │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    Structured Events
                           │
                           ▼
┌─────────────────────────────────────────────────────────────┐
│                  Local Security Agent                      │
│                                                             │
│ Correlation / Assertion / Policy / Action / Identity        │
└──────────────────────────┬──────────────────────────────────┘
                           │
                    Authenticated Mesh
                           │
              ┌────────────┼────────────┐
              ▼            ▼            ▼
           Peer A        Peer B       Peer C
              │            │            │
              └────────────┼────────────┘
                           ▼
                  Distributed Security State
```

## 3.1 Boundary B-01 — Workload to Kernel

A compromised workload may attempt to exploit the host kernel, abuse capabilities, access sensitive paths, or perform unauthorized network behavior.

**Security requirement:** workload behavior must not be trusted simply because it originates locally.

## 3.2 Boundary B-02 — Kernel to Userspace

Events crossing from eBPF into the agent may be incomplete, duplicated, delayed, or high volume.

**Security requirement:** userspace must validate structure and context before converting an event into security evidence.

## 3.3 Boundary B-03 — Agent to Peer

A peer may be malicious, compromised, stale, or impersonated.

**Security requirement:** peer authentication and message integrity are mandatory for distributed evidence exchange.

## 3.4 Boundary B-04 — Evidence to Action

This is one of the most important boundaries.

A validly signed message is not automatically an authorized command.

```text
Signed Evidence ≠ Authorized Action
```

## 3.5 Boundary B-05 — Administrator to System

An administrator may be authorized to change policy, but administrative interfaces themselves become a high-value attack surface.

---

# 4. Adversary Model

The core project assumes an adversary can compromise some portion of the computing environment but does not automatically possess every possible capability.

Threats are separated by capability rather than by attacker identity alone.

---

## 4.1 Adversary A1 — Compromised Workload

### Description

An attacker controls or executes code inside a container, process, VM workload, or application component.

### Example capabilities

The attacker may:

- execute arbitrary code in the workload;
- spawn processes;
- attempt privilege escalation;
- inspect accessible files;
- access workload credentials;
- open network connections;
- perform reconnaissance;
- attempt lateral movement;
- exploit allowed application functionality.

### Intended K-MeshShield response

The system should detect selected behavior patterns and support local containment.

### Out of scope

The project does not claim to detect every possible compromise method.

---

## 4.2 Adversary A2 — Compromised Host / Node

### Description

The attacker gains significant control over a participating Linux host.

This is substantially stronger than A1.

Potential capabilities may include:

- controlling workloads;
- reading local agent state where permissions allow;
- interfering with userspace processes;
- attempting to suppress telemetry;
- producing false evidence;
- dropping or delaying messages;
- attempting to impersonate local components;
- attempting to abuse the node's security identity.

### Security consequence

A compromised node cannot be assumed trustworthy merely because it possesses a valid identity.

This creates the central distinction:

```text
Authentication answers:
"Who sent this?"

Trust analysis asks:
"Should the system believe what this node claims?"
```

The second question requires additional mechanisms and is a major research area of K-MeshShield.

---

## 4.3 Adversary A3 — Malicious / Compromised Security Agent

### Description

The K-MeshShield agent itself is manipulated or replaced while the underlying node identity remains valid.

### Possible actions

- generate false security assertions;
- suppress legitimate evidence;
- send contradictory observations;
- propose harmful actions;
- flood peers with events;
- attempt to exhaust state storage;
- attempt to trigger false quarantines.

### Required response

No single observation from one potentially compromised node should automatically authorize the highest-impact cluster-wide action.

---

## 4.4 Adversary A4 — Network Attacker

The attacker can observe, delay, reorder, drop, duplicate, or selectively forward network traffic.

Depending on the deployment, confidentiality may also need to be protected.

### Core threats

- replay;
- message tampering;
- impersonation;
- message injection;
- selective delay;
- partition creation;
- connection exhaustion.

---

## 4.5 Adversary A5 — Replay Attacker

The attacker records a previously valid security assertion or action and transmits it again later.

Example:

```text
Original:
Node A → "Workload X suspicious"

Hours later:
Attacker replays the message.
```

### Required controls

- message identifiers;
- timestamps or logical epochs;
- sequence numbers where appropriate;
- nonce / challenge mechanisms where applicable;
- duplicate suppression;
- expiration rules.

---

## 4.6 Adversary A6 — False-Evidence Attacker

A malicious node intentionally submits inaccurate evidence.

Examples:

```text
"Node B is compromised"
"Workload X attacked the database"
"Global quarantine is required"
```

This adversary is central to distributed security because a security system can itself become a denial-of-service weapon.

---

## 4.7 Adversary A7 — Sybil / Unauthorized Node

An unauthorized machine attempts to join the mesh and submit evidence.

The core implementation shall use explicit enrollment and identity controls to prevent arbitrary nodes from becoming trusted peers.

The project may later investigate stronger Sybil-resistant membership designs as an enhancement.

---

# 5. Adversary Capability Matrix

| Capability | A1 Workload | A2 Host | A3 Agent | A4 Network | A5 Replay | A6 False Evidence | A7 Unauthorized Node |
|---|---:|---:|---:|---:|---:|---:|---:|
| Execute workload code | Yes | Yes | Maybe | No | No | Maybe | No |
| Generate local runtime events | Yes | Yes | Yes | No | No | Yes | Maybe |
| Modify in-memory userspace state | Limited | Yes | Yes | No | No | Yes | No |
| Observe network traffic | Limited | Yes | Yes | Yes* | Yes | Maybe | No |
| Drop messages | No | Yes | Yes | Yes | N/A | Yes | No |
| Forge another node identity | No | Possible if key compromised | Possible if key compromised | Possible in weak design | No | Attempt | Attempt |
| Replay valid evidence | No | Yes | Yes | Yes | Yes | Yes | Yes |
| Propose false security state | No | Yes | Yes | Yes | Yes | Yes | Yes |
| Directly alter peer kernel | No | No | No | No | No | No | No |
| Execute authorized global action | No | Not by default | Not by default | No | No | No | No |

`*` Depends on deployment and network position.

---

# 6. Security Assumptions

The following assumptions define what K-MeshShield may reasonably claim.

## SA-001 — Linux Kernel Assumption

The host Linux kernel and eBPF verification/security mechanisms are assumed to operate correctly for the tested environment.

If the kernel itself is fully compromised, the core project does not claim that an in-host userspace agent can guarantee its own integrity.

## SA-002 — Initial Cryptographic Identity Assumption

Node enrollment and initial key distribution are assumed to occur through a controlled mechanism in the student/testbed deployment.

A future production system would require a stronger trust-establishment mechanism.

## SA-003 — Time Assumption

The system may rely on bounded local clock behavior for timestamp validation, but must not depend solely on wall-clock time for correctness where a replay or partition could invalidate that assumption.

## SA-004 — Configuration Integrity

Initial policies and authorization configuration are assumed to be provisioned from a trusted source.

## SA-005 — Limited Cluster Compromise

The system is evaluated under explicit assumptions about the maximum number or fraction of compromised participants.

The project must never claim arbitrary Byzantine resilience without defining and testing the corresponding fault bound.

## SA-006 — Scope-Limited Detection

K-MeshShield is a runtime security mechanism for selected detectable behaviors. It is not assumed to detect every attack.

---

# 7. Security Properties

The following properties form the target security model.

## SP-001 — Message Authenticity

A receiver can determine which enrolled node produced a message.

## SP-002 — Message Integrity

A receiver can detect modification of a signed message.

## SP-003 — Freshness / Replay Resistance

Previously accepted evidence cannot be blindly reused as new evidence.

## SP-004 — Action Authorization

A node cannot execute an arbitrary high-impact action merely by receiving a security assertion.

## SP-005 — Local Safety

A node remains capable of executing allowed local containment actions when distributed connectivity is unavailable.

## SP-006 — Bounded Distributed Influence

A compromised participant has a bounded ability to affect global security state according to the implemented decision mechanism.

## SP-007 — Evidence Provenance

Security assertions can be traced to one or more source observations.

## SP-008 — Audit Consistency

The system can identify the action, actor, reason, and associated evidence for security actions.

## SP-009 — No Silent Fail-Open

Network or peer failure must not silently disable the local security mechanism.

## SP-010 — Controlled Fail-Closed Scope

High-impact actions should be denied rather than arbitrarily executed when the required authorization or evidence is unavailable.

---

# 8. Security Object Model

K-MeshShield uses explicit security objects.

## 8.1 Runtime Event

The smallest security observation.

Example conceptual record:

```json
{
  "event_type": "process_exec",
  "pid": 1248,
  "parent_pid": 1180,
  "process": "/bin/bash",
  "container_id": "abc123",
  "timestamp": 1720000000,
  "host": "node-a"
}
```

A runtime event is **not automatically malicious**.

---

## 8.2 Evidence Record

A normalized collection of observations that supports a security interpretation.

```text
Evidence E-104
 ├── event: unexpected shell
 ├── event: credential access
 ├── event: unusual outbound connection
 ├── source node: A
 └── correlation window: T
```

---

## 8.3 Security Assertion

A machine-readable claim derived from evidence.

Example:

```text
Assertion AS-208
Type: credential-theft-chain
Subject: workload/frontend
Confidence: 0.94
Issuer: node-a
Evidence: E-104
```

The confidence score is a decision aid, not cryptographic proof.

---

## 8.4 Action Proposal

A proposed security response.

Example:

```text
Action Proposal AP-42
Target: workload/frontend
Action: quarantine
Scope: local
Reason: AS-208
Issuer: node-a
```

---

## 8.5 Authorized Action

An action that satisfies the relevant authorization policy.

```text
Proposal
   ↓
Policy Check
   ↓
Evidence / Threshold Check
   ↓
Authorized Action
```

---

# 9. Local vs Distributed Security Authority

K-MeshShield explicitly divides security actions into three categories.

## 9.1 Category L — Local Immediate Actions

These are low-scope actions where the node has sufficient local authority.

Examples:

- terminate a known violating process;
- block a specific local network connection;
- suspend or quarantine a local workload;
- temporarily increase local observation.

These actions do not require mesh-wide agreement.

---

## 9.2 Category D — Distributed Advisory State

These actions affect shared security knowledge but do not directly authorize destructive global behavior.

Examples:

- add an indicator to distributed state;
- mark a workload identity as suspicious;
- raise a peer risk score;
- propagate an observation;
- request enhanced monitoring.

These are candidates for eventual-consistency mechanisms.

---

## 9.3 Category G — Global / High-Impact Actions

These actions require stronger controls.

Examples:

- revoke a workload identity across nodes;
- propagate a cluster-wide deny rule;
- isolate an entire node;
- invalidate a shared security credential;
- modify globally enforced policy.

These actions must not be triggered merely because one node sent a validly signed assertion.

The exact approval mechanism is an architecture decision gate and may range from signed authorization policies to threshold/quorum logic depending on the final experimental design.

---

# 10. Threat Catalogue

This section defines the attack scenarios that the project should eventually reproduce in a controlled laboratory environment.

---

## T-001 — Unexpected Shell Execution

### Scenario

A workload that normally executes a defined application process launches `/bin/sh` or `/bin/bash` unexpectedly.

### Attacker goal

Gain interactive control.

### Observable behavior

```text
application
   ↓
execve()
   ↓
/bin/bash
```

### Expected K-MeshShield behavior

1. Capture runtime event.
2. Normalize event.
3. Apply local detection/correlation rule.
4. Generate an assertion when conditions justify it.
5. Perform local containment if policy allows.
6. Record audit trail.

### Primary security properties tested

SP-001, SP-007, SP-009.

---

## T-002 — Sensitive Credential Access

### Scenario

A compromised workload attempts to access a sensitive credential or simulated secret path.

### Goal

Steal credentials for lateral movement.

### Expected behavior

The event is captured and correlated with workload identity and other observations.

### Research value

Demonstrates event correlation rather than single-event alerting.

---

## T-003 — Suspicious Network Connection

### Scenario

A workload attempts a network connection inconsistent with its policy or established behavior.

### Example

```text
frontend
  ↓
unexpected external endpoint
```

### Expected behavior

The system should detect the event and, where policy permits, locally deny or contain the connection.

---

## T-004 — Multi-Stage Attack Chain

### Scenario

The attacker performs:

```text
RCE
 ↓
Shell
 ↓
Credential access
 ↓
Network reconnaissance
 ↓
Lateral movement attempt
```

### Importance

This is the preferred Level-3 demonstration because it shows why evidence correlation can provide more value than isolated event detection.

---

## T-005 — False Security Assertion

### Scenario

Node A claims:

```text
"Node B is compromised. Quarantine B."
```

but no corroborating evidence exists.

### Expected behavior

The claim may be recorded, but a high-impact global action must not automatically occur.

### Security property

SP-006.

---

## T-006 — Replay Attack

### Scenario

An attacker captures a previously valid assertion and sends it again.

### Expected behavior

The receiver identifies it as duplicate, expired, or stale and prevents it from being treated as new evidence.

### Security properties

SP-003, SP-007.

---

## T-007 — Message Tampering

### Scenario

A network attacker changes a field in a signed assertion.

### Example

```text
Original:
subject = frontend

Tampered:
subject = database
```

### Expected behavior

Signature/integrity validation fails.

---

## T-008 — Unauthorized Peer Join

### Scenario

An unknown node attempts to connect and submit security assertions.

### Expected behavior

The system rejects the peer until valid enrollment occurs.

### Security property

SP-001.

---

## T-009 — Compromised Security Agent Flooding

### Scenario

A malicious agent sends thousands of assertions per second.

### Risks

- CPU exhaustion;
- memory exhaustion;
- network saturation;
- alert fatigue;
- state explosion.

### Expected controls

- rate limits;
- bounded queues;
- quotas;
- deduplication;
- backpressure;
- evidence prioritization.

---

## T-010 — False Quarantine Denial of Service

### Scenario

A compromised node repeatedly attempts to cause innocent workloads to be quarantined.

### Expected behavior

Global containment must require stronger authorization than a single unsupported assertion.

---

## T-011 — Network Partition

### Scenario

The mesh is divided into disconnected groups.

```text
Group A                 Group B
Node A ↔ Node B   X     Node C ↔ Node D
```

### Expected behavior

- local security remains active;
- remote state may become stale;
- the system must not claim global agreement that does not exist;
- conflicting observations are reconciled only after connectivity returns;
- global actions follow explicit partition policy.

This is one of the most important distributed-system experiments.

---

## T-012 — Delayed Message

### Scenario

A valid message arrives substantially later than the original event.

### Expected behavior

The system uses freshness and context rules to decide whether the information is still actionable.

---

## T-013 — Duplicate Message

### Scenario

A message is delivered multiple times.

### Expected behavior

Processing remains idempotent.

---

## T-014 — Conflicting Assertions

### Scenario

Node A says:

```text
Workload X is malicious.
```

Node B says:

```text
Workload X is normal.
```

### Expected behavior

The system must preserve provenance and resolve the conflict according to the defined decision policy rather than overwriting one observation with another without explanation.

---

## T-015 — Compromised Node Producing Honest Evidence

### Scenario

A node is partially compromised but still produces valid telemetry.

### Importance

A binary “trusted/untrusted” model may be too simplistic.

This scenario can motivate future research into evidence weighting, trust scoring, or attestation.

---

## T-016 — Compromised Node Suppressing Evidence

### Scenario

A compromised node selectively fails to report malicious activity occurring locally.

### Expected limitation

K-MeshShield cannot guarantee visibility into an entirely compromised kernel/runtime environment unless a stronger external integrity mechanism is added.

This must be recorded as a **known security limitation**, not hidden.

---

## T-017 — Unauthorized Global Command Injection

### Scenario

An attacker sends:

```text
GLOBAL_QUARANTINE_ALL
```

without satisfying action authorization requirements.

### Expected behavior

The action is rejected even if the message is syntactically valid.

---

## T-018 — Policy Downgrade Attempt

### Scenario

An attacker attempts to replace a stricter policy with a weaker policy.

### Expected behavior

Policy changes require explicit authorization, version handling, and audit records.

---

## T-019 — Evidence Storage Exhaustion

### Scenario

An adversarial node or workload produces huge quantities of low-value security events.

### Expected behavior

Storage remains bounded through retention, prioritization, rate limiting, or summarization.

---

## T-020 — Agent Restart / Crash

### Scenario

The K-MeshShield userspace agent terminates unexpectedly.

### Expected behavior

Depending on action type, the host should either retain safe local enforcement or enter a clearly defined degraded mode. It must not falsely claim continued protection.

---

# 11. Attack-to-Control Matrix

| Attack | Detection | Authentication | Replay Protection | Local Containment | Distributed Correlation | Strong Global Authorization |
|---|---|---|---|---|---|---|
| T-001 Shell execution | Yes | Not primary | Not primary | Yes | Optional | No |
| T-002 Credential access | Yes | Not primary | Not primary | Optional | Yes | Optional |
| T-003 Suspicious network | Yes | Not primary | Not primary | Yes | Optional | Optional |
| T-004 Multi-stage chain | Yes | Yes for sharing | Yes | Yes | Yes | Possible |
| T-005 False assertion | No | Yes | Yes | No | Yes | Must resist |
| T-006 Replay | No | Yes | Yes | No | Yes | Must resist |
| T-007 Tampering | No | Yes | Yes | No | Yes | Must resist |
| T-008 Unauthorized join | No | Yes | Yes | No | Yes | Must resist |
| T-009 Flooding | Yes | Yes | Yes | Rate-limit | Yes | Yes |
| T-010 False quarantine | No | Yes | Yes | Local only | Yes | Required |
| T-011 Partition | Yes | Yes | Yes | Yes | Degraded | Explicit policy |
| T-012 Delay | No | Yes | Yes | Contextual | Yes | Contextual |
| T-013 Duplicate | No | Yes | Yes | No | Idempotent | Idempotent |
| T-014 Conflict | No | Yes | Yes | No | Yes | Required for high impact |
| T-015 Partial compromise | Partial | Yes | Yes | Yes | Research area | Research area |
| T-016 Suppression | Limited | Yes | Yes | Limited | Limited | External mechanism required |
| T-017 Command injection | No | Yes | Yes | No | Yes | Required |
| T-018 Policy downgrade | No | Yes | Yes | No | Yes | Required |
| T-019 Storage exhaustion | Yes | Yes | Yes | Backpressure | Yes | Yes |
| T-020 Agent crash | Agent health | N/A | N/A | Degraded mode | Partial | N/A |

---

# 12. Security Decision Model

K-MeshShield should not use a single undifferentiated “trust score” as the authority for every decision.

The decision process should instead consider:

```text
             Security Decision
                    │
     ┌──────────────┼──────────────┐
     ▼              ▼              ▼
Evidence        Source          Context
quality         identity        and policy
     │              │              │
     └──────────────┼──────────────┘
                    ▼
              Decision Engine
                    │
         ┌──────────┴──────────┐
         ▼                     ▼
   Local action          Global proposal
         │                     │
         ▼                     ▼
   Enforce locally       Stronger approval
```

## 12.1 Evidence Quality

Evidence quality may depend on:

- event type;
- event completeness;
- correlation with other events;
- freshness;
- consistency;
- source reliability;
- policy context.

## 12.2 Source Identity

The system must know whether the assertion came from:

- an enrolled node;
- an expected security-agent identity;
- an unknown peer;
- a revoked node.

## 12.3 Context

The same event can have different security implications depending on workload policy.

Example:

```text
bash execution
```

may be normal inside:

```text
administration/debug container
```

but suspicious inside:

```text
production web frontend
```

Therefore runtime events should not automatically be labeled malicious without policy and workload context.

---

# 13. Trust Model

## 13.1 Authentication Is Not Trust

This distinction is mandatory throughout the project.

```text
Cryptographic signature
        ↓
Authenticity / integrity

NOT

Maliciousness = false
```

A valid signature proves the message originated from the holder of the corresponding private key, assuming the key itself is secure. It does not prove that the node's observation is accurate or that the node is uncompromised.

## 13.2 Initial Trust

For the first implementation, enrolled nodes are trusted to participate in the protocol and are given explicit identities.

The project then introduces controlled malicious-node experiments to determine what happens when that assumption fails.

## 13.3 Future Trust Extensions

Possible Level-5 or research extensions include:

- reputation/trust scoring;
- independent evidence corroboration;
- hardware attestation;
- threshold evidence acceptance;
- Byzantine filtering;
- historical reliability weighting.

These are enhancement candidates, not Level-3 prerequisites.

---

# 14. Local Security Guarantees

The core implementation may reasonably aim to guarantee:

1. selected events can be observed;
2. malformed events are rejected;
3. peer messages can be authenticated;
4. tampering can be detected;
5. replayed messages can be identified;
6. local enforcement can continue during peer communication failure;
7. unauthorized high-impact actions are denied;
8. actions can be audited.

The system should **not** claim:

- perfect attack detection;
- perfect compromise detection;
- protection against a fully compromised kernel;
- Byzantine consensus unless that mechanism is actually implemented and evaluated;
- enterprise-grade prevention of all denial-of-service conditions.

---

# 15. Byzantine Threat Boundary

Byzantine behavior is potentially important, but the project must avoid casually declaring itself “Byzantine fault tolerant.”

A correct Byzantine claim requires an explicit protocol and fault model.

If a Level-3 system contains:

```text
3 nodes
1 potentially malicious
```

that does **not** automatically establish BFT correctness.

The project must define:

- number of nodes `n`;
- number of faulty nodes `f`;
- assumptions about communication;
- authentication assumptions;
- timing assumptions;
- action being protected;
- safety property;
- liveness property;
- fault-recovery model.

Therefore, the baseline project uses the phrase:

> **malicious-node resilience**

until a formal Byzantine protocol and fault bound have been selected and experimentally validated.

---

# 16. Partition Security Model

Network partitions are a first-class security condition.

## 16.1 During Partition

A node must continue to:

- observe local behavior;
- apply local policies;
- perform allowed local containment;
- maintain an audit record;
- mark peer state as stale/unavailable;
- avoid claiming global agreement.

## 16.2 Actions Requiring Global Knowledge

The default assumption should be conservative:

```text
No quorum / no sufficient authorization
        ↓
Do not perform irreversible global action
```

unless an explicit policy states otherwise.

## 16.3 After Partition Recovery

The nodes may exchange:

- missed evidence;
- state changes;
- policy versions;
- action records;
- conflict information.

The system must preserve provenance rather than silently overwriting conflicting state.

---

# 17. Fail-Safe and Fail-Closed Behavior

The system should distinguish between two failure domains.

## 17.1 Local Security Failure

If the local agent fails:

- monitoring may degrade;
- enforcement may remain for some already-loaded mechanisms;
- the node should report degraded security state;
- the system must not falsely report healthy protection.

## 17.2 Distributed Communication Failure

If peers become unreachable:

- local security remains active;
- distributed evidence propagation stops or queues;
- global state becomes stale;
- high-impact global actions require explicit policy handling.

The project should prefer:

```text
controlled degradation
```

over:

```text
silent security disablement
```

---

# 18. Attack Surface Catalogue

The following components constitute the major K-MeshShield attack surface.

| Component | Attack Surface |
|---|---|
| eBPF programs | verifier/runtime bugs, unsafe assumptions, event overload |
| Userspace agent | memory safety, parser bugs, privilege abuse |
| Mesh protocol | spoofing, replay, flooding, malformed messages |
| Node identity | key theft, unauthorized enrollment |
| Security state | poisoning, corruption, stale state |
| Policy engine | policy bypass, downgrade, injection |
| Enforcement interface | unauthorized or excessive actions |
| API | authentication failure, authorization failure |
| Dashboard | credential theft, XSS, exposed administrative operations |
| Audit store | tampering, deletion, storage exhaustion |
| Update mechanism | binary/configuration replacement |
| Kubernetes integration | RBAC abuse, workload identity confusion |

---

# 19. Security Testing Strategy

Every major security claim must be converted into a repeatable experiment.

## 19.1 Unit-Level Security Testing

Test:

- signature verification;
- invalid signatures;
- malformed message parsing;
- timestamp validation;
- duplicate detection;
- sequence handling;
- authorization decisions;
- policy matching.

## 19.2 Component Security Testing

Test:

- eBPF event collection under load;
- agent crash recovery;
- queue overflow;
- message-rate limiting;
- state corruption handling.

## 19.3 Distributed Security Testing

Test:

- message delay;
- message drop;
- duplication;
- partition;
- peer failure;
- malicious peer;
- conflicting evidence;
- unauthorized join.

## 19.4 End-to-End Attack Testing

For each T-001 through T-020, record:

```text
Attack ID
Environment
Initial conditions
Attack steps
Expected telemetry
Expected assertion
Expected action
Observed action
Security property tested
Result
Evidence / logs
```

---

# 20. Security Metrics

The following metrics should be used to assess K-MeshShield.

## Detection

- true positive rate;
- false positive rate;
- detection latency;
- event-to-assertion latency.

## Security Protocol

- message authentication failure rate;
- replay rejection rate;
- unauthorized action rejection rate;
- malicious assertion acceptance rate;
- global action false-positive rate.

## Resilience

- containment time during network partition;
- recovery time after partition;
- percentage of local protections retained;
- state convergence delay;
- maximum tolerated peer failure for the implemented mechanism.

## Systems Cost

- CPU overhead;
- memory overhead;
- event throughput;
- mesh bandwidth;
- storage growth;
- enforcement latency.

---

# 21. Security Research Questions

The following questions are candidate research questions. They are not all required for the Level-3 project.

## RQ-01

Can distributed security evidence improve detection of multi-stage runtime attacks compared with isolated node-level event decisions?

## RQ-02

How much additional latency is introduced by distributing evidence before higher-impact security decisions?

## RQ-03

How should a system distinguish between authenticated evidence and trustworthy evidence when participating nodes may be compromised?

## RQ-04

Can local autonomous containment remain safe and useful during network partitions while avoiding uncontrolled global actions?

## RQ-05

What distributed-state mechanism provides the best balance among convergence, consistency, complexity, bandwidth, and security for runtime-security knowledge?

## RQ-06

How much protection against false global containment can be achieved by corroboration or threshold authorization?

## RQ-07

What is the overhead of distributed security evidence compared with centralized collection under equivalent event loads?

## RQ-08

How does heterogeneous hardware and network performance affect distributed security decisions?

---

# 22. Security Research Hypotheses

Candidate hypotheses should be experimentally refined before publication claims are made.

### H-01

Correlated multi-node evidence can reduce false positives for selected multi-stage attack scenarios compared with single-node detection rules, at the cost of additional decision latency.

### H-02

A local-first architecture can preserve a useful level of security response during network partitions without requiring continuous access to a centralized security controller.

### H-03

Separating evidence propagation from action authorization can reduce the ability of a compromised node to trigger high-impact global containment actions.

### H-04

Authenticated, bounded security assertions can provide a more scalable distributed representation of security context than forwarding all raw kernel events between nodes.

These hypotheses require experiments; the project must not present them as established findings in advance.

---

# 23. Security Limitations

A credible security project must document limitations explicitly.

## L-01 — Kernel Compromise

If an attacker fully controls the host kernel, in-host telemetry and enforcement may be subverted.

## L-02 — Sensor Blind Spots

Events outside the implemented eBPF/LSM coverage will not necessarily be detected.

## L-03 — Detection Quality

A rule-based or heuristic detection system can produce false positives and false negatives.

## L-04 — Key Compromise

If a node's private identity key is stolen, cryptographic authentication alone cannot distinguish the legitimate key holder from an attacker using the stolen key.

## L-05 — Distributed State Lag

Security information may become stale during network partitions or high message delay.

## L-06 — Coordinated Malicious Nodes

Multiple malicious participants may coordinate to submit consistent but false evidence. Stronger protection against this requires explicit multi-node fault assumptions and additional mechanisms.

## L-07 — Control-Plane Integration

The project does not initially attempt to solve every security problem in Kubernetes or cloud infrastructure.

---

# 24. Required Security Decisions Before Level 2

The following decisions must be frozen before implementation of the distributed prototype.

- What constitutes an enrolled node?
- Which cryptographic identity is used?
- How are keys created and stored?
- What exact message objects exist?
- What is the replay-protection method?
- What is the maximum accepted message age?
- Which actions are local-only?
- Which actions require distributed evidence?
- Which actions require stronger authorization?
- How are peers revoked?
- What happens during partition?
- What happens after restart?
- How is audit state persisted?

---

# 25. Required Security Decisions Before Level 3

Before the evaluation-panel build is frozen, the project must additionally decide:

- exact attack scenarios;
- exact eBPF event coverage;
- detection/correlation rules;
- assertion schema;
- authentication implementation;
- peer enrollment flow;
- action policy;
- distributed-state mechanism;
- high-impact action authorization mechanism;
- dashboard security boundaries;
- experiment harness;
- benchmark methodology;
- malicious-node test methodology.

---

# 26. Research Extension Decisions

The following should be considered only after a stable Level-3 system exists.

## Extension X-01 — Trust Scoring

Build a formal model for weighting evidence from different nodes.

## Extension X-02 — Byzantine Evidence Filtering

Evaluate whether malicious participants can be identified or limited through corroboration and consistency checks.

## Extension X-03 — Threshold Authorization

Require multiple independent nodes to authorize high-impact actions.

## Extension X-04 — CRDT Security State

Evaluate convergent distributed security knowledge under concurrent observations and partitions.

## Extension X-05 — Formal Verification

Model selected state transitions using a formal specification language or SMT-based checking.

## Extension X-06 — Hardware Attestation

Investigate whether node trust can be strengthened through hardware-backed identity/integrity mechanisms.

## Extension X-07 — Cross-Cluster Federation

Allow independently administered clusters to exchange limited security evidence without exposing raw telemetry.

---

# 27. Security Acceptance Criteria by Project Level

## Level 0

Must demonstrate:

- documented threat model;
- identified trust boundaries;
- explicit assumptions;
- attack catalogue;
- security-state transitions;
- planned security experiments.

## Level 1

Must demonstrate:

- real Linux runtime observation;
- at least one real local containment mechanism;
- audit record;
- repeatable local attack experiment.

## Level 2

Must demonstrate:

- authenticated peers;
- signed security assertions;
- replay protection;
- distributed evidence exchange;
- local security operation during peer outage;
- at least one malicious-message experiment.

## Level 3

Must demonstrate:

1. real multi-node Linux deployment;
2. real eBPF event capture;
3. real attack behavior;
4. real local containment;
5. real inter-node evidence exchange;
6. real evidence verification;
7. real distributed security decision;
8. resistance to at least one false-evidence attack;
9. resistance to replay/tampering;
10. network-partition demonstration;
11. complete audit trail;
12. quantitative performance measurements.

## Level 4

Must additionally demonstrate:

- heterogeneous nodes;
- stronger failure injection;
- repeatable large-scale simulations;
- malicious-node analysis;
- policy/version recovery;
- detailed benchmarking;
- documented security limitations;
- reproducible deployment.

---

# 28. Mandatory Level-3 Attack Demonstration

The recommended panel demonstration is a controlled multi-stage attack.

```text
                    NORMAL STATE
                         │
                         ▼
              Frontend workload running
                         │
                         ▼
                  Attack triggered
                         │
                         ▼
              Unexpected shell execution
                         │
                         ▼
                 Credential access
                         │
                         ▼
              Suspicious network action
                         │
                         ▼
              Node A generates evidence
                         │
                         ▼
            Evidence signed + transmitted
                         │
              ┌──────────┴──────────┐
              ▼                     ▼
           Node B                 Node C
       corroborating data       corroborating data
              └──────────┬──────────┘
                         ▼
               Distributed decision
                         │
                         ▼
               Authorized containment
                         │
                         ▼
            REAL policy enforcement
                         │
                         ▼
                   AUDIT TRAIL
```

The demonstration should then intentionally attempt:

```text
1. replay a previous message;
2. modify a signed message;
3. submit a false global action;
4. partition the network.
```

The audience should see the system reject or safely degrade in each case.

---

# 29. Threat Model Decision Tree

The following decision process should be used by the implementation.

```text
Incoming security message
          │
          ▼
Is sender enrolled?
      │           │
     NO          YES
      │           │
    REJECT        ▼
           Is message structurally valid?
               │           │
              NO          YES
               │           │
             REJECT        ▼
                  Is signature valid?
                    │           │
                   NO          YES
                    │           │
                  REJECT        ▼
                       Is message fresh?
                         │           │
                        NO          YES
                         │           │
                    REJECT/DUP      ▼
                           Is assertion within scope?
                              │           │
                             NO          YES
                              │           │
                           RECORD        ▼
                                   Update evidence state
                                          │
                                          ▼
                                   Requires action?
                                      │       │
                                     NO      YES
                                      │       │
                                   DONE      ▼
                                  Is action local?
                                    │        │
                                   YES      NO
                                    │        │
                               local policy  ▼
                                        high-impact policy
                                             │
                                             ▼
                                   sufficient authority?
                                        │          │
                                       NO         YES
                                        │          │
                                      REJECT     AUTHORIZE
```

---

# 30. Security Logging Requirements

Every security-relevant decision should be auditable.

Minimum fields:

```text
record_id
record_type
timestamp
node_id
subject
source_event_ids
assertion_id
policy_version
action_id
authorization_reason
result
failure_reason
peer_information where applicable
```

The audit trail must distinguish:

```text
Observed
Detected
Asserted
Proposed
Authorized
Executed
Failed
Rejected
```

These are different states and must not be collapsed into one generic “alert” field.

---

# 31. Security Engineering Rules

## Rule 1

Never trust remote security commands solely because they are signed.

## Rule 2

Never place complex distributed logic inside the eBPF program when userspace can safely perform it.

## Rule 3

Never claim an action was enforced unless the underlying operating-system mechanism actually executed it.

## Rule 4

Never claim detection coverage beyond the events and attack behaviors tested.

## Rule 5

Never convert a research hypothesis into a project guarantee without measurement.

## Rule 6

Never hide security limitations from the coordinator or evaluator.

## Rule 7

Every high-impact action must have a documented authority model.

## Rule 8

Every distributed state change must preserve provenance.

---

# 32. Coordinator Review Questions

Before approving the security architecture, the coordinator should be able to answer “yes” to the following:

- Is the attacker model explicit?
- Are trust assumptions documented?
- Is the difference between authentication and trust clear?
- Are local and global actions separated?
- Can one malicious node trigger unrestricted cluster-wide damage?
- Is replay resistance specified?
- Is message integrity specified?
- Is partition behavior specified?
- Are known limitations documented?
- Are security claims experimentally testable?
- Does the Level-3 demonstration test actual security behavior rather than dashboard simulation?
- Are stronger research claims explicitly separated from the baseline implementation?

---

# 33. Final Security Position

K-MeshShield should be presented as a **research-oriented distributed runtime-security architecture**, not as a claim that distributed security is entirely new or that the project replaces the established Kubernetes security ecosystem.

The meaningful engineering/research opportunity is the combination of:

```text
Real kernel-level observation
          +
Real local enforcement
          +
Authenticated security evidence
          +
Distributed security context
          +
Controlled high-impact action authority
          +
Partition-aware operation
          +
Explicit resilience against compromised participants
```

The architecture becomes credible only when these properties are implemented and measured on real Linux systems.

The most important security principle remains:

> **A node may observe locally, protect locally, communicate evidence remotely, and request broader action—but receiving security information must never automatically grant unlimited authority.**

That principle is the foundation on which later CRDT, quorum, Byzantine-resilience, attestation, or formal-verification research can be evaluated without compromising the core project.

---

# 34. Document Status & Next Step

**DOC-06 status:** Threat model baseline complete.

The next architectural document should define the actual implementation environment and technology choices in operational detail:

**DOC-07 — Implementation, Technology Stack & Testbed Specification**

It should specify the languages, frameworks, Linux distributions, kernel versions, eBPF toolchain, Rust crates, transport protocol, cryptographic libraries, container/runtime strategy, Kubernetes strategy, Mac virtualization approach, Raspberry Pi role, repository structure, development environment, CI/testing environment, and exact hardware/software requirements for each project level.
