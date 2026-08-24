# ARGUS — Foundational System Specification

## 1. Purpose

ARGUS begins as a security-first runtime system, but it is deliberately **not architected as an IPS, IDS, SIEM, EDR, or security dashboard**.

The immediate objective is to observe a Linux/containerized distributed environment, turn heterogeneous observations into trustworthy evidence, reconstruct meaningful system state, reason about security consequences, and perform policy-constrained defensive actions.

The foundational architectural decision is:

> **ARGUS is designed around system state and relationships, not around security alerts.**

Security is the first domain because it is a demanding proving ground for identity, trust, provenance, adversarial behavior, distributed state, policy, uncertainty, and consequences.

## 2. The Evolutionary Path

```text
Security Platform
        ↓
Security Reasoning Engine
        ↓
Security + Reliability Reasoning
        ↓
General Distributed-System Intelligence
        ↓
Adaptive Distributed-System Platform
```

The project deliberately does not commit to the final endpoint. It commits to preserving the possibility of reaching every later stage.

This is the meaning of the selected direction **F**: future-you should be able to move from A → B → C → D → E without throwing away the foundation.

## 3. Why Security Comes First

Security exposes several difficult systems problems simultaneously:

- runtime observation;
- identity;
- trust;
- provenance;
- topology;
- authorization;
- adversarial behavior;
- incomplete information;
- distributed state;
- risk;
- response.

The intended reasoning chain is:

```text
Observation
    ↓
Identity
    ↓
Context
    ↓
Relationship
    ↓
State
    ↓
Threat
    ↓
Risk
    ↓
Decision
    ↓
Response
    ↓
New Observation
```

This is intentionally deeper than:

```text
Event → Signature → Alert → Block
```

## 4. Core Principles

### 4.1 Evidence before inference

ARGUS must distinguish observed facts from derived facts and predictions.

```text
Observed:
process P opened socket S

Derived:
P communicated with endpoint X

Inferred:
communication may represent lateral movement

Predicted:
the path could expose asset Y
```

Every important inference must be traceable to supporting evidence.

### 4.2 Identity before attribution

IP addresses, PIDs, container IDs, and Kubernetes names are useful identifiers, but they should not be the ultimate trust primitive.

The architecture should progressively support:

```text
Host identity
   ↓
Workload identity
   ↓
Process identity
   ↓
Cryptographically verifiable identity
```

### 4.3 Relationships before isolated events

The meaning of an event depends on relationships:

```text
process → opened → socket
workload → communicates-with → workload
identity → authorized-for → service
service → depends-on → database
```

These relationships must become first-class data.

### 4.4 State before alerts

The core model should move toward:

```text
Evidence → State → State transition → Consequence
```

rather than merely:

```text
Evidence → Alert
```

### 4.5 Response must be constrained

Actions must be:

- authorized;
- explainable;
- auditable;
- bounded;
- preferably reversible;
- appropriate to confidence and impact.

## 5. Initial Scope

The initial target is Linux/containerized distributed infrastructure, especially Kubernetes-style environments.

### Runtime

- process creation and termination;
- selected syscall activity;
- filesystem activity;
- socket activity;
- privilege transitions;
- namespace/container context;
- selected resource behavior.

### Network

- connection establishment;
- source/destination relationships;
- protocol metadata;
- unusual communication;
- service-to-service relationships.

### Kubernetes

- pods;
- namespaces;
- services;
- deployments;
- service accounts;
- lifecycle changes;
- exec/attach activity;
- configuration changes.

### Identity

- workload identity;
- service identity;
- authorization context;
- eventual SPIFFE/SPIRE-style integration.

### Cryptographic posture

- protocol;
- cryptographic mechanism;
- classical/hybrid/post-quantum status;
- policy compliance;
- crypto dependencies.

## 6. Foundational Architecture

```text
                 TARGET ENVIRONMENT
                        │
      ┌─────────────────┼─────────────────┐
      │                 │                 │
     eBPF             Network            K8s
      │                 │                 │
      └─────────────────┼─────────────────┘
                        ↓
                 Collection Layer
                        ↓
                 Evidence Fabric
                        ↓
                Normalization Layer
                        ↓
                Correlation Engine
                        ↓
                  Security State
                        ↓
                 Reasoning Engine
                        ↓
                   Risk Engine
                        ↓
                Policy / Decision
                        ↓
                 Response Engine
                        ↓
                Target Environment
```

## 7. Evidence Fabric

Conceptual evidence object:

```text
Evidence {
    event_id
    timestamp
    source
    host_id
    workload_id
    process_id
    identity
    namespace
    network_context
    object_context
    observation_type
    raw_observation
    normalized_attributes
    confidence
    provenance
}
```

The schema may evolve. The principle must not:

> **Important decisions must remain traceable to evidence.**

## 8. Correlation

ARGUS should correlate across:

- host;
- process;
- workload;
- namespace;
- identity;
- socket;
- connection;
- Kubernetes object;
- time window.

Example:

```text
eBPF:
process P created socket S

Network:
socket S connected to service B

Kubernetes:
P belongs to pod A

Identity:
A uses identity I

Topology:
B reaches database C
```

ARGUS can therefore construct:

```text
identity I
   ↓
pod A
   ↓
process P
   ↓
socket S
   ↓
service B
   ↓
database C
```

## 9. Security State

A workload should eventually have state similar to:

```text
WorkloadState {
    identity
    location
    image
    privileges
    runtime_behavior
    network_reachability
    dependencies
    vulnerabilities
    crypto_posture
    attestation_state
    trust_state
    risk_state
}
```

## 10. Trust

Trust should not be a single boolean.

Potential dimensions:

```text
Identity Trust
Runtime Trust
Attestation Trust
Configuration Trust
Cryptographic Trust
Behavioral Trust
```

A valid identity does not automatically mean safe behavior.

## 11. Attack Graph

ARGUS should represent possible attack paths:

```text
Internet
   ↓
web-service
   ↓
command execution
   ↓
service identity
   ↓
internal API
   ↓
database
```

Edges should distinguish observed, authorized, possible, vulnerable, and suspicious relationships.

## 12. Response

Initial response classes:

- observe;
- alert;
- increase telemetry;
- block a connection;
- isolate workload;
- terminate a process;
- modify narrowly scoped policy;
- revoke workload identity;
- require re-attestation.

Example:

```text
IF
    identity = I
AND workload = W
AND behavior = credential-access anomaly
AND target = protected secret
THEN
    isolate W
    preserve evidence
    revoke temporary identity
```

## 13. Explainability

Every major decision should answer:

```text
What happened?
Who caused it?
What evidence supports it?
Which relationships mattered?
Why is it risky?
Which policy applied?
Why was this response selected?
What changed afterward?
```

The desired evidence chain is:

```text
Evidence E1 + E2 + E3
          ↓
      Inference I1
          ↓
        Risk R1
          ↓
       Policy P1
          ↓
        Action A1
```

## 14. Goal Ladder

### Goal 1 — Multi-source evidence

Reliable collection, normalization, provenance, and correlation.

### Goal 2 — Context-aware security reasoning

Compare event-only detection with event + identity + topology + workload context.

### Goal 3 — Dynamic attack-path analysis

Answer:

> If workload X is compromised, what assets can potentially be reached?

### Goal 4 — Policy-constrained response

Execute safe defensive actions based on risk and policy.

### Goal 5 — Architectural generalization

Ensure the same state and relationship infrastructure can later represent:

```text
security dependency
service dependency
failure dependency
performance dependency
```

## 15. Explicit Non-Goals for the Foundation

Do not derail the first implementation with:

- blockchain for branding;
- LLM-based autonomous hacking;
- custom cryptographic algorithms;
- complete SIEM replacement;
- commercial-grade EDR replacement;
- unrestricted autonomous remediation;
- universal cloud support.

These may become later research branches only if they serve the core abstraction.

## 16. Architectural Escape Hatches

### Sensor interface

```text
ObservationSource → Evidence
```

### State interface

```text
Evidence → Entity/Relationship State
```

### Reasoning interface

```text
State + Policy → Inference
```

### Action interface

```text
Decision → Actuator
```

### Simulation interface

```text
State + HypotheticalChange → PredictedState
```

The simulation interface may initially be only conceptual, but the architecture should not make it impossible.

## 17. First Demonstrable System

```text
Kubernetes cluster
       ↓
eBPF observes runtime/network behavior
       ↓
Network telemetry adds communication context
       ↓
K8s metadata identifies workload
       ↓
Identity adds trust context
       ↓
ARGUS builds relationships
       ↓
Attack-path reasoning identifies risk
       ↓
Policy evaluates response
       ↓
Workload is isolated
       ↓
Evidence and response are recorded
```

## 18. Exit Criteria

Document 1 succeeds when ARGUS can:

1. collect heterogeneous runtime evidence;
2. preserve provenance;
3. correlate kernel/network/Kubernetes evidence;
4. reconstruct workload relationships;
5. maintain security state;
6. represent trust;
7. construct attack paths;
8. calculate contextual risk;
9. make explainable decisions;
10. execute constrained defensive actions;
11. preserve the complete evidence-to-action chain.

The first version should become technically deep before it becomes broad.
