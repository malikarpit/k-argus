# Problem 4: Counterfactual, Dependency-Aware Action Evaluation

**Document ID:** PROB-04  
**Specification Version:** `1.0.0` (Problem Definition, Research Scope & Epistemic Hierarchy)  
**Status:** **ACTIVE / UNDER DEEP RESEARCH & EVALUATION**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/04_Problem_4_Counterfactual_Action_Evaluation.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md), [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/Core_Problems/03_Problem_3_Dependency_Metric_Projection.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary & Problem Scoping

Problems 1, 2, and 3 resolved the evidentiary and epistemic foundation:
* **Problem 1:** Defined atomic cryptographic evidence objects ($O_2$), DSSE envelope semantics, and decoupled provenance.
* **Problem 2:** Established Scoped Independence Assurance $\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})$, proved quadratic safety without PSD, and bounded continuous support $N_{\text{eff}}$.
* **Problem 3:** Deconstructed dependency projection into the tripartite tuple $\langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$, proved the sparse denominator identity, and formalized failure-domain diversity $N_{\text{div}}^{\text{fail}}$.

Together, Problems 1–3 answer:
$$\boxed{\text{Is the threat assessment sufficiently and independently supported?}}$$

However, establishing that a workload is compromised does **not** answer:
$$\boxed{\text{What should K-ARGUS do about it, and what happens if we act?}}$$

### 1.1 The Containment-Paralysis Dilemma
Consider a microservice topology:
$$\text{Internet Ingress} \longrightarrow \text{API Gateway} \longrightarrow \text{Payment Service} \longrightarrow \text{Database Cluster}$$

If the Payment Service pod is strongly assessed as compromised:
* **Aggressive Action:** Immediately executing network severance or killing the container maximizes security ($\Delta \text{Security} > 0$), but instantly breaks the checkout funnel for 50,000 active users ($\Delta \text{Availability} \gg 0$).
* **Passive Action:** Merely logging or observing preserves availability, but allows active credential theft and lateral movement into the database.

The strongest action is rarely the optimal action. Autonomous systems that ignore dependency propagation suffer from **containment paralysis** (operators disable automation because automated remediation causes larger outages than the attacks).

### 1.2 The Core Question of Problem 4
$$\boxed{\begin{aligned}
&\textbf{Given a sufficiently supported security assessment and a set of candidate actions, how can K-ARGUS} \\
&\textbf{predict the counterfactual consequences of each intervention on security, availability, dependencies,} \\
&\textbf{and future state, and select a bounded action without causing greater harm than the threat itself?}
\end{aligned}}$$

---

## 2. Fundamental Boundary: Counterfactual Evaluation $\neq$ Authorization

Problem 4 sits strictly at the analytical evaluation boundary:

$$\begin{aligned}
\text{Evidence Fusion (Prob 1–3)} &\longrightarrow \text{SupportCertificate}(\mathcal{C}_A) \\
&\longrightarrow \textbf{[Problem 4: Counterfactual Action Evaluation]} \longrightarrow \text{ActionEvaluation} \\
&\longrightarrow \text{Authorization Engine (Prob 7–9)} \longrightarrow \text{CapabilityToken Minting}
\end{aligned}$$

Problem 4 **SHALL NOT**:
* Mint cryptographic authorization tokens.
* Perform target-side capability or nonce validation.
* Execute distributed consensus.
* Directly invoke host actuators (cgroup/Netlink).

Problem 4 produces a formally reasoned, bounded **`ActionEvaluation`** contract passed to the downstream authorization authority.

---

## 3. The 5 Subproblems of Problem 4

Problem 4 decomposes into five sequential research subproblems:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              PROBLEM 4 RESEARCH DECOMPOSITION                          │
├───────────────────┬────────────────────────────────────────────────────────────────────┤
│ P4-A: State Model │ What exact mathematical state S_t is the evaluation operating on?  │
│                   │ S_t = ⟨ G_asset, G_trust, G_dep, X_runtime, X_sec, X_health ⟩      │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ P4-B: Action      │ What is the formal action algebra?                                 │
│      Semantics    │ A = ⟨ type, target, scope, duration, preconditions, reversibility ⟩│
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ P4-C: Causal      │ What would happen if we intervene?                                 │
│      Transition   │ P( S_{t+1:T} | do(A), S_t, E_{1:t}, M ) under partial observability│
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ P4-D: Impact      │ How do security and availability disturbances propagate?           │
│      Propagation  │ Hard vs soft dependencies, circuit breakers, fallback degradation  │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ P4-E: Bounded     │ How do we select an action under uncertainty?                      │
│      Decision     │ Constrained optimization vs Pareto dominance vs scalar utility     │
└───────────────────┴────────────────────────────────────────────────────────────────────┘
```

### 3.1 P4-A — State Representation ($S_t$)
The simulation requires an explicit state schema rather than an ad-hoc graph:
$$S_t = \Big\langle G_t^{\text{asset}}, \; G_t^{\text{trust}}, \; G_t^{\text{dep}}, \; X_t^{\text{runtime}}, \; X_t^{\text{sec}}, \; X_t^{\text{health}}, \; X_t^{\text{policy}} \Big\rangle$$
* $G_t^{\text{asset}}$: Host, container, process, and socket topology.
* $G_t^{\text{trust}}$: SPIFFE identities, mTLS meshes, and credential delegation chains.
* $G_t^{\text{dep}}$: Directed service call graphs, queue relationships, and storage dependencies.
* $X_t$: Continuous telemetry, error budgets, latency SLOs, and security posture.

### 3.2 P4-B — Action Semantics & Action Algebra
Actions cannot be unstructured text strings. Problem 4 formalizes an **Action Algebra**:
$$A = \Big\langle \text{type}, \; \text{target}, \; \text{scope}, \; \Delta t_{\text{duration}}, \; \text{reversibility}, \; \text{preconditions} \Big\rangle$$

Interventions span graduated operational primitives:
* $\text{Observe}$: Dynamic telemetry enrichment (eBPF tracing, verbose logging).
* $\text{Throttle}$: CPU/Bandwidth bandwidth bounding (`cpu.max`, tc token bucket).
* $\text{Freeze}$: Process tree suspension via cgroup v2 (`cgroup.freeze`).
* $\text{NetworkIsolate}$: Ingress/egress packet drops (Netlink / XDP / iptables).
* $\text{RevokeCredential}$: Immediate SPIFFE/TLS session certificate invalidation.
* $\text{Terminate}$: Process/container kill (`SIGTERM` $\to$ `SIGKILL`).

### 3.3 P4-C — Counterfactual Transition Mechanics ($do(A)$)
The central epistemic principle of Problem 4 is the distinction between **observational prediction** and **causal intervention**:
$$\boxed{P(S_{\text{next}} \mid A) \neq P(S_{\text{next}} \mid do(A))}$$

* **Observational:** "When Pod B is isolated, Service C usually exhibits 500 errors" (conflates normal correlation with intervention effects).
* **Interventional ($do(A)$):** "If we actively intervene and freeze Pod B *now*, what causal changes will propagate through the dependency graph given the current state?"

### 3.4 P4-D — Impact & Cascading Propagation
Graph edges do not represent uniform, deterministic failure links. Impact propagation must distinguish dependency coupling semantics:
* **Hard Dependency:** Downstream fails immediately if upstream fails.
* **Soft / Optional Dependency:** Downstream degrades non-critical features (e.g., recommendation engine fails, but checkout proceeds).
* **Replicated / Load-Balanced:** Upstream loss increases load on remaining replicas.
* **Cached / Asynchronous:** Circuit breaker buffers failure for duration $\tau_{\text{cache}}$.

### 3.5 P4-E — Bounded Multi-Objective Decision Support
The legacy scalar formula:
$$\mathcal{S}(A) = \alpha \Delta \text{Security} - \beta \text{Cost}_{\text{avail}} - \gamma \text{Irreversibility}$$
is inadequate without formal constraints. Problem 4 evaluates:
* **Constrained Optimization:** Maximizing security gain subject to hard availability SLO and blast-radius bounds.
* **Pareto Dominance:** Eliminating strictly dominated actions before evaluating policy tradeoffs.
* **Risk-Sensitive Decision Theory:** Evaluating Conditional Value at Risk (CVaR) under model uncertainty.

---

## 4. What Problem 4 is NOT

To maintain architectural integrity, Problem 4 explicitly excludes:
1. **Evidence Ontology & DSSE Envelope Design:** Frozen in Problem 1.
2. **Evidentiary Independence & Redundancy Projection:** Frozen in Problems 2 and 3.
3. **Cryptographic Capability-Token Minting & Key Hierarchies:** Governed by Problem 9.
4. **Target-Side Nonce & Replay Cache Validation:** Governed by Problem 9.
5. **Distributed Consensus:** K-ARGUS uses local/asymmetric verification, not Byzantine Paxos/Raft.
6. **Dashboard UI & Operator Rendering:** Belongs in the presentation layer.
7. **Unconstrained Reinforcement Learning:** Online policy learning without safety shielding is rejected as a security anti-pattern.

---

## 5. What Makes Problem 4 Inherently Hard

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE 7 INHERENT CHALLENGES                              │
├──────────────────────────┬─────────────────────────────────────────────────────────────┤
│ 1. Partial Observability │ Real cluster state S_t is never fully visible; telemetry    │
│                          │ contains unobserved hidden dependencies.                    │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 2. Dynamic Topology      │ Pods restart, IPs reallocate, auto-scalers mutate G_t       │
│                          │ continuously during the evaluation window.                  │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 3. Interventions Mutate  │ do(A) alters the graph topology itself, making simulation   │
│    the Graph             │ recursive and state-dependent.                              │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 4. Cascading Nonlinear   │ A small localized action can trigger cascading retry storms │
│    Failures              │ and circuit breaker tripping across unrelated zones.        │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 5. Redundancy & Caches   │ Microservices employ caches, fallbacks, and retry budgets   │
│                          │ that buffer or nonlinearly delay failures.                  │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 6. Adversarial           │ The attacker is an active agent who adapts when containment │
│    Adaptation            │ actions are deployed. Static counterfactuals decay rapidly. │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 7. Epistemic Uncertainty │ The system must strictly distinguish "predicted safe" from  │
│                          │ "verifiably bounded safe".                                  │
└──────────────────────────┴─────────────────────────────────────────────────────────────┘
```

---

## 6. Target Output Contract: The `ActionEvaluation` Schema

Problem 4 terminates by outputting an immutable, auditable **`ActionEvaluation`** record:

```json
{
  "evaluation_id": "eval-uuid-v4",
  "hypothesis_ref": "hyp-payment-pod-compromise",
  "candidate_action": {
    "action_type": "CgroupFreeze",
    "target_workload": "pod-payment-service-8f1b",
    "scope": "container-worker",
    "duration_lease_s": 30,
    "reversibility_tier": "REV_INSTANT_UNFREEZE"
  },
  "preconditions": [
    "target_cgroup_v2_frozen_state_valid",
    "backup_replica_health_verified"
  ],
  "counterfactual_prediction": {
    "predicted_security_gain": 0.88,
    "predicted_availability_loss": 0.12,
    "recovery_cost_score": 0.05,
    "confidence_interval": [0.78, 0.94],
    "simulation_horizon_s": 60
  },
  "dependency_blast_radius": {
    "direct_downstream_nodes": ["svc-checkout", "svc-fraud-check"],
    "cascading_risk_tier": "TIER_DEGRADED_FALLBACK",
    "sla_violation_probability": 0.03
  },
  "model_audit": {
    "causal_model_id": "scm-microservice-v1.4",
    "topology_snapshot_hash": "sha256-topo-8b2...",
    "assumptions": ["circuit_breaker_active_on_checkout"]
  },
  "recommended_autonomy_tier": "AUTONOMY_TIER_2_REVERSIBLE"
}
```

---

## 7. The 8 Core Research Questions for Problem 4

* **RQ4.1 (State Formalization):** What minimal state representation $S_t$ is necessary and sufficient to predict intervention outcomes?
* **RQ4.2 (Action Algebra):** How must containment actions be formalized so their operational semantics are machine-verifiable and composable?
* **RQ4.3 (Causal Counterfactuals):** How can K-ARGUS compute $P(S_{t+1:T} \mid do(A), S_t, E_t)$ under partial observability and hidden confounding?
* **RQ4.4 (Dependency Propagation):** How do failure, latency, and security disturbances propagate through heterogeneous microservice graphs?
* **RQ4.5 (Uncertainty Bounding):** How must topology incompleteness and model parameter variance constrain action choice?
* **RQ4.6 (Decision Selection):** Should action selection use constrained optimization, Pareto dominance, or risk-sensitive decision theory?
* **RQ4.7 (Safety & Blast-Radius Shielding):** How can the system guarantee that worst-case blast radius never exceeds policy under model error?
* **RQ4.8 (Adversarial Adaptation):** How should the counterfactual model account for adversary counter-moves and evasions?
