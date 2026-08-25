# Problem 4: Counterfactual, Dependency-Aware Action Evaluation

**Document ID:** PROB-04  
**Specification Version:** `1.0.0` (Comprehensive Research Foundation, SCM Interventions & Safe Control Architecture)  
**Status:** **ACTIVE / FOUNDATION SPECIFICATION (VERSION 1)**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/04_Problem_4_Counterfactual_Action_Evaluation.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md), [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/Core_Problems/03_Problem_3_Dependency_Metric_Projection.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary & Problem Scoping

Problems 1, 2, and 3 resolved the evidentiary and epistemic foundation:
* **Problem 1:** Defined atomic cryptographic evidence objects ($O_2$), DSSE envelope semantics, and decoupled provenance.
* **Problem 2:** Established Scoped Independence Assurance $\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})$, proved quadratic safety without PSD, and bounded continuous support $N_{\text{eff}}$.
* **Problem 3:** Deconstructed dependency projection into the tripartite tuple $\langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$, proved the sparse denominator identity $Q^+$, and formalized failure-domain diversity $N_{\text{div}}^{\text{fail}}$.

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

## 2. Theoretical Ancestry: The Intersection of Six Fields

K-ARGUS Problem 4 sits at the convergence of six mature engineering and computer science disciplines:
$$\boxed{\text{AIOps} \;+\; \text{SRE} \;+\; \text{ITOM} \;+\; \text{Chaos Engineering} \;+\; \text{Autonomic Computing (MAPE-K)} \;+\; \text{SOAR}}$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE SIX CONTRIBUTING FIELDS                               │
├────────────────────┬───────────────────────────────────────────────────────────────────┤
│ 1. AIOps           │ Runtime observability, real-time service topology, anomaly        │
│    (Dynatrace)     │ correlation, and automated causal root-cause analysis (RCA).      │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 2. ITOM            │ Configuration Management Databases (CMDB), service call maps, and │
│    (ServiceNow)    │ change-impact analysis across enterprise infrastructure.          │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 3. SRE             │ Service Level Objectives (SLOs), error budgets, graceful          │
│    (Google SRE)    │ degradation, and reliability bounding in distributed systems.     │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 4. Chaos Eng.      │ Controlled fault injection, blast-radius limits, steady-state     │
│    (Gremlin/AWS FIS│ hypotheses, and automated stop-condition triggers.                │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 5. Autonomic Comp. │ The canonical closed-loop adaptation architecture:                │
│    (MAPE-K Loop)   │ Monitor ──► Analyze ──► Plan ──► Execute over shared Knowledge.   │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 6. SOAR            │ Automated incident triage, containment playbooks, and response     │
│    (SecOps)        │ orchestration under security governance.                          │
└────────────────────┴───────────────────────────────────────────────────────────────────┘
```

### 2.1 The MAPE-K Architectural Mapping
Problem 4 formalizes the **PLAN** phase of the classical MAPE-K control loop:
$$\begin{aligned}
\textbf{MONITOR} &\longrightarrow \text{Problem 1 (Evidence Ingestion \& Normalization)} \\
\textbf{ANALYZE} &\longrightarrow \text{Problem 2 \& Problem 3 (Independence Assurance \& Redundancy Projection)} \\
\textbf{PLAN}    &\longrightarrow \textbf{Problem 4 (Counterfactual Action Evaluation)} \\
\textbf{EXECUTE} &\longrightarrow \text{Problems 7–9 (Capability Token Minting, Revalidation \& Actuation)} \\
\textbf{KNOWLEDGE} &\longrightarrow \text{Tri-Graph Topology, Causal Models, Historical Baselines, Policies}
\end{aligned}$$

$$\boxed{\text{Problem 4 is the PLAN stage of a closed-loop controller; it SHALL NOT execute actions directly.}}$$

---

## 3. Epistemic Foundations: The Three Levels of Prediction

A foundational contribution of Problem 4 is distinguishing three fundamentally different operations that prior security systems conflate:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              PEARL'S THREE PREDICTION LEVELS                           │
├──────────────────────────┬──────────────────────┬──────────────────────────────────────┤
│ Prediction Level         │ Mathematical Form    │ Meaning in Distributed Systems       │
├──────────────────────────┼──────────────────────┼──────────────────────────────────────┤
│ 1. Observational         │ P( Y | X )           │ "What usually happens when service X │
│    (Association)         │                      │ is unhealthy or stopped?"            │
├──────────────────────────┼──────────────────────┼──────────────────────────────────────┤
│ 2. Interventional        │ P( Y | do(X = x) )   │ "What happens if we actively freeze  │
│    (Action / Surgery)    │                      │ service X right now?"                │
├──────────────────────────┼──────────────────────┼──────────────────────────────────────┤
│ 3. Counterfactual        │ P( Y_x | X = x' )    │ "Given that latency spiked under X', │
│    (Retrospective / What-If)                   │ would it have spiked had we set X=x?"│
└──────────────────────────┴──────────────────────┴──────────────────────────────────────┘
```

* **Why Level 1 Fails:** In historical telemetry, pods that experience network isolation were usually already failing, crashing, or under heavy load. Observational conditioning confounds the *cause of failure* with the *effect of containment*.
* **Why K-ARGUS Requires Levels 2 & 3:** Containment is an active, surgical intervention $do(A)$. K-ARGUS must evaluate the causal consequences of graph surgery, not historical observational correlations.

---

## 4. The 4-Layer Graph Stack for Problem 4

Rather than forcing a single graph to handle topology, causality, and action plans simultaneously, Problem 4 formalizes a **4-Layer Graph Stack**:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 4-LAYER GRAPH ARCHITECTURE                            │
├───────────────────┬───────────────────────────┬────────────────────────────────────────┤
│ Layer             │ Formal Mathematical Object│ Content & Semantic Purpose             │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Layer 1: Topology │ G^topo = (V, E)           │ Structural substrate: pods, cgroups,   │
│ (The Substrate)   │                           │ processes, sockets, services, mTLS.    │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Layer 2: Causal / │ G^causal = (V, E, f_v)    │ Structural Causal Model (SCM) & DBN:   │
│ Transition Model  │                           │ P( S_{t+1} | Parents_t, do(A_t) )      │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Layer 3: Action   │ G^action = (A, ≺, Guard)  │ Action Plan DAG: serial, parallel, and │
│ Plan Workflow     │                           │ conditional steps with stop conditions.│
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Layer 4: Context  │ G^context (GraphRAG)      │ Explanatory incident history, runbooks,│
│ (Non-Authoritative)                           │ operator post-mortems (Zero Core Auth).│
└───────────────────┴───────────────────────────┴────────────────────────────────────────┘
```

$$\boxed{\text{Topology } (G^{\text{topo}}) \neq \text{Causal Model } (G^{\text{causal}}) \neq \text{Action Plan } (G^{\text{action}})}$$

---

## 5. Microservice Resilience Physics: Non-Linear Propagation

Real cloud microservices do **not** propagate failure like binary unweighted graphs (where an edge $A \to B$ means $B$ dies if $A$ dies). Modern cloud systems employ resilience patterns that fundamentally alter propagation physics:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        MICROSERVICE RESILIENCE PATTERN PROPAGATION                     │
├────────────────────┬───────────────────────────────────────────────────────────────────┤
│ 1. Circuit Breakers│ If upstream A freezes, Envoy/Istio circuit breaker trips to OPEN. │
│    (Envoy / Istio) │ Callers receive immediate fast fallbacks or cached defaults.      │
│                    │ Failure propagation is buffered for breaker cooldown τ_cool.      │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 2. Replica Capacity│ If 1 of K identical replicas is frozen, traffic load redistributes│
│    Redistribution  │ to the remaining K - 1 instances:                                 │
│                    │ λ_new = λ_old · (K / (K - 1))                                     │
│                    │ If λ_new < Capacity_max: Availability impact = 0.                 │
│                    │ If λ_new > Capacity_max: Non-linear queuing latency explosion.   │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 3. Typed Dependency│ Edge types dictate failure transmission:                          │
│    Semantics       │ • Hard Edge: Critical synchronous RPC (Downstream fails).         │
│                    │ • Soft Edge: Optional UI enrichment (Graceful degradation).       │
│                    │ • Async Queue: Kafka/RabbitMQ buffer absorbs outage for duration t│
│                    │ • Read-Through Cache: Redis serves stale reads for TTL t_cache.   │
├────────────────────┼───────────────────────────────────────────────────────────────────┤
│ 4. Retry Storm     │ Sudden termination triggers exponential retry loops from callers. │
│    Amplification   │ If callers lack jitter or retry budgets, retries saturate network │
│                    │ buffers, causing a self-inflicted outage on unrelated services.   │
└────────────────────┴───────────────────────────────────────────────────────────────────┘
```

### 5.1 Multi-Level Blast Radius
Problem 4 replaces simple reachability with a 3-tier blast radius hierarchy:
1. **Structural Blast Radius ($BR_{\text{struct}}$):** All topologically reachable nodes in $G^{\text{topo}}$ ($O(V+E)$ upper bound).
2. **Probabilistic Blast Radius ($BR_{\text{prob}}$):** Nodes with non-trivial degradation probability ($P(\text{impact}) > \epsilon$).
3. **Counterfactual Blast Radius ($BR_{\text{cf}}$):** The expected affected set under specific surgical intervention $do(A)$, accounting for replica redistribution, circuit breakers, and cached fallbacks.

---

## 6. The "Decision-Sufficient" Model Principle

### The Digital Twin Trap
A cloud-native Kubernetes cluster involves autoscaling, dynamic packet routing, OS page caching, garbage collection, and human operator actions. Attempting to build an **exact digital twin** of production is mathematically and computationally intractable.

### The Resolution: Decision-Sufficiency via Localized Causal Subgraphs
Following Adobe Research & Purdue (NeurIPS causal discovery), K-ARGUS extracts only the **relevant causal neighborhood**:
$$G_{\text{relevant}}(T, A) \subset G_{\text{system}}$$
* **The Decision-Sufficient Criterion:** The causal model needs only sufficient fidelity to determine whether candidate action $A$ satisfies or violates the organizational safety envelope. Variables outside the causal reach of $A$ and $T$ are marginalized out.

---

## 7. Action Algebra & Graduated Containment Primitives

Interventions in Linux / Kubernetes are structured as a typed, machine-verifiable algebra:
$$A = \big\langle \text{id}, \; \text{type}, \; \text{target\_uid}, \; \text{scope}, \; \Delta t_{\text{lease}}, \; \mathcal{R}_{\text{tier}}, \; \text{preconditions}, \; \text{rollback\_fn} \big\rangle$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE GRADUATED ACTION PRIMITIVES TABLE                                  │
├─────────┬──────────────────────┬──────────────────────┬─────────────┬──────────────────────────────────┤
│ Tier    │ Action Primitive     │ Linux / K8s Mechanism│Reversibility│ Forensic / Operational Impact    │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼──────────────────────────────────┤
│ Tier E0 │ Dynamic Observe      │ eBPF tracepoints,    │ Instant     │ Zero service impact; collects    │
│         │                      │ auditd verbose logging│ (Passive)  │ enriched syscall forensic data.  │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼──────────────────────────────────┤
│ Tier E1 │ Process Throttle     │ cgroup v2 cpu.max /  │ Instant     │ Degrades throughput; slows down  │
│         │                      │ Netlink tc token bkt │ (Lossless)  │ adversary execution without crash│
├─────────┼──────────────────────┼──────────────────────┼─────────────┼──────────────────────────────────┤
│ Tier E2 │ Cgroup Freeze        │ cgroup v2            │ Instant     │ Suspends process tree in kernel; │
│         │                      │ cgroup.freeze = 1    │ (Zero Loss) │ PRESERVES in-memory forensic     │
│         │                      │                      │             │ state; unfreeze restores exec.   │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼──────────────────────────────────┤
│ Tier E3 │ Network Isolate      │ eBPF XDP / tc drop,  │ Seconds     │ Cuts ingress/egress; cgroup stays│
│         │                      │ Netlink ipset deny   │ (Lossless)  │ alive for forensic memory dumps. │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼──────────────────────────────────┤
│ Tier E4 │ Identity Revocation  │ SPIFFE mTLS cert     │ Hard        │ Workload cannot authenticate to  │
│         │                      │ invalidation / token │ (Re-auth    │ peers; triggers downstream mTLS  │
│         │                      │ blacklisting         │ required)   │ handshake drops.                 │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼──────────────────────────────────┤
│ Tier E5 │ Container Terminate  │ SIGTERM ──► SIGKILL  │ Irreversible│ DESTROYS volatile memory and     │
│         │ (Destroy)            │ Pod eviction         │ (Fatal)     │ forensic evidence; triggers      │
│         │                      │                      │             │ ReplicaSet replacement churn.    │
└─────────┴──────────────────────┴──────────────────────┴─────────────┴──────────────────────────────────┘
```

### 7.1 Principle: Action Guard Conditions & Stop Conditions (AWS FIS Pattern)
Borrowing from AWS Fault Injection Service and Steadybit, every intervention is bound to **steady-state guard conditions**:
$$\text{Guard}(A) = \begin{cases}
\text{ALLOW} & \text{if all steady-state invariant assertions hold} \\
\text{ABORT / ROLLBACK} & \text{if critical SLO latency threshold is breached} \\
\text{ESCALATE} & \text{if epistemic model uncertainty exceeds bounds}
\end{cases}$$

---

## 8. Multi-Objective Decision Support: Constrained Optimization

The legacy formula $\mathcal{S}(A) = \alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$ is rejected because scalar weighting allows high security gains to justify catastrophic production blackouts.

### 8.1 The Constrained Safe Control Formulation
K-ARGUS formulates action selection as a **Constrained, Risk-Sensitive Optimization Problem**:

$$\boxed{\begin{aligned}
\max_{A \in \mathcal{A}} \quad & \mathbb{E}\Big[ \Delta \text{Security}(A) \Big] \\
\text{subject to:} \quad & P\Big( \text{SLO\_Violation}(A) \Big) \le \epsilon_{\text{SLO}} \\
& \text{Worst-Case Blast Radius}(A) \le B_{\text{max}}(\text{Policy}) \\
& \text{Reversibility Tier}(A) \le \text{AutonomyLimit}(N_{\text{eff}}^{\text{low}}, N_{\text{div}}^{\text{fail,low}}) \\
& \text{CVaR}_{0.05}\Big( \text{Cost}_{\text{avail}}(A) \Big) \le \text{TailRiskLimit}
\end{aligned}}$$

### 8.2 The Unified Epistemic Philosophy Across Problems 3 and 4
A beautiful mathematical symmetry unites the K-ARGUS architecture:
* **In Problem 3:** Unobserved or missing dependency evidence conservatively **reduces evidentiary support** ($U \uparrow \implies R^+ \to 1.0 \implies N_{\text{eff}}^{\text{low}} \downarrow$).
* **In Problem 4:** Unobserved topology or transition uncertainty conservatively **reduces action aggression** ($U_{\text{topo}} \uparrow \implies \text{CVaR}_{\text{risk}} \uparrow \implies \text{Restricts Autonomy Tier}$).

$$\boxed{\textbf{Uncertainty always degrades automation toward safe, conservative states.}}$$

---

## 9. The 3-Tier Hybrid Action Evaluation Architecture

Problem 4 solves the evaluation problem via a **3-Tier Engine**:

```text
                  CANDIDATE ACTIONS A + STATE S_t + CERTIFICATE C_A
                                           │
                                           ▼
                 [TIER 1: DETERMINISTIC TOPOLOGICAL SHIELD]
                 • Traverses typed dependency DAG in O(V + E)
                 • Computes hard conservative blast-radius bound B_max
                 • Prunes actions violating organizational invariants
                 • Clamps reversibility tier to AutonomyLimit(N_eff^low)
                                           │
                                           ▼ (Feasible Action Set A_feasible)
                 [TIER 2: RESILIENCE-AWARE SCM COUNTERFACTUAL ENGINE]
                 • Clones active local causal neighborhood G_relevant
                 • Injects surgical intervention do(A)
                 • Propagates disturbance through circuit breakers & capacity buffers
                 • Computes counterfactual distribution: P(S_CF | do(A), S_t, E_t)
                 • Evaluates CVaR_0.05 tail risk for availability loss
                                           │
                                           ▼
                 [TIER 3: CONSTRAINED OPTIMIZATION & CONTRACT PACKAGING]
                 • Identifies Pareto-undominated actions
                 • Selects bounded optimal action A*
                 • Emits immutable, signed ActionEvaluation contract
                                           │
                                           ▼
                            [DOWNSTREAM AUTHORIZATION ENGINE]
```

---

## 10. The Canonical Invariants for Problem 4 (`INV-ACT-01` to `INV-ACT-14`)

1. **`INV-ACT-01` (Ephemeral Identity Anchor):** State graph nodes are permanently bound to immutable Kubernetes `metadata.uid` and SPIFFE IDs; ephemeral IP addresses and pod names cannot serve as identity anchors.
2. **`INV-ACT-02` (Self-Healing Lease):** Automated interventions of Tier E1–E3 must possess an expiring lease $\Delta t_{\text{lease}}$; un-renewed leases automatically self-revert to safe operational defaults.
3. **`INV-ACT-03` (Interventional Distinction):** Action consequences must be evaluated via surgical causal intervention $do(A)$, never through observational conditioning ($P(S \mid A) \neq P(S \mid do(A))$).
4. **`INV-ACT-04` (Non-Compensatory Safety):** Security benefits cannot mathematically compensate for violations of hard availability SLO constraints ($\Delta \text{Sec}$ cannot trade off against unbounded downtime).
5. **`INV-ACT-05` (Forensic State Preservation):** The system must prioritize reversible process suspension (cgroup freeze, Tier E2) over destructive process termination (Tier E5) whenever forensic memory analysis is active.
6. **`INV-ACT-06` (Resilience-Aware Propagation):** Impact propagation must model circuit breaker states, replica capacity buffers, and typed dependency edges; unweighted binary reachability cannot serve as the sole propagation model.
7. **`INV-ACT-07` (Tail-Risk Gating / CVaR):** Containment actions must be bounded by worst-case 5% tail risk ($\text{CVaR}_{0.05}$), not merely expected average-case values.
8. **`INV-ACT-08` (Strict Autonomy Gating):** An action of Reversibility Tier $E_k$ can only be evaluated if supported by the corresponding assurance level ($I_k$) and effective support ($N_{\text{eff}}^{\text{low}}$) from Problem 2/3.
9. **`INV-ACT-09` (Zero Authorization Authority):** Problem 4 emits `ActionEvaluation`; it possesses zero authority to mint capability tokens or directly trigger local actuators.
10. **`INV-ACT-10` (Deterministic Shield Veto):** If an action's worst-case structural blast radius violates organizational policy, the Tier 1 Topological Shield executes an inviolable veto.
11. **`INV-ACT-11` (Model Provenance & Horizon):** Every `ActionEvaluation` must record its causal model ID, simulation horizon $\Delta t_{\text{sim}}$, and topological snapshot digest.
12. **`INV-ACT-12` (Fail-Closed on Unbounded Uncertainty):** When epistemic graph uncertainty $U_{\text{topo}}$ exceeds policy bounds, autonomous containment is blocked and escalated to human operator review.
13. **`INV-ACT-13` (Decision-Sufficient Scoping):** Counterfactual simulation is scoped to the localized causal neighborhood $G_{\text{relevant}}(T, A)$; whole-cluster simulation is rejected as computationally intractable.
14. **`INV-ACT-14` (Zero Authority for Generative RAG):** LLMs and GraphRAG systems are strictly restricted to human explanations; they possess zero authority in computing counterfactual probabilities or evaluating constraints.

---

## 11. Problem 4 Deep-Study Program (Study A through Study G)

```text
STUDY A: Structural Causal Models & do-Calculus (Pearl, Bareinboim, Identifiability)
STUDY B: Temporal Causal & State Models (DBNs, Petri Nets, Time-Lagged Causality)
STUDY C: Microservice Dependency & Failure Propagation (Circuit Breakers, Cascades)
STUDY D: Safe Control & Robust Planning (Model Predictive Control, Constrained MDPs)
STUDY E: Runtime Safety Shields & Stop Conditions (Alshiekh Shielding, AWS FIS Guards)
STUDY F: Industrial Benchmarking (Dynatrace, ServiceNow ITOM, Gremlin, Chaos Mesh)
STUDY G: Algorithmic Synthesis & Formal Freezing of PROB-04
```

$$\boxed{\text{VERSION 1.0.0 OF PROBLEM 4 IS LOGGED, COMMITTED, AND READY FOR ITERATIVE SYNTHESIS.}}$$
