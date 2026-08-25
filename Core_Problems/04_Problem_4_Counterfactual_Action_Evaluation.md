# Problem 4: Counterfactual, Dependency-Aware Action Evaluation

**Document ID:** PROB-04  
**Specification Version:** `1.0.0` (Master Foundation Specification: Causal SCMs, Industrial Systems Synthesis & Safe Control Architecture)  
**Status:** **ACTIVE / CANONICAL FOUNDATION SPECIFICATION (VERSION 1)**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/04_Problem_4_Counterfactual_Action_Evaluation.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md), [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/Core_Problems/03_Problem_3_Dependency_Metric_Projection.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary & Problem Scoping

Problems 1, 2, and 3 resolved the evidentiary and epistemic foundations of K-ARGUS:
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

## 3. Comparative Industrial Systems Analysis

Mature platforms in industry implement major components of what K-ARGUS synthesizes, but each exhibits specific boundaries that K-ARGUS addresses:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   INDUSTRIAL SYSTEMS ANALYSIS MATRIX                                   │
├──────────────────────┬──────────────────────────────────────────┬──────────────────────────────────────┤
│ Platform / System    │ Core Operational Mechanism               │ Architectural Lesson for K-ARGUS     │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Dynatrace            │ Smartscape real-time topology + Davis    │ Topology is a computational context  │
│ (AIOps Leader)       │ AI causal RCA + Problem Graph blast      │ layer for diagnosis; causal AI must  │
│                      │ radius + agentic remediation workflows.  │ separate Evidence from Authority.    │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ ServiceNow ITOM      │ CMDB service mapping + alert correlation │ Industry is moving from simple graph │
│ (Enterprise ITOM)    │ + agentic change-impact analysis         │ reachability to semantic reasoning   │
│                      │ predicting propagation likelihood.       │ about redundancy and failure logic.  │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ PagerDuty            │ Service Graph modeling business/technical│ Blast radius must connect low-level  │
│ (Incident Management)│ dependencies + automated AWS remediation │ containers to high-level customer-   │
│                      │ workflows via role assumption.           │ facing business services.            │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Splunk ITSI          │ Service dependencies + predictive health │ Historical health prediction is      │
│ (Service Health)     │ analytics forecasting future KPI states. │ observational P(S_{t+30}|obs), NOT   │
│                      │                                          │ counterfactual interventional do(A). │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Azure App Insights   │ Application Map tracking HTTP/SQL calls  │ Graphs are inherently noisy; edge    │
│ (APM / Tracing)      │ + Intelligent View filtering critical    │ weights must reflect propagation     │
│                      │ failure relationships via ML.            │ likelihood, not raw existence.       │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ AWS Resilience Hub   │ Resource collection modeling + RTO/RPO   │ Resilience models must integrate     │
│ & AWS FIS            │ targets + Fault Injection Service with   │ steady-state hypotheses and automated│
│                      │ automated CloudWatch stop conditions.    │ stop conditions to abort tests.      │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Gremlin &            │ Automated dependency discovery via DNS/  │ Controlled blast radius: never jump  │
│ Steadybit            │ sockets + percentage-based targets +     │ from uncertainty to 100% blast       │
│                      │ continuous health checks and rollback.   │ radius; actions need emergency stops.│
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Harness Chaos &      │ Hypothesis-driven failure injection:     │ Interventions are formal hypotheses: │
│ Chaos Mesh           │ steady-state ──► inject ──► validate.    │ H: System maintains SLO under do(A). │
│                      │ Serial, parallel, and nested workflows.  │ Action space is an Action Plan DAG.  │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Keptn                │ Cloud-native event-driven remediation    │ Automated containment requires a     │
│                      │ triggered by problem events.             │ causal "what-if" evaluation layer    │
│                      │                                          │ between problem event and execution. │
└──────────────────────┴──────────────────────────────────────────┴──────────────────────────────────────┘
```

---

## 4. Academic Research Literature Survey

A deep survey of academic research in distributed systems, causal root-cause analysis (RCA), and automated remediation establishes the state of the art:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   ACADEMIC LITERATURE BENCHMARK MATRIX                                 │
├──────────────────────┬──────────────────────────────────────────┬──────────────────────────────────────┤
│ Research Paper / Lab │ Core Algorithmic Innovation              │ Formal Finding & Lesson for K-ARGUS  │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ MicroHECL            │ Service call graph anomaly propagation   │ Dense graph traversal requires online│
│ (Alibaba, 2021)      │ analysis; prunes irrelevant paths to     │ pruning to avoid computational DoS   │
│                      │ achieve 68% top-3 RCA hit ratio.         │ during cascading incidents.          │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Groot                │ Real-time event causality graph combining│ Real operational graphs combine      │
│ (arXiv, 2021)        │ metrics, logs, and SRE domain rules;     │ metrics, logs, and events into causal│
│                      │ 95% top-3 accuracy across 1000s of svcs. │ events, not just raw service edges.  │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ CausalRCA            │ Causal structure learning on microservice│ Moving from simple correlation to    │
│ (ScienceDirect, 2023)│ metrics; addresses non-linearities and   │ causal graphs is essential, but RCA  │
│                      │ non-Gaussian distribution assumptions.   │ localizes causes; it does not plan.  │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Adobe / Purdue       │ Intervention-based hierarchical causal   │ We do NOT need to simulate the whole │
│ (NeurIPS, 2022)      │ discovery; learns only the relevant      │ cluster; localize simulation to the  │
│                      │ causal neighborhood of likely root cause.│ active neighborhood G_relevant(T, A).│
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ DiagFusion           │ Multimodal graph combining metrics, logs,│ Topology alone is insufficient; state│
│ (arXiv, 2023)        │ traces, and deployments evaluated via GNN│ must fuse telemetry with security    │
│                      │ for root-cause localization.             │ evidence objects (Problem 1).        │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ CIRCA-SH             │ Closed-loop causal system: detects       │ Direct precedent for K-ARGUS P4:     │
│ (ScienceDirect, 2026)│ anomalies, builds causal structure, ranks│ observation ──► SCM ──► counter-     │
│                      │ causes, and generates self-healing plans.│ factual ──► risk-bounded remediation.│
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Cloud-Network RCA    │ Temporal causal graphs from binary       │ Time lags matter: temporal causal    │
│ (arXiv, 2026)        │ signals using Granger causality and      │ graphs are mandatory; static DAGs    │
│                      │ conditional independence with time lags. │ lose event sequencing.               │
├──────────────────────┼──────────────────────────────────────────┼──────────────────────────────────────┤
│ Systematic Survey    │ Evaluated 9 causal discovery methods and │ NO single causal model dominates;    │
│ (arXiv, 2024)        │ 21 RCA methods across microservice sets. │ K-ARGUS must maintain a model        │
│                      │ Proved synthetic sets fail in real life. │ portfolio bounded by hard guards.    │
└──────────────────────┴──────────────────────────────────────────┴──────────────────────────────────────┘
```

### 4.1 Empirical Benchmark Insights & The Model Portfolio Mandate (2024 Microservice Study)
A 2024 systematic empirical evaluation of causal RCA methods for microservices tested nine causal-discovery algorithms and 21 root-cause localization methods across diverse production-like benchmarks ([arXiv:2408.13729](https://arxiv.org/abs/2408.13729)). The findings provide two critical lessons for K-ARGUS:
1. **No Single Method Dominates:** No individual causal-discovery or RCA technique consistently outperforms others across differing architectures, traffic loads, and fault topologies.
2. **Synthetic vs. Production Divergence:** Algorithms that achieve high benchmark scores on synthetic datasets often fail under real production telemetry noise, missing links, and metric latency.

$$\boxed{\textbf{Architectural Mandate: Reject the single AI model fallacy. K-ARGUS must maintain a Model Portfolio with conservative baseline fallbacks and hard topological shields.}}$$

## 5. What K-ARGUS Does NOT Claim to Invent vs The Real Core Contribution

To ensure scientific and architectural integrity, K-ARGUS explicitly bounds its research novelty:

### What K-ARGUS Does NOT Claim:
1. We did **not** invent service dependency graphs (Dynatrace, ServiceNow, OpenTelemetry already did).
2. We did **not** invent AI-driven root-cause analysis (MicroHECL, Groot, CausalRCA already did).
3. We did **not** invent automated remediation (AWS SSM, Keptn, SOAR already did).
4. We did **not** invent counterfactual reasoning for distributed systems (CIRCA-SH and causal SRE already did).

### The Real Core Novelty of K-ARGUS:
$$\boxed{\begin{aligned}
&\textbf{The formal integration of: Evidence Independence (Prob 1–3) } \;+\; \textbf{Security vs Failure Separation} \\
&\quad+\; \textbf{Dependency-Aware Counterfactual Containment (Prob 4)} \;+\; \textbf{Bounded Autonomous Authority (Prob 7–9)} \\
&\textbf{operating in real-time under partially untrusted, potentially adversarial evidence.}
\end{aligned}}$$

In existing AIOps/ITOM systems:
* An operational incident has already occurred.
* Telemetry is assumed to be honest (non-Byzantine).
* Remediation is optimized purely for restoring availability.

In K-ARGUS:
* An active, malicious adversary may be manipulating telemetry to induce false containment.
* Evidence may be correlated, redundant, or falsified.
* The intervention itself carries high availability and security blast-radius risks.
* **Problem 4 is a security-aware, risk-sensitive control problem under adversarial uncertainty.**

---

## 6. The 4-Layer Graph Stack for Problem 4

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

## 7. Epistemic Foundations: Pearl's Three Levels of Prediction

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

## 8. Mathematical Foundation I: Structural Causal Models (SCMs) & Graph Surgery

A Structural Causal Model (SCM) represents the generative mechanisms of the distributed system:
$$\mathcal{M} = \big\langle \mathbf{U}, \; \mathbf{V}, \; \mathbf{F}, \; P(\mathbf{U}) \big\rangle$$
* $\mathbf{U}$: Exogenous background variables (incoming traffic volume, attacker actions, hardware jitter, external API availability).
* $\mathbf{V}$: Endogenous system variables (process state, pod health, network socket state, error rate, p99 latency).
* $\mathbf{F} = \{f_v\}_{v \in \mathbf{V}}$: Structural causal functions: $v = f_v(\text{Parents}(v), U_v)$.
* $P(\mathbf{U})$: Probability distribution over exogenous disturbances.

### 8.1 The Surgical Intervention Operator ($do(A)$)
Applying containment action $A$ (e.g., $A = \text{CgroupFreeze}(\text{Pod } T)$) does not observe $X_T = \text{Frozen}$. It performs **graph surgery**:
1. All natural incoming structural equations into target variable $X_T$ are deleted:
   $$X_T = f_T(\text{Parents}(X_T), U_T) \quad\xrightarrow{\quad do(X_T = a)\quad}\quad X_T \equiv a$$
2. All other structural equations $f_j$ ($j \neq T$) and background disturbance distributions $P(\mathbf{U})$ remain strictly unchanged.
3. Downstream consequences propagate through the surgically modified model $\mathcal{M}_{do(A)}$:
   $$P(S_{t+1:t+H} \mid do(A)) = P_{\mathcal{M}_{do(A)}}(S_{t+1:t+H})$$

### 8.2 Counterfactual Twin Networks (Abduction, Action, Prediction)
To answer retrospective counterfactual queries under active evidence $E_t$:
1. **Abduction:** Condition on observed state $S_t$ and evidence $E_t$ to compute the posterior distribution over exogenous background disturbances:
   $$P(\mathbf{U} \mid S_t, E_t)$$
2. **Action:** Apply surgical modification $do(A)$ to structural equations $\mathbf{F}$, setting target variables to their intervention values.
3. **Prediction:** Propagate the abduced disturbances $\mathbf{U}$ through the surgically altered model $\mathcal{M}_{do(A)}$ to evaluate the counterfactual state distribution:
   $$\boxed{P\Big( S_{t+1:t+H}^{\text{CF}} \;\Big|\; do(A), \; S_t, \; E_t, \; \mathcal{M} \Big)}$$

---

## 9. Mathematical Foundation II: Temporal Dynamics, DBNs & Petri Nets

A distributed system is inherently dynamic and time-dependent. An action applied at $t_0$ triggers delayed consequences:
$$\text{Credential Revocation } (t_0) \longrightarrow \text{mTLS Handshake Failures } (t_1) \longrightarrow \text{Client Retries } (t_2) \longrightarrow \text{Database Connection Pool Saturation } (t_3)$$

### 9.1 Dynamic Bayesian Networks (DBNs)
DBNs extend Bayesian networks across time slices:
$$P(S_t \mid S_{t-1}, do(A_{t-1})) = \prod_{v \in \mathbf{V}} P(v_t \mid \text{Parents}(v_t), \text{Parents}(v_{t-1}), do(A_{t-1}))$$
This allows K-ARGUS to model latency propagation, circuit breaker trip timeouts ($\tau_{\text{cool}}$), and cache TTL expiration ($t_{\text{cache}}$).

### 9.2 Stochastic Petri Nets for Concurrent System Transitions
Microservices exhibit concurrent state transitions (e.g., network isolation occurring simultaneously with a connection retry storm). Stochastic Petri Nets model:
* Places (system states: `Healthy`, `Frozen`, `Degraded`, `Failed`).
* Transitions (actions, timeouts, circuit breaker trips).
* Tokens (active connection pool capacities, request concurrency slots).

*Architectural Role:* The 2026 PN–DBN literature demonstrates that Petri Nets model concurrent physical execution, while embedded DBNs provide probabilistic temporal reasoning.

### 9.3 Temporal Anomaly Ordering & Neural Granger Causality
Static dependency graphs capture structural connectivity but miss critical temporal sequencing. An incident unfolds as an ordered trajectory:
$$\text{Credential Mutation } (t_0) \longrightarrow \text{Privileged Process } (t_1) \longrightarrow \text{Outbound Socket } (t_2) \longrightarrow \text{Database Saturation } (t_3)$$
Recent microservice causal research ([arXiv:2402.01140](https://arxiv.org/abs/2402.01140)) highlights that neural Granger causality explicitly integrates time-lagged telemetry. An anomaly at $t_1$ following $t_0$ indicates directional propagation rather than static undirected correlation.

$$\boxed{G^{\text{causal}} \text{ must incorporate directional temporal lags, ensuring actions intervene on root drivers rather than downstream echoes.}}$$

---

## 10. Mathematical Foundation III: Multi-Level Blast Radius & Microservice Resilience

Problem 4 replaces simple reachability with a 3-tier blast radius hierarchy:
1. **Structural Blast Radius ($BR_{\text{struct}}$):** All topologically reachable nodes in $G^{\text{topo}}$ ($O(V+E)$ upper bound).
2. **Probabilistic Blast Radius ($BR_{\text{prob}}$):** Nodes with non-trivial degradation probability ($P(\text{impact}) > \epsilon$).
3. **Counterfactual Blast Radius ($BR_{\text{cf}}$):** The expected affected set under specific surgical intervention $do(A)$, accounting for replica redistribution, circuit breakers, and cached fallbacks.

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

### 10.1 Concrete Multi-Action Walkthrough: The Payment API Scenario
To demonstrate why naive reachability fails and how counterfactual evaluation operates in practice, consider an active incident:
$$\text{Internet Ingress} \longrightarrow \text{Frontend} \longrightarrow \text{Auth Service} \longrightarrow \text{Payment API} \longrightarrow \text{Database Cluster}$$

K-ARGUS receives an independently supported certificate ($\mathcal{C}_A$) indicating the `Payment API` container has been compromised. The controller evaluates five candidate containment actions:
* $A_1 = \text{Observe (Tier E0)}$: Security reduction = Low | Availability impact $\approx 0$ | Reversibility = Instant.
* $A_2 = \text{Rate Limit (Tier E1)}$: Security reduction = Medium | Availability impact = Low | Reversibility = High.
* $A_3 = \text{Cgroup Freeze (Tier E2)}$: Security reduction = High | Availability impact = Low/Medium | Reversibility = Instant (preserves forensic memory).
* $A_4 = \text{Network Isolate (Tier E3)}$: Security reduction = Very High | Availability impact = Potentially Severe | Reversibility = High.
* $A_5 = \text{Kill Pod (Tier E5)}$: Security reduction = Very High | Availability impact = Potentially Catastrophic | Irreversibility = Permanent (destroys memory & evidence).

**The Naive Industry Approach:**
$$\text{Threat Confidence High} \Longrightarrow \text{Execute } A_5 \text{ (Kill Pod)}$$
*Result:* Outage across the entire checkout funnel, lost revenue, and destroyed RAM forensics.

**The K-ARGUS Counterfactual Evaluation:**
The dependency-aware model evaluates downstream consumers:
$$\text{Payment API} \longrightarrow \{\text{Checkout}, \text{Fraud Detection}, \text{Billing}, \text{Reporting}\}$$
However, the structural causal model uncovers resilience mechanisms:
1. `Checkout` has an active fallback path: $\text{Checkout} \xrightarrow{\text{fallback}} \text{Cached Auth / Payment Queue}$.
2. `Payment API` has 4 healthy peer replicas; freezing 1 pod redistributes load to $4/3 = 1.33\times$ capacity, which remains below the saturation knee ($\lambda < \text{Capacity}_{\text{max}}$).
3. Therefore, $A_3$ (Cgroup Freeze) achieves **88% security mitigation with near-zero availability degradation**, while preserving full in-memory process forensics for incident responders.

$$\boxed{\textbf{Crucial Distinction: Graph reachability sees an outage; counterfactual resilience evaluation finds safe, reversible containment.}}$$

---

## 11. Mathematical Foundation IV: The "Decision-Sufficient" Model Principle

### The Digital Twin Trap
A cloud-native Kubernetes cluster involves autoscaling, dynamic packet routing, OS page caching, garbage collection, and human operator actions. Attempting to build an **exact digital twin** of production is mathematically and computationally intractable.

### The Resolution: Decision-Sufficiency via Localized Causal Subgraphs
Following Adobe Research & Purdue (NeurIPS causal discovery), K-ARGUS extracts only the **relevant causal neighborhood**:
$$G_{\text{relevant}}(T, A) \subset G_{\text{system}}$$
* **The Decision-Sufficient Criterion:** The causal model needs only sufficient fidelity to determine whether candidate action $A$ satisfies or violates the organizational safety envelope. Variables outside the causal reach of $A$ and $T$ are marginalized out.

---

## 12. Linux & Kubernetes Action Algebra ($\mathbb{A}$) & Action Plan DAGs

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

### 12.1 The Action Plan DAG (Chaos Mesh Workflow Pattern)
An action is not always a single atomic event. Complex graduated containment executes as an **Action Plan DAG** ($G^{\text{action}}$):
$$\text{Observe (E0)} \longrightarrow \text{Rate Limit (E1)} \xrightarrow{\text{if attack persists}} \text{Cgroup Freeze (E2)} \xrightarrow{\text{after dump}} \text{Network Isolate (E3)}$$
Where each transition is gated by explicit sensor verification and lease timers.

### 12.2 Principle: Action Guard Conditions & Stop Conditions (AWS FIS Pattern)
Borrowing from AWS Fault Injection Service and Steadybit, every intervention is bound to **steady-state guard conditions**:
$$\text{Guard}(A) = \begin{cases}
\text{ALLOW} & \text{if all steady-state invariant assertions hold} \\
\text{ABORT / ROLLBACK} & \text{if critical SLO latency threshold is breached} \\
\text{ESCALATE} & \text{if epistemic model uncertainty exceeds bounds}
\end{cases}$$

---

## 13. Mathematical Foundation V: Safe Control Theory, Robust MDPs & Minimax Optimization

The legacy formula $\mathcal{S}(A) = \alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$ is rejected because scalar weighting allows high security gains to justify catastrophic production blackouts.

### 13.1 Robust MDP with Transition Uncertainty Sets ($\mathcal{P}_{S,A}$)
In real cloud systems, the transition model $T(S, A)$ is not known with exact certainty. Following robust Markov Decision Process (Robust MDP) theory, transition probabilities belong to an uncertainty set:
$$P(S' \mid S, A) \in \mathcal{P}_{S,A}$$
The optimal action is selected via **Minimax Risk Optimization**:

$$\boxed{A^* = \arg\max_{A \in \mathcal{A}} \; \min_{P \in \mathcal{P}_{S,A}} \; \mathbb{E}_P\Big[ \Delta \text{Security}(A) \Big]}$$
$$\text{subject to: } \sup_{P \in \mathcal{P}_{S,A}} P\Big( \text{SLO\_Violation}(A) \Big) \le \epsilon_{\text{SLO}}$$
$$\text{and } \text{Worst-Case Blast Radius}(A) \le B_{\text{max}}(\text{Policy})$$

### 13.2 Separation of Hard Safety Constraints from Optimization Objectives
* **Hard Inviolable Constraints:**
  1. Availability SLO breach probability: $\sup_{P} P(\text{Outage}) \le \epsilon$.
  2. Structural blast-radius limit: $BR_{\text{struct}}(A) \le B_{\text{max}}$.
  3. Autonomy ceiling: $\mathcal{R}_{\text{tier}}(A) \le \text{AutonomyLimit}(N_{\text{eff}}^{\text{low}}, N_{\text{div}}^{\text{fail,low}})$.
* **Optimization Objective (Evaluated ONLY among Safe Actions):**
  $$\max_{A \in \mathcal{A}_{\text{safe}}} \Big( \Delta \text{Security}(A) - \text{LatencyCost}(A) - \text{RecoveryCost}(A) \Big)$$

---

## 14. The 3-Tier Hybrid Action Evaluation Architecture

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

## 15. Target Output Contract: The `ActionEvaluation` Data Schema

```json
{
  "evaluation_id": "eval-uuid-v4",
  "hypothesis_ref": "hyp-payment-pod-compromise",
  "support_certificate_ref": "cert-uuid-v4",
  "candidate_action": {
    "action_type": "CgroupFreeze",
    "target_workload_uid": "pod-payment-service-8f1b-uid",
    "target_spiffe_id": "spiffe://cluster.local/ns/prod/sa/payment",
    "scope": "container-worker",
    "duration_lease_s": 30,
    "reversibility_tier": "REV_INSTANT_UNFREEZE",
    "rollback_command": "cgroup.freeze = 0"
  },
  "preconditions": [
    "target_cgroup_v2_frozen_state_valid",
    "peer_replicas_healthy_count >= 3"
  ],
  "counterfactual_prediction": {
    "predicted_security_gain": 0.88,
    "predicted_availability_loss": 0.04,
    "cvar_tail_availability_loss": 0.09,
    "recovery_cost_score": 0.02,
    "confidence_interval": [0.82, 0.94],
    "simulation_horizon_s": 60
  },
  "blast_radius_bounds": {
    "structural_br_nodes": ["svc-checkout", "svc-fraud-check"],
    "probabilistic_br_nodes": [{"node": "svc-checkout", "p_degraded": 0.03}],
    "counterfactual_br_nodes": [],
    "circuit_breaker_active": true,
    "sla_violation_probability": 0.008
  },
  "model_audit": {
    "causal_model_id": "scm-microservice-v1.4",
    "topology_snapshot_hash": "sha256-topo-8b2...",
    "uncertainty_set_id": "uncertainty-box-delta-0.05",
    "decision_sufficient_neighborhood_size": 14
  },
  "recommended_autonomy_tier": "AUTONOMY_TIER_2_REVERSIBLE"
}
```

---

## 16. The 18 Canonical Invariants of Problem 4 (`INV-ACT-01` to `INV-ACT-18`)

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
15. **`INV-ACT-15` (Action Hypothesis Requirement):** Every candidate intervention must define an explicit testable hypothesis: $H_A: P(\Delta \text{Sec} \ge \theta) \land P(\text{SLO\_Breach} \le \epsilon)$.
16. **`INV-ACT-16` (Runtime Stop-Condition Binding):** Every deployed intervention must bind real-time stop conditions (AWS FIS pattern) that abort and rollback if steady-state SLO metrics cross safety thresholds.
17. **`INV-ACT-17` (Action Plan DAG Composability):** Sequential actions must be expressed as an Action Plan DAG with state-conditioned branching, rather than uncoordinated ad-hoc steps.
18. **`INV-ACT-18` (Minimax Robust Optimization):** Action optimization must maximize worst-case security gain over transition uncertainty sets $\mathcal{P}_{S,A}$, preventing overconfident optimistic choices.

---

## 17. Problem 4 Deep-Study Program (Study A through Study G)

```text
STUDY A: Structural Causal Models & do-Calculus (Pearl, Bareinboim, Identifiability)
STUDY B: Temporal Causal & State Models (DBNs, Petri Nets, Time-Lagged Causality)
STUDY C: Microservice Dependency & Failure Propagation (Circuit Breakers, Cascades)
STUDY D: Safe Control & Robust Planning (Model Predictive Control, Constrained MDPs)
STUDY E: Runtime Safety Shields & Stop Conditions (Alshiekh Shielding, AWS FIS Guards)
STUDY F: Industrial Benchmarking (Dynatrace, ServiceNow ITOM, Gremlin, Chaos Mesh)
STUDY G: Algorithmic Synthesis & Formal Freezing of PROB-04
```

---

## 18. Core Research & Industrial Reference Bibliography

The formal foundations of Problem 4 synthesize key literature and industrial architectures:

### Industrial System References
1. **Dynatrace Smartscape & Davis Intelligence:** Real-time topological entity modeling and causal AI root-cause analysis ([Dynatrace Docs](https://docs.dynatrace.com/docs/analyze-explore-automate/smartscape/smartscape-views/service-dependency-graph)).
2. **ServiceNow ITOM & Change Impact Analysis:** Configuration item (CI) dependency graphs and operational impact prediction ([ServiceNow ITOM](https://www.servicenow.com/products/it-operations-management.html)).
3. **AWS Resilience Hub & Fault Injection Service (FIS):** Fault tolerance assessment, steady-state invariant monitoring, and automated stop-condition triggers ([AWS Documentation](https://docs.aws.amazon.com/resilience-hub/latest/userguide/what-is.html)).
4. **Gremlin & Steadybit:** Blast-radius containment, dependency discovery, continuous health probes, and automated experiment rollback ([Gremlin Reliability](https://www.gremlin.com/docs/reliability-management-dependencies)).
5. **Chaos Mesh & Harness Chaos:** Cloud-native Kubernetes fault orchestration, serial/parallel experiment workflows, and declarative CRDs ([Chaos Mesh](https://chaos-mesh.org/docs/)).
6. **PagerDuty Service Graph & Event Orchestration:** Service dependency trees and automated remediation workflows ([PagerDuty Docs](https://docs.pagerduty.com/incident-management/services/service-graph)).
7. **Azure Application Insights (Application Map):** Multi-modal telemetry dependency tracking and ML-assisted failure edge filtering ([Microsoft Learn](https://learn.microsoft.com/azure/azure-monitor/app/app-map)).
8. **AWS Systems Manager (SSM) Automation:** Operational runbook DAG execution conditioned on dynamic incident inputs ([AWS Documentation](https://docs.aws.amazon.com/incident-manager/latest/userguide/runbooks.html)).

### Academic Research Literature
9. **Groot (FSE/arXiv 2021):** Event-graph causal reasoning for datacenter outage diagnosis using metric and log events ([arXiv:2104.14856](https://arxiv.org/abs/2104.14856)).
10. **CausalRCA (ScienceDirect 2023 / ResearchGate 2026):** Causal structure learning and confidence-calibrated remediation recommendation for microservices ([ResearchGate:4041](https://www.researchgate.net/)).
11. **Adobe Research & Purdue University (NeurIPS 2022):** Active intervention-based localized causal discovery in microservice architectures.
12. **DiagFusion (arXiv 2023):** Multimodal dependency graph fusion (metrics, logs, traces, alerts) evaluated via GNNs ([arXiv:2308.12502](https://arxiv.org/abs/2308.12502)).
13. **CIRCA-SH (ScienceDirect 2026):** Closed-loop causal root cause analysis and self-healing recommendation in cloud native environments.
14. **Systematic Evaluation of Causal Microservice RCA (arXiv 2024):** Empirical benchmark of 9 discovery algorithms and 21 RCA methods across synthetic vs real setups ([arXiv:2408.13729](https://arxiv.org/abs/2408.13729)).
15. **Neural Granger Microservice RCA (arXiv 2024):** Directional temporal anomaly propagation modeling for microservice incident diagnosis ([arXiv:2402.01140](https://arxiv.org/abs/2402.01140)).

---

$$\boxed{\text{VERSION 1.0.0 OF PROBLEM 4 IS FULLY SYNTHESIZED, LOGGED, AND READY FOR ITERATIVE UPDATES.}}$$
