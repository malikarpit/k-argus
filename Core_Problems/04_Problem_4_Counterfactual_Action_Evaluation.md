# Problem 4: Counterfactual, Dependency-Aware Action Evaluation

**Document ID:** PROB-04  
**Specification Version:** `1.2.0` (Master Specification: Causal Foundations [State 2], Dynamic State [State 3], Propagation Semantics [State 4], Multi-Path Aggregation [State 5], and Robust Consequence Bounds [State 6])  
**Status:** **ACTIVE / CANONICAL RESEARCH SPECIFICATION (VERSION 1.2)**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/04_Problem_4_Counterfactual_Action_Evaluation.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md), [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/Core_Problems/03_Problem_3_Dependency_Metric_Projection.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary & Problem Scoping

Problems 1, 2, and 3 established the evidentiary and epistemic foundations of K-ARGUS:
* **Problem 1:** Defined atomic cryptographic evidence objects ($O_2$), DSSE envelope semantics, and decoupled provenance ($K_0–K_4, S_0–S_4, M_0–M_4, F_0–F_4$).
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

### 1.3 Scope Reduction: The Three Operational Modes
To maintain epistemic honesty and prevent unbounded engineering claims, K-ARGUS formalizes three distinct operational modes:
* **Mode C0 (Forecast / No-Action):**
  $$P(S_{\text{future}} \mid S_t, E_{1:t})$$
  *Question:* What happens to the cluster if K-ARGUS takes no containment action and the suspected adversary continues unchecked?
* **Mode C1 (Intervention Simulation — Primary Problem 4 Scope):**
  $$\boxed{P(S_{t+1:T} \mid do(A), S_t, E_{1:t}, Z_t, M_t)}$$
  *Question:* What is the predicted distribution over future system states if K-ARGUS actively performs surgical intervention $do(A)$ under current context $Z_t$ and causal model $M_t$?
* **Mode C2 (Counterfactual Reconstruction — Advanced Research Extension):**
  $$P(S_{t+1:T}^A \mid S_{0:t}^{\text{actual}}, E_{1:t})$$
  *Question:* Given that action $A'$ was actually executed and an incident occurred, what *would have happened* in this exact trajectory had K-ARGUS chosen alternative action $A$ instead?

$$\boxed{\textbf{Engineering Scoping: K-ARGUS initially standardizes Mode C1 (Interventional Simulation) as its production core, treating Mode C2 as an offline retrospective research capability.}}$$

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

## 3. Comparative Industrial Systems Analysis & Academic State of the Art

### 3.1 Industrial Systems Analysis Matrix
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
│ AWS Systems Manager  │ Automation runbooks executing sequences  │ Operational runbooks link incidents  │
│ (SSM Automation)     │ of remediation tasks conditioned on state│ to action DAGs; K-ARGUS evaluates    │
│                      │ dynamic parameters.                      │ which action is optimal beforehand.  │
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

### 3.2 Academic Literature Benchmark Matrix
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
│ (FSE/arXiv, 2021)    │ metrics, logs, and SRE domain rules;     │ metrics, logs, and events into causal│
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
│ (arXiv:2408.13729)   │ 21 RCA methods across microservice sets. │ K-ARGUS must maintain a model        │
│                      │ Proved synthetic sets fail in real life. │ portfolio bounded by hard guards.    │
└──────────────────────┴──────────────────────────────────────────┴──────────────────────────────────────┘
```

### 3.3 The Model Portfolio Mandate (2024 Microservice Study)
A 2024 systematic empirical evaluation of causal RCA methods for microservices tested nine causal-discovery algorithms and 21 root-cause localization methods across diverse production benchmarks ([arXiv:2408.13729](https://arxiv.org/abs/2408.13729)). The findings establish two non-negotiable principles for K-ARGUS:
1. **No Single Method Dominates:** No individual causal-discovery or RCA technique consistently outperforms others across differing architectures, traffic volumes, and fault topologies.
2. **Synthetic vs. Production Divergence:** Algorithms that achieve high benchmark scores on synthetic datasets often fail under real production telemetry noise, missing links, and metric jitter.

$$\boxed{\textbf{Architectural Mandate: Reject the single AI model fallacy. K-ARGUS maintains a Model Portfolio with conservative baseline fallbacks and hard topological safety shields.}}$$

---

## 4. Problem 4 — State 2: Causal Foundations

### 4.1 The Epistemic Hierarchy: Pearl's Three Levels of Prediction
Causal inference literature (Pearl, Bareinboim) formalizes a hierarchy of increasingly expressive operations:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                     PEARL'S THREE PREDICTION LEVELS                                    │
├──────────────────────────┬──────────────────────────┬──────────────────────────────────────────────────┤
│ Prediction Level         │ Mathematical Form        │ Operational Meaning in Distributed Systems       │
├──────────────────────────┼──────────────────────────┼──────────────────────────────────────────────────┤
│ Level 1: Observational   │ P( Y | X = x )           │ "What usually happens when service X is observed │
│ (Association / Stats)    │                          │ in degraded or unhealthy state?"                 │
├──────────────────────────┼──────────────────────────┼──────────────────────────────────────────────────┤
│ Level 2: Interventional  │ P( Y | do(X = x) )       │ "What happens to the cluster if K-ARGUS actively │
│ (Action / Graph Surgery) │                          │ intervenes to freeze or isolate service X now?"  │
├──────────────────────────┼──────────────────────────┼──────────────────────────────────────────────────┤
│ Level 3: Counterfactual  │ P( Y_x | X = x', E )     │ "Given that the database actually failed under   │
│ (Retrospective / What-If)│                          │ running state X', would it have stayed healthy   │
│                          │                          │ had K-ARGUS frozen API X instead?"               │
└──────────────────────────┴──────────────────────────┴──────────────────────────────────────────────────┘
```

* **Why Level 1 Fails for Containment:** In historical telemetry, pods that experienced network isolation or termination were typically already failing, crashing, or under severe memory pressure. Observational conditioning $P(Y \mid X)$ hopelessly confounds the *cause of failure* with the *effect of containment*.
* **Why K-ARGUS Requires Level 2 ($do(A)$):** Containment is an active, external intervention that breaks natural dependency mechanisms. K-ARGUS must evaluate the surgical consequences of $do(A)$, not passive historical correlations.

### 4.2 The Formal Transition Equation
Legacy architectures represented containment planning using an ambiguous placeholder:
$$P(S_{\text{next}} \mid S_{\text{curr}}, E, A) \quad \longleftarrow \textbf{REJECTED (Conflates Observation with Intervention)}$$

Problem 4 replaces this with the **Explicit Interventional State Transition Equation**:
$$\boxed{P\Big( S_{t+1:t+H} \;\Big|\; do(A), \; S_t, \; E_{1:t}, \; Z_t, \; M_t \Big)}$$
where:
* $S_t$: Current multi-component system state snapshot.
* $E_{1:t}$: Cryptographic evidence trajectory from Problems 1–3.
* $A$: Proposed containment action specifying typed state transition semantics.
* $Z_t$: Exogenous system context (traffic regime, cluster load, active deployments).
* $M_t$: Active causal Structural Causal Model.
* $H$: Finite simulation horizon ($t \to t+H$).

For retrospective counterfactual analysis (Mode C2), the equation conditions on the realized historical trajectory:
$$\boxed{P\Big( S_{t+1:t+H}^A \;\Big|\; S_{0:t}^{\text{actual}}, \; E_{1:t}, \; M_t \Big)}$$

### 4.3 Structural Causal Models (SCMs) & Why "Delete the Node" is Wrong
An SCM is formalized as a 4-tuple:
$$\mathcal{M} = \big\langle \mathbf{U}, \; \mathbf{V}, \; \mathbf{F}, \; P(\mathbf{U}) \big\rangle$$
* $\mathbf{U} = \{U_v\}$: Exogenous background variables (incoming user traffic, external API latency, hardware jitter).
* $\mathbf{V} = \{V_v\}$: Endogenous system variables (process state, pod health, socket backlog, p99 latency).
* $\mathbf{F} = \{f_v\}_{v \in \mathbf{V}}$: Structural deterministic mechanisms: $v = f_v(\text{Parents}(v), U_v)$.
* $P(\mathbf{U})$: Joint probability distribution over exogenous disturbances.

#### The Fallacy of "Delete the Node in BFS":
Prior naive graph traversal models operated as:
$$\text{Contain Pod } B \quad\longrightarrow\quad \text{Delete Node } B \text{ from } G \quad\longrightarrow\quad \text{Run BFS} \quad\longrightarrow\quad \text{Blast Radius}$$
**This structural approximation is fundamentally invalid.** An intervention $do(B = \text{Frozen})$ does **not** mean $B$ ceases to exist:
1. A frozen container retains all volatile RAM state (preserving in-memory evidence).
2. It holds existing TCP connections open without responding (triggering client socket timeouts rather than immediate RSTs).
3. It ceases draining its Kafka queue (creating upstream buffer accumulation).
4. It remains registered in Kubernetes endpoints until deregistration completes.
5. It triggers caller retry loops that can saturate downstream network infrastructure.

$$\boxed{\textbf{Principle: Actions specify structural state transitions, not node deletions.}}$$

### 4.4 Causal Confounding & The Backdoor Criterion
Under Pearl's **Backdoor Adjustment Criterion**, if context variables $Z$ block all spurious backdoor paths between $X$ and $Y$, the interventional effect is identifiable from observational telemetry:
$$\boxed{P(Y \mid do(X = x)) = \sum_{z \in \mathcal{Z}} P(Y \mid X = x, Z = z) \, P(Z = z)}$$
In K-ARGUS, the context vector $Z_t$ from Problem 3 carries directly into Problem 4 as the causal conditioning set.

### 4.5 The 4-Tier Data Hierarchy for Problem 4
```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 4-TIER CAUSAL DATA HIERARCHY                          │
├────────────────────┬──────────────────────┬────────────────────────────────────────────┤
│ Evidence Tier      │ Mathematical Form    │ Source in Kubernetes Infrastructure        │
├────────────────────┼──────────────────────┼────────────────────────────────────────────┤
│ Tier 1: Structural │ G = (V, E)           │ Static manifests, Helm charts, network     │
│                    │                      │ policies (Structural connectivity only).   │
├────────────────────┼──────────────────────┼────────────────────────────────────────────┤
│ Tier 2: Observational P( Y | X )          │ OpenTelemetry traces, Prometheus metrics,  │
│                    │                      │ audit logs under passive observation.      │
├────────────────────┼──────────────────────┼────────────────────────────────────────────┤
│ Tier 3: Interventional P( Y | do(A) )     │ Historical Chaos Engineering experiments   │
│                    │                      │ (AWS FIS, Gremlin, Chaos Mesh).            │
├────────────────────┼──────────────────────┼────────────────────────────────────────────┤
│ Tier 4: Counter-   │ P( Y_x | X = x', E ) │ Formal Twin-Network Abduction over a       │
│ factual            │                      │ validated Structural Causal Model.         │
└────────────────────┴──────────────────────┴────────────────────────────────────────────┘
```

$$\boxed{\textbf{Causal Hierarchy Theorem: More observational telemetry (Tier 2) does NOT automatically yield Tier 3 interventional knowledge.}}$$

### 4.6 Dual-Axis Confidence: Separating Threat from Consequence
A primary source of containment paralysis in commercial security tools is collapsing threat detection and action consequence into a single scalar confidence score. K-ARGUS enforces two strictly independent confidence axes:
$$\boxed{Q_{\text{threat}} \quad \neq \quad Q_{\text{effect}}(A)}$$
* $Q_{\text{threat}} \in [0, 1]$: Confidence that the workload is compromised, backed by the Problem 3 `SupportCertificate` ($N_{\text{eff}}^{\text{low}}$).
* $Q_{\text{effect}}(A) \in [0, 1]$: Confidence in the causal prediction of what executing action $A$ will do to cluster availability.

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                             THE DUAL-AXIS DECISION MATRIX                              │
├─────────────────────────┬─────────────────────────┬────────────────────────────────────┤
│ Threat Confidence       │ Action Causal Confidence│ Rational Autonomous Decision       │
├─────────────────────────┼─────────────────────────┼────────────────────────────────────┤
│ High (Q_threat = 0.98)  │ High (Q_effect = 0.95)  │ Full Autonomous Containment        │
│                         │                         │ (Tier E3 Network Isolation).       │
├─────────────────────────┼─────────────────────────┼────────────────────────────────────┤
│ High (Q_threat = 0.98)  │ Low (Q_effect = 0.35)   │ Cautious Reversible Intervention   │
│                         │                         │ (Tier E1 Throttle or Tier E2 Freeze│
│                         │                         │ with instant rollback lease).      │
├─────────────────────────┼─────────────────────────┼────────────────────────────────────┤
│ Low (Q_threat = 0.30)   │ High (Q_effect = 0.95)  │ Enhanced Passive Observability     │
│                         │                         │ (Tier E0 eBPF Profiling).          │
└─────────────────────────┴─────────────────────────┴────────────────────────────────────┘
```

### 4.7 Action Identifiability Status Ladder ($I_0$ to $I_4$)
To prevent overconfident containment under model misspecification, every candidate action is assigned an **Identifiability Status**:
* **$I_0$ (Unidentifiable):** Causal mechanisms completely unknown; only human manual execution permitted.
* **$I_1$ (Structurally Bounded):** Graph reachability upper bound known; probabilistic impact unknown.
* **$I_2$ (Observationally Adjusted):** Interventional effect estimated via Backdoor Adjustment over telemetry.
* **$I_3$ (Interventionally Supported):** Causal effect validated by historical Chaos Engineering experiments.
* **$I_4$ (Empirically Validated):** Causal effect repeatedly confirmed under live runtime leases with closed-loop telemetry.

$$\boxed{\text{Autonomy Ceiling: Actions with } Identifiability(A) < I_3 \text{ cannot execute irreversible Tier E4/E5 primitives.}}$$

---

## 5. Problem 4 — State 3: Dynamic State and Dependency Modeling

### 5.1 The Four-Way Separation of Powers
A state graph that simply records `API -> Database` fails because it collapses four fundamentally different concepts:
1. **Topology ($G_t$):** What entities and network channels physically exist right now?
2. **State ($X_t$):** What condition are those entities in (CPU, queue depth, health)?
3. **Causal Structure ($C_t$):** What generative mechanisms govern how entity $A$'s state affects entity $B$?
4. **Transition Dynamics ($T_t$):** How does the physical state evolve over time under intervention $do(A)$?

$$\boxed{G_{\text{topology}} \quad \neq \quad X_{\text{state}} \quad \neq \quad C_{\text{causal}} \quad \neq \quad T_{\text{transition}}}$$

### 5.2 The 5-Component Formal System State
Problem 4 defines the authoritative system state as a 5-tuple:
$$\boxed{S_t = \big\langle G_t, \; X_t, \; C_t, \; \Theta_t, \; \Pi_t \big\rangle}$$
* $G_t$: **Temporal Property Graph** capturing active topology, entities, and relationships.
* $X_t$: **Operational State Vector** capturing live metrics, queues, latencies, and health.
* $C_t$: **Causal Mechanism Graph** specifying structural parent-child equations.
* $\Theta_t$: **Model Parameter Tensor** capturing failure rates, service times, and queue capacities.
* $\Pi_t$: **Active Policy & Invariant Envelope** (availability SLOs, blast-radius budgets, autonomy limits).

### 5.3 The Temporal Property Graph ($G_t$)
The substrate graph is formalized as:
$$\boxed{G_t = \big\langle V_t, \; E_t, \; \mathcal{A}_t, \; \mathcal{T}_t \big\rangle}$$
Every node $v \in V_t$ and edge $e \in E_t$ is annotated with attributes $\mathcal{A}_t$, temporal validity $\mathcal{T}_t = [t_{\text{valid\_from}}, t_{\text{valid\_until}}]$, signed Problem 1 evidence provenance, and confidence scores.

### 5.4 Cyclic Feedback & Mooij's Bipartite Temporal Unrolling
Microservices are inherently cyclic ($A \to B \to \text{retry} \to A$). Static causal DAGs cannot represent cyclic systems without violating acyclicity axioms. Following Mooij (UAI 2026), K-ARGUS resolves cyclic equilibrium through **Bounded Temporal Unrolling**:
$$B_t \longrightarrow C_t \longrightarrow A_{t+1}$$
The feedback loop becomes strictly acyclic across time slices, allowing dynamic Bayesian and SCM machinery to operate without cyclic contradictions.

### 5.5 The 8 Typed Dependency Edge Semantics
Problem 4 formalizes eight mutually exclusive dependency edge classes:
$$E_{ij}^{\text{type}} \in \big\{ \text{hard}, \; \text{soft}, \; \text{fallback}, \; \text{replica}, \; \text{async}, \; \text{resource}, \; \text{trust}, \; \text{control} \big\}$$
Every edge is characterized by an explicit tensor:
$$\boxed{D_{ij}(t) = \big\langle \text{type}, \; \text{strength}, \; \text{direction}, \; \Delta t_{\text{valid}}, \; \text{fail\_domain}, \; \text{fallback\_ref}, \; \text{capacity}, \; \text{confidence} \big\rangle}$$

---

## 6. Problem 4 — State 4: Propagation Semantics

### 6.1 Reachability $\neq$ Actual Propagation
Traditional security tools evaluate blast radius via structural graph reachability:
$$\mathcal{R}_A = \text{BFS}(G_t, \text{Target}) \quad \longleftarrow \textbf{REJECTED AS SUFFICIENT BLAST RADIUS}$$
Structural reachability answers only: *Which nodes could theoretically be reached?* It fails to answer: *Which nodes will degrade, by what severity, with what probability, through which physical mechanism, and after what time delay?*

$$\boxed{\mathcal{R}_A = \textbf{Candidate Impact Screening Set} \quad \neq \quad \textbf{Actual Blast Radius}}$$

### 6.2 The Three Coupled Graphs
Physical failure propagates across **Three Coupled Graphs**:
$$\boxed{G_{\text{effective}} = G_{\text{prop}} \;\cup\; G_{\text{fail}} \;\cup\; G_{\text{resource}}}$$
1. **$G_{\text{prop}}$ (Service Call / Cascading Graph):** Direct RPC, mTLS, and message invocation paths ($A \to B \to C$).
2. **$G_{\text{fail}}$ (Failure-Domain / Common-Cause Graph):** Shared physical nodes, availability zones, kernel versions, and cloud switches ($H \to A, B, C$).
3. **$G_{\text{resource}}$ (Shared Resource Contention Graph):** Workloads sharing underlying node CPU, memory bandwidth, connection pools, and cgroup limits ($A, B \to \text{CPU}$).

#### Resource Contention as an Invisible Propagation Bridge:
If Workload $A$ consumes excess CPU, Workload $B$ suffers latency degradation even when $A \not\to B$ in the application call graph. Evaluating $G_{\text{prop}}$ alone leaves the system blind to shared-resource collateral damage.

### 6.3 Microservice Dynamics: Fluid Queues & Retry Amplification
* **Fluid Queue Differential Equation:**
  $$\boxed{\frac{dQ}{dt} = \lambda(t) - \mu(t)}$$
  While $Q(t) < Q_{\text{max}}$, queues temporarily mask failures. When $Q(t) \ge Q_{\text{max}}$, backpressure triggers catastrophic **queue-induced failure spirals**.
* **Retry Amplification Cascades:**
  Under request retry probability $r$:
  $$\mathbb{E}[N_{\text{attempts}}] = 1 + r + r^2 + \dots = \frac{1}{1 - r}$$
  As $r \to 1$, retry attempts explode nonlinearly. Circuit breakers act as dynamic propagation modifiers: when $B_{AB}$ trips to `OPEN`, effective traffic drops to zero ($\lambda_{AB} = 0$), breaking the cascade.

---

## 7. Problem 4 — State 5: Multi-Path, Threshold, Feedback & Cascade Aggregation

When multiple dependencies, paths, failure mechanisms, or feedback loops simultaneously converge on the same downstream workload, how should their effects be combined without double-counting, underestimating correlated failures, or inventing false independence?

```text
       B 
     ↗   ↘
   A ─────→ D
     ↘   ↗
       C
```

A naive model calculates:
$$Impact(D) = Impact(A \to B \to D) + Impact(A \to C \to D) \quad \longleftarrow \textbf{REJECTED (Double-Counts Common Cause A)}$$
Because both paths originate from the identical intervention $A$, the paths are not independent causes:
$$\boxed{\textbf{Problem 3: Multiple paths } \neq \textbf{ Multiple independent support}}$$
$$\boxed{\textbf{Problem 4: Multiple paths } \neq \textbf{ Multiple independent impact}}$$

### 7.1 The Five Aggregation Classes
1. **Alternative Causes:** Either failure mechanism independently triggers failure ($DB\_overload \lor Net\_loss \to API\_fail$).
2. **Joint / Threshold Causes:** Multiple degradation signals must jointly cross a combined threshold ($CPU > 90\% \land Queue > 80\% \to Fail$).
3. **Parallel Redundancy:** Replicas or alternative routes provide shared capacity ($DB_1 \lor DB_2 \to Result$).
4. **Resource Aggregation:** Physical loads sum additively against finite capacity ($L = L_B + L_C + L_{\text{bkg}} \le C$).
5. **Feedback / Cascades:** Output changes feed back into the input mechanism (Failure $\to$ Retry $\to$ Load $\to$ Latency $\to$ Timeout $\to$ Retry).

### 7.2 The Typed Aggregation Algebra ($\mathcal{A}_i$)
No single mathematical operator can serve as the universal aggregation rule for all cloud-native failure modes. K-ARGUS formalizes an explicit **Typed Aggregation Operator Contract**:
$$\boxed{\mathcal{A}_i : \mathcal{M}_i \longrightarrow \text{Input}_i}$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                       TYPED AGGREGATION OPERATORS                                      │
├────────────────────────────┬─────────────────────────────┬─────────────────────────────────────────────┤
│ Physical Mechanism         │ Candidate Aggregation Math  │ Operational Behavioral Semantics            │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 1. Independent Alternatives│ Cause-specific hazard /     │ P(Y = 1) = 1 - ∏(1 - p_j)                   │
│                            │ Noisy-OR                    │ (ONLY valid under independent causes).      │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 2. Shared Common Cause     │ Latent Common-Cause         │ Condition on shared fault: P(A, B | C)      │
│                            │ Conditioning                │ (Prevents false independent multiplication).│
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 3. Resource Consumption    │ Additive Flow / Pressure    │ L_D = ∑ L_j + L_bkg vs Capacity C_D         │
│                            │                             │ (Flow-based, NOT probability-based).        │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 4. Capacity Limit / Quorum │ Threshold Step-Function     │ I(∑ w_j z_j ≥ θ_i) or k-of-n voting logic   │
│                            │                             │ (Quorum consensus, replica survivability).  │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 5. Mandatory Dependency    │ Max / Serial AND Logic      │ Impact_D = max_j(Impact_j)                  │
│                            │                             │ (Auth failure breaks service regardless).   │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 6. Synergistic Interaction │ Bilinear Interaction Term   │ Impact = f(x_1) + f(x_2) + β_12(x_1 · x_2)  │
│                            │                             │ (CPU load × Network loss timeout explosion).│
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 7. Time-to-Impact Hazard   │ Cause-Specific Hazard Rate  │ S(t) = exp(-∫ ∑ λ_k(u) du); P(fail) = 1-S(t)│
│                            │                             │ (Explicit temporal trajectory modeling).    │
├────────────────────────────┼─────────────────────────────┼─────────────────────────────────────────────┤
│ 8. Competing Routing Paths │ Traffic Reconfiguration     │ L_D = α_B L_B + α_C L_C; B fails -> α_C -> 1│
│                            │                             │ (Propagation + Dynamic Reconfiguration).    │
└────────────────────────────┴─────────────────────────────┴─────────────────────────────────────────────┘
```

### 7.3 Eliminating Double-Counting: Node-Level Aggregation
To prevent path-summing errors, K-ARGUS establishes:
$$\boxed{\textbf{Paths are explanations of influence; the Node Transition is the authoritative aggregation point.}}$$
The model evaluates incoming influences at the target component's state transition equation:
$$P(X_D^{t+1} \mid \text{Parents}_D^t, do(A_t))$$
rather than summing path probabilities $P(\text{Path}_1) + P(\text{Path}_2)$.

### 7.4 Physical Monotonicity Constraints on Learned Models
When machine learning models (e.g., GNNs or gradient boosters) estimate local transition functions $f_i^\theta$, they must be constrained by strict domain monotonicity:
$$\frac{\partial P(\text{failure})}{\partial \text{load}} \ge 0, \quad \frac{\partial \text{capacity}}{\partial \text{replicas}} \ge 0, \quad \frac{\partial \text{health}}{\partial \text{packet\_loss}} \le 0$$
Machine learning models serve as **accelerators and parameter estimators**, never as unconstrained authorities that can violate conservation of resources.

### 7.5 Retiring Scalar Blast Radius in Favor of Multi-Dimensional `ImpactTrajectory`
Problem 4 formally retires the legacy scalar "blast radius" metric. The output of cascade aggregation is an immutable **Impact Trajectory**:
$$\boxed{\text{ImpactTrajectory} = \big\langle \text{AffectedEntities}, \; \text{Severity}(t), \; P_{\text{fail}}(t), \; \text{ResourcePressure}(t), \; \text{RecoveryTime} \big\rangle}$$

---

## 8. Problem 4 — State 6: Uncertainty and Robust Consequence Bounds

In real production clusters, $S_t$, transition functions $F$, dependency graphs, and external disturbances are never known with exact certainty. Probability precision cannot be assumed; **probability precision must be earned**.

### 8.1 The Five-Fold Uncertainty Decomposition ($\mathcal{U}$)
K-ARGUS decomposes operational uncertainty into five mutually exclusive categories:
$$\boxed{\mathcal{U} = \big\langle U_{\text{state}}, \; U_{\text{param}}, \; U_{\text{struct}}, \; U_{\text{stochastic}}, \; U_{\text{adversarial}} \big\rangle}$$
1. **$U_{\text{state}}$ (State Uncertainty):** Incomplete or contradictory live telemetry (delayed Prometheus scrapes, missing node metrics).
2. **$U_{\text{param}}$ (Parameter Uncertainty):** Known mechanism structure, but uncertain physical rates ($\mu_{\text{service}} \in [80, 100]\text{ req/s}$).
3. **$U_{\text{struct}}$ (Structural Uncertainty):** Unknown relationship class (is edge $A \to B$ a hard dependency or a soft fallback?).
4. **$U_{\text{stochastic}}$ (Stochastic Aleatory Noise):** Irreducible physical randomness in network latency and packet drops.
5. **$U_{\text{adversarial}}$ (Adversarial Uncertainty):** A deliberate attacker actively steering cluster state to trigger worst-case collateral damage ($W_t^* = \arg\max_W \text{Risk}(A, W)$).

### 8.2 Why Ordinary Monte Carlo is Insufficient
Running $10^6$ Monte Carlo simulations over an assumed model quantifies *stochastic aleatory noise* ($U_{\text{stochastic}}$). It provides **zero guarantee against model misspecification** ($U_{\text{struct}}$ and $U_{\text{param}}$).

$$\boxed{\textbf{Monte Carlo Uncertainty } \neq \textbf{ Model Uncertainty}}$$

### 8.3 Transition Uncertainty Sets ($\mathcal{M}_t$ and $\mathcal{P}_A$)
Instead of assuming a single transition model $M$, K-ARGUS defines an **Admissible Model Set** $\mathcal{M}_t$ and **Admissible Disturbance Set** $\mathcal{W}_t$. The future outcome family is the set of all distributions generated by admissible models:
$$\boxed{\mathcal{P}_A = \Big\{ P_M(S_{t:t+H} \mid S_t, do(A), W) : M \in \mathcal{M}_t, \; W \in \mathcal{W}_t \Big\}}$$

### 8.4 Five-Level Consequence Confidence Ladder ($C_0$ to $C_4$)
* **Level $C_0$ (Unidentifiable):** Causal structure too uncertain; output is `UNKNOWN` or broad unconstrained bounds.
* **Level $C_1$ (Structural Bound):** Conservative topological reachability known ($\text{Affected}_i \in \{0, 1\}$); probabilities unknown.
* **Level $C_2$ (Parameter-Bounded):** Model structure known, parameters bounded in intervals $\theta \in [\theta^-, \theta^+]$.
* **Level $C_3$ (Calibrated Probabilistic):** Statistical model validated by historical operational baselines within its validity window.
* **Level $C_4$ (Intervention-Validated Robust):** Causal transition functions repeatedly confirmed via controlled Chaos Engineering experiments ($do(A)$).

### 8.5 Probability Boxes (p-boxes) & Worst-Case Tail Bounds
For consequence metric $C_A$ (e.g., number of degraded services), imprecise probability is bounded via lower and upper cumulative distributions:
$$\underline{F}_A(c) \le F_A(c) \le \overline{F}_A(c)$$
The worst-case probability of violating safety threshold $c$ is:
$$\boxed{P(C_A > c) \le 1 - \underline{F}_A(c)}$$

### 8.6 Nominal vs. Robust Prediction: The Hidden Catastrophe
For every candidate intervention $A$, K-ARGUS computes two distinct perspectives:
* **Nominal Prediction ($P_{\text{nom}, A}$):** Expected outcome under the best calibrated baseline model.
* **Robust Envelope ($\mathcal{P}_A$):** Worst-case outcome across all admissible model variants.

$$\boxed{\textbf{Example: } P_{\text{nom}}(\text{Outage}) = 0.006 \quad \text{vs} \quad \sup_{P \in \mathcal{P}_A} P(\text{Outage}) = 0.037}$$
If the organizational policy sets availability breach threshold $\epsilon = 0.01$, a naive system executes the action (0.006 < 0.01), triggering an outage. **K-ARGUS blocks the action because robust risk crosses the safety threshold (0.037 > 0.01).**

### 8.7 The Hierarchy of Safety Claims
```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE HIERARCHY OF SAFETY CLAIMS                            │
├──────────────────────────────┬────────────────────────────┬────────────────────────────┤
│ Claim Class                  │ Mathematical Formulation   │ Epistemic Strength         │
├──────────────────────────────┼────────────────────────────┼────────────────────────────┤
│ 1. Expected Cost Bound       │ E[C_A] ≤ c                 │ Weakest (Hides catastrophic│
│                              │                            │ low-probability tails).    │
├──────────────────────────────┼────────────────────────────┼────────────────────────────┤
│ 2. Risk-Sensitive Tail Bound │ CVaR_α(C_A) ≤ c            │ Risk preference (Upper-tail│
│                              │                            │ expectation, not a cert).  │
├──────────────────────────────┼────────────────────────────┼────────────────────────────┤
│ 3. Nominal Chance Constraint │ P(C_A > c) ≤ ε             │ Probabilistic guarantee    │
│                              │                            │ under assumed model only.  │
├──────────────────────────────┼────────────────────────────┼────────────────────────────┤
│ 4. Robust Chance Constraint  │ sup_{P ∈ P_A} P(C_A > c) ≤ ε│ Robust safety statement   │
│                              │                            │ across all model variants. │
├──────────────────────────────┼────────────────────────────┼────────────────────────────┤
│ 5. Set-Based Deterministic   │ C_A ≤ c  ∀ M ∈ M, W ∈ W    │ Strongest safety guarantee │
│ Guarantee                    │                            │ (Hard structural shield).  │
└──────────────────────────────┴────────────────────────────┴────────────────────────────┘
```

Every consequence metric emitted by K-ARGUS must include an explicit `GuaranteeType` tag:
$$\boxed{\text{GuaranteeType} \in \big\{ \text{NONE}, \; \text{ESTIMATE}, \; \text{CALIBRATED\_PROBABILITY}, \; \text{ROBUST\_PROBABILITY\_BOUND}, \; \text{DETERMINISTIC\_BOUND} \big\}}$$

### 8.8 The Three-Gate Safety Architecture
K-ARGUS enforces strict separation between safety verification and utility optimization:
```text
                     CANDIDATE ACTION A
                             │
                             ▼
              [GATE 1: HARD DETERMINISTIC SHIELD]
              • Inviolable invariants (Quorum preserved? Control plane alive?)
              • If Violated ──► REJECT IMMEDIATELY
                             │ Passes Gate 1
                             ▼
              [GATE 2: ROBUST PROBABILISTIC CONSTRAINTS]
              • sup_{P ∈ P_A} P(UnsafeEvent) ≤ ε_SLO
              • CVaR_0.05(AvailabilityLoss) ≤ TailRiskLimit
              • If Violated ──► ESCALATE TO HUMAN OPERATOR
                             │ Passes Gate 2 (A ∈ SafeActions)
                             ▼
              [GATE 3: CONSTRAINED MULTI-OBJECTIVE RANKING]
              • Maximize Security Gain among surviving safe actions:
                max_{A ∈ SafeActions} (ΔSecurity - LatencyCost - RecoveryCost)
```

$$\boxed{\textbf{Cardinal Rule: Safety constraints first; utility optimization second.}}$$

### 8.9 Uncertainty Reduction as an Autonomous Action Primitive
When model uncertainty widens consequence bounds ($R_A^+ > \epsilon$), the optimal action is often not immediate destructive containment, but an **Information-Gathering Action**:
$$A_{\text{probe}} = \text{VerifyFallbackCapacity}(\text{CheckoutCache})$$
If an active 5-second probe narrows epistemic risk from $R_A^+ \in [0.01, 0.12] \to [0.01, 0.02]$, active sensing is executed before containment actuation.

---

## 9. Concrete Multi-Action Walkthrough: The Payment API Scenario

To illustrate how State 5 aggregation and State 6 robust bounds operate in practice, consider an active security incident:
$$\text{Internet Ingress} \longrightarrow \text{Frontend} \longrightarrow \text{Auth Service} \longrightarrow \text{Payment API} \longrightarrow \text{Database Cluster}$$

K-ARGUS receives an independently supported certificate ($\mathcal{C}_A$) indicating the `Payment API` container is compromised ($Q_{\text{threat}} = 0.98$). The controller generates five candidate containment actions:
* $A_1 = \text{Observe (Tier E0)}$: Security reduction = Low | Availability impact $\approx 0$ | Reversibility = Instant.
* $A_2 = \text{Rate Limit (Tier E1)}$: Security reduction = Medium | Availability impact = Low | Reversibility = High.
* $A_3 = \text{Cgroup Freeze (Tier E2)}$: Security reduction = High | Availability impact = Low/Medium | Reversibility = Instant (preserves forensic memory).
* $A_4 = \text{Network Isolate (Tier E3)}$: Security reduction = Very High | Availability impact = Potentially Severe | Reversibility = High.
* $A_5 = \text{Kill Pod (Tier E5)}$: Security reduction = Very High | Availability impact = Potentially Catastrophic | Irreversibility = Permanent (destroys memory & evidence).

**The Naive Industry Approach:**
$$\text{Threat Confidence High } (0.98) \Longrightarrow \text{Execute } A_5 \text{ (Kill Pod)}$$
*Result:* Catastrophic outage across checkout funnel, lost revenue, destroyed RAM forensics, and a retry storm that crashes the Auth Service.

**The K-ARGUS Evaluation (States 5 & 6):**
1. **Multi-Path & Reconfiguration Evaluation (State 5):**
   * Downstream: $\text{Payment API} \to \{\text{Checkout}, \text{Fraud Detection}, \text{Billing}\}$.
   * Reconfiguration: `Checkout` has an active fallback path to an asynchronous payment queue ($\text{Checkout} \xrightarrow{\text{fallback}} \text{AsyncQueue}$).
   * Redundancy: `Payment API` has 4 healthy peer replicas; freezing 1 pod redistributes load to $4/3 = 1.33\times$ capacity, which remains below the saturation knee ($\lambda < \text{Capacity}_{\text{max}}$).
2. **Robust Uncertainty Bounding (State 6):**
   * Action $A_3$ (Cgroup Freeze) yields:
     $$P_{\text{nom}}(\text{Outage}) = 0.002, \quad \sup_{P \in \mathcal{P}_{A_3}} P(\text{Outage}) = 0.008 \le \epsilon_{\text{SLO}} = 0.010$$
   * Action $A_4$ (Network Isolate) yields:
     $$P_{\text{nom}}(\text{Outage}) = 0.007, \quad \sup_{P \in \mathcal{P}_{A_4}} P(\text{Outage}) = 0.042 > \epsilon_{\text{SLO}} = 0.010$$
3. **Decision Selection:**
   * Gate 1: Both pass hard invariants.
   * Gate 2: $A_4$ and $A_5$ are **vetoed by the Robust Probabilistic Shield** due to tail risk under uncertainty ($0.042 > 0.010$).
   * Gate 3: $A_3$ (Cgroup Freeze) is selected as the Pareto-optimal safe intervention, delivering **88% security containment, 0% customer-facing downtime, and 100% forensic state preservation**.

---

## 10. Linux & Kubernetes Graduated Action Algebra ($\mathbb{A}$)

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

### 10.1 Action Plan DAGs & AWS FIS-Style Stop Conditions
An intervention executes as an **Action Plan DAG** ($G^{\text{action}}$):
$$\text{Observe (E0)} \longrightarrow \text{Rate Limit (E1)} \xrightarrow{\text{if attack persists}} \text{Cgroup Freeze (E2)} \xrightarrow{\text{after dump}} \text{Network Isolate (E3)}$$
Bound to real-time **steady-state stop conditions**:
$$\text{Guard}(A) = \begin{cases}
\text{ALLOW} & \text{if all steady-state invariant assertions hold} \\
\text{ABORT / ROLLBACK} & \text{if critical SLO latency threshold is breached} \\
\text{ESCALATE} & \text{if epistemic model uncertainty exceeds bounds}
\end{cases}$$

---

## 11. Safe Control Theory: Robust MDPs & Minimax Optimization

The legacy scalar utility formula $\mathcal{S}(A) = \alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$ is rejected. Problem 4 formulates action selection as a **Constrained Minimax Optimization Problem**:

$$\boxed{A^* = \arg\max_{A \in \mathcal{A}_{\text{safe}}} \; \min_{P \in \mathcal{P}_{S,A}} \; \mathbb{E}_P\Big[ \Delta \text{Security}(A) \Big]}$$
$$\text{subject to: } \sup_{P \in \mathcal{P}_{S,A}} P\Big( \text{SLO\_Violation}(A) \Big) \le \epsilon_{\text{SLO}}$$
$$\text{and } \text{Worst-Case Blast Radius}(A) \le B_{\text{max}}(\text{Policy})$$
$$\text{and } \text{CVaR}_{0.05}\Big( \text{Cost}_{\text{avail}}(A) \Big) \le \text{TailRiskLimit}$$

$$\boxed{\textbf{Universal Philosophy: Uncertainty always degrades automation toward safe, conservative states.}}$$

---

## 12. The 3-Tier Hybrid Action Evaluation Architecture

```text
                  CANDIDATE ACTIONS A + STATE S_t + CERTIFICATE C_A
                                           │
                                           ▼
                 [TIER 1: DETERMINISTIC TOPOLOGICAL SHIELD]
                 • Traverses typed dependency DAG in O(V + E)
                 • Computes hard conservative blast-radius bound B_max
                 • Prunes actions violating organizational invariants (Gate 1)
                 • Clamps reversibility tier to AutonomyLimit(N_eff^low)
                                           │
                                           ▼ (Feasible Action Set A_feasible)
                 [TIER 2: RESILIENCE-AWARE SCM COUNTERFACTUAL ENGINE]
                 • Clones active local causal neighborhood G_relevant
                 • Evaluates typed multi-path aggregations (State 5)
                 • Simulates fluid queues, retry loops, and reconfigurations
                 • Generates consequence family P_A over model set M_t
                 • Computes robust tail bounds: sup_{P} P(Unsafe) & CVaR_0.05 (Gate 2)
                                           │
                                           ▼ (Safe Action Set A_safe)
                 [TIER 3: CONSTRAINED OPTIMIZATION & CONTRACT PACKAGING]
                 • Evaluates Pareto dominance over surviving safe actions (Gate 3)
                 • Selects bounded optimal action A*
                 • Emits signed ActionEvaluation & ConsequenceCertificate contracts
                                           │
                                           ▼
                            [DOWNSTREAM AUTHORIZATION ENGINE]
```

---

## 13. Target Output Contracts: Data Schemas

### 13.1 `CounterfactualActionEvaluation` Schema Contract
```json
{
  "evaluation_id": "eval-uuid-v4",
  "hypothesis_ref": "hyp-payment-pod-compromise",
  "support_certificate_ref": "cert-uuid-v4",
  "mode": "MODE_C1_INTERVENTION_SIMULATION",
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
  "confidence_profile": {
    "q_threat_confidence": 0.98,
    "q_effect_confidence": 0.89,
    "action_identifiability_tier": "I3_INTERVENTION_SUPPORTED",
    "sensitivity_derivative": 0.04
  },
  "counterfactual_prediction": {
    "predicted_security_gain": 0.88,
    "predicted_availability_loss": 0.04,
    "cvar_tail_availability_loss": 0.09,
    "recovery_cost_score": 0.02,
    "confidence_interval": [0.82, 0.94],
    "simulation_horizon_s": 60
  },
  "multi_dimensional_impact": {
    "delta_security": 0.88,
    "delta_availability": -0.04,
    "delta_integrity": 0.95,
    "delta_recovery": 0.98,
    "delta_performance": -0.02,
    "delta_capacity": -0.05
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
    "decision_sufficient_neighborhood_size": 14,
    "model_valid_until": "2026-10-08T14:30:00Z"
  },
  "recommended_autonomy_tier": "AUTONOMY_TIER_2_REVERSIBLE"
}
```

### 13.2 `ConsequenceCertificate` Schema Contract
```json
{
  "certificate_id": "cert-consequence-uuid-v4",
  "evaluation_ref": "eval-uuid-v4",
  "guarantee_type": "ROBUST_PROBABILITY_BOUND",
  "nominal_prediction": {
    "p_unsafe_event": 0.002,
    "expected_availability_loss": 0.015
  },
  "robust_envelope": {
    "r_unsafe_plus": 0.008,
    "r_unsafe_minus": 0.001,
    "cvar_0.05_robust": 0.029,
    "uncertainty_width": 0.007
  },
  "uncertainty_decomposition": {
    "state_uncertainty_score": 0.05,
    "parameter_uncertainty_score": 0.12,
    "structural_uncertainty_score": 0.08,
    "adversarial_uncertainty_score": 0.15
  },
  "admissible_model_set": {
    "model_count": 3,
    "model_ids": ["scm-nominal-v1", "scm-retry-burst-v2", "scm-fallback-lag-v1"],
    "calibration_window": "2026-10-08T10:00:00Z/2026-10-08T12:00:00Z"
  },
  "sensitivity_attribution": {
    "dominant_uncertainty_source": "checkout_fallback_queue_capacity",
    "source_variance_fraction": 0.61
  },
  "safety_gates": {
    "gate_1_deterministic_shield": "PASS",
    "gate_2_robust_probabilistic": "PASS",
    "gate_3_optimization_eligible": true
  }
}
```

---

## 14. Master Invariants Registry (68 Total Invariants)

### 14.1 Core Invariants (`INV-ACT-01` to `INV-ACT-18`)
1. **`INV-ACT-01` (Ephemeral Identity Anchor):** State graph nodes are permanently bound to immutable Kubernetes `metadata.uid` and SPIFFE IDs.
2. **`INV-ACT-02` (Self-Healing Lease):** Automated interventions of Tier E1–E3 must possess an expiring lease $\Delta t_{\text{lease}}$ that self-reverts upon expiration.
3. **`INV-ACT-03` (Interventional Distinction):** Action consequences must be evaluated via surgical intervention $do(A)$, never observational conditioning.
4. **`INV-ACT-04` (Non-Compensatory Safety):** Security benefits cannot compensate for violations of hard availability SLO constraints.
5. **`INV-ACT-05` (Forensic State Preservation):** The system prioritizes reversible cgroup freezing (Tier E2) over destructive termination (Tier E5).
6. **`INV-ACT-06` (Resilience-Aware Propagation):** Impact propagation must model circuit breakers, replica buffers, and typed edges.
7. **`INV-ACT-07` (Tail-Risk Gating / CVaR):** Containment actions must be bounded by worst-case 5% tail risk ($\text{CVaR}_{0.05}$).
8. **`INV-ACT-08` (Strict Autonomy Gating):** An action of Reversibility Tier $E_k$ requires corresponding assurance level $I_k$ and effective support $N_{\text{eff}}^{\text{low}}$.
9. **`INV-ACT-09` (Zero Authorization Authority):** Problem 4 emits `ActionEvaluation`; it possesses zero authority to mint capability tokens.
10. **`INV-ACT-10` (Deterministic Shield Veto):** If an action's worst-case structural blast radius violates policy, Tier 1 executes an inviolable veto.
11. **`INV-ACT-11` (Model Provenance & Horizon):** Every evaluation records its causal model ID, simulation horizon, and topological digest.
12. **`INV-ACT-12` (Fail-Closed on Unbounded Uncertainty):** When epistemic graph uncertainty $U_{\text{topo}}$ exceeds policy bounds, containment is blocked.
13. **`INV-ACT-13` (Decision-Sufficient Scoping):** Counterfactual simulation is scoped to the localized causal neighborhood $G_{\text{relevant}}(T, A)$.
14. **`INV-ACT-14` (Zero Authority for Generative RAG):** LLMs and GraphRAG systems possess zero authority in computing counterfactual probabilities.
15. **`INV-ACT-15` (Action Hypothesis Requirement):** Every intervention defines an explicit hypothesis $H_A: P(\Delta \text{Sec} \ge \theta) \land P(\text{SLO\_Breach} \le \epsilon)$.
16. **`INV-ACT-16` (Runtime Stop-Condition Binding):** Every deployed action binds real-time stop conditions that abort if steady-state SLO metrics cross safety thresholds.
17. **`INV-ACT-17` (Action Plan DAG Composability):** Sequential actions must be expressed as an Action Plan DAG with state-conditioned branching.
18. **`INV-ACT-18` (Minimax Robust Optimization):** Action optimization maximizes worst-case security gain over transition uncertainty sets $\mathcal{P}_{S,A}$.

### 14.2 Dynamic State Invariants (`P4-S01` to `P4-S10`)
19. **`P4-S01` (State Explicitness):** Operates on an explicit 5-component state tuple $S_t = \langle G_t, X_t, C_t, \Theta_t, \Pi_t \rangle$.
20. **`P4-S02` (Temporal Validity Interval):** Every topology node and dependency edge possesses an explicit validity window $[t_{\text{valid\_from}}, t_{\text{valid\_until}}]$.
21. **`P4-S03` (Topology $\neq$ Causality):** Structural communication edges cannot be automatically treated as causal propagation mechanisms.
22. **`P4-S04` (Action State Semantics):** An intervention must specify state transition semantics, not merely a target entity label.
23. **`P4-S05` (Locality of Simulation):** Counterfactual simulation operates on $G_{\text{relevant}}(A, H, S_t)$; whole-cluster simulation is prohibited.
24. **`P4-S06` (Temporal Ordering Preservation):** Transition dynamics must represent time lags and sequential ordering ($t_0 \to t_1 \to t_2$).
25. **`P4-S07` (Uncertainty Preservation):** Unknown transition parameters must remain bounded intervals $[\underline{P}, \overline{P}]$.
26. **`P4-S08` (Model Provenance & Versioning):** Every causal model must record its version, training window, and validity bounds.
27. **`P4-S09` (Interventional Semantics Gating):** $P(Y \mid X) \neq P(Y \mid do(X))$ must be enforced across all pipelines.
28. **`P4-S10` (Controlled Lifecycle Inclusion):** State models must represent recovery and rollback pathways, not merely attack progression.

### 14.3 Propagation Invariants (`P4-P01` to `P4-P14`)
29. **`P4-P01` (Reachability $\neq$ Actual Impact):** Reachable candidate sets ($\mathcal{R}_A$) must not be reported as realized blast radius.
30. **`P4-P02` (Typed Mechanism Propagation):** Every edge in the propagation engine must specify a typed transfer mechanism.
31. **`P4-P03` (Temporal Trajectory Calculus):** Propagation outputs must be evaluated over time-expanded trajectories $\tau_A$.
32. **`P4-P04` (Retry Amplification Modeling):** Controllable interventions must model exponential caller retries and circuit breaker cooldowns.
33. **`P4-P05` (Fluid Queue State Tracking):** Queues and buffer capacities must be tracked as continuous differential state variables ($dQ/dt = \lambda - \mu$).
34. **`P4-P06` (Replica Common-Cause Coupling):** Multiple replicas cannot be treated as independent unless failure-domain diversity ($N_{\text{div}}^{\text{fail}}$) holds.
35. **`P4-P07` (Coupled Graph Distinction):** Common-cause failure propagation ($G_{\text{fail}}$) and service propagation ($G_{\text{prop}}$) remain structurally distinct.
36. **`P4-P08` (Resource Contention Propagation):** Contention over CPU, memory, and sockets ($G_{\text{resource}}$) must be evaluated without direct call edges.
37. **`P4-P09` (Cyclic Feedback Support):** Cyclic propagation must be handled via temporal unrolling or fixed-point trajectory simulation.
38. **`P4-P10` (Recovery Trajectory Inclusion):** System recovery dynamics (cache warm-up, connection re-establishment) must be modeled.
39. **`P4-P11` (Tri-Partite Output Separation):** Structural, probabilistic, and causal propagation outputs remain distinct.
40. **`P4-P12` (Fail-Closed on Unbounded Propagation):** When propagation path uncertainty exceeds policy limits, the evaluator fails closed.
41. **`P4-P13` (Non-Authoritative Learned Transitions):** Machine-learned approximations cannot override deterministic safety invariants.
42. **`P4-P14` (Explicit Intervention Conditioning):** Counterfactual propagation claims must be conditioned on an explicit $do(A)$ operator and context $Z_t$.

### 14.4 Multi-Path Aggregation Invariants (`P4-A01` to `P4-A14`)
43. **`P4-A01` (No Universal Aggregator):** No single operator may be used for all propagation mechanisms.
44. **`P4-A02` (Path Non-Additivity):** Multiple paths must not be summed as independent effects without justification.
45. **`P4-A03` (Node-Level Aggregation):** Competing upstream influences are combined at the affected state variable, not by path summation.
46. **`P4-A04` (Mechanism Typing):** Every propagation contribution must declare its mechanism class.
47. **`P4-A05` (Common-Cause Separation):** Common-cause influence must not be converted into multiple independent causes.
48. **`P4-A06` (Resource Conservation):** Resource-driven propagation must respect capacity and conservation semantics.
49. **`P4-A07` (Threshold Semantics):** Threshold and quorum behavior must be explicitly represented where applicable.
50. **`P4-A08` (Feedback Dynamics):** Positive, negative, and cyclic feedback must be temporally modeled.
51. **`P4-A09` (Configuration Response):** Retries, fallbacks, autoscaling, and circuit breakers are active state-transition mechanisms.
52. **`P4-A10` (Uncertainty Preservation):** Unknown aggregation semantics must remain uncertain rather than assuming default independence.
53. **`P4-A11` (Temporal Trajectory):** Propagation must produce an `ImpactTrajectory`, not a scalar blast radius.
54. **`P4-A12` (Tail Visibility):** Expected impact must not hide high-consequence low-probability outcomes.
55. **`P4-A13` (Learned Model Constraints):** Learned transition functions must obey physical monotonicity constraints.
56. **`P4-A14` (Model Provenance):** Every aggregation function requires identifiable model provenance and validity.

### 14.5 Robust Uncertainty Invariants (`P4-U01` to `P4-U12`)
57. **`P4-U01` (Uncertainty Decomposition):** Aleatory, state, parameter, structural, distributional, and adversarial uncertainty must not be conflated.
58. **`P4-U02` (Probability Legitimacy):** Numerical probabilities must have an identified model and validity regime.
59. **`P4-U03` (Model-Set Representation):** Material model uncertainty must be represented as a set $\mathcal{M}_t$ of plausible models.
60. **`P4-U04` (Conservative Unsafe-Event Bound):** Authoritative robust risk is $R_A^+ = \sup_{P \in \mathcal{P}_A} P(U)$.
61. **`P4-U05` (No False Precision):** Insufficient knowledge must widen consequence bounds rather than collapsing to point estimates.
62. **`P4-U06` (Tail Visibility):** Expected consequence alone cannot establish action safety.
63. **`P4-U07` (Hard Constraints Precede Utility):** Actions violating safety constraints cannot be rescued by high security scores.
64. **`P4-U08` (Adversarial Uncertainty):** Threat-relevant worst-case behavior must not be hidden inside random disturbances.
65. **`P4-U09` (Uncertainty Provenance):** Uncertainty bounds must specify sources, construction methods, and validity intervals.
66. **`P4-U10` (Calibration $\neq$ Causality):** Predictive calibration does not by itself establish intervention validity.
67. **`P4-U11` (Unknown Semantics Widen Bounds):** Missing dependency semantics must widen risk envelopes rather than assuming benign behavior.
68. **`P4-U12` (Uncertainty Width is Decision-Relevant):** Similar nominal risk with wider uncertainty bounds ($\Delta U = R^+ - R^-$) triggers conservative restriction.

---

## 15. Core Research & Industrial Reference Bibliography

### Industrial Systems & Operational Architecture
1. **Dynatrace Smartscape & Davis Intelligence:** Real-time topological entity modeling and causal AI root-cause analysis ([Dynatrace Docs](https://docs.dynatrace.com/docs/analyze-explore-automate/smartscape/smartscape-views/service-dependency-graph)).
2. **ServiceNow ITOM & Change Impact Analysis:** Configuration item (CI) dependency graphs and operational impact prediction ([ServiceNow ITOM](https://www.servicenow.com/products/it-operations-management.html)).
3. **AWS Resilience Hub & Fault Injection Service (FIS):** Fault tolerance assessment, steady-state invariant monitoring, and automated stop-condition triggers ([AWS Documentation](https://docs.aws.amazon.com/resilience-hub/latest/userguide/what-is.html)).
4. **Gremlin & Steadybit:** Blast-radius containment, dependency discovery, continuous health probes, and automated experiment rollback ([Gremlin Reliability](https://www.gremlin.com/docs/reliability-management-dependencies)).
5. **Chaos Mesh & Harness Chaos:** Cloud-native Kubernetes fault orchestration, serial/parallel experiment workflows, and declarative CRDs ([Chaos Mesh](https://chaos-mesh.org/docs/)).
6. **PagerDuty Service Graph & Event Orchestration:** Service dependency trees and automated remediation workflows ([PagerDuty Docs](https://docs.pagerduty.com/incident-management/services/service-graph)).
7. **Azure Application Insights (Application Map):** Multi-modal telemetry dependency tracking and ML-assisted failure edge filtering ([Microsoft Learn](https://learn.microsoft.com/azure/azure-monitor/app/app-map)).
8. **AWS Systems Manager (SSM) Automation:** Operational runbook DAG execution conditioned on dynamic incident inputs ([AWS Documentation](https://docs.aws.amazon.com/incident-manager/latest/userguide/runbooks.html)).
9. **AWS Architecture Center (Circuit Breakers & Burst Queues):** Defeating cascading failures and insurmountable queue backlogs in microservices ([AWS Architecture](https://builder.aws.com/content/3EvrN40SDLlwWk2K4QeK8i2cMVc/defeating-the-cascade-avoiding-insurmountable-queue-backlogs-in-high-burst-architectures)).

### Academic Research Literature
10. **Pearl & Bareinboim (Causal AI Foundation):** Structural Causal Models, the do-calculus, and the Causal Hierarchy Theorem ([Causal AI R60](https://causalai.net/r60.pdf) / [R69](https://causalai.net/r69.pdf)).
11. **Mooij (UAI 2026):** Bipartite graphical causal models and interventions in equilibrium systems with feedback ([PMLR 2026](https://proceedings.mlr.press/v337/mooij26a.html)).
12. **Siracusa & Fisher (MIT CSAIL):** Dynamic Bayesian Networks for time-varying dependency representations ([MIT CSAIL](https://people.csail.mit.edu/fisher/publications/papers/siracusa09aistats.pdf)).
13. **Nodelman & Engelmann (Continuous-Time BNs):** Continuous-Time Bayesian Networks and Semi-Markov duration distributions ([arXiv:1301.0591](https://arxiv.org/abs/1301.0591) / [PMLR Engelmann](https://proceedings.mlr.press/v119/engelmann20a.html)).
14. **Groot (FSE/arXiv 2021):** Event-graph causal reasoning for datacenter outage diagnosis using metric and log events ([arXiv:2104.14856](https://arxiv.org/abs/2104.14856)).
15. **Adobe Research & Purdue University (NeurIPS 2022):** Active intervention-based localized causal discovery in microservice architectures.
16. **DiagFusion (arXiv 2023):** Multimodal dependency graph fusion (metrics, logs, traces, alerts) evaluated via GNNs ([arXiv:2308.12502](https://arxiv.org/abs/2308.12502)).
17. **CIRCA-SH (ScienceDirect 2026):** Closed-loop causal root cause analysis and self-healing recommendation in cloud native environments ([ScienceDirect](https://www.sciencedirect.com/science/article/pii/S1877050926012834)).
18. **Systematic Evaluation of Causal Microservice RCA (arXiv 2024):** Empirical benchmark of 9 discovery algorithms and 21 RCA methods across synthetic vs real setups ([arXiv:2408.13729](https://arxiv.org/abs/2408.13729)).
19. **Neural Granger Microservice RCA (AAAI 2024):** Directional temporal anomaly propagation modeling for microservice incident diagnosis ([AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/27772)).
20. **Dynamic Fault Propagation via Petri Nets & DBNs (RESS 2026):** Reliability engineering models combining Petri Nets and embedded DBNs for cascading common-cause failures ([RESS 2026](https://doi.org/10.1016/j.ress.2026.112541)).
21. **Cascading Probabilistic Common-Cause Failures (QREI 2025):** Modeling domino failure propagation in interdependent infrastructure networks ([Wiley QREI](https://onlinelibrary.wiley.com/doi/full/10.1002/qre.3357)).
22. **Interdependent Cascading Failure Thresholds (Physica A 2025):** Proportion-based interdependent node failure dynamics ([Physica A](https://ideas.repec.org/a/eee/phsmap/v674y2025ics0378437125003644.html)).
23. **Spatiotemporal Causal-Cascade Modeling (RESS 2026):** Counterfactual analysis of cascading failures across interdependent physical networks ([RESS 2026](https://doi.org/10.1016/j.ress.2026.112508)).
24. **Imprecise Probabilities & Probability Boxes (RESS 2021):** Quantifying epistemic and aleatory uncertainty in engineering reliability ([ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0167473021000187)).
25. **Distributionally Robust MDPs (Automatica 2024):** Wasserstein-based distributionally robust Markov Decision Processes under transition kernel ambiguity ([ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0005109824003194)).
26. **Risk-Sensitive MDPs & CVaR (Annals of OR 2024):** Tail-risk optimization and Conditional Value at Risk in stochastic control ([Springer](https://doi.org/10.1007/s00186-024-00857-0)).
27. **Safe Reinforcement Learning Survey (IJCAI 2024):** Separation of hard constraint satisfaction from reward optimization ([IJCAI](https://www.ijcai.org/proceedings/2024/913)).

---

## 16. Next Research Frontier: State 7 (Action Evaluation & Constrained Multi-Objective Optimization)

Having resolved Causal Foundations (State 2), Dynamic State (State 3), Propagation Semantics (State 4), Multi-Path Aggregation (State 5), and Robust Consequence Bounds (State 6), Problem 4 advances to its final operational synthesis:

$$\boxed{\textbf{State 7: Action Evaluation \& Multi-Objective Optimization}}$$

State 7 will formalize:
1. Exact mathematical comparison of security benefit vs availability, integrity, performance, and recovery burden.
2. Complete mathematical elimination of legacy scalar utility scoring ($\alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$) in favor of **Constrained Pareto Optimization**.
3. Reversibility leases and runtime rollback actuation verification.
4. Final consensus freeze for Problem 4.

---

$$\boxed{\textbf{VERSION 1.2.0 OF PROBLEM 4 IS LOGGED, COMMITTED, AND READY FOR STATE 7 ADVANCEMENT.}}$$
