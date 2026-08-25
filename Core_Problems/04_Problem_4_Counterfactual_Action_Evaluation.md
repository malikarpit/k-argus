# Problem 4: Counterfactual, Dependency-Aware Action Evaluation

**Document ID:** PROB-04  
**Specification Version:** `1.1.0` (Master Specification: Causal Foundations [State 2], Dynamic State Modeling [State 3], and Propagation Semantics [State 4])  
**Status:** **ACTIVE / CANONICAL RESEARCH SPECIFICATION (VERSION 1.1)**  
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

For example, in a payment cluster:
$$\begin{aligned}
\text{API} &= f_{\text{API}}(\text{UserLoad}, \text{Traffic}, U_{\text{API}}) \\
\text{DB} &= f_{\text{DB}}(\text{API}, \text{CacheState}, U_{\text{DB}})
\end{aligned}$$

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
Suppose an external DDoS attack creates simultaneous CPU spikes on an API gateway and an internal Database:
$$\begin{aligned}
&\text{Attack Traffic } (Z) \longrightarrow \text{API CPU Spike } (X) \\
&\text{Attack Traffic } (Z) \longrightarrow \text{DB CPU Spike } (Y)
\end{aligned}$$
A purely correlational monitoring system observes $X \leftrightarrow Y$ and concludes that $X$ is failing $Y$, prompting $do(\text{Isolate API})$. Isolating the API does not alleviate the database saturation because $Z$ was the common confounder.

Under Pearl's **Backdoor Adjustment Criterion**, if context variables $Z$ block all spurious backdoor paths between $X$ and $Y$, the interventional effect is identifiable from observational telemetry:
$$\boxed{P(Y \mid do(X = x)) = \sum_{z \in \mathcal{Z}} P(Y \mid X = x, Z = z) \, P(Z = z)}$$
In K-ARGUS, the context vector $Z_t$ from Problem 3 carries directly into Problem 4 as the causal conditioning set.

### 4.5 The 4-Tier Data Hierarchy for Problem 4
K-ARGUS establishes an explicit epistemic hierarchy for how causal knowledge is acquired:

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
Topology is not static; containers churn, replicas scale, and IP addresses cycle. The substrate graph is formalized as:
$$\boxed{G_t = \big\langle V_t, \; E_t, \; \mathcal{A}_t, \; \mathcal{T}_t \big\rangle}$$
Every node $v \in V_t$ and edge $e \in E_t$ is annotated with:
* Attributes $\mathcal{A}_t$: SPIFFE ID, Kubernetes UID, cgroup path, container runtime spec.
* Temporal Validity $\mathcal{T}_t = [t_{\text{valid\_from}}, t_{\text{valid\_until}}]$.
* Provenance Ref: Digest of the signed Problem 1 evidence object confirming its creation.
* Confidence Score: Epistemic certainty of edge existence.

### 5.4 Comparison of Mathematical Modeling Paradigms

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 DYNAMIC MODELING PARADIGMS COMPARISON                                  │
├──────────────────────┬─────────────────────────────┬──────────────────────────┬────────────────────────┤
│ Formal Paradigm      │ Primary Mathematical Asset  │ Operational Weakness     │ K-ARGUS Architectural  │
│                      │                             │                          │ Placement              │
├──────────────────────┼─────────────────────────────┼──────────────────────────┼────────────────────────┤
│ Dynamic Bayesian     │ Discrete-time probabilistic │ Fixed Δt discretization  │ Practical baseline for │
│ Networks (DBNs)      │ transition: P(S_{t+1}|S_t)  │ dilemma; state explosion │ discrete-step rollouts │
├──────────────────────┼─────────────────────────────┼──────────────────────────┼────────────────────────┤
│ Continuous-Time BNs  │ Asynchronous event rates:   │ Exponential joint state  │ Localized continuous   │
│ (CTBNs)              │ λ_{x->x'}(pa(X), A)         │ space K^N on full graph  │ model for async queues │
├──────────────────────┼─────────────────────────────┼──────────────────────────┼────────────────────────┤
│ Stochastic Petri     │ Concurrency, workflows,     │ Lacks continuous metrics │ Concurrency & legal    │
│ Nets                 │ discrete resource tokens    │ and subjective belief    │ action-state semantics │
├──────────────────────┼─────────────────────────────┼──────────────────────────┼────────────────────────┤
│ Semi-Markov Models   │ Non-exponential durations,  │ Intractable global exact │ Microservice timeouts, │
│ / CTBNs with Clocks  │ memory of elapsed time      │ inference                │ TTLs, retry backoffs   │
├──────────────────────┼─────────────────────────────┼──────────────────────────┼────────────────────────┤
│ Temporal SCMs        │ Explicit structural surgery │ Harder parameter learning│ Authoritative semantic │
│                      │ mechanisms: v = f_v(pa, U)  │ from telemetry           │ foundation for do(A)   │
└──────────────────────┴─────────────────────────────┴──────────────────────────┴────────────────────────┘
```

### 5.5 The Hybrid Architectural Resolution
To balance mathematical expressiveness against real-time computational tractability, K-ARGUS establishes an explicit division of responsibilities:
$$\boxed{\begin{aligned}
\textbf{World-State Substrate:} &\quad \text{Temporal Property Graph } (G_t) \\
\textbf{Causal Intervention Semantics:} &\quad \text{Temporal Structural Causal Model } (M_t) \\
\textbf{Probabilistic Future Predictor:} &\quad \text{Localized Factored Transition DBN } P(S_{t+\Delta} \mid S_t, do(A)) \\
\textbf{Action \& Workflow Execution:} &\quad \text{Stochastic Petri Net / Action Plan DAG}
\end{aligned}}$$

### 5.6 Cyclic Feedback & Mooij's Bipartite Temporal Unrolling
Microservices are inherently cyclic:
$$\text{Service } A \longrightarrow \text{Service } B \longrightarrow \text{Retry Loop} \longrightarrow \text{Service } A$$
Static causal DAGs cannot represent cyclic systems without violating acyclicity axioms. Following Mooij (UAI 2026), K-ARGUS resolves cyclic equilibrium through **Bounded Temporal Unrolling**:
$$B_t \longrightarrow C_t \longrightarrow A_{t+1}$$
The feedback loop becomes strictly acyclic across time slices, allowing dynamic Bayesian and SCM machinery to operate without cyclic contradictions.

### 5.7 The 8 Typed Dependency Edge Semantics
Problem 4 formalizes eight mutually exclusive dependency edge classes:
$$E_{ij}^{\text{type}} \in \big\{ \text{hard}, \; \text{soft}, \; \text{fallback}, \; \text{replica}, \; \text{async}, \; \text{resource}, \; \text{trust}, \; \text{control} \big\}$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              TYPED DEPENDENCY EDGE TAXONOMY                            │
├───────────────────┬────────────────────────────────────────────────────────────────────┤
│ Edge Type         │ Behavioral Failure & Propagation Semantics                         │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 1. Hard Edge      │ Critical synchronous RPC; failure of target immediately crashes caller│
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 2. Soft Edge      │ Non-critical enrichment; failure degrades UI but preserves core tx │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 3. Fallback Edge  │ Standby pathway; failure of primary activates alternative route    │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 4. Replica Edge   │ Identical worker; failure redistributes load across peer instances │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 5. Async Edge     │ Message queue / event buffer; absorbs outage until buffer capacity │
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 6. Resource Edge  │ Shared host resource (CPU, memory, socket pool); creates contention│
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 7. Trust Edge     │ Cryptographic certificate / token relationship; revocation breaks auth│
├───────────────────┼────────────────────────────────────────────────────────────────────┤
│ 8. Control Edge   │ Orchestrator / kubelet supervisor relationship; governs lifecycle  │
└───────────────────┴────────────────────────────────────────────────────────────────────┘
```

### 5.8 The Dependency Semantics Tensor
Every edge $e_{ij}$ in $G_t$ is characterized by an explicit tensor:
$$\boxed{D_{ij}(t) = \big\langle \text{type}, \; \text{strength}, \; \text{direction}, \; \Delta t_{\text{valid}}, \; \text{fail\_domain}, \; \text{fallback\_ref}, \; \text{capacity}, \; \text{confidence} \big\rangle}$$
The graph rejects ambiguous scalar weights ($w_{ij} = 0.85$). Instead, typed probabilities are recorded independently:
* $p_{\text{comm}}(A, B)$: Probability of network packet exchange.
* $p_{\text{fail}}(B \mid A)$: Probability of failure transmission.
* $p_{\text{causal}}(A \to B)$: Causal mechanism confidence.
* $p_{\text{fallback}}(A, B)$: Fallback engagement reliability.

### 5.9 Controlled Lifecycle State Machine
Every managed workload entity evolves through a formal 7-state finite state machine:
$$\text{Healthy} \longleftrightarrow \text{Degraded} \longrightarrow \text{Suspected} \longrightarrow \text{Contained} \longrightarrow \text{Recovering} \longrightarrow \text{Healthy}$$
$$\text{or } \text{Contained} \longrightarrow \text{Escalated} \longrightarrow \text{Terminated}$$

* **Three-Way Separation:**
  1. **State Machine:** Dictates *legal* state transitions.
  2. **Probabilistic Model:** Estimates *likelihood* of transition.
  3. **Causal Model:** Defines *mechanisms* driving transition under $do(A)$.

### 5.10 Model Validity Windows ($\Delta t_{\text{model}}$)
A causal model is not universally permanent:
$$M_t \neq M_{t + \Delta t}$$
Every causal transition model carries an immutable metadata header:
$$\big\langle \text{model\_id}, \; \text{topology\_digest}, \; \text{valid\_from}, \; \text{valid\_until}, \; \text{training\_workload\_profile} \big\rangle$$
When a Kubernetes rolling deployment alters cluster microservice versions, older transition models expire automatically.

---

## 6. Problem 4 — State 4: Propagation Semantics

### 6.1 Reachability $\neq$ Actual Propagation
Traditional security tools evaluate blast radius via structural graph reachability:
$$\mathcal{R}_A = \text{BFS}(G_t, \text{Target}) \quad \longleftarrow \textbf{REJECTED AS SUFFICIENT BLAST RADIUS}$$
Structural reachability answers only: *Which nodes could theoretically be reached?* It fails to answer: *Which nodes will degrade, by what severity, with what probability, through which physical mechanism, and after what time delay?*

$$\boxed{\mathcal{R}_A = \textbf{Candidate Impact Screening Set} \quad \neq \quad \textbf{Actual Blast Radius}}$$

### 6.2 The Four Propagation Semantics
```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE FOUR PROPAGATION TYPES                                │
├──────────────────────┬─────────────────────────────────────────────────────────────────┤
│ Propagation Type     │ Operational Meaning in Distributed Systems                      │
├──────────────────────┼─────────────────────────────────────────────────────────────────┤
│ 1. Structural        │ Upper-bound topological reachability in G^topo (O(V + E)).       │
├──────────────────────┼─────────────────────────────────────────────────────────────────┤
│ 2. State / Flow      │ Physical capacity, request load redistribution, queue depth     │
│                      │ changes, and thread pool consumption.                           │
├──────────────────────┼─────────────────────────────────────────────────────────────────┤
│ 3. Probabilistic     │ Probability of degradation or breach: P(X_i = Degraded | do(A)).│
├──────────────────────┼─────────────────────────────────────────────────────────────────┤
│ 4. Causal            │ True counterfactual difference: Y_{do(A)} - Y_{do(no-op)}.      │
└──────────────────────┴─────────────────────────────────────────────────────────────────┘
```

### 6.3 The Three Coupled Graphs
Physical failure does not propagate along service call edges alone. Problem 4 formalizes propagation across **Three Coupled Graphs**:
$$\boxed{G_{\text{effective}} = G_{\text{prop}} \;\cup\; G_{\text{fail}} \;\cup\; G_{\text{resource}}}$$
1. **$G_{\text{prop}}$ (Service Call / Cascading Graph):** Direct RPC, mTLS, and message invocation paths ($A \to B \to C$).
2. **$G_{\text{fail}}$ (Failure-Domain / Common-Cause Graph):** Shared physical nodes, availability zones, kernel versions, and cloud switches ($H \to A, B, C$).
3. **$G_{\text{resource}}$ (Shared Resource Contention Graph):** Workloads sharing underlying node CPU, memory bandwidth, connection pools, and cgroup limits ($A, B \to \text{CPU}$).

#### Resource Contention as an Invisible Propagation Bridge:
If Workload $A$ consumes excess CPU, Workload $B$ suffers latency degradation even when $A \not\to B$ in the application call graph. Evaluating $G_{\text{prop}}$ alone leaves the system blind to shared-resource collateral damage.

### 6.4 Microservice Dynamics: Fluid Queue Equations & Failure Spirals
Queues buffer downstream outages, temporarily masking failure. For any queue $q$:
$$\boxed{\frac{dQ}{dt} = \lambda(t) - \mu(t)}$$
where $\lambda(t)$ is request arrival rate and $\mu(t)$ is service processing rate.
* **Transient Phase:** While $Q(t) < Q_{\text{max}}$, upstream callers observe normal operation (delayed failure).
* **Saturation Phase:** When $Q(t) \ge Q_{\text{max}}$, backpressure triggers timeout cascades and producer failures.
Following AWS burst architecture findings, queue backlogs exceeding processing capacity trigger nonlinear **queue-induced failure spirals**.

### 6.5 Retry Amplification Cascades & Circuit Breaker Dynamics
When an intervention terminates or freezes a workload without graceful shedding, upstream callers initiate retries. Under request retry probability $r$:
$$\mathbb{E}[N_{\text{attempts}}] = 1 + r + r^2 + \dots = \frac{1}{1 - r}$$
As $r \to 1$, retry attempts explode nonlinearly:
$$\lambda_{\text{effective}} = \lambda_{\text{base}} + \lambda_{\text{retry}}$$
Circuit breakers act as dynamic propagation modifiers: when circuit breaker $B_{AB}$ trips to `OPEN`, effective traffic drops to zero ($\lambda_{AB} = 0$), breaking the retry amplification cascade.

### 6.6 Replicas ($k$-of-$n$) vs Failure-Domain Diversity
Replicating a service across 3 instances does **not** guarantee $3\times$ resilience:
* **Functional Redundancy:** Replicas absorb load:
  $$\lambda_{\text{new}} = \lambda_{\text{old}} \cdot \left(\frac{n}{n - 1}\right)$$
  If $\lambda_{\text{new}} < \text{Capacity}_{\text{max}}$, availability impact is zero.
* **Common-Cause Vulnerability:** If all 3 replicas reside on the same Kubernetes worker node or share an identical vulnerable kernel version, a common-cause failure invalidates independence:
  $$\boxed{N_{\text{div}}^{\text{fail}} \quad \text{from Problem 3 gates replica resilience credit.}}$$

### 6.7 The Multi-Dimensional Impact Vector
K-ARGUS rejects collapsing containment impact into a single scalar score. Every action evaluation computes a 6-dimensional impact vector:
$$\boxed{\Delta S_A = \big\langle \Delta \text{security}, \; \Delta \text{availability}, \; \Delta \text{integrity}, \; \Delta \text{recovery}, \; \Delta \text{performance}, \; \Delta \text{capacity} \big\rangle}$$

### 6.8 Trajectory Simulation & Temporal Metrics
Containment actions generate dynamic trajectories:
$$\tau_A = \big\{ S_t, \; S_{t+1}, \; \dots, \; S_{t+H} \big\}$$
From $\tau_A$, the engine extracts:
* $\text{PeakLoad}_i(A) = \max_{t \le H} \text{Load}_i(t)$
* $\text{TimeToFailure}_i(A) = \inf \{t : X_i(t) = \text{Failed}\}$
* $\text{RecoveryTime}_A = t_{\text{healthy}} - t_{\text{action}}$

The local entity state vector is tracked as:
$$X_i(t) = \big[ h_i, \; \ell_i, \; c_i, \; q_i, \; r_i, \; a_i, \; \tau_i \big]$$
representing health, load, capacity, queue depth, error rate, availability, and trust.

---

## 7. Concrete Multi-Action Walkthrough: The Payment API Scenario

To illustrate why naive reachability fails and how counterfactual resilience evaluation selects bounded actions, consider an active security incident:
$$\text{Internet Ingress} \longrightarrow \text{Frontend} \longrightarrow \text{Auth Service} \longrightarrow \text{Payment API} \longrightarrow \text{Database Cluster}$$

K-ARGUS receives an independently supported certificate ($\mathcal{C}_A$) indicating the `Payment API` container is compromised. The controller generates five candidate containment actions:
* $A_1 = \text{Observe (Tier E0)}$: Security reduction = Low | Availability impact $\approx 0$ | Reversibility = Instant.
* $A_2 = \text{Rate Limit (Tier E1)}$: Security reduction = Medium | Availability impact = Low | Reversibility = High.
* $A_3 = \text{Cgroup Freeze (Tier E2)}$: Security reduction = High | Availability impact = Low/Medium | Reversibility = Instant (preserves forensic memory).
* $A_4 = \text{Network Isolate (Tier E3)}$: Security reduction = Very High | Availability impact = Potentially Severe | Reversibility = High.
* $A_5 = \text{Kill Pod (Tier E5)}$: Security reduction = Very High | Availability impact = Potentially Catastrophic | Irreversibility = Permanent (destroys memory & evidence).

**The Naive Industry Approach:**
$$\text{Threat Confidence High } (0.98) \Longrightarrow \text{Execute } A_5 \text{ (Kill Pod)}$$
*Result:* Catastrophic outage across the entire checkout funnel, lost revenue, and destroyed RAM forensics.

**The K-ARGUS Counterfactual Evaluation:**
The dependency-aware model evaluates downstream consumers:
$$\text{Payment API} \longrightarrow \{\text{Checkout}, \text{Fraud Detection}, \text{Billing}, \text{Reporting}\}$$
The structural causal model uncovers resilience mechanisms:
1. `Checkout` has an active fallback path: $\text{Checkout} \xrightarrow{\text{fallback}} \text{Cached Auth / Payment Queue}$.
2. `Payment API` has 4 healthy peer replicas; freezing 1 pod redistributes load to $4/3 = 1.33\times$ capacity, which remains below the saturation knee ($\lambda < \text{Capacity}_{\text{max}}$).
3. Therefore, $A_3$ (Cgroup Freeze) achieves **88% security mitigation with near-zero availability degradation**, while preserving full in-memory process forensics for incident responders.

$$\boxed{\textbf{Crucial Distinction: Graph reachability sees an outage; counterfactual resilience evaluation finds safe, reversible containment.}}$$

---

## 8. Linux & Kubernetes Graduated Action Algebra ($\mathbb{A}$)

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

### 8.1 Action Plan DAGs & AWS FIS-Style Stop Conditions
An intervention is structured as an **Action Plan DAG** ($G^{\text{action}}$):
$$\text{Observe (E0)} \longrightarrow \text{Rate Limit (E1)} \xrightarrow{\text{if attack persists}} \text{Cgroup Freeze (E2)} \xrightarrow{\text{after dump}} \text{Network Isolate (E3)}$$
Borrowing from AWS Fault Injection Service and Steadybit, every intervention is bound to **steady-state stop conditions**:
$$\text{Guard}(A) = \begin{cases}
\text{ALLOW} & \text{if all steady-state invariant assertions hold} \\
\text{ABORT / ROLLBACK} & \text{if critical SLO latency threshold is breached} \\
\text{ESCALATE} & \text{if epistemic model uncertainty exceeds bounds}
\end{cases}$$

---

## 9. Safe Control Theory: Robust MDPs & Minimax Optimization

The legacy scalar utility formula $\mathcal{S}(A) = \alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$ is rejected because scalar weighting allows high security gains to justify catastrophic production outages.

### 9.1 Robust MDP with Transition Uncertainty Sets ($\mathcal{P}_{S,A}$)
Transition probabilities belong to an uncertainty set:
$$P(S' \mid S, A) \in \mathcal{P}_{S,A}$$
The optimal action is selected via **Minimax Risk Optimization**:
$$\boxed{A^* = \arg\max_{A \in \mathcal{A}_{\text{safe}}} \; \min_{P \in \mathcal{P}_{S,A}} \; \mathbb{E}_P\Big[ \Delta \text{Security}(A) \Big]}$$
$$\text{subject to: } \sup_{P \in \mathcal{P}_{S,A}} P\Big( \text{SLO\_Violation}(A) \Big) \le \epsilon_{\text{SLO}}$$
$$\text{and } \text{Worst-Case Blast Radius}(A) \le B_{\text{max}}(\text{Policy})$$
$$\text{and } \text{CVaR}_{0.05}\Big( \text{Cost}_{\text{avail}}(A) \Big) \le \text{TailRiskLimit}$$

### 9.2 The Unified Epistemic Philosophy Across Problems 3 and 4
* **In Problem 3:** Unobserved or missing dependency evidence conservatively **reduces evidentiary support** ($U \uparrow \implies R^+ \to 1.0 \implies N_{\text{eff}}^{\text{low}} \downarrow$).
* **In Problem 4:** Unobserved topology or transition uncertainty conservatively **reduces action aggression** ($U_{\text{topo}} \uparrow \implies \text{CVaR}_{\text{risk}} \uparrow \implies \text{Restricts Autonomy Tier}$).

$$\boxed{\textbf{Uncertainty always degrades automation toward safe, conservative states.}}$$

---

## 10. The 3-Tier Hybrid Action Evaluation Architecture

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

## 11. Target Output Contract: The `CounterfactualActionEvaluation` Data Schema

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

---

## 12. Complete Problem 4 Invariants Matrix

### 12.1 Core Invariants (`INV-ACT-01` to `INV-ACT-18`)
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

### 12.2 Dynamic State Invariants (`P4-S01` to `P4-S10`)
19. **`P4-S01` (State Explicitness):** The counterfactual engine operates on an explicit 5-component state tuple $S_t = \langle G_t, X_t, C_t, \Theta_t, \Pi_t \rangle$.
20. **`P4-S02` (Temporal Validity Interval):** Every topology node and dependency edge in $G_t$ must possess an explicit validity window $[t_{\text{valid\_from}}, t_{\text{valid\_until}}]$.
21. **`P4-S03` (Topology $\neq$ Causality):** A structural communication edge cannot be automatically treated as an active causal propagation mechanism.
22. **`P4-S04` (Action State Semantics):** An action intervention must specify explicit state transition semantics, not merely a target entity label.
23. **`P4-S05` (Locality of Simulation):** Counterfactual simulation operates on the action-relevant causal subgraph $G_{\text{relevant}}(A, H, S_t)$; whole-cluster simulation is prohibited.
24. **`P4-S06` (Temporal Ordering Preservation):** Transition dynamics must represent time lags and sequential ordering ($t_0 \to t_1 \to t_2$) where they affect propagation.
25. **`P4-S07` (Uncertainty Preservation):** Unknown transition parameters must remain bounded intervals $[\underline{P}, \overline{P}]$ rather than collapsing to point estimates.
26. **`P4-S08` (Model Provenance & Versioning):** Every causal and transition model must record its version, training window, and validity bounds.
27. **`P4-S09` (Interventional Semantics Gating):** $P(Y \mid X) \neq P(Y \mid do(X))$ must be enforced across all prediction pipelines.
28. **`P4-S10` (Controlled Lifecycle Inclusion):** State models must represent recovery, unfreeze, and rollback pathways, not merely failure and attack progression.

### 12.3 Propagation Invariants (`P4-P01` to `P4-P14`)
29. **`P4-P01` (Reachability $\neq$ Actual Impact):** Reachable candidate sets ($\mathcal{R}_A$) must not be reported as realized blast radius.
30. **`P4-P02` (Typed Mechanism Propagation):** Every edge in the propagation engine must specify a typed transfer mechanism (synchronous, asynchronous, shared resource, etc.).
31. **`P4-P03` (Temporal Trajectory Calculus):** Propagation outputs must be evaluated over time-expanded trajectories $\tau_A$, extracting peak load and time-to-failure.
32. **`P4-P04` (Retry Amplification Modeling):** Controllable interventions must model exponential caller retry feedback loops and circuit breaker cooldowns.
33. **`P4-P05` (Fluid Queue State Tracking):** Queues and buffer capacities must be tracked as continuous differential state variables ($dQ/dt = \lambda - \mu$).
34. **`P4-P06` (Replica Common-Cause Coupling):** Multiple replicas cannot be treated as independent parallel redundancy unless failure-domain diversity ($N_{\text{div}}^{\text{fail}}$) is verified.
35. **`P4-P07` (Coupled Graph Distinction):** Common-cause failure propagation ($G_{\text{fail}}$) and cascading service propagation ($G_{\text{prop}}$) must remain structurally distinct.
36. **`P4-P08` (Resource Contention Propagation):** Contention over CPU, memory, and connection pools ($G_{\text{resource}}$) must be evaluated even in the absence of direct call edges.
37. **`P4-P09` (Cyclic Feedback Support):** Cyclic propagation must be handled via temporal unrolling or fixed-point trajectory simulation, not one-pass acyclic traversals.
38. **`P4-P10` (Recovery Trajectory Inclusion):** System recovery dynamics (e.g. cache warm-up, connection re-establishment) must be modeled in post-intervention trajectory evaluations.
39. **`P4-P11` (Tri-Partite Output Separation):** Structural, probabilistic, and causal propagation outputs must remain separate and never conflated into a single score.
40. **`P4-P12` (Fail-Closed on Unbounded Propagation):** When propagation path uncertainty exceeds policy limits, the evaluator fails closed and escalates to human operator review.
41. **`P4-P13` (Non-Authoritative Learned Transitions):** Machine-learned transition approximations cannot override deterministic kernel, network, or organizational safety invariants.
42. **`P4-P14` (Explicit Intervention Conditioning):** Counterfactual propagation claims must be conditioned on an explicit $do(A)$ operator and documented context $Z_t$.

---

## 13. Core Research & Industrial Reference Bibliography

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

---

## 14. Next Research Frontier: State 5 (Multi-Path, Threshold, Feedback & Cascade Aggregation)

Having formalized Causal Foundations (State 2), Dynamic State & Dependency Modeling (State 3), and Propagation Semantics (State 4), the next unresolved algorithmic problem before designing the final action optimizer is:

$$\boxed{\textbf{How does K-ARGUS aggregate multiple competing propagation paths and failure mechanisms?}}$$

Specifically, when workload $D$ is influenced concurrently by:
$$A \longrightarrow B \longrightarrow D \quad \text{and} \quad A \longrightarrow C \longrightarrow D$$
State 5 will evaluate and compare:
1. **Probabilistic Noisy-OR Aggregation** vs **Dominant Bottleneck / Min-Capacity Flow**.
2. **Additive Load Compounding** vs **Threshold Step-Functions**.
3. **Competing Risks Reliability Models** vs **Learned Local Transition Kernels**.
4. **Dynamic Equilibrium under Cyclic Feedback**.

---

$$\boxed{\textbf{VERSION 1.1.0 OF PROBLEM 4 IS LOGGED, FORMALLY COMMITTED, AND READY FOR STATE 5 ADVANCEMENT.}}$$
