# Problem 4: Dependency-Aware Counterfactual Action Evaluation and Bounded Autonomous Selection

**Document ID:** PROB-04  
**Specification Version:** `3.0.0` (Master Specification Frozen — Post-P6 Evolution Complete: P4.1 Consequence Semantics, P4.2 Bounded Hybrid Robust Propagation, P4.3 Safety-First Action Selection, and P4.4 Closed-Loop Receding-Horizon Containment Frozen across 68 Post-P6 Invariants + 119 Core Invariants)  
**Status:** **🟢 FROZEN / PRODUCTION SPECIFICATION (VERSION 3.0.0)**  
**Directory Path:** `/Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md), [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md)  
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
\textbf{EXECUTE} &\longrightarrow \text{Problem 5 (Capability Token Minting, Target Revalidation \& Kernel Actuation)} \\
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

## 11. Problem 4 — State 7: Action Evaluation & Constrained Multi-Objective Optimization

Having established causal foundations (State 2), dynamic state modeling (State 3), propagation semantics (State 4), multi-path cascade aggregation (State 5), and robust consequence bounding (State 6), Problem 4 reaches its ultimate operational mandate:
$$\boxed{\textbf{How does K-ARGUS rigorously evaluate, compare, and select candidate containment interventions?}}$$

This is where the modeling engine connects to real-world action selection.

---

### 11.1 The Multi-Objective Dilemma: Heterogeneous Dimensions and Non-Commensurability
When an incident is detected, K-ARGUS must evaluate a discrete set of candidate actions $\mathcal{A} = \{A_0, A_1, \dots, A_m\}$, where $A_0 = \text{NoAction}$ represents the status quo of inaction. Each candidate action produces a vector of competing, heterogeneous consequences:

$$\vec{J}(A) = \Big\langle \Delta \text{Security}(A), \; \Delta \text{Availability}(A), \; \Delta \text{Integrity}(A), \; \Delta \text{Performance}(A), \; \text{RecoveryBurden}(A), \; \mathcal{R}_{\text{tier}}(A), \; \text{TailRisk}(A), \; \Delta U_A \Big\rangle$$

These dimensions are fundamentally incommensurable:
* $\Delta \text{Security}(A) \in [0, 1]$: Threat mitigation fraction and compromise velocity suppression.
* $\Delta \text{Availability}(A) \in [0, 1]$: Drop in successful requests and consumed SLO error budget.
* $\Delta \text{Integrity}(A) \in [0, 1]$: Preservation of database state and in-memory forensic evidence.
* $\Delta \text{Performance}(A)$: Latency degradation (e.g., p99 latency increase in milliseconds).
* $\text{RecoveryBurden}(A)$: Time to restore nominal operation ($T_{\text{recov}}$ in seconds) and required human intervention.
* $\mathcal{R}_{\text{tier}}(A) \in \{E_0, E_1, E_2, E_3, E_4, E_5\}$: Categorical reversibility tier.
* $\text{TailRisk}(A)$: Worst-case quantile loss ($\text{CVaR}_{0.05}$) and robust unsafe event probability ($R_A^+$).
* $\Delta U_A = R_A^+ - R_A^-$: Epistemic uncertainty spread over admissible models.

No single physical conversion rate exists between "stopping 1 active remote code execution" and "degrading checkout latency by 120ms for 5 minutes".

---

### 11.2 The Post-Mortem of Legacy Scalar Scoring: The Four Fatal Flaws
Prior heuristic containment frameworks (including earlier K-ARGUS drafts) proposed a linear scalar objective function:
$$\mathcal{S}_{\text{legacy}}(A) = \alpha \Delta \text{Security} - \beta \text{Cost} - \gamma \text{Irreversibility}$$
where $\alpha, \beta, \gamma > 0$ are fixed scalar weighting hyperparameters.

Problem 4 formally proves that **this linear scalar formula is mathematically and operationally dangerous as a primary safety mechanism**:

1. **The Compensatory Disaster Fallacy:**
   Linear addition allows an arbitrarily high security score to compensate for a catastrophic availability breach. If an intervention achieves $\Delta \text{Security} = 1.0$ by destroying the primary database cluster ($\text{Cost}_{\text{avail}} = 1.0$), with weights $\alpha = 1.0, \beta = 0.5$, the score is $+0.5 > 0$. The system happily executes an action that destroys the enterprise to contain the attacker. **Safety SLOs are inviolable constraints, not fungible trade goods.**
2. **Arbitrary Weight Tuning & Pareto Blindness:**
   The coefficients $\alpha, \beta, \gamma$ have no physical units. In multi-objective optimization theory, weighted-sum scalarization is mathematically incapable of identifying Pareto-optimal points on non-convex regions of the Pareto frontier. Tuning these weights under distribution shift results in unpredictable, brittle cliff-edge behavior.
3. **Tail-Risk Blindness:**
   A weighted expectation averages away high-consequence, low-probability disasters. An action with expected cost $E[\text{Cost}] = 0.02$ but a 4% probability of causing a catastrophic unrecoverable split-brain receives virtually the same score as an action with deterministic cost $0.02$.
4. **Epistemic Indifference:**
   A point-estimate score treats an action whose impact is well-calibrated ($Q_{\text{effect}} = 0.95, \Delta U = 0.02$) as identical to an action whose impact is virtually unknown ($\Delta U = 0.85$) if their nominal means coincide.

$$\boxed{\textbf{Architectural Decision: The legacy linear score } \mathcal{S}_{\text{legacy}}(A) \textbf{ is RETIRED FOREVER as a safety gate.}}$$

---

### 11.3 The Status Quo Baseline: Counterfactual Differential ($Mode\ C0$ vs $Mode\ C1$)
An intervention cannot be evaluated in isolation. It must be compared against the **counterfactual baseline of inaction** ($A_0 = \text{NoAction}$, Mode C0):

* **Under Inaction ($A_0$, Mode C0):** The adversary progresses with lateral movement velocity $v_{\text{threat}}$. Over simulation horizon $H$, the cumulative threat harm is:
  $$C_{\text{threat}}(A_0, H) = \int_0^H \lambda_{\text{exploit}}(t) \cdot \text{AssetCriticality}(V_{\text{compromised}}(t)) \, dt$$
  The operational infrastructure harm under inaction is nominal baseline noise: $C_{\text{collateral}}(A_0, H) \approx 0$.
* **Under Intervention ($do(A_k)$, Mode C1):** The intervention suppresses the adversary with containment efficacy $P_{\text{contain}}(A_k)$, leaving residual threat damage:
  $$C_{\text{threat}}(A_k, H) = \big(1 - P_{\text{contain}}(A_k)\big) \cdot C_{\text{threat}}(A_0, H)$$
  However, the intervention induces collateral operational disruption $C_{\text{collateral}}(A_k, H)$ (dropped traffic, retry pressure, degraded latency).

The **true counterfactual net benefits** are therefore:
$$\boxed{\Delta \text{Security}(A_k) = C_{\text{threat}}(A_0, H) - C_{\text{threat}}(A_k, H) = P_{\text{contain}}(A_k) \cdot C_{\text{threat}}(A_0, H)}$$
$$\boxed{\Delta \text{Harm}(A_k) = C_{\text{collateral}}(A_k, H) - C_{\text{collateral}}(A_0, H)}$$

**Admissibility Precondition:** Any candidate action with $\Delta \text{Security}(A_k) \le 0$ (action does not reduce threat harm) is strictly discarded without further simulation.

---

### 11.4 The Three-Gate Decision Pipeline Formalized
To resolve the multi-objective dilemma without compensatory leakage, K-ARGUS establishes a strict, non-compensatory **Three-Gate Decision Pipeline**:

```text
                           CANDIDATE ACTION SET A = {A_0, A_1, ..., A_m}
                                                │
                                                ▼
                   ┌─────────────────────────────────────────────────────────┐
                   │        GATE 1: HARD DETERMINISTIC TOPOLOGICAL SHIELD     │
                   │  • Quorum Preserved? (Replicas_alive ≥ ⌈(N+1)/2⌉)       │
                   │  • Control Plane Alive? (Ingress, CoreDNS, Kube-API)    │
                   │  • Worst-Case Blast Radius ≤ B_max(Policy)              │
                   │  • Autonomy Allowed? (R_tier ≤ AutonomyLimit(N_eff^low))│
                   └────────────────────────────┬────────────────────────────┘
                                                │ Passes Gate 1
                                                ▼
                                         A_feasible ⊆ A
                                                │
                                                ▼
                   ┌─────────────────────────────────────────────────────────┐
                   │    GATE 2: ROBUST PROBABILISTIC CONSTRAINT SHIELD       │
                   │  • Robust SLO Chance Constraint:                        │
                   │      sup_{P ∈ P_A} P(SLO_Breach) ≤ ε_SLO                │
                   │  • Worst-Case Tail Risk:                                │
                   │      CVaR_0.05^robust(AvailabilityLoss) ≤ TailLimit     │
                   │  • Epistemic Boundedness: ΔU_A = R_A^+ - R_A^- ≤ U_max  │
                   └────────────────────────────┬────────────────────────────┘
                                                │ Passes Gate 2
                                                ▼
                                           A_safe ⊆ A
                                                │
                                                ▼
                   ┌─────────────────────────────────────────────────────────┐
                   │   GATE 3: CONSTRAINED MULTI-OBJECTIVE RANKING (LMORL)   │
                   │  1. Extract Pareto Frontier P*(A_safe)                  │
                   │  2. Lexicographic Priority: Maximize Robust Security    │
                   │  3. Tie-Breaking: Minimize Reversibility Tier & Recovery│
                   │  4. Epistemic Preference: Minimize Uncertainty Spread   │
                   └────────────────────────────┬────────────────────────────┘
                                                │
                                                ▼
                              RECOMMENDED OPTIMAL ACTION A*
```

#### Gate 1: Hard Deterministic Topological Shield
Evaluates structural graph properties in $\mathcal{O}(|V| + |E|)$ time over $G_t$:
$$\mathcal{A}_{\text{feasible}} = \Big\{ A \in \mathcal{A} \;\Big|\; \text{QuorumOK}(A) \land \text{ControlPlaneOK}(A) \land |\mathcal{R}_A^{\text{struct}}| \le B_{\text{max}} \land \mathcal{R}_{\text{tier}}(A) \le \text{MaxTier}(N_{\text{eff}}^{\text{low}}) \Big\}$$
Any action violating an invariant is vetoed instantly with reason `VETOED_BY_DETERMINISTIC_SHIELD`.

#### Gate 2: Robust Probabilistic Constraint Shield (Robust Chance Constraints)
Evaluates tail consequences over the admissible model family $\mathcal{P}_A$:
$$\mathcal{A}_{\text{safe}} = \Big\{ A \in \mathcal{A}_{\text{feasible}} \;\Big|\; \sup_{P \in \mathcal{P}_A} P(\text{SLO\_Breach}(A)) \le \epsilon_{\text{SLO}} \;\land\; \text{CVaR}_{0.05}^{\text{robust}}(A) \le \tau_{\text{tail}} \;\land\; \Delta U_A \le U_{\text{max}} \Big\}$$
Actions crossing risk boundaries are tagged `VETOED_BY_ROBUST_SLO`.

#### The Empty Safe Set Protocol ($\mathcal{A}_{\text{safe}} = \emptyset$):
If no action satisfies Gate 2:
1. **Active Uncertainty Reduction Probe ($A_{\text{probe}}$):** If an information-gathering probe exists (e.g., pinging a fallback queue capacity) with duration $\le 5$s and minimal operational impact, execute $A_{\text{probe}}$ to shrink $\Delta U_A$.
2. **Safe-Mode Human Escalation:** If no probe is available, K-ARGUS executes `SAFE_MODE_ESCALATION` (Tier 0: Advise Human Operator), presenting the full trade-off profile and veto reasons.

#### Gate 3: Constrained Multi-Objective Ranking (LMORL & Reference Points)
For surviving safe actions $\mathcal{A}_{\text{safe}}$, K-ARGUS executes a two-step optimization:

**Step 3.1: Pareto Dominance Filtering:**
Define the multi-dimensional objective vector (all aligned for maximization):
$$\vec{f}(A) = \Big( \underline{\Delta \text{Sec}}(A), \; -\overline{\Delta \text{Avail}}(A), \; -\overline{\Delta \text{Integ}}(A), \; -T_{\text{recov}}(A), \; -\text{TierRank}(\mathcal{R}_{\text{tier}}(A)), \; -\Delta U_A \Big)$$
where $\underline{\Delta \text{Sec}}(A) = \inf_{P \in \mathcal{P}_A} \mathbb{E}_P[\Delta \text{Security}(A)]$ is the guaranteed worst-case security containment.
Action $A_1$ weakly dominates $A_2$ ($A_1 \succeq A_2$) iff $f_k(A_1) \ge f_k(A_2) \;\forall k$.
Action $A_1$ strictly dominates $A_2$ ($A_1 \succ A_2$) iff $A_1 \succeq A_2$ and $\exists k: f_k(A_1) > f_k(A_2)$.
The Pareto Frontier is extracted:
$$\boxed{\mathcal{P}^* = \Big\{ A \in \mathcal{A}_{\text{safe}} \;\Big|\; \nexists A' \in \mathcal{A}_{\text{safe}}: A' \succ A \Big\}}$$

**Step 3.2: Lexicographic Priority & Achievement Scalarizing Function (ASF):**
To select a unique operational recommendation $A^* \in \mathcal{P}^*$, K-ARGUS uses Lexicographic Multi-Objective Reinforcement Learning (LMORL) principles:
1. **Primary Priority (Security Mitigation Dominance):**
   Compute maximum achievable robust security: $\Delta \text{Sec}_{\max}^* = \max_{A \in \mathcal{P}^*} \underline{\Delta \text{Sec}}(A)$.
   Filter the Pareto front to actions achieving within tolerance $\delta_{\text{sec}}$ (e.g., 0.05) of the maximum:
   $$\mathcal{P}_{\text{sec}}^* = \Big\{ A \in \mathcal{P}^* \;\Big|\; \underline{\Delta \text{Sec}}(A) \ge \Delta \text{Sec}_{\max}^* - \delta_{\text{sec}} \Big\}$$
2. **Secondary Priority (Reversibility & Recovery Precedence):**
   Among $\mathcal{P}_{\text{sec}}^*$, choose the action minimizing operational irreversibility and recovery delay:
   $$\mathcal{P}_{\text{rev}}^* = \arg\min_{A \in \mathcal{P}_{\text{sec}}^*} \Big( \text{TierWeight}(\mathcal{R}_{\text{tier}}(A)) + \lambda_{\text{recov}} T_{\text{recov}}(A) \Big)$$
3. **Tertiary Priority (Operational Overhead & Latency):**
   Minimize throughput degradation $\overline{\Delta \text{Avail}}(A)$ and performance jitter.
4. **Quaternary Priority (Epistemic Narrowness):**
   Break remaining ties by choosing the action with smallest uncertainty spread $\Delta U_A = R_A^+ - R_A^-$.

The winning action $A^*$ is labeled `RECOMMENDED_OPTIMAL`.

---

### 11.5 Reversibility Contracts, Self-Healing Leases, and Rollback Protocols
In alignment with Five Eyes 2026 Resilience Guidance and modern cloud incident response (IR 2.0), reversibility is an architectural safety boundary:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE GRADUATED REVERSIBILITY TIERS TABLE                                │
├─────────┬──────────────────────┬──────────────────────┬─────────────┬─────────────┬────────────────────┤
│ Tier    │ Action Primitive     │ Linux / K8s Actuator │Reversibility│ Lease Range │ Forensic Integrity │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼─────────────┼────────────────────┤
│ Tier E0 │ Dynamic Observe      │ eBPF tracepoint,     │ Instant     │ ∞ (Passive) │ 100% Intact        │
│         │                      │ auditd verbose       │             │             │ (No mutation)      │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼─────────────┼────────────────────┤
│ Tier E1 │ Process Throttle     │ cgroup v2 cpu.max /  │ Instant     │ 15s – 60s   │ 100% Intact        │
│         │                      │ Netlink tc token bkt │ (Lossless)  │             │ (Process alive)    │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼─────────────┼────────────────────┤
│ Tier E2 │ Cgroup Freeze        │ cgroup v2            │ Instant     │ 15s – 60s   │ 100% Intact        │
│         │                      │ cgroup.freeze = 1    │ (Lossless)  │             │ (RAM preserved)    │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼─────────────┼────────────────────┤
│ Tier E3 │ Network Isolate      │ eBPF XDP / tc drop,  │ Seconds     │ 30s – 120s  │ 100% Intact        │
│         │                      │ Netlink ipset deny   │ (Lossless)  │             │ (RAM preserved)    │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼─────────────┼────────────────────┤
│ Tier E4 │ Identity Revocation  │ SPIFFE mTLS cert     │ Hard        │ Session     │ In-memory intact;  │
│         │                      │ revocation / token   │ (Re-auth)   │ lease       │ handshakes broken  │
├─────────┼──────────────────────┼──────────────────────┼─────────────┼─────────────┼────────────────────┤
│ Tier E5 │ Container Terminate  │ SIGKILL /            │ Permanent   │ N/A         │ 0% Intact          │
│         │ (Destroy Pod)        │ Pod eviction         │ (FATAL)     │ (Irrevers.) │ (RAM DESTROYED)    │
└─────────┴──────────────────────┴──────────────────────┴─────────────┴─────────────┴────────────────────┘
```

#### The Self-Healing Lease Protocol ($\Delta t_{\text{lease}}$)
* Automated interventions of Tiers E1–E3 **must** bind an expiring lease $\Delta t_{\text{lease}} \in [15\text{s}, 120\text{s}]$.
* Target-side node agents (Problem 5, §6–§7) enforce a hardware/kernel watchdog timer. If the central K-ARGUS controller does not issue a cryptographically signed lease extension before expiration, the node agent **automatically rolls back the action** (e.g., writes `cgroup.freeze = 0` or flushes Netlink drop rules).
* This guarantees that a network partition, controller crash, or false alarm cannot cause a permanent outage.

---

### 11.6 Autonomy Mapping: The Graduated Autonomy Matrix
Problem 4 directly consumes the epistemic outputs of Problem 2 (Effective Support $N_{\text{eff}}^{\text{low}}$) and Problem 3 (Failure Coupling $C^{\text{fail}}$) to enforce strict autonomy boundaries:

$$\boxed{\begin{aligned}
N_{\text{eff}}^{\text{low}} < 2.0 &\implies \text{Autonomy Level 0: Tier E0 (Observe) or Tier E1 (Throttle } \le 20\%\text{)} \\
2.0 \le N_{\text{eff}}^{\text{low}} < 3.0 &\implies \text{Autonomy Level 1: Tier E2 (Cgroup Freeze with Lease } \le 30\text{s)} \\
3.0 \le N_{\text{eff}}^{\text{low}} < 4.0 &\implies \text{Autonomy Level 2: Tier E3 (Network Isolate with Lease } \le 60\text{s)} \\
N_{\text{eff}}^{\text{low}} \ge 4.0 &\implies \text{Autonomy Level 3: Tier E4/E5 permitted ONLY under pre-signed human policy}
\end{aligned}}$$

If epistemic uncertainty width is excessive ($\Delta U_A > 0.15$), the allowable autonomy level is clamped downward by one full tier regardless of $N_{\text{eff}}^{\text{low}}$.

---

### 11.7 Steel-Manned Adversarial Audit for State 7
In accordance with the project's mandatory Steel-Manned Adversarial Rule, we evaluate four hostile counterarguments:

#### Counterargument 1: Computational Latency under Sub-Second Incident Deadlines
*Adversarial Critique:* Evaluating Pareto frontiers, robust chance constraints, and lexicographic sorting over multiple models will introduce seconds of latency, allowing ransomware or data exfiltration to complete before containment executes.
*Steel-Manned Defense:* The candidate action set $\mathcal{A}$ for any single compromised container is small ($|\mathcal{A}| \le 8$ actions across Tiers E0–E5). Gate 1 eliminates structurally illegal actions in $\mathcal{O}(V + E)$ microsecond time. Gate 2 evaluates robust tail bounds across $K \le 5$ scenario models using pre-cached fluid queue approximations. Pareto filtering over $\le 5$ surviving actions in 6 dimensions takes $< 0.05$ milliseconds. Total pipeline evaluation latency is guaranteed $< 25$ milliseconds, well within real-time containment budgets.

#### Counterargument 2: Containment Paralysis from Empty Safe Sets ($\mathcal{A}_{\text{safe}} = \emptyset$)
*Adversarial Critique:* Under real cloud microservice topologies with tight SLOs, Gate 2 will veto every aggressive containment action, causing the system to do nothing while the adversary destroys the cluster.
*Steel-Manned Defense:* Inaction is not a free pass. The Status Quo Baseline ($A_0$, Mode C0) explicitly quantifies active threat progression ($C_{\text{threat}}(A_0)$). If all actions fail Gate 2, the system does not silently ignore the threat; it triggers an **Uncertainty Reduction Probe ($A_{\text{probe}}$)** to narrow model bounds in $\le 5$ seconds, or immediately escalates to human operators with an auditable comparison showing why automated containment was unsafe and what operator overrides are available.

#### Counterargument 3: The "Oscillation Trap" of Expiring Leases
*Adversarial Critique:* A 30-second lease will unfreeze a compromised pod every 30 seconds, creating an endless cycle of freezing, unfreezing, attack burst, and re-freezing.
*Steel-Manned Defense:* Leases are designed as an autonomous bridge, not a permanent remediation. The Action Plan DAG evaluates lease renewals before expiration ($t = \Delta t_{\text{lease}} - 5\text{s}$). If evidence persists, the controller renews the lease. If evidence strengthens (higher $N_{\text{eff}}^{\text{low}}$), it graduates autonomy to Tier E3 network isolation. The lease guarantees safe reversion **only if the controller dies or false alarm evidence clears**.

#### Counterargument 4: Why Not End-to-End Deep Reinforcement Learning (DRL)?
*Adversarial Critique:* Modern DRL agents can learn multi-objective trade-offs end-to-end without hand-crafted gates or reference-point hierarchies.
*Steel-Manned Defense:* Model-free DRL is fundamentally unsafe for autonomous infrastructure containment: it cannot provide worst-case constraint certificates, hallucinates out-of-distribution policies under novel Kubernetes topologies, and cannot produce cryptographically auditable, human-verifiable DSSE evidence chains required by compliance frameworks. Structural causal models and constrained multi-objective optimization guarantee verifiable, auditable boundaries.

---

## 12. The 3-Tier Hybrid Action Evaluation Architecture

The operational execution of Problem 4 integrates the three gates into a cohesive evaluation engine:

```text
                  CANDIDATE ACTIONS A + STATE S_t + CERTIFICATE C_A
                                           │
                                           ▼
                 [TIER 1: DETERMINISTIC TOPOLOGICAL SHIELD (GATE 1)]
                 • Traverses typed dependency DAG in O(V + E)
                 • Computes hard conservative blast-radius bound B_max
                 • Prunes actions violating organizational invariants
                 • Clamps reversibility tier to AutonomyLimit(N_eff^low)
                                           │
                                           ▼ (Feasible Action Set A_feasible)
                 [TIER 2: RESILIENCE-AWARE SCM ENGINE (GATE 2)]
                 • Clones active local causal neighborhood G_relevant
                 • Evaluates typed multi-path aggregations (State 5)
                 • Simulates fluid queues, retry loops, and reconfigurations
                 • Generates consequence family P_A over model set M_t
                 • Computes robust tail bounds: sup_{P} P(Unsafe) & CVaR_0.05
                                           │
                                           ▼ (Safe Action Set A_safe)
                 [TIER 3: CONSTRAINED MULTI-OBJECTIVE RANKING (GATE 3)]
                 • Extracts Pareto Frontier P*(A_safe)
                 • Applies Lexicographic Priority (Security -> Reversibility -> Burden)
                 • Emits signed ActionEvaluation & ConsequenceCertificate contracts
                                           │
                                           ▼
                            [DOWNSTREAM AUTHORIZATION ENGINE]
```

$$\boxed{\text{Problem 4 evaluates and recommends; it NEVER authorizes or mints capability tokens (deferred to Problems 7–9).}}$$

---

## 13. Target Output Contracts: Data Schemas

### 13.1 `CounterfactualActionEvaluation` Schema Contract
```json
{
  "evaluation_id": "eval-8f1b2c3d-4e5a-6b7c-8d9e-0f1a2b3c4d5e",
  "hypothesis_ref": "hyp-payment-pod-compromise-2026-10-08",
  "support_certificate_ref": "cert-supp-9a8b7c6d-5e4f-3a2b-1c0d-ef9a8b7c6d5e",
  "consequence_certificate_ref": "cert-cons-1a2b3c4d-5e6f-7a8b-9c0d-ef1a2b3c4d5e",
  "mode": "MODE_C1_INTERVENTION_SIMULATION",
  "target_entity": {
    "workload_uid": "pod-payment-service-8f1b-uid",
    "spiffe_id": "spiffe://cluster.local/ns/prod/sa/payment-service",
    "namespace": "prod",
    "cluster_id": "k8s-prod-us-east-1"
  },
  "candidate_action": {
    "action_id": "act-cgroup-freeze-payment-8f1b",
    "action_type": "CgroupFreeze",
    "reversibility_tier": "TIER_E2_FREEZE",
    "duration_lease_s": 30,
    "scope": "container-worker",
    "actuator_target": "/sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/cgroup.freeze",
    "rollback_command": "echo 0 > /sys/fs/cgroup/kubepods.slice/kubepods-burstable.slice/cgroup.freeze"
  },
  "counterfactual_comparison": {
    "inaction_baseline_mode_c0": {
      "predicted_threat_harm_score": 0.92,
      "lateral_movement_risk": 0.88,
      "data_exfiltration_rate_mb_s": 14.5
    },
    "intervention_mode_c1": {
      "predicted_threat_harm_score": 0.08,
      "lateral_movement_risk": 0.01,
      "data_exfiltration_rate_mb_s": 0.00
    },
    "counterfactual_net_security_gain": 0.84,
    "counterfactual_collateral_harm": 0.03
  },
  "safety_gates_evaluation": {
    "gate_1_deterministic_shield": {
      "verdict": "PASS",
      "quorum_preserved": true,
      "control_plane_isolated": false,
      "structural_blast_radius_nodes": 2,
      "max_allowed_blast_radius": 5
    },
    "gate_2_robust_probabilistic": {
      "verdict": "PASS",
      "p_slo_breach_nominal": 0.002,
      "r_slo_breach_robust_sup": 0.008,
      "slo_breach_threshold": 0.010,
      "cvar_0.05_availability_loss": 0.024,
      "cvar_threshold": 0.050,
      "uncertainty_width": 0.006,
      "max_allowed_uncertainty_width": 0.150
    },
    "gate_3_multi_objective_ranking": {
      "is_pareto_optimal": true,
      "pareto_front_size": 3,
      "lexicographic_rank": 1,
      "selection_rationale": "Maximal robust security containment (0.84) with Tier E2 instant lossless reversibility and 100% forensic state preservation."
    }
  },
  "decision_verdict": "RECOMMENDED_OPTIMAL",
  "autonomy_requirements": {
    "required_reversibility_tier": "TIER_E2_FREEZE",
    "required_n_eff_low": 2.50,
    "actual_n_eff_low": 3.14,
    "autonomy_granted": true,
    "lease_ttl_seconds": 30
  },
  "model_provenance": {
    "scm_model_id": "scm-microservice-payment-v2.1",
    "admissible_model_set_hash": "sha256-mset-7f8e9d...",
    "topology_epoch": "epoch-1842-1850",
    "simulation_horizon_s": 60,
    "valid_until": "2026-10-08T13:30:00Z"
  }
}
```

### 13.2 `ConsequenceCertificate` Schema Contract
```json
{
  "certificate_id": "cert-cons-1a2b3c4d-5e6f-7a8b-9c0d-ef1a2b3c4d5e",
  "evaluation_ref": "eval-8f1b2c3d-4e5a-6b7c-8d9e-0f1a2b3c4d5e",
  "guarantee_type": "ROBUST_PROBABILITY_BOUND",
  "nominal_prediction": {
    "p_unsafe_event": 0.002,
    "expected_availability_loss": 0.015,
    "expected_recovery_time_s": 12.0
  },
  "robust_envelope": {
    "r_unsafe_plus": 0.008,
    "r_unsafe_minus": 0.001,
    "cvar_0.05_robust": 0.024,
    "uncertainty_width": 0.007
  },
  "uncertainty_decomposition": {
    "state_uncertainty_score": 0.04,
    "parameter_uncertainty_score": 0.09,
    "structural_uncertainty_score": 0.06,
    "stochastic_noise_score": 0.02,
    "adversarial_uncertainty_score": 0.11
  },
  "admissible_model_set": {
    "model_count": 3,
    "model_ids": ["scm-nominal-v2", "scm-retry-burst-v2", "scm-fallback-lag-v1"],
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

## 14. Master Invariants Registry (82 Total Invariants)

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

### 14.6 Action Evaluation & Multi-Objective Invariants (`P4-E01` to `P4-E14`)
69. **`P4-E01` (Non-Compensatory Safety Primacy):** Inviolable availability SLOs and safety invariants cannot be overridden or compensated for by any security containment magnitude.
70. **`P4-E02` (Status Quo Baseline Requirement):** Counterfactual impact must be measured as the net differential against inaction Mode C0 ($do(A_0)$), accounting for adversary progression.
71. **`P4-E03` (Scalar Linear Utility Safety Prohibition):** The legacy linear weighted formula $\alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$ is strictly prohibited as a safety screening mechanism.
72. **`P4-E04` (Pareto Dominance Filtering):** In Gate 3, actions strictly dominated in all objective dimensions by another verified safe action must be eliminated from candidate selection.
73. **`P4-E05` (Lexicographic Security & Reversibility Priority):** Among safe Pareto-optimal actions, tie-breaking follows strict lexicographic priority: robust security mitigation first, followed by reversibility and recovery burden.
74. **`P4-E06` (Reversibility Lease Binding):** Automated interventions of Tiers E1–E3 must bind an expiring, target-enforced lease $\Delta t_{\text{lease}}$ that triggers autonomous self-reversion upon expiration.
75. **`P4-E07` (Autonomy Support Gating):** An action of Reversibility Tier $E_k$ requires corresponding independent evidence support $N_{\text{eff}}^{\text{low}}$ and bounded uncertainty width $\Delta U_A$.
76. **`P4-E08` (Forensic State Preservation Precedence):** Cgroup freezing (Tier E2) that preserves in-memory attacker artifacts strictly dominates container termination (Tier E5) whenever both achieve identical threat containment.
77. **`P4-E09` (Bounded Probe Execution):** If the safe candidate set is empty due to model uncertainty, an information-gathering probe ($A_{\text{probe}}$) may be executed if its duration is bounded ($\le 5$s) and risk is minimal.
78. **`P4-E10` (Safe-Mode Human Escalation):** If no candidate action satisfies Gate 1 and Gate 2, and no bounded probe is available, the evaluator must fail-safe and escalate to human operators (`SAFE_MODE_ESCALATION`).
79. **`P4-E11` (Deterministic Rollback Verification):** Every candidate action contract must declare a machine-executable, pre-validated rollback function before entering Gate 2 evaluation.
80. **`P4-E12` (Auditable Decision Provenance):** Every emitted `ActionEvaluation` must record the exact trade-off provenance, Pareto front membership, and reference-point scalarization trace.
81. **`P4-E13` (Zero Actuation Authority in Plan Phase):** Problem 4 emits `ActionEvaluation`; it possesses zero authority to mint capability tokens or actuate target kernel changes.
82. **`P4-E14` (Epistemic Narrowness Preference):** When two safe actions yield equivalent robust security and reversibility, the action with smaller epistemic uncertainty width ($\Delta U_A = R_A^+ - R_A^-$) must be selected.

### 14.7 Action Selection, Autonomy & Runtime Shielding Invariants (`P4-SL01` to `P4-SL14`)
83. **`P4-SL01` (Constrained Selection Principle):** Action selection occurs strictly within the safety-feasible candidate set $\mathcal{F}_t$; optimization cannot evaluate unsafe actions.
84. **`P4-SL02` (Runtime Shield Independence):** The runtime safety shield must be architecturally and logically independent from the optimization planner.
85. **`P4-SL03` (Pre-Execution Revalidation):** Action proposals must be revalidated against newly observed cluster state $S_{\text{runtime}}$ immediately prior to dispatch.
86. **`P4-SL04` (Staleness Invalidation):** Expired proposals ($t > t_{\text{gen}} + \Delta t_{\text{valid}}$) or stale causal models cannot be executed automatically.
87. **`P4-SL05` (Shield Precedence & Veto):** A runtime safety shield holds absolute authority to block, clamp, or modify a planner-selected action.
88. **`P4-SL06` (Post-Modification Re-evaluation):** If the shield modifies action parameters ($Shield(A) = A'$), $A'$ must be re-evaluated unless it is a formally pre-verified conservative projection.
89. **`P4-SL07` (Policy-Bound Autonomy):** Autonomy tiers are governed by explicit multidimensional policy predicates (risk, scope, criticality, reversibility), never scalar model confidence alone.
90. **`P4-SL08` (Dynamic Autonomy Degradation):** Material model drift, state divergence ($D(\hat{S}_t, S_{\text{runtime}}) > \delta$), or high uncertainty must autonomously degrade the active autonomy level.
91. **`P4-SL09` (Empty Feasibility Legitimacy):** An empty feasible set ($\mathcal{F}_t = \emptyset$) is a valid and safe decision outcome; fabricating an unsafe action is strictly forbidden.
92. **`P4-SL10` (Human Escalation Precedence):** Decisions with excessive consequence scope, critical control plane targets, or unresolvable model uncertainty must terminate in human escalation.
93. **`P4-SL11` (Target-Side Enforcement Boundary):** Final actuation authority remains strictly constrained by local target-side capability token verification and local state assertions.
94. **`P4-SL12` (Closed-Loop Feedback Learning):** Post-intervention observations feed back into state updates and model prediction error tracking ($E_{\text{model}}$).
95. **`P4-SL13` (Zero Execution Authority in Plan Phase):** Problem 4 produces an `ActionProposal` and `ActionEvaluation`; it possesses zero authority to mint execution capability tokens.
96. **`P4-SL14` (Mandatory Predefined Fallback):** Every autonomous action class must define a predetermined safe fallback policy for shield rejection or state divergence.

---

### 14.8 The 23 Consolidated Master Invariants (`P4-01` to `P4-23`)
To provide an executive, high-level invariant contract across the entire lifecycle of Problem 4, the granular rules are distilled into 23 inviolable Master Invariants:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                              THE 23 CONSOLIDATED MASTER INVARIANTS (P4-01 to P4-23)                    │
├──────────────┬─────────┬───────────────────────────────────────────────────────────────────────────────┤
│ Domain       | ID      | Master Invariant Principle                                                    │
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ State &      │ P4-01   │ Explicit State: Operates on S_t = ⟨G_t, X_t, C_t, Θ_t, Π_t⟩ with finite validity.│
│ Causality    │ P4-02   │ Topology ≠ Causality: Communication call edges are not causal mechanisms.     │
│              │ P4-03   │ Causal Surgery: P(Y | X) ≠ P(Y | do(X)); interventions require do(A) calculus.│
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ Dynamics     │ P4-04   │ Action Semantics: Interventions specify structural transitions, not deletions.│
│              │ P4-05   │ Temporal Propagation: Cascade evaluation produces trajectories τ_A, not scalars│
│              │ P4-06   │ Complex Dynamics: Fluid queues, retry amplification, and loops must be modeled│
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ Aggregation  │ P4-07   │ Typed Algebra: No universal aggregator; mechanism dictates operator.         │
│              │ P4-08   │ Path Non-Additivity: Multiple paths are not independent causes; aggregate node│
│              │ P4-09   │ Common Cause Separation: Shared root causes remain distinct from cascades.    │
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ Uncertainty  │ P4-10   │ Epistemic Honesty: Unknown dependency semantics widen consequence bounds.     │
│              │ P4-11   │ Legitimacy of Probability: Numerical probabilities require verified validity. │
│              │ P4-12   │ Model Sets: Material model uncertainty is bounded via p-boxes over M_t.       │
│              │ P4-13   │ Tail Visibility: Expected consequences cannot hide catastrophic worst tails.  │
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ Selection    │ P4-14   │ Safety Primacy: Non-compensatory safety constraints strictly precede utility. │
│              │ P4-15   │ Minimum Effectiveness: Autonomous containment requires B_sec^-(A) ≥ B_min.    │
│              │ P4-16   │ Empty Feasibility: F_t = ∅ is a valid outcome triggering escalation/probe.     │
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ Autonomy     │ P4-17   │ Policy-Bound Autonomy: Autonomy is gated by scope, criticality, reversibility │
│              │ P4-18   │ Dynamic Degradation: Model drift or uncertainty automatically degrades autonomy│
│              │ P4-19   │ Stale Invalidation: Stale proposals (t > t + Δt_valid) cannot be executed.    │
├──────────────┼─────────┼───────────────────────────────────────────────────────────────────────────────┤
│ Execution &  │ P4-20   │ Independent Shield: Runtime safety shield is decoupled from optimization.     │
│ Safety       │ P4-21   │ Modified Action Re-evaluation: Shielded modifications require re-evaluation.  │
│              │ P4-22   │ Authority Separation: Evaluator emits proposals; target verifies capabilities. │
│              │ P4-23   │ Feedback Verification: Observed execution outcomes track model prediction err.│
└──────────────┴─────────┴───────────────────────────────────────────────────────────────────────────────┘
```

---

## 15. Problem 4 — State 8: Action Selection, Autonomy, and Runtime Safety Shielding

State 8 represents the bridge between **counterfactual prediction** and **autonomous closed-loop systems control**. Having constructed the vector evaluation $V(A)$ and filtered safe candidate actions in State 7, State 8 formalizes:
$$\boxed{\textbf{When is an action selectable, how is autonomy gated, and how does runtime shielding prevent execution hazards?}}$$

```text
 ┌───────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                                THE COMPLETE K-ARGUS DECISION & EXECUTION CHAIN                        │
 ├───────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │  [Problem 1] Evidence Ingestion ──► [Problem 2] Independence Assurance ──► [Problem 3] Redundancy     │
 │                                                                                        │              │
 │                                                                                        ▼              │
 │  [Problem 4 State 1–6] Causal Simulation & Consequence Bounding ◄──────────────────────┘              │
 │         │                                                                                             │
 │         ▼                                                                                             │
 │  [Problem 4 State 7] Action Evaluation (Vector V(A), Inaction Baseline A_0, Gate 1 & 2 Shields)       │
 │         │                                                                                             │
 │         ▼                                                                                             │
 │  [Problem 4 State 8] Action Selection & Proposal Packaging (Gate 3 LMORL Ranking ──► ActionProposal)  │
 │         │                                                                                             │
 │         ▼                                                                                             │
 │  [Problem 4 State 8] Independent Runtime Safety Shield (Pre-Execution Revalidation & Staleness Check) │
 │         │                                                                                             │
 │         ▼ (Verified Safe Action A*)                                                                   │
 │  [Problem 5.1–5.4] Capability Token Minting & Policy Authorization (Zone 3A PDP)                       │
 │         │                                                                                             │
 │         ▼                                                                                             │
 │  [Problem 5.5–5.7] Target-Side Local Revalidation & Kernel Actuation (Zone 3E eBPF/cgroup)             │
 └───────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 15.1 Action Selection Pipeline: Filtering Before Optimization
Action selection in K-ARGUS is an ordered filtration process:
$$\boxed{\mathcal{A}_t \;\longrightarrow\; \mathcal{A}_{\text{valid}} \;\longrightarrow\; \mathcal{A}_{\text{safe}} \;\longrightarrow\; \mathcal{A}_{\text{effective}} \;\longrightarrow\; \mathcal{A}_{\text{preferred}}}$$

1. **Step 1 — Precondition Validity:**
   $$\mathcal{A}_{\text{valid}} = \Big\{ A \in \mathcal{A}_t \;\Big|\; \text{Preconditions}(A) = \text{True} \Big\}$$
2. **Step 2 — Robust Safety Feasibility:**
   $$\mathcal{A}_{\text{safe}} = \Big\{ A \in \mathcal{A}_{\text{valid}} \;\Big|\; R_{A,k}^+ \le \epsilon_k \;\forall k \Big\}$$
3. **Step 3 — Minimum Effectiveness Threshold:**
   An action that is safe but achieves negligible containment (e.g., passive observation during an active data exfiltration) must not win by default:
   $$\mathcal{A}_{\text{effective}} = \Big\{ A \in \mathcal{A}_{\text{safe}} \;\Big|\; B_{\text{sec}}^-(A) \ge B_{\min} \Big\}$$
4. **Step 4 — Preference Optimization (LMORL):**
   Extract the Pareto frontier $\mathcal{P}^*(\mathcal{A}_{\text{effective}})$ and apply lexicographic reference-point ranking to select $A^*$.

### 15.2 The Independent Runtime Safety Shield
A critical insight from modern runtime verification and safe reinforcement learning (Alshiekh et al., Bloem et al.) is that **the safety shield must sit between the decision policy and the execution environment**:

```text
            [ACTION SELECTOR / PLANNER]
                         │
                         ▼ Emits ActionProposal(A*)
             ┌───────────────────────┐
             │ RUNTIME SAFETY SHIELD │◄── Fresh Telemetry S_runtime
             └───────────┬───────────┘
                         │
         ┌───────────────┼───────────────┐
         ▼               ▼               ▼
     [ALLOW]         [MODIFY]         [BLOCK]
   Dispatches A*   Clamps to A'    Vetoes action;
   to Auth layer   Re-evaluates!   triggers fallback
```

The shield operates independently from the performance optimizer:
$$Shield(S_{\text{runtime}}, A^*) \in \big\{ \text{ALLOW}, \; \text{MODIFY}(A'), \; \text{BLOCK} \big\}$$
* **Why Shield Simplicity Matters:** The planner is large, causal, and probabilistic. The shield is **compact, deterministic, and auditable**. This prevents planner reasoning bugs from compromising safety gates.
* **The Action-Modification Re-evaluation Rule:** If the shield modifies action parameters (e.g., clamping a full network severance down to an ingress-only drop), the resulting action $A'$ **must be re-evaluated through counterfactual simulation** unless $A'$ is a formally pre-verified conservative projection:
  $$\boxed{Shield(A) = A' \implies \text{Reevaluate}(A')}$$

### 15.3 Pre-Execution Revalidation & Staleness Invalidation
In distributed cloud clusters, cluster state mutates continuously. Between the timestamp of evaluation simulation ($t_0$) and execution dispatch ($t_1 = t_0 + \Delta t$), a dependency replica may crash or network topology may shift:
1. **Freshness Window:** Every emitted proposal binds an explicit validity expiration:
   $$\text{Proposal}.\text{valid\_until} = t_0 + \Delta t_{\text{valid}} \quad (\Delta t_{\text{valid}} \le 2.0\text{ seconds})$$
   If dispatch occurs after expiration, the proposal is marked `STALE` and aborted.
2. **State Divergence Metric:** The shield computes topological and operational distance:
   $$\mathcal{D}(S_{t_0}, S_{\text{runtime}}) > \delta_{\text{divergence}} \implies \text{ABORT\_AND\_REEVALUATE}$$
   Triggers include: replica count change, quorum loss, unexpected CPU saturation, or invalidated evidence objects.

### 15.4 Receding-Horizon Closed-Loop Control (MPC Paradigm)
Action execution is not an open-loop one-shot trigger. It operates as a **Receding-Horizon Model Predictive Control (MPC) loop**:
$$\boxed{S_t \;\longrightarrow\; \text{Simulate} \;\longrightarrow\; \text{Select } A^* \;\longrightarrow\; \text{Shield} \;\longrightarrow\; \text{Execute with Lease } \Delta t_{\text{lease}} \;\longrightarrow\; \text{Observe } S_{t+1} \;\longrightarrow\; \text{Recompute}}$$

### 15.5 The Six-Tier Graduated Autonomy Matrix ($A_0$ to $A_5$)
Autonomy is governed by multidimensional risk predicates, not scalar model confidence:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   THE GRADUATED AUTONOMY MATRIX TABLE                                  │
├──────┬──────────────────────┬────────────┬──────────────────┬──────────────┬───────────────────────────┤
│ Tier │ Autonomy Scope       │ Max Tier   │ Min Support Neff │ Max Tail Risk│ Decision Action           │
├──────┼──────────────────────┼────────────┼──────────────────┼──────────────┼───────────────────────────┤
│ A0   │ Passive Observe Only │ Tier E0    │ Neff ≥ 1.0       │ Unbounded    │ Log & enrich forensics    │
├──────┼──────────────────────┼────────────┼──────────────────┼──────────────┼───────────────────────────┤
│ A1   │ Advisory (Human Gate)│ Any        │ Neff ≥ 1.5       │ R+ > ε_SLO   │ Emit ActionProposal to Ops│
├──────┼──────────────────────┼────────────┼──────────────────┼──────────────┼───────────────────────────┤
│ A2   │ Reversible Lossless  │ Tier E1–E2 │ Neff ≥ 2.0       │ R+ ≤ 0.005   │ Autonomous Cgroup Freeze  │
│      │ Containment (Single) │ (Throttle) │                  │ (Lease ≤ 30s)│ with self-healing lease   │
├──────┼──────────────────────┼────────────┼──────────────────┼──────────────┼───────────────────────────┤
│ A3   │ Bounded Network      │ Tier E3    │ Neff ≥ 3.0       │ R+ ≤ 0.001   │ Autonomous Network Cut    │
│      │ Isolation (Single)   │ (Isolate)  │                  │ (Lease ≤ 60s)│ with active revalidation  │
├──────┼──────────────────────┼────────────┼──────────────────┼──────────────┼───────────────────────────┤
│ A4   │ Coordinated Cluster  │ Tier E3–E4 │ Neff ≥ 4.0       │ R+ ≤ 0.0005  │ Coordinated multi-workload│
│      │ Microsegmentation    │            │                  │ (Lease ≤ 120)│ containment under policy  │
├──────┼──────────────────────┼────────────┼──────────────────┼──────────────┼───────────────────────────┤
│ A5   │ Emergency Hard Kill  │ Tier E5    │ Pre-signed admin │ Catastrophic │ Permanent Pod Termination │
│      │ (Destructive)        │ (SIGKILL)  │ token + Neff ≥4  │ threat active│ (Destroys memory forensics)│
└──────┴──────────────────────┴────────────┴──────────────────┴──────────────┴───────────────────────────┘
```

#### Dynamic Autonomy Degradation Rules:
* **Model Prediction Error Drift:** If observed outcomes diverge from simulation ($\|x_{\text{observed}} - \hat{x}_{\text{predicted}}\| > \delta_{\text{err}}$), autonomy level immediately degrades: $\text{Autonomy} \leftarrow \max(A_0, \text{Autonomy} - 1)$.
* **Criticality Clamping:** Targets categorized as **Tier 0 Infrastructure** (CoreDNS, etcd, Kubernetes API) are clamped to Autonomy $A_1$ (Human Approval Mandatory) regardless of confidence.
* **Uncertainty Width Clamping:** If $\Delta U_A > 0.10$, autonomy clamps downward.

### 15.6 Decision Verdict Taxonomy
Every evaluation emitted by Problem 4 terminates in one of four mutually exclusive verdicts:
$$\boxed{\text{Verdict}(A) \in \big\{ \text{EXECUTABLE}, \; \text{RECOMMEND}, \; \text{ESCALATE}, \; \text{REJECT} \big\}}$$

* **`EXECUTABLE`:** Passes all safety gates, satisfies minimum security effectiveness, fits within granted autonomy tier, fresh, and approved by runtime shield. Ready for capability minting.
* **`RECOMMEND`:** Action is provably safe and effective, but required autonomy exceeds granted level (e.g., Tier E3 isolation on a high-criticality database). Emitted to human dashboard.
* **`ESCALATE`:** Feasible safe set is empty ($\mathcal{F}_t = \emptyset$) or model uncertainty is too wide. Human operators receive immediate escalation with pre-computed trade-off envelopes.
* **`REJECT`:** Action violates hard deterministic invariants, crosses robust tail risk thresholds, or yields sub-minimum security benefit.

---

## 16. Problem 4 Master Closing Synthesis & Consensus Freeze

### 16.1 Final Problem Statement
Problem 4 is formally defined as:
$$\boxed{\begin{aligned}
&\textbf{Given a dynamic cluster state } S_t = \langle G_t, X_t, C_t, \Theta_t, \Pi_t \rangle, \textbf{ an independently certified threat } \mathcal{C}_A, \\
&\textbf{and candidate interventions } \mathcal{A}_t, \textbf{ how does K-ARGUS simulate counterfactual future trajectories } \tau_A, \\
&\textbf{bound multi-dimensional consequences under epistemic model uncertainty } \mathcal{P}_A, \textbf{ enforce hard safety} \\
&\textbf{shields, and select an optimal, bounded, reversible action proposal without causing greater harm than the attack?}
\end{aligned}}$$

### 16.2 The Eight Permanently Rejected Architectural Simplifications
Problem 4 formally repudiates and bars from future design:
1. **`REJECT-01` (Graph Reachability Fallacy):** Structural BFS reachability ($\mathcal{R}_A$) is not realized blast radius.
2. **`REJECT-02` (Observational Conflation):** Observational conditioning $P(Y \mid X)$ cannot evaluate interventional effects $P(Y \mid do(X))$.
3. **`REJECT-03` (Path Summation Independence):** Multiple propagation paths sharing an intervention root cannot be summed as independent probabilities.
4. **`REJECT-04` (Scalar Dependency Collapse):** Heterogeneous dependencies cannot be collapsed into a single generic weight without typed semantics.
5. **`REJECT-05` (Linear Utility Compensatory Disaster):** A linear scalar score $\alpha \Delta \text{Sec} - \beta \text{Cost} - \gamma \text{Irrev}$ cannot act as a safety gate.
6. **`REJECT-06` (Confidence-Equivalence Fallacy):** High threat confidence ($Q_{\text{threat}}$) does not imply high action effectiveness ($Q_{\text{effect}}$).
7. **`REJECT-07` (Nominal Risk Equivalence):** Nominal Monte Carlo risk under an assumed model cannot certify safety against model misspecification.
8. **`REJECT-08` (Planner Authority Fallacy):** Optimization planners cannot possess autonomous execution authority without independent shielding and target-side revalidation.

### 16.3 Promoted Architecture: From Heuristic to Rigorous
```text
┌──────────────────────────────┬────────────────────────────────────────────────────────────────────────┐
│ Legacy Concept               │ Promoted Formal Mathematical Structure                                 │
├──────────────────────────────┼────────────────────────────────────────────────────────────────────────┤
│ Static Tri-Graph             │ Temporal Property Graph G_t + Causal SCM Mechanisms M_t                │
│ Blast Radius (Scalar)        │ Multi-Dimensional Impact Trajectory τ_A + Robust p-Box Envelopes       │
│ Graph Deletion BFS           │ Structural Causal Graph Surgery do(A) over Typed Edges                 │
│ Scalar Utility Score         │ 3-Gate Shielded Pipeline + Constrained LMORL Pareto Ranking            │
│ Graduated Containment Tiers  │ Policy-Bound Graduated Autonomy Matrix (A0–A5) with Leases Δt_lease     │
│ Confidence Threshold Gating  │ Robust Chance Constraints sup P(Unsafe) ≤ ε + Support Neff Low Gating  │
│ One-Shot Command Execution   │ Receding-Horizon MPC Loop with Runtime Shield & Target Revalidation    │
└──────────────────────────────┴────────────────────────────────────────────────────────────────────────┘
```

### 16.4 Implementation-Open Boundaries (Intentionally Unfrozen)
To prevent premature over-constraining of software engineering, the following implementation choices are intentionally left open for production benchmarking:
* Exact probabilistic model family (Dynamic Bayesian Network vs Continuous-Time BN vs Semi-Markov SCM).
* Concrete machine learning architectures used as transition accelerators (Monotone XGBoost vs GNN link estimators).
* Specific continuous optimization solver used for Pareto front extraction in Gate 3.
* Physical storage engine for temporal property graphs (e.g., Neo4j vs Memgraph vs custom in-memory cgroups graph).

### 16.5 Core Scientific & Engineering Contribution
Problem 4 establishes:
$$\boxed{\begin{aligned}
&\textbf{A dependency-aware, uncertainty-bounded, counterfactual containment evaluator with} \\
&\textbf{independent runtime safety shielding, self-healing leases, and non-compensatory autonomy gating.}
\end{aligned}}$$

It forms the mathematical bridge connecting untrusted evidentiary assessment (Problems 1–3) to verified, secure target actuation (Problems 7–9).

---

## 17. Master Invariant Registry Summary & Final Problem 4 Freeze

Problem 4 is finalized with:
* **96 Granular Invariants:**
  * Core Action Invariants (`INV-ACT-01` to `INV-ACT-18`) — [Section 14.1](#141-core-invariants-inv-act-01-to-inv-act-18)
  * Dynamic State Invariants (`P4-S01` to `P4-S10`) — [Section 14.2](#142-dynamic-state-invariants-p4-s01-to-p4-s10)
  * Propagation Invariants (`P4-P01` to `P4-P14`) — [Section 14.3](#143-propagation-invariants-p4-p01-to-p4-p14)
  * Multi-Path Aggregation Invariants (`P4-A01` to `P4-A14`) — [Section 14.4](#144-multi-path-aggregation-invariants-p4-a01-to-p4-a14)
  * Robust Uncertainty Invariants (`P4-U01` to `P4-U12`) — [Section 14.5](#145-robust-uncertainty-invariants-p4-u01-to-p4-u12)
  * Action Evaluation & Multi-Objective Invariants (`P4-E01` to `P4-E14`) — [Section 14.6](#146-action-evaluation--multi-objective-invariants-p4-e01-to-p4-e14)
  * Action Selection & Shielding Invariants (`P4-SL01` to `P4-SL14`) — [Section 14.7](#147-action-selection-autonomy--runtime-shielding-invariants-p4-sl01-to-p4-sl14)
* **23 Consolidated Master Invariants:** (`P4-01` to `P4-23`) — [Section 14.8](#148-the-23-consolidated-master-invariants-p4-01-to-p4-23)
* **Complete Data Contracts:** Validated schemas for `CounterfactualActionEvaluation` and `ConsequenceCertificate` — [Section 13](#13-target-output-contracts-data-schemas).
* **Exhaustive Reference Bibliography:** 35 academic and industrial citations spanning Causal AI, AIOps, SRE, Chaos Engineering, Safe RL, and Runtime Shielding — [Section 18](#18-core-research--industrial-reference-bibliography).

---

## 18. Core Research & Industrial Reference Bibliography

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
10. **Deretti Cyber Labs (IR 2.0 Reversibility Framework 2026):** Sense-Decide-Act-Learn calm-loop incident response with Reversibility Score gating ([Deretti Cyber Labs](https://www.deretticyberlabs.com/)).
11. **Five Eyes Alliance Guidance on Agentic AI (2026):** Prioritizing resilience, containment reversibility, and fail-safe autonomy limits over raw automation speed.
12. **NIST AI Risk Management Framework (AI RMF 1.0 & 2026 Agentic Initiative):** Post-deployment monitoring, governance-by-architecture, and human oversight boundaries ([NIST AI](https://www.nist.gov/itl/ai-risk-management-framework)).

### Academic Research Literature
13. **Pearl & Bareinboim (Causal AI Foundation):** Structural Causal Models, the do-calculus, and the Causal Hierarchy Theorem ([Causal AI R60](https://causalai.net/r60.pdf) / [R69](https://causalai.net/r69.pdf)).
14. **Mooij (UAI 2026):** Bipartite graphical causal models and interventions in equilibrium systems with feedback ([PMLR 2026](https://proceedings.mlr.press/v337/mooij26a.html)).
15. **Siracusa & Fisher (MIT CSAIL):** Dynamic Bayesian Networks for time-varying dependency representations ([MIT CSAIL](https://people.csail.mit.edu/fisher/publications/papers/siracusa09aistats.pdf)).
16. **Nodelman & Engelmann (Continuous-Time BNs):** Continuous-Time Bayesian Networks and Semi-Markov duration distributions ([arXiv:1301.0591](https://arxiv.org/abs/1301.0591) / [PMLR Engelmann](https://proceedings.mlr.press/v119/engelmann20a.html)).
17. **Groot (FSE/arXiv 2021):** Event-graph causal reasoning for datacenter outage diagnosis using metric and log events ([arXiv:2104.14856](https://arXiv.org/abs/2104.14856)).
18. **Adobe Research & Purdue University (NeurIPS 2022):** Active intervention-based localized causal discovery in microservice architectures.
19. **DiagFusion (arXiv 2023):** Multimodal dependency graph fusion (metrics, logs, traces, alerts) evaluated via GNNs ([arXiv:2308.12502](https://arxiv.org/abs/2308.12502)).
20. **CIRCA-SH (ScienceDirect 2026):** Closed-loop causal root cause analysis and self-healing recommendation in cloud native environments ([ScienceDirect](https://www.sciencedirect.com/science/article/pii/S1877050926012834)).
21. **Systematic Evaluation of Causal Microservice RCA (arXiv 2024):** Empirical benchmark of 9 discovery algorithms and 21 RCA methods across synthetic vs real setups ([arXiv:2408.13729](https://arxiv.org/abs/2408.13729)).
22. **Neural Granger Microservice RCA (AAAI 2024):** Directional temporal anomaly propagation modeling for microservice incident diagnosis ([AAAI](https://ojs.aaai.org/index.php/AAAI/article/view/27772)).
23. **Dynamic Fault Propagation via Petri Nets & DBNs (RESS 2026):** Reliability engineering models combining Petri Nets and embedded DBNs for cascading common-cause failures ([RESS 2026](https://doi.org/10.1016/j.ress.2026.112541)).
24. **Cascading Probabilistic Common-Cause Failures (QREI 2025):** Modeling domino failure propagation in interdependent infrastructure networks ([Wiley QREI](https://onlinelibrary.wiley.com/doi/full/10.1002/qre.3357)).
25. **Interdependent Cascading Failure Thresholds (Physica A 2025):** Proportion-based interdependent node failure dynamics ([Physica A](https://ideas.repec.org/a/eee/phsmap/v674y2025ics0378437125003644.html)).
26. **Spatiotemporal Causal-Cascade Modeling (RESS 2026):** Counterfactual analysis of cascading failures across interdependent physical networks ([RESS 2026](https://doi.org/10.1016/j.ress.2026.112508)).
27. **Imprecise Probabilities & Probability Boxes (RESS 2021):** Quantifying epistemic and aleatory uncertainty in engineering reliability ([ScienceDirect](https://www.sciencedirect.com/science/article/pii/S0167473021000187)).
28. **Distributionally Robust MDPs (Automatica 2024):** Wasserstein-based distributionally robust Markov Decision Processes under transition kernel ambiguity ([ScienceDirect](https://www.sciencedirect.com/science/article/abs/pii/S0005109824003194)).
29. **Risk-Sensitive MDPs & CVaR (Annals of OR 2024):** Tail-risk optimization and Conditional Value at Risk in stochastic control ([Springer](https://doi.org/10.1007/s00186-024-00857-0)).
30. **Safe Reinforcement Learning Survey (IJCAI 2024):** Separation of hard constraint satisfaction from reward optimization ([IJCAI](https://www.ijcai.org/proceedings/2024/913)).
31. **Lexicographic Multi-Objective Reinforcement Learning (LMORL 2025):** Regret bounds and prioritized hierarchical optimization in constrained decision-making ([PMLR 2025](https://proceedings.mlr.press/)).
32. **LPPG-RL: Lexicographically Projected Policy Gradient (AAAI 2025/2026):** Efficient sequential gradient projection for continuous multi-objective control ([AAAI](https://ojs.aaai.org/)).
33. **Runtime Safety Shielding for Reinforcement Learning (ACM/IEEE 2024–2026):** Decoupled symbolic shields, action modification, and formal safety guarantees in dynamic environments ([ACM Surveys](https://dl.acm.org/doi/10.1145/3715958)).
34. **Action-Projection Shielding in Industrial Control (Springer 2026):** Conservative projection of unsafe actions into verified control envelopes ([Springer](https://link.springer.com/article/10.1007/s40295-026-00631-w)).
35. **Receding-Horizon Safe Control (arXiv 2026):** Integrating MPC predictive horizons with runtime barrier certificates for safety-critical systems ([arXiv:2602.03968](https://arxiv.org/abs/2602.03968)).

---

## 13. Evolution Phase: P4.1 — Robust Multi-Path Consequence Propagation over Uncertain Dependency Graphs

### 13.1 The Paradigm Shift: Reachability Is Not Realized Impact

In the legacy architecture (ALG-07 / ALG-09), blast-radius estimation relied on a naive graph reachability heuristic:
$$\text{Contain Pod } B \quad\longrightarrow\quad \text{Delete Node } B \text{ from } G \quad\longrightarrow\quad \text{Run BFS } O(V + E) \quad\longrightarrow\quad \text{Blast Radius}$$

**That model is fundamentally rejected and superseded in P4.1.**  
With Problem 6 (State 8, `P6.8`) providing the **Action Uncertainty Set** $\Omega_t(A)$, Problem 4 no longer receives a static dependency graph. It receives a joint set of admissible states, models, and disturbances.

Furthermore, **graph reachability does not equal realized impact**:
$$\boxed{ \text{Reachability} \neq \text{Impact} \quad \text{and} \quad \text{Graph Adjacency} \neq \text{Counterfactual Causation} }$$

A dependency edge $X \to Y$ can represent radically different operational semantics:
*   $X \xrightarrow{\text{requires}} Y$: Total hard outage if $Y$ fails ($AND$ failure logic).
*   $X \xrightarrow{\text{optionally}} Y$: Minor telemetry or feature degradation; core transaction path survives.
*   $X \xrightarrow{\text{replicates}} Y$: Redundancy relationship; severing $X$ may actually shield $Y$ during active compromise.
*   $X \xrightarrow{\text{failover}} Y$: Automatic failover path; impact is zero unless $Y$ is also exhausted.

A simple structural BFS cannot distinguish between an immediate business outage and an optional cache miss (`P4.1-01`, `P4.1-02`).

---

### 13.2 Typed Dynamic Dependency System ($G_t$)

K-ARGUS formalizes dependencies as a **Typed Dynamic Dependency System**:

$$\boxed{ G_t = \langle V_t, \, E_t, \, \tau, \, \rho, \, \kappa \rangle }$$

Where every edge $e_{ij} \in E_t$ is a fully typed semantic tuple:
$$e_{ij} = \langle i, \, j, \, \text{Type}, \, \text{Direction}, \, \text{ValidityInterval}, \, \text{Capacity}, \, \text{Latency}, \, \text{FailureSemantics}, \, \text{RecoveryMode} \rangle$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              TYPED EDGE SEMANTIC CLASSES                               │
├─────────────────┬──────────────────────────────────────────────────────────────────────┤
│ Edge Class      │ Counterfactual Operational Meaning                                   │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 1. REQUIRES     │ Hard dependency: upstream failure induces downstream failure.        │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 2. OPTIONAL     │ Soft dependency: upstream failure degrades performance; SLO intact.  │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 3. REDUNDANT    │ Parallel active-active pool: failure absorbed by peer capacity.      │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 4. FAILOVER     │ Standby path: failure absorbed after failover latency window Δt_fail.│
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 5. CAPACITY     │ Proportional load: failure reduces throughput; queue overflow risk.  │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 6. DATA_FLOW    │ Unidirectional data stream: integrity risk propagates; uptime intact.│
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 7. CONTROL      │ Management-plane edge: affects reconfiguration, not runtime serving. │
└─────────────────┴──────────────────────────────────────────────────────────────────────┘
```

---

### 13.3 Node Aggregation Operators ($\phi_v$): Deterministic Logical Dependencies

To compute downstream state transitions without arbitrary scalar approximations, every node $v \in V_t$ executes a typed **Aggregation Operator** $\phi_v$:

$$x_v(t+1) = \phi_v\left( \left\{ T_e(x_u(t), e, A, \omega) \right\}_{e \in \text{In}(v)} \right)$$

Where $T_e$ is the edge transmission operator and $\phi_v$ implements explicit systems logic:

1.  **AND-Dependency (Hard Serial Chain):**
    $$x_v = \bigwedge_{u \in \text{Required}(v)} x_u \quad \Longrightarrow \quad \text{Failure}(v) = \bigvee_{u \in \text{Required}(v)} \text{Failure}(u)$$
2.  **OR-Dependency (Parallel Redundancy / Primary-Replica):**
    $$x_v = \bigvee_{u \in \text{Redundant}(v)} x_u \quad \Longrightarrow \quad \text{Failure}(v) = \bigwedge_{u \in \text{Redundant}(v)} \text{Failure}(u)$$
3.  **$k$-of-$n$ Dependency (Quorum / Service Pool):**
    $$x_v = \mathbf{1}\left[ \sum_{u \in \text{Pool}(v)} x_u \ge k \right]$$
4.  **Capacity-Throttled Dependency:** Downstream fails only if total active upstream capacity falls below current ingress rate $\lambda_v(t)$.

---

### 13.4 Common-Cause Failure Decomposition & Rejection of Universal Noisy-OR

#### 13.4.1 The Common-Cause Multiplier
If Service $A$ and Service $B$ both depend on a shared storage controller, power domain, or Kubernetes CNI plugin $C_{\text{shared}}$, assuming independence is disastrous:
$$P(\text{Fail}_A \land \text{Fail}_B) \;\gg\; P(\text{Fail}_A) \times P(\text{Fail}_B)$$

K-ARGUS explicitly decomposes component failures across latent **Common-Cause Factors**:
$$F_i = f_i(C_1, \, C_2, \, \dots, \, C_m, \, Z_i)$$
Where $C_k$ are shared infrastructure failure factors and $Z_i$ is independent component noise (`P4.1-04`, `P4.1-05`).

#### 13.4.2 Rejection of Universal Noisy-OR
Legacy Bayesian graph tools assume:
$$\text{Impact}(v) = 1 - \prod_{u \in \text{In}(v)} (1 - P_{uv})$$
**P4.1 strictly restricts Noisy-OR:** Noisy-OR mathematically assumes independent causal mechanisms. In cloud-native microservices with shared kernels, co-located cgroups, and shared network switches, Noisy-OR fails to capture $AND$-chains, $k$-of-$n$ quorums, or cascade amplifications (`P4.1-06`).

---

### 13.5 The Tripartite Stage Pipeline

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        THE TRIPARTITE CONSEQUENCE PIPELINE                             │
├────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                        │
│   STAGE R: REACHABILITY SCREENING                                                      │
│   ┌────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Computes Candidate Impact Set R_A = Slice(G_t, Target, H_A)                  │   │
│   │ • Identifies which entities could potentially be affected within horizon H_A.  │   │
│   └───────────────────────────────────────┬────────────────────────────────────────┘   │
│                                           │ Structural Subgraph Slice G_A              │
│                                           ▼                                            │
│   STAGE P: DYNAMIC PROPAGATION                                                         │
│   ┌────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Injects action intervention: X'_t0 = Effect(X_t0, A)                         │   │
│   │ • Simulates time-respecting propagation: X_{t+1} = Φ_G(X_t, A, ω)              │   │
│   │ • Evaluates typed node aggregation φ_v (AND, OR, k-of-n, Capacity).            │   │
│   └───────────────────────────────────────┬────────────────────────────────────────┘   │
│                                           │ State Trajectory X_{t:t+H_A}               │
│                                           ▼                                            │
│   STAGE C: CONSEQUENCE VECTOR & CERTIFICATION                                         │
│   ┌────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Computes typed multi-dimensional vector:                                     │   │
│   │   Y_A = ⟨Availability, Security, Latency, Integrity, RecoveryTime⟩             │   │
│   │ • Extracts robust bounds: R_A^+ = sup Y_A(ω), B_A^- = inf B_sec(ω)             │   │
│   │ • Mints tamper-evident Consequence Certificate (CC_A).                         │   │
│   └────────────────────────────────────────────────────────────────────────────────┘   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

$$\boxed{ \text{Reachability} \;\xrightarrow{\text{Slice}}\; \text{Propagation} \;\xrightarrow{\text{Simulate}}\; \text{Consequence} }$$

---

### 13.6 Minimal Cut Sets vs Naive Path Sums

When multiple paths exist between an intervention target $A$ and critical service $D$:
```
          ┌──► Service B ──┐
Target A ─┤                ├──► Critical Service D
          └──► Service C ──┘
```
Summing path impacts double-counts node $D$. K-ARGUS evaluates availability via **Minimal Cut Sets**:
$$\mathcal{C}_D = \{ C_1, \, C_2, \, \dots, \, C_m \}$$
Where each $C_k$ is a minimal set of component failures sufficient to disconnect $D$:
$$\text{Outage}(D) = \bigvee_{C_k \in \mathcal{C}_D} \left( \bigwedge_{u \in C_k} \text{Failure}(u) \right)$$
This prevents double-counting while preserving topological redundancy.

---

### 13.7 Dynamic Propagation and Feedback Loop Dynamics

When microservice dependency graphs contain cycles ($A \to B \to C \to A$, e.g., retry storms, circuit breakers, and load-shedding loops):
$$\boxed{ \text{Cycle} \;\neq\; \text{Graph Error} \quad \Longrightarrow \quad \text{Dynamic Propagation Semantics Required} }$$

K-ARGUS evaluates cyclic systems as dynamic receding-horizon state transitions:
$$X_{t+1} = F(X_t, \, A, \, W_t) \quad \text{for } t \in [t_0, \, t_0 + H_A]$$
Action evaluations must include the **Recovery Horizon** ($\Delta_{\text{recovery}}$): a 30-second cgroup freeze that triggers automated failover within 5 seconds has a drastically different consequence profile than permanent termination (`P4.1-09`, `P4.1-10`).

---

### 13.8 The Robust Consequence Propagation ($RCP$) Algorithm

```text
Algorithm: RCP (Robust Consequence Propagation)
Input: Dynamic Graph G_t, Action Uncertainty Set Ω_t(A), Candidate Action A, Horizon H_A
Output: Consequence Certificate CC_A

1. G_A ← ExtractSoundSubgraphSlice(G_t, Target(A), H_A)
2. PreservedUncertainty ← RetainSymbolicIntervals(Ω_t(A))
3. X_t0 ← ApplyActionEffect(G_A.state, Effect(A))
4. For each time step t ∈ [t0, t0 + H_A]:
     For each node v ∈ G_A:
       IncomingSignals ← { T_e(X_u(t), e, A, ω) | e = (u, v) ∈ In(v) }
       X_v(t+1) ← EvaluateAggregation(φ_v, IncomingSignals)
     If ConvergedOrTerminal(X_{t+1}): Break
5. Y_A(ω) ← IntegrateTrajectoryMetrics(X_{t0:t0+H_A})
6. R_A^+ ← SupOverScenarios(Y_A.unsafe_cost, Ω_t(A))
7. B_A^- ← InfOverScenarios(Y_A.security_benefit, Ω_t(A))
8. AssuranceClass ← DetermineAssuranceLevel(Exact, Symbolic, Scenario, Bounded)
9. Return ConsequenceCertificate CC_A = ⟨A, H_A, G_A, R_A^+, B_A^-, AssuranceClass, Coverage⟩
```

---

### 13.9 The Consequence Certificate ($CC_A$) Data Contract

Every simulation produces a typed, verifiable **Consequence Certificate**:

$$\boxed{ CC_A = \langle \text{Action}, \, H_A, \, G_A, \, \Omega_t(A), \, Y_A^-, \, Y_A^+, \, R_A^+, \, B_A^-, \, \text{Assurance}, \, \text{Coverage} \rangle }$$

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              CONSEQUENCE ASSURANCE LEVELS                              │
├─────────────────┬──────────────────────────────────────────────────────────────────────┤
│ Assurance Class │ Operational Semantics & Autonomy Gate Boundary                       │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 1. CERTIFIED    │ Hard constraints formally proven over all ω ∈ Ω_t(A). Eligible for   │
│                 │ autonomous execution (E1–E5).                                        │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 2. BOUNDED      │ Conservative symbolic bounds computed; provably safe under model.    │
│                 │ Eligible for medium-impact autonomous execution (E1–E3).             │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 3. EMPIRICAL    │ Scenario-sampled evaluation; statistical confidence only.            │
│                 │ Restricted to RECOMMENDATION / SOC operator confirmation.            │
├─────────────────┼──────────────────────────────────────────────────────────────────────┤
│ 4. INCOMPLETE   │ Unresolved topology gaps or missing common-cause variables remain.    │
│                 │ STRICTLY PROHIBITED FROM AUTONOMOUS CONTAINMENT (ESCALATE).          │
└─────────────────┴──────────────────────────────────────────────────────────────────────┘
```

---

### 13.10 P4.1 Formal Invariants (`P4.1-01` to `P4.1-16`)

*   **`P4.1-01` (Reachability Non-Equivalence to Impact):** Graph reachability only identifies candidate propagation regions; it must never be reported as realized blast radius.
*   **`P4.1-02` (Mandatory Dependency Typing):** Consequence propagation must respect typed edge semantics (Requires, Optional, Redundant, Failover, Capacity).
*   **`P4.1-03` (No Universal Aggregation Operator):** Node aggregation must distinguish between AND, OR, $k$-of-$n$, capacity throttling, and dynamic failovers.
*   **`P4.1-04` (Multiple Path Non-Independence):** Multiple paths in a dependency graph must preserve shared intermediate nodes and common-cause infrastructure.
*   **`P4.1-05` (Explicit Common-Cause Representation):** Shared failure mechanisms (shared host, CNI, storage plane) must be modeled as common latent factors, not independent probabilities.
*   **`P4.1-06` (No Universal Noisy-OR Assumption):** Noisy-OR aggregation may only be applied where causal mechanism independence is structurally verified.
*   **`P4.1-07` (Temporal Edge Validity):** Propagation can only traverse an edge while the current simulation timestamp falls within the edge's temporal validity interval $\tau_e$.
*   **`P4.1-08` (Action-Specific Transition Semantics):** Different containment actions (freeze, kill, rate-limit, Netlink isolate) must inject distinct state transition effects $Effect(A)$.
*   **`P4.1-09` (Dynamic Cyclic Evaluation):** Dependency cycles must be evaluated as dynamic state transitions over time, never discarded as structural graph errors.
*   **`P4.1-10` (Recovery Horizon Inclusion):** Consequence evaluation horizons must span the full containment and recovery duration $H_A = [t_0, t_0 + \Delta_A]$.
*   **`P4.1-11` (Preservation of $\Omega_t(A)$ Uncertainty):** Consequence propagation must evaluate across the Action Uncertainty Set $\Omega_t(A)$; collapsing to point estimates is prohibited.
*   **`P4.1-12` (Estimate Non-Equivalence to Certified Bound):** Empirical scenario samples or neural graph estimates must never masquerade as certified safety bounds.
*   **`P4.1-13` (Mandatory Assurance Declaration):** Every consequence evaluation must declare its explicit assurance class (Certified, Bounded, Empirical, Incomplete).
*   **`P4.1-14` (Fail-Closed Computational Bounds):** If propagation bound calculation exceeds CPU/memory budgets, the evaluation must output $\mathbf{UNKNOWN}$ or $\mathbf{ESCALATE}$.
*   **`P4.1-15` (Identical Counterfactual Baseline):** All candidate actions and the no-action baseline ($A_0$) must be evaluated across identical admissible scenarios.
*   **`P4.1-16` (Sound Subgraph Slicing):** Action subgraph extraction must prove that no potentially consequential dependency path is omitted ($\gamma(G_A) \supseteq G_t^{\text{consequential}}$).

---

---

## 14. Evolution Phase: P4.2 — Scalable Robust Propagation and Bound Computation

### 14.1 The Computational Dilemma: Combinatorial Explosion vs Real-Time Deadlines

With State 8 of Problem 6 (`P6.8`) formalizing the **Action Uncertainty Set** $\Omega_t(A)$, and Section 13 (`P4.1`) establishing typed dynamic consequence propagation over $G_t$, Problem 4 faces its core computational challenge:

$$\Omega_t(A) \subseteq \mathcal{S}_t^A \times \mathcal{M}_t^A \times \Theta_t^A \times \mathcal{P}_W \times \mathcal{W}_{\text{adv}}$$

In a distributed cloud-native mesh, a candidate containment action slice $G_A = \text{Slice}(G_t, \text{Target}(A), H_A)$ routinely contains 20–50 nodes with 10–25 uncertain relationship edges, uncalibrated latency parameters, stochastic disturbance bounds, and adversarial disturbance moves.
*   If $|\Omega_t(A)|$ is evaluated by naive brute-force combinatorial scenario enumeration, evaluating $2^{20} \approx 10^6$ scenarios takes minutes to hours.
*   However, autonomous cyber-containment (e.g., cgroup freeze, iptables socket quarantine) operates under a strict real-time deadline:
    $$\Delta t_{\text{decision}} \le 100\text{ to } 250\text{ ms}$$
*   Furthermore, K-ARGUS requires a **certified upper bound on risk** ($R_A^+ \le \epsilon$) and a **conservative lower bound on security benefit** ($B_A^- \ge B_{\text{min}}$). An empirical average or Monte Carlo estimate is fundamentally insufficient for safety-critical autonomous actuation (`P4.1-12`).

Therefore, P4.2 answers:  
**How can K-ARGUS compute conservative, certified propagation bounds on multi-path graphs with common-cause failures and feedback loops in polynomial time ($\le 100\text{ ms}$) without combinatorial explosion over $\Omega_t(A)$?**

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             THE TRACTABILITY / SOUNDNESS TENSION                                 │
├─────────────────────────┬───────────────────────────┬────────────────────────────────────────────┤
│ Strategy                │ Computational Complexity  │ Fatal Failure Mode in Safety Autonomy      │
├─────────────────────────┼───────────────────────────┼────────────────────────────────────────────┤
│ 1. Exhaustive Scenario  │ O(2^k · |V| · H_A)        │ Combinatorial explosion; timeouts;         │
│    Enumeration          │ Exponential in |Ω_t(A)|   │ misses 250ms cyber-containment deadline.   │
├─────────────────────────┼───────────────────────────┼────────────────────────────────────────────┤
│ 2. Unbounded Interval   │ O(|V_A| + |E_A|)          │ The "Wrapping Effect" (wrapping problem);  │
│    Abstract Interp.     │ Ultra-fast (linear)       │ dependency loss yields spurious ESCALATE.  │
├─────────────────────────┼───────────────────────────┼────────────────────────────────────────────┤
│ 3. Exact Minimal Cut    │ NP-hard (Provan & Ball)   │ Intractable network reliability polynomial;│
│    Enumeration          │ Combinatorial in paths    │ pushes P6 explosion directly into P4.      │
├─────────────────────────┼───────────────────────────┼────────────────────────────────────────────┤
│ 4. Uncalibrated ML      │ O(1) inference            │ Estimates are NOT bounds; optimistic errors│
│    Surrogate / GNN      │ Sub-millisecond           │ authorize catastrophic outages (P4.1-12).  │
├─────────────────────────┼───────────────────────────┼────────────────────────────────────────────┤
│ 5. K-ARGUS 4-Tier       │ O(|V_A| + |E_A|) best     │ Sound, certified, adaptive, and            │
│    Hybrid Architecture  │ O(B · (|V_A| + |E_A|)) worst│ fail-closed with bounded real-time timeout.│
└─────────────────────────┴───────────────────────────┴────────────────────────────────────────────┘
```

---

### 14.2 Method 1: Symbolic Abstract Interpretation on Typed Systems ($\mathcal{L}_{\text{box}}$)

To achieve guaranteed $O(|V_A| + |E_A|)$ propagation, K-ARGUS maps the dynamic dependency graph into an **Interval Box Abstract Domain** $\mathcal{L}_{\text{box}}$ grounded in formal abstract interpretation (Cousot & Cousot 1977).

#### 14.2.1 The Abstract State Domain
For each node $v \in V_A$, the concrete state vector $X_v(t) \in [0, 1]^d$ is abstracted into an interval box:
$$\hat{X}_v(t) = [\underline{x}_v(t), \, \overline{x}_v(t)] \subseteq [0, 1]^d$$
Where the $d$ dimensions correspond to the typed consequence vector:
$$\hat{X}_v = \langle [\underline{\text{Avail}}, \overline{\text{Avail}}], \, [\underline{\text{Sec}}, \overline{\text{Sec}}], \, [\underline{\text{Lat}}, \overline{\text{Lat}}], \, [\underline{\text{Integ}}, \overline{\text{Integ}}], \, [\underline{\text{Cap}}, \overline{\text{Cap}}] \rangle$$

#### 14.2.2 Abstract Edge Transmission Operator ($\hat{T}_e$)
For an edge $e = (u, v)$ with uncertain propagation probability or transmission condition:
$$\hat{T}_e([\underline{x}_u, \overline{x}_u], e, A) = [\underline{T}_e(\underline{x}_u), \, \overline{T}_e(\overline{x}_u)]$$
By monotonicity of the underlying physical transmission functions ($x_1 \le x_2 \implies T_e(x_1) \le T_e(x_2)$), interval bounds propagate soundly.

#### 14.2.3 Abstract Node Aggregators ($\hat{\phi}_v$)
The typed node aggregators from P4.1 are lifted to operate over intervals:
1.  **AND-Aggregator (Hard Serial Dependency):**
    $$\underline{x}_v = \min_{u \in \text{Req}(v)} \underline{x}_u, \quad \overline{x}_v = \min_{u \in \text{Req}(v)} \overline{x}_u$$
2.  **OR-Aggregator (Parallel Redundancy / Active-Replica):**
    $$\underline{x}_v = \max_{u \in \text{Red}(v)} \underline{x}_u, \quad \overline{x}_v = \max_{u \in \text{Red}(v)} \overline{x}_u$$
3.  **$k$-of-$n$ Quorum Aggregator:**
    Let $\underline{x}_{(1)} \le \underline{x}_{(2)} \le \dots \le \underline{x}_{(n)}$ be the sorted lower bounds of input signals, and $\overline{x}_{(1)} \le \dots \le \overline{x}_{(n)}$ be the sorted upper bounds.
    $$\underline{x}_v = \underline{x}_{(n - k + 1)}, \quad \overline{x}_v = \overline{x}_{(n - k + 1)}$$
4.  **Capacity Aggregator:**
    $$\hat{C}_{\text{avail}}(v) = \left[ \max\left(0, \, \sum_{u} \underline{C}_u - \overline{\lambda}_v\right), \, \max\left(0, \, \sum_{u} \overline{C}_u - \underline{\lambda}_v\right) \right]$$

#### 14.2.4 Soundness Guarantee & The Wrapping Problem
*   **Soundness Theorem:**  
    $$\forall \omega \in \Omega_t(A), \; \forall t \in [t_0, t_0 + H_A]: \quad X_v^\omega(t) \in \hat{X}_v(t)$$
    *Proof:* By induction on topological step $t$ and monotonicity of $\hat{\phi}_v$ and $\hat{T}_e$ across the complete lattice $\mathcal{L}_{\text{box}}$. $\blacksquare$
*   **The Wrapping Problem / Over-Approximation Trap:**  
    Suppose a single target $A$ feeds both $B$ and $C$, which subsequently recombine at $D$ ($A \to B \to D$ and $A \to C \to D$). In pure interval abstract interpretation, inputs $B$ and $C$ at node $D$ are treated as algebraically independent intervals, ignoring their shared derivation from $A$.  
    This correlation loss widens $[\underline{x}_D, \overline{x}_D]$ excessively, falsely reporting catastrophic risk ($R_A^+ > \epsilon$) and triggering unnecessary human escalation (`ESCALATE`).

---

### 14.3 Method 2: Dominant Minimal Cut Sets & Factor Graph Approximations

To resolve the wrapping problem on reconvergent topologies without paying exponential costs, K-ARGUS integrates **Dominant Minimal Cut Sets** and **Factor Graph Bounding**.

```
                       RECONVERGENT TOPOLOGY RESOLUTION
                                     Target A
                                     │      │
                           ┌─────────┘      └─────────┐
                           ▼                          ▼
                       Service B                  Service C
                           │                          │
                           └─────────┐      ┌─────────┘
                                     ▼      ▼
                                 Service D (AND)
```

#### 14.3.1 Dominant Minimal Cut Extraction via Max-Flow
Exact minimal cut set enumeration is NP-hard (Provan & Ball 1983). However, availability catastrophic failures are dominated by the smallest and most probable cuts:
1.  **Cut Extraction:** Using Edmonds-Karp / Dinic's Max-Flow algorithm ($O(|V_A| \cdot |E_A|^2)$), K-ARGUS identifies the $K_{\text{cut}}$ smallest-capacity cut sets $\mathcal{C}_{\text{dom}}(D) = \{ C_1, C_2, \dots, C_K \}$ separating target $A$ from critical business sink $D$.
2.  **Esary-Proschan Upper Bound (1963):** For coherent binary-state reliability systems, the unreliability across dominant cut sets is bounded:
    $$\text{Pr}(\text{Disconnect}(D)) \le 1 - \prod_{k=1}^K \left( 1 - \text{Pr}\left( \bigwedge_{u \in C_k} \text{Fail}(u) \right) \right) + \text{RemainderBound}(\mathcal{C} \setminus \mathcal{C}_{\text{dom}})$$
3.  **Conservative Remainder Bounding:** The unexamined cut residual $\mathcal{C} \setminus \mathcal{C}_{\text{dom}}$ is upper-bounded using the minimum cut capacity $c_{\text{min}}$ of remaining paths:
    $$\text{RemainderBound} \le \min\left(1.0, \, \frac{\sum_{e \notin \mathcal{C}_{\text{dom}}} \text{Cap}(e)}{c_{\text{min}}}\right)$$

#### 14.3.2 Factor Graphs for Latent Common Causes
When components $B$ and $C$ share a latent common cause $C_{\text{shared}}$ (e.g., co-located on the same physical host or sharing a storage controller):
*   $C_{\text{shared}}$ is modeled explicitly as a bipartite factor node in a factor graph $\mathcal{G}_{\text{factor}}$.
*   Conditioned on $C_{\text{shared}} = 0$ (normal) vs $C_{\text{shared}} = 1$ (faulted), the downstream paths become conditionally independent.
*   Total failure probability is bounded via total probability over the latent factor's certified interval bound:
    $$\text{Pr}(\text{Fail}_D) \le \text{Pr}(C_{\text{shared}} = 1) \cdot 1.0 + \text{Pr}(C_{\text{shared}} = 0) \cdot \text{Pr}(\text{Fail}_D \mid C_{\text{shared}} = 0)$$
This eliminates arbitrary correlation multipliers while preserving rigorous upper bounds (`P4.1-05`, `P4.2-05`).

---

### 14.4 Method 3: Adaptive Scenario Branch-and-Bound ($\text{ABB}$)

When interval abstract interpretation and dominant cut sets leave the decision ambiguous ($\underline{R}_A \le \epsilon < \overline{R}_A$), K-ARGUS deploys **Adaptive Scenario Branch-and-Bound** ($\text{ABB}$).

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                   ADAPTIVE BRANCH-AND-BOUND OVER ACTION UNCERTAINTY SET Ω_t(A)                   │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│                                    Root Box Ω_t(A)                                               │
│                                  [R_lower, R_upper]                                              │
│                                           │                                                      │
│                                           ▼ Split along max-sensitivity dimension j*             │
│                     ┌─────────────────────┴─────────────────────┐                                │
│                     ▼                                           ▼                                │
│               Sub-Box Ω^(1)                               Sub-Box Ω^(2)                          │
│             [R_lower^(1), R_upper^(1)]                  [R_lower^(2), R_upper^(2)]               │
│                     │                                           │                                │
│           ┌─────────┴─────────┐                       ┌─────────┴─────────┐                      │
│           ▼                   ▼                       ▼                   ▼                      │
│     R_upper^(1) ≤ ε     R_lower^(1) > ε         R_upper^(2) ≤ ε     R_lower ≤ ε < R_upper        │
│    ┌───────────────┐   ┌───────────────┐       ┌───────────────┐   ┌─────────────────────┐       │
│    │ PRUNE: SAFE   │   │ PRUNE: UNSAFE │       │ PRUNE: SAFE   │   │ REFINE / QUEUE      │       │
│    │ Leaf Certified│   │ ABORT ACTION! │       │ Leaf Certified│   │ Split next variable │       │
│    └───────────────┘   └───────────────┘       └───────────────┘   └─────────────────────┘       │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

#### 14.4.1 Sensitivity-Guided Branching
Rather than splitting uncertain variables uniformly, $\text{ABB}$ calculates the first-order sensitivity of the consequence bound with respect to each uncertain parameter $\omega_j \in \Omega_t(A)$:
$$j^\star = \arg\max_{j} \left( \left| \frac{\partial \overline{R}_A}{\partial \omega_j} \right| \cdot \text{width}(\Omega_j) \right)$$
The sub-box is bisected along dimension $j^\star$, yielding two tighter sub-domains $\Omega^{(1)}$ and $\Omega^{(2)}$.

#### 14.4.2 Pruning Rules & Early Abort
For each sub-box $\Omega^{(k)}$, fast Interval Abstract Interpretation calculates $[\underline{R}^{(k)}, \overline{R}^{(k)}]$:
1.  **Safety Pruning (Certified Safe Leaf):**
    $$\overline{R}^{(k)} \le \epsilon \;\Longrightarrow\; \text{Leaf } \Omega^{(k)} \text{ is Guaranteed Safe; Prune from Search}$$
    No further bisection is required for this entire volume of the uncertainty set.
2.  **Violation Pruning (Certified Unsafe Subtree - Immediate Abort):**
    $$\underline{R}^{(k)} > \epsilon \;\Longrightarrow\; \exists \omega \in \Omega^{(k)}: R_A(\omega) > \epsilon \;\Longrightarrow\; \boxed{\mathbf{ACTION\_REJECTED}}$$
    If even the lower bound of a sub-box violates the safety threshold, the candidate action $A$ is provably unsafe in at least one admissible scenario. The entire $\text{ABB}$ search terminates immediately, rejecting $A$ ($A \notin \mathcal{F}_t$) without exploring the remainder of the tree.
3.  **Active Queue (Refinement):**
    If $\underline{R}^{(k)} \le \epsilon < \overline{R}^{(k)}$, the sub-box is placed in a max-priority queue sorted by $\overline{R}^{(k)}$ descending.

#### 14.4.3 Termination Guarantees
$\text{ABB}$ operates under strict execution guards:
*   $\text{MaxBranches} = 64$
*   $\text{TimeoutBudget} = 50\text{ ms}$

If all active leaves are pruned safe within budget, the action is certified:
$$\boxed{ R_A^+ = \max_{k \in \text{Leaves}} \overline{R}^{(k)} \le \epsilon \;\implies\; \mathbf{CERTIFIED\_SAFE} }$$
If budget expires with ambiguous leaves remaining, the engine terminates fail-closed with $\mathbf{COMPUTE\_TIMEOUT} \to \mathbf{ESCALATE}$.

---

### 14.5 The 4-Tier Hybrid Architecture ($\mathcal{H}_{\text{bound}}$)

K-ARGUS integrates Methods 1 through 3 into a cohesive, sequential computational hierarchy:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                         THE 4-TIER HYBRID BOUND COMPUTATION PIPELINE                             │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   TIER 0: FAST INTERVAL SCREENING (Abstract Interpretation in L_box)                             │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Runtime: ≤ 2 ms | Complexity: O(|V_A| + |E_A|)                                         │   │
│   │ • Computes global conservative interval: [R_lower, R_upper].                             │   │
│   │ • If R_upper ≤ ε ∧ B_lower ≥ B_min:                                                      │   │
│   │   → EMIT CERTIFIED_SAFE immediately! (Bypasses expensive cuts & branching).              │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Ambiguous: R_lower ≤ ε < R_upper               │
│                                                 ▼                                                │
│   TIER 1: DOMINANT CUT SET & FACTOR GRAPH BOUNDING                                               │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Runtime: ≤ 15 ms | Complexity: O(|V_A| · |E_A|^2)                                      │   │
│   │ • Solves Max-Flow min-cuts for reconvergent paths; conditions on common-cause factors.   │   │
│   │ • Contracts interval width via Esary-Proschan reliability bounds.                         │   │
│   │ • If tightened R_upper ≤ ε: EMIT BOUNDED_SAFE.                                           │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Still Ambiguous: R_upper > ε                   │
│                                                 ▼                                                │
│   TIER 2: ADAPTIVE BRANCH-AND-BOUND (ABB over Ω_t(A))                                            │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Runtime: ≤ 50 ms | Budget: Max 64 branches | Priority queue on sensitivity j*          │   │
│   │ • Early violation abort: if any sub-box R_lower > ε → REJECT ACTION immediately.         │   │
│   │ • If all leaves prune safe: EMIT CERTIFIED_SAFE.                                         │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Budget / Timeout (50 ms) Expired               │
│                                                 ▼                                                │
│   TIER 3: FAIL-CLOSED ESCALATION & VOLATILITY FALLBACK                                           │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Emit Consequence Certificate CC_A with status COMPUTE_UNKNOWN.                         │   │
│   │ • Autonomous Execution Gate BLOCKED (E4/E5 blocked).                                     │   │
│   │ • Generate SOC Operator Recommendation (ESCALATE) with certified ambiguity breakdown.    │   │
│   └──────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 14.6 Incremental Recomputation & Projection Caching

To guarantee sub-10ms response times during ongoing cluster operations, K-ARGUS avoids recomputing consequence bounds from scratch on every telemetry packet.

#### 14.6.1 Subgraph Dirty-Marking
When a telemetry update modifies edge $e = (u, v)$ or node $u$:
1.  **Dirty Set Extraction:** The downstream cone $\text{Cone}_{\text{down}}(u) = \{ w \in V_t \mid u \rightsquigarrow w \}$ is marked dirty.
2.  **Localized Interval Re-Propagation:** Only nodes in $\text{Cone}_{\text{down}}(u) \cap V_A$ have their interval boxes $\hat{X}_w$ re-evaluated. Unaffected subgraphs retain their cached interval representations.

#### 14.6.2 Consequence Certificate Caching ($CC_A$)
A computed Consequence Certificate $CC_A$ is valid and cached for interval $V_A$:
$$\text{CacheValid}(CC_A) \iff (t_{\text{current}} - t_{\text{eval}} \le V_A) \land (\text{Digest}(G_A) = \text{Digest}_{\text{cached}}) \land (\text{TargetUID} = \text{TargetUID}_{\text{cached}})$$

#### 14.6.3 Invalidation Barriers
Cached consequence bounds are instantly evicted upon:
1.  Target workload restart or reincarnation ($IID_{\text{current}} \neq IID_{\text{cached}}$).
2.  Plane 3 linearizable revocation affecting any sensor or edge in $G_A$.
3.  Expiration of the Action Validity Horizon $V_A$.

---

### 14.7 Rigorous Evaluation of Scientific Novelty vs Composition

In alignment with the K-ARGUS scientific charter, P4.2 explicitly defines what is novel and what is established literature:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            SCIENTIFIC CITATION & NOVELTY DELINEATION                             │
├─────────────────────────┬────────────────────────────┬───────────────────────────────────────────┤
│ Architectural Element   │ Established Research Base  │ Novelty Claim Status                      │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────────┤
│ Abstract Interpretation │ Cousot & Cousot (1977);    │ NO NOVELTY CLAIM: Standard formal methods│
│ Interval Lattices       │ Miné (2006); Blanchet      │ applied to typed microservice DAGs.       │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────────┤
│ Minimal Cut Sets &      │ Esary & Proschan (1963);   │ NO NOVELTY CLAIM: Standard network        │
│ Reliability Bounds      │ Provan & Ball (1983)       │ reliability engineering mathematics.      │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────────┤
│ Branch-and-Bound over   │ Land & Doig (1960);        │ NO NOVELTY CLAIM: Classical global        │
│ Uncertainty Sets        │ Floudas (2000); Bemporad   │ optimization with sensitivity bisection.  │
├─────────────────────────┼────────────────────────────┼───────────────────────────────────────────┤
│ Four-Tier Bound         │ Unique K-ARGUS Systems     │ GENUINE ARCHITECTURAL CONTRIBUTION:       │
│ Composition & Shielding │ Architecture Synthesis     │ Sound composition bridging Byzantine      │
│                         │                            │ distributed state (P6), action ambiguity  │
│                         │                            │ sets Ω_t(A), and target PEP admission (P5)│
└─────────────────────────┴────────────────────────────┴───────────────────────────────────────────┘
```

The genuine contribution of K-ARGUS is not the invention of a new NP-hard graph algorithm; it is the **principled composition** that guarantees:
$$\boxed{ \text{Sound Over-Approximation} + \text{Polynomial Real-Time Bounds} + \text{Fail-Closed Safety Autonomy} }$$

---

### 14.8 P4.2 Formal Invariants (`P4.2-01` to `P4.2-16`)

*   **`P4.2-01` (Interval Soundness Invariant):** The interval box abstract domain $\mathcal{L}_{\text{box}}$ must contain every admissible concrete consequence trajectory: $\forall \omega \in \Omega_t(A), X_v^\omega(t) \in \hat{X}_v(t)$.
*   **`P4.2-02` (Monotonic Lattice Aggregation):** Abstract aggregators $\hat{\phi}_v$ must be monotonic with respect to interval inclusion: $\hat{X}_1 \sqsubseteq \hat{X}_2 \implies \hat{\phi}_v(\hat{X}_1) \sqsubseteq \hat{\phi}_v(\hat{X}_2)$.
*   **`P4.2-03` (Polynomial Linear Complexity of Tier 0):** Tier 0 interval screening must execute in $O(|V_A| + |E_A|)$ time and complete within $\le 5\text{ ms}$.
*   **`P4.2-04` (Dominant Cut Upper Bounding):** Unexamined minimal cuts in Tier 1 must be bounded by a conservative upper residual bound; cuts must never be ignored.
*   **`P4.2-05` (Factor Graph Common-Cause Conditioning):** Shared failure mechanisms must be modeled as factor conditioning variables, never multiplied as independent probabilities.
*   **`P4.2-06` (Immediate Violation Abort):** In Adaptive Branch-and-Bound, if any sub-box evaluates to $\underline{R}^{(k)} > \epsilon$, the action must be rejected immediately without completing the tree.
*   **`P4.2-07` (Safety Pruning Soundness):** A sub-box $\Omega^{(k)}$ may only be pruned as safe if its upper bound strictly satisfies $\overline{R}^{(k)} \le \epsilon$.
*   **`P4.2-08` (Strict Real-Time Deadline Guard):** The total computation across Tiers 0, 1, and 2 must not exceed the hard real-time budget $\Delta t_{\text{budget}} = 100\text{ ms}$.
*   **`P4.2-09` (Fail-Closed Timeout Escalation):** If $\Delta t_{\text{budget}}$ expires with unresolved ambiguous leaves, the engine must return $\mathbf{COMPUTE\_TIMEOUT} \to \mathbf{ESCALATE}$; assuming safety is prohibited.
*   **`P4.2-10` (Max Branch Limit Enforcement):** The branch-and-bound queue is capped at $N_{\text{max\_branches}} = 64$; exceeding the cap triggers fail-closed termination.
*   **`P4.2-11` (Sensitivity-Guided Bisection):** Branching dimensions in Tier 2 must be chosen via first-order sensitivity bisection, not arbitrary or random selection.
*   **`P4.2-12` (Incremental Slice Integrity):** Subgraph dirty-marking must invalidate the complete downstream dependency cone of any modified node or edge.
*   **`P4.2-13` (Incarnation Invalidation of Cache):** Any restart or reincarnation of a target entity instantly purges cached Consequence Certificates for that target.
*   **`P4.2-14` (No Uncalibrated Surrogate Authority):** Machine-learned graph neural networks or heuristic approximations must never directly authorize autonomous containment.
*   **`P4.2-15` (Deterministic Explainability Receipt):** Every Consequence Certificate must record the highest tier executed, leaf count, active bounds, and bounding assumptions.
*   **`P4.2-16` (Master Spec Evolution Freeze):** Changes to the 4-tier bounding pipeline or abstract lattice operators require a formal specification bump and mathematical proof.

---

---

## 15. Evolution Phase: P4.3 — Robust Multi-Objective Action Selection Under Safety Constraints

### 15.1 Retiring the Linear Utility Score

In legacy containment systems (ALG-07, ALG-09), action selection collapsed competing objectives into an ad-hoc weighted scalar score:
$$\text{Score}(A) = \alpha \cdot \Delta \text{Security} - \beta \cdot \text{Cost}_{\text{avail}} - \gamma \cdot \text{Irreversibility}$$

**P4.3 formally and permanently retires this formulation.**  
A weighted linear sum suffers from the fatal defect of **compensatory failure**: if an action offers an exceptionally high security benefit ($\alpha \Delta \text{Security} \gg 0$), the linear sum allows it to override a catastrophic availability failure ($\beta \text{Cost}_{\text{avail}}$) that violates core business Service Level Objectives (SLOs). In mission-critical cloud infrastructure, **catastrophic availability violations cannot be compensated by surplus security**.

Literature in constrained multi-objective control and runtime assurance (ScienceDirect 2020; arXiv:2110.03506) confirms that when objectives have strict semantic priorities, **lexicographic constrained optimization** is the only mathematically defensible paradigm.

---

### 15.2 The Four-Phase Decision Pipeline

Action selection is strictly decomposed into four sequential, decoupled filtration operations:

$$\boxed{ \text{Feasibility Filter} \;\longrightarrow\; \text{Assurance Filter} \;\longrightarrow\; \text{Robust Pareto Filter} \;\longrightarrow\; \text{Minimal Sufficient Containment} }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                         P4.3 FOUR-PHASE ACTION SELECTION PIPELINE                                │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   INPUT: Admissible Candidate Action Set 𝒜_t = {A_0 (No-Action), A_1, A_2, ..., A_n}            │
│   Each action accompanied by Consequence Certificate CC_A = ⟨R_A^+, B_A^-, H_A^+, I_A, Q_A⟩      │
│                                           │                                                      │
│                                           ▼                                                      │
│   PHASE 1: HARD SAFETY FEASIBILITY FILTER                                                        │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Evaluate hard safety constraints across ALL ω ∈ Ω_t(A):                                │   │
│   │   R_security^+(A) ≤ ε_sec  ∧  H_avail^+(A) ≤ ε_avail  ∧  R_cascade^+(A) ≤ ε_casc         │   │
│   │ • Verify target validity: TargetValid ∧ Fresh(A) ∧ Preconditions(A).                     │   │
│   │ • Yields Feasible Action Set: ℱ_t = {A ∈ 𝒜_t | ∀k: g_k(A) ≤ 0}.                         │   │
│   └───────────────────────────────────────┬──────────────────────────────────────────────────┘   │
│                                           │ If ℱ_t = ∅ → Emit SAFE_HOLD / ESCALATE               │
│                                           ▼                                                      │
│   PHASE 2: ASSURANCE & VOLATILITY GATING                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Enforce action-class assurance floor: Q_A ⪰ Q_min(Tier(A)).                            │   │
│   │ • Destructive actions (E4/E5) require CERTIFIED; E1/E2 accept BOUNDED.                   │   │
│   │ • Filter out under-certified proposals: ℱ_t^Q = {A ∈ ℱ_t | Q_A ⪰ Q_min(A)}.              │   │
│   └───────────────────────────────────────┬──────────────────────────────────────────────────┘   │
│                                           │                                                      │
│                                           ▼                                                      │
│   PHASE 3: SECURITY SUFFICIENCY & ROBUST PARETO FILTER                                           │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Enforce minimum incident security threshold: B_A^- ≥ β_req.                            │   │
│   │ • Filter dominated candidates: A ≻_R B iff A is no worse in all secondary dimensions     │   │
│   │   and strictly superior in at least one.                                                 │   │
│   │ • Yields Non-Dominated Robust Pareto Set: 𝒫_t = Pareto(ℱ_t^sec).                         │   │
│   └───────────────────────────────────────┬──────────────────────────────────────────────────┘   │
│                                           │                                                      │
│                                           ▼                                                      │
│   PHASE 4: MINIMAL SUFFICIENT CONTAINMENT (LEXICOGRAPHIC PREFERENCE)                             │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ • Prevent overreaction: once security sufficiency β_req is satisfied, surplus           │   │
│   │   containment carries ZERO marginal value.                                               │   │
│   │ • Lexicographic minimization of operational disruption:                                 │   │
│   │   A* = argmin_{A ∈ 𝒫_t} ⟨H_avail^+(A), I_A (Irreversibility), C_A (Cost), O_A (ObsLoss)⟩  │   │
│   │ • Apply Action Hysteresis against active action A_{t-1}.                                 │   │
│   └───────────────────────────────────────┬──────────────────────────────────────────────────┘   │
│                                           │                                                      │
│                                           ▼                                                      │
│   OUTPUT: Certified Action Proposal (O_4) + ActionSelectionCertificate (ASC_A)                  │
│           Verdict ∈ { EXECUTE, RECOMMEND, ESCALATE, REJECT, SAFE_HOLD }                          │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 15.3 Candidate Action Space ($\mathcal{A}_t$) & Baseline Inaction ($A_0$)

The candidate set $\mathcal{A}_t$ is never restricted to containment actions; it explicitly includes:
$$A_0 = \mathbf{No\_Action}$$
Inaction $A_0$ is evaluated across the **identical Action Uncertainty Set** $\Omega_t$:
$$\Delta B_A^- = \inf_{\omega \in \Omega_t} \left[ R_{\text{sec}}(A_0, \omega) - R_{\text{sec}}(A, \omega) \right]$$
$$\Delta H_A^+ = \sup_{\omega \in \Omega_t} \left[ H_{\text{avail}}(A, \omega) - H_{\text{avail}}(A_0, \omega) \right]$$

This same-baseline requirement (`P4.3-03`) prevents the optimizer from evaluating containment under pessimistic assumptions while evaluating inaction under optimistic assumptions.

---

### 15.4 Defeating the Dependency-Induction Attack

A critical vulnerability in automated containment is the **Dependency-Induction Attack**:  
*An attacker intentionally establishes artificial network connections between a compromised pod and high-criticality services (e.g., Billing Database), forcing the counterfactual engine to calculate an astronomical availability cost ($H_A^+ \to \infty$) and paralyzing containment.*

K-ARGUS neutralizes this attack via two structural defenses:
1.  **Security Sufficiency Precedence:** Availability harm can make an action infeasible if a hard SLO is breached, but it **cannot override hard security requirements** (`P4.3-09`). If all containment actions breach availability constraints, the system enters `SAFE_HOLD` or `ESCALATE`—it never concludes that the attacker is benign.
2.  **Provenance-Gated Dependency Assurance:** Every dependency edge carries provenance from Problems 2 and 3. An edge reported only by the target pod carries zero independent support ($N_{\text{eff}} \approx 0$). The counterfactual engine treats it as uncertain:
    $$\text{Dependency} \in \{ \mathbf{PRESENT}, \mathbf{ABSENT} \}$$
    Both scenarios are evaluated in $\Omega_t(A)$, preventing attacker-fabricated edges from unilaterally dictating availability bounds.

---

### 15.5 Minimal Sufficient Containment Principle

In cybersecurity incident response, an action that terminates an entire namespace achieves high security, but inflicts unacceptable self-inflicted damage.

K-ARGUS establishes the **Minimal Sufficient Containment Principle**:
$$\boxed{ \text{Achieve required security containment } (\beta_{\text{req}}) \text{ with the minimum justified operational disruption} }$$

Once an action satisfies $B_A^- \ge \beta_{\text{req}}$, further security gains are demoted. Selection minimizes operational impact across an explicit lexicographic priority order:
$$A^\star = \text{LexMin}_{\pi} \left( H_{\text{avail}}^+(A), \, I_A, \, C_A, \, O_A^+ \right) \quad \text{for } A \in \mathcal{P}_t$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            LEXICOGRAPHIC PRIORITY DIMENSIONS (π)                                 │
├───────┬────────────────────────────┬─────────────────────────────────────────────────────────────┤
│ Priority│ Dimension                  │ Operational Rationale                                       │
├───────┼────────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 1     │ H_avail^+ (Availability)   │ Protect core business uptime and SLO transaction paths.     │
├───────┼────────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 2     │ I_A (Irreversibility)      │ Prefer reversible controls (cgroup freeze E2) over          │
│       │                            │ permanent destruction (SIGKILL E4).                         │
├───────┼────────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 3     │ O_A^+ (Observability Loss) │ Avoid blinding security sensors; preserve forensic taps.    │
├───────┼────────────────────────────┼─────────────────────────────────────────────────────────────┤
│ 4     │ C_A (Execution Overhead)   │ Minimize cluster CPU, network churn, and restart latency.   │
└───────┴────────────────────────────┴─────────────────────────────────────────────────────────────┘
```

---

### 15.6 The Action Selection Certificate ($ASC_A$) Contract

Every decision produces an auditable, machine-readable **Action Selection Certificate**:

$$\boxed{ ASC_A = \langle \mathcal{A}_t, \, \mathcal{F}_t, \, \text{RejectedReasons}, \, \mathcal{P}_t, \, A^\star, \, \text{Verdict}, \, \text{HysteresisMargin}, \, \text{PolicyVersion} \rangle }$$

```json
{
  "certificate_id": "asc-9481a-20261008-0012",
  "target": { "lid": "spiffe://prod/payment", "iid": "pod-uid-4a8f", "generation": 14 },
  "candidate_count": 5,
  "rejections": [
    { "action": "SIGKILL_POD", "reason": "HARD_CONSTRAINT_VIOLATION", "detail": "H_avail^+ (0.42) > epsilon_avail (0.10)" },
    { "action": "NETLINK_ISOLATE", "reason": "INSUFFICIENT_ASSURANCE", "detail": "Q_A (BOUNDED) < Q_min (CERTIFIED)" }
  ],
  "feasible_set": ["NO_ACTION", "CGROUP_FREEZE_30S", "DYNAMIC_RATE_LIMIT"],
  "security_requirement_beta": 0.50,
  "pareto_optimal_set": ["CGROUP_FREEZE_30S"],
  "selected_action": "CGROUP_FREEZE_30S",
  "verdict": "EXECUTE",
  "rationale": "MINIMAL_SUFFICIENT_CONTAINMENT",
  "metrics": {
    "security_benefit_bound": [0.58, 0.85],
    "availability_harm_bound": [0.01, 0.04],
    "irreversibility_score": 0.15,
    "assurance_class": "CERTIFIED"
  }
}
```

---

### 15.7 Handling the Empty Feasible Set: Safe-Hold Semantics

When $\mathcal{F}_t = \emptyset$ (no action satisfies all hard constraints):
$$\boxed{ \mathcal{F}_t = \emptyset \;\not\Longrightarrow\; \text{Execute Unsafe Action} }$$

The engine emits one of three formal fallback states:
1.  **`ESCALATE`:** Human SOC operator intervention required immediately.
2.  **`RECOMMEND(A_obs)`:** Issue an active observation probe ($A_{\text{obs}}$) to reduce epistemic uncertainty.
3.  **`SAFE_HOLD`:** Freeze current escalation; maintain existing bounded controls; deny new high-privilege credentials; await policy resolution.

---

### 15.8 P4.3 Formal Invariants (`P4.3-01` to `P4.3-16`)

*   **`P4.3-01` (Safety Before Preference):** Hard safety constraints are non-negotiable; no secondary utility score can override a violated safety constraint ($g_k(A) > 0 \implies A \notin \mathcal{F}_t$).
*   **`P4.3-02` (Zero Utility Compensation):** Catastrophic availability or cascade harm cannot be compensated by surplus security benefit.
*   **`P4.3-03` (Identical Baseline Universe):** All candidate actions and $A_0$ must be evaluated over the identical Action Uncertainty Set $\Omega_t$.
*   **`P4.3-04` (Feasibility Distinct from Preference):** Being feasible ($A \in \mathcal{F}_t$) does not imply being preferred ($A \in \mathcal{P}_t$).
*   **`P4.3-05` (Robust Pareto Pruning):** An action strictly dominated across secondary objectives must be pruned from final selection.
*   **`P4.3-06` (Minimal Sufficient Containment):** Surplus security above $\beta_{\text{req}}$ carries zero preference weight over operational harm.
*   **`P4.3-07` (Assurance as Admission Gate):** Assurance class ($Q_A$) cannot be converted into a continuous scalar probability multiplier.
*   **`P4.3-08` (Dependency Provenance Gating):** Unverified or target-reported dependencies cannot unilaterally force inaction.
*   **`P4.3-09` (No Attack-Induced Security Waiver):** Artificially induced operational costs cannot waive hard security requirements.
*   **`P4.3-10` (Preservation of Incomparability):** Incomparable actions in $\mathcal{P}_t$ must be resolved via declared policy order, never synthetic random weights.
*   **`P4.3-11` (Decision Hysteresis Guard):** Replacing an active action $A_{t-1}$ requires a margin $\Delta^\star > 0$, preventing chatter.
*   **`P4.3-12` (Safety Overrides Hysteresis):** Newly detected safety violations bypass hysteresis and trigger immediate modification.
*   **`P4.3-13` (Current Action Inclusion):** Action evaluation must incorporate the operational state of active intervention $A_{t-1}$.
*   **`P4.3-14` (Observation Action Qualification):** Information-gathering actions ($A_{\text{obs}}$) must satisfy hard safety constraints.
*   **`P4.3-15` (Proposal Authority Boundary):** Verdict `EXECUTE` produces an action proposal ($O_4$); it confers zero execution authority.
*   **`P4.3-16` (First-Class Safe-Hold State):** An empty feasible set must emit `SAFE_HOLD` or `ESCALATE`; executing unsafe actions is prohibited.

---

## 16. Evolution Phase: P4.4 — Closed-Loop Receding-Horizon Containment and Post-Action Reassessment

### 16.1 The Supervisory Feedback Controller Paradigm

A cyber-containment intervention cannot be executed as a one-shot command:
$$S_t \longrightarrow A_t \longrightarrow \mathbf{DONE} \quad (\text{Fundamentally Defective Paradigm})$$

Cloud environments are dynamic, partially observable, and adversarial:
*   Workload incarnations restart or migrate ($IID_1 \to IID_2$).
*   Network connections drop, rendering execution receipts ambiguous.
*   The adversary pivots to alternative vectors upon detecting containment.
*   Containment TTLs expire, requiring planned recovery or extension.

P4.4 formulates containment as a **Receding-Horizon Supervisory Closed-Loop Controller**:

$$\boxed{ A_{t+1}^\star = \pi\left( K_{t+1}, \, A_t, \, ER_t, \, \text{Policy}_t \right) }$$

Where:
*   $K_t$: Reconstructed distributed state knowledge from Problem 6.
*   $A_t$: Currently active containment action.
*   $ER_t$: Execution receipt from Problem 5 ($O_6$).
*   $\text{Policy}_t$: Active containment and safety policy.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            THE COMPLETE K-ARGUS CLOSED LOOP                                      │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │                        PROBLEM 6: DISTRIBUTED STATE RECONSTRUCTION                       │   │
│   │   • Evaluates telemetry streams (Plane 4), CRDT joins (Plane 2), CRL barriers (Plane 3)  │   │
│   │   • Emits Admissible State Set 𝒮_t and Action-Relevant Uncertainty Set Ω_t(A)            │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Ω_t(A)                                         │
│                                                 ▼                                                │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │                    PROBLEM 4.2: BOUNDED HYBRID ROBUST PROPAGATION (BHRP)                 │   │
│   │   • 4-Tier Hybrid Bounding: Interval Box → Dominant Cuts → Branch-and-Bound              │   │
│   │   • Emits Consequence Certificate CC_A = ⟨R_A^+, B_A^-, H_A^+, Assurance⟩                │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ CC_A Certificates                              │
│                                                 ▼                                                │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │              PROBLEM 4.3: ROBUST MULTI-OBJECTIVE ACTION SELECTION (RMBAS)                │   │
│   │   • Feasibility → Assurance → Robust Pareto → Minimal Sufficient Containment             │   │
│   │   • Emits Action Proposal O_4 + Selection Certificate ASC_A                              │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Proposal O_4                                   │
│                                                 ▼                                                │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │                   PROBLEM 5: CAPABILITY-BOUNDED AUTHORIZATION & ACTUATION                │   │
│   │   • Zone 3 Mints Capability O_5; Target PEP evaluates Admission Gate Φ_admit              │   │
│   │   • Hardware Actuator executes containment; Mints Enforcement Receipt O_6 (ER_t)        │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Execution Result O_6 + Sensor Telemetry O_0    │
│                                                 ▼                                                │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │            PROBLEM 4.4: POST-ACTION REASSESSMENT & EVENT-TRIGGERED SUPERVISOR            │   │
│   │   • Audits Commit vs Postcondition vs Security Outcome                                   │   │
│   │   • Event Triggers (T1–T10) detect drift, expiry, or failure                             │   │
│   │   • Evaluates Compensating Recovery Actions (A_recover = Compensate(A))                  │   │
│   │   • Feeds telemetry diffs BACK into Problem 6!                                           │   │
│   └──────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 16.2 Tripartite Action Outcome Verification

P4.4 strictly decouples execution reporting into three distinct verification tiers:

$$\boxed{ \text{Actuation Committed } (O_6) \;\not\Longrightarrow\; \text{Postcondition Satisfied } (Post_A) \;\not\Longrightarrow\; \text{Security Objective Achieved} }$$

1.  **Tier 1: Actuation Committed (`COMMITTED`):** Target PEP confirms the kernel syscall executed (`cgroup.freeze = 1`). Proves actuator receipt, NOT system state.
2.  **Tier 2: Postcondition Satisfied (`POSTCONDITION_SATISFIED`):** Out-of-band telemetry confirms target behavior transitioned (CPU throttling verified, outbound TCP connections dropped).
3.  **Tier 3: Security Objective Achieved (`SECURITY_OBJECTIVE_ACHIEVED`):** Threat activity has ceased; incident risk $R_{\text{sec}}$ drops below acceptable threshold.

If an action reports `COMMITTED` but telemetry fails to confirm `POSTCONDITION_SATISFIED` within deadline $\Delta t_{\text{verify}}$, the supervisor transitions to `EXECUTION_ANOMALY` and triggers an immediate safety replan (`P4.4-03`, `P4.4-04`).

---

### 16.3 The 10 Event-Trigger Classes ($T_1$ to $T_{10}$)

To avoid wasteful continuous recomputation while guaranteeing real-time responsiveness, P4.4 utilizes an **Event-Triggered Reassessment Architecture**:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 THE 10 EVENT TRIGGER CLASSES                                     │
├───────┬──────────────────────────────┬───────────────────────────────────────────────────────────┤
│ ID    │ Trigger Name                 │ Event Condition & Operational Action                      │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T1    │ New Evidence Cluster         │ Fresh P2/P3 Support Certificate changes hypothesis support│
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T2    │ State Divergence             │ Plane 2 detects significant CRDT delta on critical state  │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T3    │ Freshness Expiration         │ Telemetry crosses Action Validity Horizon V_A             │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T4    │ Target Incarnation Mismatch  │ Target Pod UID / pidfd birth time restarts (IID changed)  │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T5    │ Topology Mutation            │ Dependency edge added/deleted in action slice G_A         │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T6    │ Execution Anomaly            │ PEP reports UNKNOWN, FAILED, or timeout on postcondition  │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T7    │ Safety Bound Crossing        │ Consequence bound R_A^+ drifts across policy threshold ε  │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T8    │ Action TTL Expiry            │ Containment lease Δt_lease expires; requires renewal/stop │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T9    │ Recovery Threshold Reached   │ Risk falls below θ_off for sustained dwell time T_stable  │
├───────┼──────────────────────────────┼───────────────────────────────────────────────────────────┤
│ T10   │ Periodic Heartbeat           │ Maximum supervisory epoch Δt_max_reassess expires         │
└───────┴──────────────────────────────┴───────────────────────────────────────────────────────────┘
```

Triggers are strictly scoped: a CPU metric drift updates only local numerical bounds; it does **not** trigger a cluster-wide graph recomputation (`P4.4-09`).

---

### 16.4 Recovery as a First-Class Counterfactual Action

In naive systems, recovery is treated as an automatic "undo" command. In K-ARGUS, **there is no magical rollback**:
$$\boxed{ A_{\text{recover}} = \text{Compensate}(A) \quad (\text{Evaluated as a New Interventional Action}) }$$

Unfreezing a workload ($A_{\text{unfreeze}}$) alters runtime state: it re-enables socket connections, processes queued requests, and re-exposes dependencies.  
Therefore, **recovery must independently pass P4.2 consequence bounding and P4.3 action selection** under the *current* state $\Omega_{t_{\text{recover}}}$:
$$\text{Safe}(A, t_0) \;\not\Longrightarrow\; \text{Safe}(\text{Compensate}(A), t_1)$$

---

### 16.5 Asymmetric Hysteresis & Anti-Chatter Guards

To prevent containment oscillation (rapid freeze $\leftrightarrow$ unfreeze cycling):
1.  **Dual Thresholds:** Containment activates at risk $r_t \ge \theta_{\text{on}}$ ($0.80$), but recovery requires risk falling below $\theta_{\text{off}}$ ($0.40$).
2.  **Asymmetric Temporal Rates:**
    $$\boxed{ T_{\text{escalate}} \ll T_{\text{deescalate}} }$$
    *   *Escalation:* Instantaneous ($\le 10\text{ ms}$) upon detecting newly validated threat evidence.
    *   *De-escalation / Recovery:* Requires sustained stability for dwell time $T_{\text{stable}} \ge 30\text{ s}$.
3.  **Emergency Safety Precedence:** Safety violations bypass all hysteresis timers (`P4.4-07`).

---

### 16.6 The Containment Episode Ledger

Closed-loop supervision groups sequential actions into an auditable **Containment Episode**:
$$\boxed{ \mathcal{E} = \langle \text{EpisodeID}, \, \text{Hypothesis}, \, S_{t_0}, \, \{A_k\}, \, \{ER_k\}, \, \{Post_k\}, \, \text{Outcome}, \, A_{\text{recover}} \rangle }$$

The episode ledger provides unbroken provenance tracing from initial alarm to verified recovery:
$$\text{Why Selected } \longrightarrow \text{Why Authorized } \longrightarrow \text{What Committed } \longrightarrow \text{What Observed } \longrightarrow \text{Why Recovered}$$

---

### 16.7 P4.4 Formal Invariants (`P4.4-01` to `P4.4-20`)

*   **`P4.4-01` (Continuous Reassessment):** Active containment actions remain under continuous supervisory reassessment against evolving state $K_t$.
*   **`P4.4-02` (Prediction Non-Equivalence to Observation):** A simulated counterfactual effect cannot be treated as an observed enforcement result.
*   **`P4.4-03` (Commit Non-Equivalence to Effect):** Actuator commitment (`COMMITTED`) does not imply postcondition satisfaction (`POSTCONDITION_SATISFIED`).
*   **`P4.4-04` (Effect Non-Equivalence to Security Victory):** Achieving physical postconditions does not prove the threat objective has been mitigated.
*   **`P4.4-05` (Recovery as Independent Action):** Compensating recovery actions must pass full P4 consequence bounding and P5 authorization.
*   **`P4.4-06` (Capability Renewal Non-Equivalence to Action Renewal):** Expired capability tokens cannot be renewed without re-evaluating the underlying action in P4.
*   **`P4.4-07` (Safety Precedence Over Hysteresis):** Emergent safety violations immediately bypass anti-chatter dwell times.
*   **`P4.4-08` (Asymmetric Temporal Dynamics):** Escalation response must be faster than de-escalation: $T_{\text{escalate}} \ll T_{\text{deescalate}}$.
*   **`P4.4-09` (Trigger Scoping):** Event triggers initiate scoped reassessments; they do not authorize unconstrained cluster recomputations.
*   **`P4.4-10` (Minimum Inter-Event Separation):** Non-emergency reassessments are rate-limited ($\Delta t \ge \Delta t_{\text{min}}$) to defeat Zeno oscillation attacks.
*   **`P4.4-11` (Active Action Persistence):** Insignificant preference fluctuations do not replace a currently effective containment action.
*   **`P4.4-12` (Hard Invalidity Overrides Persistence):** If an active action becomes hard-unsafe ($R_A^+ > \epsilon$), persistence is immediately revoked.
*   **`P4.4-13` (Target Reincarnation Invalidation):** Any target incarnation restart immediately terminates active containment authority for that target.
*   **`P4.4-14` (State Feedback Exclusivity to P6):** Post-action observations return to Problem 6; P4 is prohibited from maintaining a competing state engine.
*   **`P4.4-15` (Prediction Error Model Degradation):** Consecutive prediction errors $|\hat{Y}_t - Y_t| > \delta$ demote model assurance ($Q_A \to \mathbf{DEGRADED}$).
*   **`P4.4-16` (Mandatory Recovery Verification):** An episode cannot transition to `COMPLETED` until post-recovery health is verified by sensors.
*   **`P4.4-17` (Explicit Ambiguous Execution):** Ambiguous execution outcomes evaluate to $\mathbf{UNKNOWN}$; guessing success or failure is banned.
*   **`P4.4-18` (First-Class Safe-Hold State):** If no safe continuation exists, the supervisor enforces an explicit `SAFE_HOLD`.
*   **`P4.4-19` (Learning Non-Authority):** Post-action empirical learning can calibrate future model bounds, but cannot modify current execution authority.
*   **`P4.4-20` (Episode History Non-Authority):** Historical episode records cannot serve as autonomous authorization for new containment actions.

---

## 17. Problem 4 Master Specification Freeze Declaration (Version 3.0.0)

With the completion of **P4.1 (Consequence Semantics)**, **P4.2 (Bounded Hybrid Robust Propagation)**, **P4.3 (Safety-First Action Selection)**, and **P4.4 (Closed-Loop Receding-Horizon Containment)**, **Problem 4 is officially, comprehensively, and permanently FROZEN.**

Problem 4 has evolved from a naive, static blast-radius calculator into a **bounded, uncertainty-aware, safety-constrained, receding-horizon supervisory controller**.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                           PROBLEM 4 MASTER SPECIFICATION FREEZE MATRIX                           │
├──────────────┬─────────────────────────────────────────────────────┬──────────────┬──────────────┤
│ Phase        │ Semantic & Computational Scope                      │ Invariants   │ Status       │
├──────────────┼─────────────────────────────────────────────────────┼──────────────┼──────────────┤
│ Core Model   │ Dynamic State Tuple S_t, LMORL Multi-Objective Core │ 96 Granular  │ 🟢 FROZEN    │
│ Master Guard │ System-Wide Governance, 3-Gate Pipeline, Shielding  │ 23 Master    │ 🟢 FROZEN    │
│ P4.1         │ Typed Dynamic Consequence Semantics, Minimal Cuts   │ P4.1-01..16  │ 🟢 FROZEN    │
│ P4.2         │ Bounded Hybrid Robust Propagation (BHRP Pipeline)   │ P4.2-01..16  │ 🟢 FROZEN    │
│ P4.3         │ Robust Multi-Objective Action Selection (RMBAS)     │ P4.3-01..16  │ 🟢 FROZEN    │
│ P4.4         │ Closed-Loop Receding-Horizon Containment (CRHC)     │ P4.4-01..20  │ 🟢 FROZEN    │
├──────────────┴─────────────────────────────────────────────────────┼──────────────┼──────────────┤
│ TOTAL PROBLEM 4 FORMAL INVARIANTS                                  │ 187          │ 🟢 FROZEN    │
└────────────────────────────────────────────────────────────────────┴──────────────┴──────────────┘
```

$$\boxed{\textbf{PROBLEM 4 IS OFFICIALLY COMPLETE AND FROZEN AS VERSION 3.0.0}}$$

---

## 18. Next Research Frontier: Problem 7 — End-to-End Safety Composition and System Invariants

With Problems 1 through 6 fully specified and frozen, K-ARGUS reaches its most critical theoretical proving ground:
$$\boxed{ P1 \;\longrightarrow\; P2 \;\longrightarrow\; P3 \;\longrightarrow\; P6 \;\longrightarrow\; P4 \;\longrightarrow\; P5 }$$

Problem 7 answers:  
**Do the security guarantees painstakingly established in Problems 1 through 6 survive composition, or does their integration accidentally reintroduce the very assumptions each problem eliminated?**

The immediate next research pass begins with:
$$\boxed{ \textbf{P7.1 — End-to-End Epistemic Non-Escalation} }$$
*Can any transformation—replication, fusion, state reconstruction, projection, counterfactual simulation, optimization, capability issuance, or recovery—accidentally make weak, stale, or untrusted information appear stronger than its original evidentiary status?*


