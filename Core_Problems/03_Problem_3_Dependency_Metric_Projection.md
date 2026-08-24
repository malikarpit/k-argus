# Problem 3: Dependency Vector Projection, Common-Cause Reliability & Calibrated Redundancy

**Document ID:** PROB-03  
**Specification Version:** `1.0.0` (Tripartite Projection, Latent Redundancy & Reliability-Grounded Formulation)  
**Status:** **ACTIVE / UNDER FORMAL EVALUATION**  
**Directory Path:** `/Users/arpit/projects/k-mesh/Core_Problems/03_Problem_3_Dependency_Metric_Projection.md`  
**Dependencies:** [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/Core_Problems/01_Problem_1_Evidence_Object_Semantics.md), [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/Core_Problems/02_Problem_2_Independence_Definition.md)  
**Parent Task:** Core Algorithmic & Mathematical Evolution of K-ARGUS  

---

## 1. Executive Summary & Problem Re-Framing

Problem 2 established the definition of **Scoped Independence Assurance** $\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F})$, proved that the Bounded Redundancy Matrix $R_{ij} \in [0, 1]$ guarantees scalar mathematical safety without Positive Semi-Definiteness (PSD), and formulated Continuous Effective Support $N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}}$ over hypothesis-scoped sets $\mathcal{E}(H, T, P, \Delta t)$.

**Problem 3 addresses the projection problem:**
How do we transform heterogeneous, partially trusted structural provenance, contextual dependencies, and statistical observations into a mathematically meaningful, calibrated redundancy coefficient $R_{ij}$ without destroying semantic security truths?

### 1.1 The Classical Mistake: Premature Scalar Collapse
The naive approach attempted:
$$D_{ij} \longrightarrow R_{ij}$$
where $D_{ij}$ is an undifferentiated vector of dependency factors.

This formulation is fundamentally brittle because different dependency factors represent entirely distinct physical phenomena:
* "Same upstream queue" represents **informational redundancy** (double-counting).
* "Same sensor software / firmware" represents **common failure susceptibility** (correlated bugs).
* "Same administrative / credential domain" represents **shared compromise risk** (Byzantine takeover).
* "Same causal attack hypothesis" represents **neither** informational redundancy nor failure dependence (cross-modal corroboration).
* "Empirical statistical correlation" represents **hidden latent relationships** uncaptured by static provenance.

Compressing these into a single scalar before distinguishing their meanings corrupts the security model.

### 1.2 The Frozen Problem 3 Re-Framing: Tripartite Projection
Problem 3 formally reframes the projection function $\Phi$ from a single scalar into a **tripartite output tuple**:

$$\boxed{\Phi(D_{ij}) \longrightarrow \Big\langle R^{\text{info}}_{ij}, \; C^{\text{fail}}_{ij}, \; U_{ij} \Big\rangle}$$

Where:
1. $R^{\text{info}}_{ij} \in [0, 1]$ = **Informational Redundancy:** The degree to which $E_j$ duplicates informational content already represented by $E_i$. This matrix is consumed directly by the continuous effective support formula:
   $$R_{ij} \equiv R^{\text{info}}_{ij} \implies N_{\text{eff}}^{\text{info}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R^{\text{info}} \mathbf{a}}$$
2. $C^{\text{fail}}_{ij} \in [0, 1]$ = **Common Failure / Compromise Coupling:** The probability that a single hardware fault, kernel bug, or adversary compromise path invalidates both $E_i$ and $E_j$. This matrix governs failure-domain containment gating:
   $$N_{\text{eff}}^{\text{fail}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T C^{\text{fail}} \mathbf{a}}$$
3. $U_{ij} = [R^-_{ij}, R^+_{ij}] \subseteq [0, 1]$ = **Epistemic Uncertainty Interval:** Bounded confidence range reflecting missing provenance, unobserved dimensions, and finite-sample calibration variance.

$$\boxed{\text{Informational Independence } (R^{\text{info}}_{ij} \to 0) \neq \text{Failure Independence } (C^{\text{fail}}_{ij} \to 0)}$$

---

## 2. Separation of Graph Modalities in Distributed Security

A major source of confusion in prior systems was conflating four fundamentally distinct graph representations. Problem 3 formally partitions them:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                               FOUR GRAPH MODALITIES                                    │
├───────────────────┬───────────────────────────┬────────────────────────────────────────┤
│ Graph Modality    │ Core Epistemic Question   │ Industry / Theoretical Analogue        │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Provenance DAG    │ How did this event/object │ W3C PROV (wasDerivedFrom),             │
│                   │ come to exist?            │ OpenTelemetry Trace / Span DAG         │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Causal DAG        │ How do variables          │ Pearlian Structural Causal Models,     │
│                   │ generate one another?     │ Bayesian d-separation                  │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ Security / Attack │ What paths, resources,    │ AWS Security Hub Attack Path Graph,    │
│ Graph             │ and reachability exist?   │ Microsoft Sentinel Identity Graph      │
├───────────────────┼───────────────────────────┼────────────────────────────────────────┤
│ GraphRAG /        │ What unstructured context │ Microsoft GraphRAG, Knowledge Graphs,  │
│ Knowledge Graph   │ and history explains this?│ Entity Community Summarization         │
└───────────────────┴───────────────────────────┴────────────────────────────────────────┘
```

### 2.1 Provenance DAG
* Models concrete object derivation: $O_0 \to O_1 \to O_2$.
* Edges represent verified structural lineage (`wasDerivedFrom`, `forwarded_by`).
* **Rule:** A provenance edge $E_j \in \text{lineage}(E_i)$ proves structural duplication ($R^{\text{info}}_{ij} = 1.0$), but absence of an edge does *not* prove independence.

### 2.2 Causal DAG & D-Separation
* Models probabilistic data-generating mechanisms across variables:
  $$H \longrightarrow E_1 \quad \text{and} \quad H \longrightarrow E_2$$
* Under Pearlian d-separation, conditioning on hypothesis $H$ blocks the back-door path between $E_1$ and $E_2$:
  $$E_1 \perp E_2 \mid H$$
* Conversely, a shared unobserved upstream feed $U$ is a common parent ($E_1 \leftarrow U \rightarrow E_2$), inducing marginal dependence.
* Conditioning on a shared downstream aggregation node $M$ ($E_1 \rightarrow M \leftarrow E_2$) creates a **collider**, where naive conditioning *opens* a dependency path.

### 2.3 Security / Attack Graph
* Models infrastructure connectivity, IAM privilege escalation, and network reachability.
* Essential for calculating containment blast radius and counterfactual damage, but **a graph edge does NOT equal a statistical correlation score**.

### 2.4 GraphRAG / Knowledge Graph
* Extracts contextual communities and historical incident post-mortems.
* **Architectural Boundary:** GraphRAG belongs strictly in the **human explanation and post-incident investigation tier**. It has **ZERO authority** in the online numerical calculation of $R_{ij}$.

---

## 3. Reliability Engineering Foundations: Common-Cause Failure (CCF) Models

Reliability engineering in safety-critical systems (e.g., nuclear engineering, aerospace) has spent decades solving the exact problem K-ARGUS faces: *when multiple redundant sensors or actuators exist, how much protection does redundancy actually provide against common causes?*

### 3.1 The NRC Common-Cause Failure Paradigm
The U.S. Nuclear Regulatory Commission (NUREG-1150) establishes that redundant safety channels are frequently invalidated by subtle shared environmental, maintenance, or design causes. Classical models include:
* **The $\beta$-Factor Model:** Represents the fraction of component failures attributable to common causes:
  $$\lambda_{\text{total}} = \lambda_{\text{independent}} + \lambda_{\text{common}}, \quad \beta = \frac{\lambda_{\text{common}}}{\lambda_{\text{total}}}$$
* **The $\alpha$-Factor & Multiple Greek Letter (MGL) Models:** Quantify multi-component shared failure fractions.

### 3.2 O'Connor & Mosleh's General Dependency Model (GDM)
O'Connor & Mosleh (2016) replaced flat, empirical common-cause factors with a Bayesian Network framework modeling:
1. **Root Cause Conditions ($C$):** Extreme environmental stress, hardware wear, software flaws.
2. **Component Fragility ($F$):** Susceptibility of individual components to the condition.
3. **Coupling Mechanisms ($M$):** Shared physical space, identical vendor software, common maintenance team.
4. **Defenses ($D$):** Isolation barriers, software diversity, staggered patching.

### 3.3 Why Naive Noisy-OR Fails in Correlated Topologies
The legacy formula:
$$R_{ij} = 1 - \prod_{k=1}^K (1 - w_k d_k)$$
implicitly assumes that each dependency factor $d_k$ acts as an independent causal pathway.

In real systems, dependency factors are heavily correlated through latent common causes:
$$\text{Shared Linux Kernel} \longrightarrow \text{Identical eBPF Subsystem} \longrightarrow \text{Same Sensor Implementation Bug}$$
Multiplying these factors independently severely double-counts dependency, artificially inflating redundancy.

$$\boxed{\textbf{Noisy-OR is a specific conditional independence model, not an immutable law of physics.}}$$

---

## 4. The Dual Feature Spaces: $D^{\text{info}}$ and $D^{\text{fail}}$

Instead of an undifferentiated dependency vector, Problem 3 extracts two formally disjoint vectors from verified provenance and telemetry:

### 4.1 Informational Redundancy Feature Vector ($D^{\text{info}}_{ij}$)
Quantifies the overlap in informational content between $E_i$ and $E_j$:
$$D^{\text{info}}_{ij} = \big\langle d_{\text{lineage}}, \; d_{\text{upstream}}, \; d_{\text{measurement}}, \; d_{\text{content}}, \; d_{\text{stat}} \big\rangle \in [0, 1]^5$$

| Feature | Extraction Method & Meaning | Value Range |
| :--- | :--- | :--- |
| $d_{\text{lineage}}$ | Graph distance in Provenance DAG: $1.0$ if direct ancestor/descendant; $0.0$ if disjoint DAGs. | $[0, 1]$ |
| $d_{\text{upstream}}$ | Jaccard overlap of raw upstream ingestion queues/buffers (socket buffers, Netlink rings). | $[0, 1]$ |
| $d_{\text{measurement}}$ | Modality identity: $1.0$ if identical probe hook; $0.0$ if cross-modal (e.g., eBPF vs PCAP). | $[0, 1]$ |
| $d_{\text{content}}$ | Normalized compression distance (NCD) or semantic predicate cosine similarity. | $[0, 1]$ |
| $d_{\text{stat}}$ | Empirical conditional statistical dependence: $d_{\text{stat}} = \min(1.0, \, \text{HSIC}(E_i, E_j \mid H, Z) / \tau)$. | $[0, 1]$ |

### 4.2 Failure / Compromise Coupling Feature Vector ($D^{\text{fail}}_{ij}$)
Quantifies vulnerability to simultaneous invalidation under threat model $\mathcal{F}$:
$$D^{\text{fail}}_{ij} = \big\langle d_{\text{host}}, \; d_{\text{kernel}}, \; d_{\text{software}}, \; d_{\text{trust}}, \; d_{\text{admin}}, \; d_{\text{network}} \big\rangle \in [0, 1]^6$$

| Feature | Extraction Method & Meaning | Value Range |
| :--- | :--- | :--- |
| $d_{\text{host}}$ | Physical host co-location ($1.0$ if same bare-metal / hypervisor; $0.0$ if distinct physical hosts). | $\{0, 1\}$ |
| $d_{\text{kernel}}$ | OS kernel instance sharing ($1.0$ if same kernel/cgroup; $0.0$ if distinct OS instances). | $\{0, 1\}$ |
| $d_{\text{software}}$ | Sensor binary/firmware version match ($1.0$ if identical build hash; decays with version diversity). | $[0, 1]$ |
| $d_{\text{trust}}$ | Signing key and identity hierarchy sharing (SPIFFE trust domain / CA root overlap). | $[0, 1]$ |
| $d_{\text{admin}}$ | Kubernetes namespace / cloud IAM role sharing (common administrative blast radius). | $[0, 1]$ |
| $d_{\text{network}}$ | Shared top-of-rack switch / subnet failure domain. | $[0, 1]$ |

---

## 5. Formal Definition of Redundancy: The Latent Variable Formulation

Rather than treating $R_{ij} = 0.72$ as a vague heuristic similarity score, Problem 3 grounds $R_{ij}$ in probabilistic decision theory.

### 5.1 The Latent Redundancy Variable ($Y_{ij}$)
Define a binary latent variable:
$$Y_{ij} \in \{0, 1\}$$
where $Y_{ij} = 1$ denotes that evidence object $E_j$ is **materially redundant** given $E_i$ with respect to hypothesis $H$.

#### Operational Information-Theoretic Definition:
$$Y_{ij} = 1 \iff D_{\text{KL}}\Big( P(H \mid E_i, E_j) \; \parallel \; P(H \mid E_i) \Big) < \epsilon$$
*Interpretation:* $E_j$ is materially redundant given $E_i$ if conditioning on both $E_i$ and $E_j$ provides zero meaningful Kullback-Leibler divergence gain over conditioning on $E_i$ alone.

### 5.2 Calibrated Redundancy as a Posterior Probability
$$R^{\text{info}}_{ij} \equiv P(Y_{ij} = 1 \mid D^{\text{info}}_{ij}, H, Z, \mathcal{M})$$
* **Physical Meaning:** $R_{ij} = 0.72$ means: *Under model $\mathcal{M}$ and observed feature vector $D^{\text{info}}_{ij}$, there is an estimated 72% probability that $E_j$ contributes zero new informational corroboration beyond $E_i$.*
* This formulation enables rigorous empirical calibration using proper scoring rules (Brier Score, Expected Calibration Error).

---

## 6. The Constrained Probabilistic Projection Pipeline

To prevent unconstrained neural networks or black-box estimators from violating security invariants, the projection engine implements a **5-Stage Constrained Pipeline**:

```text
                  PROVENANCE & CONTEXT
                            │
                            ▼
          [STAGE 1: DETERMINISTIC EXTRACTION]
          Computes D_info_ij and D_fail_ij vectors
                            │
                            ▼
          [STAGE 2: HARD SECURITY BOUNDS]
          Derives inviolable bounds [L_ij, U_ij]:
          • If exact duplicate: L_ij = U_ij = 1.0
          • If hardware-isolated & verified cross-modal: U_ij = ε
                            │
                            ▼
          [STAGE 3: LEARNED MONOTONE PROJECTION]
          Evaluates monotone model:
          p_ij = σ( β_0 + ∑ f_k(d_k) + ∑ g_kl(d_k, d_l) )
          Subject to: ∂p_ij / ∂d_k ≥ 0 for all k
                            │
                            ▼
          [STAGE 4: PROBABILITY CALIBRATION]
          Applies temperature / isotonic scaling:
          p_cal_ij = Calibrate(p_ij)
                            │
                            ▼
          [STAGE 5: SEMANTIC ENVELOPE CLIPPING]
          R_ij = clip( p_cal_ij, L_ij, U_ij )
          U_ij = [R_ij - δ, R_ij + δ]
```

### 6.1 Stage 2: Hard Security Bounds Envelope
Certain structural relationships are deterministic domain facts that no machine learning model is permitted to override:
* **Duplicate Identity:** If $\text{payload\_digest}(E_i) == \text{payload\_digest}(E_j)$, then $L_{ij} = U_{ij} = 1.0 \implies R_{ij} = 1.0$.
* **Verified Direct Lineage:** If $E_j \in \text{lineage}(E_i)$, then $L_{ij} = 1.0 \implies R_{ij} = 1.0$.
* **Disjoint Hardware Cross-Modal Bounds:** If $E_i$ and $E_j$ possess Level $I_5$ hardware attestation across disjoint physical hosts and distinct observation modalities, the model upper bound is clamped: $U_{ij} = \epsilon \approx 0.05$.

### 6.2 Stage 3: Monotonicity Constraint
A learned model in a security architecture must never learn an inverted relationship due to dataset artifacts (e.g., claiming that higher upstream queue overlap decreases redundancy).

$$\boxed{\forall k \in \{ \text{lineage}, \text{upstream}, \text{measurement}, \text{content}, \text{stat} \}: \quad \frac{\partial R^{\text{info}}_{ij}}{\partial d_k} \ge 0}$$

### 6.3 Stage 4: Calibration Requirements
A model outputting $0.90$ raw score must correspond to an empirical 90% redundancy frequency. The model must be validated using:
1. **Brier Score:** $\text{BS} = \frac{1}{|\mathcal{D}|} \sum_{(i,j)} (R_{ij} - Y_{ij})^2$.
2. **Expected Calibration Error (ECE):**
   $$\text{ECE} = \sum_{m=1}^M \frac{|B_m|}{N} \left| \text{acc}(B_m) - \text{conf}(B_m) \right| \le 0.05$$
3. **Temperature Scaling:** $p^{\text{cal}}_{ij} = \sigma(z_{ij} / T)$ where $T > 0$ is learned on an audited calibration validation set.

---

## 7. Epistemic Uncertainty & Conservative Effective Support

### 7.1 Uncertainty Interval Arithmetic
Because provenance can be incomplete and statistical estimators have finite-sample variance, the projection outputs an interval:
$$R_{ij} \in [R^-_{ij}, \, R^+_{ij}] \subseteq [0, 1]$$
Where $R^-_{ij}$ is the lower bound (optimistic independence) and $R^+_{ij}$ is the upper bound (pessimistic redundancy).

### 7.2 Theorem: Conservative Effective Support Formulation
For any non-negative weights $\mathbf{a} \ge 0$, effective support is inversely related to redundancy:
$$N_{\text{eff}}(R) = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R \mathbf{a}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\sum_i a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}}$$

#### Theorem 2 (Quadratic Denominator Monotonicity)
*Because $a_i a_j \ge 0$ for all $i, j$, the denominator $\mathbf{a}^T R \mathbf{a}$ is monotonically non-decreasing in every off-diagonal element $R_{ij}$. Therefore, the global minimum of $N_{\text{eff}}$ over the hyper-rectangle $R \in [R^-, R^+]$ is attained precisely at the element-wise upper bound matrix $R^+$:*

$$\boxed{N_{\text{eff}}^{\text{low}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R^+ \mathbf{a}}}$$
$$\boxed{N_{\text{eff}}^{\text{high}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R^- \mathbf{a}}}$$

*Proof:* Immediate from $\frac{\partial N_{\text{eff}}}{\partial R_{ij}} = - \frac{2 a_i a_j (\mathbf{a}^T \mathbf{1})^2}{(\mathbf{a}^T R \mathbf{a})^2} \le 0$. $\blacksquare$

### 7.3 The Autonomous Containment Safety Rule
$$\boxed{\text{Automated containment decisions MUST gate exclusively on } N_{\text{eff}}^{\text{low}}}$$
An autonomous security actuator is strictly forbidden from using the optimistic point estimate $N_{\text{eff}}$ or $N_{\text{eff}}^{\text{high}}$ to justify destructive or service-impacting containment actions.

---

## 8. Dual-Channel Containment Gating: Resolving the "Dangling Failure Coupling"

A crucial structural gap identified during the synthesis was: *If $N_{\text{eff}}$ only consumes informational redundancy $R^{\text{info}}$, how is common failure coupling $C^{\text{fail}}$ prevented from being ignored by authorization?*

Problem 3 resolves this by formulating **Dual-Channel Effective Support**:

```text
EVIDENCE SET E(H, T, P, Δt)
       │
       ├───► [Informational Channel] ───► R_info Matrix ───► N_eff^info = (a^T 1)^2 / (a^T R_info a)
       │
       └───► [Failure Channel]       ───► C_fail Matrix ───► N_eff^fail = (a^T 1)^2 / (a^T C_fail a)
```

### The Dual-Gating Authorization Invariant (`PROJ-13`):
An automated response action of Tier $E_k$ ($k \ge 3$) is authorized if and only if **BOTH** support metrics satisfy policy thresholds:

$$\boxed{\text{Authorize}(A) \iff \Big( N_{\text{eff}}^{\text{low, info}} \ge \tau_{\text{info}}(E_k) \Big) \;\land\; \Big( N_{\text{eff}}^{\text{low, fail}} \ge \tau_{\text{fail}}(E_k) \Big)}$$

*Example:* Four separate eBPF sensors on the same compromised host observing different process events yield:
* $N_{\text{eff}}^{\text{info}} \approx 3.4$ (high informational diversity).
* $N_{\text{eff}}^{\text{fail}} \approx 1.1$ (identical failure domain, $C^{\text{fail}}_{ij} \approx 0.95$).
* **Result:** Tier E3 automated network severance (requiring $N_{\text{eff}}^{\text{fail}} \ge 2.0$) is **DENIED**, successfully preventing Byzantine self-containment!

---

## 9. Model Shootout & Comparative Evaluation

Problem 3 establishes a controlled competition among candidate projection families:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                   MODEL CANDIDATE SHOOTOUT MATRIX                                      │
├──────────────────────┬─────────────┬──────────────┬───────────────┬────────────────────────────────────┤
│ Candidate Model      │ Research    │ Security     │ Runtime       │ Architectural Role in K-ARGUS      │
│                      │ Value       │ Suitability  │ Latency       │                                    │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model A1: Max        │ Baseline    │ High (Rules) │ O(1) [0.1 μs] │ Hard boundary safety baseline.     │
│ Coupling             │             │              │               │                                    │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model A2: Noisy-OR   │ Baseline    │ Medium       │ O(1) [0.2 μs] │ Independent-path heuristic.        │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model B: Bayesian    │ Highest     │ Highest      │ Moderate      │ Ground-truth reference model &     │
│ Network (GDM)        │             │ (Causal)     │ [10-50 μs]    │ dataset generator.                 │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model C1: Monotone   │ Very High   │ Highest      │ Fast          │ Primary production candidate       │
│ Logistic / GAM       │             │ (Auditable)  │ [1-2 μs]      │ for fast data-plane projection.    │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model C2: Monotone   │ Very High   │ High         │ Fast          │ Primary candidate for complex      │
│ XGBoost              │             │ (Nonlinear)  │ [2-5 μs]      │ non-linear feature interactions.   │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model D1: Kernel /   │ Research    │ Low-Medium   │ Slow          │ Mathematical research branch;      │
│ RKHS Projection      │             │ (Opaque)     │ [100-500 μs]  │ rejected for core security facts.  │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Model D2: Relational │ Research    │ Low-Medium   │ Very Slow     │ Advanced research branch for       │
│ GNN / GraphSAGE      │             │ (Poisoning)  │ [1-10 ms]     │ topological pattern discovery.     │
├──────────────────────┼─────────────┼──────────────┼───────────────┼────────────────────────────────────┤
│ Non-Core: GraphRAG / │ Explanatory │ Zero Core    │ Offline       │ Operator explanation & post-mortem │
│ LLM Agent            │ Only        │ Authority    │ [1-5 s]       │ contextual summaries ONLY.         │
└──────────────────────┴─────────────┴──────────────┴───────────────┴────────────────────────────────────┘
```

$$\boxed{\textbf{Production Formula: Bayesian GDM (Reference Truth) + Monotone Calibrated ML (Online Data Plane)}}$$

---

## 10. The 10-Class Benchmark Dataset Specification

To systematically evaluate candidate models against adversarial and edge topologies, Problem 3 defines a standard benchmark suite containing 10 controlled evidence pair classes:

```text
Class A — Exact Bitwise Duplicate:
          payload_digest(E1) == payload_digest(E2). Expected: R_info = 1.0, C_fail = 1.0.

Class B — Direct Forwarded Evidence:
          E2 in lineage(E1) via message bus. Expected: R_info = 1.0, C_fail = high.

Class C — Shared Upstream Input Feed:
          E1, E2 consume identical raw Netlink ring buffer. Expected: R_info ≥ 0.85.

Class D — Homogeneous Sensor, Disjoint Inputs:
          Identical eBPF sensor build on separate hosts/processes. Expected: R_info ≤ 0.20, C_fail ≥ 0.70.

Class E — Heterogeneous Sensors, Same Intrusion Event:
          eBPF exec trace + external network tap on same attack H. Expected: R_info ≤ 0.15 (Corroboration).

Class F — Distinct Hypotheses, Same Target:
          E1 asserts credential theft, E2 asserts port scan. Expected: R_info ≤ 0.05.

Class G — Hidden Latent Common Cause:
          Provenance appears disjoint, but historical HSIC exposes correlation. Expected: d_stat triggers R_info ≥ 0.60.

Class H — Adversarial Sybil Flood:
          Attacker fabricates 100 alerts from compromised container. Expected: Clamped to N_eff^fail ≤ 1.0.

Class I — Non-Transitive Bridge Attack:
          R(A, B) = 0.90, R(B, C) = 0.90, but R(A, C) = 0.10. Expected: No single-linkage collapse.

Class J — Provenance Stripping / Tampering Attack:
          Attacker deletes lineage headers to drive d_k -> 0. Expected: Triggers U_ij expansion to [0.0, 1.0].
```

---

## 11. Security Evaluation Metrics for Problem 3

1. **False Independence Rate (FIR):**
   $$\text{FIR} = \frac{|\{ (i, j) \mid R^{\text{info}}_{ij} \le 0.20 \land Y_{ij} = 1 \}|}{|\{ (i, j) \mid Y_{ij} = 1 \}|}$$
   *(Measures vulnerability to alert duplication and Sybil bypass; Target: $\text{FIR} < 10^{-4}$).*
2. **False Dependence Rate (FDR):**
   $$\text{FDR} = \frac{|\{ (i, j) \mid R^{\text{info}}_{ij} \ge 0.70 \land Y_{ij} = 0 \}|}{|\{ (i, j) \mid Y_{ij} = 0 \}|}$$
   *(Measures loss of genuine multi-sensor corroboration; Target: $\text{FDR} < 0.05$).*
3. **Unsafe Independence Rate (UIR):**
   $$\text{UIR} = P\Big( \text{System issues Tier } E_3+ \text{ based on falsely independent evidence} \Big)$$
   *(Primary life-safety metric; Target: $\text{UIR} < 10^{-6}$).*
4. **Worst-Case Support Inflation ($\Delta N_{\text{eff}}^{\text{infl}}$):**
   $$\Delta N_{\text{eff}}^{\text{infl}} = \max_{\mathcal{E}} \left( N_{\text{eff}}(\hat{R}) - N_{\text{eff}}(R^*) \right)$$
5. **Expected Calibration Error (ECE):**
   $$\text{ECE} \le 0.05 \quad \text{across all confidence bins}.$$

---

## 12. Systems Engineering: $O(N^2)$ Pairwise Scalability Defense

In a large Kubernetes cluster undergoing an alert storm, $N = 500$ scoped alerts produces $\binom{500}{2} = 124,750$ pairwise evaluations. Running unconstrained ML inference or graph traversals on all pairs causes a **Computational Denial-of-Service** on the containment control plane.

Problem 3 introduces a **3-Tier Sparse Screening Architecture**:

```text
                  N CANDIDATE ALERTS IN E(H, T, P, Δt)
                                  │
                                  ▼
               [TIER 0: DETERMINISTIC SPARSE BUCKETING]
               • Hash identical digests in O(N) -> R_ij = 1.0
               • Disjoint target/epoch pairs -> R_ij = 0.0 (Implicit)
               • Retains only active candidate pairs: |E_cand| << N^2
                                  │
                                  ▼
               [TIER 1: CACHED STRUCTURAL LOOKUP]
               • O(1) table lookup for known static topology bounds
               • Evaluates [L_ij, U_ij] in sub-microsecond time
                                  │
                                  ▼
               [TIER 2: VECTORIZED ML INFERENCE]
               • Batch SIMD inference (Monotone XGBoost / Logistic)
               • Only executed for genuinely ambiguous pairs
```

* **Matrix Sparsity Exploitation:** Since the overwhelming majority of disjoint sensor pairs have $R_{ij} = 0.0$, the quadratic sum is computed sparsely:
  $$\mathbf{1}^T R \mathbf{1} = N + 2 \sum_{(i,j) \in \mathcal{E}_{\text{overlap}}} R_{ij}$$
  reducing computational latency from $O(N^2)$ dense operations to $O(|\mathcal{E}_{\text{overlap}}|) \approx O(N)$.

---

## 13. The Frozen Invariants of Problem 3

1. **`INV-PROJ-01` (Tripartite Projection):** The projection function outputs $\langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$. Informational redundancy and failure coupling are strictly separated.
2. **`INV-PROJ-02` (Symmetric Informational Redundancy):** $R^{\text{info}}_{ij} = R^{\text{info}}_{ji}$, representing mutual informational overlap.
3. **`INV-PROJ-03` (Unit Diagonal):** $R_{ii} = 1.0$ and $C_{ii} = 1.0$.
4. **`INV-PROJ-04` (Hard Duplicate Dominance):** Bitwise identical payloads or verified direct lineage enforce $R_{ij} = 1.0$, bypassing learned models.
5. **`INV-PROJ-05` (Feature Monotonicity):** Increasing verified dependency evidence cannot decrease redundancy ($\partial R_{ij} / \partial d_k \ge 0$).
6. **`INV-PROJ-06` (No Causal-Root Fallacy):** Shared attack hypothesis $H$ alone cannot increase $R_{ij}$ ($P(E_1, E_2 \mid H) = P(E_1 \mid H)P(E_2 \mid H)$).
7. **`INV-PROJ-07` (Failure Coupling Separation):** High failure coupling $C^{\text{fail}}_{ij} \to 1.0$ cannot automatically overwrite informational distinctness $R^{\text{info}}_{ij}$.
8. **`INV-PROJ-08` (Adversarial Missingness Defense):** Missing, corrupted, or stripped provenance metadata cannot reduce $R_{ij}$; it expands uncertainty $U_{ij}$ or defaults to conservative upper bounds.
9. **`INV-PROJ-09` (Non-Transitivity Preservation):** $R_{AB} \approx 1 \land R_{BC} \approx 1 \not\implies R_{AC} \approx 1$.
10. **`INV-PROJ-10` (Mandatory Calibration):** Every probabilistic model generating $R_{ij}$ must have its Brier score and ECE measured against audited benchmarks ($\text{ECE} \le 0.05$).
11. **`INV-PROJ-11` (Conservative Authorization):** Automated containment actions gate exclusively on $N_{\text{eff}}^{\text{low}} = \frac{(\mathbf{a}^T \mathbf{1})^2}{\mathbf{a}^T R^+ \mathbf{a}}$.
12. **`INV-PROJ-12` (Model Provenance & Versioning):** Every inferred $R_{ij}$ tuple must record its model hash, feature schema version, and calibration timestamp.
13. **`INV-PROJ-13` (Dual-Channel Gating):** Containment actions require independent satisfaction of both informational diversity ($N_{\text{eff}}^{\text{info}} \ge \tau_{\text{info}}$) and failure diversity ($N_{\text{eff}}^{\text{fail}} \ge \tau_{\text{fail}}$).
14. **`INV-PROJ-14` (Zero Authority for Generative RAG):** LLMs and GraphRAG systems are strictly restricted to human explanations; they possess zero authority in the numeric projection pipeline.

---

## 14. Next Step & Evaluation Plan

Problem 3 is now established with formal mathematical rigor, epistemic separation, and systems scalability. The next task is to conduct the deep research audit, evaluate potential remaining blind spots, and prepare the implementation shootout benchmarks.
