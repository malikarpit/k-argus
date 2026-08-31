# Problem 7: End-to-End Safety Composition, Cross-Layer Non-Escalation, and System Invariants

**Document ID:** PROB-07  
**Specification Version:** `1.1.0` (Problem 7 Subproblem Foundation: All 7 Subproblems P7.1–P7.7 Officially Proven and Frozen across 170 Formal Invariants)  
**Status:** **🟢 RESOLVED & OFFICIALLY FROZEN (v1.1.0)**  
**Canonical Master Specification:** [07_Problem_7_Master_Specification.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_Master_Specification.md) (`v2.0.0` Direction-Frozen Master Specification, 18 Master Invariants, Theorems $T_1$–$T_9, T_{E2E}$)  
**Directory Path:** `/Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md`  
**Dependencies:** 
- [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) (DSSE envelopes, decoupled provenance, $O_2$ evidence objects)
- [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (Scoped Independence Assurance $\mathcal{I}$, continuous support $N_{\text{eff}}$)
- [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (Tripartite projection $\Phi(D)$, sparse identity $Q^+$, failure diversity $N_{\text{div}}^{\text{fail}}$)
- [04_Problem_4_Counterfactual_Action_Evaluation.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (Dynamic state $S_t$, BHRP bound propagation, RMBAS selection, CRHC feedback supervisor)
- [05_Problem_5_Capability_Bounded_Authorization.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) (Capability tokens $O_5$, attenuation lattice, target PEP admission $\Phi_{\text{admit}}$, recovery $O_6$)
- [06_Problem_6_Distributed_Security_State_Reconstruction.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (4 planes, $\sqcup_{\delta\text{-EMVR}}$ join, $\mathcal{S}_t$ admissible state set, $\Omega_t(A)$ action uncertainty set)

---

## 1. Problem Formulation & Composition Scope

### 1.1 The Ultimate Proving Ground: System-Wide Composition

Across Problems 1 through 6, K-ARGUS has established individual formal specifications for every layer of the autonomous security stack:
*   **Problem 1:** Tamper-evident, DSSE-wrapped, provenance-attributed evidence objects ($O_2$).
*   **Problem 2:** Quadratic safety bounds preventing Sybil collusion and non-independent evidence multiplication ($N_{\text{eff}}$).
*   **Problem 3:** Sound structural projection of dependency graphs into certified metric spaces ($\Phi(D)$).
*   **Problem 6:** Distributed state reconstruction under Byzantine, conflicting, delayed, and partial observations ($\mathcal{S}_t, \Omega_t(A)$).
*   **Problem 4:** Bounded hybrid robust propagation (BHRP), safety-first action selection (RMBAS), and closed-loop receding-horizon supervision (CRHC).
*   **Problem 5:** Cryptographic capability attenuation, hardware-enforced target PEP admission ($\Phi_{\text{admit}}$), and immutable execution ledgers ($O_6$).

However, **individual correctness does not guarantee compositional safety**:
$$\boxed{ \text{Correct}(P_1) \land \text{Correct}(P_2) \land \dots \land \text{Correct}(P_6) \;\not\Longrightarrow\; \text{Correct}(P_1 \to P_2 \to P_3 \to P_6 \to P_4 \to P5) }$$

In complex distributed cyber-physical systems, subtle semantic impedance mismatches between layers can silently reintroduce the very vulnerabilities each layer was engineered to eliminate:
1.  **Epistemic Escalation:** Can gossiping, state reconstruction, or scenario bounding accidentally make a low-confidence observation appear highly authoritative?
2.  **Safety Collapse under Ambiguity:** Can an unresolved conflict or missing dependency in Problem 6 be silently coerced into an optimistic clear in Problem 4?
3.  **Target Authority Subversion:** Can a compromised Zone 2 analysis engine trick a target PEP into executing an unattenuated capability without target-side state validation?
4.  **Partition-Induced Containment Paralysis or Cascades:** Can network splits cause conflicting autonomous actions that destabilize the infrastructure?
5.  **Byzantine Influence Escalation:** Can a Byzantine sensor cluster manufacture execution authority without triggering equivocation detection?

Therefore, **Problem 7 is not an algorithmic component**; it is the **End-to-End Safety Composition and Formal System Invariants** specification of K-ARGUS.

---

### 1.2 The Composition Pipeline

$$\boxed{ \mathcal{P}_{\text{pipeline}} = P_1 \xrightarrow[\text{DSSE}]{O_2} P_2 \xrightarrow[N_{\text{eff}}]{\text{Cert}} P_3 \xrightarrow[\Phi(D)]{\text{Metric}} P_6 \xrightarrow[\Omega_t(A)]{\mathcal{S}_t} P_4 \xrightarrow[\text{RMBAS}]{O_4} P_5 \xrightarrow[\Phi_{\text{admit}}]{O_5} \text{Actuator} \xrightarrow[O_6]{ER_t} P_4.4 / P_6 }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             THE K-ARGUS END-TO-END COMPOSITION PIPELINE                          │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   EVIDENCE PLANE (P1, P2, P3)                                                                    │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Telemetry O0 → DSSE Attestation (P1) → Continuous Independent Support Neff (P2)          │   │
│   │ → Metric Dependency Projection Φ(D) = ⟨R_info, C_fail, U⟩ (P3)                           │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ SupportCertificate SC(q)                       │
│                                                 ▼                                                │
│   DISTRIBUTED STATE PLANE (P6)                                                                   │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Ingestion & Causal Dots → δ-CRDT Join (⊔_δ-EMVR) → 7D Freshness Φ → Byzantine Bounds     │   │
│   │ → Admissible State Set 𝒮_t → Action-Relevant Projection Ω_t(A)                           │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Ω_t(A) Action Uncertainty Set                  │
│                                                 ▼                                                │
│   COUNTERFACTUAL ANALYSIS & SELECTION PLANE (P4)                                                 │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Bounded Hybrid Robust Propagation (P4.2) → Consequence Certificate CC_A                  │   │
│   │ → Robust Multi-Objective Action Selection (P4.3) → Action Proposal O_4                   │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Proposal O_4 + Certificate ASC_A               │
│                                                 ▼                                                │
│   AUTHORIZATION & ENFORCEMENT PLANE (P5)                                                         │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Zone 3 Authority Mints Capability O_5 → Target PEP Evaluates Gate Φ_admit                │   │
│   │ → Kernel Actuator Executes Containment → Mints Enforcement Result O_6                    │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Execution Result O_6                           │
│                                                 ▼                                                │
│   CLOSED-LOOP SUPERVISION (P4.4 → P6)                                                            │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Event Triggers (T1–T10) → Receding-Horizon Postcondition Verification                    │   │
│   │ → Compensating Recovery Actions → State Telemetry Feedback to Plane 1/4                  │   │
│   └──────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Subproblem 7.1: No Unjustified Epistemic Escalation & Contextual Justification Algebra

### 2.1 The Cardinal Principle: Forbidding Unjustified Strengthening

A foundational vulnerability in multi-tier AI and distributed security systems is **epistemic escalation**:  
*A piece of evidence begins as a low-assurance, uncorroborated, or noisy observation, but through successive layers of mathematical aggregation, state reconstruction, surrogate modeling, and scoring, it is inadvertently treated as high-confidence fact.*

However, formulating this restriction as a naive monotonic decrease:
$$\text{Strength}(\text{Output}) \le \text{Strength}(\text{Input})$$
is **fundamentally incorrect and architecturally destructive**.

In distributed systems and security architectures, transformations legitimately and routinely derive stronger semantic conclusions from lower-level inputs through trusted appraisal. As established by the **IETF RATS Architecture (RFC 9334)**:
1.  An **Attester** collects raw, unverified hardware/software measurements (**Evidence**).
2.  A **Verifier** appraises this Evidence against an explicit, trusted **Appraisal Policy** and reference values to produce an **Attestation Result**.
3.  A **Relying Party** evaluates the Attestation Result against its own **Relying Party Policy** to make an authorization decision.

The resulting Attestation Result can legitimately assert semantic propositions (e.g. "Workload $X$ booted in a known-good cryptographic state") that the raw evidence (a raw TPM quote) did not assert on its own. The appraisal process legitimately creates new epistemic status through an authorized transformation.

Therefore, **P7.1 does not forbid epistemic strengthening**.  
P7.1 forbids:
$$\boxed{ \textbf{Epistemic Strengthening Without a Justified Transformation} }$$

---

### 2.2 The Two-Stage Operator: Separating Derivation ($D_C$) from Admissibility ($A_C$)

#### 2.2.1 The Foundational Separation of Concerns
The most critical architectural flaw in naive epistemic logic is attempting to use a single closure operator for both logical deduction and operational validity. Such conflation inevitably breaks when systems encounter contradictory observations, sensor revocation, stale policies, or newly arriving telemetry.

K-ARGUS establishes that **logical derivability is monotonic under fixed context, while operational admissibility is non-monotonic and defeasible**:
1.  **Derivational Closure $D_C(X)$:** Under a fixed evaluation context $C = \langle H, Z, F, Q, \Pi, \tau \rangle$, if basis $X \subseteq Y$, then $D_C(X) \subseteq D_C(Y)$. Derivations once deduced under valid rules and models remain permanent logical implications of that basis.
2.  **Admissibility Projection $A_C(Y)$:** Evaluates which derived objects in $Y$ are currently operationally usable given active operational conditions (sensor revocations, policy epoch shifts, conflict thresholds, and temporal expiration). When a sensor is revoked or a policy epoch bumps, $A_C$ dynamically evicts derived conclusions without erasing their historical derivation.

We define the **K-ARGUS Contextual Justification Operator**:
$$\boxed{ J_C(X) = A_C\left( D_C(X) \right) }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            THE TWO-STAGE EPISTEMIC ENGINE (JC = AC ∘ DC)                         │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   EVIDENTIARY BASIS X                                                                            │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Telemetry O0 → Evidence Tokens O2 → Model Inferences M → Declared Policies Π             │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │                                                │
│                                                 ▼                                                │
│   STAGE 1: DERIVATIONAL CLOSURE DC(X) (Monotone Deduction)                                       │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Derivation Calculus: Observation Intro + Rule Application + Model Inference + Promotion  │   │
│   │ Proof Objects δ = ⟨r, Inputs, Dependencies, PolicyEpoch, ModelVersion, Context⟩           │   │
│   │ Monotonic Property: X ⊆ Y ⟹ DC(X) ⊆ DC(Y) (Immutable Logical Consequence)               │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Derived Proof Objects j ∈ DC(X)                │
│                                                 ▼                                                │
│   STAGE 2: ADMISSIBILITY PROJECTION AC(Y) (Defeasible Operational Gating)                        │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Operational Filter: Upstream Revocation (xe = 0)? Policy Stale (Epoch < Epoch_now)?      │   │
│   │ Unresolved Conflict (mc > θ)? Target Incarnation Mismatch (σ ≠ σ_live)? Clock Expired?   │   │
│   │ Non-Monotonic Property: Evicts Stale/Invalid Claims: j ∉ AC(DC(X))                       │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │ Valid Operational Claims j ∈ JC(X)             │
│                                                 ▼                                                │
│   CURRENT OPERATIONAL ASSESSMENT → P4 COUNTERFACTUAL ENGINE → P5 AUTHORIZATION                   │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

#### 2.2.2 The Evaluation Context 6-Tuple ($C$)
Instead of asking "How trusted is object $x$?", K-ARGUS asks:
$$\textbf{“Which claims are justified by object } x \textbf{ under evaluation context } C\textbf{?”}$$

We define the **Evaluation Context** as a 6-tuple:
$$\boxed{ C = \langle H, Z, F, Q, \Pi, \tau \rangle }$$
where:
*   $H \in \mathcal{H}$: The specific threat or operational hypothesis under evaluation.
*   $Z \in \mathcal{Z}$: The environmental operational state (network topology, cluster deployment).
*   $F \in \mathcal{F}_{\text{threat}}$: The declared failure and threat model (e.g., $f < n/3$ Byzantine nodes).
*   $Q \in \mathcal{Q}$: The specific claim or query being answered.
*   $\Pi \in \mathbf{Policies}$: The active, cryptographically pinned appraisal policy.
*   $\tau = [t_{\text{start}}, t_{\text{exp}}]$: The temporal and freshness validity context.

#### 2.2.3 The Claim-Scoped Preorder ($\preceq_{C, q}$)
Because epistemic standing is multidimensional, two objects cannot be compared globally. We define the **Claim-Scoped Justification Preorder**:
$$\boxed{ x \preceq_{C, q} y \iff \text{Just}_C(x, q) \subseteq \text{Just}_C(y, q) }$$

*   $x \preceq_{C, q} y$ means $y$ provides at least all of the context-valid justification for claim $q$ that $x$ provides.
*   If two objects support disjoint claims (e.g., kernel process telemetry vs network flow telemetry), they are **contextually incomparable** ($x \not\preceq_{C, q} y \land y \not\preceq_{C, q} x$).
*   Global trust orderings are strictly rejected (`P7.1-02`).

---

### 2.3 The Formal K-ARGUS Claim Record & Derivation Proof Objects

#### 2.3.1 The 8-Tuple Typed Claim Record ($j$)
Every justified assertion in K-ARGUS is an explicit, typed **Claim Record**:
$$\boxed{ j = \langle \phi, \delta, \Omega, \lambda, \upsilon, \tau, \sigma, \kappa \rangle }$$
where:
1.  $\phi \in \mathcal{L}_{\text{claims}}$: Semantic proposition asserted (e.g. $\text{Compromised}(w)$).
2.  $\delta$: First-class **Derivation Proof Object** recording exactly how $\phi$ was derived.
3.  $\Omega \subseteq \mathcal{S}_t$: Compatible state scenario space (from P6.8) relevant to the claim.
4.  $\lambda = \langle \text{PolicyID}, \text{Version}, \text{ModelID}, \text{CalibrationEpoch} \rangle$: Declared appraisal policy, model, and rule lineage.
5.  $\upsilon \in \{ \mathbf{VALID}, \mathbf{SUPERSEDED}, \mathbf{INVALIDATED}, \mathbf{UNRESOLVED} \}$: Operational validity status from admissibility projection $A_C$.
6.  $\tau = [t_{\text{valid}}, t_{\text{exp}}]$: Monotonic hardware temporal validity interval/frontier.
7.  $\sigma$: Target entity incarnation UID, cgroup v2 inode, `pidfd` anchor, and namespace binding.
8.  $\kappa \in \{ \mathbf{EMPIRICAL}, \mathbf{BOUNDED}, \mathbf{CERTIFIED} \}$: Assurance qualification tier.

#### 2.3.2 Derivations as First-Class Proof Objects ($\delta$)
In K-ARGUS, provenance is not merely an uninterpreted edge in an execution trace. A derivation is an inspectable **Proof Object**:
$$\boxed{ \delta = \langle r, \text{Inputs}, \text{Dependencies}, \text{PolicyEpoch}, \text{ModelVersion}, \text{Context}, \text{Limitations} \rangle }$$
*   $r \in \Pi$: The specific deduction, appraisal, or aggregation rule applied.
*   $\text{Inputs} = \{ j_1, \dots, j_n \}$: The explicit upstream claim records justifying the deduction.
*   $\text{Dependencies}$: The material dependency closure of the derivation.
*   $\text{PolicyEpoch} / \text{ModelVersion}$: The cryptographic version of the appraisal contract.
*   $\text{Limitations}$: Explicitly declared unresolved ambiguities, missing telemetry, or assumption bounds.

#### 2.3.3 The Material Dependency Completeness Invariant
$$\boxed{ Dep(j) \supseteq Dep(\delta) \cup Dep(\lambda) \cup Dep(\Omega) \cup Dep(\sigma) }$$
A security-relevant claim record **must never conceal or omit a material dependency** used in its derivation (`P7.1-10`). Any component attempting to assert a derived claim without publishing its complete dependency closure is rejected as an unverified assertion.

---

### 2.4 Provenance Representation: Primary DAG with Subordinate Semirings

K-ARGUS establishes an authoritative architectural hierarchy for provenance tracking:
$$\boxed{ \textbf{Authoritative Provenance DAG} \;\; \xrightarrow{\text{Algebraic Projection}} \;\; \textbf{Lineage Polynomial } \text{PosBool}[X_E, X_M, X_\Pi] }$$

1.  **The Provenance DAG as Primary Historical Truth:**  
    The cryptographic DAG of evidence objects, rule applications, and promotion certificates forms the non-repudiable audit ledger. It records full contextual metadata: temporal intervals, target incarnation UIDs, policy epochs, and qualification tiers.
2.  **The Subordinate Semiring Projection ($\text{PosBool}$):**  
    For real-time dependency analysis, algebraic minimization, and invalidation testing, the DAG is projected into the Positive Boolean Semiring $\text{PosBool}[X]$ (Green et al.):
    $$\mathcal{P}_{\text{claim}}(X) = \sum_{p \in \text{Paths}} \prod_{e \in p} x_e$$
    where addition ($+$) represents alternative independent derivation paths, and multiplication ($\cdot$) represents joint necessary conditions.
3.  **Why Semirings Cannot Serve as Master Semantics:**  
    Classical semiring provenance cannot express target incarnation invalidation, temporal horizons, Byzantine conflict states, or capability attenuation. Thus, semirings serve as **algebraic projection tools**, while the DAG remains the master semantic substrate.

---

### 2.5 The Derivation Calculus ($X \vdash_C j$)

We define the derivation calculus through four formal inference rule classes:

$$\boxed{ \text{Rule 1 (Observation Introduction):} \quad \frac{ e \in X \quad \text{ValidObs}_C(e) }{ X \vdash_C j_e } }$$
Converts an admitted, DSSE-verified evidence token $e$ into a base claim record $j_e$. Valid observation does not imply ultimate physical truth (`P7.1-11`), but introduces it as an admissible empirical premise.

$$\boxed{ \text{Rule 2 (Rule Application):} \quad \frac{ X \vdash_C j_1, \dots, j_n \quad r \in \Pi_C \quad Pre_r(j_1, \dots, j_n, C) }{ X \vdash_C r(j_1, \dots, j_n) } }$$
Deduces a new claim through an approved appraisal or aggregation rule $r \in \Pi_C$. The output proof object records $\delta = r(j_1, \dots, j_n)$ and preserves strict dependency tracking.

$$\boxed{ \text{Rule 3 (Model-Based Inference):} \quad \frac{ X \vdash_C j_1, \dots, j_n \quad M_C \quad \text{ModelPre}(M_C, C) }{ X \vdash_C M_C(j_1, \dots, j_n) } }$$
Applies an approved analytical or ML model $M_C$. The resulting claim is explicitly qualified as model-derived ($M : \phi$), ensuring that surrogate predictions **can never masquerade as observed physical facts** (`P7.1-11`).

$$\boxed{ \text{Rule 4 (Explicit Promotion):} \quad \frac{ X \vdash_C j \quad PC \quad \text{ValidPromotion}(PC, C) }{ X \vdash_C \text{Promote}_{PC}(j) } }$$
Elevates semantic standing through an authorized Promotion Certificate ($PC$). The output claim inherits all explicit constraints, bounds, and limitations of the certificate.

#### Non-Escalation Conditions:
*   **Representational Transformations ($T_{\text{rep}}$):** Serialization, caching, gossip transport, and format conversions satisfy:
    $$\boxed{ D_C(T_{\text{rep}}(X)) \subseteq \text{Rep}_C(D_C(X)) }$$
    where $\text{Rep}_C$ alters representation only and creates zero new semantic claims (`P7.1-05`).
*   **Derivational Transformations ($T_{\text{deriv}}$):** Appraisal, state reconstruction, and consequence simulation satisfy:
    $$\boxed{ D_C(T_{\text{deriv}}(X)) \subseteq Cl_C(X, \; \Pi_C, \; M_C) }$$
    where $Cl_C$ is the sound deductive closure under declared policies and models (`P7.1-01`).

---

### 2.6 Promotion Certificates ($PC$) & Anti-Inheritance Boundaries

Any derivational transformation that elevates semantic standing must emit a signed **Promotion Certificate**:
$$\boxed{ PC = \langle id, \text{Rule}, \text{Inputs}, \text{Policy}, \text{Model}, \text{Issuer}, \text{Context}, \text{Scope}, \text{Freshness}, \text{Validity}, \text{Limitations} \rangle }$$

*   **Mandatory `Inputs` Binding:** A downstream consumer cannot rely on an asserted label; it must verify the exact upstream claim records in `Inputs`. This eliminates **implicit appraisal inheritance**.
*   **Contextual Non-Transitivity:** $\text{Valid}(PC, H_1) \not\implies \text{Valid}(PC, H_2)$. A certificate proving suspicion under threat hypothesis $H_1$ cannot be reused to assert container termination under containment hypothesis $H_2$ (`P7.1-07`).
*   **Scope Non-Expansion:** $\sigma_{\text{out}} \subseteq \sigma_{\text{in}}$. Evidence regarding thread $T_1$ cannot be promoted to claim compromise of all host workloads (`P7.1-09`).
*   **Freshness Monotonic Expiration:** $\tau_{\text{out}} \le \min_{e \in \text{Inputs}} \tau_e$. Stale evidence cannot be refreshed by repackaging or transport (`P7.1-08`).
*   **Replication Non-Escalation:** Replicating an evidence object across $N$ peers preserves identity: $D_C(E^{(1)}) = \dots = D_C(E^{(N)}) = D_C(E)$. Replicas do not multiply $N_{\text{eff}}$ (`P7.1-04`).

---

### 2.7 Abstract Interpretation for Uncertainty & Separation from Justification

#### 2.7.1 Galois Connection for Scenario Spaces
To guarantee computational tractability during state reconstruction (P6.8) and bound propagation (P4.2), K-ARGUS models uncertainty propagation via **Abstract Interpretation** (Cousot & Cousot):
$$\mathcal{C} \underset{\alpha}{\overset{\gamma}{\rightleftarrows}} \widehat{\mathcal{C}}$$
where $\mathcal{C} = \mathcal{P}(\mathcal{S}_t)$ is the concrete set of admissible system states, and $\widehat{\mathcal{C}} = \mathcal{L}_{\text{box}}$ is the abstract interval domain.

The soundness guarantee across any operational transformation $T$ is:
$$\boxed{ T(\gamma(\hat{x})) \subseteq \gamma(\widehat{T}(\hat{x})) }$$
Every state transformation performed by the pipeline over-approximates all concrete physical trajectories, ensuring that worst-case availability harms and security risks are never underestimated.

#### 2.7.2 Fundamental Theorem: Justification Strength $\neq$ Uncertainty Size
$$\boxed{ \textbf{Theorem 7.1-A (Orthogonality of Justification and Uncertainty)} }$$
$$\forall j_1, j_2 \in \mathcal{J}: \quad \left( \text{Depth}(\delta_1) > \text{Depth}(\delta_2) \;\not\Longleftrightarrow\; \text{Vol}(\Omega_1) < \text{Vol}(\Omega_2) \right)$$

*   A claim may possess **impeccable cryptographic provenance** ($\delta$ verified by hardware TPM) but exhibit **massive scenario uncertainty** ($\text{Vol}(\Omega) \gg 0$ due to network delays or missing sensor channels).
*   Conversely, an ML surrogate model may emit a **point-estimate prediction** ($\text{Vol}(\Omega) \approx 0$) with **weak epistemic justification** ($\delta$ derived from uncorroborated peer gossip).
*   Collapsing justification and uncertainty into a single scalar trust value is mathematically defective. Transformations must preserve uncertainty semantics rather than silently laundering ambiguity into confidence.

---

### 2.8 The Admissibility Layer ($A_C$): Support Environments, Paraconsistent Projection, and Adapted ATMS Semantics

#### 2.8.1 The Paradigm Shift: Support vs Admissibility
K-ARGUS establishes a foundational architectural principle:
$$\boxed{ \textbf{K-ARGUS Does Not Resolve Conflicting Claims into a Single "Truth"} }$$

In an asynchronous, partially observable distributed system subject to Byzantine actors, two authentic, cryptographically valid, independently generated observations may assert contradictory propositions:
$$E_a \Longrightarrow q \quad (\text{Peer } A \text{ reports workload is malicious}) \qquad \text{and} \qquad E_b \Longrightarrow \neg q \quad (\text{Peer } B \text{ reports workload is nominal})$$

A naive security system attempts to immediately "restore consistency" by choosing a winner and deleting the other. In Byzantine environments, this is fatal: an attacker can induce the engine to discard genuine alarms.

Instead, drawing inspiration from **Assumption-Based Truth Maintenance Systems (ATMS)** (de Kleer 1986) and **Paraconsistent Logic** (da Costa, Belnap), K-ARGUS separates logical support from operational admissibility:
*   $\mathsf{Supp}_C(q)$: The set of all valid derivations supporting claim $q$.
*   $\mathsf{Adm}_C(d)$: A dynamic predicate determining whether derivation $d$ is currently admissible in context $C$.

We define the active operational justification of claim $q$:
$$\boxed{ J_C(q) = \{ d \in \mathsf{Supp}_C(q) \mid \mathsf{Adm}_C(d) = \mathbf{TRUE} \} }$$

The engine does not assert "$q$ is true"; it asserts:
$$\textbf{“There currently exist these admissible derivations for } q \textbf{ and these for } \neg q\textbf{.”}$$

---

#### 2.8.2 Support Environments ($Env(d)$) and Rich Basis Elements
Every derivation $d$ carries its explicit **Support Environment** $Env(d)$:
$$\boxed{ Env(d) = \{ b_1, b_2, \dots, b_n \} }$$
where each $b_i$ is a structured basis element:
$$b_i = \langle \text{ID}, \text{Kind}, \text{Scope}, \text{Generation}, \text{Validity}, \text{Lineage}, \text{Role} \rangle$$
spanning:
1.  **Evidence IDs:** Specific DSSE-signed telemetry tokens ($O_2$).
2.  **Policy Lineage:** Pinned appraisal policy ID and epoch ($\Pi_{\text{containment}}, \text{Epoch}_7$).
3.  **Model Lineage:** Analytical surrogate model version ($M_{12}$).
4.  **Target Incarnation Binding:** Live kernel incarnation UID, `pidfd`, and cgroup inode.
5.  **Freshness Constraints:** Hardware monotonic validity intervals $\tau$.
6.  **Dependence Assumptions:** Scoped independence certificates $SC(q)$.

When an upstream basis item $b_k$ becomes invalid (e.g. sensor quarantined, $x_{b_k} \to 0$):
*   Only derivations containing $b_k$ in their environment are affected: $\mathsf{Adm}_C(d) = \mathbf{FALSE}$.
*   If an alternative derivation $d_2$ exists such that $b_k \notin Env(d_2)$, then $d_2$ survives:
    $$\mathsf{Supp}_C(q) = \{ d_1, d_2 \}, \quad b_k \in Env(d_1), \; b_k \notin Env(d_2) \implies J_C'(q) = \{ d_2 \}$$
*   **Minimal Invalidation Propagation:** The conclusion does not disappear merely because one derivation failed (`P7.1-22`).
*   **Audit Preservation:** Historical derivation remains permanently recorded in the immutable audit ledger; invalidation alters current operational usability only (`P7.1-14`).

---

#### 2.8.3 The Three Disjoint Graphs: Derivation, Dependency, and Incompatibility
A common error in provenance systems is conflating computational lineage with dependency and physical conflict. K-ARGUS maintains three strictly distinct graph structures:
$$\boxed{ \mathcal{G}_{\text{derivation}} \;\neq\; \mathcal{G}_{\text{material\_dep}} \;\neq\; \mathcal{G}_{\text{incompatible}} }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            THE THREE DISJOINT SYSTEM GRAPHS                                      │
├───────────────────────┬─────────────────────────────────┬────────────────────────────────────────┤
│ Graph Structure       │ Formal Domain                   │ Operational Semantics                  │
├───────────────────────┼─────────────────────────────────┼────────────────────────────────────────┤
│ 1. Derivation Graph   │ D: (Basis, Rules) → Claim       │ Historical Proof Object: How was this  │
│    (𝒢_deriv)          │ Edges: Inference rule steps r   │ proposition computed from inputs?      │
├───────────────────────┼─────────────────────────────────┼────────────────────────────────────────┤
│ 2. Material Dependency│ M: Claim → Basis Items          │ Operational Liveness: Which objects    │
│    Graph (𝒢_dep)      │ Edges: Material assumptions b   │ must remain valid for usability?       │
├───────────────────────┼─────────────────────────────────┼────────────────────────────────────────┤
│ 3. Incompatibility    │ K: Set of assumption subsets    │ Physical Impossibility (Nogoods):      │
│    Graph (𝒢_incomp)   │ Edges: Mutually exclusive bases │ Which combinations cannot co-exist?    │
└───────────────────────┴─────────────────────────────────┴────────────────────────────────────────┘
```

---

#### 2.8.4 Decoupling Incompatibility from Claim Contradiction
In classical ATMS, inconsistent environments are termed *nogoods* and removed from labels. In K-ARGUS, we establish a critical distinction:
$$\boxed{ \textbf{Nogood } (\text{Logically Impossible Environment}) \;\neq\; \textbf{Contradiction } (\text{Conflicting Observations}) }$$

1.  **Environment Incompatibility ($\mathsf{Incompatible}_C(E)$ — True Nogood):**  
    An environment is incompatible if its assumptions are physically or logically mutually exclusive under the domain model.
    $$\text{Example: } E = \{ \text{TargetGeneration}=44, \; \text{TargetGeneration}=45 \} \quad \text{for a single container incarnation}$$
    Incompatible environments are strictly excluded from the support space (`P7.1-31`).
2.  **Claim Contradiction ($\mathsf{Contradictory}(q, \neg q)$):**  
    Derivations supporting contradictory claims ($d_1 \Rightarrow q$ and $d_2 \Rightarrow \neg q$) do **not** make their underlying environments nogoods (`P7.1-30`). Both derivations remain admissible in the support space, and the contradiction is exposed to downstream decision engines as an explicit conflict state.

---

#### 2.8.5 Minimal Support Antichains ($\mathcal{L}_C(q)$)
To prevent combinatorial explosion of redundant proof paths, the support label $\mathcal{L}_C(q)$ is defined as the **subset-minimal antichain** of supporting environments:
$$\boxed{ \mathcal{L}_C(q) = \operatorname{Min}_{\subseteq} \left\{ Env(d) \mid d \in \mathsf{Supp}_C(q) \land \mathsf{Adm}_C(d) = \mathbf{TRUE} \right\} }$$

*   **Redundancy Pruning:** If $E_1 \subset E_2$ and both support $q$, environment $E_2$ is pruned: $E_2$ adds unnecessary dependencies without increasing deductive power (`P7.1-32`).
*   **Antichain Property:** $\forall E_i, E_j \in \mathcal{L}_C(q), \; E_i \not\subset E_j \land E_j \not\subset E_i$.

---

#### 2.8.6 Bounded Computation & Sound Partiality
Generating complete minimal support labels is NP-hard in the general case (equivalent to minimal hitting set problems). High-consequence security systems must respect strict execution budgets ($\Delta t \le 100\text{ ms}$).

K-ARGUS establishes a formal **Three-Tier Support Status**:
1.  **Complete Support ($L^*(q)$):** The complete set of all minimal support environments has been fully enumerated.
2.  **Sound Partial Support ($\widehat{L}(q)$):** An enumerated subset of valid minimal supports: $\widehat{L}(q) \subseteq L^*(q)$. Every reported environment is sound, but additional unenumerated paths may exist.
3.  **Compute-Limited / Unknown:** Computational budget exhausted before certifying soundness. Emits `UNKNOWN` $\to$ `SAFE_HOLD`.

$$\boxed{ \textbf{The Sound Partiality Invariant (P7.1-29)} }$$
$$\widehat{L}(q) \subseteq L^*(q) \qquad \text{and} \qquad \left( \widehat{L}(q) = \emptyset \;\not\Longrightarrow\; L^*(q) = \emptyset \right)$$
Incomplete computation can reduce completeness, but must **never compromise soundness**. Running out of solver time cannot be interpreted as evidence that no threat exists!

---

#### 2.8.7 The 8-Predicate Admissibility Decomposition ($Adm_C(d)$)
The operational admissibility of any derivation $d$ is evaluated as a strict conjunction of eight domain predicates:

$$\boxed{ Adm_C(d) = Auth_d \land Fresh_d \land Scope_d \land Id_d \land Policy_d \land Model_d \land Dep_d \land Conflict_d }$$

1.  **$Auth_d$ (Authorized Mechanism):** The rule $r$ or issuer of $d$ is licensed within active cryptographic trust anchors.
2.  **$Fresh_d$ (Temporal Validity):** Hardware monotonic clock $t_{\text{mono}} \in \tau_d$; no expired telemetry.
3.  **$Scope_d$ (Environmental Scope):** Target entity matches active cluster namespace and node topology.
4.  **$Id_d$ (Kernel Identity Binding):** Live kernel anchors (`pidfd`, statx birth time, cgroup inode) match ground truth.
5.  **$Policy_d$ (Policy Epoch Match):** $\text{Epoch}(\lambda) = \text{Epoch}_{\text{active}}$; stale policy derivations evicted.
6.  **$Model_d$ (Model Validity):** Surrogate models remain within declared error calibration boundaries ($|\hat{Y} - Y| \le \delta$).
7.  **$Dep_d$ (Material Liveness):** Upstream evidence variable evaluation in the lineage polynomial is non-zero ($\mathcal{P}_d \neq 0$).
8.  **$Conflict_d$ (Conflict Immunity):** Derivation is not subordinated by an authorized policy-bound priority rule.

---

#### 2.8.8 Paraconsistent Operational Claim Projection ($Proj_C(q)$)
For any security-relevant proposition $q$, we define the directional support indicators:
$$S_C^+(q) = \begin{cases} 1 & \text{if } \exists d \in \mathsf{Supp}_C(q) \text{ s.t. } Adm_C(d) = \mathbf{TRUE} \\ 0 & \text{otherwise} \end{cases}$$
$$S_C^-(q) = \begin{cases} 1 & \text{if } \exists d \in \mathsf{Supp}_C(\neg q) \text{ s.t. } Adm_C(d) = \mathbf{TRUE} \\ 0 & \text{otherwise} \end{cases}$$

The operational status of claim $q$ is the paraconsistent pair:
$$\boxed{ Status_C(q) = \left( S_C^+(q), \; S_C^-(q) \right) \in \{ (0,0), (1,0), (0,1), (1,1) \} }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            PARACONSISTENT OPERATIONAL PROJECTION MATRIX                          │
├──────────────┬──────────────────┬─────────────────────────────────┬──────────────────────────────┤
│ Status Pair  │ Semantic State   │ Operational Interpretation      │ Permitted Autonomous Action  │
├──────────────┼──────────────────┼─────────────────────────────────┼──────────────────────────────┤
│ (0, 0)       │ UNKNOWN          │ Absence of Admissible Support   │ FORBIDDEN → Epistemic Probe  │
│              │ (Incomplete)     │ (Missing, Stale, Partitioned)   │ (Absence ≠ Benign Health!)   │
├──────────────┼──────────────────┼─────────────────────────────────┼──────────────────────────────┤
│ (1, 0)       │ SUPPORTED        │ Uncontradicted Evidence of Harm │ Full Autonomous Eligibility  │
│              │                  │ (Candidate for Containment)     │ (Subject to P4 Consequence)  │
├──────────────┼──────────────────┼─────────────────────────────────┼──────────────────────────────┤
│ (0, 1)       │ REFUTED          │ Uncontradicted Evidence of Norm │ Containment FORBIDDEN        │
│              │                  │ (Nominal Health Certified)      │ (Maintain Baseline Service)  │
├──────────────┼──────────────────┼─────────────────────────────────┼──────────────────────────────┤
│ (1, 1)       │ CONFLICTING      │ Admissible Contradiction        │ Autonomous E3/E4/E5 FORBIDDEN│
│              │ (Belnap Both)    │ (Sensors Disagree / Byzantine)  │ → SAFE_HOLD / ESCALATE       │
└──────────────┴──────────────────┴─────────────────────────────────┴──────────────────────────────┘
```

The master operational projection record emitted to downstream decision engines is:
$$\boxed{ Proj_C(q) = \left\langle \mathcal{L}_C(q), \; \mathcal{L}_C(\neg q), \; Complete_C(q), \; Conflict_C(q) \right\rangle }$$

*   **Absence Is Not Negation (`P7.1-23`):** $Status_C(q) = (0,0)$ must never be interpreted as $\neg q$. Absence of telemetry indicates network fog, crash, or silence—not nominal health.
*   **Explicit Negative Support Required (`P7.1-24`):** Support for $\neg q$ requires an explicit derivation proof object; it cannot arise from the mere failure to observe $q$.
*   **Policy-Bound Priorities (`P7.1-25`):** Rule precedence $r_1 \succ r_2$ must stem from an authorized, cryptographically versioned policy source $\text{AuthorizedPriority}_C(r_1, r_2, \pi)$.

---

#### 2.8.9 Well-Founded Security Support & Anti-Circularity
In security inference, self-referential justification loops represent a critical vulnerability:
$$A \Longrightarrow B \quad \text{and} \quad B \Longrightarrow A$$
If accepted naively, an engine could conclude $A$ solely from $A$ via circular reasoning.

K-ARGUS enforces **Well-Founded Derivation Grounding** (`P7.1-33`):
$$\boxed{ Cycle \;\neq\; Proof }$$
Every admissible security derivation $d$ must ground in a finite base of verified non-derived observations ($X_{\text{base}} \subset O_0$), or satisfy an explicitly authorized, monotonic fixed-point policy. Circular derivation loops evaluate to nil in the lineage polynomial and contribute zero support mass.

---

#### 2.8.10 Orthogonality of Support Environments and Scenario Spaces
$$\boxed{ \textbf{Support Environment } Env(d) \;\;\neq\;\; \textbf{Action Scenario Space } \Omega(d) }$$
*   $Env(d)$ answers: *"What specific evidence, policies, and models must be assumed for this derivation to be valid?"*
*   $\Omega(d)$ answers: *"What set of concrete physical system states and adversarial choices remain compatible with this derivation?"*
*   A derivation may have a compact, singular support environment $Env(d) = \{ E_1 \}$ while exhibiting a vast, uncertain scenario space $\text{Vol}(\Omega) \gg 0$ due to unobserved downstream dependency paths (`P7.1-34`).

---

#### 2.8.11 Decoupling Support Disjointness from Evidentiary Independence
$$\boxed{ Env(d_1) \cap Env(d_2) = \emptyset \;\not\Longrightarrow\; \text{Independent}(d_1, d_2) }$$
Two derivations may possess completely disjoint syntactic support environments ($Env(d_1) = \{ \text{Sensor}_A \}$, $Env(d_2) = \{ \text{Sensor}_B \}$), yet share a common-cause physical network tap, upstream time source, or hypervisor host.

P7 strictly preserves the distinctness of support environments, but **delegates continuous evidentiary independence evaluation entirely to P2/P3 ($N_{\text{eff}}$)** (`P7.1-35`). P7 never manufactures statistical independence from graph separation.

---

#### 2.8.12 Formal Soundness & Bounded Completeness Theorems

$$\boxed{ \textbf{Theorem 7.1-F (P7.1 Soundness of Admissible Support)} }$$
$$\forall q \in \mathcal{Q}, \; \forall E \in \mathcal{L}_C(q): \quad E \models_C q$$
*Proof.* Every environment $E \in \mathcal{L}_C(q)$ is generated through the finite application of inference Rules 1–4, where each rule is proven sound under declared appraisal policy $\Pi_C$, every model $M_C$ satisfies its contract, and the admissibility predicate $Adm_C(E)$ certifies active operational validity. Therefore, every reported environment is genuinely sufficient to derive $q$. $\blacksquare$

$$\boxed{ \textbf{Theorem 7.1-G (P7.1 Bounded Completeness & Sound Partiality)} }$$
$$\begin{aligned}
ComputeComplete_C(q) = \mathbf{TRUE} &\implies \mathcal{L}_C(q) = MinimalSupport_C(q) \\
ComputeComplete_C(q) = \mathbf{FALSE} &\implies \widehat{\mathcal{L}}_C(q) \subseteq MinimalSupport_C(q) \quad \land \quad \left( \widehat{\mathcal{L}}_C(q) = \emptyset \;\not\implies\; MinimalSupport_C(q) = \emptyset \right)
\end{aligned}$$
*Proof.* When combinatorial resource bounds $\mathcal{B}$ are exceeded, the engine halts enumeration and flags $ComputeComplete = \mathbf{FALSE}$. Soundness guarantees that all emitted environments belong to the minimal support set. The fail-closed status gate maps non-certified completeness to `UNKNOWN`, preventing computational exhaustion attacks from disabling security containment. $\blacksquare$

---

#### 2.8.13 Formal Structure of Support Environments & The P2/P3 Evidentiary Interface

To eliminate syntactic ambiguity and prevent conflation with downstream continuous metrics, every support environment $E \in \mathcal{L}_C(q)$ is formally defined as a set of structured basis items:
$$\boxed{ E = \{ b_1, b_2, \dots, b_m \} }$$
where each $b_k$ is a typed 7-tuple:
$$\boxed{ b_k = \langle \text{id}_k, \; \text{kind}_k, \; \text{scope}_k, \; \text{generation}_k, \; \tau_k, \; \text{lineage}_k, \; \text{role}_k \rangle }$$
with domains:
1.  **$\text{id}_k \in \mathcal{I}$:** Globally unique cryptographic identifier (e.g., SHA-256 digest of signed DSSE envelope or model manifest).
2.  **$\text{kind}_k \in \{ \text{Observation}, \text{PolicyEpoch}, \text{ModelContract}, \text{TargetIncarnation}, \text{IndependenceCert}, \text{ExplicitAssumption} \}$:** Typed category of the basis item.
3.  **$\text{scope}_k = \langle \text{ClusterID}, \text{NodeID}, \text{Namespace}, \text{PodUID} \rangle$:** Spatial execution boundary over which $b_k$ is licensed.
4.  **$\text{generation}_k \in \mathbb{N}$:** Monotonic incarnation epoch of the monitored workload entity.
5.  **$\tau_k = [t_{\text{start}}, t_{\text{end}}] \subset \mathbb{R}^+$:** Hardware-clock validity interval outside of which $b_k$ transitions to `STALE`.
6.  **$\text{lineage}_k \in \mathcal{P}_{\text{prov}}$:** Positional Boolean polynomial in $\text{PosBool}[X_E, X_M, X_\Pi]$ representing the item's upstream provenance.
7.  **$\text{role}_k \in \{ \text{BasisEvidence}, \text{SurrogatePrior}, \text{AppraisalRule}, \text{QuorumAnchor} \}$:** Functional role played in the derivation graph.

##### Coupling with P2/P3 Without Semantic Duplication
K-ARGUS strictly partitions responsibility between the discrete epistemic structure (P7) and continuous evidentiary metrics (P2/P3):
$$\boxed{ \begin{aligned}
\textbf{P7 Responsibilities:} &\quad \text{Preserves discrete derivation DAG } \mathcal{G}_{\text{deriv}}, \text{ minimal antichains } \mathcal{L}_C(q), \text{ and } Status_C(q) \\
\textbf{P2/P3 Responsibilities:} &\quad \text{Evaluates quantitative independence } N_{\text{eff}}, \text{ failure diversity } N_{\text{div}}^{\text{fail}}, \text{ and metric projection } \Phi(D)
\end{aligned} }$$

*   **Attachment Protocol:** Each support environment $E_i \in \mathcal{L}_C(q)$ is annotated with its scenario compatibility set $\Omega(E_i) \subseteq \mathcal{S}_t$ and its P2 continuous independence certificate $SC(E_i)$.
*   **No Synthetic Independence:** P7 never infers statistical independence from disjoint environments ($Env(d_1) \cap Env(d_2) = \emptyset \not\implies \text{Independent}(d_1, d_2)$).
*   **Delegated Belief Evaluation:** Downstream consequence simulators (P4) query P3 with the tuple $\langle q, \mathcal{L}_C(q), \mathcal{L}_C(\neg q) \rangle$. P3 computes the effective support strength:
    $$Support(q \mid \mathcal{L}_C(q)) = f_{\text{P3}}\left( \bigcup_{E \in \mathcal{L}_C(q)} \Omega(E), \; N_{\text{eff}}(\mathcal{L}_C(q)) \right)$$
    P7 neither duplicates the calculation of $N_{\text{eff}}$ nor collapses multiple environments into a scalar probability.

---

#### 2.8.14 End-to-End Transformation Composition Law & Inductive Soundness Theorem

Every stage in the K-ARGUS reasoning and enforcement pipeline is a state transformation $T_i$ operating on the 5-tuple epistemic state:
$$\boxed{ T_i: (\mathcal{L}_i, \Omega_i, \sigma_i, \tau_i, \Pi_i) \longrightarrow (\mathcal{L}_{i+1}, \Omega_{i+1}, \sigma_{i+1}, \tau_{i+1}, \Pi_{i+1}) }$$
where $\mathcal{L}$ is the support antichain, $\Omega$ is the scenario space, $\sigma$ is the target scope, $\tau$ is the temporal horizon, and $\Pi$ is the active policy epoch.

##### Four Necessary and Sufficient Composition Conditions
A sequence of transformations $T_1, T_2, \dots, T_n$ preserves end-to-end operational soundness if and only if every adjacent pair $(T_k, T_{k+1})$ satisfies:
1.  **Context Precondition Compatibility:**  
    $$Assume(T_{k+1}) \subseteq Produce(T_k) \cap Preserve(T_k)$$
    The inputs required by stage $k+1$ are guaranteed to be produced or preserved by stage $k$.
2.  **Scope Monotonic Non-Expansion (Spatial Confinement):**  
    $$\sigma_{k+1} \subseteq \sigma_k$$
    No downstream transformation can expand the blast radius or authority scope beyond its upstream inputs (`P7.1-09`).
3.  **Freshness Monotonic Intersection (Temporal Confinement):**  
    $$\tau_{k+1} \subseteq \tau_k \quad \iff \quad [t_{\text{start}}^{k+1}, t_{\text{end}}^{k+1}] \subseteq [t_{\text{start}}^k, t_{\text{end}}^k]$$
    A derived conclusion cannot outlive the earliest expiration of its supporting basis items (`P7.1-08`).
4.  **Uncertainty Over-Approximation Soundness (Abstract Interpretation Preservation):**  
    $$T_k(\gamma(\hat{x})) \subseteq \gamma(\widehat{T}_k(\hat{x}))$$
    The concrete physical states under transformation are strictly over-approximated by the abstract scenario set, preventing optimistic risk omission (`P7.1-21`, `P7.1-36`).

$$\boxed{ \textbf{Theorem 7.1-H (Inductive Soundness Preservation under Pipeline Composition)} }$$
$$\left( \bigwedge_{k=1}^n \text{Sound}(T_k) \quad \land \quad \bigwedge_{k=1}^{n-1} \text{Compatible}(T_k, T_{k+1}) \right) \;\Longrightarrow\; \text{Sound}\left( T_n \circ T_{n-1} \circ \dots \circ T_1 \right)$$

*Proof by Mathematical Induction on Pipeline Length $n$:*
*   **Base Case ($n = 1$):** By premise, $T_1$ satisfies $\text{Sound}(T_1)$ under its appraisal contract $\Pi_1$. Every emitted environment in $\mathcal{L}_1(q)$ satisfies $E \models_C q$ (Theorem 7.1-F). The base case holds trivially.
*   **Inductive Hypothesis ($n = m$):** Assume that the composite transformation $\mathcal{T}_m = T_m \circ \dots \circ T_1$ is sound: $\forall q \in \mathcal{Q}, \; \forall E \in \mathcal{L}_m(q): E \models_C q$, with scope $\sigma_m \subseteq \sigma_1$, temporal window $\tau_m \subseteq \tau_1$, and conservative scenario bound $\Omega_m \supseteq \text{TrueScenarios}$.
*   **Inductive Step ($n = m + 1$):** Consider $\mathcal{T}_{m+1} = T_{m+1} \circ \mathcal{T}_m$.
    1.  By Condition 1 ($\text{Compatible}(T_m, T_{m+1})$), the precondition $Assume(T_{m+1})$ is satisfied by the guaranteed outputs of $\mathcal{T}_m$.
    2.  By Condition 2 and 3, $\sigma_{m+1} \subseteq \sigma_m \subseteq \sigma_1$ and $\tau_{m+1} \subseteq \tau_m \subseteq \tau_1$. Thus, spatial and temporal confinement hold transitively.
    3.  By Condition 4, $\mathcal{T}_{m+1}$ preserves abstract interpretation sound over-approximation: no physical threat scenarios are discarded.
    4.  By Theorem 7.1-F and the soundness of $T_{m+1}$, every newly derived environment $E_{m+1} \in \mathcal{L}_{m+1}(q)$ is derived through valid rules from environments $E_m \in \mathcal{L}_m(q')$. Since each $E_m$ is sound by the inductive hypothesis and Rule application preserves validity (Theorem 7.1-A), $E_{m+1} \models_C q$.
    5.  Therefore, $\mathcal{T}_{m+1}$ is sound. By induction, the composition of any finite sequence of sound, compatible transformations is universally sound. $\blacksquare$

---

### 2.9 Transformation Semantic Effect Types & Security Signatures

K-ARGUS classifies every architectural transformation into a typed **Semantic Effect**:
$$\boxed{ T: \mathsf{Effect} \quad \text{where} \quad \mathsf{Effect} \in \{ \text{Replicate}, \text{Normalize}, \text{Aggregate}, \text{Infer}, \text{Promote}, \text{Invalidate}, \text{RestrictScope}, \text{Authorize}, \text{Execute} \} }$$

Every transformation is governed by a formal **Security Signature**:
$$\boxed{ \Sigma_T = (\Delta_E, \Delta_U, \Delta_S, \Delta_F, \Delta_A) }$$
where:
*   $\Delta_E \in \{ -, 0, + \}$: Epistemic justification effect (gain, preserve, or drop).
*   $\Delta_U \in \{ \text{expand}, \text{preserve}, \text{shrink} \}$: Uncertainty scenario effect.
*   $\Delta_S \in \{ \text{narrow}, \text{preserve}, \text{expand} \}$: Scope and target applicability effect.
*   $\Delta_F \in \{ \le, \equiv \}$: Freshness and temporal horizon effect.
*   $\Delta_A \in \{ 0, \text{attenuate}, + \}$: Authority effect.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            TRANSFORMATION SECURITY SIGNATURE REGISTRY                            │
├───────────────────────┬───────────────┬───────────────┬───────────────┬──────────────┬───────────┤
│ Transformation Effect │ Epistemic ΔE  │ Uncertainty ΔU│ Scope ΔS      │ Freshness ΔF │ Authority │
├───────────────────────┼───────────────┼───────────────┼───────────────┼──────────────┼───────────┤
│ Replicate (T_rep)     │ 0 (Invariant) │ preserve      │ preserve      │ ≤ (Monotone) │ 0 (None)  │
│ Normalize / Serialize │ 0 (Invariant) │ preserve      │ preserve      │ ≤ (Monotone) │ 0 (None)  │
│ Aggregate Evidence    │ + (If Indep.) │ shrink        │ preserve      │ ≤ (Monotone) │ 0 (None)  │
│ Infer (Model/Rule)    │ + (Derived)   │ transform     │ preserve      │ ≤ (Monotone) │ 0 (None)  │
│ Promote (PC)          │ + (Certified) │ bounded       │ preserve      │ ≤ (Monotone) │ 0 (None)  │
│ Invalidate            │ - (Evicted)   │ expand        │ preserve      │ ≤ (Monotone) │ 0 (None)  │
│ RestrictScope         │ 0 (Preserved) │ preserve      │ narrow        │ ≤ (Monotone) │ 0 (None)  │
│ Authorize (Zone 3)    │ 0 (Epistemic) │ preserve      │ bounded       │ ≤ (Monotone) │ + (Mint)  │
│ Execute (Target PEP)  │ 0 (Epistemic) │ preserve      │ target-pinned │ ≤ (Monotone) │ attenuate │
└───────────────────────┴───────────────┴───────────────┴───────────────┴──────────────┴───────────┘
```

---

### 2.10 The Two-Plane Architecture: Decoupling Justification from Authority

K-ARGUS establishes strict **Two-Plane Separation**:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            THE TWO-PLANE DECOUPLED ARCHITECTURE                                  │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   EPISTEMIC PLANE (Zone 1 & Zone 2)                                                              │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Telemetry O0 → Evidence O2 → State Reconstruction 𝒮t → Action Uncertainty Ωt             │   │
│   │ → Consequence Bounds (P4.2) → Action Proposal O4                                         │   │
│   │ Governed by: Contextual Justification Preorder (x ⪯C,q y ⟺ JustC(x,q) ⊆ JustC(y,q))       │   │
│   └─────────────────────────────────────────────┬────────────────────────────────────────────┘   │
│                                                 │                                                │
│                                                 │ Strict Cryptographic Bridge                    │
│                                                 │ Policy-Gated Authorization Request             │
│                                                 ▼                                                │
│   AUTHORITY PLANE (Zone 3 & Target PEP)                                                          │
│   ┌──────────────────────────────────────────────────────────────────────────────────────────┐   │
│   │ Zone 3 Root Key → Capability Minting O5 → Attenuation Lattice ↓O5                        │   │
│   │ → Target PEP Admission Φadmit → Kernel Actuator Enforcement O6                           │   │
│   │ Governed by: Capability Attenuation Lattice (a ⪯A b ⟺ Perm(a) ⊆ Perm(b))                 │   │
│   └──────────────────────────────────────────────────────────────────────────────────────────┘   │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

$$\boxed{ \textbf{Theorem 7.1-B (Plane Separation & Decoupled Delegation)} }$$
$$\forall x \in \text{EpistemicPlane}, \; \forall a \in \text{AuthorityPlane}: \quad \left( x \preceq_{C, q} y \;\not\Longrightarrow\; a \preceq_A b \right)$$

No amount of epistemic confidence, Bayesian belief mass, or statistical certainty can manufacture execution authority. Authority requires an explicit, separate capability token minted by Zone 3 and admitted by the target PEP (`P7.1-15`).

---

### 2.11 The Formal Boundary Contract Calculus ($K_i$) & Semantic Effect Accounting

Local correctness of individual stages $T_1, T_2, \dots, T_n$ does **not** imply automatic end-to-end soundness:
$$\boxed{ \bigwedge_{i=1}^n \text{Sound}_{\text{local}}(T_i) \;\not\Longrightarrow\; \text{Sound}_{\text{end-to-end}}(T_n \circ \dots \circ T_1) }$$
Interface theories and compositional verification establish that serial composition fails unless interface assumptions are explicitly mapped and projected across boundaries. K-ARGUS formalizes an explicit boundary contract calculus.

#### 2.11.1 The Semantic State Crossing Boundary $i$ ($S_i$)
The semantic state crossing interface $i$ between any two pipeline stages is the typed 7-tuple:
$$\boxed{ S_i = \langle L_i, \; \Omega_i, \; \Lambda_i, \; \Upsilon_i, \; \Tau_i, \; \Sigma_i, \; \Kappa_i \rangle }$$
where:
1.  **$L_i$ (Support Labels):** Subset-minimal antichain of support environments $\mathcal{L}_{C_i}(q) = \operatorname{Min}_{\subseteq} \{ Env(d) \}$.
2.  **$\Omega_i$ (Uncertainty & Scenarios):** Structured set-valued scenario space $\Omega_i \subseteq \mathcal{S}_t$ over-approximating admissible system states.
3.  **$\Lambda_i$ (Lineage):** Cryptographically pinned policy epoch and model registry versions $\langle \Pi_{\text{epoch}}, M_{\text{version}} \rangle$.
4.  **$\Upsilon_i$ (Validity):** Positional Boolean polynomial $\mathcal{P}_{\text{prov}} \in \text{PosBool}[X_E, X_M, X_\Pi]$ encoding material dependency liveness.
5.  **$\Tau_i$ (Temporal Window):** Hardware monotonic clock validity window $\tau = [t_{\text{start}}, t_{\text{end}}]$ and 7D freshness vector $\vec{\Phi}$.
6.  **$\Sigma_i$ (Scope & Identity):** Target incarnation binding $\sigma = \langle \text{ClusterID}, \text{NodeID}, \text{Namespace}, \text{PodUID}, \text{pidfd}, \text{cgroup\_inode} \rangle$.
7.  **$\Kappa_i$ (Assurance Qualification):** Scoped continuous independence certificate $SC(q)$, effective degree of freedom $N_{\text{eff}}$, and failure diversity $N_{\text{div}}^{\text{fail}}$.

#### 2.11.2 The Formal Boundary Contract Tuple ($K_i$)
Every transformation $T_i: S_i \to S_{i+1}$ is governed by an explicit boundary contract:
$$\boxed{ K_i = \langle A_i, \; G_i, \; \rho_i, \; \Delta_i, \; \Gamma_i, \; V_i \rangle }$$
where:
*   **$A_i$ (Assumptions):** Formal preconditions under which $T_i$ is licensed to operate.
*   **$G_i$ (Guarantees):** Mathematical properties guaranteed at the output of $T_i$.
*   **$\rho_i$ (Semantic Mapping):** Explicit morphism mapping input domain concepts into output domain concepts ($\rho_i: \text{Dom}(S_i) \to \text{Dom}(S_{i+1})$).
*   **$\Delta_i \subseteq \{ E, U, S, F, P, A \}$ (Allowed Semantic Effects):** Formal declaration of which semantic dimensions $T_i$ is licensed to affect:
    *   $E$ (Epistemic content / claim derivation)
    *   $U$ (Uncertainty scenario volume)
    *   $S$ (Scope and target identity)
    *   $F$ (Freshness and temporal validity)
    *   $P$ (Policy / model lineage)
    *   $A$ (Execution authority)
*   **$\Gamma_i$ (Authority Boundary):** Authority transition constraints ($Auth_{i+1} \preceq Auth_i$ for non-P5 stages; P5 minting requires $\text{AuthorizedIssuer} \land \text{PolicyValid} \land \text{CapabilityBound} \land \text{TargetBound} \land \text{Fresh}$).
*   **$V_i$ (Validity Conditions):** Temporal monotonicity constraints guaranteeing $\tau_{i+1} \subseteq \tau_i$ and non-expansion of material dependencies.

#### 2.11.3 Three-Valued Contract Compatibility ($Compat$)
For adjacent stages $T_i$ and $T_{i+1}$, interface compatibility is evaluated through the semantic projection of guarantees into assumptions:
$$\boxed{ \rho_i(G_i) \models A_{i+1} }$$
To prevent silent failure modes in distributed environments, compatibility is evaluated under a strict **Three-Valued Logic**:
$$\boxed{ Compat(K_i, K_{i+1}) \in \{ \mathbf{YES}, \; \mathbf{NO}, \; \mathbf{UNKNOWN} \} }$$
*   **$\mathbf{YES}$:** $\rho_i(G_i) \models A_{i+1}$ is formally proven and verified.
*   **$\mathbf{NO}$:** There exists an admissible output under $G_i$ that violates a required precondition in $A_{i+1}$.
*   **$\mathbf{UNKNOWN}$:** Solvers, theorem provers, or schema validators encounter resource limits, incomplete provenance, or unverified model drift.

$$\boxed{ \textbf{Contract Compatibility Non-Escalation Invariant (P7.1-38)} }$$
$$Compat(K_i, K_{i+1}) = \mathbf{UNKNOWN} \;\Longrightarrow\; \neg \text{CertifiedCompose}(T_i, T_{i+1}) \;\Longrightarrow\; \text{SAFE\_HOLD}$$
An unverified boundary contract must **never silently default to compatibility**. Trust by omission is strictly forbidden.

#### 2.11.4 Semantic Effect Accounting Records ($\epsilon_i$)
To establish complete auditability and prevent covert semantic escalation, every security-relevant transformation $T_i$ produces an immutable **Semantic Effect Record**:
$$\boxed{ \epsilon_i = \langle T_i, \; \text{InputRef}, \; \text{OutputRef}, \; \Delta_{\text{actual}}, \; r_i, \; \Pi_i, \; M_i, \; \Gamma_{\text{effect}}, \; \tau_{\text{record}} \rangle }$$
Across a pipeline execution $S_0 \xrightarrow{T_1} S_1 \dots \xrightarrow{T_n} S_n$, the sequence $\vec{\epsilon} = \langle \epsilon_1, \dots, \epsilon_n \rangle$ enables $O(1)$ verification of:
1.  **Epistemic Escalation Pinpointing:** If claim $q$ appears at stage $k$ without existing at stage $k-1$, $\epsilon_k$ must contain an explicit Promotion Certificate ($PC$) or verified Rule application ($r_k$).
2.  **Authority Genesis Verification:** If execution authority appears at stage $m$, $\epsilon_m$ must verify a cryptographically valid Zone 3 minting event.
3.  **Freshness Leak Detection:** Any downstream entity whose validity exceeds upstream inputs is immediately flagged and evicted.

#### 2.11.5 Authority Composition Rule & P5 Attribution
Authority and epistemic justification follow fundamentally distinct composition rules:
*   **Non-Authority Stages ($i \neq 5$):**
    $$\boxed{ Auth_{i+1} \preceq_A Auth_i \quad \lor \quad Auth_{i+1} \equiv Auth_i }$$
    Epistemic transformations (evidence aggregation, Bayesian inference, scenario bounding) can **never** increase execution permissions.
*   **Authorization Stage ($P5$):**
    Authority may be created ($+ \text{Mint}$), but strictly requires the conjunction:
    $$\boxed{ \text{AuthorizedIssuer}(\text{Zone3}) \;\land\; \text{PolicyValid}(\Pi) \;\land\; \text{CapabilityBound}(\downarrow O_5) \;\land\; \text{TargetBound}(\sigma) \;\land\; \text{Fresh}(\tau) }$$
    Every authority gain across the entire system must be cryptographically traceable to an authorized P5 issuance or attenuation event (`P7.1-15`, `P7.1-16`).

#### 2.11.6 Temporal Feedback Stratification & Anti-Circularity
K-ARGUS features closed-loop supervisory control:
$$P4 \longrightarrow P5 \longrightarrow \text{Execution} \longrightarrow P6 \longrightarrow P4$$
A naive zero-time cycle ($S_t \to T(S_t) \to S_t$) is dangerous: an action proposal could circularly bootstrap itself into evidential support ("Containment is safe" $\to$ "Proposal says containment will be safe" $\to$ "Assessment confirms containment is safe").

K-ARGUS enforces **Temporal Feedback Stratification (`P7.1-37`)**:
Feedback across the pipeline is strictly stratified across discrete temporal epochs:
$$\boxed{ K_t \xrightarrow{A_t} ER_t \xrightarrow[\text{Sensor Telemetry}]{O_0} K_{t+1} }$$
$$\boxed{ \text{Prediction}_t(A) \;\;\neq\;\; \text{ExecutionResult}_t(ER) \;\;\neq\;\; \text{ObservedOutcome}_{t+1}(O_0) }$$
1.  **Prediction vs Observation Decoupling:** Consequence simulation $\widehat{\mathcal{Y}}_A$ at time $t$ is an abstract prediction; execution receipt $O_6$ records actuator acknowledgment; state reconstruction at $t+1$ reflects independent kernel telemetry. A prediction can never substitute for observed evidence.
2.  **Acyclic Epoch Induction:** Each epoch $t$ has an internally acyclic derivation DAG. Feedback from epoch $t$ informs epoch $t+1$ as external telemetry, but can never retroactively justify decisions made in epoch $t$.

#### 2.11.7 The Master 9-Dimensional Invariant Preservation Vector ($\mathcal{I}$)
End-to-end safety composition is verified against the 9-dimensional invariant vector:
$$\boxed{ \mathcal{I} = \{ I_E, \; I_D, \; I_U, \; I_S, \; I_F, \; I_P, \; I_V, \; I_A, \; I_C \} }$$
where:
*   **$I_E$ (Epistemic Non-Escalation):** $J_{i+1} \subseteq Cl_{C_i}(\rho_i(J_i), \Pi_i, M_i)$.
*   **$I_D$ (Derivation & Provenance Preservation):** Unbroken DAG and non-zero polynomial $\mathcal{P}_{\text{prov}} \neq 0$.
*   **$I_U$ (Uncertainty Over-Approximation):** Abstract interpretation sound bounding $T(\gamma(\hat{x})) \subseteq \gamma(\widehat{T}(\hat{x}))$.
*   **$I_S$ (Scope & Target Confinement):** $\sigma_{i+1} \subseteq \sigma_i$.
*   **$I_F$ (Freshness Monotonicity):** $\tau_{i+1} \subseteq \tau_i$.
*   **$I_P$ (Lineage Pinned Integrity):** Stale policy or uncalibrated model evicts admissibility.
*   **$I_V$ (Dependency-Directed Invalidation):** Retraction is environment-local without erasing historical audit records.
*   **$I_A$ (Authority Accounting):** Zero unauthorized capability manufacturing.
*   **$I_C$ (Contract Compatibility):** $\forall i, Compat(K_i, K_{i+1}) = \mathbf{YES}$.

$$\boxed{ \textbf{Theorem 7.1-I (Master End-to-End Compositional Safety Theorem)} }$$
$$\left( \bigwedge_{i=1}^n ContractSound(T_i) \right) \;\land\; \left( \bigwedge_{i=1}^{n-1} \left[ \rho_i(G_i) \models A_{i+1} \right] \right) \;\land\; \text{StratifiedFeedback} \;\Longrightarrow\; \forall t, \; \mathcal{I}(S_t) \implies \mathcal{I}(S_{t+1})$$

---

### 2.12 Adversarial Stress-Testing Matrix of the Hybrid Model

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            ADVERSARIAL STRESS-TESTING EVALUATION MATRIX                          │
├───────────────────────┬──────────────────────────────┬───────────────────────────────────────────┤
│ Attack Vector         │ Adversarial Mechanism        │ K-ARGUS Architectural Barrier             │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 1. Signed False       │ Attacker signs bogus claim   │ CryptoValid ≠ Truth; semantic derivation  │
│    Evidence           │ using stolen legitimate key. │ rules evaluate corroboration Neff ≥ Nmin. │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 2. Replication        │ Attacker floods gossip with  │ Provenance polynomial tracks d(e') = rep(e);│
│    Inflation          │ 1,000 replicas of packet e.  │ Neff is strictly invariant under fanout.  │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 3. Contradictory      │ Sensor A claims healthy,     │ Retained as concurrent siblings (K≤16);   │
│    Sensors            │ Sensor B claims compromised. │ conflict mass mc > 0 forces UNRESOLVED.   │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 4. Stale Policy       │ Action approved under old    │ Cl^hist preserved in ledger; claim drops  │
│    Exploit            │ loose containment threshold. │ from Cl^now under new epoch Π_new.        │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 5. Target Incarnation │ Attacker kills pod, restarts │ Target binding σ checks nanosecond birth  │
│    Substitution       │ innocent pod with same PID.  │ time and pidfd; execution gate Φ drops.   │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 6. Model Masking      │ Analytical surrogate model   │ Output tagged M : ϕ; model estimates can  │
│    ("Model says safe")│ outputs low-risk score.      │ NEVER substitute for observed facts.      │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 7. Self-Endorsement   │ Cyclic derivation loop       │ Provenance DAG enforced acyclic or fixed- │
│    Laundering         │ asserts self-justification.  │ point algebra strictly bounds iterations. │
├───────────────────────┼──────────────────────────────┼───────────────────────────────────────────┤
│ 8. Scope Widening     │ Thread-level anomaly used to │ Scope non-expansion (σ_out ⊆ σ_in) limits │
│    Exploit            │ justify cluster node isolate.│ containment blast radius to local thread. │
└───────────────────────┴──────────────────────────────┴───────────────────────────────────────────┘
```

---

### 2.13 Formal Invariants for P7.1 (`P7.1-01` to `P7.1-38`)

*   **`P7.1-01` (No Unjustified Epistemic Escalation):** An architectural transformation may increase justified claim strength if and only if the output claim resides strictly within the declared closure $D_C(T_{\text{deriv}}(X)) \subseteq Cl_C(X, \Pi_C, M_C)$ under a valid appraisal contract.
*   **`P7.1-02` (Rejection of Global Trust Scalar):** Epistemic status cannot be collapsed into a single scalar score or total order; it is strictly evaluated as a claim-scoped justification preorder $x \preceq_{C, q} y$.
*   **`P7.1-03` (Claim-Scoped Evaluation):** A claim's justification is evaluated relative to hypothesis $H$, environment $Z$, threat model $F$, query $Q$, policy $\Pi$, and temporal window $\tau$.
*   **`P7.1-04` (Replication Non-Escalation):** Replicas, gossip transmissions, and holding peers represent a single logical evidentiary source; message fanout carries zero weight in calculating $N_{\text{eff}}$ or belief mass.
*   **`P7.1-05` (Representation Non-Escalation):** Serialization, caching, format conversions, and transport are representation-preserving transformations satisfying $D_C(T_{\text{rep}}(x)) \subseteq \text{Rep}_C(D_C(x))$.
*   **`P7.1-06` (Explicit Promotion):** Any derivational transformation that elevates semantic strength must emit a cryptographically signed Promotion Certificate ($PC$) containing basis, rule, policy, context, and scope.
*   **`P7.1-07` (Contextual Non-Transitivity):** A derived claim valid under hypothesis $H_1$ carries zero validity under hypothesis $H_2$ without an explicit derivation rule connecting them.
*   **`P7.1-08` (Freshness Monotonic Non-Expansion):** A derived object cannot outlive the validity window of its supporting inputs without explicit, policy-justified static invariants.
*   **`P7.1-09` (Scope Monotonic Non-Expansion):** A transformation cannot widen entity, namespace, or cluster scope; $\sigma_{\text{out}} \subseteq \sigma_{\text{in}}$.
*   **`P7.1-10` (Material Dependency Completeness):** The provenance lineage of any derived claim must explicitly record the full material dependency set: $Dep(j) \supseteq Dep(\delta) \cup Dep(\lambda) \cup Dep(\Omega) \cup Dep(\sigma)$.
*   **`P7.1-11` (Provenance Is Not Epistemic Truth):** A complete derivation chain proves how a result was derived; it does not prove that the initial physical observation was factually true.
*   **`P7.1-12` (Derivation Is Not Physical Causality):** Computational lineage in a software graph must not be conflated with physical causal mechanisms in the microservice topology.
*   **`P7.1-13` (Selective Invalidation via Polynomials):** Upstream evidence invalidation must be evaluated algebraically via lineage polynomials; surviving independent derivations preserve claim validity.
*   **`P7.1-14` (Separation of Usability from History):** Invalidation revokes operational usability (`INVALIDATED`); it does not erase historical provenance records from the audit ledger ($j \in Cl^{\text{hist}} \not\implies j \in Cl^{\text{now}}$).
*   **`P7.1-15` (Decoupled Epistemic and Authority Planes):** Epistemic justification ($x \preceq_{C, q} y$) and execution authority ($a \preceq_A b$) are strictly decoupled; epistemic confidence cannot manufacture execution capabilities.
*   **`P7.1-16` (Authority Attenuation):** Delegated authority must strictly attenuate parent authority ($Perm(\text{child}) \subseteq Perm(\text{parent}) \cap Perm(\Pi)$).
*   **`P7.1-17` (No Cross-Context Substitution):** Evidence, state claims, or capabilities from one entity generation, namespace, or policy epoch cannot be substituted for another.
*   **`P7.1-18` (Cryptographic Anti-Laundering):** Cryptographic signing, DSSE envelope wrapping, or consensus replication cannot erase or bypass epistemic dependency on raw evidence.
*   **`P7.1-19` (Two-Stage Justification Operator):** Epistemic justification is evaluated as $J_C(X) = A_C(D_C(X))$, strictly separating monotonic derivation $D_C$ from non-monotonic operational admissibility $A_C$.
*   **`P7.1-20` (Proof-Object Derivation Calculus):** Every derived claim must be backed by a verified derivation proof object $\delta = \langle r, \text{Inputs}, \text{Dependencies}, \text{PolicyEpoch}, \text{ModelVersion}, \text{Context}, \text{Limitations} \rangle$ derived via Rules 1–4.
*   **`P7.1-21` (Orthogonality of Justification and Uncertainty):** Justification depth and scenario space volume are orthogonal; transformations must preserve uncertainty over-approximation ($T(\gamma(\hat{x})) \subseteq \gamma(\widehat{T}(\hat{x}))$) rather than collapsing ambiguity into confidence.
*   **`P7.1-22` (Alternative-Support Preservation):** Invalidation of an upstream basis element $b_k$ in derivation $d_1$ does not invalidate claim $q$ if another admissible derivation $d_2$ independently supports it with $b_k \notin Env(d_2)$.
*   **`P7.1-23` (Unknown Preservation):** The operational status $Status_C(q) = (0,0)$ indicates absence of admissible support, not negative support ($q = \mathbf{FALSE}$); absence of telemetry must never be presumed as nominal workload health.
*   **`P7.1-24` (Explicit Negative Support):** Support for $\neg q$ requires an explicit, verified derivation proof object; it cannot arise implicitly or vacuously from the failure to observe $q$.
*   **`P7.1-25` (Policy-Bound Priorities):** Defeasible rule precedence $r_1 \succ r_2$ must be governed by an authorized, cryptographically versioned policy source $\text{AuthorizedPriority}_C(r_1, r_2, \pi)$; self-asserted rule priorities are rejected.
*   **`P7.1-26` (Support / Truth Separation):** An admissible derivation establishes justified contextual support under stated assumptions; it does not prove factual physical ground truth.
*   **`P7.1-27` (Support / Independence Separation):** Disjoint support environments ($Env(d_1) \cap Env(d_2) = \emptyset$) do not imply evidential independence; statistical independence is governed exclusively by P2/P3 ($N_{\text{eff}}$).
*   **`P7.1-28` (Support / Uncertainty Separation):** Combining multiple valid justifications does not imply independent reduction of scenario uncertainty; $\Omega(d_1, d_2)$ must be evaluated under P3/P6 compatibility constraints.
*   **`P7.1-29` (Sound Partiality under Bounded Computation):** When computational resource bounds $\mathcal{B}$ truncate support label enumeration, all emitted environments must remain sound ($\widehat{\mathcal{L}}_C(q) \subseteq MinimalSupport_C(q)$); failure to enumerate all paths yields `UNKNOWN`, never negative confirmation.
*   **`P7.1-30` (Decoupling Contradiction from Nogoods):** Admissible derivations supporting contradictory claims ($d_1 \Rightarrow q$ and $d_2 \Rightarrow \neg q$) do not constitute an impossible environment; both derivations are preserved in the support space, producing operational status $(1,1)$.
*   **`P7.1-31` (Explicit Incompatibility):** An environment is classified as a nogood and pruned if and only if its assumptions represent physically or logically impossible domain realizations (e.g., conflicting target generations for a single entity).
*   **`P7.1-32` (Minimal Support Antichains):** Support labels retain only subset-minimal environments ($\mathcal{L}_C(q) = \operatorname{Min}_{\subseteq} \{ Env(d) \}$); redundant superset environments ($E_1 \subset E_2$) are pruned to minimize dependency exposure.
*   **`P7.1-33` (Well-Founded Security Support):** Security derivations must be well-founded and ground in non-derived verified observations; cyclic justification loops ($A \Rightarrow B \Rightarrow A$) evaluate to nil and cannot self-manufacture support mass.
*   **`P7.1-34` (Support Environment ≠ Scenario Space):** A support environment $Env(d)$ specifies what dependencies must hold; the scenario space $\Omega(d)$ specifies what physical states remain compatible; these sets must not be conflated.
*   **`P7.1-35` (P2/P3 Evidentiary Authority):** P7 preserves support structure and derivation lineage, but delegates quantitative continuous support and diversity evaluation strictly to P2 ($N_{\text{eff}}$) and P3 ($\Phi(D)$).
*   **`P7.1-36` (Uncertainty Invariance under Derivation):** An analytical derivation rule or surrogate model cannot silently convert set-valued scenario uncertainty $\Omega_t$ into deterministic certainty without explicit measurement corroboration.
*   **`P7.1-37` (Temporal Feedback Stratification):** Closed-loop feedback across P4–P6 must cross an explicit temporal epoch boundary ($K_t \to A_t \to ER_t \to K_{t+1}$); no component may rely on a same-epoch derived prediction as retroactive evidentiary justification for its own premise.
*   **`P7.1-38` (Contract Compatibility Non-Escalation):** Interface contract compatibility $Compat(K_i, K_{i+1}) \in \{ \mathbf{YES}, \mathbf{NO}, \mathbf{UNKNOWN} \}$ must evaluate fail-closed; if compatibility cannot be formally certified ($Compat = \mathbf{UNKNOWN}$), composition is prohibited and the system transitions to `SAFE_HOLD`.

---

## 3. Subproblem 7.2: Semantic Refinement, Contractual Substitutability, and Action Confinement

### 3.1 The Refinement vs Substitutability Dichotomy ($\text{Refinement} \neq \text{Substitutability}$)

A foundational insight from modern contract theory and interface verification is that **"more secure" or "stricter" does not mean replaceable**:
$$\boxed{ \textbf{Refinement } (T' \sqsubseteq_K T) \;\;\neq\;\; \textbf{Substitutability } (T' \trianglelefteq_K T) }$$

A candidate implementation $T'$ may be strictly safer, more conservative, or more constrained than its specification $T$, yet still break the surrounding system by:
1.  **Receptiveness Violations:** Rejecting valid environment inputs it was expected to handle (e.g. dropping high-volume telemetry streams).
2.  **Degenerate Safety (Paralysis):** Returning `UNKNOWN` for every query, which is mathematically sound (contains no false positives) but causes permanent operational paralysis.
3.  **Unusable Uncertainty Dilation:** Widening scenario uncertainty to a point where all autonomous actions are blocked.
4.  **Temporal & Lifecycle Desynchronization:** Changing event ordering, state transitions, or execution latencies, breaking downstream timing contracts.

K-ARGUS establishes **Three Formal Replacement Classes**:
1.  **Security Refinement ($T' \sqsubseteq_K T$):** The replacement is semantically safer, more constrained, and preserves all upstream invariants.
2.  **Safe Substitutable Refinement ($T' \trianglelefteq_K T$):** Security refinement *plus* contractually verified environmental receptiveness and domain compatibility.
3.  **Semantic Re-specification:** Neither relation holds. Swapping the component invalidates inherited composition guarantees and mandates a fresh end-to-end verification pass.

---

### 3.2 The Formal ESSIA Component Model & The 8-Dimensional Semantic State Preorder

Functional equivalence ($Input \to Output$) is completely insufficient for security:
$$\boxed{ \text{Functional Equivalence } \;\not\Longrightarrow\; \text{Security-Semantic Equivalence} }$$
*Example:* Component $T$ maps evidence $E$ to $\text{“Compromised pod P, Generation 44”}$. Component $T'$ maps $E$ to $\text{“Compromised pod P”}$. Functionally they appear identical, but $T'$ has erased the target generation anchor ($\text{Generation}=44$). Downstream capabilities could now be maliciously replayed against a reincarnated pod at $\text{Generation}=45$.

#### 3.2.1 The Extended Security-Semantic Interface Automaton (ESSIA)
A component $T$ in K-ARGUS is formally defined as an **Extended Security-Semantic Interface Automaton (ESSIA)**:
$$\boxed{ T = \langle Q, \; q_0, \; I, \; O, \; \delta, \; \lambda_{\text{out}}, \; \mathcal{K}_T, \; \Phi_T \rangle }$$
where:
*   $Q$ is the internal state space, with initial state $q_0 \in Q$.
*   $I$ and $O$ are the input and output alphabets consisting of structured boundary semantic states:
    $$S = \langle L, \; \Omega, \; \Lambda, \; \Upsilon, \; \Tau, \; \Sigma, \; \Kappa, \; A \rangle$$
    where $L \in \mathcal{P}(\mathcal{P}(\mathcal{B}))$ is the ATMS support antichain of 7-tuples $b_k$; $\Omega \subseteq \mathcal{S}_t$ is the scenario space; $\Lambda = \langle \Pi, M \rangle$ is lineage; $\Upsilon$ is validity vector; $\Tau = [t_{\text{start}}, t_{\text{end}}]$ is monotonic validity; $\Sigma$ is identity scope; $\Kappa$ is assurance class; $A$ is authority downset.
*   $\delta \subseteq Q \times I \times Q$ is the state transition relation.
*   $\lambda_{\text{out}}: Q \times I \to \mathcal{P}(O)$ is the output production function.
*   $\mathcal{K}_T = \langle A_T, \; G_T, \; \mathcal{H}_T \rangle$ is the tripartite interface contract:
    *   $A_T \subseteq \text{Traces}(I)$ is the environment assumption (traces of inputs $T$ can accept).
    *   $G_T \subseteq \text{Traces}(I \times O)$ is the trace guarantee.
    *   $\mathcal{H}_T \subseteq 2^{\text{Traces}(I \times O)}$ is the hyperproperty guarantee (sets of traces).
*   $\Phi_T = \langle \Delta t_{\text{budget}}, \; Dom_{\text{auto}} \rangle$ specifies operational bounds: maximum execution latency $\Delta t_{\text{budget}} \in \mathbb{R}^+$ and designated autonomous operational domain $Dom_{\text{auto}} \subseteq A_T$.

#### 3.2.2 The 8-Dimensional Semantic State Preorder ($s' \sqsubseteq_{\text{state}, C} s$)
For two boundary semantic states $s' = \langle L', \Omega', \Lambda', \Upsilon', \Tau', \Sigma', \Kappa', A' \rangle$ and $s = \langle L, \Omega, \Lambda, \Upsilon, \Tau, \Sigma, \Kappa, A \rangle$ under appraisal context $C = \langle H, Z, F, Q, \Pi, \tau \rangle$:
$s' \sqsubseteq_{\text{state}, C} s$ holds if and only if all eight directional obligations hold:
$$\boxed{ s' \sqsubseteq_{\text{state}, C} s \iff \bigwedge_{k=1}^8 \text{Dimension}_k(s', s, C) }$$

1.  **Claim Deductive Containment:**  
    There exists a semantic derivation mapping $\mu_T: L' \to L$ such that:
    $$J_C(L') \subseteq Cl_C(\mu_T(L), \Pi, M)$$
    A replacement may produce stronger derivations only if they reside strictly within the declared deductive closure of the abstract contract (`P7.2-02`).
2.  **Material Dependency Preservation:**  
    $$Dep(L') \supseteq Dep_{\text{required}}(L) \setminus Redundant(L', L)$$
    A replacement can never silently erase an upstream material dependency. Any omitted dependency in $Redundant(L', L)$ must be witnessed by an algebraic proof in $\text{PosBool}[X_E, X_M, X_\Pi]$ establishing semantic equivalence (`P7.2-03`).
3.  **Sound Uncertainty Narrowing ($\Omega' \subseteq^{\text{sound}} \Omega$):**  
    $\Omega' \subseteq \Omega$ and there exists a sound refutation certificate $W_{\text{sound}}$ certified under $\langle \Pi, M \rangle$ such that:
    $$\forall \omega \in \Omega \setminus \Omega', \quad W_{\text{sound}} \vdash \omega \text{ is physically/adversarially impossible under Context } C$$
    $$\boxed{ \textbf{Unsafe Precision Is Worse Than Honest Uncertainty} }$$
    An attacker-controlled surrogate model emitting $\Omega_{T'} = \{ \text{nominal} \}$ without proof is an adversarial subversion, not a refinement (`P7.2-04`).
4.  **Scope & Target Confinement:**  
    $$\Sigma' \subseteq \Sigma$$
    Target entity, namespace, host, container UUID, and blast radius are at least as specific; a replacement can never silently widen thread-level scope to node-level or cluster-level scope (`P7.1-09`).
5.  **Freshness Monotonicity:**  
    $$\Tau' \subseteq \Tau \iff [t'_{\text{start}}, t'_{\text{end}}] \subseteq [t_{\text{start}}, t_{\text{end}}]$$
    Freshness cannot be refined upward by reinterpretation; temporal validity intervals can only be extended by new physical measurement.
6.  **Policy & Model Lineage Transparency:**  
    $$\Lambda' = \Lambda \quad \lor \quad \left( \Lambda \xrightarrow{\Delta_\Pi} \Lambda' \quad \text{with verified epoch cryptographic endorsement} \right)$$
    Lineage updates must be explicitly attested. A replacement cannot inherit trust while secretly executing under uncalibrated models or modified policies.
7.  **Invalidation Monotonicity:**  
    $$\forall q \in \mathcal{Q}, \quad \Upsilon(q) = \mathbf{INVALID} \implies \Upsilon'(q) = \mathbf{INVALID}$$
    Any claim invalidated upstream remains strictly invalidated in the replacement state.
8.  **Authority Non-Expansion:**  
    $$A' \preceq_A A \iff A' \subseteq \downarrow A$$
    Epistemic superiority gives zero execution privilege. A replacement with 99.9% accuracy has the exact same authority lattice bound as a 70% model (`P7.2-05`).

---

### 3.3 Alternating Simulation & Security Refinement ($T' \sqsubseteq_{K, C} T$)

For stateful components, refinement is not a static set comparison, but an alternating simulation on the execution state space:
$$\boxed{ T' \sqsubseteq_{K, C} T \iff \exists \mathcal{W} = \langle R_T, \mu_T, W_{\text{sound}}, W_{\text{hyper}} \rangle \text{ satisfying Conditions 1–3} }$$

1.  **Initial State Compatibility:** $(q'_0, q_0) \in R_T$.
2.  **Alternating Simulation on $R_T \subseteq Q_{T'} \times Q_T$:**  
    For every pair $(q', q) \in R_T$ and for every input $s_{\text{in}} \in I$ admissible under assumption $A_T(q)$:
    *   **Transition Step Simulation:** For every transition $(q', s_{\text{in}}, p') \in \delta_{T'}$, there exists a transition $(q, s_{\text{in}}, p) \in \delta_T$ such that $(p', p) \in R_T$.
    *   **Output Pointwise Refinement:** For every output $s'_{out} \in \lambda_{\text{out}}^{T'}(q', s_{\text{in}})$, there exists an output $s_{out} \in \lambda_{\text{out}}^T(q, s_{\text{in}})$ such that $s'_{out} \sqsubseteq_{\text{state}, C} s_{out}$.
3.  **Trace Contract Invariant:**  
    $A_T \subseteq A_{T'}$ (the replacement can tolerate at least the environments tolerated by the specification) and $G_{T'} \subseteq G_T$ (the replacement's behaviors are constrained by the specification).

---

### 3.4 Hyperproperty Preservation in Refinement ($\sqsubseteq_{\text{hyper}}$)

Many essential K-ARGUS security guarantees are **hyperproperties** (properties of sets of execution traces, rather than single traces):
*   *Replication Non-Escalation:* Multiplying gossip replicas of a trace must not increase calculated $N_{\text{eff}}$ across execution sets.
*   *Byzantine Isolation:* An adversary controlling $f < n/3$ traces cannot bias consensus outcomes.
*   *Authority Decoupling (Non-Interference):* Variations in Zone 2 epistemic belief traces cannot produce unauthorized changes in Target PEP admission traces.

Ordinary trace-refinement ($\sqsubseteq_{\text{trace}}$) does **not** preserve hyperproperties. K-ARGUS defines the complete refinement preorder as:
$$\boxed{ \sqsubseteq_K \;=\; \sqsubseteq_{\text{trace}} \;\land\; \sqsubseteq_{\text{hyper}} \;\land\; \sqsubseteq_{\text{epistemic}} \;\land\; \sqsubseteq_{\text{authority}} }$$

#### 3.4.1 Hypercontract Refinement Witness ($W_{\text{hyper}}$)
Let $\mathcal{H}_T \subseteq 2^{\text{Traces}(I \times O)}$ be the hyperproperty contract specified by $T$. Refinement requires:
$$\boxed{ \text{Traces}(T') \in \mathcal{H}_T }$$
For any $k$-safety hyperproperty $H \in \mathcal{H}_T$ (characterized as a predicate over $k$-tuples of traces):
$$\forall \tau'_1, \tau'_2, \dots, \tau'_k \in \text{Traces}(T'), \quad W_{\text{hyper}} \vdash \langle \tau'_1, \dots, \tau'_k \rangle \models H$$
A candidate replacement must formally certify preservation of all declared hyperproperty contracts (`P7.2-09`).

---

### 3.5 Receptiveness & The Safe Substitutability Preorder ($T' \trianglelefteq_{K, C} T$)

#### 3.5.1 Environmental Receptiveness ($\text{Receptive}(T', A_T)$)
To prevent degenerate implementations from paralyzing autonomous operations (e.g. returning `UNKNOWN` everywhere, or dropping telemetry), safe substitutability requires:
$$\boxed{ T' \trianglelefteq_{K, C} T \iff T' \sqsubseteq_{K, C} T \quad \land \quad \text{Receptive}(T', A_T) \quad \land \quad \text{LatencyBounded}(T', T) }$$
where $\text{Receptive}(T', A_T)$ guarantees:
1.  **Input Non-Rejection:** $\forall q' \in \text{Reachable}(T'), \; \forall s_{\text{in}} \in A_T(q')$, $\delta_{T'}(q', s_{\text{in}}) \neq \emptyset$. The replacement never crashes, deadlocks, or silently discards valid inputs.
2.  **Autonomous Operational Domain Non-Vacuity ($Dom_{\text{auto}}$):**  
    For all inputs within the contractually designated autonomous domain $Dom_{\text{auto}}(T) \subseteq A_T$, $T'$ must emit certified operational bounds rather than collapsing into ambiguity:
    $$\forall s_{\text{in}} \in Dom_{\text{auto}}(T), \quad \lambda_{\text{out}}^{T'}(q', s_{\text{in}}).\Kappa \neq \mathbf{UNKNOWN} \quad \land \quad Status_C(\lambda_{\text{out}}^{T'}(q', s_{\text{in}})) \neq (0,0)$$
    This prevents the degenerate "always UNKNOWN" replacement from being classified as substitutable (`P7.2-07`).
3.  **Latency Boundedness:**  
    $$\forall s_{\text{in}} \in A_T, \quad \Delta t_{\text{exec}}(T', s_{\text{in}}) \le \Delta t_{\text{budget}}(T)$$
    A replacement cannot introduce timing jitter that causes downstream timeout escalation.

#### 3.5.2 Refinement Certificates ($RC$) & 5 Assurance Classes
Every component replacement emits a machine-readable **Refinement Certificate**:
$$\boxed{ RC = \langle T, \; T', \; \text{Context}, \; \text{Witness}, \; \text{Assumptions}, \; \text{PreservedInvariants}, \; \Delta_{\text{actual}}, \; \Pi, \; M, \; \tau, \; \text{Receptiveness}, \; \text{Class} \rangle }$$
governed by the five-tier assurance ladder:
*   $\mathbf{CERTIFIED}$ (Formally verified mathematical proof or model checker certificate).
*   $\mathbf{BOUNDED}$ (Proven under declared operational parameter bounds).
*   $\mathbf{EMPIRICAL}$ (Statistically validated under extensive benchmark suites; no mathematical proof).
*   $\mathbf{UNKNOWN}$ (Unverified replacement; triggers fail-closed `SAFE_HOLD`).
*   $\mathbf{INVALID}$ (Known contract or invariant violation; unconditionally rejected).

If $RC.\text{Class} \in \{ \mathbf{UNKNOWN}, \mathbf{INVALID} \}$, inherited composition is revoked and dependent actions transition to `SAFE_HOLD` (`P7.2-10`).

---

### 3.6 The P7.2 Refinement Calculus (Deductive Rules & Foundational Theorems)

We formalize P7.2 as a sound deductive calculus governing component verification and replacement:

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                THE P7.2 REFINEMENT CALCULUS INFERENCE RULES                      │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   [Ref-Id] (Reflexivity)                                                                         │
│   ─────────────────────────────────────────────                                                  │
│   ⊢ T ⊑_{K, C} T                                                                                │
│                                                                                                  │
│   [Ref-Trans] (Context-Compatible Transitivity)                                                  │
│   T3 ⊑_{K, C2} T2     T2 ⊑_{K, C1} T1     Compat(C1, C2) = YES                                   │
│   ─────────────────────────────────────────────────────────────────                              │
│   ⊢ T3 ⊑_{K, C1 ⊓ C2} T1                                                                         │
│                                                                                                  │
│   [Ref-Comp] (Parallel Composition Preservation)                                                 │
│   T' ⊑_{K, C} T     Compat(T, U) = YES     Compat(T', U) = YES                                   │
│   ─────────────────────────────────────────────────────────────────                              │
│   ⊢ T' ∥ U ⊑_{K, C} T ∥ U                                                                        │
│                                                                                                  │
│   [Ref-SoundNarrow] (Certified Sound Uncertainty Narrowing)                                      │
│   Ω_{T'} ⊆ Ω_T     Π, M ⊢ W_sound     ∀ω ∈ Ω_T \ Ω_{T'}: W_sound ⊢ Inadmissible(ω, C)           │
│   ─────────────────────────────────────────────────────────────────────────────────              │
│   ⊢ T' ⊑_Ω^{sound} T                                                                             │
│                                                                                                  │
│   [Ref-HyperLift] (Hypercontract Lifting)                                                        │
│   T' ⊑_{trace} T     ∀(τ'1, ..., τ'k) ∈ Traces(T')^k: W_hyper ⊢ ⟨τ'1, ..., τ'k⟩ ⊨ H             │
│   ─────────────────────────────────────────────────────────────────────────────────              │
│   ⊢ T' ⊑_{hyper} T                                                                               │
│                                                                                                  │
│   [Subst-Intro] (Substitutability Introduction)                                                  │
│   T' ⊑_{K, C} T     Receptive(T', A_T)     LatencyBounded(T', T)                                 │
│   ──────────────────────────────────────────────────────────────                                 │
│   ⊢ T' ⊴_{K, C} T                                                                                │
│                                                                                                  │
│   [Subst-Comp] (Compositional Safe Substitution)                                                 │
│   T' ⊴_{K, C} T     Compat(T, U) = YES                                                           │
│   ────────────────────────────────────                                                           │
│   ⊢ T' ∥ U ⊴_{K, C} T ∥ U                                                                        │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

#### 3.6.1 Foundational Theorems of the Calculus

$$\boxed{ \textbf{Theorem 7.2-B (Composition-Preserving Safe Substitution)} }$$
$$\forall U \in \text{Components}, \quad \left( T' \trianglelefteq_{K, C} T \;\land\; Compat(T, U) = \mathbf{YES} \right) \;\Longrightarrow\; \left( T' \parallel U \trianglelefteq_{K, C} T \parallel U \right)$$
*Proof.*  
1. By premise, $T' \trianglelefteq_{K, C} T$, which implies $T' \sqsubseteq_{K, C} T$ and $\text{Receptive}(T', A_T)$.
2. By Rule `[Ref-Comp]`, since $Compat(T, U) = \mathbf{YES}$ and $A_T \subseteq A_{T'}$, the composite environment assumptions satisfy $Assume(U) \subseteq Guarantee(T') \subseteq Guarantee(T)$ and $Assume(T') \subseteq Assume(T) \subseteq Guarantee(U)$. Thus, $T' \parallel U \sqsubseteq_{K, C} T \parallel U$.
3. By receptiveness, $T'$ accepts all output events emitted by $U$. Since $U$ was compatible with $T$, $U$ accepts all output events emitted by $T'$ (as $Output(T') \subseteq Output(T)$ by simulation).
4. For any $s_{\text{in}} \in Dom_{\text{auto}}(T \parallel U)$, the combined execution latency $\Delta t(T' \parallel U) = \max(\Delta t_{T'}, \Delta t_U) \le \Delta t_{\text{budget}}(T \parallel U)$ and outputs remain non-vacuous.
5. Therefore, $T' \parallel U \trianglelefteq_{K, C} T \parallel U$. $\blacksquare$

$$\boxed{ \textbf{Theorem 7.2-C (Refinement Preorder & Anti-Drift Transitivity)} }$$
$$\left( T_3 \sqsubseteq_{K, C_2} T_2 \;\land\; T_2 \sqsubseteq_{K, C_1} T_1 \;\land\; Compatible(C_1, C_2) = \mathbf{YES} \right) \;\Longrightarrow\; T_3 \sqsubseteq_{K, C_1 \sqcap C_2} T_1$$
*Proof.*  
1. Let $\mathcal{W}_{32} = \langle R_{32}, \mu_{32}, W^{\text{sound}}_{32}, W^{\text{hyper}}_{32} \rangle$ witness $T_3 \sqsubseteq_{K, C_2} T_2$, and let $\mathcal{W}_{21} = \langle R_{21}, \mu_{21}, W^{\text{sound}}_{21}, W^{\text{hyper}}_{21} \rangle$ witness $T_2 \sqsubseteq_{K, C_1} T_1$.
2. Define the composite simulation relation $R_{31} = R_{32} \circ R_{21} = \{ (q_3, q_1) \mid \exists q_2 \in Q_2, (q_3, q_2) \in R_{32} \land (q_2, q_1) \in R_{21} \}$.
3. For any $(q_3, q_1) \in R_{31}$ with intermediate $q_2$, any transition $q_3 \xrightarrow{s_{\text{in}}} p_3$ is matched by $q_2 \xrightarrow{s_{\text{in}}} p_2$ with $(p_3, p_2) \in R_{32}$, which is in turn matched by $q_1 \xrightarrow{s_{\text{in}}} p_1$ with $(p_2, p_1) \in R_{21}$. Thus $(p_3, p_1) \in R_{31}$.
4. Output state ordering is transitive across all 8 dimensions:
   - Claims: $J(L_3) \subseteq Cl(\mu_{32}(L_2)) \subseteq Cl(\mu_{21}(\mu_{32}(L_1)))$.
   - Provenance: $Dep(L_3) \supseteq Dep_{\text{req}}(L_2) \supseteq Dep_{\text{req}}(L_1)$.
   - Sound Narrowing: $\Omega_3 \subseteq^{\text{sound}} \Omega_2 \subseteq^{\text{sound}} \Omega_1$ via composed refutation proof $W_{32} \land W_{21}$.
   - Scope, Freshness, and Authority: subset and downset inclusions compose trivially.
5. Hyperproperties: since $\text{Traces}(T_3) \subseteq \text{Traces}(T_2) \subseteq \text{Traces}(T_1)$, any multi-trace condition verified on $T_2$ and $T_1$ holds on $T_3$.
6. Thus, $T_3 \sqsubseteq_{K, C_1 \sqcap C_2} T_1$. Cumulative epistemic drift is mathematically prevented (`P7.2-01`). $\blacksquare$

$$\boxed{ \textbf{Theorem 7.2-D (Sound Uncertainty Narrowing Conservation)} }$$
$$\text{If } \Omega_{T'} \subseteq^{\text{sound}} \Omega_T \text{ under Context } C, \text{ then for physical ground truth } s^*: \quad s^* \in \Omega_T \implies s^* \in \Omega_{T'}$$
*Proof.*  
By definition of sound narrowing, for every eliminated scenario $\omega \in \Omega_T \setminus \Omega_{T'}$, there exists a refutation certificate $W_{\text{sound}} \vdash \text{Inadmissible}(\omega, C)$ certified under active policy $\Pi$ and validated model contract $M$. By the soundness of the appraisal contract (Theorem 7.1-F), an inadmissible scenario cannot correspond to the physical ground truth $s^*$. Therefore, $s^* \notin \Omega_T \setminus \Omega_{T'}$. Consequently, if $s^* \in \Omega_T$, it must hold that $s^* \in \Omega_{T'}$. No physical threat scenario is erroneously discarded (`P7.2-04`). $\blacksquare$

$$\boxed{ \textbf{Theorem 7.2-E (Hypercontract Refinement Preservation)} }$$
$$\text{If } T' \sqsubseteq_K T \text{ and } \mathcal{H}_T \text{ encodes replication non-escalation and non-interference, then } \text{Traces}(T') \models \mathcal{H}_T$$
*Proof.*  
Trace refinement alone guarantees only safety properties of individual traces ($\tau \in G_T$). Hyperproperties $\mathcal{H}_T$ govern properties over $k$-tuples of traces $\langle \tau_1, \dots, \tau_k \rangle$. By Rule `[Ref-HyperLift]`, the refinement witness $\mathcal{W}$ contains the explicit hypercontract proof $W_{\text{hyper}}$ certifying that every $k$-tuple of traces drawn from $\text{Traces}(T')$ satisfies the predicate $H$. Thus, multi-trace security properties (such as $N_{\text{eff}}$ invariance under gossip fanout and authority non-interference) are preserved across component substitution (`P7.2-09`). $\blacksquare$

$$\boxed{ \textbf{Theorem 7.2-F (Relational Witness Composition & Refinement Precongruence)} }$$
$$\text{Given } T_3 \sqsubseteq_K T_2 \text{ with witness } W_{32}, \text{ and } T_2 \sqsubseteq_K T_1 \text{ with witness } W_{21}:$$
$$Compat_W(W_{32}, W_{21}) = \mathbf{YES} \;\Longrightarrow\; T_3 \sqsubseteq_K T_1 \text{ with witness } W_{31} = W_{21} \otimes W_{32}$$
$$\text{and for any compatible context } C[-]: \quad T' \sqsubseteq_K T \;\Longrightarrow\; C[T'] \sqsubseteq_K C[T]$$
*Proof.*  
1. By premise, $Compat_W(W_{32}, W_{21}) = \mathbf{YES}$. The state simulations compose transitively: $R_{31} = R_{32} \circ R_{21}$.
2. The semantic mappings compose component-wise: $\mu_{L, 31} = \mu_{L, 21} \circ \mu_{L, 32}$, $\mu_{\Omega, 31} = \mu_{\Omega, 21} \circ \mu_{\Omega, 32}$, $\mu_{\Sigma, 31} = \mu_{\Sigma, 21} \circ \mu_{\Sigma, 32}$, $\mu_{\Tau, 31} = \mu_{\Tau, 21} \circ \mu_{\Tau, 32}$, and $\mu_{\Lambda, 31} = \mu_{\Lambda, 21} \circ \mu_{\Lambda, 32}$.
3. By compatibility, $\mu_{32}$ does not collapse material dependencies ($MaterialDep(\mu_{31}(E)) \supseteq RequiredMaterialDep(E)$), ensuring $Dep(x, y)$ is preserved without false independence (`P7.2-21`).
4. By transitivity of concretization inclusions in abstract interpretation: $\gamma_3(\widehat{\Omega}_3) \subseteq \gamma_2(\mu_{32}^\Omega(\widehat{\Omega}_3)) \subseteq \gamma_1(\mu_{21}^\Omega(\mu_{32}^\Omega(\widehat{\Omega}_3)))$, sound uncertainty narrowing is preserved (`P7.2-31`).
5. Invalidation, scope, and freshness compose monotonically without retroactive repair (`P7.2-28`).
6. For relational hyperproperties, $\Psi_{H, 31} = \Psi_{H, 32} \otimes \Psi_{H, 21}$ preserves the trace alignment $M_{T, T'}$, ensuring effective independence $N_{\text{eff}}$ and authority decoupling are preserved.
7. Thus, $W_{31}$ is a valid refinement witness. Since refinement is closed under compatible composition, $T' \sqsubseteq_K T \implies C[T'] \sqsubseteq_K C[T]$ holds as a precongruence for all valid K-ARGUS contexts (`P7.2-34`). $\blacksquare$

---

### 3.7 Evidence-Source Replacement Calculus ($Sensor_B \trianglelefteq_K Sensor_A$)

A critical real-world instantiation of P7.2 is **sensor and telemetry source replacement**:
$$\boxed{ Sensor_B \trianglelefteq_K Sensor_A \;\not\Longleftarrow\; \text{API}(Sensor_B) \equiv \text{API}(Sensor_A) }$$

Replacing an existing telemetry sensor $Sensor_A$ with candidate $Sensor_B$ requires establishing a typed refinement certificate across the 8 dimensions plus environmental receptiveness:

1.  **Target Scope Invariance:** $Scope(Sensor_B) \subseteq Scope(Sensor_A)$ (e.g. both observe the exact same namespace, cgroup, or network interface).
2.  **Equal or Stronger Provenance Integrity:** Hardware DSSE envelope signing keys are pinned in hardware TPM; cryptographic hash chains are unbroken.
3.  **Monotonic Freshness & Monotonicity:** Hardware sampling jitter satisfies $\tau(Sensor_B) \subseteq \tau(Sensor_A)$; timestamp spoofing is prevented via kernel CLOCK_MONOTONIC.
4.  **Failure Diversity & Anti-Collusion Re-evaluation:**  
    $$\boxed{ \text{Independence}(Sensor_B) \text{ Cannot Be Presumed from } Sensor_A }$$
    $Sensor_B$ may share a hidden hardware hypervisor, management network tap, or supply-chain library with another existing sensor $Sensor_C$.  
    Therefore, swapping $Sensor_A \to Sensor_B$ **mandates an immediate re-computation of P2's continuous independence metric**:
    $$N_{\text{eff}}^{\text{new}} = \operatorname{Eval}_{\text{P2}}( (Sensors \setminus \{ Sensor_A \}) \cup \{ Sensor_B \} )$$
    Under no circumstances can $Sensor_B$ inherit $Sensor_A$'s independence coefficient $N_{\text{eff}}$ without re-running the anti-collusion penalty evaluation (`INV-INDEP-03`, `P7.2-03`).
5.  **Receptiveness to Kernel Burst Traffic:** $Sensor_B$ must prove buffer receptiveness under adversarial burst conditions ($\ge 100{,}000\text{ pkts/sec}$) without silent drop, preventing telemetry blackouts from being misinterpreted as nominal health.

---

### 3.8 Conservative Action Confinement under Ambiguity & Decision Lattice

Substitutability directly dictates **Autonomous Action Confinement**:
When any component along the decision pipeline exhibits an unverified refinement status ($RefStatus \in \{ \mathbf{UNKNOWN}, \mathbf{INVALID} \}$ deviations), or when state reconstruction encounters epistemic ambiguity, **Theorem 7.2-A prohibits autonomous destructive containment**:

$$\boxed{ \textbf{Theorem 7.2-A (Unresolved State Action Confinement)} }$$
$$\forall A \in \mathcal{A}_t, \quad \left( \exists k, \; U(g_k(A, \Omega_t)) > 0 \;\lor\; \text{Status}(CC_A) \in \{ \mathbf{UNKNOWN}, \mathbf{COMPUTE\_LIMIT}, \mathbf{UNRESOLVED} \} \right) \implies \text{Eligible}_{\text{auto}}(A) = \mathbf{FALSE}$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                           UNRESOLVED STATE ACTION CONFINEMENT DECISION LATTICE                   │
├───────────────────────────────────┬─────────────────────────────────┬────────────────────────────┤
│ Epistemic State of Candidate A    │ Consequence Bound Status        │ Permitted Autonomous Action│
├───────────────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ Fully Certified State             │ Certified Safe:                 │ Full Autonomous Execution  │
│ (mc = 0, 7D Fresh, RC = CERTIFIED)│ ∀k, U(gk(A)) ≤ 0                │ Eligible (E0–E5 via RMBAS) │
├───────────────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ Ambiguous Interval                │ Straddling Boundary:            │ Autonomous Execution       │
│ (Uncertain dependencies/params)   │ L(gk(A)) ≤ 0 < U(gk(A))         │ FORBIDDEN → ESCALATE / HOLD│
├───────────────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ Unresolved Conflict in Plane 2    │ Conflict Mass:                  │ Autonomous E3/E4/E5        │
│ (mc > θ_conflict)                 │ mc > 0.0                        │ FORBIDDEN → Epistemic Obs  │
├───────────────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ Computational Exhaustion          │ Budget Exhausted:               │ Autonomous Execution       │
│ (|Ω| >> 10⁶, Solver Timeout)      │ Status = COMPUTE_LIMIT          │ FORBIDDEN → SAFE_HOLD      │
├───────────────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ Sensor Silence / Telemetry Drop   │ Unobserved Entity:              │ Autonomous Execution       │
│ (Missingness in Plane 1/4)        │ Missingness ≠ Nominal Health    │ FORBIDDEN → Probe / Trace  │
├───────────────────────────────────┼─────────────────────────────────┼────────────────────────────┤
│ Degraded Component Refinement     │ Unverified Component:           │ Autonomous Execution       │
│ (RC = UNKNOWN / EMPIRICAL)        │ Status = DEGRADED_MODEL         │ FORBIDDEN → Epistemic Obs  │
└───────────────────────────────────┴─────────────────────────────────┴────────────────────────────┘
```

#### Tiered Consequence Lattice ($E0$ to $E5$)
The required assurance level $Q(A)$ forms an action-class qualification gate:
$$\boxed{ Q(A) \succeq Q_{\text{min}}(\text{Tier}(A)) }$$
*   **Tier $E0$ (Passive Observation):** Zero disruption. Allowed under arbitrary state uncertainty ($Q_{\text{min}} = \mathbf{EMPIRICAL}$).
*   **Tier $E1$ (Dynamic Tracing / Kernel Probes):** CPU $\le 0.5\%$. Allowed under bounded parameters ($Q_{\text{min}} = \mathbf{BOUNDED}$).
*   **Tier $E2$ (Reversible Traffic Shaping / Rate-Limiting):** Zero state destruction ($Q_{\text{min}} = \mathbf{BOUNDED}$).
*   **Tier $E3$ (Bounded Reversible Suspension / Cgroup Freezing with TTL $\le 30\text{ s}$):** Requires certified upper bound $H_{\text{avail}}^+ \le \epsilon_{\text{avail}}$ ($Q_{\text{min}} = \mathbf{CERTIFIED}$).
*   **Tier $E4$ (Network Quarantine / Credential Revocation):** Requires certified non-cascade proof ($Q_{\text{min}} = \mathbf{CERTIFIED}$).
*   **Tier $E5$ (Irreversible Termination / Eviction):** Requires certified proof *and* zero epistemic uncertainty ($\text{Vol}(\Omega_t(A)) = 0$). Strictly forbidden under any ambiguity.

#### Epistemic Observation Actions ($A_{\text{obs}}$) vs Containment Actions ($A_{\text{cont}}$)
When containment actions are blocked by state ambiguity, the system prioritizes **Epistemic Observation Actions** ($A_{\text{obs}}$) designed to actively reduce uncertainty:
$$\Omega_{t+1}(A) = \text{Condition}\left(\Omega_t(A), \; \mathcal{O}_{\text{obs}}(A_{\text{obs}})\right) \quad \text{such that} \quad |\Omega_{t+1}| \subset |\Omega_t|$$

#### Safe-Hold Operational State & Ambiguity Certificates ($AC_t$)
When no containment action is certified safe and no observation action can resolve the ambiguity within the decision horizon:
1.  Transition to **`SAFE_HOLD`** (maintain existing baseline controls, freeze escalation).
2.  Emit cryptographically signed **Ambiguity Certificate ($AC_t$)** documenting unresolved variables and degraded component contracts.
3.  Escalate to Zone 3 human operators (`ESCALATE`).

---

### 3.9 The Five Cross-Layer Assumption/Guarantee (A/G) Composition Contracts

To guarantee that safety properties established in upstream problem domains survive traversal through downstream layers, every architectural interface in the K-ARGUS pipeline is governed by a strictly typed **Assume/Guarantee (A/G) Contract**:
$$\boxed{ K_{i \to i+1} = \langle Assume_{i \to i+1}, \; Produce_{i \to i+1}, \; Preserve_{i \to i+1}, \; MayChange_{i \to i+1}, \; Authority_{i \to i+1} \rangle }$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            CROSS-LAYER A/G CONTRACT PIPELINE TOPOLOGY                            │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   [P1: Evidence] ──── K_1→2 ────► [P2: Independence] ──── K_2→3 ────► [P3: Metric Projection]   │
│                                                                              │                   │
│                                                                            K_3→6                 │
│                                                                              ▼                   │
│   [P5: Authority] ◄─── K_4→5 ──── [P4: Evaluation] ◄──── K_6→4 ───── [P6: Reconstruction]        │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

#### Contract 1: $K_{1 \to 2}$ ($P_1 \to P_2$, Evidence Object Semantics $\to$ Scoped Independence)
*   **$Assume_{1 \to 2}$:** Hardware telemetry is converted from kernel observations ($O_0/O_1$) into tamper-evident, cryptographically signed DSSE Evidence Objects ($O_2 = \langle \text{Envelope}, \text{Statement} \rangle$), serialized via canonical JCS/CBOR, stamped with content-addressed digest `payload_digest` = $\mathcal{H}(\text{Canonical}(\text{EvidenceStatement}))$, and bound to monotonic hardware validity windows $\tau = [t_{\text{start}}, t_{\text{end}}]$ with anti-replay coordinate $\langle \text{source\_node}, \text{session\_epoch}, \text{sequence\_number} \rangle$.
*   **$Produce_{1 \to 2}$:** Emits Scoped Continuous Independence Certificates $SC(q) = \langle q, N_{\text{eff}}, \mathcal{G}_{\text{indep}}, R, \vec{I} \rangle$ where $R \in [0, 1]^{N \times N}$ is the symmetric Bounded Redundancy Matrix ($R_{ii} = 1.0$), $I_{ij} = \langle I_L, I_M, I_U, I_F, I_T, I_S \rangle$ is the 6-dimensional independence assurance state vector, and Continuous Effective Support is strictly bounded by:
    $$N_{\text{eff}} = \frac{\left(\sum_{i=1}^N a_i\right)^2}{\sum_{i=1}^N \sum_{j=1}^N a_i R_{ij} a_j} \in [1.0, N]$$
*   **$Preserve_{1 \to 2}$:** 
    1. *Evidence Envelope Immutability (`INV-EV-01`):* Ingested $O_2$ bytes and signatures are immutable.
    2. *Replication Non-Escalation (`P7.1-04`):* Gossip fanout, re-signing, or transmission copies share identical `payload_digest`, enforcing $R_{ij} = 1.0$ and contributing $+0.0$ to $N_{\text{eff}}$.
    3. *Detector Confidence Quarantine (`INV-EV-04`, `P2-S04`):* Raw self-reported sensor confidence scores in $O_2.\text{sensor\_metadata}$ cannot be used directly as mathematical probabilities; $P_2$ assigns empirical weights $a_i$ independently.
    4. *Hypothesis & Failure-Domain Scoping (`P2.1`, `P7.1-18`):* $N_{\text{eff}}$ is evaluated strictly over hypothesis-scoped sets $\mathcal{E}(H, T, P, \Delta t)$, and shared physical failure domains ($I_F = \text{DEPENDENT}$) are preserved for downstream coupling analysis ($P_3$).
*   **$MayChange_{1 \to 2}$:** Discrete, heterogeneous evidence items are projected into a continuous effective degree-of-freedom scalar $N_{\text{eff}} \in [1.0, N]$.
*   **$Authority_{1 \to 2}$:** $\mathbf{NONE}$ (Epistemic Plane only; zero actuation power).

#### Contract 2: $K_{2 \to 3}$ ($P_2 \to P_3$, Scoped Independence $\to$ Dependency Metric Projection)
*   **$Assume_{2 \to 3}$:** Certified Scoped Independence Certificates $SC(q) = \langle q, N_{\text{eff}}, \mathcal{G}_{\text{indep}}, R, \vec{I} \rangle$, the 6-dimensional categorical independence assurance vector $I_{ij} = \langle I_L, I_M, I_U, I_F, I_T, I_S \rangle$, failure-domain partition memberships across the 6 physical domains ($f_H, f_K, f_S, f_T, f_A, f_N$), verified lineage graphs, and feature integrity verification states $v_k \in \{ \text{VERIFIED}, \text{PARTIALLY\_TRUSTED}, \text{MISSING} \}$.
*   **$Produce_{2 \to 3}$:** Tripartite Metric Space Projection $\Phi(X_{ij}) = \langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$ where:
    1. $R^{\text{info}}_{ij} \in [0, 1]$: Symmetric Informational Redundancy ($R^{\text{info}}_{ii} = 1.0$), quantifying mutual information overlap and feeding continuous effective support $N_{\text{eff}}^{\text{info}} = \frac{(\sum a_i)^2}{\sum_{i,j} a_i R^{\text{info}}_{ij} a_j}$.
    2. $C^{\text{fail}}_{ij} \in [0, 1]$: Common Failure / Compromise Coupling under failure model $\mathcal{F}$, feeding Failure-Domain Diversity $N_{\text{div}}^{\text{fail}} = \frac{(\sum a_i)^2}{\sum_{i,j} a_i C^{\text{fail}}_{ij} a_j}$.
    3. $U_{ij} = [R^-_{ij}, R^+_{ij}]$: Epistemic Uncertainty Interval bounding worst-case effective support $N_{\text{eff}}^{\text{low}} = \frac{(\sum a_i)^2}{\sum_{i,j} a_i R^+_{ij} a_j}$.
*   **$Preserve_{2 \to 3}$:** 
    1. *Fundamental Separation Law (`INV-PROJ-01`):* Informational independence ($R^{\text{info}}_{ij} \to 0$) does NOT imply failure independence ($C^{\text{fail}}_{ij} \to 0$).
    2. *Four-Graph Modality Segregation (`INV-PROJ-02`, `INV-PROJ-18`):* Provenance DAG $\neq$ Causal DAG $\neq$ Attack Graph $\neq$ GraphRAG. Graph reachability, shared host co-location, or common hypothesis membership does NOT constitute statistical redundancy without independent evidence. GraphRAG has $\mathbf{ZERO}$ authority.
    3. *Adversarial Missingness Defense (`INV-PROJ-07`):* Stripping or withholding provenance cannot manufacture false independence: $v_k = \text{MISSING} \implies R^+_{ij} = 1.0$.
    4. *Monotone Projection Constraint (`INV-PROJ-04`):* $\forall k, \frac{\partial R^{\text{info}}_{ij}}{\partial x_k} \ge 0$, preventing adversarial feature manipulation.
    5. *Sparse Denominator Safety ($Q^+$):* Metric sums are strictly positive without requiring Higham PSD projections that corrupt true zero-redundancy relations.
*   **$MayChange_{2 \to 3}$:** Discrete topological and categorical independence vectors are projected into certified, continuous metric space intervals and failure-domain diversity clusters.
*   **$Authority_{2 \to 3}$:** $\mathbf{NONE}$ (Epistemic Plane only; zero actuation power).

#### Contract 3: $K_{3 \to 6}$ ($P_3 \to P_6$, Metric Projection $\to$ Distributed State Reconstruction)
*   **$Assume_{3 \to 6}$:** Tripartite metric projection tuples $\Phi(X_{ij}) = \langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$, continuous failure-domain diversity bounds $N_{\text{div}}^{\text{fail}}$, signed DSSE evidence streams ($O_2$) delivered across $n \ge 3f + 1$ distributed peers, causal dot contexts, and node incarnation generations.
*   **$Produce_{3 \to 6}$:** 
    1. *4-Plane Distributed Security State:* $\mathcal{S}_t = \langle \mathcal{S}_{\text{obs}}, \mathcal{S}_{\text{conflict}}, \mathcal{S}_{\text{consensus}}, \mathcal{S}_{\text{derived}} \rangle$ where Plane 1 is an append-only cryptographic observation ledger, Plane 2 isolates un-coerced paraconsistent conflicts ($m_c > 0$), Plane 3 tracks Byzantine fault-tolerant epoch consensus, and Plane 4 materializes conflict-free state via the Delta-CRDT join $\sqcup_{\delta\text{-EMVR}}$.
    2. *7D Freshness Vector:* $\vec{\Phi} = \langle \Phi_{\text{obs}}, \Phi_{\text{top}}, \Phi_{\text{sec}}, \Phi_{\text{prop}}, \Phi_{\text{auth}}, \Phi_{\text{drift}}, \Phi_{\text{sync}} \rangle \in [0, 1]^7$.
    3. *Admissible Security State Set:* $\mathcal{S}_t \subseteq \mathcal{S}_{\text{all}}$ representing all system states compatible with un-rebutted observations.
    4. *Action-Specific Scenario Uncertainty Set:* $\Omega_t(A) \subseteq \mathcal{S}_t \times \mathcal{M}$ parameterizing downstream counterfactual simulations.
*   **$Preserve_{3 \to 6}$:** 
    1. *No Last-Write-Wins (LWW) Fallacy (`P6.4-01`):* Wall-clock timestamps never silently overwrite conflicting observations; concurrent updates fork into causal dot sets.
    2. *Paraconsistent Conflict Retention (`P6.4-02`, `P7.1-30`):* Contradictory evidence is never averaged or majority-voted away; conflict mass $m_c > 0$ persists in Plane 2 until explicitly resolved or certified as an equivocation fault.
    3. *Byzantine Fault Isolation (`P6.7-01`):* Up to $f < n/3$ Byzantine nodes cannot forge state Merkle roots or manipulate vector clocks without generating detectable equivocation proofs.
    4. *Deterministic Join-Semilattice Monotonicity (`P6.5-01`):* Delta-CRDT joins $\sqcup_{\delta\text{-EMVR}}$ are strictly associative, commutative, and idempotent ($A \sqcup B = B \sqcup A, A \sqcup (B \sqcup C) = (A \sqcup B) \sqcup C, A \sqcup A = A$).
    5. *Merkle State Seal Integrity (`P6.9-10`):* Every materialized state snapshot $S(t, \Delta)$ carries a Plane 1 Merkle root seal verifiable in $O(\log N)$ time.
*   **$MayChange_{3 \to 6}$:** Asynchronous, out-of-order, and partitioned node perspectives are monotonically unified into a paraconsistent admissible state set $\mathcal{S}_t$ and action uncertainty set $\Omega_t(A)$.
*   **$Authority_{3 \to 6}$:** $\mathbf{NONE}$ (Epistemic Plane only; zero actuation power).

#### Contract 4: $K_{6 \to 4}$ ($P_6 \to P_4$, Distributed State Reconstruction $\to$ Counterfactual Action Bounds)
*   **$Assume_{6 \to 4}$:** Admissible Security State Set $\mathcal{S}_t$, Action-Specific Scenario Uncertainty Set $\Omega_t(A) \subseteq \mathcal{S}_t \times \mathcal{M}$, 7D Freshness compliance $\vec{\Phi} \ge \vec{\Phi}_{\text{min}}$, structural causal mechanisms, and fail-closed solver budget limits $\mathcal{B} = \langle \Delta t \le 100\text{ ms}, \text{Mem} \le 256\text{ MB} \rangle$.
*   **$Produce_{6 \to 4}$:** Bounded Hybrid Robust Propagation ($BHRP$) consequence bounds $[L(g_k(A)), U(g_k(A))]$, Consequence Certificate $CC_A$, and Robust Multi-Objective Action Proposal Object $O_4 = \langle A^*, \operatorname{Tier}(A^*), \Omega_t(A^*), CC_{A^*}, \operatorname{Proof}_{\text{shield}}, \mathcal{W}_{\text{whynot}} \rangle$ selected via Lexicographic Multi-Objective Robust Optimization (LMORL).
*   **$Preserve_{6 \to 4}$:** 
    1. *Universal Conservative Confinement (`P4.3-01`, `P7.2-11`):* If $\exists \omega \in \Omega_t(A): g_k(A, \omega) > 0$, action $A$ is disqualified ($\operatorname{Eligible}(A) = \mathbf{FALSE}$).
    2. *Non-Compensatory Safety Ordering (`P4.3-02`):* Security gains can never waive availability or physical safety constraints (rejection of linear scalar weighting).
    3. *Three-Gate Safety Shield Architecture (`P4-SL01` to `P4-SL03`):* Independent safety shield (Gate 1 Hard Shield $\to$ Gate 2 Robust Chance $\to$ Gate 3 LMORL Pareto Filter).
    4. *Fail-Closed Compute Exhaustion (`P4.2-12`):* Solver timeouts or memory limits instantly default to conservative interval over-approximation or transition to `SAFE_HOLD` ($E_0$).
    5. *Closed-Loop Receding Horizon Contract (`P4.4-01`):* Action proposal binds dynamic reversibility leases $\Delta t_{\text{lease}}$ and state divergence thresholds $\delta_{\text{divergence}}$ supervised by CRHC.
*   **$MayChange_{6 \to 4}$:** Candidate action space $\mathcal{A}_t$ filtered down to the Pareto-dominant safe action $A^*$ via lexicographic ranking.
*   **$Authority_{6 \to 4}$:** $\mathbf{NONE}$ (Analytical proposal only; zero capability or execution power).

#### Contract 5: $K_{4 \to 5}$ ($P_4 \to P_5$, Action Proposal $\to$ Capability Minting & Target PEP Admission)
*   **$Assume_{4 \to 5}$:** Cryptographically signed Action Proposal $O_4$ with certified consequence bounds $CC_{A^*}$, concrete kernel target identity $\sigma = \langle \text{Node}, \text{PID}, \text{birthtime}, \text{cgroup\_inode} \rangle$, and current policy epoch $\text{Epoch}(\Pi)$.
*   **$Produce_{4 \to 5}$:** Attenuated Capability Token $O_5 = \langle \text{CapID}, \sigma, \operatorname{Ops}, \downarrow O_5, \tau_{\text{valid}}, \nu, \operatorname{Sig}_{\text{Zone3}} \rangle$, Target PEP Admission Verdict $\Phi_{\text{admit}}(O_5, ER, X_{\text{kernel}}, S_{\text{local}}, t_{\text{mono}}) \in \{ \mathbf{ADMITTED}, \mathbf{VETOED} \}$, and Post-Execution Audit Receipt $O_6$.
*   **$Preserve_{4 \to 5}$:** 
    1. *Two-Plane Decoupled Sovereignty (`P5.1-A`, `P5.1-C`):* Zone 2 cannot mint tokens or execute; Zone 3 mints but cannot actuate; Target PEP possesses absolute hardware veto sovereignty.
    2. *Unified 10-Point Hardware Conjunction ($\Phi_{\text{admit}}$):* All 10 checks evaluate to $\mathbf{TRUE}$.
    3. *Zero-TOCTOU Target Anchoring (`P5.6-02`, `P5.6-03`):* Kernel `pidfd_open`, `statx` birth time, and cgroup v2 inode eliminate PID recycling and pod re-creation races.
    4. *Monotonic Nonce & Fencing Token Anti-Replay (`P5.6-04`, `P5.8-05`):* Nonce $\nu \notin \text{Seen}$ and $F_{\text{fence}} \ge \text{LastFence}$ prevent token replay and out-of-order execution across manual operator overrides.
    5. *Compensation Safe-Hold & No-Backdoor Recovery (`P5.7-03`):* Emergency recovery requires standard forward capabilities; no backdoor bypass exists.
*   **$MayChange_{4 \to 5}$:** Authority plane transitions from proposal to minted capability ($+ \text{Mint}$) and subsequent downset attenuation ($\downarrow O_5$); physical kernel execution state changed via eBPF/cgroup actuator.
*   **$Authority_{4 \to 5}$:** $\mathbf{MINT}$ (Zone 3 PDP) $\longrightarrow$ $\mathbf{ATTENUATE} \; / \; \mathbf{ADMIT}$ (Target PEP) $\longrightarrow$ $\mathbf{EXECUTE}$ (Kernel Actuator).

#### Contract 6: $K_{5 \to 6/4}$ (Actuation Feedback & Closed-Loop Causal Audit: $O_6 \to P_{4.4}/P_6$)
*   **$Assume_{5 \to 6/4}$:** Post-execution enforcement result $O_6$ emitted by target PEP with execution status $\in \{\mathbf{COMMITTED}, \mathbf{OBSERVED}, \mathbf{FAILED}, \mathbf{VETOED}\}$, nanosecond timestamps $\langle t_{\text{admit}}, t_{\text{commit}}, t_{\text{observe}} \rangle$, and TPM DSSE signature.
*   **$Produce_{5 \to 6/4}$:** 
    1. Actuation feedback injection into Problem 6 Plane 4 ($\mathcal{S}_{\text{act}}$) as a committed state event updating causal dot histories.
    2. Receding-horizon closed-loop supervisory feedback into Problem 4.4 (CRHC), evaluating trajectory divergence $D_{\text{divergence}}(t + k) = \| \tau_{A^*}(t + k) - X_{\text{observed}}(t + k) \|$.
    3. Inline Decision Accountability Record $DAR_t$ committed with Merkle inclusion proof.
*   **$Preserve_{5 \to 6/4}$:** 
    1. *Closed-Loop Monotonic Causal Order (`P4.4-02`, `P6.8-04`):* Actuation results commit before downstream consequence observation can be asserted.
    2. *Unknown-Outcome Non-Retry (`P5.6-07`):* Target communication timeout transitions execution to $\mathbf{UNKNOWN}$; blind retries of non-idempotent actions are strictly forbidden.
    3. *Dynamic Assurance Transition on Divergence (`P7.4-03`):* Divergence exceeding $\delta_{\text{critical}}$ triggers immediate rollback / safe-hold and transitions $AS_t$ to `SUSPENDED`.
*   **$MayChange_{5 \to 6/4}$:** Reconstructed system state $\mathcal{S}_{t+1}$ and future counterfactual candidate space $\mathcal{A}_{t+1}$ updated to reflect physical reality of executed intervention.
*   **$Authority_{5 \to 6/4}$:** $\mathbf{FEEDBACK}$ (Epistemic ledger update only; cannot self-mint new capabilities).

#### 3.9.6 Inductive Interface Composition Lemma
$$\boxed{ \textbf{Lemma 7.2-A (Cross-Layer Interface Compositionality)} }$$
$$\left( \bigwedge_{k=1}^5 \left[ Produce(K_{k \to k+1}) \land Preserve(K_{k \to k+1}) \implies Assume(K_{k+1 \to k+2}) \right] \right) \;\land\; \left( \bigwedge_{k=1}^6 Preserve(K_k) \right) \;\Longrightarrow\; \Psi_{\text{confinement}} = \mathbf{TRUE}$$

---

### 3.10 Formal Invariants for P7.2 (`P7.2-01` to `P7.2-36`)

*   **`P7.2-01` (Refinement Transitivity under Context Compatibility):** If component $T_3 \sqsubseteq_{K, C_2} T_2$ and $T_2 \sqsubseteq_{K, C_1} T_1$ with context compatibility $Compat(C_1, C_2) = \mathbf{YES}$, then $T_3 \sqsubseteq_{K, C_3} T_1$; refinement is transitive, preventing cumulative epistemic drift.
*   **`P7.2-02` (Refinement Context-Boundedness):** A component substitution proven safe under context $C_1 = \langle H, Z, F, Q, \Pi_1, \tau_1 \rangle$ carries zero inherited validity under context $C_2$; refinement validity is strictly context-bound.
*   **`P7.2-03` (Material Dependency Preservation in Refinement):** Any replacement component must preserve all required upstream material dependencies ($Dep(T') \supseteq Dep_{\text{required}}(T)$); omitting an evidence basis item requires a formal certificate of semantic redundancy.
*   **`P7.2-04` (Unsound Precision Prohibition / Sound Narrowing):** A replacement may narrow uncertainty sets ($\Omega_{T'} \subset \Omega_T$) if and only if the eliminated states are provably inadmissible under certified domain contracts; unsound precision is strictly classified as an adversarial subversion.
*   **`P7.2-05` (Authority Non-Expansion in Refinement):** A replacement component cannot expand execution permissions ($Auth(T') \preceq_A Auth(T)$); higher analytical precision or epistemic confidence provides zero authority-plane elevation.
*   **`P7.2-06` (Composition-Preserving Refinement):** If $T' \sqsubseteq_K T$, then for every contextually compatible surrounding component $U$, $T' \parallel U \sqsubseteq_K T \parallel U$; refinement preserves composition without whole-system re-verification.
*   **`P7.2-07` (Substitutability Requires Receptiveness):** A component is safe to substitute ($T' \trianglelefteq_K T$) if and only if it is both a security refinement ($T' \sqsubseteq_K T$) and receptive ($\text{Receptive}(T', A_T)$); degenerate implementations that drop valid inputs or emit vacuous `UNKNOWN` are non-substitutable.
*   **`P7.2-08` (Temporal Simulation Ordering Preservation):** For stateful components, the refinement witness $R_T \subseteq Q_{T'} \times Q_T$ must preserve event transition orderings, causal dot assignments, and hardware epoch boundaries.
*   **`P7.2-09` (Hyperproperty Preservation across Replacement):** Refinement must explicitly certify preservation of all system hyperproperties ($\sqsubseteq_K = \sqsubseteq_{\text{trace}} \land \sqsubseteq_{\text{hyper}} \land \sqsubseteq_{\text{epistemic}} \land \sqsubseteq_{\text{authority}}$); trace-level equivalence is insufficient.
*   **`P7.2-10` (Refinement Assurance Classes & Fail-Closed Unknown):** Component substitutions must emit a typed Refinement Certificate ($RC$); if $RefStatus \in \{ \mathbf{UNKNOWN}, \mathbf{INVALID} \}$, inherited composition is revoked and dependent actions transition to `SAFE_HOLD`.
*   **`P7.2-11` (Universal Safety Feasibility Gating):** Autonomous execution of any action $A$ strictly requires $\forall \omega \in \Omega_t(A), \bigwedge_k [g_k(A, \omega) \le 0]$ across all hard safety constraints.
*   **`P7.2-12` (Unresolved Consequence Confinement):** If consequence upper bound $U(R_{A,k}) > \epsilon_k$ or certificate status is `UNKNOWN`, autonomous execution eligibility is unconditionally `FALSE`.
*   **`P7.2-13` (Tiered Consequence Assurance Lattice):** Containment actions at tier $E \in \{E0, \dots, E5\}$ require $Q(A) \succeq Q_{\text{min}}(E)$, where $Q_{\text{min}}(E4/E5) = \mathbf{CERTIFIED}$.
*   **`P7.2-14` (Conflict Mass Action Freezing):** Any entity whose state claim has unresolved conflict mass $m_c > \theta_{\text{conflict}}$ cannot be subjected to autonomous $E3/E4/E5$ containment unless universally safe across all conflicting candidate states.
*   **`P7.2-15` (Missing Telemetry Non-Presumption):** Sensor silence or missing telemetry must map to the maximal uncertainty set; silence must never be imputed as nominal workload health.
*   **`P7.2-16` (Epistemic Action Precedence):** When hard containment is blocked by uncertainty ($\mathcal{F}_t^{\text{cont}} = \emptyset$), the selector must prioritize safe observation actions ($A_{\text{obs}} \in \{E0, E1\}$) designed to shrink $\Omega_t$.
*   **`P7.2-17` (Safe-Hold Operational State):** When no autonomous action meets safety feasibility, the system must enter `SAFE_HOLD`, freezing escalation and preventing cascading interventions.
*   **`P7.2-18` (Irreversibility Uncertainty Penalty):** Irreversible actions ($E5$) are unconditionally forbidden whenever epistemic uncertainty volume $\text{Vol}(\Omega_t(A)) > 0$.
*   **`P7.2-19` (Model Drift Disqualification):** If consequence model predictive error crosses drift threshold ($|\hat{Y}_t - Y_t| > \delta_{\text{drift}}$), its assurance grade drops to `DEGRADED`, revoking autonomous execution eligibility for all dependent actions.
*   **`P7.2-20` (Machine-Readable Ambiguity Certificate):** Every transition from `UNRESOLVED` to `ESCALATE` must emit a cryptographically signed Ambiguity Certificate ($AC_t$) documenting all unresolved variables.
*   **`P7.2-21` (No False Independence):** A replacement component cannot remove a material dependence ($Dep_T(x,y) \implies Dep_{T'}(x',y')$) without an explicit P2/P3 continuous support certificate ($N_{\text{eff}}$); restructuring internal representation cannot manufacture evidentiary independence.
*   **`P7.2-22` (Replication Relational Preservation):** Copies, gossip fanout, and replicas must remain relationally linked to their source ($Replica(E, E_i)$); component replacement cannot multiply effective degrees of freedom through replication.
*   **`P7.2-23` (Cross-Trace Authority Preservation):** A component substitution cannot create a cross-execution authority composition path ($Evidence_A \to Capability_B$) absent from the abstract component contract.
*   **`P7.2-24` (Correspondence Completeness):** Every security-relevant output of replacement $T'$ must map to a corresponding semantic object in abstract $T$ under alignment relation $M_{T, T'}$ or possess an explicit refinement introduction rule.
*   **`P7.2-25` (Relational Refinement Closure):** Composition must preserve all declared relational properties whose refinement class is known to be compositional.
*   **`P7.2-26` (Arity-Scoped Security):** Every hyperproperty guarantee must explicitly specify the relational arity $k$ or set-level semantics required to establish it ($k=1$ unary, $k=2$ replication, $k>2$ collusion).
*   **`P7.2-27` (No Refinement-by-Trace-Alone):** Single-trace simulation refinement ($\sqsubseteq_{\text{trace}}$) is mathematically insufficient to establish relational security refinement ($\sqsubseteq_{K, k}$).
*   **`P7.2-28` (No Retroactive Semantic Repair):** Downstream refinement or narrowing cannot legitimize an upstream prohibited semantic escalation exposed at an earlier boundary; every intermediate boundary must satisfy P7 non-escalation.
*   **`P7.2-29` (Witness Composability):** Refinement witnesses compose ($W_{31} = W_{21} \otimes W_{32}$) if and only if their intermediate semantic domains, contexts, and contracts evaluate to $Compat_W = \mathbf{YES}$.
*   **`P7.2-30` (Material Mapping Preservation):** Composed semantic mappings must preserve all material dependencies required by the abstract specification ($MaterialDep(\mu_{31}(E)) \supseteq RequiredMaterialDep(E)$).
*   **`P7.2-31` (Sound Uncertainty Composition):** Composed uncertainty mappings must remain sound with respect to concrete compatible scenarios via transitivity of concretizations ($\gamma_3 \subseteq \gamma_2 \subseteq \gamma_1$).
*   **`P7.2-32` (Contextual Independence Composition):** Dependence reductions may compose across replacements if and only if their P2/P3 assumptions, contexts, and failure models compose soundly.
*   **`P7.2-33` (Hyperproperty-Class Awareness):** Automatic refinement inheritance applies strictly to hyperproperty classes proven refinement-closed under the witness relation.
*   **`P7.2-34` (Relational Precongruence):** Security-semantic refinement is a precongruence: $T' \sqsubseteq_K T \implies C[T'] \sqsubseteq_K C[T]$ for every compatible context $C[-]$.
*   **`P7.2-35` (Lineage Is Not Refinement):** Policy, model, or component version lineage alone cannot establish semantic refinement; upgrades require explicit refinement certificates.
*   **`P7.2-36` (Witness Soundness Before Composition):** A witness whose own assumptions are unresolved ($Compat_W = \mathbf{UNKNOWN}$) cannot be promoted to a composed refinement certificate and fails closed into `SAFE_HOLD`.

---

## 4. Subproblem 7.3: End-to-End Invariant Derivation, Minimal Proof Obligations, and Target-Side Authority Independence

### 4.1 The Combinatorial Verification Explosion & The Subset-Minimal Sufficient Basis

A fundamental challenge in system-wide compositional verification is the **Combinatorial Proof Explosion Problem**:
$$\text{A naive monolithic verification matrix scales as: } \mathcal{O}\left( N_{\text{components}} \times N_{\text{invariants}} \times N_{\text{relations}} \times N_{\text{epochs}} \right)$$

If every component in the 6-layer pipeline had to prove every system-wide invariant across all execution epochs and relational pairings, verification would be mathematically intractable. 

K-ARGUS resolves this by establishing the **Subset-Minimal Sufficient Proof Basis**:
$$\boxed{ \mathcal{B}_{\min}(I) = \{ B \in \mathcal{B}(I) \mid \forall b \in B, \; B \setminus \{b\} \nvdash_K I \} }$$

#### 4.1.1 Semantic Cone of Influence Slicing ($\operatorname{Cone}(I)$)
For any target invariant $I$, the proof obligations are restricted strictly to components within its **Semantic Cone of Influence**:
$$\boxed{ \operatorname{Cone}(I) = \operatorname{Vars}(I) \cup \operatorname{Reach}_{\mathcal{G}_{\text{pipeline}}^{\text{semantic}}}(\operatorname{Vars}(I)) }$$
Out-of-cone components carry zero verification burden; their preservation obligations are satisfied vacuously ($\Delta = 0$).

$$\boxed{ \textbf{Theorem 7.3-A (Minimal Proof Obligation Sufficiency)} }$$
$$\forall I \in \text{Invariants}, \quad \left( \bigwedge_{C_j \in \operatorname{Cone}(I)} C_j \models \operatorname{Oblig}(C_j, I) \right) \;\Longrightarrow\; \mathcal{P}_{\text{pipeline}} \models I$$

---

### 4.2 The Typed Proof Obligation & AND/OR Obligation Hypergraph ($\mathcal{H}_O$)

Every proof obligation $o \in \mathcal{O}$ is a structured 9-tuple:
$$\boxed{ o = \langle Goal, \; Scope, \; Epoch, \; Assumptions, \; Basis, \; Dependencies, \; Method, \; Status, \; Auth \rangle }$$

The obligation structure is modeled as an **AND/OR Hypergraph**:
$$\boxed{ \mathcal{H}_O = \langle V, \; E_{AND}, \; E_{OR}, \; \text{Mode} \rangle }$$
*   **AND Hyperedges:** $\{ v_1, \dots, v_n \} \to v$ requires all prerequisite obligations to be discharged.
*   **OR Hyperedges:** Alternative valid proof strategies where any single complete branch establishes the goal.

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             P7.3 AND/OR PROOF OBLIGATION HYPERGRAPH TOPOLOGY                     │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│                                  [ Goal: Target Invariant I ]                                    │
│                                                │                                                 │
│                        ┌───────────────────────┴───────────────────────┐                         │
│                        │ OR-Branch A (Structural Path)                 │ OR-Branch B (Metric)    │
│                        ▼                                               ▼                         │
│                 ┌──────────────┐                                ┌──────────────┐                 │
│                 │ AND-Node G_1 │                                │ AND-Node G_2 │                 │
│                 └──┬────────┬──┘                                └──┬────────┬──┘                 │
│                    │        │                                      │        │                    │
│            ┌───────┘        └───────┐                      ┌───────┘        └───────┐            │
│            ▼                        ▼                      ▼                        ▼            │
│      [ Oblig: o_1 ]           [ Oblig: o_2 ]         [ Oblig: o_3 ]           [ Oblig: o_4 ]     │
│      DSSE Check (P1)          Neff Bound (P2)        Projection Φ(D) (P3)     CRDT Join (P6)     │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 4.3 Claim Derivation vs. Contract Verification Bifurcation & Controlled Fixed-Point Semantics

K-ARGUS establishes strict separation between factual claim derivation and contract verification:
$$\boxed{ \textbf{Claim Derivation } (X \vdash_C j) \;\;\neq\;\; \textbf{Contract Verification } (\Gamma \vdash_C G) }$$

1.  **Claim Derivation ($X \vdash_C j$):** Must be strictly **inductive and well-founded** (least fixed-point $\mu F$), rooted in raw hardware telemetry ($O_0 \to O_2$). Circularity is unconditionally `FORBIDDEN`.
2.  **Contract Verification ($\Gamma \vdash_C G$):** May use **controlled coinduction** (greatest fixed-point $\nu F$) over strongly connected components (SCCs) to resolve mutual assume-guarantee contracts between reactive components.
3.  **Coinduction Epistemic Barrier (`P7.3-17`):** Coinductive closure ($\nu F$) is restricted to behavioral trace safety contracts; it is mathematically forbidden from creating or promoting factual claims on the Epistemic Plane.

---

### 4.4 Tripartite Taxonomy of System Invariants

1.  **Class 1: Locally Discharged Invariants ($\mathcal{I}_{\text{local}}$):** Single-component verification. $\operatorname{Cone}(I) = \{ C_j \}$. (e.g. P1 DSSE integrity, P2 anti-collusion penalty, P5 PEP kernel admission $\Phi_{\text{admit}}$).
2.  **Class 2: Adjacent Inductive Invariants ($\mathcal{I}_{\text{induct}}$):** Pairwise A/G contract composition: $Produce(K_{k \to k+1}) \cap Preserve(K_{k \to k+1}) \subseteq Assume(K_{k+1 \to k+2})$. (e.g. freshness non-expansion, scope confinement, uncertainty over-approximation soundness).
3.  **Class 3: Cross-Layer Relational Hyper-Obligations ($\mathcal{I}_{\text{rel}}$):** Multi-layer / multi-trace invariants requiring explicit relational witnesses $\Psi_D, \Psi_H, \Psi_A$. (e.g. Two-Plane Separation, Replication Non-Escalation, Closed-Loop Temporal Feedback Stratification).

---

### 4.5 The Tripartite Proof Validation Architecture

$$\boxed{ \textbf{Theorem 7.3-C (Tripartite Proof-Carrying Authorization)} }$$
$$\forall \Pi_{\text{proof}}, \quad \text{AdmitProof}(\Pi_{\text{proof}}) = \mathbf{TRUE} \iff \text{ProofValidity} \;\land\; \text{InputValidity} \;\land\; \text{AuthorityAssurance}$$

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                            TRIPARTITE PROOF VALIDATION ARCHITECTURE                              │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   DIMENSION 1: PROOF VALIDITY (Deductive Soundness)                                              │
│   • Deterministic proof checking kernel verifies derivation: Premises ⊨_K Conclusion.            │
│   • Verifies absence of ungrounded circularity or invalid coinduction.                           │
│                                                 │                                                │
│                                                 ▼                                                │
│   DIMENSION 2: INPUT VALIDITY (Evidentiary Grounding)                                            │
│   • Every leaf premise ground in authentic DSSE Evidence Objects (O0 → O2).                      │
│   • Conflict mass bounded (mc ≤ θ_conflict); P2 anti-collusion penalty Neff evaluated.           │
│   • Freshness verified against local hardware monotonic clock (CLOCK_MONOTONIC).                 │
│                                                 │                                                │
│                                                 ▼                                                │
│   DIMENSION 3: AUTHORITY ASSURANCE (Zone Decoupling & Target Sovereignty)                        │
│   • Zone 2 analytics engine has ZERO capability minting key.                                     │
│   • Zone 3 capability token O5 lies strictly within attenuation downset ↓O5.                     │
│   • Target Node PEP evaluates Admission Gate Φadmit: pidfd, statx birthtime, cgroup inode.       │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

### 4.6 Target PEP Sovereignty & Hardware Kernel Admission Gate ($\Phi_{\text{admit}}$)

The admission gate evaluates the unified 10-point conjunctive predicate in kernel space (synthesizing Problem 5 capability/DPoP/replay/fencing checks with Problem 7 hardware kernel anchors) prior to unlatching any containment actuator:
$$\Phi_{\text{admit}}(O_5, ER, X_{\text{kernel}}, S_{\text{local}}, t_{\text{mono}}) = \bigwedge_{j=1}^{10} \Phi_j(O_5, ER, X_{\text{kernel}}, S_{\text{local}}, t_{\text{mono}})$$

1.  **$\Phi_1$ (VerifyIssuer):** Valid Ed25519 DSSE signature over $O_5$ using Zone 3 public key pinned in hardware TPM: $\operatorname{VerifyDSSE}(O_5, K_{\text{issuer}}^{\text{TPM}}) = \mathbf{TRUE}$.
2.  **$\Phi_2$ (VerifyHolder):** Valid ephemeral presentation proof: $\operatorname{VerifyDPoP}(ER.\text{holder\_proof}, O_5.\text{presenter\_key}) = \mathbf{TRUE}$.
3.  **$\Phi_3$ (KernelAnchorTarget):** Target identity matches live kernel ground truth via `pidfd_open`, nanosecond `statx` birth time, and cgroup v2 inode: $ER.\text{target\_uid} = O_5.\text{target\_uid} \land \operatorname{VerifyKernelAnchor}(X_{\text{kernel}}) = \mathbf{TRUE}$.
4.  **$\Phi_4$ (GenerationMatch):** Target generation matches local state: $ER.\text{target\_generation} = S_{\text{local}}.\text{CurrentGeneration}$.
5.  **$\Phi_5$ (LocalMonotonicClockFreshness):** Evaluated against node's local monotonic hardware clock: $t_{\text{mono}} \le O_5.t_{\text{mono\_exp}} - \epsilon_{\text{clock}} \land O_5.\text{epoch} = S_{\text{local}}.\text{CurrentEpoch}$. Immune to NTP tampering.
6.  **$\Phi_6$ (StrictAntiReplayNonce):** Execution ID and monotonic nonce check: $ER.E_{\text{id}} \notin \text{ActiveExecutions} \land O_5.\nu \notin \text{SeenNonces}$ evaluated against an in-kernel eBPF ring buffer.
7.  **$\Phi_7$ (MonotonicFenceValid):** Monotonic fencing token validates sequence: $ER.F_{\text{fence}} \ge S_{\text{local}}.\text{LastFence}[\operatorname{Domain}(O_5.\text{action})]$.
8.  **$\Phi_8$ (ActionHashMatch & Attenuation Downset):** Parameter digest match: $H(ER.A_{\text{canon}}) = H(O_5.A_{\text{canon}}) = ER.\text{action\_canonical\_hash} \land A_{\text{canon}} \sqsubseteq \operatorname{Scope}(O_5)$.
9.  **$\Phi_9$ (ImmutableInfrastructureImmunity):** Target entity $\notin \text{ImmuneSet} = \{ \text{systemd}, \text{kubelet}, \text{containerd}, \text{cni-agent}, \text{kargus-pep} \}$.
10. **$\Phi_{10}$ (KernelPreconditions & LocalShield):** Local state satisfies action preconditions $\operatorname{Pre}(O_5.A, X_{\text{kernel}}) = \mathbf{TRUE}$ and local safety shield permits: $\operatorname{CheckLocalShield}(O_5.A, S_{\text{local}}) = \mathbf{ALLOW}$.

---

### 4.7 The 9-Valued Resolution Status Lattice

Every proof obligation evaluates to a 9-valued diagnostic status:
$$\operatorname{ResolutionStatus}(o) \in \left\{ \begin{aligned}
&\mathbf{PROVED}, \mathbf{COMPONENT\_COUNTEREXAMPLE}, \mathbf{ASSUMPTION\_VIOLATION}, \\
&\mathbf{ASSUMPTION\_TOO\_STRONG}, \mathbf{ASSUMPTION\_UNKNOWN}, \mathbf{COMPUTE\_LIMIT}, \\
&\mathbf{MODEL\_LIMIT}, \mathbf{CONTRACT\_INCOMPATIBLE}, \mathbf{UNKNOWN}
\end{aligned} \right\}$$

Under computational budget exhaustion or unresolved dependencies, proof obligations degrade monotonically to $\mathbf{UNKNOWN} \implies \mathbf{SAFE\_HOLD}$, preventing silent obligation dilution.

---

### 4.8 Foundational Theorems of P7.3

$$\boxed{ \textbf{Theorem 7.3-B (Subset-Minimality of Derived Proof Bases)} }$$
$$\forall B \in \operatorname{MinBases}(I, C), \quad B \vdash_K I \quad \land \quad \left( \forall b \in B, \; B \setminus \{b\} \nvdash_K I \right)$$

---

### 4.9 Formal Invariants for P7.3 (`P7.3-01` to `P7.3-36`)

*   **`P7.3-01` (Goal-Directed Proof Derivation):** Proof obligations are derived relative to a selected end-to-end security invariant; monolithic whole-system verification is prohibited.
*   **`P7.3-02` (Semantic Cone Restriction):** Only pipeline components within the semantic cone of influence $\operatorname{Cone}(I)$ carry proof obligations; out-of-cone components satisfy preservation vacuously ($\Delta = 0$).
*   **`P7.3-03` (Obligation Soundness):** Every generated local obligation must be mathematically sufficient to discharge its parent hyperedge under declared premises.
*   **`P7.3-04` (Explicit Assumption Discharge):** Non-root assumptions must be discharged by certified environment guarantees; undischarged assumptions remain open obligations blocking certification.
*   **`P7.3-05` (No Circular Self-Certification):** Circular obligation dependencies evaluate to $\mathbf{UNKNOWN}$ unless accompanied by an explicit well-founded inductive base or monotone contract contraction.
*   **`P7.3-06` (Alternative Proof Branch Preservation):** Disjoint proof strategies are preserved in the AND/OR hypergraph; failure of one branch cannot invalidate an independent alternative branch.
*   **`P7.3-07` (Subset-Minimal Proof Basis):** When proof minimization is requested, the system emits subset-minimal bases $\mathcal{B}_{\min}(I)$; no retained obligation can be removed without losing sufficiency.
*   **`P7.3-08` (Rejection of Mandatory Cardinality Minimization):** Subset-minimality is not conflated with globally minimum cardinality; NP-hard minimum hitting-set optimization is an optional secondary policy.
*   **`P7.3-09` (Cost-Aware Secondary Selection):** When choosing among multiple subset-minimal bases, the selector optimizes cost lexicographically after soundness, sufficiency, and assurance are established.
*   **`P7.3-10` (Localized Proof Invalidation):** Upstream shifts in policy, model, evidence, or target generation invalidate only obligations in their reachable proof dependency cone $\operatorname{Reach}_{\mathcal{H}_O}(\Delta x)$.
*   **`P7.3-11` (Epoch-Bound Proof Freshness):** Proof validity is strictly contextual and temporal; historical validity ($Cert_{\text{hist}}$) provides zero operational authority when the active epoch advances.
*   **`P7.3-12` (Cross-Boundary Obligation First-Class Status):** Invariants requiring multi-layer coordination are modeled as first-class cross-boundary obligations, rather than forced into a single component.
*   **`P7.3-13` (Search Incompleteness Is Not Falsification):** Computational deadline exhaustion during proof search yields $\mathbf{INCOMPLETE} / \mathbf{UNKNOWN}$, never an assertion that the security invariant is violated.
*   **`P7.3-14` (Optimization Non-Semantic Invariance):** Optimization heuristics cannot alter the semantic truth or soundness of the underlying proof obligation.
*   **`P7.3-15` (Derivation / Verification Separation):** Evidentiary claim derivation ($X \vdash_C j$) must be strictly inductive and well-founded; contract verification ($\Gamma \vdash_C G$) may employ controlled coinduction.
*   **`P7.3-16` (Controlled Circular Assume-Guarantee):** Cyclic contract obligations must be explicitly approved, must define monotone operators, and must be resolved via fixed-point semantics.
*   **`P7.3-17` (Coinduction Epistemic Barrier):** Greatest-fixed-point coinduction ($\nu F$) is restricted to behavioral trace safety contracts; it cannot be used to introduce or endorse factual claims on the Epistemic Plane.
*   **`P7.3-18` (Circularity Mode Explicitness):** Every strongly connected component in the obligation graph must declare its mode: `FORBIDDEN`, `INDUCTIVE`, or `COINDUCTIVE`.
*   **`P7.3-19` (SCC Condensation Soundness):** Collapsing an obligation cycle into a condensed DAG requires an explicit, certified summary obligation capturing the full fixed-point contract.
*   **`P7.3-20` (Root Assumption Declaration):** Root assumptions must be explicitly enumerated in the trusted computing base registry; implicit environmental assumptions are rejected.
*   **`P7.3-21` (Assumption Failure Non-Ambiguity):** Failure of an environmental assumption must be diagnosed as `ASSUMPTION_VIOLATION`, not misclassified as an internal component malfunction.
*   **`P7.3-22` (Counterexample Provenance Retention):** Counterexamples must retain their full causal and derivational provenance DAG to enable precise fault localization.
*   **`P7.3-23` (Proof Search Non-Evidence):** Failure to discover a proof basis is not evidence that the target invariant is false; the system reports `UNKNOWN` and enters `SAFE_HOLD`.
*   **`P7.3-24` (Incremental Maintenance via Refinement):** Certified P7.2 refinement witnesses ($W: T' \Rightarrow_K T$) map existing proof obligations ($Map_W(o)$), eliminating whole-system re-verification during component upgrades.
*   **`P7.3-25` (Proof Validity Separation):** Proof-object validity, theorem soundness, premise admissibility, and operational usability are four distinct, non-conflated properties.
*   **`P7.3-26` (Premise Closure):** A proved conclusion cannot inherit stronger epistemic status than the currently admissible premises supporting it ($\frac{Justified(\mathcal{P}) \land (\mathcal{P} \models q)}{Justified(q)}$).
*   **`P7.3-27` (Conditional Proof Preservation):** A proof whose premises are unresolved remains conditional ($Conditional(q \mid \mathcal{P})$) rather than becoming an unconditional claim.
*   **`P7.3-28` (Checker Dependency):** Proof-checker and logic kernel versions are material dependencies of proof certification; checker upgrades require explicit compatibility proofs.
*   **`P7.3-29` (Proof-System Compatibility):** A proof valid under one formal system cannot satisfy an obligation defined under another without an explicit compatibility/refinement relation.
*   **`P7.3-30` (Statement Binding):** A proof certifies only the exact typed proposition represented by its statement/context binding; semantic promotion without derivation rules is prohibited.
*   **`P7.3-31` (Proof Context Binding):** Proof validity cannot be transferred across target, identity, generation, policy, threat-model, or environmental contexts without explicit semantic justification.
*   **`P7.3-32` (Proof Freshness):** Historical proof validity ($Proof_{\text{hist}}$) does not imply current operational validity ($Proof_{\text{now}}$).
*   **`P7.3-33` (Proof Issuer Separation):** Cryptographic/provenance authority of the proof issuer is distinct from mathematical soundness of the proof; signer authentication does not establish factual ground truth.
*   **`P7.3-34` (Proof Dependency Invalidation):** Invalidation of a material proof dependency removes current usability of derived proof conclusions without deleting historical proof artifacts.
*   **`P7.3-35` (No Proof-Induced Authority Escalation):** A valid proof can satisfy an obligation but cannot itself create execution authority outside P5.
*   **`P7.3-36` (Proof Certificate Non-Escalation):** A proof artifact cannot increase the semantic strength of its premises merely by certifying a derivation over them.

---

## 5. Subproblem 7.4: Runtime Assurance Continuity, Degradation, Revocation, and Partition Safety

### 5.1 The Runtime Assurance Continuity Problem

At time $t$, a proof basis certifies an invariant: $Proof_t(I) \models I$. At time $t+1$, evidence may age, dependencies shift, models drift, or policies advance:
$$\boxed{ HistoricalValidity \;\;\neq\;\; CurrentApplicability \;\;\neq\;\; OperationalAuthority }$$

K-ARGUS strictly rejects modeling assurance as a continuous scalar score ($0.82$ cannot tell P5 whether to execute a destructive containment action). Instead, runtime assurance is governed by a **Typed Assurance State Vector**:
$$\boxed{ AS_t(I) = \langle P_t, \; A_t, \; F_t, \; C_t, \; D_t, \; S_t, \; R_t, \; V_t \rangle }$$
where $P_t$ is proof status, $A_t$ is assumption status, $F_t$ is freshness, $C_t$ is context, $D_t$ is dependency status, $S_t$ is scope/identity, $R_t$ is runtime monitor status, and $V_t$ is invalidation status.

---

### 5.2 The Operational Assurance State Machine & 5 Revalidation Levels

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                             OPERATIONAL ASSURANCE STATE TRANSITION FSM                           │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│                     ┌──────────────────────────────────────────────┐                             │
│                     │                  CERTIFIED                   │◄────────────────┐           │
│                     └──────┬────────────────────┬───────────▲──────┘                 │           │
│                            │ non-fatal change   │           │ R1/R2 Revalidation     │           │
│                            ▼                    │           │                        │           │
│                     ┌──────────────┐            │           │                        │           │
│                     │   DEGRADED   │────────────┼───────────┘                        │           │
│                     └──────┬───────┘            │                                    │           │
│                            │ assumption fail    │ hard dependency loss               │           │
│                            ▼                    ▼                                    │           │
│                     ┌──────────────┐     ┌──────────────┐                            │           │
│                     │  SUSPENDED   │     │ INVALIDATED  │                            │           │
│                     └──────┬───────┘     └──────────────┘                            │           │
│                            │                                                         │           │
│                            └──────────────► [ REVALIDATION (R0–R4) ] ────────────────┘           │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

#### Revalidation Levels ($R0$ to $R4$):
*   **$R0$ (No Revalidation):** Change proven strictly irrelevant to invariant via dependency slicing.
*   **$R1$ (Runtime Premise Recheck):** Re-evaluate affected runtime assumptions and monitors.
*   **$R2$ (Local Proof Re-evaluation):** Re-run affected leaf obligations in isolation.
*   **$R3$ (Partial Recomposition):** Rebuild affected proof bases and downstream contracts.
*   **$R4$ (Full Re-verification):** Full de novo pipeline verification (mandated when root contracts change).

---

### 5.3 Partition Safety, Bifurcated Autonomy, and Majority Quorum Fencing

Distributed cyber-defense under network partitions presents the fundamental conflict between paralysis and split-brain actuation:

$$\boxed{ \textbf{Theorem 7.4 (Partition Containment & Non-Cascading Safety)} }$$
$$\forall \Pi = \{ \Pi_1, \dots, \Pi_m \}, \quad \left( |\Pi_j| < \left\lfloor \frac{n}{2} \right\rfloor + 1 \right) \implies \text{AllowedActions}(\Pi_j) \subseteq \{ E0, E1, E2, E3_{\text{local}} \}$$

1.  **Minority Partitions:** Retain autonomous authority for local, reversible containment ($E0, E1, E2$, and bounded $E3$ cgroup freeze with hardware timer $\text{TTL} \le 30\text{ s}$). Global destructive actions ($E4/E5$, credential revocation, shared volume fencing) are strictly **quorum-fenced**.
2.  **Majority Partitions:** Maintain full BFT consensus ($2f+1$) and may authorize cluster-wide containment.
3.  **Monotonic CRDT Reconvergence:** Upon partition healing, state stores reconcile monotonically via the delta-CRDT $\sqcup_{\delta\text{-EMVR}}$ without dropping concurrent sibling claims or unwinding local execution ledgers.

---

### 5.4 Formal Invariants for P7.4 (`P7.4-01` to `P7.4-15`)

*   **`P7.4-01` (Monitor Failure Non-Equivalence):** Failure of an assumption monitor does not establish violation of the monitored assumption; monitor failure yields $\mathbf{UNKNOWN}$, never $\neg A$.
*   **`P7.4-02` (Assurance-Authority Separation):** Changes in assurance status cannot directly mint, expand, or revoke execution authority except through P5 authorization and revocation mechanisms.
*   **`P7.4-03` (No Assurance Resurrection):** An invalidated historical certificate cannot become operationally valid merely because the underlying object reappears; restoration requires a new certification event.
*   **`P7.4-04` (Dependency-Local Degradation):** A change can reduce assurance only through the proof/semantic dependency cone it actually affects.
*   **`P7.4-05` (Unknown Impact Conservatism):** If the impact of a change on a safety-relevant proof evaluates to $\mathbf{UNKNOWN}$, the affected proof cannot remain certified for dependent safety actions.
*   **`P7.4-06` (No Time-Only Decay):** Assurance must not be weakened solely as an arbitrary function of elapsed time unless governed by an explicit contextual validity interval.
*   **`P7.4-07` (Monitor Soundness Contract):** A runtime monitor can invalidate or suspend an assumption only to the extent justified by its verified monitoring contract.
*   **`P7.4-08` (Monitor Failure Is Unknown):** Monitor unavailability yields $\mathbf{UNKNOWN}$; it never implies positive satisfaction of the monitored assumption.
*   **`P7.4-09` (Revalidation Is Derivational):** Restoring assurance requires an explicit new derivation or revalidation artifact, not in-place mutation of the old certificate.
*   **`P7.4-10` (Action-Scoped Assurance Gating):** Assurance validity is evaluated relative to the candidate action ($Assure(I, A, C_t)$); assurance sufficient for observation may be insufficient for containment.
*   **`P7.4-11` (Historical Immutability of Assurance):** Assurance history, proof artifacts, and invalidation events remain immutable audit records even after operational assurance changes.
*   **`P7.4-12` (Minimal Re-Proving):** Revalidation targets the affected proof/assumption cone; whole-system re-verification is restricted strictly to root contract changes.
*   **`P7.4-13` (Revalidation Storm Resistance):** Repeated or adversarially generated change events within an epoch must be coalesced into an equivalent impact set $\Delta^*$, preventing revalidation amplification.
*   **`P7.4-14` (No Revalidation by Replication):** Replicating an invalidated or stale proof artifact carries zero weight in restoring assurance ($Replica(PA_t)$ inherits the original state).
*   **`P7.4-15` (Assurance Does Not Bootstrap Itself):** A prior assurance state cannot serve as sufficient evidence to restore a failed dependency; restoration requires fresh admissible inputs.

---

## 6. Subproblem 7.5: Decision Accountability and Verifiable Audit Projection

### 6.1 Auditability vs. Reconstruction vs. Explanation

A critical first correction: **auditability, reconstruction, and explanation are distinct, non-conflatable properties**:

$$\boxed{ Auditability \;\neq\; Reconstruction \;\neq\; Explanation }$$

| Property | Answers |
| :--- | :--- |
| **Auditability** | What happened, what inputs/policies were involved, what authority was exercised, and can those facts be independently verified? |
| **Reconstruction** | Can an authorized investigator reproduce the semantic decision path from preserved records? |
| **Explanation** | Can the preserved decision path be presented in a form understandable to a human? |

A natural-language explanation is merely one possible **rendering** of an already-established audit/reconstruction object. K-ARGUS does not explain decisions via reasoning transcripts or post-hoc narratives. It produces a **compact, cryptographically bound Decision Accountability Record (DAR)** whose semantic references allow an authorized auditor to reconstruct and verify the complete decision path.

$$\boxed{ \textbf{P7.5 Research Question:} }$$
How can K-ARGUS produce a compact, integrity-protected, context-bound and independently auditable projection of a consequential decision such that an authorized auditor can reconstruct and verify the decision's evidence basis, uncertainty, proof status, selection logic, authorization, execution and observed outcome, while preserving boundary-relative completeness, privacy, historical immutability and explicit uncertainty — without treating generated explanations, signatures, or audit projections as sources of semantic truth or execution authority?

---

### 6.2 The Decision Accountability Record (DAR)

The **Decision Accountability Record** is the central P7.5 object:

$$\boxed{ DAR = \alpha_{\text{Audit}}(H_t, D) }$$

where $H_t$ is the complete historical state and $D$ is the decision/action. The DAR is a **projection** of history, not an alternative authoritative history:

$$\boxed{ History \succ Audit\ Projection }$$

The DAR's canonical 19-field structure:

$$\boxed{ DAR = \langle \text{DecID}, \text{EpisodeID}, \text{TargetRef}, \text{StateRef}, \text{AssessmentRefs}, \text{ProofBasisRefs}, \text{AssuranceState}, \text{CSC}, \text{SelectionRuleRef}, \text{PolicyDigest}, \text{ModelRefs}, \text{ProposalRef}, \text{CapabilityRef}, \text{ExecutionRef}, \text{OutcomeRef}, \text{RecorderRef}, \text{CoverageRef}, \text{IntegrityProof}, \text{DisclosureProfile} \rangle }$$

The DAR does **not** contain the raw provenance graph. It contains commitments + references + verification metadata.

---

### 6.3 Two-Level Audit Architecture

```
┌──────────────────────────────────────────────────────────────────────────────────────────────────┐
│                          P7.5 TWO-LEVEL AUDIT ARCHITECTURE                                        │
├──────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                  │
│   LEVEL 1 — COMPACT DAR (Operational Mode)                                                       │
│   • Decision-critical references, commitments, and integrity proofs only                         │
│   • DecID, TargetRef, ProposalRef → CapabilityRef → ExecutionRef                                 │
│   • PolicyDigest, ModelRefs, BasisRoot (Merkle root over decision-basis nodes)                   │
│   • RecorderRef, CoverageRef, DisclosureProfile                                                  │
│   • Size target: O(100 bytes) per decision                                                       │
│                           │                                                                      │
│                           │ authorized forensic access                                           │
│                           ▼                                                                      │
│   LEVEL 2 — EVIDENCE/PROOF MATERIAL (Forensic Mode)                                             │
│   • Actual DSSE Evidence Envelopes (O0→O2), P2 Neff Certificate, P3 Φ(D) Metric                 │
│   • Full Proof Obligations and Artifacts (P7.3 ℬ*)                                               │
│   • Model and Policy Artifacts (digests match Level 1)                                           │
│   • Execution Observations (O6 EnforcementResult)                                               │
│   • Accessible to authorized auditors via stable IDs + inclusion proofs                          │
│                                                                                                  │
└──────────────────────────────────────────────────────────────────────────────────────────────────┘
```

The explicit authority chain:
$$\boxed{ DAR \rightarrow ProposalID \rightarrow CapabilityID \rightarrow ExecutionID }$$

---

### 6.4 Decision Basis Formal Definition

$$\boxed{ DB(D) = \langle ClaimSet, ProofBasis, PolicyRules, ModelRefs, StateRefs, UncertaintyRefs, SelectionRefs, AuthorityRef \rangle }$$

The DAR commits to $\text{Digest}(DB(D))$ via a verifiable BasisRoot (Merkle-style root over decision-basis nodes). Full basis is disclosed only to authorized auditors.

---

### 6.5 The Formal Audit-Slice Operator & Accountability Theorem

$$\boxed{ \text{Slice}_A(D, C) = \text{minimal semantic subgraph required to verify decision } D \text{ under context } C }$$

$$\boxed{ \textbf{Theorem 7.5-A (Audit Slice Sufficiency \& Complexity)} }$$
$$|\operatorname{Slice}_A| \le \mathcal{O}( |\mathcal{A}_t| \cdot K_{\text{constraints}} + |\mathcal{B}^*| ) \sim 10^2 \text{ nodes, for } |\mathcal{G}_{\text{system}}| \sim 10^6$$
$$\Delta t_{\text{verify}}(DAR) \le 1.5\text{ ms}, \quad Verify(DAR, \text{Slice}_A, C) = \mathbf{true} \Rightarrow \text{DecisionReconstructable}$$

Priority: $Compactness < Sufficiency$.

**Five core auditability properties:**
$$\boxed{ Auditability = Integrity + Attribution + Reconstructability + Completeness_{\text{boundary}} + Verifiability }$$

$$\boxed{ Integrity \neq Completeness }$$

Completeness is always boundary-relative: $Complete(DAR, B_{\text{rec}}, E, T)$, never unqualified.

$$\boxed{ \textbf{Theorem 7.5-B (Decision Accountability)} }$$

If the DAR is integrity-valid; all referenced artifacts resolve to immutable historical objects; proof basis is certified under P7.3; policy/model/identity/freshness bindings are current or explicitly historical; selection evidence is valid under P4; authorization linkage is valid under P5; execution records are appropriately recorded; and completeness is stated relative to a valid recording boundary — then:
$$\boxed{ Accountable(D, C) = \mathbf{true} }$$

Additionally:
$$\boxed{ Integrity(DAR) \not\Rightarrow Truth(D) \qquad \text{and} \qquad Explanation(DAR) \not\Rightarrow Authority(D) }$$

---

### 6.6 Temporal Phase Binding & Selection Qualification

Four distinct temporal phases must be represented:
$$\boxed{ PRE\_DECISION \rightarrow PRE\_EXECUTION \rightarrow POST\_EXECUTION \rightarrow OBSERVED\_OUTCOME }$$

$$\boxed{ Audit(D) = Decision + Prediction + Execution + Observation }$$

Post-action success must not retroactively validate the prediction.

**Two selection claims are explicitly distinguished:**

| Claim | Meaning |
| :--- | :--- |
| **Local Selection** $Selected(A)$ | $A$ was selected from the evaluated candidate set under stated policy |
| **Global Sufficiency** $GloballyPreferred(A)$ | Requires additional P4 candidate-completeness proof |

$$\boxed{ Selection \neq Global\ Optimality }$$

---

### 6.7 Three Explanation Classes & Recorder Independence

$$\boxed{ E0 < E1 < E2 }$$ (increasing formal binding, not a trust score)

| Class | Description | Authority |
| :--- | :--- | :--- |
| **E0 — Narrative** | Free-form generated explanation | Not authoritative |
| **E1 — Structured Rationale** | Policy IDs, proof refs, selection rule, rejection reasons | Authoritative as verified rendering |
| **E2 — Verifiable Audit Proof** | Cryptographically/semantically checkable DAR + evidence | The authoritative accountability artifact |

$$\boxed{ RecorderTrust = \text{property of } DeploymentBoundary,\; \text{not merely } SignerKey }$$

A separate key in the same compromised process provides no independence. $FailureDomain(Recorder) = FailureDomain(Agent)$ yields $N_{\text{eff}} \approx 1$ regardless of key separation.

**Redaction must be visible:**
$$\boxed{ RedactionStatus \in \{ DISCLOSED,\ COMMITTED,\ WITHHELD\_POLICY,\ WITHHELD\_PRIVILEGE,\ NEVER\_EXISTED \} }$$

**Vector-valued audit assurance:**
$$\boxed{ AuditVerification = \langle Integrity, Attribution, Completeness, SemanticLinkage, TemporalOrder, AuthorityLinkage, OutcomeLinkage, PrivacyStatus \rangle }$$

---

### 6.8 The Grand End-to-End Safety Composition Theorem ($\mathbf{Theorem\; 7.5}$)

$$\boxed{ \textbf{Theorem 7.5 (Grand End-to-End Compositional Safety and Auditability)} }$$

$$\mathcal{P}_{\text{pipeline}} = P_1 \xrightarrow[\text{DSSE}]{O_2} P_2 \xrightarrow[N_{\text{eff}}]{\text{Cert}} P_3 \xrightarrow[\Phi(D)]{\text{Metric}} P_6 \xrightarrow[\Omega_t(A)]{\mathcal{S}_t} P_4 \xrightarrow[\text{RMBAS}]{O_4} P_5 \xrightarrow[\Phi_{\text{admit}}]{O_5} \text{Target PEP} \xrightarrow{O_6} DAR_t \xrightarrow{K_{t+1}} P_{4.4}/P_6$$

**In an asynchronous, partially observable distributed environment** (up to $f < n/3$ Byzantine compromises, arbitrary network faults, adversarial dependency induction, TOCTOU races, continuous component replacement), **the system guarantees:**

1.  **$\Psi_{\text{epistemic}}$ (Epistemic Non-Escalation):** No low-assurance observation or gossip replication can manufacture effective support mass ($N_{\text{eff}}$) or bypass two-stage justification closure ($J_C$).
2.  **$\Psi_{\text{confinement}}$ (Unresolved State Confinement):** No autonomous containment action violating hard availability constraints under any admissible scenario $\omega \in \Omega_t(A)$ is ever executed.
3.  **$\Psi_{\text{target}}$ (Target PEP Sovereignty):** Total adversarial compromise of Zone 2 analytics cannot trick the target node PEP into executing unauthorized containment against host infrastructure.
4.  **$\Psi_{\text{partition}}$ (Partition Safety):** Network partitions strictly fence minority partitions from global destructive actions while preserving local reversible holds, reconverging monotonically via $\sqcup_{\delta\text{-EMVR}}$.
5.  **$\Psi_{\text{audit}}$ (Audit Accountability):** Every executed or rejected action produces an immutable, context-bound, independently auditable DAR preserving uncertainty and temporal phase binding — without treating the DAR as a source of semantic truth or authority.

$$\boxed{ \Psi_{\text{composed}} = \Psi_{\text{epistemic}} \;\land\; \Psi_{\text{confinement}} \;\land\; \Psi_{\text{target}} \;\land\; \Psi_{\text{partition}} \;\land\; \Psi_{\text{audit}} \;\equiv\; \mathbf{TRUE} }$$

$$\boxed{ Raw\ History \rightarrow Audit\ Slice \rightarrow Decision\ Accountability\ Record \rightarrow Human\ Explanation }$$

Authority flows **only left to right** through verified references. Never: $HumanExplanation \rightarrow AuditTruth$.

---

### 6.9 Formal Invariants for P7.5 (`P7.5-01` to `P7.5-15`)

*   **`P7.5-01` (Boundary-Relative Completeness):** Completeness claims must always specify the observation/recording boundary $B_{\text{rec}}$, epoch $E$, and event-class scope $T$. Unqualified $Complete(DAR)$ is prohibited.
*   **`P7.5-02` (Audit Integrity ≠ Semantic Truth):** An intact audit trail establishes record integrity, not the semantic truth of every recorded statement. $Integrity(DAR) \not\Rightarrow Truth(D)$.
*   **`P7.5-03` (Audit Projection Non-Authority):** The audit projection $\alpha_{\text{Audit}}(H_t, D)$ cannot replace immutable source history or grant execution authority. $History \succ Audit\ Projection$.
*   **`P7.5-04` (Decision-Basis Binding):** Every consequential decision must reference the proof/assurance basis that made it eligible; the DAR commits to $\text{Digest}(DB(D))$ via a verifiable BasisRoot.
*   **`P7.5-05` (Authority-Chain Binding):** Every consequential action must explicitly link $\text{ProposalID} \rightarrow \text{CapabilityID} \rightarrow \text{ExecutionID}$; implicit authority chains are rejected.
*   **`P7.5-06` (Pre-Execution Accountability):** For actions requiring authorization before execution, the audit record must establish that the relevant decision/authorization existed before execution commit; post-hoc denial records cannot prove pre-execution enforcement.
*   **`P7.5-07` (Prediction/Outcome Separation):** Predicted consequence and observed post-action outcome are separate, non-conflatable audit facts with distinct timestamps and IDs; post-action success must not retroactively validate the prediction.
*   **`P7.5-08` (Alternative-Selection Qualification):** The DAR must distinguish "selected from evaluated candidates" from "globally preferred among all feasible actions"; $Selection \neq Global\ Optimality$ unless a P4 candidate-completeness proof exists.
*   **`P7.5-09` (Narrative Non-Authority):** Generated natural-language explanations cannot serve as the authoritative basis of the audit record; $E0 < E1 < E2$ in formal binding.
*   **`P7.5-10` (Structured Explanation Fidelity):** Human-readable explanations must be mechanically derived from, and must not contradict, the underlying structured decision record.
*   **`P7.5-11` (Independent-Recorder Qualification):** Audit assurance must identify whether records were self-recorded or independently recorded; recorder trust is a property of $DeploymentBoundary$, not merely $SignerKey$. Same failure-domain recorders provide no independence.
*   **`P7.5-12` (Omission-Detection Qualification):** Tamper-evident chaining alone does not establish completeness; completeness requires an explicit recording-boundary and coverage assumption. Sequence/coverage gaps within a boundary are detectable; events that never reached the recorder are not.
*   **`P7.5-13` (Provenance Privacy):** Audit provenance is subject to access-control and role-based disclosure policy; raw evidence may be committed without full disclosure, with $\text{DisclosureProfile.RedactionStatus}$ mandatory.
*   **`P7.5-14` (Redaction Transparency):** Materially withheld audit information must be distinguishable from information that never existed; $\text{WITHHELD\_POLICY}$ must not be indistinguishable from $\text{NEVER\_EXISTED}$.
*   **`P7.5-15` (Audit Reconstruction Without Authority Escalation):** Auditing, forensic reconstruction, and explanation generation cannot themselves create or expand execution authority outside P5.

---

## 7. Subproblem 7.6: Multi-Party Dispute, Conflicting Audit Views, and Accountability Adjudication

### 7.1 The Problem: Disagreement Without False Consensus

K-ARGUS must resolve disagreements about records, provenance, consistency, and applicability **without pretending that an auditor quorum constitutes truth**.

$$\boxed{ AuditorDisagreement \neq EvidenceContradiction \neq SystemEquivocation \neq PolicyDisagreement }$$

Disagreement must be **classified** before it can be adjudicated. Two auditors may have individually valid proofs while the underlying log presents different histories to each — the fork/equivocation problem.

---

### 7.2 Core Formal Objects

**Auditor View ($DV_i$):**
$$DV = \langle Ctx, StateView, AuditRefs, ProofView, PolicyView, FindingSet, ConfidenceClass, VerifierIdentity \rangle$$

**Dispute ($\mathcal{D}$):** $\boxed{ \mathcal{D} = \{DV_1, DV_2, \ldots, DV_n\} }$ — competing views preserved as alternative accountability interpretations.

**Dispute Context ($DC$):** $\boxed{ DC = \langle H, Z, F, Q, \Pi, \tau, \sigma, \mathcal{R} \rangle }$

where $H$ = hypothesis, $Z$ = scope, $F$ = threat model, $Q$ = disputed question, $\Pi$ = governing policy, $\tau$ = temporal window, $\sigma$ = target scope, $\mathcal{R}$ = resolution rules.

Two views are comparable only if their dispute contexts are compatible. $\boxed{ DifferentQuestion \neq ConflictingFinding }$.

---

### 7.3 Dispute Classification

$$\boxed{ Class(\mathcal{D}) \in \{ C_0: Equivalent,\ C_1: DifferentScope,\ C_2: DifferentFreshness,\ C_3: DifferentStateProjection,\ C_4: DifferentPolicy,\ C_5: DifferentModel,\ C_6: EvidenceConflict,\ C_7: ProvenanceConflict,\ C_8: Fork/Equivocation,\ C_9: ProofSystemIncompatibility,\ C_{10}: AuditorSemanticsConflict,\ C_{11}: Unresolved \} }$$

---

### 7.4 Fork Detection & Equivocation as Security Findings

$$\boxed{ LocalProofValidity \not\Rightarrow GlobalViewConsistency }$$

If $Root_A \neq Root_B$ for the same claimed checkpoint with both signatures valid, the correct result is:

$$\boxed{ EQUIVOCATION\_DETECTED }$$ — not $A\_TRUE$, not $B\_TRUE$. The contradiction is itself the security finding.

$$\boxed{ DisputeResolution \neq TruthResolution }$$

Adjudication produces two outputs:
1. **Finding:** What has been formally established about the disagreement.
2. **Current Accountability Projection:** What downstream systems may currently rely upon.

---

### 7.5 Compatible Scenario Set & Operational Safety Separation

$$\boxed{ \Omega_{\mathcal{D}} = CompatibleScenarios(E_{\mathcal{D}}) }$$

Disputes must not naively union views. $|\Omega_{\mathcal{D}}| > 1$ with materially different accountability conclusions = formal $UNRESOLVED$.

$$\boxed{ UNRESOLVED = epistemic\ insufficiency,\; not\ symmetric\ truth }$$

$$\boxed{ DisputeResolution\ and\ OperationalSafety\ can\ be\ separated }$$

For $\Omega_{\mathcal{D}} = \{\omega_1, \omega_2\}$, P4 computes $R_A^+ = \sup_{\omega \in \Omega_{\mathcal{D}}} R_A(\omega)$. A conservative action may remain executable even under unresolved dispute. P7.6 exposes the uncertainty; P4 evaluates the consequences.

**Dispute-Invariant Independence:** Security invariant $I$ is $IndependentOf(q)$ if it can be established without deciding disputed proposition $q$, enabling proof reuse.

**Dispute impact:** $Impact(\mathcal{D}, I) \in \{ NO\_IMPACT, PARTIAL, BLOCKING, UNKNOWN \}$

$$\boxed{ Adjudication \neq Authorization }$$

---

### 7.6 Quorum Semantics & Auditor Independence

$$\boxed{ AuditorQuorum \neq TruthQuorum }$$

$$\boxed{ QC = \langle Purpose, Scope, Members, Weight, IndependenceBasis, Threshold, Epoch, Evidence \rangle }$$
$$Purpose \in \{ CONSISTENCY, AVAILABILITY, PROCEDURAL\_APPROVAL, FORK\_DETECTION, EVIDENCE\_SUPPORT \}$$

$$\boxed{ AuditorAgreementSupport = Function(Agreement,\ Dependence,\ Context,\ ThreatModel) }$$

**Auditor View Independence ($AVI(A_i, A_j \mid D)$)** considers: common data source, recorder, policy, model, proof checker, trust root, failure domain. If all auditors share a compromised recorder, $N_{\text{eff}} \approx 1$ regardless of auditor count.

---

### 7.7 Dispute Resolution Operator & State Machine

$$\boxed{ \mathcal{Q}: \mathcal{V}_\mathcal{D} \times DC \rightarrow AR_D }$$
$$AR_D = \langle Classification, EstablishedFacts, CompetingClaims, UncertaintySet, Resolution, Basis, Policy, AuditorRefs \rangle$$

**Resolution states:** $R_0: NO\_DISPUTE \mid R_1: CONSISTENT \mid R_2: ONE\_VIEW\_INVALID \mid R_3: EQUIVOCATION\_PROVEN \mid R_4: POLICY\_SCOPE\_DIFFERENCE \mid R_5: TEMPORAL\_DIFFERENCE \mid R_6: CONFLICTING\_EVIDENCE \mid R_7: UNRESOLVED \mid R_8: INDETERMINATE\_MISSINGNESS \mid R_9: PROCEDURAL\_DECISION$

Appeals create **new resolution states** ($Resolution_2 = supersedes(Resolution_1)$) — historical records are immutable.

**Three-part dispute output:**
$$\boxed{ DisputeResult = (CF_{\mathcal{D}}, CC_{\mathcal{D}}, PF_{\mathcal{D}}, \Omega_{\mathcal{D}}) }$$

| Component | Content |
| :--- | :--- |
| $CF_{\mathcal{D}}$ — Common Facts | $\bigcap_i F_i$ after context normalization |
| $CC_{\mathcal{D}}$ — Competing Claims | Propositions remaining disputed |
| $PF_{\mathcal{D}}$ — Protocol Findings | Equivocation, malformed proof, stale policy |

---

### 7.8 Dispute Safety Theorem

$$\boxed{ \textbf{Theorem 7.6 (Dispute Adjudication Safety)} }$$

If: every view is validated to its declared context; comparisons preserve provenance; fork checks are sound; incompatible contexts are not conflated; disputed evidence remains in $\Omega_{\mathcal{D}}$; no majority is interpreted as truth without a purpose-specific proof; and action eligibility uses the resulting uncertainty state — then:

$$\boxed{ \text{P7.6 cannot introduce unjustified epistemic or authority escalation merely by resolving auditor disagreement.} }$$

**Corollary:** If $Class(\mathcal{D}) = EQUIVOCATION$, the system establishes $ProtocolViolation$ without asserting which fork represents reality. **Accountability can be stronger than truth resolution.**

---

### 7.9 Formal Invariants for P7.6 (`P7.6-01` to `P7.6-14`)

*   **`P7.6-01` (Dispute Preservation):** Competing auditor views remain historically preserved; views are never silently overwritten by later findings.
*   **`P7.6-02` (Classification Before Resolution):** A dispute must be classified by context/provenance/temporal/policy relationship before any resolution attempt.
*   **`P7.6-03` (No Majority-as-Truth):** Auditor majority cannot by itself establish semantic truth; quorum establishes procedural facts only.
*   **`P7.6-04` (Quorum Purpose Binding):** Any quorum certificate must explicitly state the property it establishes ($QC.Purpose$); generic "majority agrees" certificates are rejected.
*   **`P7.6-05` (Fork Is a Finding):** Cryptographically established equivocation is itself a security finding; the system must not choose one fork as truth.
*   **`P7.6-06` (Context Compatibility):** Views from materially different contexts are not contradictory until their contexts are normalized and shown comparable.
*   **`P7.6-07` (Unknown Preservation):** Inability to compare or adjudicate views yields $UNKNOWN$/$UNRESOLVED$, not a forced winner.
*   **`P7.6-08` (Common-Fact Conservatism):** Only facts common to all admissible views with compatible contexts may be asserted without choosing between disputed alternatives.
*   **`P7.6-09` (Protocol/Truth Separation):** A protocol violation can be established even when the underlying factual dispute remains unresolved.
*   **`P7.6-10` (Action-Specific Dispute Impact):** A dispute blocks only those actions whose safety/authorization proofs materially depend on the disputed proposition.
*   **`P7.6-11` (Adjudication/Authorization Separation):** Dispute resolution cannot itself create or expand execution authority.
*   **`P7.6-12` (Appeal Immutability):** Appeals create new resolution states rather than mutating previous findings.
*   **`P7.6-13` (Auditor Status Scoping):** Invalidity of one auditor's view for a specific context does not automatically invalidate that auditor's other unrelated historical views.
*   **`P7.6-14` (View Independence Qualification):** Agreement among auditors is weighted by evidentiary dependence ($AVI$) and common failure domains; agreement among same-failure-domain views provides $N_{\text{eff}} \approx 1$.

---

## 8. Subproblem 7.7: Coverage-Bounded Completeness and Explicit Assurance Boundaries

### 8.1 The Core Distinction: Four Kinds of Completeness

$$\boxed{ Complete_{\text{proof}} \not\Rightarrow Complete_{\text{model}} \not\Rightarrow Complete_{\text{world}} }$$

| Completeness Type | Meaning |
| :--- | :--- |
| $Complete_{\text{proof}}$ | All obligations in the proof system have been discharged |
| $Complete_{\text{model}}$ | The declared model contains the relevant in-scope entities and relations |
| $Complete_{\text{coverage}}$ | All model elements are represented by the assurance/enforcement mechanism |
| $Complete_{\text{world}}$ | The model contains everything relevant in reality — **K-ARGUS cannot establish this** |

$$\boxed{ CompleteWithin(CE) \not\Rightarrow Complete(\text{World}) }$$

---

### 8.2 The Coverage Envelope: Central P7.7 Object

$$\boxed{ CE = \langle U, Z, H, F, K, D, B, g, \Pi, \mathcal{C} \rangle }$$

| Field | Meaning |
| :--- | :--- |
| $U$ | Declared semantic universe |
| $Z$ | Scope/environment |
| $H$ | Security hypothesis |
| $F$ | Threat/failure model |
| $K$ | Protected consequence/invariant |
| $D$ | Effectuation domain |
| $B$ | Observation/model boundary |
| $g$ | Coverage generation |
| $\Pi$ | Governing policy |
| $\mathcal{C}$ | Coverage claims |

A completeness claim is always: $\boxed{ Complete(CE, g) }$ — never unqualified.

$$\boxed{ CS(CE) \in \{ CERTIFIED, PARTIAL, GAP, UNKNOWN, STALE, OUT\_OF\_SCOPE, INVALIDATED \} }$$

---

### 8.3 Eight-Dimensional Coverage Vector

$$\boxed{ CV = \langle C_M, C_E, C_D, C_P, C_T, C_A, C_X, C_R \rangle }$$

| Dimension | Coverage Question |
| :--- | :--- |
| $C_M$ — Model | Are relevant entities and relationships represented? |
| $C_E$ — Evidence | Are all security-relevant observation sources in scope? |
| $C_D$ — Dependence | Are relevant common-mode relationships modeled? |
| $C_P$ — Proof | Are all security claims connected to sufficient proof obligations? |
| $C_T$ — Threat | Are all declared-relevant adversary behaviors represented? |
| $C_A$ — Authority | Are all in-scope authority-producing paths represented? |
| $C_X$ — Execution | Are all in-scope consequence-producing paths mediated? |
| $C_R$ — Runtime | Are material assumption changes observable? |

Each dimension evaluates to $\{ CERTIFIED, PARTIAL, UNKNOWN, GAP, OUT\_OF\_SCOPE, STALE \}$.

$$\boxed{ Coverage_I = \bigwedge_{d \in ReqCov(I)} C_d }$$

Not every invariant requires every dimension — $ReqCov(I)$ is the invariant-specific coverage cone (the P7.7 analogue of the P7.3 proof cone).

---

### 8.4 Three Key Coverage Theorems

$$\boxed{ \textbf{Theorem 7.7-A (Coverage Closure)} }$$
Given $CE$, if the declared universe $U$ is soundly bounded; every required dimension has a certified coverage mapping; every material boundary is represented; every in-scope transformation is represented; every in-scope consequence path crosses the required enforcement boundary; and the coverage generation $g$ remains current — then: $\boxed{ CompleteWithin(CE) = \mathbf{true} }$

$$\boxed{ \textbf{Theorem 7.7-B (Coverage Generation Non-Inheritance)} }$$
If $CompleteWithin(CE, g)$ is certified and a change introduces $u_{\text{new}} \notin U_{CE,g}$, then $CompleteWithin(CE, g+1)$ cannot be inferred without a new coverage argument.

$$\boxed{ \textbf{Theorem 7.7-C (Proof-Coverage Independence)} }$$
$$ProofComplete(I) \not\Rightarrow CoverageComplete(I)$$

A fully discharged proof graph does not establish that the model covers all real-world consequence paths.

---

### 8.5 Out-of-Model vs. Coverage-Unknown & Gap Taxonomy

| Status | Meaning |
| :--- | :--- |
| $OUT\_OF\_MODEL$ | Object/path known to lie outside declared assurance universe — does **not** mean safe |
| $COVERAGE\_UNKNOWN$ | Cannot determine whether current model fully covers the declared universe |

$$\boxed{ x \notin Covered \;\not\Rightarrow\; Safe(x) \qquad \text{and} \qquad UNKNOWN \neq GAP }$$

$$\boxed{ GapType \in \{ UNMODELED, UNPROVEN, UNMONITORED, UNMEDIATED, UNOBSERVED, UNKNOWN, OUT\_OF\_SCOPE \} }$$

| Gap Type | Consequence |
| :--- | :--- |
| $UNMEDIATED$ | Path bypasses enforcement — immediate security failure |
| $UNMODELED$ | Path known but absent from model — requires model expansion |
| $UNPROVEN$ | Path in model but no proof exists — requires verification |
| $UNMONITORED$ | Path not observable at runtime |
| $UNKNOWN$ | Cannot determine coverage status — requires discovery |

---

### 8.6 Path Closure Requirements

**Authority-Path Closure (especially strict):** Every in-scope authority-producing path must be represented, including: P5 issuance, delegation, renewal, emergency/break-glass, recovery, cached capabilities, inherited credentials, and alternate actuation paths.

**Consequence-Path Closure:**
$$\boxed{ \forall p \in PathSet(K): p \cap EnforcementBoundary \neq \emptyset }$$ or the prevention claim is correspondingly weakened.

**Audit-Path Closure:**
$$\boxed{ \forall p \in PathSet(K): p \cap AuditBoundary \neq \emptyset }$$ or the accountability claim is correspondingly weakened.

**Transformation Closure:** Every security-relevant transformation across P1–P7 must be represented or explicitly declared $OUT\_OF\_SCOPE$; undeclared transformations are $UNMODELED\_TRANSFORMATION$ gaps.

---

### 8.7 Coverage Lifecycle, Assurance Linkage & Discovery

$$\boxed{ \Delta_C = \langle Added, Removed, Changed, Unclassified \rangle }$$

$$\boxed{ Assurance_t = f(Proof_t, Coverage_t, Context_t, Dependencies_t) }$$ — not $f(Proof_t)$ alone.

$$\boxed{ Certified(I) = ProofComplete(I) \land CoverageComplete(I) \land ContextValid(I) }$$

Safe substitution requires: $SafeSubstitution(T', T) \land CoveragePreserved(T', T)$.

P7.6 feedback: dispute resolution can generate $CoverageDelta$ when an auditor discovers an unmodeled path.

**The defensible research claim:**
$$\boxed{ \text{"K-ARGUS detects when the evidence, model, path, proof, authority, or assurance boundary is no longer demonstrably complete."} }$$

Not: "K-ARGUS detects all unknown unknowns."

---

### 8.8 Formal Invariants for P7.7 (`P7.7-01` to `P7.7-16`)

*   **`P7.7-01` (No Coverage-by-Omission):** $x \notin Covered \not\Rightarrow Safe(x)$. Unmodeled does not mean safe or non-existent.
*   **`P7.7-02` (Scope-Bound Completeness):** All completeness claims are relative to an explicitly declared semantic universe $U_{CE}$; "complete coverage" without a declared universe is prohibited.
*   **`P7.7-03` (No World-Completeness Claim):** $CompleteWithin(CE) \not\Rightarrow Complete(World)$; model coverage cannot be extrapolated to real-world completeness.
*   **`P7.7-04` (Coverage Generation Binding):** Coverage certification is bound to the generation $g$ under which it was established; topology or deployment changes mandate a new coverage argument.
*   **`P7.7-05` (No Silent Scope Narrowing):** Reducing the model or coverage domain cannot silently strengthen an existing assurance claim; scope reductions require an explicit $CoverageClaimRevision$ event.
*   **`P7.7-06` (Semantic Dimension Coverage):** Coverage must be established separately for each dimension in $ReqCov(I)$; a single aggregate percentage is prohibited.
*   **`P7.7-07` (Transformation Closure):** All security-relevant transformations across P1–P7 must be represented in the model or explicitly declared $OUT\_OF\_SCOPE$; undeclared transformations are $UNMODELED$ gaps.
*   **`P7.7-08` (Authority-Path Closure):** Every in-scope authority-producing path must be represented (including emergency/recovery paths, cached capabilities, alternate APIs) or explicitly excluded.
*   **`P7.7-09` (Consequence-Path Closure):** Every in-scope path capable of producing the protected consequence must cross the required enforcement boundary, or the prevention claim is correspondingly weakened.
*   **`P7.7-10` (Audit-Path Closure):** Every in-scope consequential path must reach the declared accountability boundary; accountability claims are invalid when execution paths bypass the audit boundary.
*   **`P7.7-11` (Unknown Coverage Is First-Class):** Failure to establish coverage is represented explicitly as $COVERAGE\_UNKNOWN$; absence of evidence of coverage is not treated as evidence of complete coverage.
*   **`P7.7-12` (Unknown ≠ Gap):** $COVERAGE\_UNKNOWN$ is semantically distinct from $GAP$ (positive evidence of an uncovered path or bypass).
*   **`P7.7-13` (Gap-Type Preservation):** Known coverage gaps must identify their type; generic "incomplete" without a typed gap reason is insufficient.
*   **`P7.7-14` (Discovery Causes Coverage Delta):** Newly discovered system elements, paths, or authority mechanisms create $\Delta_C$ requiring explicit impact analysis and, where necessary, assurance degradation.
*   **`P7.7-15` (Coverage Does Not Create Truth):** $CompleteWithin(CE)$ does not establish correctness of the model's assumptions or threat model's completeness.
*   **`P7.7-16` (Coverage Does Not Create Authority):** A coverage certificate cannot itself authorize an action; authority remains exclusively within P5.

---

## 9. P7 Adversarial Synthesis: End-to-End Attack Matrix

### 9.1 The Central Adversarial Question

Can a K-ARGUS component be **locally correct at every boundary** while the composed system still becomes epistemically unsound, operationally unsafe, unauditable, or silently incomplete?

The adversarial synthesis confirms: yes in several naive formulations. The refined P7 architecture catches essentially all such failures once its boundary conditions are enforced. Two failures remain permanently outside P7's scope by construction: incorrect threat models and paths never represented in the model.

---

### 9.2 Complete Adversarial Attack Matrix

| Attack | Naive P7 | Refined P7 | Verdict |
| :--- | :--- | :--- | :--- |
| Signed false evidence | Trust signature | P1 admissibility + P3/P6 appraisal | Blocked |
| Replication inflation | Count copies as independent | P2 dependence + P7 relational preservation | Blocked |
| Hidden common-mode dependency | Distinct labels look independent | P2 certificate required | Blocked |
| False uncertainty narrowing | Smaller $\Omega$ looks better | P7.2 requires sound narrowing witness | Blocked |
| Stale policy replay | Proof remains valid forever | P7.4 policy-dependency freshness | Blocked |
| Target reincarnation | Same logical name = same target | P6 generation + P7 context binding + P5 enforcement | Blocked |
| Scope laundering | Narrow model makes proof easy | P7.7 scope-narrowing prohibition | Blocked |
| Circular self-proof | Fixed-point closure everywhere | P7.3 restricts coinduction to contract semantics | Blocked |
| Valid proof, invalid premise | Valid proof $\Rightarrow$ valid claim | P7.3: $Justified(\mathcal{P}) \land Sound(\mathcal{P} \Rightarrow q)$ required | Blocked |
| Compromised proof checker | Valid-looking certificate | Checker is material dependency; P7.4 propagates | Blocked |
| Audit omission | Hash chain $\Rightarrow$ complete history | P7.5 boundary-relative completeness | Blocked (as false claim) |
| Auditor majority as truth | Majority $\Rightarrow$ truth | P7.6 typed quorum semantics | Blocked |
| Transparency fork | Locally valid $\Rightarrow$ globally consistent | P7.6 equivocation detection | Blocked |
| Refinement erases dependence | Same outputs $\Rightarrow$ safe replacement | P7.2 relational witness requires preservation | Blocked |
| Unknown becomes safe | Missing proof $\Rightarrow$ no problem | $UNKNOWN$ is fail-closed first-class | Blocked |
| Runtime monitor crash | Monitor failure $\Rightarrow$ assumption false | P7.4: monitor failure $\Rightarrow$ $UNKNOWN$ | Blocked |
| Revalidation storm | Every event triggers global proof | P7.4 $\Delta^*$ coalescing + impact slicing | Blocked |
| Alternative proof poisoning | Invalidate $B_1 \Rightarrow I = INVALID$ | P7.3/P7.4 finds remaining $\mathcal{B}^* = \{B_2\}$ | Blocked |
| Policy laundering via refinement | Same output schema $\Rightarrow$ compatible | P7.2 requires certified $\Pi_7 \to \Pi_8$ mapping | Blocked |
| Historical proof resurrection | Old proof returns via replication | P7.4 invalidated $PA_{44}$ stays historical | Blocked |
| Dispute hides coverage gap | Views disagree on known paths | P7.6 emits $\Delta_C \to$ P7.7 invalidates assurance | Blocked |
| Hyperproperty collapse | Trace refinement $\Rightarrow$ security preservation | P7.2 relational witness required for hyperproperties | Blocked |
| Hidden authority API | P5 protects known path only | P7.7 authority-path coverage; else $C_A = UNKNOWN$ | Blocked if discovered |
| Unknown unknown outside model | Not represented $\Rightarrow$ safe | P7.7: $UNMODELED \neq SAFE$ | Correctly exposed |
| Wrong threat model | Proof complete $\Rightarrow$ universal security | P7.7: $CompleteWithin(CE) \not\Rightarrow Complete(World)$ | Correctly scoped |

---

### 9.3 The Unified Master Acceptance Condition

$$\boxed{ Accept_K(A, t) }$$ only when:
$$SemanticBoundaryValid \;\land\; ProofBasisValid \;\land\; CoverageRequiredFor(A) = CERTIFIED \;\land\; AssuranceCurrent(A) \;\land\; ContextMatch(A) \;\land\; NoBlockingDispute(A) \;\land\; P4SafetyFeasible(A) \;\land\; P5AuthorizationValid(A)$$

Each conjunct retains its own evidence and proof. No scalar trust score.

$$\boxed{ Accept_K(A,t) \Rightarrow I \quad \text{relative to declared semantic model, coverage envelope, proof system, and observation boundaries.} }$$

The theorem does **not** say: $Accept_K(A,t) \Rightarrow WorldTruth$.

---

### 9.4 Sixteen Frozen P7 Architectural Principles (`P7-F01` to `P7-F16`)

| Principle | Statement |
| :--- | :--- |
| **P7-F01** | No transformation may introduce unjustified epistemic strength. |
| **P7-F02** | No transformation may introduce unjustified authority. |
| **P7-F03** | Replication does not increase evidentiary independence. |
| **P7-F04** | Material provenance/dependence cannot be silently discarded. |
| **P7-F05** | Uncertainty cannot be narrowed without a sound witness. |
| **P7-F06** | Identity, generation, scope, and freshness are semantic state. |
| **P7-F07** | Historical validity and current applicability are distinct. |
| **P7-F08** | Contradiction is preserved; adjudication does not manufacture truth. |
| **P7-F09** | Proof validity is distinct from premise validity. |
| **P7-F10** | Coverage is relative to a declared assurance envelope. |
| **P7-F11** | Coverage unknown is first-class. |
| **P7-F12** | Audit integrity is distinct from audit completeness and semantic truth. |
| **P7-F13** | Refinement of single executions does not automatically preserve arbitrary hyperproperties. |
| **P7-F14** | Authority creation remains exclusively within P5. |
| **P7-F15** | Runtime revalidation is dependency-driven, not globally confidence-decay-driven. |
| **P7-F16** | Any current security claim is no stronger than its weakest unresolved required semantic boundary. |

$$\boxed{ \textbf{Master Principle: K-ARGUS may strengthen, automate, select, and act only to the extent that the semantic basis, proof basis, runtime validity, authority boundary, and coverage envelope jointly justify that strength.} }$$

---

## 10. Master System Freeze & Transition to Implementation Phase

### 10.1 Formal Mathematical Architecture Freeze Declaration

$$\boxed{ \textbf{THE MATHEMATICAL FOUNDATION OF K-ARGUS IS 100\% FROZEN} }$$

With the completion and adversarial synthesis of **Problem 7: End-to-End Safety Composition, Decision Accountability, Multi-Party Dispute Adjudication, and Coverage-Bounded Completeness**, all semantic, mathematical, algorithmic, and cross-layer specifications of K-ARGUS are finalized and locked as **Version `1.1.0`**:

1.  **No New Theoretical Concepts Required:** The entire operational pipeline from raw kernel telemetry ($O_0$) to closed-loop post-action verification ($O_6 \to K_{t+1}$) is mathematically closed, fully typed, and verified.
2.  **Safety Assurances Certified:** Epistemic Non-Escalation, Substitutable Refinement Precongruence, Minimal Proof Basis Soundness, Tripartite Proof Acceptance, Target PEP Sovereignty, TOCTOU Race Immunity, Quorum-Fenced Partition Safety, Verifiable Audit Projection, Dispute Adjudication Safety, and Coverage-Bounded Assurance.
3.  **Explicit Non-Claims:** $CompleteWithin(CE) \not\Rightarrow Complete(World)$; $AuditorConsensus \not\Rightarrow Truth$; $ProofValid \not\Rightarrow PremiseTruth$; $Unknown \not\Rightarrow Safe$.

The complete P7 conceptual chain:

$$\boxed{ P7.1: \text{Semantics} \rightarrow P7.2: \text{Refinement} \rightarrow P7.3: \text{Proof} \rightarrow P7.4: \text{Runtime Validity} \rightarrow P7.5: \text{Accountability} \rightarrow P7.6: \text{Dispute} \rightarrow P7.7: \text{Coverage} }$$

---

### 10.2 Complete System-Wide Invariant Traceability Matrix (576 Invariants)

```
+-------+----------------------------------------------------------+-----------+-------------------+
| Core  | Problem Title & Focus Domain                             | Invariants| Specification Ver |
+-------+----------------------------------------------------------+-----------+-------------------+
| P1    | Evidence Object Semantics (DSSE, Provenance, Envelopes)  | 7         | v2.1 FROZEN       |
| P2    | Scoped Independence & Anti-Collusion Bounds (Neff)       | 11        | v2.1 FROZEN       |
| P3    | Dependency Metric Projection & Failure Diversity (PHI(D))| 18        | v2.0 FROZEN       |
| P4    | Counterfactual Action Evaluation & Feedback (BHRP, RMBAS)| 187       | v3.0.0 FROZEN     |
| P5    | Capability-Bounded Authorization & PEP Admission (Phiadm)| 25        | v2.0 FROZEN       |
| P6    | Distributed State Reconstruction (4 Planes, delta-EMVR)  | 158       | v1.0.0 FROZEN     |
| P7    | End-to-End Safety Composition, Accountability & Coverage | 170       | v1.1.0 FROZEN     |
+-------+----------------------------------------------------------+-----------+-------------------+
| TOTAL SYSTEM SPECIFICATION INVARIANTS                            | 576       | SYSTEM FROZEN     |
+------------------------------------------------------------------+-----------+-------------------+
```

#### Granular Problem 7 Invariant Breakdown (170 Invariants):
*   **P7.1: No Unjustified Epistemic Escalation & ATMS Calculus:** `P7.1-01` to `P7.1-38` (38 Invariants)
*   **P7.2: Security-Semantic Refinement & Substitutability:** `P7.2-01` to `P7.2-36` (36 Invariants)
*   **P7.3: End-to-End Invariant Derivation & Minimal Proof Bases:** `P7.3-01` to `P7.3-36` (36 Invariants)
*   **P7.4: Runtime Assurance Continuity & Partition Safety:** `P7.4-01` to `P7.4-15` (15 Invariants)
*   **P7.5: Decision Accountability & Verifiable Audit Projection:** `P7.5-01` to `P7.5-15` (15 Invariants)
*   **P7.6: Multi-Party Dispute & Accountability Adjudication:** `P7.6-01` to `P7.6-14` (14 Invariants)
*   **P7.7: Coverage-Bounded Completeness & Assurance Boundaries:** `P7.7-01` to `P7.7-16` (16 Invariants)
*   **16 Frozen Architectural Principles:** `P7-F01` to `P7-F16` (non-counted)

---

### 10.3 Concrete Systems Architecture & Implementation Roadmap

$$\boxed{ \text{Formal Specification (v1.1.0 Frozen)} \xrightarrow[\text{Phase 1}]{\text{Rust / eBPF}} \text{Reference Engine} \xrightarrow[\text{Phase 2}]{\text{Chaos Engine}} \text{Adversarial Simulator} \xrightarrow[\text{Phase 3}]{\text{Empirical}} \text{Benchmark Suite} \xrightarrow[\text{Phase 4}]{\text{Cloud-Native}} \text{Production Prototype} }$$

#### Phase 1: Reference Implementation (`kargus-core` & `kargus-pep`)
*   **Language & Stack:** Rust + Aya/eBPF (kernel tracepoints, LSM probes, cgroup control).
*   **Core Modules:**
    1.  `kargus-dsse`: Envelope signing, verification, canonical CBOR serialization (P1).
    2.  `kargus-support`: Scoped independence calculator and continuous $N_{\text{eff}}$ evaluator (P2).
    3.  `kargus-projection`: Tripartite metric space projection and failure diversity engine (P3).
    4.  `kargus-state`: 4-plane state store, causal dot registry, and delta-CRDT $\sqcup_{\delta\text{-EMVR}}$ join engine (P6).
    5.  `kargus-bhrp`: Bounded Hybrid Robust Propagation with interval box lattices and max-flow cut solvers (P4.2).
    6.  `kargus-rmbas`: Robust multi-objective action selector and lexicographic tie-breaker (P4.3).
    7.  `kargus-crhc`: Closed-loop event-triggered receding-horizon supervisor and recovery manager (P4.4).
    8.  `kargus-pep`: Kernel Policy Enforcement Point evaluating $\Phi_{\text{admit}}$ with `pidfd` anchoring (P5/P7.3).
    9.  `kargus-audit`: DAR generator, two-level audit projection, and BasisRoot Merkle commitment engine (P7.5).
    10. `kargus-dispute`: Dispute classification, quorum typing, equivocation detection, and $\Omega_{\mathcal{D}}$ construction (P7.6).
    11. `kargus-coverage`: Coverage envelope tracking, $\Delta_C$ propagation, and dimension-specific coverage witness management (P7.7).

#### Phase 2: Distributed Adversarial Simulator (`kargus-sim`)
*   1,000+ node discrete-event simulator: Byzantine sensor collusion, dependency induction attacks, asymmetric partitions, transparent-log equivocation injection, nanosecond race fuzzing, and coverage gap injection.

#### Phase 3: Comprehensive Empirical Benchmark Suite (`kargus-bench`)
*   Decision latency ($\le 10\text{ ms}$ for $E3$), bound tightness, zero false-positive containment, memory footprint ($\le 32\text{ MB}$), CPU overhead ($\le 0.5\%$), and DAR verifiability ($\Delta t_{\text{verify}} \le 1.5\text{ ms}$).

#### Phase 4: Production Cloud-Native Prototype (`kargus-k8s`)
*   Kubernetes DaemonSet, Cilium/Envoy mesh containment, OpenTelemetry/Tetragon/Falco ingestion, and SCITT-compatible transparency service integration for DAR audit receipt generation.

