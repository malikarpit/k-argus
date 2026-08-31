# Problem 7: End-to-End Security-Property Composition — Master Formal Specification

**Document ID:** PROB-07-MASTER  
**Specification Version:** `2.0.0` (Master Formal Specification — Direction-Frozen)  
**Status:** **🟢 DIRECTION-FROZEN & NORMALIZED (v2.0.0)**  
**Companion Foundation Document:** [07_Problem_7_End_to_End_Safety_Composition.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) (Exploratory Subproblem Foundations P7.1–P7.7, 170 Formal Invariants, v1.1.0)  
**Parent Workspace:** `/Users/arpit/projects/k-mesh/Core_Problems`  
**Dependencies:**
- [01_Problem_1_Evidence_Object_Semantics.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) (DSSE envelopes, decoupled provenance, $O_2$ evidence objects)
- [02_Problem_2_Independence_Definition.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) (Scoped Independence Assurance $\mathcal{I}$, continuous support $N_{\text{eff}}$)
- [03_Problem_3_Dependency_Metric_Projection.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) (Tripartite projection $\Phi(D)$, sparse identity $Q^+$, failure diversity $N_{\text{div}}^{\text{fail}}$)
- [04_Problem_4_Counterfactual_Action_Evaluation.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) (Dynamic state $S_t$, BHRP bound propagation, RMBAS selection, CRHC feedback supervisor)
- [05_Problem_5_Capability_Bounded_Authorization.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) (Capability tokens $O_5$, attenuation lattice, target PEP admission $\Phi_{\text{admit}}$, recovery $O_6$)
- [06_Problem_6_Distributed_Security_State_Reconstruction.md](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) (4 planes, $\sqcup_{\delta\text{-EMVR}}$ join, $\mathcal{S}_t$ admissible state set, $\Omega_t(A)$ action uncertainty set)

---

## 1. Master Research Question & Unification Thesis

### 1.1 The Master Composition Problem
Across Problems 1 through 6, K-ARGUS has established formal specifications for evidence verification ($P_1$), independence quantification ($P_2$), structural dependency projection ($P_3$), counterfactual consequence evaluation ($P_4$), cryptographic capability enforcement ($P_5$), and distributed state reconstruction ($P_6$).

However, isolated layer correctness does not establish end-to-end system safety:
$$\boxed{ \text{Correct}(P_1) \land \text{Correct}(P_2) \land \dots \land \text{Correct}(P_6) \;\not\Longrightarrow\; \text{Safe}(P_1 \circ P_2 \circ P_3 \circ P_6 \circ P_4 \circ P_5) }$$

In complex distributed cyber-physical environments, semantic impedance mismatches across boundaries can silently reintroduce vulnerabilities: low-confidence gossip can be mistaken for authoritative consensus; conflicting claims can be coerced into optimistic default clears; unattenuated capabilities can bypass target verification; and local partitions can trigger cascading containment failure.

### 1.2 Master Research Question
$$\boxed{\begin{aligned}
&\textbf{Under what typed semantic contracts, refinement relations, proof obligations,} \\
&\textbf{runtime assurance rules, accountability mechanisms, dispute semantics, and coverage} \\
&\textbf{conditions can K-ARGUS compose its evidence, dependence, uncertainty, state, assessment,} \\
&\textbf{counterfactual, authorization, and execution layers while preserving security-relevant} \\
&\textbf{meaning and preventing unjustified epistemic or authority escalation under Byzantine inputs,} \\
&\textbf{partial failure, stale state, replication, component replacement, runtime change,} \\
&\textbf{conflicting views, and incomplete model coverage?}
\end{aligned}}$$

### 1.3 Subproblem Unification Architecture
Problem 7 is not seven disjoint concepts; it is **one unified composition layer** structured as seven tightly coupled subproblems:
$$\boxed{ P_7 = P_{7.1} \oplus P_{7.2} \oplus P_{7.3} \oplus P_{7.4} \oplus P_{7.5} \oplus P_{7.6} \oplus P_{7.7} }$$

```
                                  ┌────────────────────────────────────────────────────────┐
                                  │      P7.7: Coverage-Bounded Completeness (CE_t)        │
                                  └──────────────────────────┬─────────────────────────────┘
                                                             │ Envelopes
                                  ┌──────────────────────────▼─────────────────────────────┐
                                  │      P7.4: Runtime Assurance Continuity (AS_t)         │
                                  └──────────┬───────────────────────────────┬─────────────┘
                                             │ Revalidation                  │ Invalidation
                   ┌─────────────────────────▼──────────────┐   ┌────────────▼─────────────────────────┐
                   │ P7.2: Refinement & Substitution (⊑_K) │   │ P7.3: Invariant Deriv & Proof (ℬ_min)│
                   └─────────────────────────┬──────────────┘   └────────────┬─────────────────────────┘
                                             │ Witnesses                     │ Proof Obligations
                                  ┌──────────▼───────────────────────────────▼─────────────┐
                                  │      P7.1: Semantic Preservation & ATMS Calculus       │
                                  └──────────────────────────┬─────────────────────────────┘
                                                             │ Commits & Projections
                                  ┌──────────────────────────▼─────────────────────────────┐
                                  │   P7.5: Decision Accountability Records (DAR_t)        │
                                  └──────────────────────────┬─────────────────────────────┘
                                                             │ Audits & Challenges
                                  ┌──────────────────────────▼─────────────────────────────┐
                                  │   P7.6: Multi-Party Dispute Adjudication (Ω_D)         │
                                  └────────────────────────────────────────────────────────┘
```

---

## 2. The Master Semantic State Object $\mathcal{K}_t$

All seven subproblems operate over a single abstract master semantic state:
$$\boxed{ \mathcal{K}_t = \langle J_t, \Omega_t, C_t, L_t, V_t, F_t, \Sigma_t, \mathcal{P}_t, AS_t, DAR_t, CE_t \rangle }$$

| Symbol | Mathematical Domain | Description |
|---|---|---|
| $J_t$ | $\mathcal{P}(\text{ClaimObject})$ | Set of currently admissible, contextually justified claims ($Just_{C_t}$) |
| $\Omega_t$ | $\mathcal{P}(\mathcal{S} \times \mathcal{M})$ | Compatible uncertainty state space / scenario set across $P_3/P_6$ |
| $C_t$ | $\text{Context}$ | Canonical semantic context governing evaluation at time $t$ |
| $L_t$ | $\mathcal{G}_{\text{deriv}} \times \mathcal{G}_{\text{dep}} \times \mathcal{G}_{\text{incomp}}$ | Provenance, derivation, and ATMS assumption support structures |
| $V_t$ | $\mathcal{P}(\text{BasisObject}) \to \{\text{Valid}, \text{Revoked}, \text{Contradicted}\}$ | Validity, conflict, and revocation state vector |
| $F_t$ | $\mathcal{T} \to \mathbb{R}^+$ | Temporal freshness, latency bounds, and validity envelopes |
| $\Sigma_t$ | $\text{ID} \times \text{Scope} \times \text{Gen}$ | Security identity, administrative scope, and key incarnation generation |
| $\mathcal{P}_t$ | $\mathcal{H}_{\mathcal{O}} \times \mathcal{P}(\mathcal{B}_{\min})$ | Invariant derivation state, proof hypergraph, and discharged obligations |
| $AS_t$ | $\langle P_t, A_t, F_t, C_t, D_t, S_t, R_t, V_t \rangle$ | Typed runtime assurance vector and operational certification state |
| $DAR_t$ | $\text{Sequence}(\text{Receipt})$ | Append-only causal ledger of verifiable Decision Accountability Records |
| $CE_t$ | $\langle \mathcal{U}_{\text{sem}}, \mathcal{U}_{\text{auth}}, \mathcal{U}_{\text{cons}}, \mathcal{U}_{\text{threat}}, \mathcal{U}_{\text{model}}, \mathcal{U}_{\text{audit}}, G, \tau \rangle$ | Active coverage envelope defining the boundary of certified safety |

$$\textbf{Authority Separation Invariant:} \quad \operatorname{Auth}_t \notin \mathcal{K}_t$$
Execution authority remains strictly decoupled from semantic state $\mathcal{K}_t$ and enters only via Problem 5 cryptographic capability attenuation and hardware target PEP admission.

### 2.1 Formal Cross-Layer State Embeddings ($\mathcal{S}_t \hookrightarrow \mathcal{K}_t$ and $S_t \hookrightarrow \mathcal{K}_t$)
To eliminate semantic impedance mismatches and state fragmentation across layers, K-ARGUS defines explicit embedding injections from the state objects of Problems 4 and 6 into master state $\mathcal{K}_t$:

$$\boxed{ \iota_{6 \to 7}: \mathcal{S}_t \longhookrightarrow \mathcal{K}_t \qquad \text{and} \qquad \iota_{4 \to 7}: S_t \longhookrightarrow \mathcal{K}_t }$$

1. **Problem 6 State Embedding ($\iota_{6 \to 7}$):**
   * $\mathcal{S}_{\text{obs}} \hookrightarrow J_t$: Observations verified via Plane 1 Merkle seals embed into base claim set $J_t$.
   * $\mathcal{S}_{\text{top}} \hookrightarrow L_t$: Dynamic dependency topologies and causal dot structures embed into derivation hypergraphs $L_t$.
   * $\mathcal{S}_{\text{sec}} \hookrightarrow V_t \times F_t$: Security posture lattice points and EMVR vector clocks embed into validity state $V_t$ and freshness $F_t$.
   * $\Omega_t(A) \hookrightarrow \Omega_t$: Action uncertainty sets from P6.8 directly parameterize the compatible scenario space $\Omega_t$.
2. **Problem 4 State Embedding ($\iota_{4 \to 7}$):**
   * $G_t \hookrightarrow L_t$: Dynamic property graphs embed into dependency hypergraph $\mathcal{G}_{\text{dep}}$.
   * $X_t \hookrightarrow J_t$: Workload operational and resource states embed into currently justified facts.
   * $C_t \hookrightarrow L_t$: Causal mechanisms and structural equations embed into inference rules in $\mathcal{G}_{\text{deriv}}$.
   * $\Theta_t \hookrightarrow \Omega_t$: Model parameter ranges embed into interval uncertainty bounds in $\Omega_t$.
   * $\Pi_t \hookrightarrow C_t.\Pi$: Active security policy specifications embed into canonical context policy domain $\Pi$.

---

## 3. Canonical Semantic Context Model $C$

No security judgment, proof, or derivation in K-ARGUS is context-free. All relations are explicitly parameterized by the 7-tuple context $C$:
$$\boxed{ C = \langle H, Z, F, Q, \Pi, \tau, \sigma \rangle }$$

where:
*   $H$: **Hypothesis / Threat Model Target** — The specific security property or threat under evaluation.
*   $Z$: **Environment & Architectural Scope** — Target topology, network segment, and boundary limits.
*   $F$: **Failure & Byzantine Adversary Model** — Upper bounds on compromised nodes ($f < n/3$), crash faults, and network partitions.
*   $Q$: **Query / Claim Focus** — The precise proposition or action consequence being queried.
*   $\Pi$: **Policy & Model Domain** — Active security policy rules, inference models, and classifier specifications.
*   $\tau$: **Temporal & Freshness Context** — Valid observation time interval $[	au_{\min}, \tau_{\max}]$, staleness horizons, and epoch identifiers.
*   $\sigma$: **Identity, Incarnation & Generation Scope** — Signer identities, key generations, and administrative domains.

$$\text{Context-Relativity Principle:} \quad T' \sqsubseteq_K T \text{ under } C_1 \;\not\Longrightarrow\; T' \sqsubseteq_K T \text{ under } C_2$$

---

## 4. The 12 Frozen Master Principles (Core Semantic Distinctions)

To prevent category errors and epistemic confusion, the following 12 distinctions are permanently frozen as core architectural axioms:

$$\boxed{ \text{Principle 1: } \text{Evidence} \neq \text{Assessment} \neq \text{Authorization} \neq \text{Execution} }$$
Observation ($P_1/P_2$) does not equal belief ($P_3/P_6$); belief does not equal permission ($P_4$); permission does not equal actuation ($P_5$).

$$\boxed{ \text{Principle 2: } \text{Authentication} \neq \text{Truth} }$$
A cryptographically valid signature proves only identity and integrity of origin, never factual veracity.

$$\boxed{ \text{Principle 3: } \text{Provenance} \neq \text{Truth} }$$
An intact W3C PROV or DSSE causal lineage proves how an assertion was derived, not that the premises are correct.

$$\boxed{ \text{Principle 4: } \text{Derivation} \neq \text{Causality} }$$
Syntactic inference across an ATMS rule network does not prove physical causal dependency in the underlying infrastructure.

$$\boxed{ \text{Principle 5: } \text{Replication} \neq \text{Independent Evidence} }$$
Gossiping, copying, or re-signing an observation across $N$ nodes preserves support cardinality $N_{\text{eff}} = 1$; it does not increase empirical diversity.

$$\boxed{ \text{Principle 6: } \text{Proof Validity} \neq \text{Premise Admissibility} }$$
A formally verified proof tree $\Gamma \vdash I$ verifies only deductive entailment; it confers zero runtime assurance if premises in $\Gamma$ are stale or revoked.

$$\boxed{ \text{Principle 7: } \text{Coverage Completeness} \neq \text{World Completeness} }$$
Certified safety within an explicit envelope $CE$ implies zero safety guarantees for out-of-envelope scenarios.

$$\boxed{ \text{Principle 8: } \text{Historical Validity} \neq \text{Current Applicability} }$$
An assertion valid at time $t$ remains historically immutable, but its current admissibility at $t + \Delta t$ is subject to invalidation.

$$\boxed{ \text{Principle 9: } \text{Epistemic Strength} \neq \text{Execution Authority} }$$
Certainty that a host is compromised ($N_{\text{eff}} \to \infty$) does not empower an analyzer to act; authority requires an unattenuated capability token.

$$\boxed{ \text{Principle 10: } \text{Unknown} \neq \text{False} }$$
Missing or unverified assertions evaluate to explicit paraconsistent unknowns $\bot$, never default false or optimistic clears.

$$\boxed{ \text{Principle 11: } \text{Disagreement} \neq \text{Truth Contest} }$$
Conflicting auditor views represent differing observational frames or equivocations; adjudication creates explicit uncertainty sets, not forced consensus.

$$\boxed{ \text{Principle 12: } \text{Audit Integrity} \neq \text{Audit Completeness} }$$
An unforgeable cryptographic audit receipt verifies committed steps; it does not guarantee that unmodeled events did not occur.

---

## 5. Canonical Claim Semantics: Derivation vs. Admissibility

### 5.1 Canonical Claim Object $j$
To eliminate semantic collisions where claim sets and single propositions were conflated, a claim object $j$ is canonically defined as:
$$\boxed{ j = \langle \phi, \delta, \Omega, \Lambda, V, F_s, \Sigma, \kappa \rangle }$$

where:
*   $\phi$: Proposition statement (typed predicate over system state).
*   $\delta$: Derivation record (ATMS label or proof witness reference).
*   $\Omega$: Compatible scenario uncertainty envelope.
*   $\Lambda$: Model, policy, and rule lineage set.
*   $V \in \{\text{Admissible}, \text{Revoked}, \text{Contradicted}, \text{Stale}\}$: Validity state.
*   $F_s$: Freshness timestamp and temporal lifetime envelope.
*   $\Sigma$: Identity, administrative domain, and key incarnation generation.
*   $\kappa$: Epistemic support qualification (continuous support $N_{\text{eff}}$, diversity index).

### 5.2 The Fundamental Decoupling: $Just_C(X) = Adm_C(D_C(X))$
$$\boxed{ D_C(X) = \text{Derivational Closure of } X \text{ under context } C }$$
$$\boxed{ Adm_C(Y) = \text{Admissibility Filter over derived objects } Y }$$
$$\boxed{ Just_C(X) = Adm_C(D_C(X)) }$$

*   $D_C(X)$ is purely syntactic and monotonic: new evidence cannot erase past deductive paths.
*   $Adm_C$ is semantic, dynamic, and non-monotonic: if a sensor is revoked or an epoch expires, affected claims are dropped from $Just_C(X)$ without mutating historical derivation structures.

---

## 6. Canonical Support Representation $L_C(\phi)$ & Minimal Antichains

For proposition $\phi$ under context $C$, its evidentiary support is an adapted ATMS label:
$$\boxed{ L_C(\phi) = \{ E_1, E_2, \dots, E_k \} }$$
where each $E_i = \{ b_{i,1}, b_{i,2}, \dots, b_{i,m} \}$ is a set of material semantic basis objects (evidence tokens, certified model assumptions, freshness bounds).

### 6.1 Antichain Property
Support environments satisfy the subset-minimality antichain property:
$$\boxed{ \forall E_i, E_j \in L_C(\phi): \quad E_i \not\subset E_j }$$
If $E_i \subset E_j$ and $E_i \vdash_C \phi$, then $E_j$ is redundant and removed from $L_C(\phi)$.

### 6.2 Distinct Graph Separation
K-ARGUS strictly segregates three underlying hypergraphs:
1.  $\mathcal{G}_{\text{deriv}}$: Directed hypergraph of deductive inferences ($E \to \phi$).
2.  $\mathcal{G}_{\text{dep}}$: Physical and topological dependencies among entities ($P_3$).
3.  $\mathcal{G}_{\text{incomp}}$: Nogood environments representing known physical or logical impossibilities ($E_{\text{nogood}} \vdash \bot$).

### 6.3 Continuous-to-Discrete Support Interface Bridge ($N_{\text{eff}} \longleftrightarrow \mathcal{L}_C(\phi)$)
To bridge Problem 2/3's continuous metrics with Problem 7's discrete logic:
1. **Discrete Support Export:** For any claim proposition $\phi$ with support environment $E = \{b_1, \dots, b_m\} \in \mathcal{L}_C(\phi)$, $P_7$ projects basis set $E$ to $P_2/P_3$.
2. **Continuous Anti-Collusion Evaluation:** $P_2/P_3$ evaluates the Scoped Independence $\mathcal{I}(b_i, b_j \mid H, Z, \mathcal{F})$, constructs the Bounded Redundancy Matrix $R^{\text{info}}_{ij}$, and computes continuous effective support:
   $$N_{\text{eff}}^{\text{info}}(E) = \frac{\left(\sum_i a_i\right)^2}{\sum_{i,j} a_i R^{\text{info}}_{ij} a_j} \qquad \text{and failure diversity} \qquad N_{\text{div}}^{\text{fail}}(E) = \frac{\left(\sum_i a_i\right)^2}{\sum_{i,j} a_i C^{\text{fail}}_{ij} a_j}$$
3. **Claim Qualification ($\kappa$):** The continuous metrics are injected back into claim record $j = \langle \phi, \delta, \Omega, \Lambda, V, F_s, \Sigma, \kappa \rangle$ where $\kappa = \langle N_{\text{eff}}^{\text{info}}, N_{\text{div}}^{\text{fail}}, U_{\text{metric}} \rangle$.
4. **Safety Promotion Gate:** Claim promotion from `EMPIRICAL` to `CERTIFIED` strictly requires $N_{\text{eff}}^{\text{info}} \ge N_{\text{threshold}}(H) \land N_{\text{div}}^{\text{fail}} \ge k_{\text{diversity}}$.

---

## 7. Canonical Uncertainty Semantics $\Omega$ (Non-Scalar Invariance)

Uncertainty in K-ARGUS is intrinsically multi-dimensional and set-valued:
$$\boxed{ \Omega(E, \phi, C) \subseteq \mathcal{S} \times \mathcal{M} }$$
representing the full set of system states and behavioral models compatible with evidence $E$ and proposition $\phi$.

$$\textbf{No-Scalar-Decay Axiom:} \quad \forall E, \phi, C: \quad \Omega(E, \phi, C) \not\equiv p \in [0, 1]$$
*   K-ARGUS forbids collapsing epistemic uncertainty into a scalar trust score or probabilistic confidence value.
*   Uncertainty may narrow if and only if sound, certified independent evidence ($N_{\text{eff}} > 0$) or verified refinement witnesses are incorporated.
*   Ambiguity between conflicting claims produces set expansion $\Omega_1 \cup \Omega_2$, not mathematical averaging.

---

## 8. Canonical Admissibility Predicate $Adm_C(E)$ (9-Way Conjunction)

An environment $E$ is admissible in context $C$ if and only if all 9 orthogonal conditions hold simultaneously:
$$\boxed{ Adm_C(E) \iff \bigwedge_{k=1}^9 \text{Check}_k(E, C) }$$

$$\begin{aligned}
1.& \; \text{AuthCheck}(E) &&\equiv \forall b \in E: \operatorname{DSSE\_Verify}(b) = \text{TRUE} \\
2.& \; \text{FreshCheck}(E) &&\equiv \forall b \in E: \operatorname{Timestamp}(b) + \Delta t_{\max} \ge \tau_{\text{now}} \\
3.& \; \text{ScopeCheck}(E) &&\equiv \forall b \in E: \operatorname{Scope}(b) \subseteq Z_C \\
4.& \; \text{IdentityCheck}(E) &&\equiv \forall b \in E: \operatorname{Gen}(b) = \operatorname{CurrentGen}(\operatorname{Issuer}(b)) \\
5.& \; \text{PolicyCheck}(E) &&\equiv \forall b \in E: \operatorname{PolicyLineage}(b) \in \Pi_C \\
6.& \; \text{ModelCheck}(E) &&\equiv \forall b \in E: \operatorname{ModelAssumptions}(b) \subseteq C.F \\
7.& \; \text{DependencyCheck}(E) &&\equiv \operatorname{Acyclic}(\operatorname{DepGraph}(E)) \land \operatorname{CertifiedDeps}(E) \\
8.& \; \text{ConflictCheck}(E) &&\equiv \nexists N \in \mathcal{G}_{\text{incomp}}: N \subseteq E \\
9.& \; \text{ContextCheck}(E) &&\equiv \operatorname{Compatible}(E.\text{Context}, C)
\end{aligned}$$

Failure of any single check results in fail-closed disqualification ($Adm_C(E) = \text{FALSE}$).

---

## 9. Canonical Transformation Contracts $K_i$ & 12-Class Taxonomy

Every cross-layer interface $T: S_i \to S_{i+1}$ is governed by a typed contract:
$$\boxed{ K_i = \langle \text{Assumptions}, \text{Guarantees}, \text{SemanticMapping}, \text{SemanticEffects}, \text{Dependencies}, \text{AuthorityEffect}, \text{Validity} \rangle }$$

Composition between stage $i$ and stage $i+1$ requires:
$$\boxed{ \operatorname{Compat}(K_i, K_{i+1}) \in \{\text{YES}, \text{NO}, \text{UNKNOWN}\} }$$
where $\operatorname{Compat} = \text{YES} \iff \rho_i(\text{Guarantees}_i) \models \text{Assumptions}_{i+1}$.

### 9.1 The 12 Canonical Transformation Classes
All operations across K-ARGUS are partitioned into 12 formal classes:

| Class | Transformation | Input $\to$ Output | Permitted Semantic Effect | Authority Effect |
|---|---|---|---|---|
| $T_{\text{repl}}$ | `Replicate` | $x \to \{x_1, \dots, x_n\}$ | Identical semantic content; $N_{\text{eff}}$ invariant | None ($= 0$) |
| $T_{\text{norm}}$ | `Normalize` | $x \to x'$ | Canonical representation; information-preserving bijection | None ($= 0$) |
| $T_{\text{aggr}}$ | `Aggregate` | $\{x_i\} \to y$ | Lossy or lossless summary; $\Omega$ must not artificially narrow | None ($= 0$) |
| $T_{\text{infer}}$ | `Infer` | $X \to y$ | Sound deduction via certified model; explicit lineage logged | None ($= 0$) |
| $T_{\text{prom}}$ | `Promote` | $j \to j'$ | Explicit context-bounded epistemic elevation with proof witness | None ($= 0$) |
| $T_{\text{inval}}$ | `Invalidate` | $j \to \bot$ | Retract from $Just_C$; historical derivation preserved | Revocation |
| $T_{\text{restr}}$ | `RestrictScope`| $j \to j|_Z$ | Narrowing operational domain; monotonic safety | Attenuation |
| $T_{\text{auth}}$ | `Authorize` | $\phi \to O_5$ | Issuance of cryptographic capability token via P5 lattice | Escalation (P5 only) |
| $T_{\text{exec}}$ | `Execute` | $O_5 \to O_6$ | Target PEP hardware admission and actuation ledger commit | Consumption |
| $T_{\text{audit}}$ | `Audit` | $\mathcal{K}_t \to DAR_t$ | Verifiable projection and Merkle commitment | None ($= 0$) |
| $T_{\text{adj}}$ | `Adjudicate` | $\{V_\alpha\} \to \Omega_D$ | Dispute classification and uncertainty set expansion | None ($= 0$) |
| $T_{\text{cov}}$ | `Cover` | $S \to CE$ | Envelope qualification and gap quantification | None ($= 0$) |

### 9.2 The 6 Concrete Inter-Layer Composition Contracts ($K_{1 \to 2}$ through $K_{5 \to 6/4}$)

To guarantee that no epistemic authority is forged or leaked across problem boundaries, the end-to-end pipeline is bound by 6 formal contracts:

1. **$K_{1 \to 2}$ ($P_1 \to P_2$, Evidence Object Semantics $\to$ Independence Definition):**
   * $Assume_{1 \to 2}$: Cryptographically signed DSSE envelopes ($O_2$), explicit observation IDs $\langle \text{node}, \text{epoch}, \text{seq} \rangle$, decoupled intrinsic provenance, and monotonic timing.
   * $Produce_{1 \to 2}$: Scoped Independence Assurance $\mathcal{I}(E_i, E_j \mid H, Z, \mathcal{F}) \in \{\text{DEP}, \text{UNK}, \text{SUP}\}$, Bounded Redundancy Matrix $R \in [0, 1]^{N \times N}$ ($R_{ii} = 1, R_{ij} = R_{ji}$), and hypothesis-scoped support $N_{\text{eff}} \in [1.0, N]$.
   * $Preserve_{1 \to 2}$: Quadratic denominator safety ($\mathbf{a}^T R \mathbf{a} \ge \sum a_i^2 > 0$), rejection of Higham spectral mutation, and sensor confidence quarantine (`INV-E01`, `INV-IND-10`).
   * $Authority_{1 \to 2}$: $\mathbf{NONE}$ (Epistemic quantification only).

2. **$K_{2 \to 3}$ ($P_2 \to P_3$, Independence Definition $\to$ Dependency Metric Projection):**
   * $Assume_{2 \to 3}$: 6D independence vector $\mathcal{I}_{ij} = \langle I_L, I_M, I_U, I_F, I_T, I_S \rangle$, continuous support $N_{\text{eff}}$, and failure-domain topology.
   * $Produce_{2 \to 3}$: Tripartite metric projection tuple $\Phi(X_{ij}) = \langle R^{\text{info}}_{ij}, C^{\text{fail}}_{ij}, U_{ij} \rangle$ where $U_{ij} = [R^-_{ij}, R^+_{ij}]$, certified structural rules, and failure-domain diversity $N_{\text{div}}^{\text{fail}}$.
   * $Preserve_{2 \to 3}$: Adversarial missingness defense (`INV-PROJ-07`, missing provenance $\implies U_{ij} \uparrow, R^+_{ij} \to 1.0$), monotonic XGBoost constraints, and strict fail-closed timeout bounds (`INV-PROJ-15`).
   * $Authority_{2 \to 3}$: $\mathbf{NONE}$ (Metric projection only; Generative RAG authority $= 0$).

3. **$K_{3 \to 6}$ ($P_3 \to P_6$, Dependency Metric Projection $\to$ Distributed Security State Reconstruction):**
   * $Assume_{3 \to 6}$: Tripartite projection tuples $\Phi(X_{ij})$, failure-domain diversity $N_{\text{div}}^{\text{fail}}$, signed DSSE streams ($O_2$) delivered across $n \ge 3f + 1$ peers, causal dots, and incarnation generations.
   * $Produce_{3 \to 6}$: 4-Plane Distributed Security State $\mathcal{S}_t = \langle \mathcal{S}_{\text{obs}}, \mathcal{S}_{\text{conflict}}, \mathcal{S}_{\text{consensus}}, \mathcal{S}_{\text{derived}} \rangle$, Delta-CRDT join $\sqcup_{\delta\text{-EMVR}}$, 7D Freshness Vector $\vec{\Phi} \in [0, 1]^7$, admissible state set $\mathcal{S}_t$, and action uncertainty set $\Omega_t(A)$.
   * $Preserve_{3 \to 6}$: No LWW overwrite (`P6.4-01`), paraconsistent conflict retention ($m_c > 0$ preserved in Plane 2), Byzantine fault isolation ($f < n/3$), and join-semilattice monotonicity (`P6.5-01`).
   * $Authority_{3 \to 6}$: $\mathbf{NONE}$ (Epistemic state plane only; zero actuation power).

4. **$K_{6 \to 4}$ ($P_6 \to P_4$, Distributed State Reconstruction $\to$ Counterfactual Action Bounds):**
   * $Assume_{6 \to 4}$: Admissible state set $\mathcal{S}_t$, action uncertainty set $\Omega_t(A) \subseteq \mathcal{S}_t \times \mathcal{M}$, 7D Freshness compliance $\vec{\Phi} \ge \vec{\Phi}_{\text{min}}$, structural causal models, and fail-closed budget limits $\mathcal{B} = \langle \Delta t \le 100\text{ms}, \text{Mem} \le 256\text{MB} \rangle$.
   * $Produce_{6 \to 4}$: Bounded Hybrid Robust Propagation ($BHRP$) consequence bounds $[L(g_k(A)), U(g_k(A))]$, Consequence Certificate $CC_A$, and Robust Action Proposal Object $O_4 = \langle A^*, \operatorname{Tier}(A^*), \Omega_t(A^*), CC_{A^*}, \operatorname{Proof}_{\text{shield}}, \mathcal{W}_{\text{whynot}} \rangle$ via LMORL.
   * $Preserve_{6 \to 4}$: Universal conservative confinement ($\exists \omega: g_k(A, \omega) > 0 \implies \operatorname{Eligible}(A) = \mathbf{FALSE}$), non-compensatory safety ordering, 3-gate safety shield, fail-closed solver timeouts (`P4.2-12`), and CRHC reversibility leases $\Delta t_{\text{lease}}$.
   * $Authority_{6 \to 4}$: $\mathbf{NONE}$ (Analytical proposal only; zero capability or execution power).

5. **$K_{4 \to 5}$ ($P_4 \to P_5$, Action Proposal $\to$ Capability Minting & Target PEP Admission):**
   * $Assume_{4 \to 5}$: Signed Action Proposal $O_4$, certified consequence bounds $CC_{A^*}$, concrete kernel target identity $\sigma = \langle \text{Node}, \text{PID}, \text{birthtime}, \text{cgroup\_inode} \rangle$, and current policy epoch $\text{Epoch}(\Pi)$.
   * $Produce_{4 \to 5}$: Attenuated Capability Token $O_5 = \langle \text{CapID}, \sigma, \operatorname{Ops}, \downarrow O_5, \tau_{\text{valid}}, \nu, \operatorname{Sig}_{\text{Zone3}} \rangle$, Target PEP Admission Verdict $\Phi_{\text{admit}}(O_5, ER, X_{\text{kernel}}, S_{\text{local}}, t_{\text{mono}}) \in \{ \mathbf{ADMITTED}, \mathbf{VETOED} \}$, and Post-Execution Audit Receipt $O_6$.
   * $Preserve_{4 \to 5}$: Two-plane decoupled sovereignty (Zone 2 cannot mint/execute; Zone 3 mints but cannot actuate; Target PEP holds hardware veto), canonical 10-point admission conjunction ($\Phi_{\text{admit}}$), zero-TOCTOU kernel anchors (`pidfd`, `statx`, cgroup v2), anti-replay nonces $\nu$, and fencing tokens.
   * $Authority_{4 \to 5}$: $\mathbf{MINT}$ (Zone 3 PDP) $\longrightarrow$ $\mathbf{ATTENUATE} \; / \; \mathbf{ADMIT}$ (Target PEP) $\longrightarrow$ $\mathbf{EXECUTE}$ (Kernel Actuator).

6. **$K_{5 \to 6/4}$ (Actuation Feedback & Closed-Loop Causal Audit: $O_6 \to P_{4.4}/P_6$):**
   * $Assume_{5 \to 6/4}$: Post-execution enforcement result $O_6$ emitted by target PEP with execution status $\in \{\mathbf{COMMITTED}, \mathbf{OBSERVED}, \mathbf{FAILED}, \mathbf{VETOED}\}$, nanosecond timestamps $\langle t_{\text{admit}}, t_{\text{commit}}, t_{\text{observe}} \rangle$, and TPM DSSE signature.
   * $Produce_{5 \to 6/4}$: Actuation feedback injection into Problem 6 Plane 4 ($\mathcal{S}_{\text{act}}$) updating causal dot histories; receding-horizon supervisory feedback into Problem 4.4 (CRHC) evaluating trajectory divergence $D_{\text{divergence}}(t + k)$; inline Decision Accountability Record $DAR_t$ with Merkle inclusion proof.
   * $Preserve_{5 \to 6/4}$: Closed-loop monotonic causal order (`P4.4-02`), unknown-outcome non-retry (`P5.6-07`), dynamic assurance transitions on divergence ($D_{\text{divergence}} > \delta_{\text{critical}} \implies AS_t \to \text{SUSPENDED}$), and fail-closed rollback.
   * $Authority_{5 \to 6/4}$: $\mathbf{FEEDBACK}$ (Epistemic ledger update only; cannot self-mint new capabilities).

### 9.3 Inductive Interface Composition Lemma
$$\boxed{ \textbf{Lemma 7.2-A (Cross-Layer Interface Compositionality)} }$$
$$\left( \bigwedge_{k=1}^5 \left[ Produce(K_{k \to k+1}) \land Preserve(K_{k \to k+1}) \implies Assume(K_{k+1 \to k+2}) \right] \right) \;\land\; \left( \bigwedge_{k=1}^6 Preserve(K_k) \right) \;\Longrightarrow\; \Psi_{\text{confinement}} = \mathbf{TRUE}$$

---

## 10. Canonical Refinement ($\sqsubseteq_K$), Safe Substitution ($\trianglelefteq_K$), and Precongruence

### 10.1 Security-Semantic Refinement ($\sqsubseteq_K$)
Component $T'$ refines component $T$ ($T' \sqsubseteq_K T$) if and only if $T'$ is at least as safe, constrained, and dependable as $T$ across all 9 semantic dimensions:
$$\boxed{ \sqsubseteq_K \;=\; \sqsubseteq_{\text{trace}} \land \sqsubseteq_{\text{support}} \land \sqsubseteq_{\Omega} \land \sqsubseteq_{\text{id}} \land \sqsubseteq_{\text{fresh}} \land \sqsubseteq_{\text{policy}} \land \sqsubseteq_{\text{valid}} \land \sqsubseteq_{\text{rel}} \land \sqsubseteq_{\text{auth}} }$$

*   $\sqsubseteq_{\text{trace}}$: Safe trace containment (observable behavior of $T'$ is a subset of $T$).
*   $\sqsubseteq_{\text{support}}$: Support preservation (cannot require weaker evidence than $T$).
*   $\sqsubseteq_{\Omega}$: Uncertainty preservation (cannot make unverified claims of certainty).
*   $\sqsubseteq_{\text{auth}}$: Authority containment (cannot exert capabilities exceeding $T$).
*   $\sqsubseteq_{\text{rel}}$: Hyperproperty preservation (cannot break anti-collusion diversity).

### 10.2 Safe Substitutability ($\trianglelefteq_K$)
Refinement does not imply operational substitutability. Safe replacement requires liveness and environmental receptiveness:
$$\boxed{ T' \trianglelefteq_K T \iff (T' \sqsubseteq_K T) \land \operatorname{ServiceSat}(T', T) \land \operatorname{Receptive}(T', A_T) \land \operatorname{ContextCompat}(T', T) }$$

### 10.3 Relational Refinement Witness $W$
Every claim of refinement must be accompanied by an explicit relational witness tuple:
$$\boxed{ W = \langle R, \mu_L, \mu_\Omega, \mu_\Lambda, \mu_V, \mu_F, \mu_\Sigma, \Psi_D, \Psi_H, \Psi_A \rangle }$$
where $\Psi_H$ is the hyperproperty witness proving that non-interference and independence invariants are preserved across multi-trace executions.

Witnesses compose under compatibility:
$$\boxed{ \operatorname{Compat}_W(W_{21}, W_{32}) = \text{YES} \implies W_{31} = W_{21} \otimes W_{32} }$$

---

## 11. Canonical Proof Semantics, Minimality, and Controlled Circularity

### 11.1 Verification Judgment vs. Claim Derivation
K-ARGUS strictly segregates the deductive proof system from the runtime epistemic system:
*   $\Gamma \vdash_K I$: Proof judgment verifying that contract/invariant $I$ is mathematically entailed by assumptions $\Gamma$.
*   $X \vdash_C j$: Runtime epistemic derivation asserting that claim object $j$ is supported by evidence $X$.

### 11.2 Subset-Minimal Sufficient Proof Basis $\mathcal{B}_{\min}(I)$
A proof basis $\mathcal{B}$ for invariant $I$ is subset-minimal if:
$$\boxed{ (\mathcal{B} \vdash_K I) \land (\forall b \in \mathcal{B}: \; \mathcal{B} \setminus \{b\} \not\vdash_K I) }$$
*   K-ARGUS mandates subset-minimality, achieved via cone-of-influence semantic slicing.
*   K-ARGUS explicitly rejects global cardinality minimization ($|\mathcal{B}| \le k$), which is NP-hard and fragile under dynamic revalidation.

### 11.3 Controlled Circularity Semantics
Mutual dependency cycles in proof structures are classified into three strict modes:
$$\boxed{ \text{CircularityMode} \in \{\text{FORBIDDEN}, \mu, \nu\} }$$
*   `FORBIDDEN`: No cycles permitted in evidence derivation or provenance ($O_2, \mathcal{G}_{\text{deriv}}$ must be DAGs).
*   $\mu$ (Least Fixed Point): Well-founded inductive reasoning over finite event traces.
*   $\nu$ (Greatest Fixed Point): Coinductive contract reasoning over infinite reactive safety streams.
$$\textbf{Coinduction Boundary Axiom:} \quad \text{Coinductive contract verification} \;\not\Longrightarrow\; \text{Coinductive creation of factual evidence.}$$

---

## 12. Canonical Proof Acceptance Predicate $AcceptProof(PA, C, t)$

A proof artifact $PA = \langle q, \mathcal{P}, \Pi, \Sigma_P, C, \tau, \sigma, \delta, \kappa \rangle$ is accepted at runtime if and only if 11 conditions hold:
$$\boxed{ AcceptProof(PA, C, t) \iff \bigwedge_{m=1}^{11} \text{ProofCheck}_m(PA, C, t) }$$

1.  `SyntaxValid`: Byte-level proof serialization and schema validation.
2.  `StatementMatch`: The proved conclusion matches the active query proposition.
3.  `CheckerValid`: Verification performed by a pinned, hardware-attested checker engine.
4.  `DerivationSound`: Deductive steps strictly follow the frozen proof calculus rules.
5.  `PremisesAdmissible`: $\forall \gamma \in \operatorname{Premises}(PA): \; Adm_C(\gamma) = \text{TRUE}$.
6.  `PolicyValid`: Governed by an active, unrevoked policy manifest $\Pi \in \Pi_C$.
7.  `ModelValid`: Behavioral assumptions match active threat model $F$.
8.  `IdentityValid`: Checker and prover keys match active generation $\Sigma$.
9.  `FreshnessValid`: Proof timestamp within active operational validity window.
10. `DependenciesValid`: No underlying proof dependency is flagged as `INVALIDATED`.
11. `AuthorityAllowed`: Proof does not assert unauthorized capability escalation.

---

## 13. Canonical Runtime Assurance Continuity $AS_t$ & Localized Revalidation

### 13.1 Typed Assurance Vector $AS_t$
Assurance is a multi-dimensional state vector, never a scalar:
$$\boxed{ AS_t = \langle P_t, A_t, F_t, C_t, D_t, S_t, R_t, V_t \rangle }$$
*   $P_t$: Active certified proof-basis set.
*   $A_t$: Operational assumptions currently verified as holding.
*   $F_t$: Fault and partition status of nodes and communication mesh.
*   $C_t$: Active semantic context.
*   $D_t$: Degradation vector across operational capabilities.
*   $S_t$: System security state projection ($P_6$).
*   $R_t$: Pending revalidation queue.
*   $V_t$: Verification status $\in \{\text{CERTIFIED}, \text{DEGRADED}, \text{SUSPENDED}, \text{INVALIDATED}\}$.

### 13.2 Operational Assurance FSM
```
               ┌────────────────────────────────────────────────────────┐
               │                      CERTIFIED                         │
               └──────────┬─────────────────────────────────┬───────────┘
                          │ Δ affects non-critical basis    │ Partition / Fault
                          ▼                                 ▼
               ┌──────────────────────┐          ┌──────────────────────┐
               │       DEGRADED       │          │      SUSPENDED       │
               └──────────┬───────────┘          └──────────┬───────────┘
                          │ Quorum loss / Expired root      │ Escalation failure
                          ▼                                 ▼
               ┌────────────────────────────────────────────────────────┐
               │                     INVALIDATED                        │
               └────────────────────────────────────────────────────────┘
```

### 13.3 Localized Revalidation (Impact Slicing)
When a system event or component update $\Delta$ occurs, K-ARGUS computes its impact cone over the proof hypergraph:
$$\boxed{ \operatorname{Impact}(\Delta, \mathcal{H}_I) = \{ v \in \mathcal{H}_I \mid v \text{ causally depends on } \Delta \} }$$
*   Nodes outside $\operatorname{Impact}(\Delta, \mathcal{H}_I)$ remain `CERTIFIED` without re-proving.
*   Revalidation is localized strictly to the sliced cone, preventing re-verification storms.

### 13.4 Closed-Loop Receding-Horizon Supervision & Assurance Coupling ($\text{CRHC} \longleftrightarrow AS_t$)
When Problem 4's Closed-Loop Receding-Horizon Controller (CRHC) supervises executed containment action $A^*$:
1. **Divergence Monitoring:** At each control step $t + k$, CRHC evaluates divergence between predicted consequence trajectory $\tau_{A^*}$ and observed system trajectory $X_{\text{observed}}$:
   $$D_{\text{divergence}}(t + k) = \| \tau_{A^*}(t + k) - X_{\text{observed}}(t + k) \|$$
2. **Dynamic Assurance Transition:**
   * If $D_{\text{divergence}} \le \delta_{\text{nominal}}$: $AS_t$ maintains `CERTIFIED`.
   * If $\delta_{\text{nominal}} < D_{\text{divergence}} \le \delta_{\text{critical}}$: CRHC triggers dynamic compensation; $AS_t$ transitions to `DEGRADED`, restricting autonomy to Tiers $E_0–E_2$ and queueing leaf revalidation ($R_2$).
   * If $D_{\text{divergence}} > \delta_{\text{critical}}$: CRHC commands an immediate rollback / safe-hold; $AS_t$ transitions to `SUSPENDED`, invalidating downstream capability tokens and alerting Zone 3 operators.

---

## 14. Canonical Decision Accountability Record ($DAR_t$) & Verifiable Audit Slices

### 14.1 Canonical $DAR_t$ Structure
Every autonomous intervention selected by $P_4$ and authorized by $P_5$ commits a cryptographically bound Decision Accountability Record:
$$\boxed{ DAR_t = \langle DecID, A^*, Verdict, C_t, \mathcal{E}_{basis}, \mathcal{G}_{slice}, \Omega_{slice}, \mathcal{B}^*_{proof}, AS_t, CC_{A*}, \Phi_{PEP}, \mathcal{W}_{whynot}, \sigma_{audit} \rangle }$$

where:
*   $DecID$: Globally unique, causally anchored UUIDv7 identifier.
*   $A^*$: Selected action intervention.
*   $Verdict \in \{\text{EXECUTE}, \text{CONTAIN}, \text{DEGRADE}, \text{SAFE\_HOLD}, \text{REJECT}\}$.
*   $C_t$: Committed context under which decision was reached.
*   $\mathcal{E}_{basis}$: Merkle root (`BasisRoot`) of the minimal supporting evidence objects ($O_2$).
*   $\mathcal{G}_{slice}$: Sliced dependency sub-graph justifying action choice.
*   $\Omega_{slice}$: Set-valued counterfactual uncertainty bounds.
*   $\mathcal{B}^*_{proof}$: Minimal proof basis ensuring non-escalation.
*   $AS_t$: Active runtime assurance vector at moment of decision.
*   $CC_{A*}$: Consequence containment contract bounds.
*   $\Phi_{PEP}$: Kernel target admission check receipt ($pidfd$, boot nonce, LSM hook).
*   $\mathcal{W}_{whynot}$: Disqualification witnesses for higher-utility alternative actions.
*   $\sigma_{audit}$: Dual hardware TPM 2.0 / Ed25519 DSSE audit signature.

### 14.2 Verifiable Audit Slicing Complexity
$$\boxed{ |\text{Slice}_{\text{audit}}| \le 10^2 \text{ nodes} \ll 10^6 \text{ total system graph nodes} }$$
$$\boxed{ \Delta t_{\text{verify}}(DAR_t) \le 1.5\text{ ms} }$$
An auditor verifies decision correctness in constant-bounded time using Merkle inclusion proofs without needing the global historical state log.

---

## 15. Canonical Multi-Party Dispute Adjudication & Dispute Uncertainty Set $\Omega_{\mathcal{D}}$

### 15.1 Auditor View $V_\alpha$
In distributed audits across independent domains, each auditor $\alpha$ holds a view:
$$\boxed{ V_\alpha = \langle \alpha, DAR_\alpha, C_\alpha, \mathcal{O}_\alpha, \tau_\alpha \rangle }$$

### 15.2 Dispute Uncertainty Set $\Omega_{\mathcal{D}}$
When views conflict ($V_\alpha \neq V_\beta$), K-ARGUS classifies the conflict:
1.  **Equivocation Conflict:** A signer issued conflicting DSSE envelopes for the same epoch $\implies$ Byzantine fault confirmed.
2.  **Context Mismatch:** Observers operated under differing scopes $Z$ or policies $\Pi \implies$ views compatible under context translation.
3.  **Observational Fog:** Asymmetric network visibility $\implies$ unresolvable facts expand the dispute uncertainty set:
$$\boxed{ \Omega_{\mathcal{D}} = \bigcup_{\alpha \in \text{Auditors}} \Omega(V_\alpha) }$$

$$\textbf{Dispute Non-Fabrication Axiom:} \quad \text{Adjudication creates explicit uncertainty } \Omega_{\mathcal{D}}; \text{ it never fabricates facts by voting.}$$

---

## 16. Canonical Coverage Envelope ($CE$) & Bounded Completeness

### 16.1 Coverage Envelope Definition
Security completeness is certified strictly with respect to a declared coverage envelope:
$$\boxed{ CE = \langle \mathcal{U}_{\text{sem}}, \mathcal{U}_{\text{auth}}, \mathcal{U}_{\text{cons}}, \mathcal{U}_{\text{threat}}, \mathcal{U}_{\text{model}}, \mathcal{U}_{\text{audit}}, G, \tau_{\text{cov}} \rangle }$$

| Dimension | Description | Completeness Assertion |
|---|---|---|
| $\mathcal{U}_{\text{sem}}$ | Semantic state space | All admissible workload and network states are modeled |
| $\mathcal{U}_{\text{auth}}$ | Authority pathways | All execution channels terminate at certified target PEPs |
| $\mathcal{U}_{\text{cons}}$ | Consequence pathways | All physical and availability side-effects are bounded |
| $\mathcal{U}_{\text{threat}}$| Adversarial capabilities | Attacker power bounded by model $F$ ($f < n/3$) |
| $\mathcal{U}_{\text{model}}$ | Behavioral specifications | Components satisfy declared assume-guarantee contracts |
| $\mathcal{U}_{\text{audit}}$ | Accountability coverage | All safety-critical actuators emit signed $DAR_t$ receipts |

### 16.2 Explicit Coverage Gaps $\Delta_C$
$$\boxed{ \Delta_C = \text{World} \setminus CE }$$
Any state or event $s \in \Delta_C$ evaluates to `OUT_OF_SCOPE` or `COVERAGE_GAP`. The system transitions to safe-hold mode ($E_0$) for operations whose safety depends on unmodeled dimensions.

---

## 17. The Master Action Eligibility Gate $Eligible_K(A, t)$

$$\boxed{ \begin{aligned}
Eligible_K(A, t) \iff &\; SemanticValid(A) \\
&\land ProofBasisValid(A) \\
&\land RequiredCoverageCertified(A) \\
&\land AssuranceCurrent(A) \\
&\land ContextMatch(A) \\
&\land DisputeCompatible(A) \\
&\land P4SafetyEligible(A) \\
&\land P5AuthorizationValid(A)
\end{aligned} }$$

### Three-Plane Architectural Separation
$$\boxed{ \underbrace{P_7: \text{Semantic Eligibility Gate}}_{\text{Verifies epistemic, proof & coverage conditions}} \;\longrightarrow\; \underbrace{P_4: \text{Action Selection Engine}}_{\text{Evaluates counterfactual utility & bounds}} \;\longrightarrow\; \underbrace{P_5: \text{Authority & PEP Admission}}_{\text{Cryptographic token & kernel actuation}} }$$

P7 does not choose actions ($P_4$ chooses). P7 does not execute actions ($P_5$ executes). P7 guarantees that the semantic foundation supporting decision and actuation is complete, sound, uncompromised, and unescalated.

### 17.1 The Canonical Target PEP Hardware Admission Predicate ($\Phi_{\text{admit}}$)
Execution admission at the target host's kernel Policy Enforcement Point (PEP) unites Problem 5's capability attenuation checks with Problem 7.3's hardware anchor verifications into one immutable 10-point conjunction:

$$\boxed{ \Phi_{\text{admit}}(Cap, ER, X_{\text{kernel}}, S_{\text{local}}, t_{\text{mono}}) = \bigwedge_{k=1}^{10} \Phi_k(Cap, ER, X_{\text{kernel}}, S_{\text{local}}, t_{\text{mono}}) }$$

1. **$\Phi_1$ (VerifyIssuer):** $\operatorname{VerifyDSSE}(Cap, K_{\text{issuer}}^{\text{TPM}}) = \mathbf{TRUE}$ (Attested Zone 3 TPM signature).
2. **$\Phi_2$ (VerifyHolder):** $\operatorname{VerifyDPoP}(ER.\text{holder\_proof}, Cap.\text{presenter\_key}) = \mathbf{TRUE}$ (Demonstrating possession of ephemeral presentation key).
3. **$\Phi_3$ (KernelAnchorTarget):** $ER.\text{target\_uid} = Cap.\text{target\_uid} \land \operatorname{VerifyKernelAnchor}(X_{\text{kernel}}, \text{pidfd}, \text{statx\_birthtime}, \text{cgroup\_inode}) = \mathbf{TRUE}$ (Kernel ground-truth identity check).
4. **$\Phi_4$ (GenerationMatch):** $ER.\text{target\_generation} = S_{\text{local}}.\text{CurrentGeneration}$ (Prevents actuation on reincarnated pods).
5. **$\Phi_5$ (MonotonicClockFreshness):** $t_{\text{mono}} \le Cap.t_{\text{mono\_exp}} - \epsilon_{\text{clock}} \land Cap.\text{epoch} = S_{\text{local}}.\text{CurrentEpoch}$ (Hardware monotonic clock immune to NTP spoofing).
6. **$\Phi_6$ (StrictAntiReplayNonce):** $ER.E_{\text{id}} \notin \text{ActiveExecutions} \land Cap.\nu \notin \text{SeenNonces}$ (eBPF lockless ringbuf deduplication).
7. **$\Phi_7$ (MonotonicFenceValid):** $ER.F_{\text{fence}} \ge S_{\text{local}}.\text{LastFence}[\operatorname{Domain}(Cap.\text{action})]$ (Prevents stale actions from executing after manual operator overrides).
8. **$\Phi_8$ (ActionHashMatch):** $H(ER.A_{\text{canon}}) = H(Cap.A_{\text{canon}}) = ER.\text{action\_canonical\_hash} \land A_{\text{canon}} \sqsubseteq \operatorname{Scope}(Cap)$ (Cryptographic parameter digest match and lattice attenuation check).
9. **$\Phi_9$ (ImmutableInfrastructureImmunity):** $\text{Target} \notin \text{ImmuneSet} = \{\text{systemd}, \text{kubelet}, \text{containerd}, \text{cni-agent}, \text{kargus-pep}\}$ (Self-preservation immunity).
10. **$\Phi_{10}$ (KernelPreconditions):** $\operatorname{Pre}(Cap.A, X_{\text{kernel}}) = \mathbf{TRUE} \land \operatorname{CheckLocalShield}(Cap.A, S_{\text{local}}) = \mathbf{ALLOW}$ (Kernel runtime state valid and local safety shield permits execution).

If all 10 checks evaluate to $\mathbf{TRUE}$, the kernel unlatches the actuator and emits execution receipt $O_6(\mathbf{ADMITTED})$. Any failure causes immediate fail-closed termination emitting $O_6(\mathbf{VETOED})$.

---

## 18. The 18 Master System Invariants

The 170 micro-invariants across subproblems P7.1–P7.7 are formally collapsed into **18 Master System Invariants**. Every micro-invariant is a derived sub-clause of this master basis.

| Master Invariant | Title & Formal Semantic Contract | Derived Sub-Invariants |
|---|---|---|
| **`P7-I01`** | **Contextual Semantic Preservation:** $\forall T, C: \llbracket T(X) \rrbracket_C \equiv \llbracket X \rrbracket_C \pmod{\text{effect}(T)}$. No transformation may mutate security meaning outside its declared contract. | `P7.1-01` to `P7.1-07`, `P7.2-01` to `P7.2-05` |
| **`P7-I02`** | **No Unjustified Epistemic Escalation:** $\operatorname{Strength}(j_{t+1}) > \operatorname{Strength}(j_t) \implies \exists \delta: \text{DerivWitness}(\delta, j_{t+1})$. Promotion requires an explicit valid witness from admissible premises. | `P7.1-08` to `P7.1-15`, `P7.3-01` to `P7.3-04` |
| **`P7-I03`** | **Provenance and Dependence Preservation:** $\operatorname{Dep}(T(X)) \supseteq \operatorname{Dep}(X) \cap \operatorname{Dom}(T)$. Dependencies cannot be silently erased or relabeled as independent. | `P7.1-16` to `P7.1-22`, `P7.2-06` to `P7.2-10` |
| **`P7-I04`** | **Uncertainty Soundness:** $\Omega(T(X)) \supseteq \Omega(X)$ unless $T$ incorporates certified independent evidence. Uncertainty cannot be narrowed by averaging or voting. | `P7.1-23` to `P7.1-28`, `P7.5-01` to `P7.5-04` |
| **`P7-I05`** | **Identity, Scope, and Generation Preservation:** $\operatorname{Scope}(T(X)) \subseteq \operatorname{Scope}(X)$. Identity and scope cannot silently widen or cross key generations. | `P7.1-29` to `P7.1-33`, `P7.3-05` to `P7.3-08` |
| **`P7-I06`** | **Freshness and Temporal Preservation:** $\tau_{\text{valid}}(T(X)) \le \min_{x \in X} \tau_{\text{valid}}(x)$. Transformations cannot manufacture freshness or extend expirations. | `P7.1-34` to `P7.1-38`, `P7.4-01` to `P7.4-04` |
| **`P7-I07`** | **Policy and Model Lineage Preservation:** $\operatorname{Lineage}(j) \ni \langle \Pi, M \rangle$. All policy rules and models used in derivations constitute explicit dependencies. | `P7.2-11` to `P7.2-15`, `P7.3-09` to `P7.3-12` |
| **`P7-I08`** | **Conflict and Unknown Preservation:** Paraconsistent contradictions ($S^+, S^-$) and missing values evaluate to $\bot$; they are never coerced into truth or default clears. | `P7.2-16` to `P7.2-20`, `P7.6-01` to `P7.6-04` |
| **`P7-I09`** | **Refinement Safety:** $T' \sqsubseteq_K T \implies \llbracket T' \rrbracket \subseteq \llbracket T \rrbracket$. Component replacement must preserve all unary and relational safety properties. | `P7.2-21` to `P7.2-36` |
| **`P7-I10`** | **Authority Separation:** $\operatorname{Auth}(A)$ enters strictly through P5 capability tokens and PEP admission; epistemic strength confers zero execution authority. | `P7.3-13` to `P7.3-18`, `P7.5-05` to `P7.5-08` |
| **`P7-I11`** | **Proof-Premise Closure:** $\operatorname{AcceptProof}(PA) \implies \forall \gamma \in \operatorname{Premises}(PA): \operatorname{Adm}_C(\gamma) = \text{TRUE}$. A proof confers safety only when premises are admissible. | `P7.3-19` to `P7.3-24` |
| **`P7-I12`** | **Proof Soundness and Controlled Circularity:** Evidence cycles are forbidden; cyclic contracts are permitted solely under explicit least ($\mu$) or greatest ($\nu$) fixed points. | `P7.3-25` to `P7.3-36` |
| **`P7-I13`** | **Runtime Assurance Continuity:** Environmental changes $\Delta$ invalidate only affected sub-hypergraphs $\operatorname{Cone}(\Delta)$, maintaining localized continuity. | `P7.4-05` to `P7.4-15` |
| **`P7-I14`** | **Historical Immutability:** $DAR_t$ receipts, Merkle roots, and transition logs are append-only; historical records are never retroactively mutated or purged. | `P7.5-09` to `P7.5-12` |
| **`P7-I15`** | **Accountability Reconstruction:** Any consequential decision is reconstructable by an independent verifier in time $O(|\text{Slice}_A|)$ from committed references. | `P7.5-13` to `P7.5-15` |
| **`P7-I16`** | **Dispute Non-Fabrication:** Adjudication cannot resolve contradictions by quorum voting; unresolved conflicts project into expanded uncertainty $\Omega_{\mathcal{D}}$. | `P7.6-05` to `P7.6-14` |
| **`P7-I17`** | **Coverage-Bounded Completeness:** All safety assertions are qualified by an explicit coverage envelope $CE$; safety outside $CE$ is strictly undefined. | `P7.7-01` to `P7.7-10` |
| **`P7-I18`** | **No Hidden Semantic or Authority Path:** All mutations, channels, and actuations must map to the 12 transformation classes; unmodeled paths cannot be assumed secure. | `P7.7-11` to `P7.7-16` |

---

## 19. Master Theorem Stack ($T_1$ to $T_9$ and $T_{E2E}$)

### Theorem 1 ($T_1$): Boundary Preservation Theorem
$$\boxed{ \forall T \in \text{Taxonomy}, \forall X \subseteq \mathcal{K}_t: \quad \operatorname{Preserves}(T, K_i) \implies \llbracket T(X) \rrbracket_{C_{i+1}} \subseteq \llbracket X \rrbracket_{C_i} \pmod{\text{effect}(T)} }$$
*Hypothesis:* Component interfaces adhere to typed contract schema $K_i$ and $\operatorname{Compat}(K_i, K_{i+1}) = \text{YES}$.  
*Proof Strategy:* Induction on the length of transformation sequences across the 12 canonical classes. Show that each class either preserves semantic information bijectively or monotonically restricts operational scope.

### Theorem 2 ($T_2$): Conditional Refinement Transitivity Theorem
$$\boxed{ (T_3 \sqsubseteq_K T_2) \land (T_2 \sqsubseteq_K T_1) \land (\operatorname{Compat}_W(W_{32}, W_{21}) = \text{YES}) \implies T_3 \sqsubseteq_K T_1 }$$
*Hypothesis:* Refinement relations are witnessed by relational tuples $W_{32}$ and $W_{21}$ whose semantic domains match.  
*Proof Strategy:* Construct composite witness $W_{31} = W_{21} \otimes W_{32}$. Show that relational preorder properties hold component-wise across all 9 dimensions of $\sqsubseteq_K$.

### Theorem 3 ($T_3$): Refinement Precongruence Theorem
$$\boxed{ \forall \text{Context } C[\cdot]: \quad T' \sqsubseteq_K T \implies C[T'] \sqsubseteq_K C[T] }$$
*Hypothesis:* Context $C[\cdot]$ is receptive and satisfies monotonicity of assume-guarantee composition.  
*Proof Strategy:* Structural induction over context operators. Establish that trace inclusion and hyperproperty preservation lift through parallel composition and feedback loops.

### Theorem 4 ($T_4$): Proof-Basis Soundness Theorem
$$\boxed{ (\mathcal{B} \vdash_K I) \land (\forall b \in \mathcal{B}: Adm_C(b) = \text{TRUE}) \implies \models_C I }$$
*Hypothesis:* Proof checker engine is attested and deductive rules are sound with respect to denotational semantics.  
*Proof Strategy:* Soundness of the underlying proof calculus combined with premise admissibility filter $Adm_C$.

### Theorem 5 ($T_5$): Proof-Basis Minimality Theorem
$$\boxed{ \mathcal{B}_{\min}(I) = \operatorname{ConeSlice}(\mathcal{H}_I, I) \implies \forall b \in \mathcal{B}_{\min}(I): \mathcal{B}_{\min}(I) \setminus \{b\} \not\vdash_K I }$$
*Hypothesis:* Proof hypergraph $\mathcal{H}_I$ contains no redundant tautological edges.  
*Proof Strategy:* Backward reachability traversal from conclusion $I$ over necessary AND-nodes in $\mathcal{H}_I$.

### Theorem 6 ($T_6$): Localized Assurance Revalidation Theorem
$$\boxed{ \Delta \cap \operatorname{Dependencies}(\mathcal{B}) = \emptyset \implies AS_{t+1}(\mathcal{B}) = AS_t(\mathcal{B}) }$$
*Hypothesis:* Hypergraph dependency tracking is exact and causal boundaries are soundly closed.  
*Proof Strategy:* Partition the proof hypergraph into $\operatorname{Cone}(\Delta)$ and its complement. By structural isolation, changes outside the dependency cone cannot invalidate premises of unaffected proof bases.

### Theorem 7 ($T_7$): Decision Reconstruction Theorem
$$\boxed{ \operatorname{Verify}(DAR_t, \text{Slice}_A, C) = \text{TRUE} \implies \operatorname{ReconstructedAction}(DAR_t) = A^* }$$
*Hypothesis:* Cryptographic signatures and Merkle inclusion roots are unforgeable under standard assumptions (EUF-CMA).  
*Proof Strategy:* Trace reconstruction from BasisRoot, through consequence bounds and PEP admission receipts, confirming deterministic re-execution of the action selection predicate.

### Theorem 8 ($T_8$): Dispute-Safe Projection Theorem
$$\boxed{ \forall V_\alpha, V_\beta: \quad \operatorname{Adjudicate}(V_\alpha, V_\beta) = \langle \text{CertifiedFacts}, \text{Equivocations}, \Omega_{\mathcal{D}} \rangle \land \text{NoFabricatedFacts} }$$
*Hypothesis:* Auditor views are cryptographically signed and timestamps are bounded.  
*Proof Strategy:* Paraconsistent projection: intersections of non-contradictory claims form certified facts; contradictory assertions with dual signatures trigger equivocation proofs; observational disparities expand $\Omega_{\mathcal{D}}$.

### Theorem 9 ($T_9$): Coverage-Bounded Completeness Theorem
$$\boxed{ \forall s \in \operatorname{Domain}(CE): \quad \operatorname{Verified}(s, CE) \implies \operatorname{Safe}(s) }$$
*Hypothesis:* System state remains within the declared bounds of envelope $CE$.  
*Proof Strategy:* Direct consequence of envelope boundary closure; states outside $CE$ are rejected by the action eligibility gate.

### Master Grand Composition Theorem ($T_{E2E}$)
$$\boxed{ T_{E2E} = \bigwedge_{k=1}^9 T_k }$$
Under the declared formal assumptions of Problems 1 through 7, the composition of evidence, independence, dependency projection, counterfactual evaluation, capability authorization, distributed state reconstruction, and end-to-end composition guarantees that:
1.  **No Unjustified Epistemic Escalation:** Low-confidence or Byzantine assertions never achieve authoritative standing.
2.  **No Unauthorized Action Execution:** Actuators execute only cryptographically attenuated, target-admitted capability tokens.
3.  **No Catastrophic Partition Cascades:** Local defensive holds prevent systemic cascading failures during network partitions.
4.  **Complete Decision Accountability:** Every autonomous intervention is verifiable, reconstructable, and auditable in constant-bounded time.
5.  **Strict Boundary Enclosure:** All operations are certified with respect to explicit coverage boundaries, failing closed under unmodeled conditions.

---

## 20. Comprehensive Failure-State Vocabulary (25 Classified Failure States)

K-ARGUS strictly rejects generic "fail" flags. All error, boundary, and degradation conditions must be classified into the canonical 25 failure states:

| State Code | Failure State Name | Detection Predicate | Immediate Containment Action |
|---|---|---|---|
| `FS-01` | `EVID_SIG_INVALID` | $\operatorname{DSSE\_Verify}(O_2) = \text{FALSE}$ | Discard evidence; increment signer fault counter |
| `FS-02` | `EVID_STALE_EXPIRED` | $\tau_{\text{now}} > \tau_{\text{obs}} + \Delta t_{\text{max}}$ | Drop from $Just_C$; retain in historical $D_C$ |
| `FS-03` | `EVID_SCOPE_MISMATCH`| $\operatorname{Scope}(O_2) \not\subseteq Z_C$ | Invalidate claim applicability to current zone |
| `FS-04` | `EVID_GEN_SUPERSEDED`| $\operatorname{Gen}(O_2) < \operatorname{CurrentGen}(\text{Signer})$ | Trigger key rotation revalidation; drop claim |
| `FS-05` | `DEP_CYCLE_DETECTED` | $\operatorname{Acyclic}(\mathcal{G}_{\text{dep}}) = \text{FALSE}$ | Isolate circular entities; degrade to conservative bound |
| `FS-06` | `DEP_PROJ_DISTORTION`| $\|\Phi(D) - D\| > \epsilon_{\text{metric}}$ | Expand uncertainty set $\Omega$; trigger graph re-embedding |
| `FS-07` | `STATE_EMVR_SPLIT`   | $\exists v: \operatorname{ConflictingDots}(v)$ | Paraconsistent split; expand state lattice to $\top$ |
| `FS-08` | `BHRP_BOUND_EXPLODE` | $\operatorname{Volume}(\Omega_t(A)) > \Theta_{\text{max}}$ | Declare containment paralysis; transition to $E_0$ safe hold |
| `FS-09` | `RMBAS_TIE_DEADLOCK` | $\operatorname{Utility}(A_1) = \operatorname{Utility}(A_2) \land \text{NoTieBreaker}$| Select lexicographically minimum conservative action |
| `FS-10` | `CRHC_HORIZON_VIOL`  | Event interval $\Delta t < \delta_{\text{Zeno}}$ | Throttling supervisor; clamp re-triggering frequency |
| `FS-11` | `CAP_ATTEN_BREACH`   | $\operatorname{Rights}(O_5) \not\sqsubseteq \operatorname{Permitted}$ | Revoke capability; alert security control plane |
| `FS-12` | `PEP_PIDFD_INVALID`  | $pidfd$ death or birthtime mismatch | Terminate execution attempt; kernel drop |
| `FS-13` | `PEP_CGROUP_ESCAPE`  | Inode mismatch in cgroup v2 hierarchy | Trigger target freeze; isolate container namespace |
| `FS-14` | `PEP_CLOCK_DESYNC`   | $|\text{CLOCK\_MONO} - \tau_{\text{target}}| > \Delta t_{\text{skew}}$ | Reject admission; flag local host clock fault |
| `FS-15` | `REFINEMENT_REJECT`  | $\operatorname{Compat}_W(W) = \text{NO}$ | Abort component replacement; retain legacy component |
| `FS-16` | `PROOF_PREMISE_REV`  | $\exists \gamma \in \operatorname{Premises}(PA): Adm_C(\gamma) = \text{FALSE}$ | Drop proof acceptance; downgrade invariant to `UNPROVEN` |
| `FS-17` | `PROOF_CIRC_ILLEGAL` | Cycle detected in proof without $\mu/\nu$ tag | Reject proof artifact; log prover specification error |
| `FS-18` | `ASSUR_PARTITION_ISO`| Node isolated from quorum $> \tau_{\text{lease}}$ | Revoke $E_4/E_5$ authorities; restrict to local $E_0–E_3$ |
| `FS-19` | `ASSUR_STORM_DETECT` | $|R_t| > R_{\text{threshold}}$ | Coalesce revalidation requests into root slice |
| `FS-20` | `DAR_MERKLE_MISMATCH`| $\operatorname{MerkleRoot}(\mathcal{E}) \neq \text{BasisRoot}$ | Reject audit record; trigger cryptographic tampering alarm |
| `FS-21` | `DISP_EQUIVOCATION`  | Same identity signed contradictory envelopes | Issue Byzantine accusation certificate; black-list key |
| `FS-22` | `DISP_UNRESOLVED_FOG`| Conflicting views under identical contexts | Expand dispute uncertainty set $\Omega_{\mathcal{D}}$; alert operators |
| `FS-23` | `COV_DIM_UNCOVERED`  | Operational state outside $\mathcal{U}_{\text{sem}}$ | Invalidate decision eligibility; safe-mode fallback |
| `FS-24` | `COV_MODEL_DRIFT`    | Empirical dynamics violate assumptions $F$ | Flag model degradation; suspend autonomous interventions |
| `FS-25` | `ACTION_GATE_CLOSED` | $Eligible_K(A, t) = \text{FALSE}$ | Block action actuation; maintain current system safe state |

---

## 21. Epistemic Grounding: Theorems vs. Assumptions vs. Hypotheses vs. Open Problems

To ensure mathematical honesty, K-ARGUS explicitly classifies all theoretical claims into four distinct epistemic categories:

### 21.1 Strong Theorems (Deductively Proved)
*   Conditional Refinement Transitivity under Witness Compatibility ($T_2$).
*   Refinement Precongruence across Receptive Contexts ($T_3$).
*   Soundness of Subset-Minimal Proof Bases ($T_4$).
*   Localized Assurance Continuity under Dependency Slicing ($T_6$).
*   Decision Reconstruction from $DAR_t$ Slices ($T_7$).
*   Dispute-Safe Projection without Fabricated Consensus ($T_8$).
*   Coverage-Bounded Completeness within Declared Envelopes ($T_9$).

### 21.2 Formal System Assumptions (Axiomatically Posited)
*   Cryptographic Primitive Security: Hash functions are collision-resistant; signatures are EUF-CMA secure; TPM hardware roots are tamper-proof.
*   Checker Soundness: The hardware-isolated proof checker binary executes without memory corruption or logic bugs.
*   Target PEP Sovereignty: The Linux kernel eBPF / LSM subsystem enforces `pidfd` and cgroup boundaries without bypass.
*   Bounded Adversary: Byzantine participants control strictly fewer than $n/3$ consensus nodes and cannot forge uncompromised signatures.
*   Observation Boundary: Sensors outside the monitored perimeter cannot inject un-modeled side-channel actuations.

### 21.3 Empirical Hypotheses (Subject to Benchmark Validation)
*   *Hypothesis 1:* Dependence-aware evidence projection ($P_2/P_3$) reduces false-positive containment actions by $\ge 90\%$ compared to naive majority voting.
*   *Hypothesis 2:* Localized proof revalidation reduces CPU overhead during runtime reconfiguration by $\ge 85\%$ compared to global verification.
*   *Hypothesis 3:* Sliced Decision Accountability Records ($DAR_t$) verify in $\le 1.5\text{ ms}$, enabling real-time inline audit pipelines.
*   *Hypothesis 4:* Receding-horizon feedback supervision ($P_4$) prevents cascading outages under asymmetric network partitions.

### 21.4 Open Research Problems (Deferred to Future Work)
1.  **Hyperproperty Witness Synthesis:** Automated synthesis of relational witnesses $\Psi_H$ for arbitrary non-linear dynamic controllers.
2.  **Distributed Coverage Closure:** Efficient real-time algorithms for computing authority-path coverage closure in dynamic multi-cloud topologies.
3.  **Optimal Proof-Basis Discovery:** Computational complexity bounds for finding minimal proof bases under non-monotonic premise invalidation.
4.  **Mechanized Proof Verification:** Formal mechanization of Theorems $T_1$ through $T_9$ in Coq, Lean 4, or Isabelle/HOL.

---

## 22. Master Freeze Decision: Problem 7 Officially Direction-Frozen

### 22.1 Formal Freeze Declaration
$$\boxed{ \textbf{K-ARGUS PROBLEM 7: OFFICIALLY DIRECTION-FROZEN (VERSION 2.0.0)} }$$

1.  **Conceptual Semantics Frozen:** All definitions of evidence, support, uncertainty, context, claims, and transformations are permanently fixed.
2.  **Subproblem Boundaries Frozen:** The seven-subproblem decomposition ($P_{7.1}$ through $P_{7.7}$) is closed; no further subproblems will be added.
3.  **Master Invariants Frozen:** The 18 Master System Invariants (`P7-I01` to `P7-I18`) and the 170 derived sub-invariants are canonical.
4.  **Core Relations Frozen:** Refinement ($\sqsubseteq_K$), safe substitution ($\trianglelefteq_K$), proof judgment ($\vdash_K$), and eligibility ($Eligible_K$) are fixed.
5.  **Theorem Targets Frozen:** Theorems $T_1$ through $T_9$ and the Grand Composition Theorem $T_{E2E}$ are officially specified.
6.  **Implementation Deferees Explicitly Declared:** Concrete Rust crate implementations, Aya/eBPF kernel modules, and mechanized Lean 4 proofs are intentionally deferred to Phase 1 engineering execution.

---

## 23. Transition to Problem 8 (P8)

With Problem 7 direction-frozen, **the mathematical foundation of K-ARGUS composition is complete**.

The transition across the research trajectory is:
$$\boxed{ P_1\text{–}P_6: \text{Security Semantics & Autonomous Mechanisms} }$$
$$\boxed{ P_7: \text{End-to-End Composition, Refinement, Proof, Assurance, Accountability & Coverage} }$$
$$\boxed{ P_8: \text{Next Orthogonal Unresolved Problem in Autonomous Cyber-Mesh Defense} }$$

The project now advances directly to **Problem 8 (P8) Discovery and Literature Research from a Clean Slate**, treating Problems 1 through 7 as frozen, immutable architectural foundations.
