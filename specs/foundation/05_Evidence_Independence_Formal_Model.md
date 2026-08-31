# PROJECT-CODENAME
## Evidence Independence: Formal Model, Fusion Algebra, and Experimental Semantics

**Document ID:** DOC-05
**Document Status:** Derived Implementation Specification — refines, does not supersede, DOC-01/DOC-02/DOC-03/DOC-04
**Technical Codename:** `PROJECT-CODENAME`
**Final Public Name:** Undecided
**Project Owner Placeholder:** `PROJECT_OWNER`
**Project Mark Placeholder:** `PROJECT_MARK_PLACEHOLDER`
**Version:** 0.1.0
**Date:** 2026-08-26
**Precedence:** This document formalizes the evidence-independence concept introduced in DOC-01 and DOC-02, and implements the P6 milestone (Dependence/Diversity Model) described in DOC-03. It MUST remain consistent with DOC-01's scope decisions and the DOC-04 security model, and MUST NOT introduce a new core capability without empirical validation. Where this document is silent, DOC-01, DOC-02, DOC-03, and DOC-04 govern.
**Related Foundational Documents:** `00_Project_Ownership_Provenance_and_Authorship.md`, `01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`, `02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`, `03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`, `04_Security_Trust_Threat_and_Containment_Model.md`

---

# 0. Purpose

DOC-01 §27 identifies evidence independence as the project's central candidate research contribution, and states its goal without stating its mechanism:

> **The goal is to experimentally determine whether evidence independence is a better signal for safe security authorization than raw node count.**

DOC-02 §13 and DOC-03 §2 (P6) repeat this goal at increasing implementation detail, but in every case stop at a qualitative factor list — source, host, sensor, causal-root, administrative-domain — and a four-way label:

```text
independent
dependent
duplicate
unknown
```

A qualitative label is not computable. It cannot be unit-tested, cannot produce a number for a metric, and cannot be compared against Baseline B2 (simple quorum) or B3 (trust-aware quorum) in the terms DOC-03 §11 already sets up. Every hypothesis that depends on evidence independence — H2, H3, H8 in DOC-01 §39, RQ-03/RQ-04/RQ-09 in DOC-03 §16, and both composite metrics in DOC-01 §68 / DOC-03 §15 — is currently unfalsifiable as written, because there is nothing yet to falsify.

This document closes that gap. It defines:

1. a structural test for candidate dependence between two evidence items;
2. a graded (non-binary) dependence coefficient;
3. a clustering procedure that turns "N reports" into "N_eff independent lines of evidence";
4. a fusion algebra that combines evidence differently depending on whether it is independent or dependent;
5. the exact points where this model plugs into the CompromiseHypothesis object, the compromise state machine, and the authorization action classes already defined in DOC-02 and DOC-03;
6. what this model does **not** claim, and the specific attack that defeats its structural assumption.

This document does not add a new subsystem. It fills in the internal logic of a component (`independence-engine`) that DOC-02 §8/§13 already lists and DOC-03 §2 (P6) already schedules.

---

# 1. Scope and Non-Goals

## 1.1 In scope

```text
✓ a computable pairwise dependence coefficient between two evidence items
✓ a clustering procedure producing an effective independent-evidence count (N_eff)
✓ a fusion rule that treats within-cluster and across-cluster evidence differently
✓ a formal (if provisional) contrast against Baselines B0–B3
✓ concrete, additive fields on EvidenceObject and CompromiseHypothesis
✓ an explicit adversarial limitation of the structural test
```

## 1.2 Explicitly out of scope for this document

```text
✗ redefining the evidence graph edge set from DOC-02 §12
✗ a new cryptographic primitive or wire format (DOC-02 §30 governs)
✗ contradiction resolution as a fully worked algorithm (named, not specified, here — see §10)
✗ trust evolution / reputation learning (DOC-03 §2, P11 — referenced, not redefined)
✗ any machine-learned component (would violate Invariant I9, DOC-01 §44)
✗ changing the four security zones or their privilege boundaries (DOC-02 §4)
```

Per DOC-01 §29: *"A downstream document may refine implementation details without changing the strategic intent."* Nothing in this document changes what the project is; it specifies how one already-declared piece of it computes a number.

---

# 2. Restating the Problem Precisely

DOC-01 §27 gives an example: four nodes report on a workload —

```text
Node A → malicious
Node B → malicious
Node C → malicious
Node D → benign
```

— where A, B, and C derive from the same compromised upstream feed. The document says a naive quorum "might count 3 vs 1" and that this is the wrong thing to count. It does not say what the right thing to count is.

This document's job is to answer, precisely enough to implement and measure:

> Given a set of evidence items that all bear on the same compromise hypothesis H, how many **effectively independent** lines of support does that set actually contain, and how should that number change the confidence assigned to H compared with simply counting sources?

The A/B/C/D example is used as a running example throughout this document (§7, §9, §13) and should produce, under the model defined here:

```text
raw count            = 4 (3 malicious, 1 benign)
N_eff                = 2 (cluster {A,B,C}, cluster {D})
naive quorum verdict = malicious (3 > 1)
this model's verdict = contested — one independent malicious line vs.
                        one independent benign line, NOT 3-to-1
```

If the final model does not reproduce this result on this exact example, the model is wrong and must be revised before anything is built on it.

---

# 3. Extended Evidence Object Schema

The independence engine needs two fields that DOC-02 §11 does not yet carry. Both are additive; nothing existing is renamed or removed.

```text
EvidenceObject                          (DOC-02 §11, unchanged fields omitted)
{
    ...
    administrative_domain_id,           # NEW — owning trust/administrative
                                         #   boundary (e.g. tenant, cluster,
                                         #   enrollment authority), distinct
                                         #   from host_identity
    evidence_class,                     # NEW — coarse sensor category:
                                         #   process | network | credential |
                                         #   file | privilege | container
    ...
}
```

Both fields are self-reported by the originating node at evidence-construction time and are covered by the same signature as the rest of the object (DOC-02 §30 Layer B). Per DOC-01 §25, a valid signature over these fields proves only that the enrolled node produced them — **not** that they are true. §14 of this document returns to exactly this point, because it is the load-bearing limitation of everything that follows.

`CompromiseHypothesis` (DOC-02 §14) already anticipates this document's output in two fields it declared but did not define:

```text
CompromiseHypothesis
{
    ...
    confidence_context,      # DEFINED HERE — see §11
    independent_support,     # DEFINED HERE — see §7, §9
    ...
}
```

This document defines their contents; it does not add new top-level fields to `CompromiseHypothesis`.

---

# 4. Dependency Factors

DOC-02 §13 lists dependence factors qualitatively. This section makes each factor a computable predicate over two `EvidenceObject`s, and assigns each an initial coupling weight. The weights are estimates, not measurements — see §16.

| Factor | Predicate (shared value in field) | Rationale | Initial weight `w_f` | Classification |
|---|---|---|---|---|
| Same causal root | `causal_parent_ids` share a common ancestor, or one `duplicates`/`derives_from` the other | This is the "same event, retold" case — DOC-01's A/B/C example | 0.90 | PROJECT DESIGN CHOICE |
| Same sensor | `source_sensor_id` identical | One collection instrument, even if forwarded to multiple nodes | 0.70 | PROJECT DESIGN CHOICE |
| Same host | `host_identity` identical | Same machine; a single compromised host can synthesize many "sensor-diverse" reports | 0.50 | PROJECT DESIGN CHOICE |
| Same administrative domain | `administrative_domain_id` identical | Weaker signal — different hosts, same operator/blast radius | 0.20 | RESEARCH HYPOTHESIS |
| Temporal proximity | `occurred_at` within window `Δt` with no independent corroborating causal path | Weak tie-breaker only; time alone does not imply causation | 0.15 | RESEARCH HYPOTHESIS |

`evidence_class` is deliberately **excluded** from this table. Two items of the same class (e.g. both `network`) are not thereby dependent — DOC-01 §27 explicitly wants evidence-*type diversity* rewarded, and conflating "same sensor category" with "same cause" would penalize exactly the corroboration the project wants to detect. Sensor-class correlation (shared blind spots across same-class sensors) is a real but separate concern, deferred to §16 as a V3+ candidate.

Per DOC-01 §76, every weight in this table is `PROJECT DESIGN CHOICE` or `RESEARCH HYPOTHESIS`, never `ESTABLISHED FACT`. The functional form combining them (§6) is a considered design choice, not a fact about the world.

---

# 5. Structural Coupling Test

Before assigning a numeric coefficient, the model asks a cheaper binary question: do two evidence items share **any** dependency factor from §4 at all?

This is a deliberately weakened, practically computable relative of Pearl and Verma's d-separation criterion for reading conditional independence off a causal graph [1]. True d-separation requires the complete causal DAG, including confounders the system cannot observe (for instance, a shared attacker-controlled artifact that touches no field in §4). This project does not have that graph. What it has is a partial provenance record.

The structural test therefore only ever produces a **necessary, not sufficient**, condition:

```text
shared_factor(Ei, Ej) = TRUE for some f in F
        ↓
Ei and Ej are candidate-dependent
        (proceed to §6 for a graded coefficient)

shared_factor(Ei, Ej) = FALSE for all f in F
        ↓
Ei and Ej are structurally unlinked
        (independence_coefficient = 1, by construction — see §6)
```

This is the same honesty discipline DOC-02 §4 / §7 applies to the BPF verifier: absence of a detected coupling factor is evidence of independence, not proof of it. §14 states the corresponding attack.

---

# 6. Pairwise Dependence Coefficient

For evidence items `Ei`, `Ej` bearing on the same hypothesis `H`, let `shared_f(Ei,Ej) ∈ {0,1}` indicate whether factor `f` from §4's table is shared. Combine the factors that fired using a noisy-OR, the same device reliability engineering uses to combine multiple potential common-cause channels into one coupling estimate [2]:

```text
dependence(Ei, Ej)   = 1 − ∏_{f ∈ F} (1 − w_f · shared_f(Ei, Ej))

independence(Ei, Ej) = 1 − dependence(Ei, Ej)
```

Properties worth checking before implementing anything on top of this:

```text
no factors shared        → dependence = 0,     independence = 1
exactly one factor fires → dependence = w_f    (matches the beta-factor
                                                 model directly: one
                                                 coupling channel, one
                                                 discount)
several factors fire     → dependence saturates toward 1 without
                            exceeding it, and grows monotonically with
                            each additional shared factor
```

Worked example (DOC-01 §27's A, B, C, D):

```text
E_A, E_B, E_C all derive from causal root R1  →  shared "same causal root"
dependence(A,B) = dependence(A,C) = dependence(B,C) = 1 − (1 − 0.90) = 0.90

E_D has an independent causal root R2, different host, different sensor
dependence(A,D) = dependence(B,D) = dependence(C,D) = 0
```

---

# 7. Dependency Clustering → N_eff

Raw counting treats every evidence item as one vote. This model instead groups items into **dependency clusters** and counts clusters.

```text
Algorithm: CLUSTER(evidence_set, τ)

1. Build a weighted graph: nodes = evidence items,
   edge weight(Ei,Ej) = dependence(Ei,Ej) from §6.
2. Single-linkage agglomerative clustering: merge two items (or
   clusters) if any cross-pair dependence ≥ τ.
3. Repeat until no further merge crosses τ.
4. Output: a partition of the evidence set into clusters
   C1 ... Ck.

N_eff = k
```

`τ` (default `0.5`, `PROJECT DESIGN CHOICE`, see §16) is the only free parameter in the clustering step. Applied to the running example with `τ = 0.5`:

```text
dependence(A,B) = dependence(A,C) = dependence(B,C) = 0.90  ≥ τ → merge
dependence(*, D) = 0.00                                     < τ → keep separate

Clusters: {A, B, C}, {D}
N_eff = 2
```

This reproduces §2's target result. `N_eff` is written into `CompromiseHypothesis.independent_support` (§3) as:

```text
independent_support
{
    n_eff,
    clusters: [ { cluster_id, member_evidence_ids[], dominant_factor } ],
    tau_used,
    schema_version
}
```

---

# 8. Opinion Representation

Clustering alone answers "how many independent lines of evidence are there," but not yet "what do they say, with what confidence." For that, each evidence item's local contribution to hypothesis `H` is represented as a subjective-logic opinion, following Jøsang's binomial model [3]:

```text
ω_i = (b_i, d_i, u_i, a_i)      b_i + d_i + u_i = 1

b_i = belief that H is true, contributed by Ei
d_i = disbelief
u_i = uncertainty
a_i = base rate (prior, absent other information)
```

Two points are fixed here because everything downstream depends on them; the exact:

- the mapping from a detector's raw confidence score to (b, d, u) is an
  implementation detail, versioned like the P1 event schema (DOC-03 §2),
  and MUST use the standard non-informative Dirichlet prior weight
  (W = 2) from subjective-logic convention unless a later document
  justifies otherwise;

- a node's static trust level (DOC-03 §2, P11: TRUSTED / LIMITED /
  DEGRADED / UNTRUSTED / REVOKED) is applied here, as a discount on u_i
  and a_i, BEFORE clustering or fusion — trust and independence are
  orthogonal concepts (DOC-01 §44, Invariant I3) and must not be conflated
  inside a single coefficient.

A `REVOKED` node's evidence is excluded upstream of this whole pipeline; that is a P11/authentication concern, not an independence concern.

---

# 9. Two-Level Fusion Algebra

This is the section that makes independence *matter* rather than merely being recorded.

Subjective logic offers more than one way to combine opinions, and the choice of operator is exactly the independence-versus-dependence decision this project cares about. Jøsang defines **Cumulative Belief Fusion (CBF)** for the case where more sources genuinely means more evidence, and **Averaging Belief Fusion (ABF)** for the case where sources are dependent and additional sources do not add new information — his own worked example is a jury: the verdict's correctness does not improve with jury size, because all jurors observed the same fixed proceedings [4][5]. A cluster of evidence sharing a causal root is the security-evidence analogue of that jury.

```text
STEP 1 — within each cluster Ci (evidence assumed DEPENDENT):

    ω_Ci = ABF(ω_j  for all Ej in Ci)

    Rationale: members of Ci share a coupling factor (§6). Treating
    them as additive would let one event, retold k times, count as k
    independent confirmations — precisely the attack DOC-01 §27 names.

STEP 2 — across clusters C1 ... C_Neff (assumed INDEPENDENT by
construction — they did not merge in §7):

    ω_H = CBF(ω_C1, ω_C2, ..., ω_C_Neff)

    Rationale: distinct clusters correspond to distinct causal roots,
    hosts, and sensors. Genuine corroboration from unrelated vantage
    points SHOULD increase confidence, which CBF's additive-evidence
    semantics reflects.

STEP 3 — projected probability for the hypothesis:

    P(H) = b_H + a_H · u_H
```

Multi-source (n-ary) formulations of both operators exist and should be used directly rather than folding pairwise; van der Heijden et al. also note and correct associativity edge cases in the original multi-source definitions that an implementation must account for [6].

---

# 10. Handling Contradictions — Named, Not Specified Here

DOC-02 §12 already includes a `contradicts` edge; DOC-02 §14 / DOC-03 §2's `CONFLICTED` state already anticipates this case. This document does not fully specify contradiction resolution, per §1.2 — but it does name the correct mechanism so that nothing incompatible gets built in the meantime.

Subjective logic's toolkit includes **Belief Constraint Fusion**, designed for reconciling opinions about mutually exclusive propositions [6], as distinct from averaging or summing them into a mushy middle. When a cluster supporting `H` and a cluster supporting `¬H` both clear their independence bar, the correct move is:

```text
IF |P(H) − P(¬H)| < policy_conflict_threshold:
    → CompromiseHypothesis.status = CONFLICTED
    → do NOT resolve automatically
    → route to human review (DOC-01 §16) or REASSESS
ELSE:
    → proceed with the dominant hypothesis, contradiction recorded
      in CompromiseHypothesis.contradictions[]
```

Full belief-constraint-fusion mechanics are deferred to a follow-on refinement of this document, consistent with §1.2.

---

# 11. From Fused Opinion to CompromiseHypothesis

This closes the loop back to DOC-02 §14 and DOC-03 §2, and is where independence stops being a research abstraction and starts gating real authorization.

```text
CompromiseHypothesis.confidence_context
{
    projected_probability = P(H),          # from §9 Step 3
    n_eff,                                  # from §7
    fusion_trace: [ { level, operator, inputs[], output } ],
    tau_used,
    weight_table_version
}
```

State-machine gates (DOC-02 §14 / DOC-03 §2), made precise:

```text
INSUFFICIENT_EVIDENCE  ⇐  n_eff < n_min(action_class)
CONFLICTED              ⇐  contradiction test in §10 fires
ACCEPTED_COMPROMISE     ⇐  P(H) ≥ θ_H(action_class)  AND
                            n_eff ≥ n_min(action_class)
```

`n_min` and `θ_H` are **indexed by DOC-02 §19's action class**, not fixed constants:

```text
Class A (local, reversible)         → n_min = 1   (local evidence sufficient)
Class B (moderate, distributed)     → n_min = 2
Class C (high-impact, distributed)  → n_min = 3, θ_H higher
```

This is a direct, mechanical implementation of DOC-01 Invariant I10 — *"a higher-impact action must have stronger authorization than a low-impact observation"* — expressed for the first time as a number a policy engine can actually check, rather than a principle a reviewer has to take on faith.

---

# 12. Full Algorithm

```text
function ASSESS(evidence_set E, hypothesis H, policy P):

    E_H       = filter E to items with supports/contradicts edge to H
    graph     = build_dependence_graph(E_H)          # §5, §6
    clusters  = CLUSTER(graph, P.tau)                # §7
    for each Ei in E_H:
        ω_i = to_opinion(Ei, trust_level(Ei))        # §8
    for each cluster Ci:
        ω_Ci = ABF(ω_i for Ei in Ci)                 # §9 Step 1
    ω_H  = CBF(ω_Ci for all clusters)                # §9 Step 2
    P_H  = project(ω_H)                              # §9 Step 3

    if contradiction_test(clusters, P):              # §10
        return CompromiseHypothesis(status=CONFLICTED, ...)
    if len(clusters) < P.n_min(H.action_class):
        return CompromiseHypothesis(status=INSUFFICIENT_EVIDENCE, ...)
    if P_H >= P.theta(H.action_class):
        return CompromiseHypothesis(status=ACCEPTED_COMPROMISE, ...)
    return CompromiseHypothesis(status=SUSPICIOUS, ...)
```

This produces one `CompromiseHypothesis`, not an authorization. DOC-02 §17's evidence-to-authority transition and target-side revalidation (§18) are unchanged and unaffected by anything in this document — this algorithm only ever feeds Invariant I2 (*signed evidence ≠ authorization*, DOC-01 §44) from the evidence side.

---

# 13. Formal Contrast with Baselines B0–B3

DOC-03 §11 already defines the baselines this project must be measured against. A useful property of the model above is that three of the four are recoverable as **special cases** of the same pipeline, rather than unrelated alternative designs — which is itself a testable claim about the model's generality.

| System (DOC-03 §11) | Equivalent parameterization of §12 |
|---|---|
| B2 — simple quorum | `τ = 1` (clustering never merges) → `N_eff = N` always; CBF applied uniformly; trust ignored |
| B3 — trust-aware quorum | `τ = 1` (no clustering) + trust-weighted opinion construction (§8) before a single CBF pass |
| T1 — this model | full pipeline: §6 coefficient → §7 clustering → §9 two-level fusion |

B0 (local-only) and B1 (centralized) are not expressible in this framework because they do not perform cross-source fusion at all; they remain out-of-family controls, as DOC-03 intends.

Table row already anticipated in DOC-03 §12's Adversarial Attack Matrix (ATK-05/06) — "duplicate evidence" and "same compromised host" rows, "expected advantage" column — are precisely the rows where `τ = 1` (B2/B3) and `τ = 0.5` (T1) diverge under this model. That divergence is now a number, not an expectation.

---

# 14. Malicious Influence Bound — A Research Hypothesis, Not a Theorem

**Classification (DOC-01 §76): RESEARCH HYPOTHESIS.**

**Claim:** Under the pipeline in §12, `k` colluding or duplicated evidence items sharing a coupling factor with pairwise `dependence ≥ τ` contribute to `ω_H` as approximately **one** effective independent source (via ABF, §9 Step 1), regardless of `k`. Under B2/B3 (§13), the same `k` items contribute `k` additive or `k` weighted units directly into a single CBF pass, so influence scales approximately linearly with `k`.

If true, this gives DOC-01 §68 / DOC-03 §15's Malicious Influence metric a predicted shape to test against: roughly flat under T1, roughly linear under B2/B3, as a function of injected duplicate count.

**The assumption this claim depends on, stated precisely:** the structural test (§5) can only detect coupling through fields the colluding sources actually share *and report honestly*. Recall DOC-01 §25 — a valid signature proves *"this enrolled identity produced this exact message,"* not that its content is true. A single already-signing-capable node cannot cheaply fake a different `source_node_id`/`host_identity`, because those are bound to enrollment (DOC-02 §30 Layer B), but it **can** freely assert a fabricated `causal_parent_ids` chain or `administrative_domain_id`, since those fields are self-reported content, not identity.

This means:

```text
DEFENDED (identity-bound, hard to forge without stealing keys):
    source_node_id, host_identity, source_sensor_id

NOT DEFENDED BY THIS MODEL ALONE (self-reported content):
    causal_parent_ids, administrative_domain_id

UNDEFENDED ENTIRELY BY STRUCTURE:
    Sybil case — an attacker who legitimately controls multiple
    enrolled identities can present genuinely distinct
    source_node_id / host_identity values while being centrally
    controlled. No provenance field distinguishes this from real
    independence.
```

The Sybil case is not a flaw specific to this document; it is the same problem every distributed trust system has, and DOC-03 §2 (P11, trust evolution) and DOC-01 §57 (V5, security-plane self-protection) are the correct places to eventually address it — via behavioral/historical signal rather than structural provenance. This document's honest position is: **the independence model raises the cost of a naive single-host or single-feed replay attack from "free" to "requires controlling multiple enrolled identities," and does not claim to defeat a well-resourced Sybil attacker.** DOC-03 §2 (P10, component-compromise testing) and §12 (ATK-05 coordinated Sybil accusation) is where this claim gets tested against Baseline/Target T1.

```text
Scenario H — Sybil-consistent collusion (ATK-05):
    k compromised nodes, each with a genuine distinct enrolled
    identity, coordinated by one attacker, reporting fabricated
    but mutually corroborating evidence with no shared factor
    from §4's table.
    Expected result under this model: NOT detected as dependent.
    This is the model's known limit, not an implementation bug.
```

---

# 15. Complexity and Performance Notes

```text
pairwise dependence computation :  O(n²) per hypothesis-evaluation window
single-linkage clustering       :  O(n²) with a naive implementation
fusion (CBF/ABF)                :  O(N_eff) per level, O(1) per opinion
```

`n` here is bounded by the evidence-graph query window (DOC-02 §22's warm/control path), not the whole historical evidence store, so `O(n²)` is acceptable at the scale DOC-03 §14 currently targets for the base system. Revisit if V3 federation (deferred, DOC-01 §73) widens `n` materially — this is exactly the kind of enhancement-gate decision DOC-01 §73 describes, not a reason to optimize now.

---

# 16. Parameters Requiring Calibration

Everything numeric in this document is a starting point for experiments (DOC-03 §14), not a validated constant. Listed here so nothing is calibrated silently:

```text
w_f            per-factor coupling weights (§4 table)      — RESEARCH HYPOTHESIS
τ              clustering merge threshold (§7, default 0.5) — PROJECT DESIGN CHOICE
Δt             temporal-proximity window (§4)                — PROJECT DESIGN CHOICE
W = 2          Dirichlet non-informative prior (§8)          — PRIOR ART (subjective-logic convention)
n_min(class)   minimum independent clusters per action class (§11) — PROJECT DESIGN CHOICE
θ_H(class)     confidence threshold per action class (§11)   — PROJECT DESIGN CHOICE
policy_conflict_threshold  (§10)                              — PROJECT DESIGN CHOICE
```

A practical initial calibration method for `w_f`, adapted from the susceptibility-scoring approach used to estimate real beta factors [2], is preferred over guessing: score each factor's coupling susceptibility on a fixed rubric (physical/logical separation, diversity of implementation, independence of maintenance path) rather than assigning weights by intuition alone. This is a P6-stage engineering task, not a research result, and should be logged as an `Experiment Record` per DOC-03 §28.

Sensor-class correlation (§4's excluded note) is flagged here as a candidate V3-stage extension: it would require an *additional*, separate coefficient, not a modification to the causal-dependence coefficient in §6, to avoid conflating "same kind of blind spot" with "same cause."

---

# 17. Traceability to Research Questions and Hypotheses

| DOC-01 / DOC-03 item | How this document operationalizes it |
|---|---|
| H2 (DOC-01 §39) | Simple quorum = `τ=1` special case (§13); this model predicts H2's failure mode directly (§14) |
| H8 (DOC-01 §39) | `N_eff` (§7) is the diversity/independence measure the raw-count comparison in H8 requires |
| RQ-03 — Evidence Independence (DOC-03 §16) | §6–§7 give the exact computable definition RQ-03 needs to be answerable |
| RQ-04 — Distributed Assessment (DOC-03 §16) | §9–§12 give the fusion procedure |
| RQ-09 — Evidence Diversity (DOC-03 §16) | §4's factor table is the diversity taxonomy; `N_eff` is its measurable output |
| Malicious Influence metric (DOC-01 §68 / DOC-03 §15) | §14 gives a predicted shape to test the metric against |
| Unsafe Authority Rate (DOC-01 §68 / DOC-03 §15) | §11's `n_min`/`θ_H` gating is the mechanism that should drive this metric toward 0 |
| Paper Candidate A (DOC-01 §69) | §13's baseline-unification table is close to that paper's Evaluation section as written |
| Adversarial Experiment Matrix (DOC-03 §12) | "duplicate evidence" and "same compromised host" rows correspond to `τ=1` vs `τ=0.5` divergence (§13) |

---

# 18. Evidence Classification of This Document's Own Claims

Per DOC-01 §76, applied to this document's major claims:

```text
ESTABLISHED FACT
    - d-separation is a sound criterion for reading conditional
      independence from a causal DAG [1]
    - CBF and ABF are validly defined subjective-logic operators
      with the stated independence/dependence semantics [3][4][5]
    - the beta-factor model is an established reliability-engineering
      technique for discounting redundancy under a shared cause [2]

PRIOR ART
    - representing detector output as a subjective opinion
    - noisy-OR combination of multiple binary risk factors

PROJECT DESIGN CHOICE
    - the specific factor table and weights in §4
    - clustering as the mechanism connecting §6's pairwise coefficient
      to a group-level N_eff
    - the two-level (ABF-then-CBF) fusion architecture in §9
    - action-class-indexed n_min/θ_H gating in §11

RESEARCH HYPOTHESIS
    - that this model reduces Malicious Influence relative to B2/B3
      (§14)
    - that τ=0.5 and the §4 weights generalize beyond the worked
      example (§16)

OPEN QUESTION
    - whether sensor-class correlation should be a second coefficient
      (§16)
    - full belief-constraint-fusion contradiction handling (§10)
    - Sybil-resistant independence assessment (§14)
```

---

# 19. Source-of-Truth Compliance Statement

Per DOC-01 §29's rule that no downstream document may silently introduce a new core capability: this document introduces no new component (`independence-engine` is already listed, DOC-02 §8/§13), no new security zone, no new cryptographic layer, and no AI/ML dependency. It adds two additive fields to an existing schema (§3) and fills in the internal algorithm of a milestone DOC-03 already scheduled (P6, §2). Everything in §14–§18 exists specifically so that no claim here is later mistaken for more certain than it is.

---

# 20. Next Document Dependency

This document is a candidate parent for:

```text
- a P6 implementation task breakdown (extends DOC-03 §2)
- the contradiction-resolution follow-on named but not specified in §10
- an experiment record set calibrating §16's parameters (DOC-03 §28 format)
```

It does not require changes to DOC-00, DOC-01, or DOC-02.

---

# 21. References

### [1] Verma, Pearl, "Causal Networks: Semantics and Expressiveness," UAI 1988.
https://arxiv.org/abs/1304.2379

Use in project reasoning: source of the d-separation criterion motivating §5's structural coupling test, with its limitation (requires the full causal graph) stated explicitly.

### [2] Common Cause Failure and the Beta Factor Model (reliability engineering).
https://www.sciencedirect.com/topics/engineering/common-cause-failure

Use in project reasoning: source of the beta-factor discount concept generalized into §6's per-factor coupling weights, and the susceptibility-scoring calibration approach referenced in §16.

### [3] Jøsang, "Cumulative and Averaging Fusion of Beliefs," Information Fusion, 2009.
https://doi.org/10.1016/j.inffus.2009.05.005

Use in project reasoning: mathematical definition of CBF and ABF operators on subjective opinions used in §8 and §9.

### [4] Jøsang, Subjective Logic: A Formalism for Reasoning Under Uncertainty, Springer 2016.
https://link.springer.com/book/10.1007/978-3-319-42337-1

Use in project reasoning: normative textbook definition of opinion representation, binomial opinion spaces, and trust discounting.

### [5] Jøsang et al., "Trust Network Analysis with Subjective Logic."
https://www.sciencedirect.com/science/article/abs/pii/S156625350900044X

Use in project reasoning: confirms CBF/ABF as generalizations of subjective-logic fusion derived from Bayesian analysis via Dirichlet distributions, supporting §8's opinion representation.

### [6] van der Heijden et al., "Multi-Source Fusion Operations in Subjective Logic."
https://arxiv.org/pdf/1805.01388

Use in project reasoning: corrected multi-source CBF/ABF formulations (§9), and identification of Belief Constraint Fusion as the correct operator family for contradiction handling (§10, named but not specified here).

Also reused from DOC-01 §81: **[DOC-01 §81, ref 4]** (Zhou et al., coordinated attacks/collaborative IDS survey) and **[DOC-01 §81, ref 5]** (Li, Meng, Kwok, trust-based collaborative IDS survey) remain the background justification for why detector trust and evidence correlation are established concerns this document narrows, not invents.

---

# 22. Document Control

| Item | Status |
|---|---|
| Structural coupling test (§5) | Defined |
| Pairwise dependence coefficient (§6) | Defined, weights unvalidated |
| Clustering → N_eff (§7) | Defined |
| Opinion representation (§8) | Interface fixed, calibration deferred |
| Two-level fusion algebra (§9) | Defined |
| Contradiction handling (§10) | Named, not specified |
| CompromiseHypothesis integration (§11) | Defined |
| Full algorithm (§12) | Defined |
| Baseline unification (§13) | Defined |
| Malicious Influence bound (§14) | Stated as hypothesis, limitation stated |
| Calibration parameters (§16) | Enumerated, not measured |

---

# 23. Final Principle

DOC-01's central security principle is that evidence can contribute to authority without itself becoming authority. This document's contribution to that principle is narrower and more mechanical:

> **A report is not evidence of independence merely for arriving over a different wire. Independence must be computed from what can be checked, discounted by how much of what cannot be checked is simply assumed, and never allowed to silently become the same thing as agreement.**

Where this model cannot detect coupling — a well-resourced Sybil attacker, a coordinated content fabrication that touches no field in §4 — it says so in §14 rather than presenting a clean number that hides the gap. That is the same discipline DOC-01 §25 applies to signatures, and DOC-02 §4 / §7 applies to the BPF verifier: the mechanism's limits are part of the specification, not an omission from it.

---

**Document end — DOC-05**
