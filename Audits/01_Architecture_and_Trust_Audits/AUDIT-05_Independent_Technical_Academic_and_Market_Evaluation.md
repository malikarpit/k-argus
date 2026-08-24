# AUDIT-05: Independent Technical, Academic & Market Evaluation
## Prior Art Reality Check, Causal Modeling vs. Topology Simulation & "K-ARGUS-Core"

**Audit ID:** AUD-05  
**Date:** 2026-09-04  
**Target Document:** [HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md](file:///Users/arpit/projects/k-mesh/HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md)  
**Target System:** K-ARGUS / K-ARGUS-Core  
**Evaluator Profile:** Systems Security & Distributed Computing Academic Evaluator, Industry Market Analyst  
**Status:** Ingested & Permanently Archived for Reference  

---

## 1. Executive Summary & Historical Context

This evaluation pulls in the critical developmental history of this project family: the user already evaluated the "Aegis"-style 6-subsystem design (eBPF + SPIFFE/mTLS + PQC + attestation + distributed control plane + evidence model) and deliberately scoped down to a 2–3 person hybrid eBPF IPS *because of feasibility risk*. K-ARGUS is a re-synthesis of that same family, now with two additional complex subsystems (counterfactual simulation, multi-objective response optimization).

> **Bottom Line:** Every major mechanism in K-ARGUS already exists, separately, in mature form:
> * Commercial products: Falco, Cilium Tetragon, CrowdStrike Falcon, Wiz.
> * Open standards: SPIFFE/SPIRE, OPA, Cedar.
> * Academic literature (5–20 years): Provenance-graph intrusion detection (PIDS: UNICORN, KAIROS, POIROT, RapSheet), Byzantine-resilient sensor networks, and cost-sensitive intrusion response (ADEPTS, Shameli-Sendi et al.).
>
> What K-ARGUS proposes that isn't already sold or published in this exact combination is the **specific fusion of evidence-independence clustering ($N_{\text{eff}}$) with eBPF-native security evidence**, plus wrapping causal-graph reasoning and multi-objective response scoring under one coherent, gated-autonomy architecture.

```text
+---------------------------------------------------------------------------------------------------+
|                                      EVALUATION SNAPSHOT                                          |
+------------------------------+-------------------------+------------------------------------------+
| Dimension                    | Scoped (Level 0–1)      | Full K-ARGUS (Level 0–5)                 |
+------------------------------+-------------------------+------------------------------------------+
| Technical Difficulty         | 6.5 / 10                | 9.0 / 10                                 |
| Novelty                      | 4.0 / 10                | 4.0 / 10 (individual tech is mature)     |
| Research Value               | 5.0 / 10                | 3.0 / 10 (too broad to defend)           |
| Feasibility                  | 7.0 / 10                | 3.5 / 10                                 |
| Industry Relevance           | 7.0 / 10                | 7.0 / 10 (high hiring signal)            |
| Startup Potential            | 3.0 / 10                | 2.5 / 10 (crowded incumbent market)      |
| Educational Value            | 8.5 / 10                | 8.5 / 10 (exceptional breadth)           |
| Data Feasibility             | 8.0 / 10                | 8.0 / 10 (self-generated in lab)         |
| Cost Feasibility             | 9.0 / 10                | 6.0 / 10                                 |
| Publication Potential        | 5.0 / 10                | 3.0 / 10 (workshop-tier for N_eff only)  |
| Portfolio Value              | 8.0 / 10                | 8.0 / 10 (strong systems engineering)    |
| Overall Project Strength     | 6.5 / 10                | 4.0 / 10 (over-scoped as full mesh)      |
+------------------------------+-------------------------+------------------------------------------+
```

---

## 2. Core Methodological Distinction: Causal Inference vs. Topology Simulation

The audit highlights a crucial distinction in the mathematical claims of Level 4:
* **What the blueprint specifies:** "Delete the node from the graph and re-run BFS reachability."
* **What academic literature calls Counterfactual Simulation:** True counterfactual inference requires a formal **Structural Causal Model (SCM)** or Bayesian Network over dependencies, traffic weights, replica counts, and capacity.
* *Warning:* Calling a graph-deletion what-if check "counterfactual simulation" will trigger immediate pushback from causal-inference reviewers. The evaluation cites **ProvX (August 2025, arXiv:2508.06073)**—which does *counterfactual-driven attack explanations for provenance-based detection*—as the closest academic sibling that must be read and cited directly.

---

## 3. Prior Art & Competitive Reality Check

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                  PRIOR ART & SOTA LANDSCAPE                                       |
+───────────────────────────+───────────────────────────────────+───────────────────────────────────+
| Domain                    | State of the Art / Competitors    | Where K-ARGUS Actually Fits       |
+───────────────────────────+───────────────────────────────────+───────────────────────────────────+
| eBPF Sensing & Block      | Cilium Tetragon, Falco, Tracee    | Reuses established LSM technology |
| Security Property Graphs  | CrowdStrike "Threat Graph", Wiz   | Mirrors commercial security graphs|
| Provenance IDS (PIDS)     | UNICORN, KAIROS, OMNISEC, ProvX   | Established academic subfield     |
| Multi-Objective Response  | ADEPTS, Shameli-Sendi et al. (IRS)| Linear weighted-sum MOO           |
| Byzantine Sensor Fusion   | WSN Distributed Detection Lit.    | Cross-domain application to eBPF  |
+───────────────────────────+───────────────────────────────────+───────────────────────────────────+
```

### The SOTA Trend (2024–2026):
The academic field has moved toward **GNNs, temporal graph attention, and LLM-assisted causal reasoning** (e.g., OMNISEC 2025, KAIROS). Hand-crafted heuristic graph traversal is acceptable for a student project if defended on interpretability and low compute cost, but reviewers will expect an explicit justification for *why* learned methods were not used.

---

## 4. Three Distinct Thesis-Shaped Research Questions

Instead of attempting to prove everything, K-ARGUS must pick **one** defensible question:

* **RQ1 (Best for M.Tech Thesis / Workshop Paper):**
  > *Does Byzantine-style pairwise-dependence evidence clustering ($N_{\text{eff}}$) reduce false-containment rates under coordinated multi-node Sybil attacks in an eBPF/Kubernetes runtime-security setting, relative to naive majority voting and existing WSN Byzantine-fusion baselines?*
  * *Baseline:* Naive majority voting + one reimplemented WSN Byzantine-fusion formula.
  * *Metric:* False-containment rate, detection latency, $N_{\text{eff}}$ accuracy vs. ground-truth collusion.

* **RQ2 (Response Optimization):**
  > *Does explicit multi-objective (security/availability/irreversibility) response scoring reduce unnecessary service disruption compared to threshold-based auto-response, at matched detection recall?*
  * *Baseline:* Fixed-threshold auto-block.
  * *Metric:* Downtime-minutes avoided per true containment.

* **RQ3 (The "PhD-Shaped" Question):**
  > *Can graph-deletion-based what-if simulation be shown to approximate a proper structural causal model well enough to be decision-relevant in runtime container containment, or does it materially diverge?*
  * *Baseline:* Compare against a structural causal model on synthetic dependency graphs.

---

## 5. Structural Redesign: "K-ARGUS-Core"

To ensure execution success, the project is decoupled into:

### K-ARGUS-Core (The Actual Capstone Build):
* **Scope:** Levels 0 & 1 only.
* **Deliverable:** eBPF-native runtime security sensor using LSM hooks + signed evidence pipeline in Rust + local causal state graph + CLI/recommendation-only mode.
* **Why:** High educational and portfolio value (8.5/10), completely feasible within 1 academic term for 2–3 students.

### Research Addendum (The Academic Track):
* **Scope:** Level 2's $N_{\text{eff}}$ evidence-independence engine evaluated against synthetic Sybil/collusion scenarios (`ATK-03`).
* **Deliverable:** Master's thesis or workshop-grade paper comparing $N_{\text{eff}}$ against naive voting and WSN baselines.

---

## 6. Senior Systems Engineer's Strategy

1. **Learn First:** eBPF/LSM internals via Tetragon's open-source codebase, then SPIFFE/SPIRE basics.
2. **Prototype First:** The signed evidence pipeline (Level 0)—it is the foundation for all downstream analytics.
3. **Don't Build Initially:** Counterfactual simulation engine, custom C++ engine, or full 5-tier autonomy dashboard.
4. **Benchmark Real Data:** Measure eBPF overhead on actual Linux target kernels (do not assume `<2%`; measure it).
5. **Stack Recommendation:** Pure Rust (Option A/C). Drop C++ to avoid multi-language friction.
6. **Bound Cluster Size:** Explicitly design for a 5-to-10 node cluster, not an abstract, unbounded "distributed mesh."

---

## 7. Master Conclusion

> **"Considering the current state of technology, research, competition, cost, difficulty, novelty, feasibility, and market need, this project is best suited for a final-year B.Tech capstone at Level 0–1 scope (with an optional M.Tech-track research extension on the $N_{\text{eff}}$ evidence-independence mechanism), because every other component either duplicates mature commercial/open-source tooling or requires research-grade rigor and multi-year engineering effort that a student timeline cannot support — matching, almost exactly, the scoping decision you already made once for this same project family."**
