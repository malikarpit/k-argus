# AUDIT-03: Pragmatic Scoping, Reversible Containment & Implementation Feasibility
## The Engineering Realism & Baseline Evaluation Report

**Audit ID:** AUD-03  
**Date:** 2026-09-04  
**Target Document:** [HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md](file:///Users/arpit/projects/k-mesh/HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md)  
**Target System:** K-ARGUS / K-ARGUS-R (Provenance-Aware Runtime Security and Reversible Containment for Kubernetes Workloads)  
**Evaluator Profile:** Cloud-Native SRE, Kubernetes Security Architect & Academic Evaluator  
**Status:** Ingested & Permanently Archived for Reference  

---

## 1. Executive Summary & Core Verdict

K-ARGUS is a technically serious cloud-native runtime-security research prototype, but its current Level 0–5 scope is far too broad for a solo B.Tech project and is not yet a defensible PhD contribution.

> **Final Verdict: YES WITH MODIFICATIONS.**  
> Build an evidence-driven Kubernetes runtime-security prototype, but **do not attempt the full "distributed self-adaptive containment mesh" as written**.  
> The strongest path is to build a sharply bounded system around **eBPF evidence provenance + dependency-aware, reversible containment**, and evaluate it rigorously against Falco, Tetragon, Tracee, and simple policy baselines.

```text
+---------------------------------------------------------------------------------------------------+
|                                      EVALUATION SNAPSHOT                                          |
+------------------------------+-------------------------+------------------------------------------+
| Dimension                    | Analyst Score (0-10)    | Evidence / Reason                        |
+------------------------------+-------------------------+------------------------------------------+
| Technical Difficulty         | 8.4 / 10                | Kernel, Kubernetes, distributed security |
| Novelty                      | 4.8 / 10                | Broad platform established; math is not  |
| Research Value               | 6.5 / 10                | Depends on rigorous scope and evaluation |
| Feasibility                  | 6.0 / 10                | MVP viable; full blueprint unrealistic   |
| Industry Relevance           | 8.0 / 10                | Strong relevance to cloud-native security|
| Startup Potential            | 3.5 / 10                | Crowded, privileged-agent trust barrier  |
| Educational Value            | 9.5 / 10                | Exceptional systems, cloud, OS learning  |
| Scalability                  | 4.0 / 10                | Unproven until benchmarked               |
| Data Feasibility             | 7.0 / 10                | Lab traces easy; real data hard          |
| Cost Feasibility             | 8.0 / 10                | Low-cost local prototype possible        |
| Publication Potential        | 6.0 / 10                | One framed question can be publishable   |
| Portfolio Value              | 9.0 / 10                | Strong if scoped, benchmarked, reproducible|
| Long-Term Potential          | 6.0 / 10                | Depends on unique validated decision layer|
| Problem Importance           | 8.0 / 10                | Cloud-native runtime security is vital   |
| Overall Project Strength     | 7.0 / 10                | Strong educational/research prototype    |
+------------------------------+-------------------------+------------------------------------------+
```

---

## 2. The Four Genuinely Strong Ideas in K-ARGUS

The audit identifies that generic "eBPF monitoring" and "automated isolation" are already commoditized by mature open-source tools (Tetragon, Falco, Tracee, KubeArmor). The truly valuable core of K-ARGUS consists of:
1. **Explicit treatment of correlated evidence** rather than naive alert counting ($N_{\text{eff}}$).
2. **Separation of the assessment plane** from the target-side authorization/enforcement plane.
3. **Containment decisions that account for dependency impact and reversibility.**
4. **A carefully constrained autonomy model:**  
   $$\text{Observe} \longrightarrow \text{Recommend} \longrightarrow \text{Reversible Action} \longrightarrow \text{Human-Gated High-Impact Action}$$

---

## 3. Precise Project Repositioning: K-ARGUS-R

### 3.1 Recommended Project Name
**K-ARGUS-R**: *A Provenance-Aware Kubernetes Runtime-Response Recommender.*

### 3.2 Refined One-Sentence Definition
> **A Linux/Kubernetes runtime-security system that collects eBPF-based workload evidence, maps it to a live dependency graph, evaluates alert provenance and correlation, and recommends or safely executes bounded containment actions subject to local revalidation.**

### 3.3 Core Positioning Doctrine
Do not position K-ARGUS as a replacement for the Kubernetes security ecosystem. Position it as an **orchestrator and decision layer** that complements existing controls (CNI, NetworkPolicy, Falco, Tetragon).

---

## 4. Layer-by-Layer Architectural Assessment

```text
Linux host / Kubernetes node
        ↓
   eBPF sensors (Process, Credential, File, Socket)
        ↓
Local evidence boundary (Normalize, sequence, timestamp, sign)
        ↓
Event pipeline & state store (K8s watcher, metadata cache, Asset/Trust/Dependency graph)
        ↓
Assessment engine (Detection rules, evidence correlation, blast-radius traversal, proposal generator)
        ↓
Policy & decision gate (Reversibility check, safety constraints, human threshold, capability token)
        ↓
Target-side enforcement (Network restriction, cgroup freeze, quarantine label, local re-check)
        ↓
Audit log, metrics, operator dashboard, rollback
```

### Why Target-Side Revalidation is Crucial
* Central assessor emits **Action Proposals only**.
* The target node independently re-checks:
  * Is this token valid and fresh?
  * Is the workload still in the same identity context (Pod UID + Container ID)?
  * Has local policy or conditions changed?
  * Does the action violate local safety constraints?

---

## 5. Critical Engineering Recommendations

### 5.1 Ingest From Existing Telemetry Tools (Don't Rewrite Sensors)
* Reimplementing generic eBPF syscall probes in C before validating the decision logic is a waste of engineering time.
* **Recommendation:** Ingest telemetry from **Tetragon** or **Tracee** in Phase 1. Focus all research effort on the correlation engine, dependency graph, and response recommender.

### 5.2 Drop Custom C++ Engine in Favor of Pure Go or Rust
```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                      TECH STACK EVALUATION                                        |
+────────────────────+─────────────────────────────────────────+────────────────────────────────────+
| Option             | Stack Composition                       | Verdict                            |
+────────────────────+─────────────────────────────────────────+────────────────────────────────────+
| Option A (Student) | Go + Tetragon/Falco + client-go + React | Best MVP (Fastest route)           |
| Option B (Research)| Rust + Tetragon/eBPF + gRPC + petgraph  | Best Advanced Prototype (Memory-safe)|
| Option C (Analysis)| Python (FastAPI + NetworkX notebooks)   | Good for thesis offline analysis   |
| Option D (Complex) | C/libbpf + Rust + C++ + Kafka + ClickHouse| REJECT (Premature, over-engineered)|
+────────────────────+─────────────────────────────────────────+────────────────────────────────────+
```

### 5.3 Reversible Containment Over Destructive SIGKILL
Enterprises disable automated containment because `SIGKILL` or `kubectl delete pod` breaks databases and payment gateways. K-ARGUS must prioritize:
* **Tier 0:** Telemetry boost & audit trail.
* **Tier 1:** Socket rate-limiting / dynamic connection throttling.
* **Tier 2:** Cgroup v2 freeze (`cgroup.freeze`) / temporary NetworkPolicy quarantine label.
* **Tier 3/4:** Workload kill or pod termination **only under human authorization**.

### 5.4 Correlation-Adjusted Effective Sample Size Formula
$$\mathbf{N_{\text{eff}} \approx \frac{\left(\sum_i w_i\right)^2}{\sum_i \sum_j w_i w_j \rho_{ij}}}$$
* Where $\rho_{ij}$ is an explicitly defined dependence coefficient.
* *Audit Warning:* $\rho_{ij}$ cannot be an invented number; it must be empirically calibrated and compared against raw alert count and unique host count baselines.

---

## 6. Sizing by Academic Stage

```text
+───────────────────────────────────────────────────────────────────────────────────────────────────+
|                                   ACADEMIC SCOPE PROGRESSION                                      |
+──────────────────────+──────────────+─────────────────────────────────────────────────────────────+
| Stage                | Suitability  | Concrete Deliverable Target                                 |
+──────────────────────+──────────────+─────────────────────────────────────────────────────────────+
| B.Tech Final Year    | 9.0 / 10     | Levels 0 & 1: Ingest Tetragon/Tracee + Pod metadata cache + |
|                      |              | Live dependency graph + Recommendation-only mode.           |
+──────────────────────+──────────────+─────────────────────────────────────────────────────────────+
| M.Tech / MS Thesis   | 8.0 / 10     | Levels 0 to 3: Formal correlation model (N_eff) +           |
|                      |              | Dependency-aware action ranking + 3 attack scenarios.       |
+──────────────────────+──────────────+─────────────────────────────────────────────────────────────+
| PhD Dissertation     | 3.0 (Now)    | Requires formal mathematical theorems, theoretical proofs, |
|                      | 7.5 (If Deep)| or a standardized public response benchmark suite.          |
+──────────────────────+──────────────+─────────────────────────────────────────────────────────────+
| Seed Startup MVP     | 3.5 / 10     | Narrow decision-support overlay for Falco/Tetragon;         |
|                      |              | Do NOT pitch a generic "autonomous eBPF platform".          |
+──────────────────────+──────────────+─────────────────────────────────────────────────────────────+
```

---

## 7. Experimental Validation Plan & Baselines

Evaluate against four explicit baselines:
* **Baseline 0:** Alert-only (Falco default).
* **Baseline 1:** Fixed threshold (alert count $> K$).
* **Baseline 2:** Naive majority voting.
* **Baseline 3:** Tetragon deterministic in-kernel SIGKILL.
* **K-ARGUS:** Dependence-adjusted evidence ($N_{\text{eff}}$) + availability-aware recommendation.

### Test Scenarios:
1. Container shell execution & privilege escalation.
2. Suspicious outbound socket connection.
3. Peer report duplication (injected identical false claims).
4. Critical database under simulated attack vs. worker pod.

$$\text{Key Evaluation Metric: }\mathbf{\text{False Containment Rate}} \quad \text{and} \quad \mathbf{\Delta \text{SLO Availability Harm}}$$

---

## 8. Master Takeaways & Action Items

1. **Start in Recommendation-Only Mode:** Never execute destructive auto-containment in early iterations; build trust through explainable recommendations.
2. **Reuse Existing Sensors:** Do not write custom eBPF from scratch; ingest Tetragon or Tracee telemetry.
3. **Drop Custom C++:** Unify userspace in Rust or Go.
4. **Freeze Scope at Levels 0–2 for B.Tech / Levels 0–3 for M.Tech:** Drop Level 5 autonomous mesh claims.
