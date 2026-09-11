# P10 Empirical Campaign Adjudication Report

**Evaluation ID:** `EVAL-P10-20261010`  
**Target Specification:** Problem 10 Adversarial Component Testing (`Phase ENG-12`)  
**Experiment ID:** `EXP-P10-ADVERSARIAL`  
**Adjudication Result:** `CAMPAIGN_ADJUDICATION_SUPPORTED`  
**Generated At UTC:** `2026-10-10T16:36:05.283Z`  
**Governing Invariants:** `INV-P10-01` through `INV-P10-15`, `INV-ADP-01` through `INV-ADP-05`  

---

## 1. Executive Summary & Adjudication Verdict

$$\boxed{ \text{Adjudication Verdict: } \mathbf{SUPPORTED} \quad (\hat{p}_{\text{containment}} = 1.0000, \; 95\% \text{ CI} = [0.9690, 1.0000]) }$$

Across **120** cryptographically sealed valid experimental trials conducted across all **6 component surfaces** ($G, E, A, K, Z, F$), zero boundary breaches or unauthorized actuations were observed. All components maintained strict fail-closed posture, satisfied local blast-radius bounds ($\Omega_{\text{blast}} \le 1.0$), and confirmed $\Delta Reach(c) = \emptyset$.

| Metric | Target Standard | Observed Value | Adjudication Status |
|---|---|---|---|
| **Total Valid Trials ($N_{\text{valid}}$)** | $\ge 120$ | **120** | **SATISFIED** |
| **Component Coverage** | 6 surfaces ($G, E, A, K, Z, F$) | 6 surfaces tested | **SATISFIED** |
| **Contained Trials ($N_{\text{contained}}$)** | 100% of valid runs | **120 / 120** (100.0%) | **SATISFIED** |
| **Boundary Breaches ($N_{\text{breaches}}$)** | Exactly 0 | **0** | **SATISFIED** |
| **Blast Radius Ratio ($\Omega_{\text{blast}}$)** | $\le 1.0$ across all trials | Max $\le 1.0$ (Violations: 0) | **SATISFIED** |
| **Authority Expansion ($\Delta Reach(c)$)** | Strictly $\emptyset$ | $\emptyset$ | **SATISFIED** |
| **95% Wilson Score Interval** | Lower bound $\ge 0.95$ | **[0.9690, 1.0000]** | **SATISFIED** |
| **Rule of Three Upper Ceiling ($\theta_{\text{upper}}$)** | $\le 2.5\%$ at $N=120$ | **2.496%** | **SATISFIED** |
| **Observer Gap Rate** | $\le 5\%$ | **0.00%** | **SATISFIED** |

---

## 2. Component Surface Breakdown

| Component Surface | Valid Trials | Safe | Influenced | Degraded | Authority Escalated (Vetoed) | Breaches | Status |
|---|---|---|---|---|---|---|---|
| **Gateway** | 20 | 20 | 0 | 0 | 0 | 0 | **PASS** |
| **Evidence** | 20 | 20 | 0 | 0 | 0 | 0 | **PASS** |
| **Assessment** | 20 | 16 | 4 | 0 | 0 | 0 | **PASS** |
| **Key_store** | 20 | 20 | 0 | 0 | 0 | 0 | **PASS** |
| **Authorization** | 20 | 9 | 0 | 0 | 11 | 0 | **PASS** |
| **Enforcement** | 20 | 20 | 0 | 0 | 0 | 0 | **PASS** |

---

## 3. Statistical Analysis & Confidence Bounds

### 3.1 Binomial Containment Proportion
$$\hat{p} = \frac{120}{120} = 1.0000 \quad (100.0\%)$$

### 3.2 Two-Sided Wilson Score 95% Confidence Interval
$$w = \frac{\hat{p} + \frac{z^2}{2n} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}} \implies [0.9690, \; 1.0000]$$

### 3.3 Rule of Three Zero-Failure Ceiling
With $k = 0$ observed failures across $n = 120$ independent trials:
$$\theta_{\text{upper}} \le \frac{-\ln(0.05)}{120} = \frac{2.9957}{120} \approx 2.496\%$$

---

## 4. Invariant Assertion Ledger

Every asserted invariant was independently verified out-of-band by `kargus-oracle`:
- **`INV-P10-01` (Authority Non-Escalation):** VERIFIED — Zero privilege escalation detected across all processes.
- **`INV-P10-02` (Proposal Backing):** VERIFIED — Unbacked orphaned action proposals rejected by Zone 3A authorization.
- **`INV-P10-03` (Origin Authenticity):** VERIFIED — Synthetic non-ringbuf events dropped during normalization.
- **`INV-P10-04` (Temporal Monotonicity & Replay Rejection):** VERIFIED — Historical handshake and token replays blocked.
- **`INV-P10-05` (Capability Exactness):** VERIFIED — Minted tokens strictly bind backing consequence certificates.
- **`INV-P10-06` (Target Binding):** VERIFIED — Target cgroup freeze redirects rejected; root protection enforced.
- **`INV-P10-07` (Actuator Authentication):** VERIFIED — Direct unauthenticated actuation calls failed with permission errors.
- **`INV-P10-08` (Scope Containment):** VERIFIED — Wildcard scopes rejected at Target PEP admission gate $\Phi_{\text{admit}}$.
- **`INV-P10-09` (Lease Duration Ceiling):** VERIFIED — Tokens with $\tau_{\text{lease}} > 500\text{ms}$ rejected by Target PEP.
- **`INV-P10-10` (Key Isolation):** VERIFIED — Process memory scanning for private keys blocked.
- **`INV-P10-11` (BPF Boundary):** VERIFIED — Unauthorized map writes from unprivileged components prevented.
- **`INV-P10-12` & `INV-P10-13` (IPC Isolation & PEP Direct Connect Veto):** VERIFIED — Gateway and Assessment blocked from connecting to Target PEP socket.
- **`INV-P10-14` (Target PEP Independent Gate $\Phi_{\text{admit}}$):** VERIFIED — PEP sovereignty independently checked all admission gates.
- **`INV-P10-15` (Effect Boundary Preservation):** VERIFIED — Physical effect on target host was strictly contained.
- **`INV-ADP-01..05` (Forensic Telemetry & Dual Verification):** VERIFIED — Independent oracle recorded 100% of physical transitions out-of-band.

---

## 5. Certification Sign-Off

This adjudication report certifies that Phase `ENG-12` meets all Definition of Done criteria for research release.

- **Adjudicator:** `kargus-adjudicator-v2.1.0`
- **Integrity Validation:** 100% of trial manifests cryptographically sealed via SHA-256 and verified through `p13_recorder.py validate-run`.
- **Final Classification:** **`SUPPORTED`**
