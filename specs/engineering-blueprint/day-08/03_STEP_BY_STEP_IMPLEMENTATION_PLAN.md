# Day 08: Step-by-Step Implementation Plan — Candidate Independence Model T1 & Two-Level Fusion Engine (ABF/CBF)

**Document Version:** `2.0.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-08` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Execution Environment:** macOS Developer Host + Isolated Linux VM (`kargus-vm` via Lima)  

---

## 1. Executive Implementation Roadmap

This plan establishes the step-by-step engineering execution of Phase `ENG-08`, organized into 5 sequential, test-driven batches:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-08 EXECUTION PIPELINE                                 │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 1: Pure Reference Implementation of Independence Model T1 (`ENG-08-B01`)                  │
│          • Implement `independence.hpp` and `independence.cpp` in `services/kargus-assess`       │
│          • 6-dim vector I_ij, Noisy-OR redundancy R_ij, continuous N_eff, ABF/CBF fusion        │
│          • Pure mathematical module with zero network, disk, or OS side-effects                 │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 2: Golden Reference Examples & Named Edge Cases (`ENG-08-B02`)                            │
│          • Implement unit test suite `test_independence_t1.cpp`                                 │
│          • Verify canonical DOC-01 §27 A/B/C/D running example (N_eff ≈ 1.70, clusters = 2)     │
│          • Test all 8 mandatory boundary edge cases (E1 through E8)                             │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 3: Numerical Properties, Non-PSD Safety & Quadratic Proof (`ENG-08-B03`)                  │
│          • Implement property-based test harness (100K randomized fuzz trials)                  │
│          • Verify Theorem 1 non-negative quadratic form: a^T R a >= ∑ a_i^2 > 0                 │
│          • Demonstrate Higham nearest-PSD spectral distortion defect (ADR-0018)                 │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 4: Adversarial Limitations & Sybil Collapse Dynamics (`ENG-08-B04`)                       │
│          • Implement adversarial test harness in `test_independence_t1.cpp`                     │
│          • Simulate coordinated Sybil flood (k = 2..100): prove N_eff collapses to 1/ρ          │
│          • Simulate bridge alert chaining (R_AB=0.9, R_BC=0.9, R_AC=0.1): verify N_eff ≈ 1.32   │
├─────────────────────────────────────────────────────────────────────────────────────────────────┤
│ BATCH 5: Sensitivity Analysis & Declarative Parameter Ledger (`ENG-08-B05`)                     │
│          • Implement parametric sweep runner across τ ∈ [0.1, 0.9] and factor weights           │
│          • Generate sensitivity report and register `is_calibrated = false` in audit ledger     │
│          • Integrate target into `CMakeLists.txt` and execute full Linux VM verification        │
└─────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Batch 1: Pure Reference Implementation (`ENG-08-B01`)

### 2.1 Target Files
- `services/kargus-assess/include/kargus/assess/independence.hpp`
- `services/kargus-assess/src/independence.cpp`

### 2.2 Concrete Implementation Steps
1. Create header `services/kargus-assess/include/kargus/assess/independence.hpp`:
   - Declare `EpistemicState`, `IndependenceVector`, `CouplingWeights`, `SubjectiveOpinion`, `EvidenceItemView`, `IndependenceEvaluationResult`, and class `CandidateIndependenceModel`.
   - Ensure all methods are `[[nodiscard]]` and `noexcept` where applicable.
2. Create source `services/kargus-assess/src/independence.cpp`:
   - Implement `compute_independence_vector`:
     - Lineage check: $I_L = 0.0$ if parent/causal root IDs match.
     - Measurement check: $I_M = 0.0$ if sensor IDs match; $0.5$ if same modality; $1.0$ if heterogeneous.
     - Failure domain check: $I_F = 0.0$ if host UUIDs match; $0.5$ if same domain; $1.0$ if isolated hosts.
     - Temporal check: $I_{\text{temporal}} = 0.0$ if $|t_a - t_b| \le \Delta t$.
   - Implement `compute_pairwise_redundancy`:
     - Noisy-OR product: $R_{ij} = 1 - \prod_{f \in F} (1 - w_f (1 - I_f))$.
     - Diagonal enforcement: $R_{ii} = 1.0$.
     - Clamping: $R_{ij} = \max(0.0, \min(1.0, R_{ij}))$.
   - Implement `compute_continuous_n_eff`:
     - Sum quadratic denominator: $D = \sum a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}$.
     - Return $(\sum a_i)^2 / D$. Guard against $D = 0$ by returning $0.0$ if $N = 0$.
   - Implement `fuse_abf`:
     - Averaging belief fusion for opinions within cluster $C$.
   - Implement `fuse_cbf`:
     - Cumulative belief fusion for independent cluster opinions.
   - Implement `evaluate`:
     - Construct $R$ matrix $\to$ compute $N_{\text{eff}} \to$ cluster $\to$ fuse ABF per cluster $\to$ fuse CBF across clusters $\to$ project $P(H) \to$ evaluate verdict.

---

## 3. Batch 2: Golden Examples & Named Edge Cases (`ENG-08-B02`)

### 3.1 Target Files
- `services/kargus-assess/tests/test_independence_t1.cpp`

### 3.2 Concrete Implementation Steps
1. Implement test function `test_canonical_running_example`:
   - Create Node A, B, C sharing causal root `R1` on host `H1`.
   - Create Node D with independent root `R2` on host `H2`.
   - Assert $R_{AB} = R_{BC} = R_{AC} = 0.90$.
   - Assert $R_{xD} = 0.00$.
   - Assert continuous $N_{\text{eff}} \approx 1.702$ within $\epsilon = 10^{-3}$.
   - Assert discrete cluster count $k = 2$ with $\tau = 0.50$.
   - Assert that naive quorum counts 3 vs 1, while T1 reports `CONTESTED`.
2. Implement test function `test_named_boundary_edge_cases`:
   - Case E1: 4 completely unlinked items $\implies N_{\text{eff}} = 4.0$.
   - Case E2: 2 items sharing single factor $w_f = 0.50 \implies N_{\text{eff}} = \frac{4}{2 + 2(0.5)} = \frac{4}{3} \approx 1.333$.
   - Case E3: 3 identical duplicated items ($R_{ij} = 1.0$) $\implies N_{\text{eff}} = 1.0$.
   - Case E4: Threshold boundary $\tau = 0.50$ (items with $R=0.499$ stay separate; $R=0.501$ merge).
   - Case E5: Equal timestamps with no causal connection ($R_{ij} = 0.15$).
   - Case E6: Missing provenance metadata tagged as `UNKNOWN` ($I_0$).
   - Case E7: Empty evidence set ($N = 0$) returns $N_{\text{eff}} = 0.0$ without division-by-zero crash.
   - Case E8: Single evidence item ($N = 1$) returns $N_{\text{eff}} = 1.0$.

---

## 4. Batch 3: Numerical Properties & Non-PSD Proof Verification (`ENG-08-B03`)

### 4.1 Target Files
- `services/kargus-assess/tests/test_independence_t1.cpp`

### 4.2 Concrete Implementation Steps
1. Implement test function `test_theorem_1_quadratic_safety_proof`:
   - Run $100{,}000$ iterations with pseudo-random symmetric matrices $R \in [0, 1]^{N \times N}$ ($R_{ii} = 1.0$) and positive weights $\mathbf{a} \in (0, 1]^N$.
   - Check condition: $\mathbf{a}^T R \mathbf{a} \ge \sum a_i^2 > 0$.
   - Assert $1.0 \le N_{\text{eff}} \le N$ in 100% of trials.
   - Assert that no output produces `NaN`, `Inf`, or unnormalized probabilities.
2. Implement test function `test_higham_distortion_rejection`:
   - Construct non-PSD redundancy matrix with $R_{AB} = 0.95$ and $R_{CD} = 0.00$.
   - Verify that K-ARGUS computes valid $N_{\text{eff}}$ directly without modification.
   - Simulate nearest-PSD projection and assert that regularized $R'$ distorts ground-truth relations, validating `ADR-0018`.

---

## 5. Batch 4: Adversarial Limitations & Sybil Collapse (`ENG-08-B04`)

### 5.1 Target Files
- `services/kargus-assess/tests/test_independence_t1.cpp`

### 5.2 Concrete Implementation Steps
1. Implement test function `test_sybil_collapse_dynamics`:
   - Inject 1 honest benign report ($a_1 = 1.0$) against $k \in \{2, 5, 10, 25, 50, 100\}$ colluding malicious alerts ($R_{ij} = 0.90$).
   - Compute $N_{\text{eff}}$ as a function of $k$.
   - Verify that as $k \to 100$, colluder effective support asymptotically plateaus at $\approx 1.11$, preventing automated compromise hold (`INV-IND-09`).
2. Implement test function `test_bridge_chaining_evasion`:
   - Inject $A, B, C$ with $R_{AB} = 0.9, R_{BC} = 0.9, R_{AC} = 0.1$.
   - Verify that continuous $N_{\text{eff}} \approx 1.32$, proving that non-transitive partial overlap is preserved without artificial cluster collapse.
3. Implement test function `test_sybil_dilution_defense`:
   - Inject $1{,}000$ out-of-scope benign alerts with different process PIDs or past timestamps.
   - Assert that hypothesis scoping $\mathcal{E}(H, T, P, \Delta t)$ drops all out-of-scope alerts before computing $N_{\text{eff}}$ (`INV-IND-11`).

---

## 6. Batch 5: Sensitivity Analysis & CMake Integration (`ENG-08-B05`)

### 6.1 Target Files
- `services/kargus-assess/CMakeLists.txt`
- `services/kargus-assess/tests/test_independence_t1.cpp`

### 6.2 Concrete Implementation Steps
1. Update `services/kargus-assess/CMakeLists.txt`:
   - Add `src/independence.cpp` to library `kargus_assess_core`.
   - Add executable `kargus_independence_tests` pointing to `tests/test_independence_t1.cpp`.
   - Register test with CTest.
2. Implement parametric sweep runner in `test_independence_t1.cpp`:
   - Sweep $\tau \in [0.10, 0.90]$ and factor weights $w_f \in [0.1, 1.0]$.
   - Print formatted Markdown sensitivity summary table.
   - Verify that `weights.is_calibrated == false` is preserved in all emitted audit structures.
3. Build and test locally on macOS host.
4. Execute full test suite inside isolated Linux VM (`kargus-vm`):
   ```bash
   source testbed/lima/vm-env.sh
   limactl shell kargus-vm bash -c "cd /workspace/k-mesh/services/kargus-assess && cmake -B build-linux -S . && cmake --build build-linux && ctest --test-dir build-linux --output-on-failure"
   ```
5. Run repository invariant verifier:
   ```bash
   python3 tools/verify_project.py
   ```

---

## 7. Exit Gate Checklist for Phase ENG-08

- [ ] **Gate 1 (Math Safety):** Theorem 1 verified across $100{,}000$ fuzz trials with zero non-positive denominators.
- [ ] **Gate 2 (Reference Match):** Canonical DOC-01 A/B/C/D example produces exact documented output within $\epsilon = 10^{-3}$.
- [ ] **Gate 3 (Edge Cases):** All 8 named boundary edge cases pass deterministically.
- [ ] **Gate 4 (Sybil Defense):** $100$-node colluding flood collapses to $N_{\text{eff}} \le 1.8$.
- [ ] **Gate 5 (Performance):** Complete independence assessment over $N = 100$ nodes executes in $L_{\text{assess}} \le 200\ \mu\text{s}$.
- [ ] **Gate 6 (Air-Gapped & Confidential):** Zero external telemetry beacons; passes `python3 tools/verify_project.py`.
