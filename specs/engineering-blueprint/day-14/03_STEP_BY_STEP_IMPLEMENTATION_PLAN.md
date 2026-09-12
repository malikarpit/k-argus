# Day 14: Step-by-Step Implementation Plan — Phase ENG-14 Execution Plan, Batch Tasks (B01–B06), Negative Test Matrix, Week 2 Milestone Sign-Off, and Executable Benchmark Runbooks

**Document Version:** `2.0.0-CANONICAL-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Implementation Plan for Phase `ENG-14` (Maturity Increment `Post-MVP: Research & Release`) & Week 2 Final Milestone Gate  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0003) — Linux Target & BPF Toolchain (Clang/LLVM CO-RE, Kernel $\ge 5.15$ LTS, Lock-Free Ringbuf)  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing & Schema Immutability)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 DSSE Signing, BLAKE3 Digests; Primitive Re-implementation Strictly Banned)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local UDS Stream / Ring Buffer; Peer WireGuard/mTLS)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Real OS Processes, Dropped Capabilities, UID Sandboxing)  
- [ADR-0008](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0008) — Persistence Model (Bounded Local Append-Only Log, Zero Untrusted Storage Engines)  
- [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0010) — Minimum Kernel Support (Linux x86_64 $\ge 5.15$ LTS, Resident Memory $\le 32\text{ MB}$, CPU $\le 0.5\%$)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Fast Unprivileged L0–L2 CI; Isolated Linux VM for L3–L8)  
- [ADR-0012](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0012) — Raw Research Data Storage & Cryptographic Manifests (`tools/p13_recorder/` Immutability)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Strict Decoupling of "Plan" vs "Apply", Causal Graph Execution)  
- [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0015) — In-Kernel eBPF LSM Interception (Cilium/Tetragon-Grade Inline Interception, Sidecar-Free Node Daemon)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Local Reproducibility)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Anti-Collusion Bounds ($N_{\text{eff}}$ Model T1, Matrix Solvers)  
- [ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019) — Paraconsistent State Unification (4 Planes, Join Operator $\sqcup$, Non-LWW Reconciliation)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0022](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0022) — State-First Dynamic Tri-Graph Model (Continuous System State & Causal Edges)  
- [ADR-0023](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0023) — Counterfactual SCM Graph Surgery ($do(A)$ Consequence Evaluation Before Actuation)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown, $< 2\text{ms}$ Recovery)  
- [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026) — Strategic Adversary Adaptation Hysteresis ($\tau_{\text{dwell}} \ge 5.0\text{s}$ Anti-Flapping Bounds)  

**Parent Specifications & Invariant Alignment:**  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (§6.3, Phase `ENG-14`: Batches B01–B06)  
- [`specs/core-problems/12_Problem_12_Performance_and_Scalability.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability.md) (Complete 32-Module Validation Suite, P12.1–P12.32)  
- [`specs/engineering-blueprint/13_TWO_WEEK_MVP_EXECUTION_AND_CPP_MASTERY_PLAN.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/13_TWO_WEEK_MVP_EXECUTION_AND_CPP_MASTERY_PLAN.md) (Week 2 Final Milestone Gate: Sanitizers, Benchmarks & Monorepo Hardening)  
- [`tools/p13_recorder/`](file:///Users/arpit/projects/k-mesh/tools/p13_recorder/) (Canonical Research Run Recorder)  

---

## 0. Phase ENG-14 Overview & Ownership Boundaries

Phase `ENG-14` represents the **final execution milestone of Week 2**. It validates all performance hypotheses, microsecond latency budgets, and resource ceilings established in the K-ARGUS architectural contract.

### 0.1 Engineering Pod Allocations & Responsibility Matrix

| Engineering Pod | Pod Lead | Phase ENG-14 Scope of Responsibility |
|---|---|---|
| **Analytical Core (Pod 2)** | **Arpit (Lead Architect)** | C++20 DAG benchmark runner, $N_{\text{eff}}$ matrix performance, ASan/LSan zero-leak proof, Coordinated Omission correction. |
| **Observation & Kernel (Pod 1)** | Kernel Engineer | In-kernel BPF LSM probe timing ($L_{\text{obs}} \le 5\ \mu\text{s}$), lock-free ringbuf busy drain, process anchor extraction. |
| **PEP & Infrastructure (Pod 3)** | Platform Engineer | Hardware PMU collector (`perf_event_open`), cgroup v2 accounting, reversible freeze timing ($L_{\text{act}} \le 2\text{ ms}$), Lima VM testbed lock. |

---

## 1. Granular Batch Breakdown (ENG-14-B01 through ENG-14-B06)

### 1.1 ENG-14-B01 — Define Workload and Baselines

**Goal:** Freeze all benchmarking workloads, synthetic event distributions, baseline configurations ($B_0 \to B_4$), and hardware testbed locks.

- **Target Files:**
  - `contracts/protobuf/kargus/v1/benchmark.proto`
  - `testbed/benchmarks/workload_manifest.json`
  - `testbed/lima/kargus-vm.yaml`
- **Implementation Steps:**
  1. Freeze reference hardware profile: 4 dedicated vCPUs, 8 GB RAM, Ubuntu 24.04 LTS, Linux 6.8 kernel.
  2. Implement baseline configuration selector supporting tiers $B_0, B_1, B_2, B_3, B_4$.
  3. Lock synthetic workload parameter sets: event arrival rates $\lambda \in \{1k, 5k, 10k, 50k, 100k\}\text{ events/sec}$, payload sizes, DAG tree depths.
- **Acceptance Criteria:**
  - [ ] Workload manifest is cryptographically hashed with BLAKE3 and immutable.
  - [ ] Baseline ladder selector boots cleanly in any tier without requiring code recompilation.
  - [ ] Warm-up duration fixed to 10 seconds; repetition count fixed to $N \ge 10$ runs per configuration.
- **Test Layer:** L8 (benchmarking)  
- **Invariants:** P12.3 (Baseline Ladder), P12.10 (Testbed Lock)

---

### 1.2 ENG-14-B02 — Instrument Each Stage

**Goal:** Integrate nanosecond-precision Stage Timing Adapters across every pipeline boundary to attribute latency to individual stages ($L_{\text{obs}}, L_{\text{norm}}, L_{\text{evid}}, L_{\text{dist}}, L_{\text{assess}}, L_{\text{auth}}, L_{\text{act}}$).

- **Target Files:**
  - `kernel/bpf/src/kargus_lsm_exec.bpf.c`
  - `crates/kargus-obs/src/timing.rs`
  - `services/kargus-assess/include/kargus/assess/timing_adapter.hpp`
  - `crates/kargus-pep/src/timing.rs`
- **Implementation Steps:**
  1. Zone 0: Bind `bpf_ktime_get_ns()` at syscall entry ($t_e$) and ring buffer submit ($t_o$).
  2. Zone 1: Capture `clock_gettime(CLOCK_MONOTONIC_RAW)` on broker consume ($t_r$) and DSSE completion ($t_p$).
  3. Zone 2: Instrument C++ DAG ingestion ($t_{\text{dag\_enter}}$) and Kahn sort / $do(A)$ exit ($t_{\text{dag\_exit}}$) using `std::chrono::steady_clock` and inline RDTSC.
  4. Zone 3: Capture PEP admission check entry and `cgroup.freeze` filesystem write completion.
  5. Assemble complete `StageTimingTrace` Protobuf record for each traced event.
- **Acceptance Criteria:**
  - [ ] Every traced event exports an immutable 5-point temporal coordinate $\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$.
  - [ ] End-to-end latency budget satisfies $L_{E2E} \le 10\text{ ms}$ at $P99$ under nominal load.
  - [ ] In-kernel fast-path veto satisfies $L_{\text{fast}} \le 5\ \mu\text{s}$.
- **Test Layer:** L4, L8  
- **Invariants:** P12.5 (Stagewise Attribution), P12.19 (Timing Adapter), P12.25 (Stage Contracts)

---

### 1.3 ENG-14-B03 — System Metrics & Hardware PMU Collector

**Goal:** Capture high-resolution system telemetry including CPU utilization, resident set size (RSS), hardware PMU cycle deltas, and ring buffer drop counters.

- **Target Files:**
  - `crates/kargus-benchmark/src/pmu_collector.rs`
  - `crates/kargus-benchmark/src/cgroup_collector.rs`
  - `crates/kargus-benchmark/src/hdr_histogram_runner.rs`
- **Implementation Steps:**
  1. Implement Linux `perf_event_open` wrapper collecting CPU cycles, instructions retired, cache misses, and branch mispredictions.
  2. Implement cgroup v2 resource polling reading `/sys/fs/cgroup/kargus.slice/memory.current` and `cpu.stat`.
  3. Integrate Gil Tene's HdrHistogram with open-loop scheduling, recording Coordinated Omission penalties.
- **Acceptance Criteria:**
  - [ ] Resident memory footprint remains $\le 32\text{ MB}$ RSS across all daemons under sustained burst loads.
  - [ ] Host CPU overhead remains $\le 0.5\%$ at nominal throughput ($1,000\text{ events/sec}$).
  - [ ] Hardware PMU collector introduces $< 0.05\%$ observer perturbation.
- **Test Layer:** L8  
- **Invariants:** ADR-0010 (Resource Ceilings), P12.7 (Profiling Plan), P12.18 (Resource Collectors)

---

### 1.4 ENG-14-B04 — Reproducible Analysis & Cryptographic Manifests

**Goal:** Ensure every performance benchmark trial produces an immutable raw dataset cryptographically bound to the repository commit SHA via `tools/p13_recorder/`.

- **Target Files:**
  - `tools/p13_recorder/recorder.py`
  - `testbed/benchmarks/analyze_results.py`
  - `testbed/benchmarks/plot_percentiles.py`
- **Implementation Steps:**
  1. Record raw benchmark timeseries and HdrHistogram logs into `artifacts/benchmarks/<campaign_id>/`.
  2. Compute SHA-256 manifests across all raw telemetry files using `p13_recorder`.
  3. Implement automated analysis scripts generating latency percentile curves ($P50$ to $P99.99$) and stagewise stacked bar charts.
- **Acceptance Criteria:**
  - [ ] Every performance claim is programmatically traced to an immutable raw run manifest.
  - [ ] Analysis scripts execute deterministically without external internet dependencies.
  - [ ] Zero unmeasured or unverified performance claims.
- **Test Layer:** L8  
- **Invariants:** ADR-0012 (Research Storage), ADR-0016 (Air-Gapped Policy), P12.13 (Artifact Lineage)

---

### 1.5 ENG-14-B05 — Security/Performance Joint Check & Pareto Verifier

**Goal:** Formally assert that every performance optimization strictly preserves all canonical security invariants ($\Phi_{\text{admit}}$, `INV-AUTH-*`, `INV-P11-*`).

- **Target Files:**
  - `testbed/benchmarks/verify_joint_security.py`
- **Implementation Steps:**
  1. Execute security invariant verification test suite concurrently with peak performance saturation sweeps.
  2. Assert target admission gate ($\Phi_{\text{admit}}$) is never bypassed under load.
  3. Enforce the non-compensatory rule: if an optimization improves latency but relaxes an invariant, immediately reject the build as a critical regression.
- **Acceptance Criteria:**
  - [ ] 100% of canonical security invariants remain satisfied under 100,000 events/sec burst load.
  - [ ] Target admission check $\Phi_{\text{admit}}$ rejects forged capabilities even under queue saturation.
  - [ ] Non-compensatory safety principle verified via Theorem 14.3.
- **Test Layer:** L6, L8  
- **Invariants:** Theorem 14.3, ADR-0020 ($\Phi_{\text{admit}}$ Sovereignty), P12.27 (Optimization Control)

---

### 1.6 ENG-14-B06 — Continuous Drift Detection Baseline Measurement

**Goal:** Benchmark the operational overhead of the declarative state reconciliation loop comparing active kernel reality against the desired specification $\mathcal{T}_{\text{safe}}$.

- **Target Files:**
  - `services/kargus-assess/src/reconciler.cpp`
  - `testbed/benchmarks/measure_drift_overhead.py`
- **Implementation Steps:**
  1. Implement background reconciliation loop executing periodic state sweeps ($\tau_{\text{drift}} = 5.0\text{s}$).
  2. Scan active BPF hash maps and cgroup directories, computing symmetric difference $\Delta_{\text{drift}}$.
  3. Measure CPU utilization and execution duration across 100 reconciliation cycles.
- **Acceptance Criteria:**
  - [ ] Reconciler CPU overhead $\le 0.1\%$ average host CPU.
  - [ ] Single reconciliation scan completed in $\le 5.0\text{ ms}$ for 1,000 active rules.
  - [ ] Synthetic state drift correctly detected and logged within $\le 5.0\text{s}$.
- **Test Layer:** L4, L8  
- **Invariants:** ADR-0014 (Declarative State Engine), ENG-14-B06

---

## 2. Exhaustive 16-Scenario Negative Performance & Bottleneck Test Matrix

| Test ID | Test Name / Focus | Injected Stress / Edge Condition | Expected System Behavior | Hard Assertions & Invariant Verification |
|---|---|---|---|---|
| **`TEST-P12-01`** | Ringbuf Saturation | Sustained burst of 150k events/sec exceeding consumer capacity | Kernel ring buffer returns `NULL`; drops recorded in hardware counter | Zero kernel panic; zero memory growth; dropped event telemetry reported |
| **`TEST-P12-02`** | Coordinated Omission | Inject 100ms artificial sleep into Zone 1 broker thread | Workload generator penalizes queued events via $R_{\text{corrected}}$ | HdrHistogram records $P99 > 100\text{ ms}$; no data point dropped from metrics |
| **`TEST-P12-03`** | ASan Memory Leak Soak | 10,000 consecutive event ingestion and DAG evaluation cycles | All memory arenas pre-allocated; zero dynamic allocations in loop | **0 bytes leaked** reported by LeakSanitizer (LSan) |
| **`TEST-P12-04`** | Anchor Cache Collision | Rapid spawning of 100k short-lived processes recycling PIDs | 5-tuple process anchor distinguishes recycled PIDs via `birth_nsec` | Zero collision in anchor cache; ADR-0017 verified |
| **`TEST-P12-05`** | DSSE Crypto Saturation | Burst of 20,000 evidence items per second on a single thread | Worker pool backpressures ingest queue; rejects excess with typed error | Memory stays $\le 32\text{ MB}$; zero unauthenticated items admitted |
| **`TEST-P12-06`** | DAG Cycle Under Load | Adversarial circular lineage injected into causal graph | Kahn's algorithm detects cycle in $< 50\ \mu\text{s}$; rejects malformed branch | C++ DAG engine aborts cycle cleanly; invariant $G_\pi$ is a DAG preserved |
| **`TEST-P12-07`** | $N_{\text{eff}}$ Non-PSD Fallback | Correlation matrix with negative eigenvalues injected | Solver falls back to diagonal bound in $\le 200\ \mu\text{s}$ | Zero floating-point exception; conservative $N_{\text{eff}}$ computed |
| **`TEST-P12-08`** | Freeze Timeout Guard | `/sys/fs/cgroup/` write blocks due to kernel lock contention | PEP enforces 2.0ms deadline; logs timeout failure | `L_act > 2ms` triggers alert; fail-closed hold invoked |
| **`TEST-P12-09`** | BPF Stack Depth Limit | Deeply nested struct passed into BPF LSM probe | Probe compiles with stack depth $\le 512\text{ bytes}$ via BPF verifier | BPF verifier passes 100%; zero stack overflow risk |
| **`TEST-P12-10`** | Peer Queue Saturation | WireGuard receive queue filled to capacity ($> 10,000$ messages) | Bounded queue rejects overflow with backpressure signal | Zero process crash; zero OOM; existing in-flight messages preserved |
| **`TEST-P12-11`** | 64-CPU BPF Contention | 64 cores simultaneously executing `execve` system calls | Multi-producer ring buffer allocates lock-free pages; no `.bss` lock | Linear scaling up to memory bandwidth; zero lock contention |
| **`TEST-P12-12`** | Drift Reconciler Spike | Rapid injection of 500 conflicting declarative rules | Reconciler batches diff computation; throttles scan frequency | Reconciler CPU strictly $\le 0.1\%$; no spike to datapath |
| **`TEST-P12-13`** | 24-Hour Memory Soak | 24 hours of sustained 10,000 events/sec Poisson traffic | Memory footprint monitored continuously via cgroup v2 | $\Delta RSS \le 500\text{ KB}$ across 24 hours; zero fragmentation |
| **`TEST-P12-14`** | Temporal Clock Skew | System clock stepped backward by 5 seconds via `settimeofday` | Pipeline uses monotonic raw clocks; rejects backward steps | Temporal coordinate $\mathcal{T}$ ordering invariant strictly preserved |
| **`TEST-P12-15`** | Adversarial Alert Storm | Compromised node floods peer mesh with 50,000 alerts/sec | Peer discount factor drops compromised peer weight to 0 | $N_{\text{eff}}$ anti-collusion suppresses rogue peer; zero DoS to cluster |
| **`TEST-P12-16`** | Optimizer Regression | GCC/Clang `-O3` compiler optimization applied to C++ code | Binary undergoes full invariant test suite comparison | Invariant check passes 100%; verified Theorem 14.3 Pareto dominance |

---

## 3. Week 2 Closing Milestone Verification & Monorepo Hardening Checklist

### 3.1 Phase ENG-14 Exit Gate Criteria

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    PHASE ENG-14 & WEEK 2 EXIT GATE VERIFICATION                        │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │  [ ] 1. End-to-end containment latency verified: L_E2E ≤ 10.0 ms (P99 nominal).        │
 │  [ ] 2. In-kernel LSM fast-path veto verified: L_fast ≤ 5.0 µs.                        │
 │  [ ] 3. Reversible cgroup.freeze actuation verified: L_act ≤ 2.0 ms.                  │
 │  [ ] 4. Host resident memory capped: RSS ≤ 32.0 MB across all daemons.                 │
 │  [ ] 5. Host CPU overhead capped: CPU ≤ 0.5% at nominal throughput.                   │
 │  [ ] 6. Zero memory leaks across 10,000 cycles under AddressSanitizer/LSan.            │
 │  [ ] 7. Continuous drift detection reconciler overhead ≤ 0.1% CPU.                    │
 │  [ ] 8. Coordinated Omission corrected via HdrHistogram on all benchmark runs.        │
 │  [ ] 9. Raw benchmark data cryptographically hashed into tools/p13_recorder/.          │
 │  [ ] 10. All 987 mathematical invariants and 26 ADRs passing 100% in verify_project.py.│
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 4. Executable CLI Benchmark Runbook

All commands are executed from the repository root within the isolated Lima Linux VM.

### 4.1 System Environment Initialization & CPU Pinning
```bash
# 1. Configure CPU performance governor and disable frequency scaling
sudo cpupower frequency-set -g performance

# 2. Verify CPU core isolation
cat /sys/devices/system/cpu/isolated
# Expected output: 2,3

# 3. Create dedicated cgroup slice for K-ARGUS daemons
sudo mkdir -p /sys/fs/cgroup/kargus.slice
echo "+cpu +memory" | sudo tee /sys/fs/cgroup/cgroup.subtree_control
```

### 4.2 Building with Sanitizers and Optimization
```bash
# 1. Build C++20 Analytical Engine with AddressSanitizer & LeakSanitizer
cmake -B build-asan -DCMAKE_BUILD_TYPE=Debug -DENABLE_ASAN=ON
cmake --build build-asan -j$(nproc)

# 2. Run C++ Unit Tests with LeakSanitizer
./build-asan/kargus_assess_tests

# 3. Build Production Optimized Release Binaries
cmake -B build-release -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS="-O3 -march=native"
cmake --build build-release -j$(nproc)

cargo build --release --workspace
```

### 4.3 Running the 20-Scenario Performance Benchmark Campaign
```bash
# 1. Run Baseline Ladder B0 through B4 Sweeps
python3 testbed/benchmarks/run_campaign.py --suite baseline-ladder --output artifacts/benchmarks/run_ladder/

# 2. Run Rate Saturation Sweep (1k to 100k events/sec) with Open-Loop Generator
python3 testbed/benchmarks/run_campaign.py --suite rate-sweep --rates 1000,5000,10000,50000,100000 --output artifacts/benchmarks/run_rates/

# 3. Run Reversible Freeze Containment Benchmark (L_act <= 2ms)
python3 testbed/benchmarks/run_campaign.py --scenario P12-C18 --output artifacts/benchmarks/run_freeze/

# 4. Measure Continuous Drift Detection Overhead (ENG-14-B06)
python3 testbed/benchmarks/measure_drift_overhead.py --duration 300 --interval 5.0
```

### 4.4 Data Lineage, Manifest Verification & Final Monorepo Sign-Off
```bash
# 1. Generate Cryptographic Manifest using p13_recorder
python3 tools/p13_recorder/recorder.py --action seal --directory artifacts/benchmarks/

# 2. Execute Full Repository Verification Suite
python3 tools/verify_project.py

# 3. Run Standard Monorepo Test Suites
make test
make test-cpp
```

---

## 5. Document Provenance & Verification Sign-Off

This step-by-step implementation plan establishes the definitive roadmap for Phase `ENG-14` execution and Week 2 closing milestone sign-off.

- **Author:** Arpit (Principal Architect & Engineering Lead)
- **Document Hash:** BLAKE3 verified across monorepo specifications
- **Target Implementation Crate Mapping:**
  - `contracts/protobuf/kargus/v1/benchmark.proto`
  - `crates/kargus-benchmark/`
  - `testbed/benchmarks/`
  - `tools/p13_recorder/`
