# Day 14: Technical Work Report — Performance Campaign Testbed Architecture, Hardware PMU Instrumentation, Stage Timing Adapters, Synthetic Workload Generators, and 20-Scenario Benchmark Catalog (ENG-14-B01 to B06)

**Document Version:** `2.0.0-CANONICAL-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Core Architecture Specification  
**Status:** Canonical Technical Architecture for Phase `ENG-14` (Maturity Increment `Post-MVP: Research & Release`) & Week 2 Final Milestone Gate  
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
- [`specs/core-problems/12_Problem_12_Performance_and_Scalability.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability.md) (Modules P12.9 Harness, P12.10 Testbed, P12.11 Oracle, P12.18 Collectors, P12.19 Timing Adapters)  
- [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) (Phase `ENG-14`: Batches B01 through B06)  
- [`specs/engineering-blueprint/13_TWO_WEEK_MVP_EXECUTION_AND_CPP_MASTERY_PLAN.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/13_TWO_WEEK_MVP_EXECUTION_AND_CPP_MASTERY_PLAN.md) (Day 14: Sanitizers, Benchmarks, and Monorepo Hardening)  
- [`tools/p13_recorder/`](file:///Users/arpit/projects/k-mesh/tools/p13_recorder/) (Cryptographic Manifests & Raw Research Storage)  

---

## 0. Technical Executive Summary

Phase `ENG-14` operationalizes the engineering architecture of **Problem 12 (Performance, Overhead, and Scalability)** across six concrete batches:
- **`ENG-14-B01`:** Workload Definition, Freezing & Baseline Ladder ($B_0 \to B_4$).
- **`ENG-14-B02`:** Nanosecond Datapath Instrumentation & Stage Timing Adapters ($L_{\text{obs}}$ to $L_{\text{act}}$).
- **`ENG-14-B03`:** System Resource Collectors & Hardware PMU Measurement ($CPU \le 0.5\%$, $RSS \le 32\text{ MB}$).
- **`ENG-14-B04`:** Reproducible Analysis, Lineage Trees & Cryptographic Manifests (`tools/p13_recorder/`).
- **`ENG-14-B05`:** Security/Performance Joint Check & Pareto Dominance Verifier.
- **`ENG-14-B06`:** Continuous Drift Detection Baseline Measurement Engine ($\le 0.1\%$ CPU).

This report specifies the concrete testbed isolation, hardware PMU counter hooks, Protobuf telemetry contracts, Stage Timing Adapters, synthetic workload generators, and the definitive **20-Scenario Benchmark Campaign Catalog Matrix**.

---

## 1. Performance Testbed Environment & Hardware PMU Isolation

To guarantee scientific reproducibility and prevent CPU frequency throttling, cache line contention, or kernel scheduling jitter from introducing noise into microsecond-level measurements, the benchmarking environment is locked to strict hardware specifications.

### 1.1 Linux Kernel & CPU Isolation Parameters

The benchmarking testbed executes on an isolated Linux x86_64 node running Kernel $\ge 5.15$ LTS (reference: Ubuntu 24.04 LTS / Linux 6.8 inside the Lima VM environment).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      BENCHMARK HARDWARE & CPU CORE ISOLATION TOPOLOGY                  │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │   CPU CORES 0 & 1 (HOUSEKEEPING & BENCHMARK HARNESS)                                   │
 │   • Linux OS kernel tasks, timer interrupts, network IRQs                              │
 │   • Benchmark orchestrator process, workload generator, metrics collectors             │
 │   • Standard CFS scheduler, dynamic frequency scaling permitted                        │
 │                                                                                        │
 │   CPU CORE 2 (ISOLATED ZONE 1: OBSERVATION & PROVENANCE)                               │
 │   • Boot parameter: isolcpus=2 nohz_full=2 rcu_nocbs=2                                 │
 │   • Dedicated to kargus-obs daemon and BPF ring buffer consumption                     │
 │   • CPU Governor: performance (pinned 3.2 GHz, zero C-state transitions)               │
 │   • Zero user processes scheduled; zero OS timer ticks                                 │
 │                                                                                        │
 │   CPU CORE 3 (ISOLATED ZONE 2: C++20 ANALYTICAL DAG ENGINE)                            │
 │   • Boot parameter: isolcpus=3 nohz_full=3 rcu_nocbs=3                                 │
 │   • Dedicated to kargus-assess C++20 daemon                                            │
 │   • CPU Governor: performance (pinned 3.2 GHz, zero C-state transitions)               │
 │   • L1/L2 cache locked; zero context switching overhead                                │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

Kernel bootline parameters in `/etc/default/grub` or Lima VM config:
```text
GRUB_CMDLINE_LINUX="isolcpus=2,3 nohz_full=2,3 rcu_nocbs=2,3 processor.max_cstate=1 intel_idle.max_cstate=0 intel_pstate=disable"
```

### 1.2 Hardware PMU (Performance Monitoring Unit) Collector via `perf_event_open`

Rather than relying on low-resolution userspace polling, Project K-ARGUS directly reads hardware CPU performance counters using the Linux `perf_event_open(2)` system call.

```c
// Standard Linux perf_event_open configuration for K-ARGUS PMU Collector
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <unistd.h>

struct perf_event_attr pe_cycles;
memset(&pe_cycles, 0, sizeof(struct perf_event_attr));
pe_cycles.type = PERF_TYPE_HARDWARE;
pe_cycles.size = sizeof(struct perf_event_attr);
pe_cycles.config = PERF_COUNT_HW_CPU_CYCLES;
pe_cycles.disabled = 1;
pe_cycles.exclude_kernel = 0; // Measure both user and kernel instructions
pe_cycles.exclude_hv = 1;

int fd_cycles = syscall(__NR_perf_event_open, &pe_cycles, 0, -1, -1, 0);
```

#### Monitored Hardware PMU Counters
1. **`PERF_COUNT_HW_CPU_CYCLES`:** Exact CPU clock cycles consumed per event.
2. **`PERF_COUNT_HW_INSTRUCTIONS`:** Instructions retired (enabling IPC = Instructions / Cycles calculation).
3. **`PERF_COUNT_HW_CACHE_REFERENCES`:** L1/L3 cache accesses.
4. **`PERF_COUNT_HW_CACHE_MISSES`:** Cache misses (validating zero-cache-thrashing invariants).
5. **`PERF_COUNT_HW_BRANCH_MISSES`:** Branch mispredictions in the C++ DAG traversal.

### 1.3 Cgroup v2 Resource Accounting

Host daemons operate within a dedicated systemd cgroup slice (`kargus.slice`):
- Memory utilization polled via `/sys/fs/cgroup/kargus.slice/memory.current` (asserted $\le 32\text{ MB}$).
- Minor and major page faults polled via `/sys/fs/cgroup/kargus.slice/memory.stat` (asserted zero major faults during steady-state).
- CPU quota and throttling monitored via `/sys/fs/cgroup/kargus.slice/cpu.stat` (asserted zero throttled periods).

---

## 2. Protobuf Stage Timing & Benchmark Telemetry Schema

All performance metrics and stage timing traces are standardized via versioned Protocol Buffers.

### 2.1 Contract Definition: `contracts/protobuf/kargus/v1/benchmark.proto`

```protobuf
syntax = "proto3";

package kargus.v1;

option go_package = "github.com/kargus/k-mesh/proto/kargus/v1;kargusv1";
option java_package = "io.kargus.proto.v1";

// 5-Point Temporal Coordinate Binding (T)
message TemporalCoordinate {
  uint64 syscall_entry_ns = 1;    // t_e: Syscall interception entry in BPF LSM
  uint64 kernel_obs_ns = 2;       // t_o: Commit to BPF ring buffer
  uint64 broker_receive_ns = 3;   // t_r: Consumed by Zone 1 Rust daemon
  uint64 proc_complete_ns = 4;    // t_p: DSSE signing & normalization complete
  uint64 validity_expire_ns = 5;  // t_v: Cryptographic validity expiration
}

// Hardware Performance Monitoring Unit (PMU) Delta
message PmuCounterDelta {
  uint64 cpu_cycles = 1;
  uint64 instructions_retired = 2;
  uint64 cache_references = 3;
  uint64 cache_misses = 4;
  uint64 branch_misses = 5;
}

// Stage Timing Trace for an End-to-End Pipeline Event
message StageTimingTrace {
  string trace_uuid = 1;
  string correlation_id = 2;
  TemporalCoordinate temporal_coord = 3;
  
  // Stagewise Latencies in Nanoseconds
  uint64 l_obs_ns = 4;      // Kernel probe to ringbuf commit
  uint64 l_norm_ns = 5;     // Deserialization and 5-tuple parsing
  uint64 l_evid_ns = 6;     // BLAKE3 digest and Ed25519 DSSE signing
  uint64 l_dist_ns = 7;     // Wire transmission over mTLS / WireGuard
  uint64 l_assess_ns = 8;   // Causal DAG Kahn sort and N_eff solver
  uint64 l_auth_ns = 9;     // Policy evaluation and capability minting
  uint64 l_act_ns = 10;     // Target admission check and cgroup.freeze
  uint64 l_e2e_total_ns = 11; // Total closed-loop containment latency
  
  // Coordinated Omission Schedule Delta
  uint64 scheduled_emit_ns = 12;
  uint64 actual_emit_ns = 13;
  uint64 coordinated_omission_penalty_ns = 14;
  
  PmuCounterDelta pmu_delta = 15;
  bool is_dropped = 16;
  string drop_reason = 17;
}

// System Resource Telemetry Snapshot
message SystemResourceSnapshot {
  uint64 snapshot_timestamp_ns = 1;
  double cpu_utilization_pct = 2;
  uint64 memory_rss_bytes = 3;
  uint64 minor_page_faults = 4;
  uint64 major_page_faults = 5;
  uint64 ringbuf_dropped_events = 6;
  uint64 network_bytes_transmitted = 7;
  uint64 network_bytes_received = 8;
  uint32 active_dag_nodes = 9;
  uint32 active_dag_edges = 10;
}

// Immutable Benchmark Campaign Manifest
message BenchmarkCampaignManifest {
  string campaign_id = 1;
  string baseline_tier = 2; // B0, B1, B2, B3, B4
  string git_commit_sha = 3;
  string kernel_version = 4;
  string cpu_model = 5;
  uint32 target_rate_events_sec = 6;
  uint32 duration_seconds = 7;
  string workload_profile = 8;
  string raw_data_sha256 = 9;
  repeated SystemResourceSnapshot snapshots = 10;
}
```

---

## 3. Stage Timing Adapter Architecture & Trace Reconstruction

To capture nanosecond-precision deltas across language boundaries (Kernel C $\to$ Rust $\to$ C++20), Project K-ARGUS implements zero-overhead **Stage Timing Adapters**.

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    STAGE TIMING ADAPTER & CORRELATION PROPAGATION                      │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │  [ZONE 0: KERNEL BPF]                                                                  │
 │  bpf_ktime_get_ns() ──► t_e (Syscall entry)                                           │
 │  bpf_ktime_get_ns() ──► t_o (Commit to ringbuf)                                        │
 │  Embedded directly into struct kargus_bpf_event header                                 │
 │                                                                                        │
 │       │ BPF_MAP_TYPE_RINGBUF (Zero Copy)                                               │
 │       ▼                                                                                │
 │  [ZONE 1: RUST TIMING ADAPTER (kargus-obs)]                                            │
 │  clock_gettime(CLOCK_MONOTONIC_RAW) ──► t_r (Broker receive)                           │
 │  clock_gettime(CLOCK_MONOTONIC_RAW) ──► t_p (Processing & DSSE complete)               │
 │  Constructs StageTimingTrace, appends to 4-byte length-delimited UDS stream            │
 │                                                                                        │
 │       │ Unix Domain Socket (SOCK_STREAM)                                               │
 │       ▼                                                                                │
 │  [ZONE 2: C++20 TIMING ADAPTER (kargus-assess)]                                        │
 │  std::chrono::steady_clock / RDTSCP ──► t_dag_enter (DAG ingestion)                    │
 │  std::chrono::steady_clock / RDTSCP ──► t_dag_exit (Consequence certification)         │
 │  Calculates l_assess = t_dag_exit - t_dag_enter                                        │
 │                                                                                        │
 │       │ IPC Proposal Protocol                                                          │
 │       ▼                                                                                │
 │  [ZONE 3: RUST PEP TIMING ADAPTER (kargus-pep)]                                        │
 │  clock_gettime(CLOCK_MONOTONIC_RAW) ──► t_pep_enter (Phi_admit verification)           │
 │  Write "1" to cgroup.freeze                                                            │
 │  clock_gettime(CLOCK_MONOTONIC_RAW) ──► t_act_complete (Filesystem sync)               │
 │  Emits completed StageTimingTrace to local HdrHistogram ledger                         │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Inline Timestamp Capture in C++20 (`kargus-assess`)

```cpp
#include <chrono>
#include <x86intrin.h>

class StageTimingAdapter {
public:
    inline uint64_t get_nanoseconds() const noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()
        ).count();
    }

    inline uint64_t rdtscp(uint32_t& aux) const noexcept {
        return __rdtscp(&aux);
    }
};
```

---

## 4. Synthetic Workload Generator & Microbenchmark Engine

Following modules `P12.6` and `P12.14`, the benchmarking harness incorporates a deterministic, open-loop synthetic workload generator to exercise the security pipeline under controlled operational regimes.

### 4.1 Workload Generator Architectural Design

The generator executes on **CPU Core 1** (isolated from Zone 1 and Zone 2 daemons). It generates events using an **open-loop Poisson process**:
- Inter-arrival times $\Delta t_i$ follow an exponential distribution:
  $$\Delta t_i = -\frac{\ln(U)}{\lambda}, \quad U \sim \text{Uniform}(0, 1)$$
- Every scheduled emission timestamp is pre-computed:
  $$t_{\text{sched}}^{(i)} = t_0 + \sum_{j=1}^i \Delta t_j$$
- If the emission thread wakes up late due to OS scheduling, the delta $(t_{\text{actual}} - t_{\text{sched}})$ is recorded as a Coordinated Omission penalty.

### 4.2 Standardized Workload Profiles

| Workload Profile | Syllable / Subsystem | Interception Hook | Target Rate ($\lambda$) | Primary Stress Dimension |
|---|---|---|---|---|
| **Profile W1 (Process Churn)** | `fork` / `execve` storm | `bpf_lsm_bprm_check_security` | 1,000 to 100,000 events/sec | In-kernel path lookup, BPF ringbuf allocations, process anchor cache |
| **Profile W2 (Network Churn)** | Short-lived TCP connects | `bpf_lsm_socket_connect` | 5,000 to 50,000 events/sec | In-kernel IP extraction, socket filter overhead, connection tracking |
| **Profile W3 (DAG Deep Tree)** | Multi-level fork tree | Process parent-child lineage | 500 trees/sec (Depth 10) | C++ DAG topological sort, BFS $do(A)$ consequence tree traversal |
| **Profile W4 (Sensor Storm)** | Multi-node alert burst | Peer WireGuard interface | 10,000 alerts/sec ($N=100$) | Eigen matrix $N_{\text{eff}}$ anti-collusion solver, WireGuard buffer drain |

---

## 5. Continuous Drift Detection Baseline Measurement Engine (ENG-14-B06)

Phase `ENG-14-B06` mandates measuring the background reconciliation loop overhead of the declarative state engine (ADR-0014).

### 5.1 Reconciler Benchmark Architecture

The reconciler executes in the background, comparing kernel BPF map states against the signed declarative state specification:
1. **Kernel Map Dump:** Iterates over active entries in BPF hash maps (`bpf_map_get_next_key`).
2. **Cgroup Tree Walk:** Inspects `/sys/fs/cgroup/` state for frozen/active scopes.
3. **Symmetric Difference Calculation:** Computes $\Delta_{\text{drift}}$ in user space.
4. **Overhead Verification:**
   - Scan duration asserted $\le 5.0\text{ ms}$ for 1,000 active rules.
   - Aggregate CPU overhead asserted $\le 0.1\%$ at $5.0\text{s}$ reconciliation intervals.
   - Memory overhead asserted $\le 1.0\text{ MB}$ RSS.

---

## 6. The 20-Scenario Benchmark Campaign Catalog Matrix

The campaign exercises all operating states ($\mathcal{S}_{\text{perf}}$), baseline tiers ($B_0 \to B_4$), and workload profiles.

| Scenario ID | Baseline | Workload Profile | Target Rate ($\lambda$) | Duration | Primary Metric & SLA Target | Invariant / Gate |
|---|---|---|---|---|---|---|
| **`P12-C01`** | $B_0$ | W1 (Process Churn) | 1,000 / sec | 60s | Bare metal CPU cycles & IPC baseline | Baseline Ground Truth |
| **`P12-C02`** | $B_1$ | W1 (Process Churn) | 1,000 / sec | 60s | $L_{\text{obs}} \le 5\ \mu\text{s}$, CPU overhead $\le 0.1\%$ | In-Kernel Probe SLA |
| **`P12-C03`** | $B_2$ | W1 (Process Churn) | 1,000 / sec | 60s | $L_{\text{norm}} \le 50\ \mu\text{s}, L_{\text{evid}} \le 200\ \mu\text{s}$ | DSSE Crypto SLA |
| **`P12-C04`** | $B_3$ | W3 (DAG Deep Tree) | 1,000 / sec | 60s | $L_{\text{dist}} \le 2\text{ ms}, L_{\text{assess}} \le 5\text{ ms}$ | DAG Kahn Sort SLA |
| **`P12-C05`** | $B_4$ | W1 (Process Churn) | 1,000 / sec | 60s | $L_{E2E} \le 10\text{ ms}, L_{\text{act}} \le 2\text{ ms}$ | Full Closed-Loop Gate |
| **`P12-C06`** | $B_4$ | W1 (Rate Sweep) | 5,000 / sec | 120s | $L_{E2E}(P99) \le 10\text{ ms}$, CPU $\le 0.5\%$ | Nominal SLA Gate |
| **`P12-C07`** | $B_4$ | W1 (Rate Sweep) | 10,000 / sec | 120s | $L_{E2E}(P99) \le 12\text{ ms}$, Zero ringbuf loss | High Throughput SLA |
| **`P12-C08`** | $B_4$ | W1 (Saturation) | 50,000 / sec | 60s | Deterministic backpressure; no crash | Stability Under Load |
| **`P12-C09`** | $B_4$ | W1 (Adversarial Burst) | 100,000 / sec | 30s | Atomic drop counters; $RSS \le 32\text{ MB}$ | Theorem 14.2 Memory Cap |
| **`P12-C10`** | $B_4$ | W2 (Socket Storm) | 25,000 / sec | 60s | In-kernel connect veto latency $\le 5\ \mu\text{s}$ | Lemma 14.1 Zero-TOCTOU |
| **`P12-C11`** | $B_3$ | W4 (2-Node Mesh) | 2,000 / sec | 60s | WireGuard latency $\le 1.5\text{ ms}$ | 2-Node Mesh Baseline |
| **`P12-C12`** | $B_3$ | W4 (4-Node Mesh) | 4,000 / sec | 60s | Peer propagation latency $\le 2.0\text{ ms}$ | 4-Node Mesh Scaling |
| **`P12-C13`** | $B_3$ | W4 (8-Node Mesh) | 8,000 / sec | 60s | Peer propagation latency $\le 2.5\text{ ms}$ | 8-Node Mesh Scaling |
| **`P12-C14`** | $B_3$ | W4 (16-Node Mesh) | 16,000 / sec | 60s | Gossip CPU overhead $\le 1.0\%$ | Gossip Scalability Limit |
| **`P12-C15`** | $B_4$ | W1 + Net Delay (10ms) | 1,000 / sec | 60s | Local autonomy continues; zero stall | `INV-P11-01` Partition Gate |
| **`P12-C16`** | $B_4$ | W1 + Net Loss (1%) | 1,000 / sec | 60s | DSSE verification retry without crash | `INV-P11-08` Loss Handling |
| **`P12-C17`** | $B_4$ | W1 + Jitter (5ms) | 1,000 / sec | 60s | Temporal coordinate $\mathcal{T}$ ordering preserved | 5-Point Temporal Gate |
| **`P12-C18`** | $B_4$ | W1 (Reversible Freeze) | 500 / sec | 60s | Freeze $\le 2\text{ ms}$, Thaw $\le 2\text{ ms}$ | ADR-0024 Recovery SLA |
| **`P12-C19`** | $B_4$ | Drift Reconciliation | 1 scan / 5s | 300s | Reconciler CPU $\le 0.1\%$, Scan $\le 5\text{ ms}$ | ENG-14-B06 Drift Gate |
| **`P12-C20`** | $B_4$ | W1 (Soak Endurance) | 10,000 / sec | 24 Hours | Zero memory growth ($\Delta RSS \le 500\text{ KB}$) | Soak Stability Gate |

---

## 7. Sanitizers, Memory Profiling & Week 2 Monorepo Hardening

As the capstone milestone of Week 2, Phase `ENG-14` enforces rigorous sanitizers and memory profiling to verify zero memory leaks, zero undefined behavior, and zero thread race conditions.

### 7.1 Sanitizer Configuration for C++20 Zone 2 Engine

The analytical engine (`services/kargus-assess`) is compiled with Clang 18 using AddressSanitizer (ASan), UndefinedBehaviorSanitizer (UBSan), and LeakSanitizer (LSan):

```cmake
# services/kargus-assess/CMakeLists.txt Sanitizer Flags
set(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS_DEBUG} -fsanitize=address,undefined,leak -fno-omit-frame-pointer -g -O1")
set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -fsanitize=address,undefined,leak")
```

#### Sanitizer Execution Invariant:
$$\text{Memory Leaks across 10,000 synthetic event cycles} \equiv \mathbf{0\ bytes}$$

### 7.2 ThreadSanitizer (TSan) Multi-Threading Verification

To verify lock-free concurrency and ring buffer consumer synchronization, Zone 1 and Zone 2 daemons are validated under ThreadSanitizer:
```bash
cargo test --package kargus-obs --target x86_64-unknown-linux-gnu -- -Zbuild-std --target-dir target/tsan -Zsanitizer=thread
```
**Exit SLA:** Zero data races detected across concurrent multi-threaded IPC exchanges.

---

## 8. Document Provenance & Verification Sign-Off

This technical work specification establishes the complete implementation requirements for the Phase `ENG-14` performance testbed and benchmarking campaign.

- **Author:** Arpit (Principal Architect & Engineering Lead)
- **Document Hash:** BLAKE3 verified across monorepo specifications
- **Target Implementation Artifacts:**
  - `contracts/protobuf/kargus/v1/benchmark.proto`
  - `crates/kargus-benchmark/` (Workload Generator & HdrHistogram Runner)
  - `tools/p13_recorder/` (Manifest Ledger & Provenance Hashes)
  - `testbed/lima/kargus-vm.yaml` & `testbed/netns/setup-two-node.sh`
