# Day 14: Technical Work Report — Performance Campaign Testbed Architecture, Hardware PMU Instrumentation, Stage Timing Adapters, Synthetic Workload Generators, and 20-Scenario Benchmark Catalog (ENG-14-B01 to B06)

**Document Version:** `2.1.0-CANONICAL-TECHNICAL`  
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
- Governing Invariants: `INV-P12-01` through `INV-P12-16`  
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

To guarantee scientific reproducibility and prevent CPU frequency throttling, cache line contention, or kernel scheduling jitter from introducing noise into microsecond-level measurements, the benchmarking environment is locked to strict hardware specifications (`P12.10`).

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

### 1.2 Hardware PMU Collector via `perf_event_open`

Rather than relying on low-resolution userspace polling, Project K-ARGUS directly reads hardware CPU performance counters using the Linux `perf_event_open(2)` system call (`P12.11`, `P12.18`).

```c
// Standard Linux perf_event_open configuration for K-ARGUS PMU Collector
// File: crates/kargus-benchmark/c/kargus_pmu_collector.c
#define _GNU_SOURCE
#include <linux/perf_event.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <stdio.h>

struct kargus_pmu_sample {
    uint64_t cpu_cycles;
    uint64_t instructions_retired;
    uint64_t cache_references;
    uint64_t cache_misses;
    uint64_t branch_misses;
    uint64_t context_switches;
    uint64_t cpu_migrations;
};

struct pmu_group_fd {
    int leader_fd;
    int instructions_fd;
    int cache_refs_fd;
    int cache_misses_fd;
    int branch_misses_fd;
    int context_switches_fd;
    int cpu_migrations_fd;
};

static inline int perf_event_open(struct perf_event_attr *hw_event, pid_t pid,
                                  int cpu, int group_fd, unsigned long flags) {
    return syscall(__NR_perf_event_open, hw_event, pid, cpu, group_fd, flags);
}

int kargus_pmu_open_group(struct pmu_group_fd *grp, pid_t target_pid) {
    if (!grp) return -1;
    memset(grp, -1, sizeof(struct pmu_group_fd));

    struct perf_event_attr pe;
    memset(&pe, 0, sizeof(struct perf_event_attr));
    pe.size = sizeof(struct perf_event_attr);
    pe.disabled = 1;
    pe.exclude_kernel = 0; // Capture both user and kernel instructions
    pe.exclude_hv = 1;

    // Leader: CPU Cycles
    pe.type = PERF_TYPE_HARDWARE;
    pe.config = PERF_COUNT_HW_CPU_CYCLES;
    grp->leader_fd = perf_event_open(&pe, target_pid, -1, -1, 0);
    if (grp->leader_fd < 0) return -1;

    // Sibling: Instructions Retired
    pe.disabled = 0;
    pe.config = PERF_COUNT_HW_INSTRUCTIONS;
    grp->instructions_fd = perf_event_open(&pe, target_pid, -1, grp->leader_fd, 0);

    // Sibling: Cache References (Graceful fallback if unsupported in VM)
    pe.config = PERF_COUNT_HW_CACHE_REFERENCES;
    grp->cache_refs_fd = perf_event_open(&pe, target_pid, -1, grp->leader_fd, 0);

    // Sibling: Cache Misses (Graceful fallback if unsupported in VM)
    pe.config = PERF_COUNT_HW_CACHE_MISSES;
    grp->cache_misses_fd = perf_event_open(&pe, target_pid, -1, grp->leader_fd, 0);

    // Sibling: Branch Misses (Graceful fallback if unsupported in VM)
    pe.config = PERF_COUNT_HW_BRANCH_MISSES;
    grp->branch_misses_fd = perf_event_open(&pe, target_pid, -1, grp->leader_fd, 0);

    // Software Sibling: Context Switches
    pe.type = PERF_TYPE_SOFTWARE;
    pe.config = PERF_COUNT_SW_CONTEXT_SWITCHES;
    grp->context_switches_fd = perf_event_open(&pe, target_pid, -1, grp->leader_fd, 0);

    // Software Sibling: CPU Migrations
    pe.config = PERF_COUNT_SW_CPU_MIGRATIONS;
    grp->cpu_migrations_fd = perf_event_open(&pe, target_pid, -1, grp->leader_fd, 0);

    return 0;
}

static inline void close_fd_safe(int *fd) {
    if (fd && *fd >= 0) {
        close(*fd);
        *fd = -1;
    }
}

void kargus_pmu_close_group(struct pmu_group_fd *grp) {
    if (!grp) return;
    close_fd_safe(&grp->leader_fd);
    close_fd_safe(&grp->instructions_fd);
    close_fd_safe(&grp->cache_refs_fd);
    close_fd_safe(&grp->cache_misses_fd);
    close_fd_safe(&grp->branch_misses_fd);
    close_fd_safe(&grp->context_switches_fd);
    close_fd_safe(&grp->cpu_migrations_fd);
}

int kargus_pmu_start(struct pmu_group_fd *grp) {
    if (!grp || grp->leader_fd < 0) return -1;
    ioctl(grp->leader_fd, PERF_EVENT_IOC_RESET, PERF_IOC_FLAG_GROUP);
    return ioctl(grp->leader_fd, PERF_EVENT_IOC_ENABLE, PERF_IOC_FLAG_GROUP);
}

int kargus_pmu_stop(struct pmu_group_fd *grp) {
    if (!grp || grp->leader_fd < 0) return -1;
    return ioctl(grp->leader_fd, PERF_EVENT_IOC_DISABLE, PERF_IOC_FLAG_GROUP);
}

static inline uint64_t read_counter_safe(int fd) {
    if (fd < 0) return 0;
    uint64_t val = 0;
    if (read(fd, &val, sizeof(uint64_t)) < 0) return 0;
    return val;
}

int kargus_pmu_read(struct pmu_group_fd *grp, struct kargus_pmu_sample *out) {
    if (!grp || grp->leader_fd < 0 || !out) return -1;
    out->cpu_cycles = read_counter_safe(grp->leader_fd);
    out->instructions_retired = read_counter_safe(grp->instructions_fd);
    out->cache_references = read_counter_safe(grp->cache_refs_fd);
    out->cache_misses = read_counter_safe(grp->cache_misses_fd);
    out->branch_misses = read_counter_safe(grp->branch_misses_fd);
    out->context_switches = read_counter_safe(grp->context_switches_fd);
    out->cpu_migrations = read_counter_safe(grp->cpu_migrations_fd);
    return 0;
}
```

#### Monitored Hardware PMU & Software Telemetry Counters
1. **`PERF_COUNT_HW_CPU_CYCLES`:** Exact CPU clock cycles consumed per event.
2. **`PERF_COUNT_HW_INSTRUCTIONS`:** Instructions retired (enabling IPC = Instructions / Cycles calculation).
3. **`PERF_COUNT_HW_CACHE_REFERENCES`:** L1/L3 cache accesses.
4. **`PERF_COUNT_HW_CACHE_MISSES`:** Cache misses (validating zero-cache-thrashing invariants).
5. **`PERF_COUNT_HW_BRANCH_MISSES`:** Branch mispredictions in the C++ DAG traversal.
6. **`PERF_COUNT_SW_CONTEXT_SWITCHES`:** Involuntary and voluntary thread preemptions.
7. **`PERF_COUNT_SW_CPU_MIGRATIONS`:** Task moves between cores (verifying pinned CPU affinity).

### 1.3 Cgroup v2 Resource Accounting

Host daemons operate within a dedicated systemd cgroup slice (`kargus.slice`):
- Memory utilization polled via `/sys/fs/cgroup/kargus.slice/memory.current` (asserted $\le 32\text{ MB}$, `INV-P12-04`).
- Minor and major page faults polled via `/sys/fs/cgroup/kargus.slice/memory.stat` (asserted zero major faults during steady-state).
- CPU quota and throttling monitored via `/sys/fs/cgroup/kargus.slice/cpu.stat` (asserted zero throttled periods).

---

## 2. Protobuf Stage Timing & Benchmark Telemetry Schema

All performance metrics and stage timing traces are standardized via versioned Protocol Buffers (`contracts/protobuf/kargus/v1/benchmark.proto`).

### 2.1 Contract Definition: `contracts/protobuf/kargus/v1/benchmark.proto`

```protobuf
syntax = "proto3";

package kargus.v1;

option go_package = "kargus/v1;kargusv1";
option java_package = "io.kargus.proto.v1";

// Baseline comparison tiers per Problem 12 (P12.3, ENG-14)
enum BaselineTier {
  BASELINE_TIER_UNSPECIFIED = 0;
  BASELINE_TIER_B0 = 1; // Bare-metal unmonitored host baseline
  BASELINE_TIER_B1 = 2; // Kernel observation only (BPF LSM probe + ringbuf commit)
  BASELINE_TIER_B2 = 3; // Observation + Normalization + DSSE Ed25519 signing
  BASELINE_TIER_B3 = 4; // Multi-node distributed assessment + C++20 Causal DAG
  BASELINE_TIER_B4 = 5; // Full closed-loop security path + Target PEP cgroup.freeze
}

// Canonical benchmark scenario identifier (20-Scenario Campaign Catalog)
enum BenchmarkScenarioId {
  BENCHMARK_SCENARIO_UNSPECIFIED = 0;
  BENCHMARK_SCENARIO_P12_C01 = 1;  // B0: Bare-metal CPU cycles & IPC baseline
  BENCHMARK_SCENARIO_P12_C02 = 2;  // B1: In-kernel probe overhead (L_obs <= 5us)
  BENCHMARK_SCENARIO_P12_C03 = 3;  // B2: DSSE cryptographic signing SLA
  BENCHMARK_SCENARIO_P12_C04 = 4;  // B3: DAG Kahn sort and N_eff solver SLA
  BENCHMARK_SCENARIO_P12_C05 = 5;  // B4: Full closed-loop containment gate (L_E2E <= 10ms)
  BENCHMARK_SCENARIO_P12_C06 = 6;  // B4: Rate sweep 5,000 events/sec
  BENCHMARK_SCENARIO_P12_C07 = 7;  // B4: High throughput sweep 10,000 events/sec
  BENCHMARK_SCENARIO_P12_C08 = 8;  // B4: Queue saturation and backpressure stability (50k/s)
  BENCHMARK_SCENARIO_P12_C09 = 9;  // B4: Adversarial burst storm (100k/s, RSS <= 32MB)
  BENCHMARK_SCENARIO_P12_C10 = 10; // B4: Socket connect storm (L_fast <= 5us)
  BENCHMARK_SCENARIO_P12_C11 = 11; // B3: 2-node WireGuard mesh baseline (<= 1.5ms)
  BENCHMARK_SCENARIO_P12_C12 = 12; // B3: 4-node mesh scaling (<= 2.0ms)
  BENCHMARK_SCENARIO_P12_C13 = 13; // B3: 8-node mesh scaling (<= 2.5ms)
  BENCHMARK_SCENARIO_P12_C14 = 14; // B3: 16-node gossip scalability limit (CPU <= 1.0%)
  BENCHMARK_SCENARIO_P12_C15 = 15; // B4: Network delay injection (10ms delay, local autonomy)
  BENCHMARK_SCENARIO_P12_C16 = 16; // B4: Packet loss injection (1% loss, retry robustness)
  BENCHMARK_SCENARIO_P12_C17 = 17; // B4: Jitter injection (5ms jitter, monotonic coordinate T)
  BENCHMARK_SCENARIO_P12_C18 = 18; // B4: Reversible cgroup freeze recovery (L_act <= 2ms)
  BENCHMARK_SCENARIO_P12_C19 = 19; // B4: Declarative drift reconciler overhead (CPU <= 0.1%)
  BENCHMARK_SCENARIO_P12_C20 = 20; // B4: 24-hour soak endurance (Delta RSS <= 500KB)
}

// 5-Point Temporal Coordinate Binding (T) per ADR-0017 and Problem 12
message BenchmarkTemporalCoordinate {
  uint64 syscall_entry_ns = 1;    // t_e: Syscall interception entry in BPF LSM (bpf_ktime_get_ns)
  uint64 kernel_obs_ns = 2;       // t_o: Commit to BPF ring buffer (bpf_ringbuf_submit)
  uint64 broker_receive_ns = 3;   // t_r: Consumed by Zone 1 Rust daemon from mmap page
  uint64 proc_complete_ns = 4;    // t_p: DSSE signing & normalization complete
  uint64 validity_expire_ns = 5;  // t_v: Cryptographic validity expiration
}

// Hardware Performance Monitoring Unit (PMU) Delta via perf_event_open
message PmuCounterDelta {
  uint64 cpu_cycles = 1;
  uint64 instructions_retired = 2;
  uint64 cache_references = 3;
  uint64 cache_misses = 4;
  uint64 branch_misses = 5;
  uint64 context_switches = 6;
  uint64 cpu_migrations = 7;
}

// Stage Timing Trace for an End-to-End Pipeline Event
message StageTimingTrace {
  string trace_uuid = 1;
  string correlation_id = 2;
  BenchmarkTemporalCoordinate temporal_coord = 3;

  // Stagewise Latencies in Nanoseconds
  uint64 l_obs_ns = 4;        // Kernel probe to ringbuf commit (<= 5 us)
  uint64 l_norm_ns = 5;       // Deserialization and 5-tuple parsing (<= 50 us)
  uint64 l_evid_ns = 6;       // BLAKE3 digest and Ed25519 DSSE signing (<= 200 us)
  uint64 l_dist_ns = 7;       // Wire transmission over mTLS / WireGuard (<= 2.0 ms)
  uint64 l_assess_ns = 8;     // Causal DAG Kahn sort and N_eff solver (<= 5.0 ms)
  uint64 l_auth_ns = 9;       // Policy evaluation and capability minting (<= 500 us)
  uint64 l_act_ns = 10;       // Target admission check and cgroup.freeze (<= 2.0 ms)
  uint64 l_e2e_total_ns = 11; // Total closed-loop containment latency (<= 10.0 ms)

  // Coordinated Omission Schedule Delta (Gil Tene model)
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
  double cpu_utilization_pct = 2;     // Target <= 0.5% at nominal load
  uint64 memory_rss_bytes = 3;        // Target <= 32 MB resident
  uint64 minor_page_faults = 4;
  uint64 major_page_faults = 5;       // Target = 0 in steady state
  uint64 ringbuf_dropped_events = 6;  // Target = 0 in State B
  uint64 network_bytes_transmitted = 7;
  uint64 network_bytes_received = 8;
  uint32 active_dag_nodes = 9;
  uint32 active_dag_edges = 10;
}

// Statistical Latency Distribution Summary (HdrHistogram output)
message LatencyDistributionSummary {
  uint64 sample_count = 1;
  uint64 p50_latency_ns = 2;
  uint64 p90_latency_ns = 3;
  uint64 p95_latency_ns = 4;
  uint64 p99_latency_ns = 5;
  uint64 p99_9_latency_ns = 6;
  uint64 p99_99_latency_ns = 7;
  uint64 max_latency_ns = 8;
  double mean_latency_ns = 9;
  double std_dev_latency_ns = 10;
}

// Immutable Benchmark Campaign Manifest
message BenchmarkCampaignManifest {
  string campaign_id = 1;
  BaselineTier baseline_tier = 2;
  BenchmarkScenarioId scenario_id = 3;
  string git_commit_sha = 4;
  string kernel_version = 5;
  string cpu_model = 6;
  uint32 target_rate_events_sec = 7;
  uint32 duration_seconds = 8;
  string workload_profile = 9;
  bytes raw_telemetry_sha256 = 10;
  LatencyDistributionSummary latency_summary = 11;
  repeated SystemResourceSnapshot snapshots = 12;
  bool passes_sla_gate = 13;
  repeated string violated_invariants = 14;
}
```

---

## 3. Stage Timing Adapter Architecture & Trace Reconstruction

To capture nanosecond-precision deltas across language boundaries (Kernel C $\to$ Rust $\to$ C++20), Project K-ARGUS implements zero-overhead **Stage Timing Adapters** (`P12.19`, `P12.25`).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    STAGE TIMING ADAPTER & CORRELATION PROPAGATION                      │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │  [ZONE 0: KERNEL BPF]                                                                  │
 │  bpf_ktime_get_ns() ──► t_e (Syscall entry)                                           │
 │  bpf_ktime_get_ns() ──► t_o (Commit to ringbuf)                                        │
 │  Embedded directly into struct kargus_event_record header                              │
 │                                                                                        │
 │       │ BPF_MAP_TYPE_RINGBUF (Zero Copy, mmap)                                         │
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

### 3.1 C++20 Stage Timing Adapter (`timing_adapter.hpp`)

```cpp
// File: services/kargus-assess/include/kargus/assess/timing_adapter.hpp
#pragma once

#include <chrono>
#include <cstdint>
#include <string>
#if defined(__x86_64__) || defined(_M_X64)
#include <x86intrin.h>
#endif

namespace kargus::assess {

class StageTimingAdapter {
public:
    StageTimingAdapter() = default;

    /// Reads high-resolution monotonic time in nanoseconds
    [[nodiscard]] inline uint64_t get_nanoseconds() const noexcept {
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
            std::chrono::steady_clock::now().time_since_epoch()
        ).count();
    }

    /// Reads hardware CPU cycle counter via serialized RDTSCP
    [[nodiscard]] inline uint64_t rdtscp(uint32_t& aux) const noexcept {
#if defined(__x86_64__)
        return __rdtscp(&aux);
#elif defined(__aarch64__)
        uint64_t val;
        asm volatile("mrs %0, cntvct_el0" : "=r"(val));
        aux = 0;
        return val;
#else
        aux = 0;
        return get_nanoseconds();
#endif
    }

    /// Measures execution duration of an invocable closure in nanoseconds
    template <typename Func>
    inline auto measure_scope_ns(Func&& func) -> std::pair<decltype(func()), uint64_t> {
        const uint64_t start = get_nanoseconds();
        auto result = func();
        const uint64_t duration = get_nanoseconds() - start;
        return {std::move(result), duration};
    }
};

} // namespace kargus::assess
```

### 3.2 Rust Stage Timing Adapter (`timing.rs`)

```rust
// File: crates/kargus-obs/src/timing.rs
use std::time::Instant;

pub struct RustStageTimingAdapter {
    boot_instant: Instant,
}

impl RustStageTimingAdapter {
    pub fn new() -> Self {
        Self { boot_instant: Instant::now() }
    }

    #[inline(always)]
    pub fn now_monotonic_raw_ns() -> u64 {
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        unsafe {
            libc::clock_gettime(libc::CLOCK_MONOTONIC_RAW, &mut ts);
        }
        (ts.tv_sec as u64) * 1_000_000_000 + (ts.tv_nsec as u64)
    }

    #[inline(always)]
    pub fn calculate_stage_latency_ns(t_start: u64, t_end: u64) -> u64 {
        t_end.saturating_sub(t_start)
    }
}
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
- If the emission thread wakes up late due to OS scheduling, the delta $(t_{\text{actual}} - t_{\text{sched}})$ is recorded as a Coordinated Omission penalty (`INV-P12-08`).

```rust
// File: crates/kargus-benchmark/src/workload_generator.rs
use rand::Rng;
use std::time::Duration;

pub struct OpenLoopPoissonGenerator {
    target_rate_lambda: f64,
    start_monotonic_ns: u64,
    event_counter: u64,
}

impl OpenLoopPoissonGenerator {
    pub fn new(lambda: f64) -> Self {
        Self {
            target_rate_lambda: lambda,
            start_monotonic_ns: crate::timing::RustStageTimingAdapter::now_monotonic_raw_ns(),
            event_counter: 0,
        }
    }

    /// Computes the exact scheduled emission time for event i
    pub fn next_scheduled_timestamp_ns(&mut self) -> u64 {
        let mut rng = rand::thread_rng();
        let u: f64 = rng.gen_range(0.000001..1.0);
        let delta_sec = -u.ln() / self.target_rate_lambda;
        let delta_ns = (delta_sec * 1_000_000_000.0) as u64;

        self.event_counter += 1;
        self.start_monotonic_ns += delta_ns;
        self.start_monotonic_ns
    }

    /// Evaluates coordinated omission penalty for late emits
    pub fn compute_co_penalty_ns(scheduled_ns: u64, actual_ns: u64) -> u64 {
        actual_ns.saturating_sub(scheduled_ns)
    }
}
```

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
4. **Overhead Verification (`INV-P12-10`):**
   - Scan duration asserted $\le 5.0\text{ ms}$ for 1,000 active rules.
   - Aggregate CPU overhead asserted $\le 0.1\%$ at $5.0\text{s}$ reconciliation intervals.
   - Memory overhead asserted $\le 1.0\text{ MB}$ RSS.

---

## 6. The 20-Scenario Benchmark Campaign Catalog Matrix

The campaign exercises all operating states ($\mathcal{S}_{\text{perf}}$), baseline tiers ($B_0 \to B_4$), and workload profiles.

| Scenario ID | Baseline | Workload Profile | Target Rate ($\lambda$) | Duration | Primary Metric & SLA Target | Invariant / Gate | CLI Command |
|---|---|---|---|---|---|---|---|
| **`P12-C01`** | $B_0$ | W1 (Process Churn) | 1,000 / sec | 60s | Bare metal CPU cycles & IPC baseline | Baseline Ground Truth | `run_p12_campaign.py --scenario P12-C01` |
| **`P12-C02`** | $B_1$ | W1 (Process Churn) | 1,000 / sec | 60s | $L_{\text{obs}} \le 5\ \mu\text{s}$, CPU overhead $\le 0.1\%$ | In-Kernel Probe SLA | `run_p12_campaign.py --scenario P12-C02` |
| **`P12-C03`** | $B_2$ | W1 (Process Churn) | 1,000 / sec | 60s | $L_{\text{norm}} \le 50\ \mu\text{s}, L_{\text{evid}} \le 200\ \mu\text{s}$ | DSSE Crypto SLA | `run_p12_campaign.py --scenario P12-C03` |
| **`P12-C04`** | $B_3$ | W3 (DAG Deep Tree) | 1,000 / sec | 60s | $L_{\text{dist}} \le 2\text{ ms}, L_{\text{assess}} \le 5\text{ ms}$ | DAG Kahn Sort SLA | `run_p12_campaign.py --scenario P12-C04` |
| **`P12-C05`** | $B_4$ | W1 (Process Churn) | 1,000 / sec | 60s | $L_{E2E} \le 10\text{ ms}, L_{\text{act}} \le 2\text{ ms}$ | Full Closed-Loop Gate | `run_p12_campaign.py --scenario P12-C05` |
| **`P12-C06`** | $B_4$ | W1 (Rate Sweep) | 5,000 / sec | 120s | $L_{E2E}(P99) \le 10\text{ ms}$, CPU $\le 0.5\%$ | Nominal SLA Gate | `run_p12_campaign.py --scenario P12-C06` |
| **`P12-C07`** | $B_4$ | W1 (Rate Sweep) | 10,000 / sec | 120s | $L_{E2E}(P99) \le 12\text{ ms}$, Zero ringbuf loss | High Throughput SLA | `run_p12_campaign.py --scenario P12-C07` |
| **`P12-C08`** | $B_4$ | W1 (Saturation) | 50,000 / sec | 60s | Deterministic backpressure; no crash | Stability Under Load | `run_p12_campaign.py --scenario P12-C08` |
| **`P12-C09`** | $B_4$ | W1 (Adversarial Burst) | 100,000 / sec | 30s | Atomic drop counters; $RSS \le 32\text{ MB}$ | `INV-P12-04` Memory Cap | `run_p12_campaign.py --scenario P12-C09` |
| **`P12-C10`** | $B_4$ | W2 (Socket Storm) | 25,000 / sec | 60s | In-kernel connect veto latency $\le 5\ \mu\text{s}$ | `INV-P12-02` Zero-TOCTOU | `run_p12_campaign.py --scenario P12-C10` |
| **`P12-C11`** | $B_3$ | W4 (2-Node Mesh) | 2,000 / sec | 60s | WireGuard latency $\le 1.5\text{ ms}$ | 2-Node Mesh Baseline | `run_p12_campaign.py --scenario P12-C11` |
| **`P12-C12`** | $B_3$ | W4 (4-Node Mesh) | 4,000 / sec | 60s | Peer propagation latency $\le 2.0\text{ ms}$ | 4-Node Mesh Scaling | `run_p12_campaign.py --scenario P12-C12` |
| **`P12-C13`** | $B_3$ | W4 (8-Node Mesh) | 8,000 / sec | 60s | Peer propagation latency $\le 2.5\text{ ms}$ | 8-Node Mesh Scaling | `run_p12_campaign.py --scenario P12-C13` |
| **`P12-C14`** | $B_3$ | W4 (16-Node Mesh) | 16,000 / sec | 60s | Gossip CPU overhead $\le 1.0\%$ | Gossip Scalability Limit | `run_p12_campaign.py --scenario P12-C14` |
| **`P12-C15`** | $B_4$ | W1 + Net Delay (10ms) | 1,000 / sec | 60s | Local autonomy continues; zero stall | `INV-P11-01` Partition Gate | `run_p12_campaign.py --scenario P12-C15` |
| **`P12-C16`** | $B_4$ | W1 + Net Loss (1%) | 1,000 / sec | 60s | DSSE verification retry without crash | `INV-P11-08` Loss Handling | `run_p12_campaign.py --scenario P12-C16` |
| **`P12-C17`** | $B_4$ | W1 + Jitter (5ms) | 1,000 / sec | 60s | Temporal coordinate $\mathcal{T}$ ordering preserved | `INV-P12-09` Temporal Gate | `run_p12_campaign.py --scenario P12-C17` |
| **`P12-C18`** | $B_4$ | W1 (Reversible Freeze) | 500 / sec | 60s | Freeze $\le 2\text{ ms}$, Thaw $\le 2\text{ ms}$ | `INV-P12-03` Recovery SLA | `run_p12_campaign.py --scenario P12-C18` |
| **`P12-C19`** | $B_4$ | Drift Reconciliation | 1 scan / 5s | 300s | Reconciler CPU $\le 0.1\%$, Scan $\le 5\text{ ms}$ | `INV-P12-10` Drift Gate | `run_p12_campaign.py --scenario P12-C19` |
| **`P12-C20`** | $B_4$ | W1 (Soak Endurance) | 10,000 / sec | 24 Hours | Zero memory growth ($\Delta RSS \le 500\text{ KB}$) | `INV-P12-14` Soak Stability | `run_p12_campaign.py --scenario P12-C20` |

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
$$\text{Memory Leaks across 10,000 synthetic event cycles} \equiv \mathbf{0\ bytes} \quad (\text{INV-P12-14})$$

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
