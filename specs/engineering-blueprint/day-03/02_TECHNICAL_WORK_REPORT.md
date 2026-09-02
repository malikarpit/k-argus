# Day 3: Kernel-to-Userspace Ring Buffer Pipeline & Event Reader
## Document 2: Technical Work Report & System Architecture Specification

**Document Version:** `2.1.0-ULTIMATE-SPEC`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 / Zone 1 Ingress Boundary (`kernel/bpf` → `crates/kargus-ebpf` → `crates/kargus-obs`)  
**Author & Principal Architect:** **Arpit**  
**Governing ADRs:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC & Ring Buffer Transport), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Topology Isolation), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Linux Target >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Interception), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Canonical 5-Tuple Process Anchor).  
**Mathematical Invariants Enforced:** `INV-E01` (Source Identity), `INV-E02` (Target Identity), `INV-E06` (Observable Loss), `INV-E07` (Bounded Memory Schema), `P6.1` (Monotonic Sequence Integrity).  
**Stagewise Latency Budget:** $L_{\text{obs}} \le 5\ \mu\text{s}$ (Kernel) + $L_{\text{read}} \le 50\ \mu\text{s}$ (Ring Buffer Userspace Poll). Total $L \le 55\ \mu\text{s}$.

---

## 1. Executive Technical Summary

Day 3 establishes the **Zone 1 Ingress Observation Broker and eBPF Ring Buffer Reader Engine** for Project K-ARGUS. Building directly upon the Day 1 LSM probe and Day 2 certified 640-byte memory layout, Day 3 provides:

1. **The `kargus-ebpf` Safe Crate:**
   - A zero-copy Rust wrapper over Linux `libbpf` ring buffer polling (`ring_buffer__poll`).
   - Dual-target compilation: Native Linux kernel integration (`cfg(target_os = "linux")`) and high-fidelity mock stream generator (`cfg(not(target_os = "linux"))`).
   - Zero-allocation event borrowing with strict 64-byte hardware cache alignment and magic verification (`KARG`).
2. **The `kargus-obs` Observation Daemon:**
   - Zone 1 Ingress Broker daemon executing with dropped capabilities (`CAP_NET_ADMIN` / `CAP_BPF` only, non-root UID).
   - Structured JSON event streaming with unambiguous 5-tuple process anchor emission (`host_boot_uuid`, `cgroup_uuid`, `pidfd_birth_nsec`, `host_pid`, `mnt_ns_id`).
   - Active drop-counter observability (`INV-E06`) logging drops with zero latency penalty.
3. **Automated Child Workload & Oracle Harness (`ENG-02-B04`):**
   - Independent test harness executing inside `kargus-vm` that spawns controlled child processes and asserts:
     $$\text{Matched} == \text{Expected}, \quad \text{Missed} == 0, \quad \text{Drops} == 0$$

---

## 2. Architecture & Trust Boundary Placement

The components implemented in Day 3 bridge **Trust Zone 0 (Linux Kernel)** and **Trust Zone 1 (Observation Broker)**:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        TRUST ZONE 0: LINUX KERNEL                      │
├────────────────────────────────────────────────────────────────────────┤
│  [bpf_lsm_bprm_check_security]                                         │
│       │                                                                │
│       ├─► Zero-Copy Ringbuf Reservation (bpf_ringbuf_reserve: 640B)    │
│       │      • kargus_events (BPF_MAP_TYPE_RINGBUF, 4 MB)              │
│       │      • kargus_drops  (BPF_MAP_TYPE_PERCPU_ARRAY)               │
│       │                                                                │
│       └─► Release-Memory Barrier Commit (bpf_ringbuf_submit)           │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Memory-Mapped Virtual Double-Page
                                    ▼ (Zero-Copy mmap)
┌────────────────────────────────────────────────────────────────────────┐
│                    TRUST ZONE 1: OBSERVATION BROKER                    │
├────────────────────────────────────────────────────────────────────────┤
│  [crates/kargus-ebpf]                                                  │
│       │                                                                │
│       ├─► BpfObserver::open_and_load(obj_path)                         │
│       │      • Calls bpf_object__open_file & bpf_object__load          │
│       │      • Attaches LSM hook via bpf_program__attach               │
│       │                                                                │
│       ├─► RingBufferConsumer::poll(timeout_ms)                         │
│       │      • Executes ring_buffer__poll(&rb, timeout)                │
│       │      • C trampoline invokes Rust closure                       │
│       │      • Validates pointer alignment (ptr % 64 == 0)             │
│       │      • Validates KargusEventRecord::from_bytes(&[u8])          │
│       │                                                                │
│       └─► Drop Accounting (INV-E06)                                    │
│              • Reads kargus_drops per-CPU array via bpf_map_lookup_elem│
│                                                                        │
│  [crates/kargus-obs] (Daemon Main Loop)                                │
│       │                                                                │
│       ├─► Signal Handlers (SIGINT / SIGTERM) via AtomicBool            │
│       ├─► Monotonic Sequence Verifier (P6.1: seq_{k+1} > seq_k)        │
│       ├─► Formats Normalized Observation JSON                          │
│       └─► Emits to standard out / IPC test socket                      │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Crate Interfaces & Rust FFI Specifications

### 3.1 `crates/kargus-ebpf` Safe API Specification

```rust
//! crates/kargus-ebpf/src/lib.rs

use kargus_common::{KargusEventRecord, RecordParseError};
use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum BpfObserverError {
    #[error("Failed to open or parse BPF ELF object: {0}")]
    ObjectOpenFailed(String),

    #[error("BPF verifier rejected program or kernel load failed: {0}")]
    VerifierLoadFailed(String),

    #[error("Failed to attach BPF LSM hook to kernel: {0}")]
    HookAttachFailed(String),

    #[error("Failed to map BPF ring buffer: {0}")]
    RingBufInitFailed(String),

    #[error("Missing Linux capability (CAP_BPF or CAP_SYS_ADMIN required): {0}")]
    PermissionDenied(String),

    #[error("Malformed record received from ring buffer: {0}")]
    InvalidRecord(#[from] RecordParseError),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Unified BPF Observer handle
pub struct BpfObserver {
    #[cfg(target_os = "linux")]
    inner: linux::LinuxBpfObserver,
    #[cfg(not(target_os = "linux"))]
    inner: mock::MockBpfObserver,
}

impl BpfObserver {
    /// Load compiled BPF object and attach to LSM hook
    pub fn load_and_attach<P: AsRef<Path>>(bpf_obj_path: P) -> Result<Self, BpfObserverError>;

    /// Poll ring buffer for new events. Calls `callback` for each validated record.
    pub fn poll_events<F>(&mut self, timeout_ms: i32, callback: F) -> Result<usize, BpfObserverError>
    where
        F: FnMut(&KargusEventRecord) -> Result<(), ()>;

    /// Query cumulative drop count from the kernel kargus_drops map (INV-E06)
    pub fn query_drop_count(&self) -> Result<u64, BpfObserverError>;
}
```

### 3.2 Linux C FFI Shim (`crates/kargus-ebpf/src/c/bpf_shim.c` & `.h`)

To ensure robust compilation across various libbpf packaging layouts on Ubuntu 24.04, a clean, minimal C wrapper manages the direct `libbpf` pointer types:

```c
#include <bpf/libbpf.h>
#include <bpf/bpf.h>

struct kargus_bpf_context {
    struct bpf_object *obj;
    struct bpf_link *link;
    struct ring_buffer *rb;
    int events_map_fd;
    int drops_map_fd;
};

typedef int (*kargus_sample_cb)(void *ctx, const void *data, size_t size);

struct kargus_bpf_context *kargus_bpf_init(const char *obj_path, kargus_sample_cb cb, void *ctx);
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms);
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx);
void kargus_bpf_close(struct kargus_bpf_context *ctx);
```

---

## 4. `kargus-obs` Daemon Architecture & Pipeline

### 4.1 Normalized Observation JSON Output Schema
When `kargus-obs` consumes an event from `kargus-ebpf`, it emits a validated, structured observation conforming to `DOC-06`:

```json
{
  "magic": "KARG",
  "event_type": "PROCESS_EXEC",
  "timestamp_ns": 1827364500000,
  "sequence": 142,
  "dropped_counter": 0,
  "anchor": {
    "host_boot_uuid": "00000000-0000-0000-0000-000000000000",
    "cgroup_uuid": "00000000-0000-0000-0000-000000000000",
    "pidfd_birth_nsec": 1827364400000,
    "host_pid": 4812,
    "mnt_ns_id": 4026531840
  },
  "credentials": {
    "uid": 1000,
    "gid": 1000,
    "ppid": 1420,
    "comm": "date"
  },
  "executable": {
    "path": "/usr/bin/date",
    "flags": 0
  }
}
```

### 4.2 Signal Handling & Clean Shutdown
- Listens for `SIGINT` (Ctrl+C) and `SIGTERM`.
- Polling loop checks `RUNNING.load(Ordering::Relaxed)`.
- On exit, drains any remaining events in the ring buffer, queries total drops, prints an execution summary, and detaches the BPF hook cleanly without kernel leaks.

---

## 5. Verification Oracle Specification (`ENG-02-B04`)

### 5.1 Oracle Test Protocol
The oracle verification harness validates that every planned execution generates an exact corresponding observation in userspace:

$$\text{Oracle Protocol}: \quad \mathcal{E}_{\text{expected}} \xrightarrow{\text{workload}} \mathcal{E}_{\text{kernel}} \xrightarrow{\text{ringbuf}} \mathcal{E}_{\text{observed}}$$

1. **Step 1: Start Observation Daemon:**
   `kargus-obs` launches in background, writing structured JSON to a capture log.
2. **Step 2: Execute Controlled Canary Workload:**
   The test runner spawns three distinct child binaries with known canary arguments:
   - Canary 1: `/bin/date`
   - Canary 2: `/bin/echo "KARGUS_ORACLE_PASS_TEST"`
   - Canary 3: `/bin/uname -m`
3. **Step 3: Collect & Parse Telemetry:**
   Test runner waits 250ms for ring buffer poll flush, then signals `kargus-obs` to stop.
4. **Step 4: Oracle Comparator Evaluation:**
   The comparator evaluates the log against the expected canary set:
   - $\text{Matched} = |\mathcal{E}_{\text{expected}} \cap \mathcal{E}_{\text{observed}}|$
   - $\text{Missed} = |\mathcal{E}_{\text{expected}} \setminus \mathcal{E}_{\text{observed}}|$
   - $\text{Drops} = \text{total dropped counter}$
   - **Acceptance Gate:** $\text{Matched} == 3 \land \text{Missed} == 0 \land \text{Drops} == 0$.

---

## 6. Mathematical Invariants & ADR Compliance Traceability

| ID | Description | Compliance Method |
|---|---|---|
| **ADR-0003** | Linux Target & BPF Toolchain | Uses `libbpf` and Clang BPF CO-RE on Linux 6.8 LTS inside `kargus-vm`. |
| **ADR-0004** | Contract Schema & Signed Bytes | Validates `KargusEventRecord` 640-byte wire layout via `from_bytes`. |
| **ADR-0006** | IPC & Ring Buffer Transport | Uses memory-mapped lock-free `BPF_MAP_TYPE_RINGBUF` (4 MB). |
| **ADR-0007** | Process Topology Isolation | `kargus-obs` runs as isolated process with dropped capabilities. |
| **ADR-0015** | eBPF LSM Interception | Intercepts at `bpf_lsm_bprm_check_security` before userspace execution. |
| **ADR-0017** | Canonical 5-Tuple Process Anchor | Emits complete process anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth}, \text{pid}, \text{ns} \rangle$. |
| **INV-E01** | Source Identity Integrity | Verifies non-zero `pidfd_birth_nsec` and valid `host_pid`. |
| **INV-E02** | Target Identity Integrity | Verifies `payload` executable path and `mnt_ns_id`. |
| **INV-E06** | Observable Event Loss | Queries `kargus_drops` map and logs drop counter snapshots. |
| **P6.1** | Monotonic Sequence Integrity | Asserts $s_{k+1} > s_k$ monotonically across consecutive events. |
