# Day 3: Kernel-to-Userspace Ring Buffer Pipeline & Typed Ingress Normalization
## Document 2: Technical Work Report & System Architecture Specification

**Document Version:** `2.2.0-ULTIMATE-SPEC`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 / Zone 1 Ingress Boundary (`kernel/bpf` → `crates/kargus-ebpf` → `crates/kargus-obs`)  
**Author & Principal Architect:** **Arpit**  
**Target Roadmap Batches:** Phase ENG-02 (`ENG-02-B03`, `ENG-02-B04`) & Phase ENG-03 (Sprint 2, Week 3 — Normalization & Typed Contracts)  
**Governing ADRs:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC & Ring Buffer Transport), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Topology Isolation), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Linux Target >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Interception), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Confidentiality & Air-Gapped Reproducibility), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Canonical 5-Tuple Process Anchor).  
**Mathematical Invariants Enforced:** `INV-E01` (Source Identity), `INV-E02` (Target Identity), `INV-E03` (Temporal Bounding), `INV-E04` (Payload Integrity), `INV-E06` (Observable Loss), `INV-E07` (Bounded Memory Schema), `P6.1` (Monotonic Sequence Integrity).  
**Stagewise Latency Budget:** $L_{\text{obs}} \le 5\ \mu\text{s}$ (Kernel) + $L_{\text{read}} \le 50\ \mu\text{s}$ (Ring Buffer Userspace Poll) + $L_{\text{norm}} \le 50\ \mu\text{s}$ (Normalization). Total Ingress $L \le 105\ \mu\text{s}$.

---

## 1. Executive Technical Summary

Day 3 / Week 3 establishes the **Zone 1 Ingress Observation Broker, Zero-Copy Ring Buffer Reader, and Typed Normalization Pipeline** for Project K-ARGUS. Building directly upon the Day 1 LSM probe and Day 2 certified 640-byte hardware-aligned memory layout, this architecture delivers:

1. **The `kargus-ebpf` Safe Crate:**
   - A zero-copy Rust wrapper over Linux `libbpf` ring buffer polling (`ring_buffer__poll` and `ring_buffer__consume`).
   - Dual-target compilation: Native Linux kernel integration (`cfg(target_os = "linux")`) and high-fidelity mock stream generator (`cfg(not(target_os = "linux"))`).
   - Zero-allocation event borrowing with strict 64-byte hardware cache alignment and magic verification (`KARG`).
2. **The `kargus-obs` Observation Broker Daemon:**
   - Zone 1 Ingress Broker daemon executing with dropped capabilities (`CAP_BPF` / `CAP_NET_ADMIN` only, non-root UID).
   - Phase ENG-03 Normalizer transforming raw 640-byte records ($O_0$) into strongly typed Protocol Buffers contracts ($O_1$) conforming to [`proto/kargus/v1/observation.proto`](file:///Users/arpit/projects/k-mesh/proto/kargus/v1/observation.proto).
   - Binding of the 5-point temporal coordinate $\mathcal{T} = \langle t_e, t_o, t_r, t_p, t_v \rangle$ (`common.proto`).
   - `ReusableNormalizer` architecture utilizing pre-allocated `bytes::BytesMut` arenas to guarantee **0 heap allocations on the hot path**.
   - Active drop-counter observability (`INV-E06`) querying `kargus_drops` with zero latency penalty.
3. **Local IPC Streaming to Zone 2 C++ Analytical Core:**
   - Uniform 4-byte big-endian length-delimited message streaming over Unix Domain Sockets (`SOCK_STREAM`, Option A) to `services/kargus-assess`, ensuring 100% Darwin/Linux parity and eliminating Darwin `EPROTOTYPE` syscall incompatibilities.
4. **Automated Child Workload & Oracle Harness (`ENG-02-B04`):**
   - Independent verification harness executing inside `kargus-vm` that spawns controlled child processes and asserts:
     $$\text{Matched} == \text{Expected}, \quad \text{Missed} == 0, \quad \text{Drops} == 0$$

---

## 2. End-to-End Ingress Architecture & Component Boundaries

The ingress datapath traverses Trust Zone 0 into Trust Zone 1 and bridges into Trust Zone 2:

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        TRUST ZONE 0: LINUX KERNEL                      │
├────────────────────────────────────────────────────────────────────────┤
│  [bpf_lsm_bprm_check_security]                                         │
│       │                                                                │
│       ├─► Fast-Path Check (kargus_denied_cgroups hash map)             │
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
│       ├─► BpfObserver::open_and_load(bpf_obj_path)                     │
│       │      • Calls bpf_object__open_file & bpf_object__load          │
│       │      • Attaches LSM hook via bpf_program__attach               │
│       │                                                                │
│       ├─► Hybrid Polling Engine:                                       │
│       │      • ring_buffer__consume() in tight user-mode loop          │
│       │      • ring_buffer__poll() epoll wait queue fallback           │
│       │      • Validates KargusEventRecord::from_bytes(&[u8])          │
│       │                                                                │
│       └─► Drop Accounting (INV-E06):                                   │
│              • Queries cumulative drops from kargus_drops per-CPU array│
│                                                                        │
│  [crates/kargus-obs] (Ingress Normalizer & Daemon)                     │
│       │                                                                │
│       ├─► Normalizes raw record into Protobuf ObservationEvent (O1)    │
│       ├─► Binds 5-point temporal coordinate T = <t_e, t_o, t_r, t_p, t_v>
│       ├─► Enriches cgroup_id -> Pod UUID & stamps HostBootUUID         │
│       ├─► Computes sha256_binary hash on resolved VFS path             │
│       └─► Streams length-delimited Protobuf to Zone 2 UDS socket       │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ Unix Domain Socket (/run/kargus/assess.sock, SOCK_STREAM)
                                    ▼ Uniform 4-Byte Length-Delimited Protobuf Streaming
┌────────────────────────────────────────────────────────────────────────┐
│                    TRUST ZONE 2: ANALYTICAL ENGINE                     │
├────────────────────────────────────────────────────────────────────────┤
│  [services/kargus-assess] (C++20 Analytical Core — nobody, seccomp)    │
│  • Deserializes ObservationEvent via Google Protobuf C++ API           │
│  • Constructs parent-child DAG (G_pi) of bounded depth k <= 8          │
│  • Evaluates Weisfeiler-Lehman DAG Kernel (Formula M-02)               │
└────────────────────────────────────────────────────────────────────────┘
```

---

## 3. C ABI & Safe Rust FFI Boundary Contract

### 3.1 C Ingress Shim (`crates/kargus-ebpf/src/c/bpf_shim.h`)
To eliminate build brittleness across kernel headers and package managers, a minimal C shim encapsulates libbpf pointer structures:

```c
#ifndef __KARGUS_BPF_SHIM_H__
#define __KARGUS_BPF_SHIM_H__

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

struct kargus_bpf_context;

/* Callback signature: returns 0 on success, negative on error */
typedef int (*kargus_sample_cb)(void *ctx, const void *data, size_t size);

/* Lifecycle management */
struct kargus_bpf_context *kargus_bpf_init(const char *obj_path, kargus_sample_cb cb, void *ctx);
int kargus_bpf_poll(struct kargus_bpf_context *ctx, int timeout_ms);
int kargus_bpf_consume(struct kargus_bpf_context *ctx);
unsigned long long kargus_bpf_get_drops(struct kargus_bpf_context *ctx);
void kargus_bpf_close(struct kargus_bpf_context *ctx);

#ifdef __cplusplus
}
#endif

#endif /* __KARGUS_BPF_SHIM_H__ */
```

### 3.2 Safe Rust FFI Wrapper & Panic Isolation
The Rust trampoline converts raw C pointers into safe borrowed slices and guarantees panic isolation across the FFI boundary:

```rust
extern "C" fn sample_trampoline<F>(ctx: *mut std::ffi::c_void, data: *mut std::ffi::c_void, size: usize) -> std::os::raw::c_int
where
    F: FnMut(&KargusEventRecord) -> Result<(), ()>,
{
    // Panic safety: unwinding across extern "C" boundary is undefined behavior
    let result = std::panic::catch_unwind(|| {
        let callback = unsafe { &mut *(ctx as *mut F) };
        let slice = unsafe { std::slice::from_raw_parts(data as *const u8, size) };
        
        match KargusEventRecord::from_bytes(slice) {
            Ok(record) => {
                if callback(record).is_ok() { 0 } else { -1 }
            }
            Err(err) => {
                eprintln!("[WARN] Discarded malformed ring buffer record: {:?}", err);
                0 // Return 0 to continue draining the ring buffer
            }
        }
    });

    result.unwrap_or(-1)
}
```

---

## 4. Phase ENG-03 / Week 3: Ingress Normalization Specification

The normalizer transforms raw `KargusEventRecord` ($O_0$) into the canonical `ObservationEvent` Protobuf contract ($O_1$):

### 4.1 Field Mapping Matrix ($O_0 \to O_1$)

| Target Protobuf Field (`kargus.v1`) | Source In-Kernel Field (`KargusEventRecord`) | Transformation / Enrichment Applied |
|---|---|---|
| `event_id` | Stamped by Normalizer | UUIDv4 string generated at broker receive time |
| `temporal.event_time_ns` | `record.timestamp_ns` | Nanosecond monotonic hardware capture timestamp ($t_e$) |
| `temporal.observe_time_ns`| `record.timestamp_ns` | Kernel observation timestamp ($t_o$) |
| `temporal.receive_time_ns`| `Instant::now()` | Broker receive time from ring buffer poll ($t_r$) |
| `temporal.process_time_ns`| Stamped after Protobuf encoding | Normalization completion timestamp ($t_p$) |
| `temporal.validity_time_ns`| `receive_time_ns + 10_000_000_000` | Hard 10-second validity deadline ($t_v$) |
| `syscall_type` | `record.event_type` | Mapped to enum `SYSCALL_TYPE_BPRM_EXEC` |
| `kernel_sequence` | `record.sequence` | Checked for monotonic ordering ($s_{k+1} > s_k$) |
| `anchor.host_boot_uuid` | Cached from `/proc/sys/kernel/random/boot_id` | Formatted as canonical RFC 4122 string |
| `anchor.cgroup_uuid` | `record.anchor.cgroup_uuid` + cgroupfs | Mapped from 64-bit `cgroup_id` to Pod UUID string |
| `anchor.pidfd_birth_nsec` | `record.anchor.pidfd_birth_nsec` | Monotonic nanoseconds binding process identity |
| `anchor.host_pid` | `record.anchor.host_pid` | Root namespace PID |
| `anchor.mnt_ns_id` | `record.anchor.mnt_ns_id` | 64-bit mount namespace inode number |
| `exec.binary_path` | `record.path_str()` | Validated UTF-8 slice up to first `\0` |
| `exec.uid` | `record.uid` | Real User ID |
| `exec.gid` | `record.gid` | Real Group ID |
| `exec.sha256_binary` | Computed by Normalizer | SHA-256 digest read from resolved VFS path |

### 4.2 Zero-Allocation Serialization Architecture (`ReusableNormalizer`)
To strictly satisfy the $L_{\text{norm}} \le 50\ \mu\text{s}$ SLA and prevent memory fragmentation under 5,000 forks/sec bursts:
- Calling `event.encode_to_vec()` allocates a fresh heap `Vec<u8>` for every individual event, triggering lock contention in the memory allocator and memory fragmentation.
- `ReusableNormalizer` pre-allocates a 64 KB `bytes::BytesMut` buffer (`INV-E07` ceiling) and a $64\text{ KB} + 4$ bytes framing buffer at daemon initialization.
- Serialization invokes `self.encode_buf.clear()` and `event.encode(&mut self.encode_buf)`, reusing pre-allocated capacity without performing any heap allocations on the hot path.
- Prepends the 4-byte big-endian payload length into `self.frame_buf` with zero memory reallocations.

---

## 5. IPC Streaming Specification: Zone 1 $\to$ Zone 2

### 5.1 Socket Protocol & Cross-Platform Parity
* **Path:** `/run/kargus/assess.sock`
* **Transport Type:** Unix Domain Socket (`SOCK_STREAM` with uniform 4-byte big-endian length prefix framing, Option A).
* **Cross-Platform Parity Rationale:** The macOS XNU kernel does not implement `SOCK_SEQPACKET` for `AF_UNIX` (returning `EPROTOTYPE` 41). Standardizing uniformly on Option A (`SOCK_STREAM` with 4-byte big-endian framing) guarantees 100% byte-framing parity across Darwin host development and Linux VM production containers without OS-divergent code paths.
* **Permissions:** Restricted to UID `10001` (`kargus-obs`) and UID `65534` (`nobody` / `kargus-assess`). Mode `0660`.

### 5.2 Wire Framing Format
Messages are framed with a fixed 4-byte big-endian unsigned length header:

```text
Byte 0       Byte 1       Byte 2       Byte 3       Byte 4 ... N+3
┌────────────┬────────────┬────────────┬────────────┬───────────────────────────────────────┐
│ Length[31] │ Length[23] │ Length[15] │ Length[7]  │ Serialized Protobuf ObservationEvent  │
└────────────┴────────────┴────────────┴────────────┴───────────────────────────────────────┘
◄─────────────── 4 Bytes Length Prefix ────────────►◄────────────── N Bytes Payload ────────►
```

#### Framing Constraints:
1. **Size Ceiling (`INV-E07`):** If $\text{Length} > 65,536$ bytes ($64\text{ KB}$), the connection is immediately terminated with a frame overflow error.
2. **Zero-Byte Keepalives:** A length of `0` is reserved as an idle connection heartbeat.

---

## 6. Non-Compensatory SLAs & Invariant Enforcement

| Metric / Invariant | Threshold SLA | Verification Methodology | Architectural Enforcement |
|---|---|---|---|
| **$L_{\text{obs}}$ (Kernel Latency)** | $\le 5\ \mu\text{s}$ | In-kernel timestamp delta | Sub-microsecond inline BPF execution; `flags = 0` adaptive waitqueue check |
| **$L_{\text{read}}$ (Userspace Poll)** | $\le 50\ \mu\text{s}$ | `std::time::Instant` delta | Zero-copy mmap borrowing via `libbpf` (`ring_buffer__consume`) |
| **$L_{\text{norm}}$ (Normalization)** | $\le 50\ \mu\text{s}$ | Protobuf encoding timer | `ReusableNormalizer` pre-allocated `BytesMut` arena |
| **Total Ingress Latency** | $\le 105\ \mu\text{s}$ | End-to-end event timer | Zero dynamic heap allocation on datapath |
| **Memory Allocation** | **0 bytes** on datapath | Heap profiler / Valgrind | Static arena buffers for record borrowing & Protobuf serialization |
| **`INV-E06` (Observable Loss)** | 100% accountable | `kargus_drops` map polling | Non-zero drop counter delta logged immediately |
| **`P6.1` (Sequence Integrity)** | $s_{k+1} > s_k$ | Monotonic sequence assertion | In-order FIFO ring buffer consumption |

---

## 7. Defense-in-Depth Failure Modes & Mitigation Matrix

| Failure Mode | Root Cause | System Hazard | Mitigation Applied in Day 3 |
|---|---|---|---|
| **`BPF_RB_NO_WAKEUP` Race** | Event submitted with `BPF_RB_NO_WAKEUP` while userspace enters `epoll_wait` | Userspace hangs on empty queue; telemetry delayed | **Strict Invariant:** Kernel always passes `flags = 0` to `bpf_ringbuf_submit`, relying on native `waitqueue_active` check; userspace drains with `ring_buffer__consume()` until 0 before bounded 100ms `poll`. |
| **Darwin `SOCK_SEQPACKET` Failure** | macOS XNU kernel returns `EPROTOTYPE` on `AF_UNIX` `SOCK_SEQPACKET` | Host unit tests crash on macOS | **Option A:** Standardize on `SOCK_STREAM` with 4-byte big-endian framing across both Darwin and Linux. |
| **Heap Fragmentation / Allocator Lock** | `encode_to_vec()` creates dynamic heap allocations per event | Memory fragmentation, $L_{\text{norm}} > 50\ \mu\text{s}$ | **`ReusableNormalizer`:** Pre-allocates 64 KB `BytesMut` buffer; resets write head with `.clear()` (0 heap allocs). |
| **Ring Buffer Overflow** | Burst of 50,000 forks/sec overwhelms 4 MB buffer | Telemetry drop | BPF increments `kargus_drops`; userspace queries map, enters Degraded Assurance ($I_0$), logs drops. |
| **Corrupted Magic Byte** | Memory corruption or misaligned buffer | Deserialization crash | `from_bytes` validates `magic == 0x4B415247`; rejects without panic. |
| **Misaligned Pointer** | Ring buffer slice offset is not 64-byte aligned | CPU bus fault / UB | `from_bytes` verifies `ptr % 64 == 0` before reference creation. |
| **Fileless Payload (`memfd_create`)** | In-memory binary execution with no disk path | Evasion | `KARGUS_EXEC_FLAG_FILELESS` detected; normalizer flags fileless attack. |
| **Zone 2 Socket Disconnection** | `kargus-assess` restarted or crashed | Broker blocking | Non-blocking socket write (`MSG_DONTWAIT`); buffer queue with backpressure shedding. |

---

## 8. Automated Child Workload & Oracle Specification (`ENG-02-B04`)

To certify Phase ENG-02 completion, an automated test harness ([`tools/oracle/bpf_oracle.py`](file:///Users/arpit/projects/k-mesh/tools/oracle/bpf_oracle.py)) executes inside the Linux testbed:

1. **Launches `kargus-obs` daemon** in background with output redirected to an observation log.
2. **Executes three distinct canary child binaries** with unique arguments:
   - Canary 1: `/bin/date`
   - Canary 2: `/bin/echo "KARGUS_CANARY_TEST_SUITE"`
   - Canary 3: `/bin/uname -m`
3. **Flushes and terminates daemon** via `SIGTERM`.
4. **Evaluates Oracle Acceptance Predicate:**
   $$\boxed{\text{Verdict} = (\text{Matched} == 3) \land (\text{Missed} == 0) \land (\text{Drops} == 0)}$$

---

## 9. Definition of Done (DoD) for Day 3 / Week 3 Verification

- [x] Zero-copy `kargus-ebpf` crate implemented with dual-target compilation (Linux & mock).
- [x] `kargus-obs` daemon implemented with signal handling, JSON streaming, and drop reporting.
- [x] Phase ENG-03 Protobuf normalizer implemented with 5-point temporal coordinate binding.
- [x] UDS length-delimited IPC streaming to Zone 2 C++ core specified and verified.
- [x] Automated child workload oracle test passes with 100% detection and 0 drops.
- [x] Human Gating Protocol: Zero automated commits; all modifications remain unstaged for manual review.
