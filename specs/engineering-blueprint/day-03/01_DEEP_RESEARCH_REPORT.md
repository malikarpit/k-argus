# Day 3: Kernel-to-Userspace Ring Buffer Pipeline, Memory-Mapped Event Polling, and Zero-Copy Deserialization
## Document 1: Deep Web & Systems Research Report

**Document Version:** `2.1.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 / Zone 1 Ingress Boundary (`kernel/bpf` → `crates/kargus-ebpf` → `crates/kargus-obs`)  
**Author & Principal Architect:** **Arpit**  
**Governing Architecture:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC & Ring Buffer Transport), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Topology Isolation), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Linux Target >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Interception vs Userspace Proxies), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Confidentiality & Air-Gapped Reproducibility), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (5-Tuple Process Anchor).  
**Mathematical Invariants Enforced:** `INV-E01` (Source Identity), `INV-E02` (Target Identity), `INV-E06` (Observable Loss), `INV-E07` (Bounded Memory Schema), `P6.1` (Monotonic Sequence Integrity).  
**Stagewise Latency Budget:** $L_{\text{obs}} \le 5\ \mu\text{s}$ (Kernel) + $L_{\text{read}} \le 50\ \mu\text{s}$ (Ring Buffer Userspace Poll). Total $L \le 55\ \mu\text{s}$.

---

## 1. Executive Research Summary

Following the completion of Day 1 (in-kernel LSM probe implementation) and Day 2 (hardware-aligned memory layout certification and isolated Linux VM provisioning), **Day 3 addresses the critical transit boundary of the entire security architecture: the Kernel-to-Userspace Ring Buffer Bridge.**

In high-throughput distributed security architectures (e.g. Cilium, Tetragon, Falco), the boundary between the Linux kernel and userspace observability daemons is the single most common failure point for:
1. **Event Dropping Under Bursty Churn:** If userspace cannot keep pace with kernel fork/exec rates, buffers saturate, dropping telemetry and blinding the analytical engine.
2. **Memory Copy Overhead & CPU Cache Thrashing:** Copying records between kernel buffers and userspace dynamic heaps introduces memory allocations that destroy sub-microsecond latency guarantees.
3. **Undefined Behavior & Alignment Faults:** Reinterpreting raw memory bytes emitted across an asynchronous ring buffer boundary without strict pointer alignment validation triggers memory safety violations.
4. **False Observability:** Systems that fail to observe, count, and report dropped records violate **`INV-E06`** and present a false sense of security during adversarial denial-of-service attacks.

Day 3 investigates the deep Linux kernel mechanics of `BPF_MAP_TYPE_RINGBUF`, libbpf memory mapping, zero-copy Rust FFI deserialization, drop counter monitoring, and automated oracle verification to establish a hardened foundation for Phase **ENG-02** (`ENG-02-B03` and `ENG-02-B04`).

---

## 2. In-Depth Systems Mechanics of `BPF_MAP_TYPE_RINGBUF`

Historically, eBPF telemetry relied on `BPF_MAP_TYPE_PERF_EVENT_ARRAY`. In modern kernels ($\ge 5.8$), `BPF_MAP_TYPE_RINGBUF` replaces the perf buffer and resolves its fundamental limitations.

### 2.1 The Perf Event Buffer vs BPF Ring Buffer Architecture

| Architectural Dimension | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` | `BPF_MAP_TYPE_RINGBUF` (K-ARGUS Standard) |
|---|---|---|
| **Memory Allocation** | Per-CPU buffers ($N_{\text{CPUs}} \times \text{Size}$). High memory footprint ($128 \text{ CPUs} \times 4\text{MB} = 512\text{MB}$). | **Single global circular buffer** (e.g. 4 MB total) shared across all cores. |
| **Buffer Utilization** | Highly uneven. Core 0 (idle) has empty buffer; Core 12 (busy build) overflows and drops events. | **Unified FIFO absorption.** All cores write to the shared arena, eliminating per-core fragmentation. |
| **Event Ordering** | **Non-deterministic.** Events emitted by different cores must be manually sorted in userspace by timestamp. | **Naturally ordered.** Single sequential submission order guaranteed by release-consistency atomics. |
| **Memory Copying** | Two copies: kernel memory $\to$ per-CPU ring $\to$ userspace buffer. | **Zero-copy reserve:** BPF probe writes directly into shared memory mapped to userspace. |
| **Notification Overhead** | Signals userspace epoll on every sample or fixed batch size. | Adaptive wake-up signaling (only signals when consumer is sleeping or buffer exceeds watermark). |

### 2.2 The Linux Ring Buffer Virtual Memory Double-Mapping Mechanism

The Linux kernel achieves zero-copy wrapping without split buffers through an ingenious virtual memory architecture in [`kernel/bpf/ringbuf.c`](https://elixir.bootlin.com/linux/v6.8/source/kernel/bpf/ringbuf.c):

1. **Page Layout:**
   - For a ring buffer of size $2^k$ bytes (e.g., $4\text{ MB} = 1024$ pages of $4\text{ KB}$):
   - **Page -2 (Consumer Page):** Contains the 64-bit `consumer_pos` counter (read/written by userspace, read by kernel).
   - **Page -1 (Producer Page):** Contains the 64-bit `producer_pos` counter (written by kernel, read by userspace).
   - **Data Pages ($2 \times N$ pages):** The kernel allocates $N$ physical data pages and maps them **twice sequentially** in the process's virtual address space:
     $$\text{VM Range} = [\text{Page } 0 \dots \text{Page } N-1] \mathbin{\Vert} [\text{Page } 0 \dots \text{Page } N-1]$$

```text
Virtual Address Space:
┌─────────────────┬───────────────────────────────────┬───────────────────────────────────┐
│ Metadata Pages  │ Physical Data Pages (0 to N-1)    │ Duplicate Virtual Mapping (0..N-1)│
│ [Consumer/Prod] │ [Page 0] [Page 1] ... [Page N-1]  │ [Page 0] [Page 1] ... [Page N-1]  │
└─────────────────┴───────────────────────────────────┴───────────────────────────────────┘
                  ▲                                   ▲
                  └──────── Both Virtual Ranges ──────┴── Point to the SAME Physical Pages!
```

2. **Elimination of Boundary Wrapping Logic:**
   - In standard circular buffers, if an event begins near the end of the buffer (e.g., at byte $4,194,200$ of a $4\text{MB}$ buffer) and spans 640 bytes, it wraps past the end. Traditional code must split the record into two non-contiguous memory slices or perform an intermediate copy.
   - **Kernel Double-Mapping:** Because the virtual pages immediately following `Page N-1` map back to `Page 0`, any 640-byte record that crosses the boundary resides in **completely contiguous virtual memory**.
   - **Zero-Copy Implication for Rust:** `ring_buffer__poll` delivers a raw, contiguous memory pointer `*const u8` that Rust can immediately borrow as `&[u8; 640]` with **zero split assembly and zero memory reallocation**.

### 2.3 Record Header & Protocol Flags
Every record inside the data pages is prefixed by an 8-byte kernel header:
```text
Bit 63                                              Bit 32 Bit 31 Bit 30 Bit 29           Bit 0
┌─────────────────────────────────────────────────────────┬──────┬──────┬─────────────────────┐
│                       Reserved                          │ BUSY │ DISC │ Length (0 to 2^30-1)│
└─────────────────────────────────────────────────────────┴──────┴──────┴─────────────────────┘
```
- **Length (Bits 0–29):** Rounded up to 8-byte alignment.
- **Bit 31 (`BPF_RINGBUF_BUSY_BIT`):** Set while the BPF program is reserving and writing data. Userspace ignores records with this bit set.
- **Bit 30 (`BPF_RINGBUF_DISCARD_BIT`):** Set if the BPF program called `bpf_ringbuf_discard()`. Userspace automatically skips over discarded records without passing them to the consumer callback.

---

## 3. Userspace Ingestion Engine: `libbpf` C ABI vs Rust FFI

### 3.1 The C API Surface (`<bpf/libbpf.h>`)
In userspace, `libbpf` provides the canonical C API for ring buffer management:
```c
struct ring_buffer;
typedef int (*ring_buffer_sample_fn)(void *ctx, void *data, size_t size);

struct ring_buffer *ring_buffer__new(int map_fd, ring_buffer_sample_fn sample_cb, void *ctx, const struct ring_buffer_opts *opts);
int ring_buffer__poll(struct ring_buffer *rb, int timeout_ms);
int ring_buffer__consume(struct ring_buffer *rb);
void ring_buffer__free(struct ring_buffer *rb);
```

### 3.2 Bridging libbpf into Safe Rust (`crates/kargus-ebpf`)
When bridging C `ring_buffer__poll` into Rust:
1. **Trampoline Callback Architecture:**
   - C requires an `extern "C" fn(ctx: *mut c_void, data: *mut c_void, size: size_t) -> c_int`.
   - The Rust wrapper passes a trait object or closure pointer as `ctx`.
   - The trampoline converts `data` and `size` into a safe borrowed slice `&[u8]`:
     ```rust
     let slice = unsafe { std::slice::from_raw_parts(data as *const u8, size as usize) };
     ```
2. **Safe Deserialization via `KargusEventRecord::from_bytes`:**
   - In Day 2, we certified that `KargusEventRecord` requires:
     - `slice.len() >= 640`
     - Pointer alignment: `(ptr as usize) % 64 == 0` (hardware cache line boundary)
     - Magic number: `magic == 0x4B415247` (`KARG`)
   - If any validation fails, the callback logs a malformed record defect without aborting the polling loop.
3. **Panic Safety Across FFI (`extern "C"`):**
   - Unwinding across an FFI boundary (`extern "C"`) is undefined behavior in Rust and causes immediate process abort.
   - All Rust trampoline logic must be wrapped in `std::panic::catch_unwind` or guaranteed panic-free.

---

## 4. Drop Counter Observability & Invariant `INV-E06`

### 4.1 The Observability Requirement
Core Problem 1 and ADR-0004 mandate:
$$\boxed{ \text{INV-E06}: \quad \text{Event Loss is Strictly Observable} }$$
Under no circumstance may the system drop records silently. An attacker attempting to evade detection by flooding the system with synthetic forks must be actively detected via observable drop counters.

### 4.2 Dual-Layer Drop Accounting in K-ARGUS
Day 3 implements a dual-layer drop detection model:

```text
Layer 1: In-Record Drop Snapshots
  Each successfully committed KargusEventRecord contains a snapshot
  of the calling CPU's cumulative drops:
    record.dropped_counter = drops_on_current_cpu;
  Allows downstream Zone 2 DAG engines to detect that events were lost
  immediately preceding this execution!

Layer 2: Kernel Map Direct Polling
  The userspace daemon periodically queries the BPF_MAP_TYPE_PERCPU_ARRAY
  map (kargus_drops) directly:
    total_drops = sum(kargus_drops[cpu] for cpu in 0..num_cpus);
  Guarantees visibility into drops even when 100% of events are dropped!
```

---

## 5. Dual-Target Strategy: Linux Production vs macOS Mock

To adhere to the developer contract in [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md) and provide rapid local developer iteration:
- **On Linux (`target_os = "linux"`):** `kargus-ebpf` links against `libbpf` (`-lbpf`) and interacts directly with the Linux kernel ring buffer.
- **On macOS (`not(target_os = "linux")`):** `kargus-ebpf` compiles a high-fidelity synthetic mock generator that simulates the exact 640-byte byte stream, enabling unit testing of `kargus-obs` without spinning up the VM.

This dual-mode strategy ensures that `cargo check`, `cargo test`, and CI formatting run instantly on the host while real kernel execution is validated inside `kargus-vm`.
