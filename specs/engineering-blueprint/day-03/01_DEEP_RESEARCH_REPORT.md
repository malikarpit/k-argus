# Day 3: Kernel-to-Userspace Ring Buffer Pipeline, Zero-Copy Ingress, and Typed Normalization
## Document 1: Deep Web & Systems Research Report

**Document Version:** `2.2.0-ULTIMATE-RESEARCH`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 / Zone 1 Ingress Boundary (`kernel/bpf` → `crates/kargus-ebpf` → `crates/kargus-obs`)  
**Author & Principal Architect:** **Arpit**  
**Target Milestone & Batches:** Phase ENG-02 (`ENG-02-B03`, `ENG-02-B04`) & Phase ENG-03 (Sprint 2, Week 3 — Normalization & Typed Contracts)  
**Governing Architecture:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Contract Schema & Signed Bytes), [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (IPC & Ring Buffer Transport), [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Process Topology Isolation), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Linux Target >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Interception vs Userspace Proxies), [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Confidentiality & Air-Gapped Reproducibility), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (5-Tuple Process Anchor).  
**Mathematical Invariants Enforced:** `INV-E01` (Source Identity), `INV-E02` (Target Identity), `INV-E03` (Temporal Bounding), `INV-E04` (Payload Integrity), `INV-E06` (Observable Loss), `INV-E07` (Bounded Memory Schema), `P6.1` (Monotonic Sequence Integrity).  
**Stagewise Latency Budget:** $L_{\text{obs}} \le 5\ \mu\text{s}$ (Kernel) + $L_{\text{read}} \le 50\ \mu\text{s}$ (Ring Buffer Poll) + $L_{\text{norm}} \le 50\ \mu\text{s}$ (Normalization). Total Ingress $L \le 105\ \mu\text{s}$.

---

## 1. Executive Research Summary

Following the completion of Day 1 (in-kernel LSM interception probe) and Day 2 (640-byte hardware-aligned cache architecture and canonical 5-tuple anchoring), **Day 3 / Week 3 addresses the transit and normalization boundary of the entire security architecture: the Kernel-to-Userspace Ring Buffer Bridge and the Ingress Normalization Pipeline.**

In distributed runtime security systems (e.g. Cilium, Tetragon, Falco), the boundary between the Linux kernel and userspace observability daemons is the most frequent site of operational failure:
1. **Event Dropping Under Bursty Churn:** If userspace cannot keep pace with kernel fork/exec rates, memory buffers saturate, dropping telemetry and blinding the analytical engine.
2. **Syscall Overhead in High-Frequency Polling:** Indiscriminately invoking `epoll_wait()` or `ring_buffer__poll()` on every event consumes $1\text{--}2\ \mu\text{s}$ per syscall, destroying microsecond latency targets.
3. **Memory Copy Overhead & CPU Cache Thrashing:** Copying records between kernel buffers and userspace dynamic heaps introduces memory allocations that trigger garbage collection and cache thrashing.
4. **Undefined Behavior & Alignment Faults:** Reinterpreting raw memory bytes emitted across an asynchronous ring buffer boundary without strict 64-byte pointer alignment validation causes memory corruption or hardware bus faults.
5. **False Observability & Silent Drops:** Systems that fail to observe, count, and report dropped records violate **`INV-E06`** and present a false sense of security during adversarial denial-of-service attacks.
6. **Provenance Loss During Normalization:** Raw kernel integer IDs (e.g., 64-bit `cgroup_id`) must be enriched into globally verifiable 128-bit identifiers (`cgroup_uuid`, `HostBootUUID`) and bound to a 5-point temporal coordinate without discarding kernel timestamps.

This research document analyzes the kernel internals of `BPF_MAP_TYPE_RINGBUF` in [`kernel/bpf/ringbuf.c`](https://elixir.bootlin.com/linux/v6.8/source/kernel/bpf/ringbuf.c), libbpf memory mapping, zero-copy Rust FFI deserialization, hybrid busy-poll/epoll mechanics, Protobuf wire framing, and automated oracle verification to establish the technical foundation for **Phase ENG-02** (`ENG-02-B03`, `ENG-02-B04`) and **Phase ENG-03** (Sprint 2, Week 3).

---

## 2. In-Depth Systems Mechanics of `BPF_MAP_TYPE_RINGBUF`

Historically, eBPF telemetry relied on `BPF_MAP_TYPE_PERF_EVENT_ARRAY`. In modern kernels ($\ge 5.8$, standard in $\ge 5.15$ LTS), `BPF_MAP_TYPE_RINGBUF` replaces the perf buffer and resolves its fundamental limitations.

### 2.1 The Perf Event Buffer vs BPF Ring Buffer Architecture

| Architectural Dimension | `BPF_MAP_TYPE_PERF_EVENT_ARRAY` | `BPF_MAP_TYPE_RINGBUF` (K-ARGUS Standard) |
|---|---|---|
| **Memory Allocation** | Per-CPU buffers ($N_{\text{CPUs}} \times \text{Size}$). High memory footprint ($128 \text{ CPUs} \times 4\text{MB} = 512\text{MB}$). | **Single global circular buffer** (e.g. 4 MB total) shared dynamically across all cores. |
| **Buffer Utilization** | Highly uneven. Core 0 (idle) has empty buffer; Core 12 (busy build) overflows and drops events. | **Unified FIFO absorption.** All cores write to the shared arena, eliminating per-core fragmentation. |
| **Event Ordering** | **Non-deterministic.** Events emitted by different cores must be manually sorted in userspace by timestamp. | **Strictly ordered.** Single sequential submission order guaranteed by release-consistency atomics. |
| **Memory Copying** | Two copies: kernel memory $\to$ per-CPU ring $\to$ userspace buffer. | **Zero-copy reserve:** BPF probe writes directly into shared memory mapped to userspace. |
| **Notification Overhead** | Signals userspace epoll on every sample or fixed batch size. | Adaptive wake-up signaling (only signals when consumer is sleeping or buffer exceeds watermark). |

### 2.2 The Linux Ring Buffer Virtual Memory Double-Mapping Mechanism

The Linux kernel achieves zero-copy wrapping without split buffers through virtual memory double-mapping in [`kernel/bpf/ringbuf.c`](https://elixir.bootlin.com/linux/v6.8/source/kernel/bpf/ringbuf.c):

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

## 3. High-Throughput Ingestion: Busy-Poll vs Epoll Notification

A critical systems bottleneck in eBPF ingestion is the syscall overhead of event notification:
- **`ring_buffer__poll(rb, timeout)`:** Internally invokes `epoll_wait()`. Entering the kernel, waiting on the wait queue, and returning to userspace costs $\approx 1.5\ \mu\text{s}$ per call. If called for every individual event, the system maxes out at $\approx 500,000$ events/sec and consumes 100% CPU in syscall transitions.
- **`ring_buffer__consume(rb)`:** Directly checks `consumer_pos` vs `producer_pos` in memory-mapped pages without making a syscall. Drains all currently committed records with zero context-switch overhead.

### 3.1 The Hybrid Ingestion Engine (Tetragon/Hubble Standard)
To balance sub-microsecond latency under load with near-zero CPU consumption during idle periods, `kargus-ebpf` implements an adaptive hybrid polling loop:

```text
              ┌──────────────────────────────────────────────┐
              │             START INGESTION LOOP             │
              └──────────────────────┬───────────────────────┘
                                     │
                                     ▼
                      ┌──────────────────────────────┐
                      │    ring_buffer__consume()    │  ◄── Drains available records
                      └──────────────┬───────────────┘      in user space (0 syscalls)
                                     │
                       Samples Drained > 0 ?
                                    / \
                            YES    /   \   NO (Buffer Empty)
                            ┌─────┘     └──────┐
                            ▼                  ▼
              Process Batch & Repeat    ring_buffer__poll(timeout_ms)
              (Backpressure Active)     (Sleeps on epoll wait queue)
```

1. **Active Drain Phase:** When events are flowing, the consumer calls `ring_buffer__consume()`. It continues in a user-mode loop as long as samples are returned.
2. **Sleep Phase:** When `ring_buffer__consume()` returns 0 (ring buffer empty), it calls `ring_buffer__poll(&rb, timeout_ms)` with a short bounded timeout (e.g. `timeout_ms = 100`) as a fail-safe to sleep efficiently until the kernel issues an epoll wake-up notification.
3. **Adaptive Wake-Up in Kernel (The `BPF_RB_NO_WAKEUP` Race Condition):**
   - *Systems Mechanism:* In [`kernel/bpf/ringbuf.c`](https://elixir.bootlin.com/linux/v6.8/source/kernel/bpf/ringbuf.c), `bpf_ringbuf_submit(data, flags)` checks `!(flags & BPF_RB_NO_WAKEUP)` before calling `irq_work_queue(&rb->work)`.
   - *Race Hazard:* If userspace drains the ring buffer via `ring_buffer__consume()` and is in the process of calling `epoll_wait()`, an event submitted with `BPF_RB_NO_WAKEUP` will commit to data pages but suppress the wait-queue wake-up interrupt. Userspace will sleep on `epoll_wait()` until a subsequent event arrives without the flag or until the epoll timeout expires.
   - *Kernel Adaptive Notification:* When `flags = 0`, the Linux ring buffer already optimizes this path natively: the kernel checks `bpf_ringbuf_restore_record` and only queues an IRQ wake-up if the consumer is actually sleeping (`waitqueue_active`). If the userspace poller is actively looping in user mode, the kernel elides the wake-up automatically.
   - *Strict Kernel Invariant:* In `kernel/bpf/src/kargus_lsm_exec.bpf.c`, **always pass `0` to `bpf_ringbuf_submit`**:
     ```c
     /* Always pass flags = 0; rely on the kernel's native waitqueue check */
     bpf_ringbuf_submit(record, 0);
     ```
   - *Userspace Drain Discipline:* The userspace loop in `kargus-ebpf` must drain available records via `ring_buffer__consume()` until it returns 0, and only then execute `ring_buffer__poll(rb, timeout_ms)` with a bounded timeout (`timeout_ms = 100`).

---

## 4. Phase ENG-03 / Week 3: Ingress Normalization & Typed Contracts

Once a raw 640-byte `KargusEventRecord` ($O_0$) is consumed from the ring buffer, **Phase ENG-03 (Sprint 2, Week 3)** requires normalizing it into a strongly typed, versioned Protocol Buffers contract ($O_1$) conforming to [`proto/kargus/v1/observation.proto`](file:///Users/arpit/projects/k-mesh/proto/kargus/v1/observation.proto).

### 4.1 The 7-Stage Evidence Lifecycle Pipeline ([`01_Problem_1...`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md))
```text
  O_0 (Raw Kernel Record)       640 bytes in BPF ring buffer (kargus_event_record)
         │
         ▼
  O_1 (Normalized Observation)  Protobuf ObservationEvent with 5-point temporal coordinate
         │
         ▼
  O_2 (Signed Evidence Object)  in-toto compliant DSSE Envelope (Ed25519 + BLAKE3 digest)
         │
         ▼
  O_3 (Reconstructed State)     Paraconsistent 4-plane state with conflict mass
         │
         ▼
  O_4 (Action Proposal)         Counterfactual SCM consequence certificate (ZERO authority)
         │
         ▼
  O_5 (Capability Token)        10-tuple capability token with TTL ≤ 500ms
         │
         ▼
  O_6 (Audit Record)            Immutable append-only execution log
```

### 4.2 The 5-Point Temporal Coordinate ($\mathcal{T}$)
To prevent time-travel attacks and detect NTP drift, every normalized observation binds a 5-point temporal coordinate:
$$\boxed{\mathcal{T} = \langle t_e, \ t_o, \ t_r, \ t_p, \ t_v \rangle}$$
- $t_e$ (Event Occurrence): Monotonic nanoseconds at syscall entry.
- $t_o$ (Observation Capture): `record.timestamp_ns` stamped by `bpf_ktime_get_ns()`.
- $t_r$ (Broker Receive Time): Host boottime when `kargus-obs` consumes the record from the ring buffer.
- $t_p$ (Processing Time): Timestamp when Protobuf serialization completes.
- $t_v$ (Validity Deadline): $t_r + \text{TTL}$ (hard validity expiration, defaulting to 10 seconds).

### 4.3 Two-Stage Identifier Enrichment
In Zone 0, the kernel records raw integer primitives: `cgroup_id` (64-bit integer) and `host_pid`. During Phase ENG-03 normalization, `kargus-obs` enriches these into canonical identifiers:
1. **`HostBootUUID`:** Read once from `/proc/sys/kernel/random/boot_id` at daemon initialization, cached in memory, and formatted as an RFC 4122 UUID string.
2. **`cgroup_uuid`:** `kargus-obs` maintains an in-memory cache mapping `cgroup_id` to container Pod UIDs by monitoring Kubernetes cgroupfs paths (`/sys/fs/cgroup/kubepods.slice/.../pod<UUID>/`).
3. **`sha256_binary`:** Reads the executable file header directly from the resolved VFS path to produce a cryptographic binary hash.

### 4.4 Zero-Allocation Protobuf Serialization Arenas (`ReusableNormalizer`)

#### Systems Verification of the Heap Allocation Hazard
In high-throughput telemetry ingestion, the serialization step can easily become the primary CPU and latency bottleneck:
- Calling `event.encode_to_vec()` allocates a fresh heap `Vec<u8>` for every individual event.
- Under a burst of 5,000 forks/sec, 5,000 heap allocations and deallocations per second induce severe memory fragmentation, thread allocator lock contention (`ptmalloc` / `jemalloc`), and garbage collection or cache thrashing, easily exceeding the $L_{\text{norm}} \le 50\ \mu\text{s}$ latency ceiling.

#### Zero-Allocation Protobuf in Rust
The `prost::Message::encode` API accepts any buffer type implementing `bytes::BufMut`. A `bytes::BytesMut` buffer allocated upfront can be reused indefinitely across processing cycles:
- Calling `.clear()` resets the write pointer (`len = 0`) while keeping the underlying allocated heap capacity completely intact.
- An auxiliary frame buffer pre-allocated to $65,536 + 4$ bytes accommodates the 4-byte length prefix plus the maximum Protobuf payload permitted under `INV-E07` ($64\text{ KB}$).

```rust
use bytes::BytesMut;
use prost::Message;

pub struct ReusableNormalizer {
    encode_buf: BytesMut,
    frame_buf: Vec<u8>,
}

impl ReusableNormalizer {
    pub fn new() -> Self {
        Self {
            // Pre-allocate 64 KB capacity (INV-E07 upper bound)
            encode_buf: BytesMut::with_capacity(65536),
            frame_buf: Vec::with_capacity(65536 + 4),
        }
    }

    /// Serializes an ObservationEvent with zero heap allocations on the hot path
    pub fn serialize_framed(&mut self, event: &ObservationEvent) -> Result<&[u8], prost::EncodeError> {
        self.encode_buf.clear();
        event.encode(&mut self.encode_buf)?;

        let payload_len = self.encode_buf.len() as u32;
        self.frame_buf.clear();
        self.frame_buf.extend_from_slice(&payload_len.to_be_bytes());
        self.frame_buf.extend_from_slice(&self.encode_buf);

        Ok(&self.frame_buf)
    }
}
```

**Outcome:** The memory for both Protobuf serialization and length-prefix framing is allocated exactly once at daemon startup, guaranteeing **0 heap allocations on the ingestion datapath**.

---

## 5. IPC Streaming Architecture to Zone 2 C++ Analytical Core

Following normalization, `kargus-obs` (Rust) streams serialized `ObservationEvent` messages to `kargus-assess` (C++20 Analytical DAG Engine) across a secure, unprivileged local IPC channel ([ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md)).

```text
┌──────────────────────────────────────┐                ┌──────────────────────────────────────┐
│  ZONE 1: OBSERVATION BROKER (Rust)   │                │  ZONE 2: ANALYTICAL ENGINE (C++20)   │
│  • kargus-obs daemon                 │                │  • kargus-assess daemon              │
│  • UID: 10001 (CAP_BPF)              │                │  • UID: 65534 (nobody, seccomp)      │
└──────────────────┬───────────────────┘                └──────────────────▲───────────────────┘
                   │                                                       │
                   │ Uniform 4-Byte Length-Delimited Protobuf Streaming    │
                   │ Unix Domain Socket (/run/kargus/assess.sock)          │
                   └───────────────────────────────────────────────────────┘
```

### 5.1 Transport Selection & Darwin Syscall Verification

#### Systems Verification of macOS / Darwin Syscall Restriction
- **Darwin Syscall Restriction:** The macOS XNU kernel does not implement `SOCK_SEQPACKET` for the `AF_UNIX` address family. Calling `socket(AF_UNIX, SOCK_SEQPACKET, 0)` on macOS fails immediately with `EPROTOTYPE` (41: *Protocol wrong type for socket*) or `EOPNOTSUPP`.
- **Linux Target:** Linux has natively supported `AF_UNIX` with `SOCK_SEQPACKET` since 2.6.4, preserving atomic record boundaries without manual framing.

#### Architectural Evaluation of Transport Solutions
To maintain 100% local testability on macOS host development while achieving peak performance on Linux:

1. **Option A: Uniform 4-Byte Length-Delimited Framing Across Platforms (ACCEPTED STANDARD):**
   - Standardize on `SOCK_STREAM` with a 4-byte big-endian length prefix for both Linux and macOS:
     $$\boxed{ [4\text{-byte big-endian } \text{payload\_len } (\text{u32})] \mathbin{\Vert} [\text{Protobuf bytes } (N \le 65536)] }$$
   - Eliminates OS-divergent code paths between Darwin and Linux.
   - Matches Google Protobuf's standard streaming convention.
   - Ensures that C++ deserialization tests in `services/kargus-assess` and Rust serialization tests in `crates/kargus-obs` exercise the **exact same wire framing** on both macOS and the Linux VM.
2. **Option B: Target-Conditional Transport (REJECTED FOR DAY 3):**
   - Using `#[cfg(target_os = "linux")] UnixSeqPacketStream` and `#[cfg(not(target_os = "linux"))] FramedStream<UnixStream>` causes divergence in wire framing testing, masking framing edge cases until deployment to Linux.

**Standard Adopted:** Project K-ARGUS Phase ENG-02 and ENG-03 uniformly adopt **Option A** for local IPC streaming.

---

## 6. Industry Comparative Benchmark: Cilium, Tetragon & Falco

| Dimension | K-ARGUS (Day 3 / Week 3) | Cilium Tetragon | Falco (Modern Driver) |
|---|---|---|---|
| **Ring Buffer Extraction** | Zero-copy `libbpf` C shim + `KargusEventRecord::from_bytes` | Cgo / libbpf-go ringbuffer reader | Userspace ringbuffer consumer thread in `sinsp` |
| **Polling Mechanism** | **Hybrid:** `ring_buffer__consume()` tight loop + `ring_buffer__poll()` epoll fallback | Event buffer reader with adaptive polling | Epoll on event file descriptors |
| **Drop Accounting** | Active per-CPU `kargus_drops` map query + in-record snapshot (`INV-E06`) | Prometheus counter metrics (`tetragon_ringbuf_drops_total`) | Userspace drop counters in `scap` stats |
| **Wire Schema** | Protobuf v3 with 5-point temporal coordinate (`O1`) | gRPC Protobuf (`tetragon.GetEventsResponse`) | Custom JSON / gRPC protobuf events |
| **Process Lineage** | Direct `real_parent` extraction + Zone 2 C++ DAG | `exec_map` LRU hash map + fallback | Userspace thread table (`sinsp_threadinfo`) |
| **IPC Isolation** | UDS uniform 4-byte framed `SOCK_STREAM` between dropped-cap broker and `nobody` C++ | In-process gRPC server / export stream | In-process rule engine or Unix socket export |

---

## 7. Research Conclusions & Key Directives for Day 3 / Week 3

1. **Zero-Copy Borrowing:** Never copy the 640-byte record into an intermediate heap buffer. The callback borrows directly from the memory-mapped virtual ring page.
2. **Hybrid Polling Discipline & Kernel Flags = 0 Invariant:** In the kernel probe, always pass `flags = 0` to `bpf_ringbuf_submit()` to rely on adaptive `waitqueue_active` checks and eliminate the `BPF_RB_NO_WAKEUP` race condition. In userspace, drain with `ring_buffer__consume()` until 0 before falling back to `ring_buffer__poll(rb, 100)`.
3. **Zero-Allocation Normalizer Arena (`ReusableNormalizer`):** Pre-allocate 64 KB `bytes::BytesMut` buffer and framing buffer at startup to guarantee 0 dynamic heap allocations on the ingestion datapath.
4. **Uniform 4-Byte Wire Framing (Option A):** Standardize on `SOCK_STREAM` with 4-byte big-endian length prefix across both Darwin host development and Linux production containers to guarantee 100% test parity and eliminate Darwin `EPROTOTYPE` syscall failures.
5. **Observable Event Loss:** Enforce `INV-E06` by actively querying `kargus_drops` and logging drops without latency penalties.
6. **Protobuf Contract Compliance:** Implement Phase ENG-03 normalizer mapping raw records into `proto/kargus/v1/observation.proto` with complete 5-point temporal coordinate binding ($\mathcal{T}$).
7. **Deterministic Oracle Validation:** Provide an automated canary workload test verifying 100% detection rate and zero missed events.
