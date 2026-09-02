# Day 1: In-Kernel eBPF LSM Interception Probe
## Document 2: Technical Work & Architecture Assessment Report

**Document Version:** `2.0.0-ENHANCED-WORK-REPORT`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 In-Kernel Datapath  
**Author & Principal Architect:** **Arpit**  
**Governing Architecture:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (x86_64 / Linux >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Fast Paths), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (5-Tuple Process Anchor), [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Reversible Containment Priority), [ADR-0025](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Transition-Centric Behavioral LSM Interception).

---

## 1. Executive Summary & Engineering Scope

This document establishes the technical assessment, component boundary specifications, memory layouts, and architectural verification criteria for **Day 1** of Project K-ARGUS. 

The primary objective of Day 1 is the engineering of the **Zone 0 In-Kernel Datapath**:
$$\text{Linux Kernel: } \texttt{security\_bprm\_check} \longrightarrow \texttt{kargus\_lsm\_exec.bpf.c} \longrightarrow \text{Lock-Free Ring Buffer } (\texttt{kargus\_events})$$

This datapath forms the root telemetry and synchronous fast-path containment anchor for the entire K-ARGUS architecture. All downstream components—including the Zone 1 Observation Broker (`kargus-obs`), the Zone 2 C++20 Analytical DAG Engine (`kargus-assess`), and the Zone 3 Policy Enforcement Point (`kargus-pep`)—depend directly on the cryptographic integrity and microsecond timeliness of the event records generated here.

---

## 2. Comprehensive Repository State & Gap Analysis

Prior to the execution of Day 1 implementation, an audit of the repository reveals the following structural baseline and gaps:

| File Path | Current State | Deficiencies & Gaps to Address |
|---|---|---|
| [`kernel/bpf/src/kargus_lsm_exec.bpf.c`](file:///Users/arpit/projects/k-mesh/kernel/bpf/src/kargus_lsm_exec.bpf.c) | Stub definition (`kargus_lsm_exec_hook_stub`) | Lacks BPF map declarations (`kargus_events`, `kargus_drops`, `kargus_denied_cgroups`). Lacks `SEC("lsm/bprm_check_security")` entrypoint. Lacks zero-copy `bpf_ringbuf_reserve` / `bpf_ringbuf_submit` pipeline. Lacks path resolution and 5-tuple extraction logic. |
| [`kernel/bpf/include/kargus_bpf_common.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_bpf_common.h) | Partial struct definitions | Contains `struct kargus_event_record`, but lacks buffer capacity constants (`KARGUS_RINGBUF_SIZE`, `KARGUS_MAX_DENIED_CGROUPS`), path length constants (`KARGUS_MAX_PATH_LEN`), and drop accounting definitions (`struct kargus_drop_stats`). |
| [`kernel/bpf/include/kargus_process_anchor.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_process_anchor.h) | Struct defined (`kargus_process_anchor_raw`) | Struct is complete and 8-byte aligned, but requires field validation helper macros and cross-language padding guarantees for Rust `#[repr(C)]` compatibility. |
| [`kernel/bpf/Makefile`](file:///Users/arpit/projects/k-mesh/kernel/bpf/Makefile) | Placeholder target | Lacks concrete Clang BPF CO-RE compilation rules, `-target bpf -O2` flags, BTF generation directives, and clean host syntax validation targets. |
| [`crates/kargus-ebpf/src/lib.rs`](file:///Users/arpit/projects/k-mesh/crates/kargus-ebpf/src/lib.rs) | Rust scaffold lib | Dependent on binary struct compatibility with `kargus_bpf_common.h` for deserializing raw ring buffer events. |

---

## 3. In-Kernel Memory Subsystem & Binary Wire Layout

### 3.1 Zone 0 $\to$ Zone 1 Memory Pipeline

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │ ZONE 0: IN-KERNEL eBPF (Day 1 Deliverable)                                             │
 │ • Attached to Linux LSM hook: bpf_lsm_bprm_check_security                              │
 │ • Fast-path inline denial via BPF Hash Map (kargus_denied_cgroups)                     │
 │ • Zero-copy reservation directly into kernel ring buffer                               │
 └─────────────────────────────────────────┬──────────────────────────────────────────────┘
                                           │
                                           │ BPF_MAP_TYPE_RINGBUF (kargus_events)
                                           │ Memory buffer: 4 MB (Power-of-2)
                                           │ Memory barrier: smp_wmb on commit
                                           ▼
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │ ZONE 1: OBSERVATION BROKER (Day 3 & 4 Hand-off)                                        │
 │ • crates/kargus-ebpf: Polls ring buffer via Aya / libbpf-rs                            │
 │ • crates/kargus-obs: Normalizes with HostBootUUID, packages DSSE in-toto               │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

### 3.2 Exact Byte-Level Memory Layout: `struct kargus_event_record`

To ensure zero struct divergence between Clang BPF C code and Rust `#[repr(C)]` bindings, the memory layout is strictly specified with 64-byte cache-line alignment:

```text
Byte Offset   Field Name           Type                           Size (Bytes)   Description
─────────────────────────────────────────────────────────────────────────────────────────────────────────────
0x00 - 0x03   magic                unsigned int                   4              Magic constant (0x4B415247 "KARG")
0x04 - 0x07   event_type           unsigned int                   4              Event type (1 = KARGUS_EVENT_EXEC)
0x08 - 0x0F   timestamp_ns         unsigned long long             8              Kernel monotonic timestamp (ns)
0x10 - 0x17   sequence             unsigned long long             8              Per-node monotonic sequence counter
0x18 - 0x1B   payload_len          unsigned int                   4              Actual bytes written in payload
0x1C - 0x1F   dropped_counter      unsigned int                   4              Snapshot of drop counter
─────────────────────────────────────────────────────────────────────────────────────────────────────────────
0x20 - 0x2F   anchor.host_boot_uuid unsigned char[16]             16             Host machine boot UUID
0x30 - 0x3F   anchor.cgroup_uuid   unsigned char[16]              16             cgroup v2 immutable UUID
0x40 - 0x47   anchor.pidfd_birth_ns unsigned long long            8              Process birth boottime (ns)
0x48 - 0x4B   anchor.host_pid      unsigned int                   4              Root namespace process PID
0x4C - 0x4F   anchor.reserved0     unsigned int                   4              Explicit padding for 8B alignment
0x50 - 0x57   anchor.mnt_ns_id     unsigned long long             8              Mount namespace inode number
─────────────────────────────────────────────────────────────────────────────────────────────────────────────
0x58 - 0x257  payload              unsigned char[512]             512            Resolved executable path (null-terminated)
0x258 - 0x27F _pad                 unsigned char[40]              40             Padding to 640-byte boundary (10 * 64B)
─────────────────────────────────────────────────────────────────────────────────────────────────────────────
TOTAL SIZE: 640 Bytes (0x280) — Perfectly divisible by 64 bytes (cache-line aligned).
```

---

## 4. Non-Compensatory SLAs & Invariant Enforcement

Every line of code authored for Day 1 must strictly enforce the non-compensatory architectural invariants defined in [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md) and [`specs/foundation/`](file:///Users/arpit/projects/k-mesh/specs/foundation/):

| Metric / Invariant | Threshold SLA | Verification Methodology | Architectural Constraint & Traceability |
|---|---|---|---|
| **$L_{\text{obs}}$ (Observation Latency)** | $\le 5\ \mu\text{s}$ | Hardware cycle counter / BPF micro-benchmark | Inline interception adds latency directly to every `execve` on the node. Sub-5μs latency is mandatory. Traceable to `ENG-02`, [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md). |
| **BPF Stack Budget** | $\le 512\text{ bytes}$ | Clang compiler check & BPF verifier log | Hard Linux kernel verifier ceiling. Exceeding 512B triggers immediate verifier rejection. All event records must use `bpf_ringbuf_reserve`. |
| **Inline Fast-Path Containment** | $\le 1.8\ \mu\text{s}$ | In-kernel hash map lookup latency | Blocked cgroups must be denied immediately (`-EPERM`) without userspace roundtrip. Traceable to [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md). |
| **Host CPU Overhead** | $\le 0.5\%$ | Linux `top` / `pidstat` under 5,000 forks/sec | Zero dynamic memory allocation on event datapath; lock-free atomic operations only. |
| **Silent Event Loss** | **0 events** | Per-CPU drop counter check (`kargus_drops`) | Saturated buffers must never silently discard events. Every drop increments `kargus_drops` and flags Degraded Assurance ($I_0$). |
| **TOCTOU Resilience (`INV-E01`)** | 100% immune | VFS dentry inspection | Intercepting after `do_open_execat` inspects the already opened kernel `struct file`. Immune to userspace pointer-swap attacks. |
| **Process Anchor (`ADR-0017`)** | 5-tuple complete | Event verification in Zone 1 | Eliminates PID rollover races by combining `HostBootUUID`, `cgroup_uuid`, `pidfd_birth_nsec`, `host_pid`, and `mnt_ns_id`. |
| **Fail-Open Telemetry Invariant** | Availability preserved | Ring buffer exhaustion fallback | If ring buffer is saturated, telemetry is dropped with accounting, but the kernel `execve` is permitted to avoid node-wide denial of service. |

---

## 5. Failure Modes & Defense-in-Depth Handling

### 5.1 Failure Mode 1: Ring Buffer Saturation (Burst Fork Load)
* **Root Cause:** A fork bomb or batch compile job spawns thousands of processes per second, overwhelming the 4 MB ring buffer before Zone 1 userspace poller processes them.
* **Kernel Behavior:** `bpf_ringbuf_reserve()` returns `NULL`.
* **Defense Mitigation:** The BPF program catches `record == NULL`, atomically increments the per-CPU drop counter in `kargus_drops`, and cleanly returns `0` (allow). It **never** panics or aborts the calling process due to monitoring exhaustion.

### 5.2 Failure Mode 2: NULL `bprm->file` Pointer
* **Root Cause:** Early kernel initialization or internal kernel worker invocations may invoke `security_bprm_check` with an unpopulated or transient `bprm->file`.
* **Kernel Behavior:** Dereferencing `bprm->file->f_path` causes a kernel null pointer dereference.
* **Defense Mitigation:** Explicit branch guard:
  ```c
  struct file *file = BPF_CORE_READ(bprm, file);
  if (!file) {
      return 0; // Permit kernel thread / internal worker execution
  }
  ```

### 5.3 Failure Mode 3: Truncated or Oversized Executable Paths
* **Root Cause:** Deeply nested directory structures or container mount namespaces with paths exceeding `KARGUS_MAX_PATH_LEN` (512 bytes).
* **Kernel Behavior:** `bpf_d_path` truncates the output or returns `-ENAMETOOLONG`.
* **Defense Mitigation:** The program explicitly bounds the string buffer, null-terminates the 512th byte, and records the actual length written in `record->payload_len`.

### 5.4 Failure Mode 4: Fileless Executables (`memfd_create`)
* **Root Cause:** Advanced malware allocates anonymous in-memory files via `memfd_create()` and invokes `fexecve()` without writing to disk.
* **Kernel Behavior:** `bpf_d_path` returns `/memfd:...` or fails with `-EINVAL` because there is no mount point in the VFS tree.
* **Defense Mitigation:** Upon detecting a negative return from `bpf_d_path`, the program falls back to `bpf_probe_read_kernel_str(record->payload, KARGUS_MAX_PATH_LEN, BPF_CORE_READ(bprm, filename))`. An in-memory indicator flag is raised to notify Zone 2 of a fileless dropper attempt ([ADR-0025](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md)).

### 5.5 Failure Mode 5: Host-to-Target Environment Disparity
* **Root Cause:** Primary developer workstation runs macOS (Darwin arm64) where Linux kernel headers (`vmlinux.h`, BPF LSM hooks) are not present natively.
* **Defense Mitigation:**
  1. Header portability guards in `kernel/bpf/include/` allow syntax checks and struct alignment validation on macOS host.
  2. Full Clang BPF CO-RE compilation and kernel verification are executed inside the local Linux Lima VM (`testbed/lima/kargus-vm.yaml`).

---

## 6. Definition of Done (DoD) & Human Verification Protocol

In strict adherence to repository engineering rules, Day 1 work is classified as **COMPLETE** only upon satisfaction of the following criteria:

1. **Header Definitions:** `kernel/bpf/include/kargus_bpf_common.h` and `kernel/bpf/include/kargus_process_anchor.h` define complete, cache-aligned (64-byte), padded structures compatible with Rust `#[repr(C)]`.
2. **BPF Implementation:** `kernel/bpf/src/kargus_lsm_exec.bpf.c` implements:
   - `kargus_events` (`BPF_MAP_TYPE_RINGBUF`).
   - `kargus_denied_cgroups` (`BPF_MAP_TYPE_HASH`).
   - `kargus_drops` (`BPF_MAP_TYPE_PERCPU_ARRAY`).
   - `SEC("lsm/bprm_check_security")` hook with process anchor extraction and `bpf_d_path` resolution.
3. **Build Target:** `kernel/bpf/Makefile` provides dual-mode build targets (`build-linux` and `syntax-check`).
4. **Verification Sanity:** `python3 tools/verify_project.py` passes with 100% compliance across all 8 verification stages.
5. **Human Review & Gated Commit Rule:**
   - **Zero Automated Commits:** Agents are strictly forbidden from executing `git commit` or `git push`.
   - **Human Architectural Verification:** Arpit personally reviews all modified files, examines `git diff`, validates struct alignments, and executes the commit manually.
