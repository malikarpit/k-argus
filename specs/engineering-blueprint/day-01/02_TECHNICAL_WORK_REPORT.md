# Day 1: In-Kernel eBPF LSM Interception Probe
## Document 2: Technical Work & Architecture Assessment Report

**Document Version:** `1.0.0-WORK-REPORT`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 In-Kernel Datapath  
**Author & Principal Architect:** **Arpit**  
**Governing Architecture:** ADR-0003 (BPF Toolchain), ADR-0010 (x86_64 / Linux >= 5.15), ADR-0015 (eBPF LSM Fast Paths), ADR-0017 (5-Tuple Process Anchor).

---

## 1. Current Repository State & Gap Analysis

An audit of the repository prior to Day 1 implementation reveals the following baseline:

| File Path | Current Status | Deficiencies / Gaps to Resolve |
|---|---|---|
| [`kernel/bpf/src/kargus_lsm_exec.bpf.c`](file:///Users/arpit/projects/k-mesh/kernel/bpf/src/kargus_lsm_exec.bpf.c) | Stub (`kargus_lsm_exec_hook_stub`) | No BPF map declarations; no `lsm/bprm_check_security` hook; no ring buffer reserve/submit logic; no telemetry extraction. |
| [`kernel/bpf/include/kargus_process_anchor.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_process_anchor.h) | Struct declared (`kargus_process_anchor_raw`) | Struct is complete and 8-byte aligned, but lacks helper macros for field validation. |
| [`kernel/bpf/include/kargus_bpf_common.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_bpf_common.h) | Struct declared (`kargus_event_record`) | Missing map configuration constants (`KARGUS_RINGBUF_SIZE`, `KARGUS_MAX_DENIED_ENTRIES`), drop tracking struct. |
| [`kernel/bpf/Makefile`](file:///Users/arpit/projects/k-mesh/kernel/bpf/Makefile) | Placeholder build target | Lacks concrete Clang BPF CO-RE compilation rules, target architecture flags, and BTF generation steps. |

---

## 2. Component Boundaries & Cross-Zone Handoffs

```text
 ┌────────────────────────────────────────────────────────────────────────────────┐
 │ ZONE 0: IN-KERNEL eBPF (Day 1 Focus)                                           │
 │ • Attached to Linux LSM hook: bpf_lsm_bprm_check_security                      │
 │ • Extracts 5-tuple anchor and executable path in <= 5 μs                       │
 │ • Enforces fast-path containment via kargus_denied_cgroups hash map            │
 └──────────────────────────────────────┬─────────────────────────────────────────┘
                                        │
                                        │ Lock-Free Shared Memory Ring Buffer
                                        │ BPF_MAP_TYPE_RINGBUF (kargus_events)
                                        │ Record: struct kargus_event_record (64B aligned)
                                        ▼
 ┌────────────────────────────────────────────────────────────────────────────────┐
 │ ZONE 1: OBSERVATION BROKER (Day 3 & 4 Hand-off)                                │
 │ • crates/kargus-ebpf: Polls ring buffer via Aya / libbpf-rs                    │
 │ • crates/kargus-obs: Normalizes with HostBootUUID, packages DSSE in-toto       │
 └────────────────────────────────────────────────────────────────────────────────┘
```

### Shared Memory Contract
* **Channel:** Linux kernel ring buffer (`BPF_MAP_TYPE_RINGBUF`).
* **Record Structure:** `struct kargus_event_record` (defined in `kargus_bpf_common.h`).
* **Memory Invariant:** Zero heap allocations; fixed upfront kernel memory ($4\text{ MB}$); producer/consumer indices synchronized via kernel memory barriers.

---

## 3. Non-Compensatory SLAs & Invariant Enforcement

Every line of code authored in Day 1 must strictly enforce the following non-compensatory invariants:

| Metric / Invariant | Threshold SLA | Justification & Architectural Constraint |
|---|---|---|
| **$L_{\text{obs}}$ (Observation Latency)** | $\le 5\ \mu\text{s}$ | Inline interception adds latency directly to every `execve` call on the node. Microsecond latency is mandatory to prevent system performance degradation. |
| **BPF Stack Budget** | $\le 512\text{ bytes}$ | Hard Linux kernel verifier ceiling. Exceeding 512 bytes triggers verifier rejection. All event records must be reserved directly in the ring buffer. |
| **Host CPU Overhead** | $\le 0.5\%$ | Nominal monitoring overhead must remain negligible under high exec churn. |
| **Silent Event Loss** | **0 events** | Saturated buffers must never silently discard telemetry. Every drop must be accounted for via an atomic counter in `kargus_drops`. |
| **`INV-E01` (Tamper Evidence)** | Immutable in VFS | Memory submitted to the ring buffer is marked read-only to userspace; userspace cannot corrupt in-flight kernel buffers. |
| **`ADR-0017` (Process Anchor)** | 5-tuple complete | Event must carry `pidfd_birth_nsec` from `task->start_boottime` and `mnt_ns_id` to eliminate PID rollover race conditions. |

---

## 4. Failure Modes & Defense-in-Depth Handling

### 4.1 Failure Mode 1: Ring Buffer Saturation (Burst Load)
* **Hazard:** A fork bomb or rapid container launch saturates the 4 MB ring buffer before the Zone 1 userspace poller wakes up.
* **Kernel Behavior:** `bpf_ringbuf_reserve()` returns `NULL`.
* **Mitigation:** The BPF program must immediately catch `record == NULL`, increment the per-CPU `dropped_counter`, and return `0`. It must **never** attempt to block or panic the kernel.

### 4.2 Failure Mode 2: NULL `bprm->file` Pointer
* **Hazard:** Early exec preparation steps or kernel thread executions may invoke `bprm_check_security` before `bprm->file` is fully populated.
* **Kernel Behavior:** Dereferencing `bprm->file->f_path` will cause a null pointer dereference.
* **Mitigation:** Explicit branch:
  ```c
  if (!bprm->file) {
      return 0; // Permit kernel thread / internal execution
  }
  ```

### 4.3 Failure Mode 3: Development Host vs Kernel Target Disparity
* **Hazard:** Development occurs on macOS (Darwin arm64) where Linux kernel headers (`vmlinux.h`, BPF LSM) are absent natively.
* **Mitigation:** 
  1. Header dual-mode guards: Provide clean struct definitions and stubs that compile cleanly on macOS host tools (`tools/verify_project.py`).
  2. Isolated VM Execution: Full Clang BPF CO-RE bytecode compilation and LSM attachment execute inside the local Linux Lima VM (`testbed/lima/kargus-vm.yaml`).

---

## 5. Definition of Done (DoD) for Day 1

Work on Day 1 is formally classified as **DONE** only when:
1. `kernel/bpf/include/kargus_bpf_common.h` is updated with complete BPF map definitions, event constants, and drop counter structures.
2. `kernel/bpf/src/kargus_lsm_exec.bpf.c` is fully implemented with:
   - `kargus_events` ring buffer map.
   - `kargus_drops` drop counter map.
   - `kargus_denied_cgroups` fast-path denial map.
   - `SEC("lsm/bprm_check_security")` hook extracting process anchor and binary path.
   - Zero-copy ring buffer reservation and submission.
3. `kernel/bpf/Makefile` contains rules for compiling BPF CO-RE objects using Clang.
4. `python3 tools/verify_project.py` passes with 100% compliance.
5. All changes are staged, committed, and pushed to `origin/main` with clean commit messages.
