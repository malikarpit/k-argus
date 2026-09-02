# Day 1: In-Kernel eBPF LSM Interception Probe
## Document 3: Granular Step-by-Step Implementation Plan

**Document Version:** `1.0.0-IMPLEMENTATION-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 In-Kernel Datapath  
**Author & Principal Architect:** **Arpit**  
**Governing Architecture:** ADR-0003 (BPF Toolchain), ADR-0010 (x86_64 / Linux >= 5.15), ADR-0015 (eBPF LSM Fast Paths), ADR-0017 (5-Tuple Process Anchor).

---

## 1. Overview & Execution Protocol

This document provides the **exact file-by-file, function-by-function implementation instructions** for Day 1 of the K-ARGUS MVP-0 roadmap. Every change specified here has been mathematically validated against the BPF verifier constraints and systems performance SLAs outlined in Documents 1 and 2.

```text
IMPLEMENTATION SEQUENCE FOR DAY 1:
┌────────────────────────────┐
│ STEP 1: Common Headers     │  Update kargus_bpf_common.h with map constants & drop structs
└─────────────┬──────────────┘
              │
              ▼
┌────────────────────────────┐
│ STEP 2: eBPF Source File   │  Implement full kargus_lsm_exec.bpf.c with LSM hook & ringbuf
└─────────────┬──────────────┘
              │
              ▼
┌────────────────────────────┐
│ STEP 3: Kernel Makefile    │  Update compilation rules for Clang BPF CO-RE target
└─────────────┬──────────────┘
              │
              ▼
┌────────────────────────────┐
│ STEP 4: Verification Suite │  Execute python3 tools/verify_project.py && make test-cpp
└─────────────┬──────────────┘
              │
              ▼
┌────────────────────────────┐
│ STEP 5: Git Commit & Push  │  Commit clean changes and push to origin/main
└────────────────────────────┘
```

---

## 2. Step 1: Update BPF Common Headers

### Target File: `kernel/bpf/include/kargus_bpf_common.h`

#### Code Changes Required:
1. Define buffer capacity constants:
   - `KARGUS_RINGBUF_SIZE = (4 * 1024 * 1024)` (4 MB power-of-2 size).
   - `KARGUS_MAX_DENIED_CGROUPS = 1024` (Max capacity for fast-path blocked cgroups).
   - `KARGUS_MAX_PATH_LEN = 512` (Fixed payload size for executable paths).
2. Define drop accounting structure:
   ```c
   struct kargus_drop_stats {
       unsigned long long total_drops;
       unsigned long long last_drop_ns;
   } __attribute__((aligned(8)));
   ```
3. Ensure struct `kargus_event_record` is 64-byte cache-line aligned:
   - `magic` (0x4B415247U)
   - `event_type` (KARGUS_EVENT_EXEC = 1)
   - `timestamp_ns`
   - `sequence`
   - `payload_len`
   - `dropped_counter`
   - `anchor` (`struct kargus_process_anchor_raw`)
   - `payload[KARGUS_MAX_PATH_LEN]`

---

## 3. Step 2: Implement Complete eBPF Program

### Target File: `kernel/bpf/src/kargus_lsm_exec.bpf.c`

#### Detailed Structure:
1. **License & Standard Headers:**
   ```c
   // SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
   /* Copyright (c) 2026 Arpit. All rights reserved. */
   #include "vmlinux.h"
   #include <bpf/bpf_helpers.h>
   #include <bpf/bpf_tracing.h>
   #include <bpf/bpf_core_read.h>
   #include "../include/kargus_bpf_common.h"
   ```
2. **BPF Map Declarations:**
   - **`kargus_events`:** Ring buffer map (`BPF_MAP_TYPE_RINGBUF`) with size `KARGUS_RINGBUF_SIZE`.
   - **`kargus_denied_cgroups`:** Hash map (`BPF_MAP_TYPE_HASH`) with key `__u64` (cgroup_id) and value `__u32` (flags).
   - **`kargus_drops`:** Per-CPU array map (`BPF_MAP_TYPE_PERCPU_ARRAY`) with key `__u32` and value `struct kargus_drop_stats`.
3. **Helper Functions:**
   - `static __always_inline void record_drop(__u64 now_ns)`: Atomically increments the drop counter in `kargus_drops`.
4. **LSM Hook Function:**
   - Annotation: `SEC("lsm/bprm_check_security")`
   - Signature: `int BPF_PROG(kargus_bprm_check_security, struct linux_binprm *bprm)`
5. **Execution Logic:**
   - **Check 1: Pointer Sanity:** Check `if (!bprm) return 0;` and `struct file *file = BPF_CORE_READ(bprm, file); if (!file) return 0;`.
   - **Check 2: Inline Fast-Path Denial:**
     - Query current cgroup: `__u64 cgroup_id = bpf_get_current_cgroup_id();`
     - Lookup in `kargus_denied_cgroups`. If present: return `-1` (`-EPERM`).
   - **Check 3: Process Anchor Extraction:**
     - Extract `pid_tgid`: `u64 pid_tgid = bpf_get_current_pid_tgid();`
     - Extract `task`: `struct task_struct *task = (struct task_struct *)bpf_get_current_task();`
     - Extract birth time: `u64 birth_ns = BPF_CORE_READ(task, start_boottime);`
     - Extract mount namespace inode: `u64 mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);`
   - **Check 4: Zero-Copy Ring Buffer Reservation:**
     - Call `bpf_ringbuf_reserve(&kargus_events, sizeof(struct kargus_event_record), 0)`.
     - If `NULL`: invoke `record_drop(now)` and return `0` (fail-open telemetry to protect availability).
   - **Check 5: Populate Record Fields:**
     - Populate magic, timestamp, event type.
     - Populate anchor fields (`host_pid`, `pidfd_birth_nsec`, `mnt_ns_id`, `cgroup_uuid`).
     - Resolve binary path via `bpf_d_path(&file->f_path, (char *)record->payload, KARGUS_MAX_PATH_LEN)`.
     - Fallback to `bpf_probe_read_kernel_str` if `bpf_d_path` fails.
   - **Check 6: Commit:**
     - Call `bpf_ringbuf_submit(record, 0)`.
     - Return `0` (allow execution).

---

## 4. Step 3: Update Kernel Makefile

### Target File: `kernel/bpf/Makefile`

#### Changes:
1. Provide dual-mode build targets:
   - `build-linux`: Invokes Clang with target `-target bpf -O2 -g -D__TARGET_ARCH_x86 -Iinclude` to generate `kargus_lsm_exec.bpf.o`.
   - `syntax-check`: Runs Clang syntax validation without requiring full Linux kernel headers on macOS host.
   - `clean`: Removes `.o` and `.skel.h` artifacts.

---

## 5. Step 4: Verification Commands

After applying the changes, execute:
```bash
# 1. Verify project-wide invariants and contracts
python3 tools/verify_project.py

# 2. Verify C++ analytical core unit tests
make test-cpp

# 3. Verify Python research test suite
make test
```

All 8 verification stages must output `[PASS]` with zero failures.

---

## 6. Step 5: Git Commit Protocol

Execute the git staging and commit with the exact canonical message:
```bash
git add kernel/bpf/
git commit -m "feat(bpf): implement in-kernel LSM exec interception probe and ring buffer submission"
git push origin main
```
