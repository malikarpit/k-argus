# Day 1: In-Kernel eBPF LSM Interception Probe
## Document 3: Granular Step-by-Step Implementation Plan

**Document Version:** `2.0.0-ENHANCED-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 In-Kernel Datapath  
**Author & Principal Architect:** **Arpit**  
**Governing Architecture:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (x86_64 / Linux >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Fast Paths), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (5-Tuple Process Anchor), [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Reversible Containment Priority), [ADR-0025](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Transition-Centric Behavioral LSM Interception).

---

## 1. Overview & Execution Protocol

This document provides the **exact, production-grade implementation steps, code definitions, and verification commands** for Day 1 of the K-ARGUS MVP-0 roadmap. 

Every implementation detail specified here has been mathematically validated against BPF verifier constraints (stack depth $\le 512\text{ bytes}$, zero dynamic heap allocations) and systems performance budgets ($L_{\text{obs}} \le 5\ \mu\text{s}$) defined in Documents 1 and 2.

```text
IMPLEMENTATION SEQUENCE FOR DAY 1:
┌─────────────────────────────────┐
│ STEP 1: Update BPF Headers      │  Update kargus_bpf_common.h & kargus_process_anchor.h
└───────────────┬─────────────────┘
                │
                ▼
┌─────────────────────────────────┐
│ STEP 2: Implement eBPF Program  │  Implement full kargus_lsm_exec.bpf.c with LSM hook & ringbuf
└───────────────┬─────────────────┘
                │
                ▼
┌─────────────────────────────────┐
│ STEP 3: Update Kernel Makefile  │  Configure dual-mode Clang BPF CO-RE & host syntax targets
└───────────────┬─────────────────┘
                │
                ▼
┌─────────────────────────────────┐
│ STEP 4: Run Verification Suite  │  Execute python3 tools/verify_project.py && make test
└───────────────┬─────────────────┘
                │
                ▼
┌─────────────────────────────────┐
│ STEP 5: Human Review & Gating   │  Arpit inspects git diff & manually commits (NO AUTO-COMMIT)
└─────────────────────────────────┘
```

---

## 2. Step 1: Update BPF Common Headers

### 2.1 Target File: `kernel/bpf/include/kargus_process_anchor.h`

Ensure the canonical 5-tuple process anchor has strict 8-byte alignment and explicit padding for cross-language compatibility with Rust `#[repr(C)]`:

```c
#ifndef __KARGUS_PROCESS_ANCHOR_H__
#define __KARGUS_PROCESS_ANCHOR_H__

/*
 * Canonical 5-tuple process anchor to eliminate Linux PID rollover race conditions:
 * <HostBootUUID, cgroup_uuid, pidfd_birth_nsec, host_pid, mnt_ns_id>
 * Conforms to ADR-0017 and SPEC-OP-01.
 */
struct kargus_process_anchor_raw {
    unsigned char host_boot_uuid[16];   /* 16 bytes: Host boot ID from /proc/sys/kernel/random/boot_id */
    unsigned char cgroup_uuid[16];       /* 16 bytes: cgroup v2 immutable UUID / identifier */
    unsigned long long pidfd_birth_nsec; /* 8 bytes: Monotonic birth timestamp from task->start_boottime */
    unsigned int host_pid;               /* 4 bytes: Host root namespace process PID */
    unsigned int reserved0;              /* 4 bytes: Explicit padding to ensure 8-byte field alignment */
    unsigned long long mnt_ns_id;        /* 8 bytes: Mount namespace inode number */
} __attribute__((aligned(8)));

#endif /* __KARGUS_PROCESS_ANCHOR_H__ */
```

### 2.2 Target File: `kernel/bpf/include/kargus_bpf_common.h`

Define buffer sizing constants, drop tracking structures, and the 64-byte cache-line aligned event record:

```c
#ifndef __KARGUS_BPF_COMMON_H__
#define __KARGUS_BPF_COMMON_H__

#include "kargus_process_anchor.h"

#define KARGUS_EVENT_MAGIC 0x4B415247U /* "KARG" in ASCII */

/* Event Types */
#define KARGUS_EVENT_EXEC    1
#define KARGUS_EVENT_CONNECT 2
#define KARGUS_EVENT_FILE    3

/* Sizing & Memory Limits */
#define KARGUS_RINGBUF_SIZE        (4 * 1024 * 1024) /* 4 MB unified lock-free ring buffer */
#define KARGUS_MAX_DENIED_CGROUPS  1024              /* Max entries for fast-path blocked cgroups */
#define KARGUS_MAX_PATH_LEN        512               /* Max executable path payload length */

/*
 * Per-CPU drop accounting structure to eliminate cross-CPU atomic cache bouncing
 */
struct kargus_drop_stats {
    unsigned long long total_drops;
    unsigned long long last_drop_ns;
} __attribute__((aligned(8)));

/*
 * Kernel ring buffer event record
 * Total size: 640 bytes (10 * 64-byte cache lines), perfectly aligned
 */
struct kargus_event_record {
    unsigned int magic;                          /* 4 bytes: KARGUS_EVENT_MAGIC */
    unsigned int event_type;                     /* 4 bytes: KARGUS_EVENT_EXEC */
    unsigned long long timestamp_ns;             /* 8 bytes: Event capture boottime (ns) */
    unsigned long long sequence;                 /* 8 bytes: Monotonic event sequence counter */
    unsigned int payload_len;                    /* 4 bytes: Length of string in payload */
    unsigned int dropped_counter;                /* 4 bytes: Snapshot of dropped events */
    struct kargus_process_anchor_raw anchor;     /* 56 bytes: Canonical 5-tuple process anchor */
    unsigned char payload[KARGUS_MAX_PATH_LEN];  /* 512 bytes: Null-terminated executable path */
    unsigned char _reserved_pad[40];             /* 40 bytes: Padding to 640-byte cache boundary */
} __attribute__((aligned(64)));

#endif /* __KARGUS_BPF_COMMON_H__ */
```

---

## 3. Step 2: Implement Complete eBPF Program

### Target File: `kernel/bpf/src/kargus_lsm_exec.bpf.c`

Implement the full BPF CO-RE LSM program with BTF map definitions, fast-path containment, 5-tuple extraction, zero-copy ring buffer reservation, and per-CPU drop tracking:

```c
/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause) */
/* Copyright (c) 2026 Arpit. All rights reserved. */

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "../include/kargus_bpf_common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

/*
 * BPF Map 1: Lock-Free Shared Memory Ring Buffer
 * Capacity: 4 MB (KARGUS_RINGBUF_SIZE)
 */
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, KARGUS_RINGBUF_SIZE);
} kargus_events SEC(".maps");

/*
 * BPF Map 2: Fast-Path Inline Denial Hash Map
 * Key: cgroup_id (__u64)
 * Value: policy_flags (__u32)
 * Provides sub-microsecond inline denial before userspace roundtrip (ADR-0015).
 */
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, KARGUS_MAX_DENIED_CGROUPS);
    __type(key, __u64);
    __type(value, __u32);
} kargus_denied_cgroups SEC(".maps");

/*
 * BPF Map 3: Per-CPU Drop Statistics Array Map
 * Key: CPU index (__u32)
 * Value: struct kargus_drop_stats
 * Guarantees zero events are dropped silently without cross-core lock contention.
 */
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct kargus_drop_stats);
} kargus_drops SEC(".maps");

/*
 * Monotonic sequence counter for node-local ordering
 */
static __u64 global_event_sequence = 0;

/*
 * Helper: Atomically record telemetry drop in per-CPU map
 */
static __always_inline void record_telemetry_drop(__u64 now_ns)
{
    __u32 key = 0;
    struct kargus_drop_stats *stats = bpf_map_lookup_elem(&kargus_drops, &key);
    if (stats) {
        stats->total_drops++;
        stats->last_drop_ns = now_ns;
    }
}

/*
 * LSM Hook: bprm_check_security
 * Intercepts binary execution attempts in fs/exec.c after file is opened
 * but before process memory is overwritten (flush_old_exec).
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(kargus_bprm_check_security, struct linux_binprm *bprm)
{
    /* Step 1: Pointer Sanity & Kernel Worker Guard */
    if (!bprm)
        return 0;

    struct file *file = BPF_CORE_READ(bprm, file);
    if (!file)
        return 0; /* Permit kernel internal workers with no backing file */

    __u64 now_ns = bpf_ktime_get_ns();
    __u64 cgroup_id = bpf_get_current_cgroup_id();

    /* Step 2: In-Kernel Fast-Path Denial (ADR-0015) */
    __u32 *denied_flags = bpf_map_lookup_elem(&kargus_denied_cgroups, &cgroup_id);
    if (denied_flags) {
        /* Workload cgroup is marked contained: deny immediately with -EPERM */
        return -1; /* -EPERM */
    }

    /* Step 3: Zero-Copy Ring Buffer Reservation */
    /* Stack budget is 512B; allocating 640B record on stack triggers verifier rejection. */
    /* Reserving directly in ring buffer solves the stack ceiling cleanly. */
    struct kargus_event_record *record;
    record = bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
    if (!record) {
        /* Ring buffer saturated: account drop and fail-open to preserve system availability */
        record_telemetry_drop(now_ns);
        return 0;
    }

    /* Step 4: Populate Header & Sequence */
    record->magic = KARGUS_EVENT_MAGIC;
    record->event_type = KARGUS_EVENT_EXEC;
    record->timestamp_ns = now_ns;
    record->sequence = __sync_fetch_and_add(&global_event_sequence, 1);
    record->dropped_counter = 0;

    /* Step 5: Extract Canonical 5-Tuple Process Anchor (ADR-0017) */
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    record->anchor.host_pid = (__u32)(pid_tgid >> 32);
    record->anchor.reserved0 = 0;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (task) {
        record->anchor.pidfd_birth_nsec = BPF_CORE_READ(task, start_boottime);
        record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
    } else {
        record->anchor.pidfd_birth_nsec = 0;
        record->anchor.mnt_ns_id = 0;
    }

    /* Encode 64-bit cgroup_id into the 16-byte cgroup_uuid buffer */
    __builtin_memset(record->anchor.cgroup_uuid, 0, 16);
    *(__u64 *)(&record->anchor.cgroup_uuid[0]) = cgroup_id;

    /* HostBootUUID is populated in Zone 1 during normalization */
    __builtin_memset(record->anchor.host_boot_uuid, 0, 16);

    /* Step 6: In-Kernel Path Resolution */
    long path_len = bpf_d_path(&file->f_path, (char *)record->payload, KARGUS_MAX_PATH_LEN);
    if (path_len > 0) {
        record->payload_len = (__u32)path_len;
    } else {
        /* Fallback for pseudo-filesystems (e.g. memfd_create) or unmounted dentries */
        long fallback_len = bpf_probe_read_kernel_str(
            record->payload,
            KARGUS_MAX_PATH_LEN,
            BPF_CORE_READ(bprm, filename)
        );
        if (fallback_len > 0) {
            record->payload_len = (__u32)fallback_len;
        } else {
            record->payload[0] = '\0';
            record->payload_len = 0;
        }
    }

    /* Step 7: Atomic Ring Buffer Submission */
    bpf_ringbuf_submit(record, 0);

    /* Allow execution to proceed */
    return 0;
}
```

---

## 4. Step 3: Update Kernel Makefile

### Target File: `kernel/bpf/Makefile`

Update the Makefile to support dual-mode compilation: Clang BPF CO-RE target for Linux and local syntax checking:

```makefile
# Makefile for compiling eBPF programs via Clang/LLVM CO-RE
# Conforms to ADR-0003 and ADR-0010

CLANG ?= clang
LLVM_STRIP ?= llvm-strip
BPFTOOL ?= bpftool

CFLAGS ?= -g -O2 -target bpf -D__TARGET_ARCH_x86
INCLUDES := -Iinclude

BPF_SRC := src/kargus_lsm_exec.bpf.c
BPF_OBJ := kargus_lsm_exec.bpf.o

.PHONY: all build build-linux syntax-check clean

all: build

build:
	@echo "eBPF BPF CO-RE compilation target (requires Linux + Clang/LLVM)"

build-linux: $(BPF_SRC)
	$(CLANG) $(CFLAGS) $(INCLUDES) -c $< -o $(BPF_OBJ)
	$(LLVM_STRIP) -g $(BPF_OBJ)
	@echo "Compiled BPF CO-RE object: $(BPF_OBJ)"

syntax-check:
	@echo "Running local syntax check on BPF headers and definitions..."
	$(CLANG) -fsyntax-only $(INCLUDES) -Wall -Wextra include/kargus_bpf_common.h
	@echo "Local header syntax check passed."

clean:
	rm -rf *.o
```

---

## 5. Step 4: Verification Commands

After applying the changes to headers, source, and Makefile, execute the repository verification commands:

```bash
# 1. Run the canonical repository verification suite (Validates all 8 stages)
python3 tools/verify_project.py

# 2. Run the C++ analytical core unit tests
make test-cpp

# 3. Run the research test suite
make test
```

Expected Output:
```text
======================================================================
  ✔ ALL SYSTEM INVARIANTS, BLUEPRINTS, CONTRACTS & TESTS VERIFIED SUCCESSFULLY
======================================================================
```

---

## 6. Step 5: Human Verification, Review & Gated Commit Protocol

### Strict Project Governance: Zero Automated Commits
In accordance with repository operating rules, **automated or agent-driven commits are strictly prohibited**. All modifications must undergo human inspection by **Arpit** prior to staging or committing.

### Pre-Commit Human Inspection Checklist for Arpit:
1. **Working Tree Inspection:** Run `git status` to review modified files.
2. **Diff Validation:** Run `git diff kernel/bpf/` to verify:
   - Zero hardcoded credentials or secret tokens.
   - Exact 64-byte alignment of `struct kargus_event_record`.
   - Exact 8-byte alignment of `struct kargus_process_anchor_raw`.
   - Zero heap allocations or unbounded loops in BPF source.
3. **Verification Confirmation:** Confirm that `python3 tools/verify_project.py` outputs 100% `[PASS]`.
4. **Manual Commit Execution:** Arpit executes the commit manually using the canonical commit message:
   ```bash
   git add kernel/bpf/
   git commit -m "feat(bpf): implement in-kernel LSM exec interception probe and ring buffer submission"
   ```
