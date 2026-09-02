# Day 2: 5-Tuple Canonical Process Anchoring & Lifecycle Linking
## Document 3: Step-by-Step Implementation & Verification Plan

**Document Version:** `2.1.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Component:** Zone 0 In-Kernel Datapath  
**Author & Principal Architect:** **Arpit**  
**Target Roadmap Batch:** ENG-02-B01 & ENG-02-B02 (Phase ENG-02: eBPF Observation)  
**Governing Architecture:** [ADR-0003](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (BPF Toolchain), [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Linux >= 5.15 LTS), [ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (eBPF LSM Fast Paths), [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (5-Tuple Process Anchor), [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Target PEP Sovereignty), [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Reversible Containment Priority), [ADR-0025](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) (Transition-Centric Behavioral LSM Interception).

---

## 1. Executive Implementation Overview

The objective of **Day 2** is to implement, harden, and verify the **Canonical 5-Tuple Process Anchor** and **In-Kernel Lifecycle Linking Infrastructure** in Linux Zone 0. This implementation eliminates PID recycling race conditions, defeats TOCTOU actuation vulnerabilities, and produces cryptographically verifiable process identity events for downstream ingestion by Zone 1 (`kargus-obs`) and Zone 2 (`kargus-assess`).

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              DAY 2 IMPLEMENTATION SCOPE                                │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Header Hardening: kargus_process_anchor.h & kargus_bpf_common.h                     │
│    • 56-byte kargus_process_anchor_raw (8-byte aligned, packed)                        │
│    • 640-byte kargus_event_record (64-byte aligned, exactly 10 cache lines)            │
│    • Static assertions (_Static_assert) enforcing exact struct sizes at compile time   │
│                                                                                        │
│ 2. Kernel Probe Expansion: kargus_lsm_exec.bpf.c                                       │
│    • Extract host_pid, pidfd_birth_nsec, mnt_ns_id, cgroup_id via BPF CO-RE            │
│    • Extract parent PID (ppid) via BPF_CORE_READ(task, real_parent, tgid)              │
│    • Extract task credentials (uid, gid) and task name (comm[16])                      │
│    • Snapshot calling CPU drop counter from kargus_drops array                          │
│    • Detect fileless memfd_create execution and set KARGUS_EXEC_FLAG_FILELESS          │
│    • Enforce explicit boundary null-termination at payload[511] = '\0'                 │
│                                                                                        │
│ 3. Build & Toolchain Automation: kernel/bpf/Makefile                                   │
│    • Automated vmlinux extraction from /sys/kernel/btf/vmlinux                         │
│    • BPF skeleton generation target (kargus_lsm_exec.skel.h)                           │
│    • Local cross-platform syntax validation target (syntax-check)                      │
│                                                                                        │
│ 4. Verification Suite & Oracle Testing                                                 │
│    • Zero verifier rejections on Linux 5.15 LTS; stack depth ≤ 176 bytes (limit: 512B) │
│    • End-to-end repository invariant verification via python3 tools/verify_project.py   │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Pod Work Allocation & Architectural Responsibilities

In alignment with [`specs/engineering-blueprint/12_ENGINEERING_TEAM_WORK_ALLOCATION.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/12_ENGINEERING_TEAM_WORK_ALLOCATION.md):

| Role / Engineer | Primary Responsibility in Day 2 | Specific Deliverables |
|---|---|---|
| **Engineer 1** (Kernel Datapath Lead) | Zone 0 eBPF Implementation & BPF Map Engineering | `kernel/bpf/src/kargus_lsm_exec.bpf.c`, map definitions, hook attachment, drop accounting |
| **Engineer 2** (**Arpit** — Analytical Core Lead & Architect) | Process Anchor Architecture, Memory Layout Certification & DAG Interfacing | Certifies `kargus_process_anchor.h`, enforces 64-byte alignment, ensures parentage feeds Zone 2 DAG ($G_\pi$) |
| **Engineer 3** (Protocol & Ingress Lead) | Zone 1 Serialization Contract Alignment & Oracle Test Fixtures | Verifies Protobuf schema compatibility (`observation.proto`), validates synthetic test envelopes |

---

## 3. Step-by-Step Implementation Sequence

```text
  ┌────────────────────────────────────────────────────────────────────────────────┐
  │                           DAY 2 EXECUTION SEQUENCE                             │
  └────────────────────────────────────────────────────────────────────────────────┘
       │
       ├─► Step 1: Memory Layout & Header Certification (kargus_process_anchor.h)
       │          • Define struct kargus_process_anchor_raw (56 bytes, 8-byte aligned).
       │          • Embed compile-time _Static_assert checks.
       │
       ├─► Step 2: Event Record Upgrades (kargus_bpf_common.h)
       │          • Align struct kargus_event_record to exactly 640 bytes (64-byte aligned).
       │          • Integrate telemetry flags (FILELESS, TRUNCATED, INTERPRETER).
       │          • Eliminate .bss atomic sequence counters (delegate to Zone 1 reader).
       │
       ├─► Step 3: In-Kernel Probe Implementation (kargus_lsm_exec.bpf.c)
       │          • Implement 5-tuple extraction via BPF_CORE_READ.
       │          • Extract ppid from task->real_parent->tgid.
       │          • Extract uid, gid via bpf_get_current_uid_gid().
       │          • Extract comm via bpf_get_current_comm().
       │          • Implement resilient VFS resolution with memfd_create fallback.
       │          • Enforce boundary null-termination at record->payload[511].
       │          • Snapshot calling CPU drop counters.
       │
       ├─► Step 4: Makefile & Toolchain Verification
       │          • Test vmlinux dump target via bpftool.
       │          • Verify BPF skeleton generation target.
       │          • Run local syntax-check with zero warnings.
       │
       └─► Step 5: Human Verification, Review & Gated Commit Protocol
                  • Execute python3 tools/verify_project.py (all 8 stages).
                  • Arpit inspects git diff and executes commit manually (NO AUTO-COMMIT).
```

### 3.1 Step 1: Memory Layout & Header Certification

**Action:** In [`kernel/bpf/include/kargus_process_anchor.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_process_anchor.h):
* Declare the 56-byte, 8-byte aligned anchor structure:
  ```c
  struct kargus_process_anchor_raw {
      unsigned char host_boot_uuid[16];   /* 16 bytes */
      unsigned char cgroup_uuid[16];       /* 16 bytes */
      unsigned long long pidfd_birth_nsec; /* 8 bytes */
      unsigned int host_pid;               /* 4 bytes */
      unsigned int reserved0;              /* 4 bytes */
      unsigned long long mnt_ns_id;        /* 8 bytes */
  } __attribute__((aligned(8)));
  ```
* Add compile-time static assertions:
  ```c
  #if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
  _Static_assert(sizeof(struct kargus_process_anchor_raw) == 56, 
                 "kargus_process_anchor_raw must be exactly 56 bytes");
  #endif
  ```

### 3.2 Step 2: Event Record Upgrades

**Action:** In [`kernel/bpf/include/kargus_bpf_common.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_bpf_common.h):
* Define execution flags:
  ```c
  #define KARGUS_EXEC_FLAG_FILELESS       (1U << 0)
  #define KARGUS_EXEC_FLAG_PATH_TRUNCATED (1U << 1)
  #define KARGUS_EXEC_FLAG_INTERPRETER    (1U << 2)
  ```
* Size `kargus_event_record` to exactly 640 bytes ($10 \times 64$-byte cache lines).
* Assert `sizeof(struct kargus_event_record) == 640`.

### 3.3 Step 3: In-Kernel Probe Implementation

**Action:** In [`kernel/bpf/src/kargus_lsm_exec.bpf.c`](file:///Users/arpit/projects/k-mesh/kernel/bpf/src/kargus_lsm_exec.bpf.c):
1. **Inline Fast-Path Check:** Lookup `cgroup_id` in `kargus_denied_cgroups`; abort immediately with `-EPERM` if matched.
2. **Zero-Copy Reservation:** Call `bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0)`.
3. **Drop Snapshotting:** Lookup drop count in `kargus_drops` and assign to `record->dropped_counter`.
4. **Anchor & Credentials Extraction:** Read `task->tgid`, `task->start_boottime`, `task->nsproxy->mnt_ns->ns.inum`, `task->real_parent->tgid`, `bpf_get_current_uid_gid()`, and `bpf_get_current_comm()`.
5. **Path Resolution & Fallback:** Use `bpf_d_path`; on error, fallback to `bpf_probe_read_kernel_str(bprm->filename)` and flag `KARGUS_EXEC_FLAG_FILELESS`.
6. **Boundary Clamping:** `record->payload[KARGUS_MAX_PATH_LEN - 1] = '\0'`.
7. **Commit:** `bpf_ringbuf_submit(record, 0)`.

### 3.4 Step 4: Makefile & Toolchain Verification

**Action:** In [`kernel/bpf/Makefile`](file:///Users/arpit/projects/k-mesh/kernel/bpf/Makefile):
* Ensure `vmlinux` extraction rule executes:
  ```makefile
  vmlinux:
  	@if [ -f /sys/kernel/btf/vmlinux ]; then \
  		$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > include/vmlinux.h; \
  	fi
  ```
* Ensure `syntax-check` runs without warnings under Clang:
  ```bash
  make -C kernel/bpf syntax-check
  ```

### 3.5 Step 5: Full Repository Invariant & Oracle Suite Validation

**Action:**
* Execute canonical verification script:
  ```bash
  python3 tools/verify_project.py
  ```
* Run Zone 2 C++ DAG unit test suite:
  ```bash
  make test-cpp
  ```

---

## 4. Testing, Quality & Oracle Validation Matrix (L0 to L5)

| Test Layer | Test Identifier | Scope & Validation Objective | Pass Criteria |
|---|---|---|---|
| **L0 (Static)** | `TEST-BPF-01` | Syntax and compiler warning verification via Clang | Zero compiler warnings; `-Wall -Wextra` clean |
| **L1 (Layout)** | `TEST-BPF-02` | Compile-time memory layout assertions (`_Static_assert`) | `anchor` == 56B, `record` == 640B, 64B aligned |
| **L2 (Bounds)** | `TEST-BPF-03` | Buffer overflow and boundary null-termination check | `record->payload[511]` is strictly `\0` |
| **L3 (Verifier)**| `TEST-BPF-04` | Linux eBPF verifier stack depth & instruction complexity | Stack depth $\le 176\text{ bytes}$ (limit: 512B) |
| **L5 (System)** | `TEST-BPF-05` | Fork/exec synthetic workload oracle | Observed events match `/proc` ground truth 1:1 |
| **L7 (Fault)**  | `TEST-BPF-06` | Burst fork churn (5,000 forks/sec) drop accounting | Drops recorded in `kargus_drops` and snapshotted |

---

## 5. Troubleshooting Runbook & Verifier Hazard Mitigations

### Hazard 1: BPF Stack Depth Limit Exceeded (`> 512 bytes`)
* **Symptom:** Verifier error: `Looks like the BPF stack limit of 512 bytes is exceeded`.
* **Root Cause:** Attempting to allocate `struct kargus_event_record record;` as a local stack variable.
* **Mitigation:** Strictly use zero-copy ring buffer reservation:
  ```c
  struct kargus_event_record *record = bpf_ringbuf_reserve(&kargus_events, sizeof(*record), 0);
  ```

### Hazard 2: Missing NULL Guard on Intermediate Pointers
* **Symptom:** Verifier error: `R1 invalid mem access 'inv'`.
* **Root Cause:** Raw dereference of `task->nsproxy->mnt_ns` when a process is unsharing namespaces or exiting.
* **Mitigation:** Use guarded CO-RE reads:
  ```c
  record->anchor.mnt_ns_id = BPF_CORE_READ(task, nsproxy, mnt_ns, ns.inum);
  ```

### Hazard 3: Cross-Core Cache Invalidation from Global Atomics
* **Symptom:** High CPU overhead under fork churn; latency exceeds $L_{\text{obs}} \le 5\ \mu\text{s}$.
* **Root Cause:** Using `__sync_fetch_and_add(&global_sequence, 1)` in `.bss`.
* **Mitigation:** Delegate sequence numbering to Zone 1 ring buffer poller. Set `record->sequence = 0;`.

### Hazard 4: String Buffer Overrun in Userspace Deserializer
* **Symptom:** Memory corruption or garbage characters when reading `record->payload`.
* **Root Cause:** Deeply nested path fills all 512 bytes without a terminating null byte.
* **Mitigation:** Explicit boundary clamping:
  ```c
  record->payload[KARGUS_MAX_PATH_LEN - 1] = '\0';
  ```

---

## 6. Exit Gate & Definition of Done for Day 2

Before declaring Day 2 complete, the following checklist must be satisfied:

- [x] **Data Structures Certified:** `kargus_process_anchor_raw` (56B) and `kargus_event_record` (640B) validated with `_Static_assert`.
- [x] **LSM Hook Attached:** `bpf_lsm_bprm_check_security` captures real process executions with inline -EPERM fast path.
- [x] **Process Anchor Extracted:** Atomic capture of `host_pid`, `start_boottime`, `cgroup_id`, `mnt_ns_id`, `ppid`, `uid`, `gid`, and `comm`.
- [x] **Fileless Fallback Verified:** `memfd_create` executions detected and flagged with `KARGUS_EXEC_FLAG_FILELESS`.
- [x] **Drop Accounting Active:** Snapshot calling CPU drop counters into event records.
- [x] **Verifier Compliance:** Stack depth $\le 176\text{ bytes}$; zero verifier errors on Linux 5.15 LTS.
- [x] **Zero Telemetry & Confidentiality:** `python3 tools/verify_project.py` passes all 8 stages with 0 violations.
- [x] **Human Gating Protocol:** Zero automated git commits; all changes are reviewed and manually committed by Arpit.
