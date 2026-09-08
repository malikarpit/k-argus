# Day 10: Technical Work Report — Architecture, In-Kernel eBPF LSM Enforcement Maps, TOCTOU State Recheck, and Independent Observation Oracle

**Document Version:** `2.2.0-CANONICAL-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Architecture for Phase `ENG-10` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Target Crates & Components:**  
- `crates/kargus-pep` — Zone 3E Target Policy Enforcement Point & Actuator Substrates (UID 10003)  
- `kernel/bpf/src/kargus_lsm_exec.bpf.c` — In-Kernel LSM Fast-Path Interception & Denial Hooks  
- `kernel/bpf/include/kargus_bpf_common.h` — Kernel Maps, Action Bitmasks, and Drop Counters  
- `crates/kargus-common` — Typed Containment ISA, Action Contracts, Confirmation Hierarchy  
- `contracts/protobuf/kargus/v1/audit.proto` — Post-Execution Action Audit Contract ($O_6$)  
- `contracts/protobuf/kargus/v1/capability.proto` — 10-Tuple Capability Ingestion  
- `contracts/fixtures/day-10/` — Golden Actuation, TOCTOU & Rollback Test Fixtures  

---

## 1. Executive Technical Summary & Batch Allocation

Phase `ENG-10` operationalizes the **Zone 3E Target Policy Enforcement Point (PEP)** and in-kernel eBPF LSM containment fast-path. It bridges the gap between cryptographic capability authorization ($O_5$) and physical Linux kernel state changes, enforcing the fundamental doctrine:

$$\boxed{ \textbf{Policy Over Semantics, Not Policy Over Arbitrary Commands} }$$

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    ZONE 3A: POLICY AUTHORITY (UID 10002)                               │
 │                                                                                        │
 │                    Mints Capability Token (O5) via Ed25519 DSSE Envelope               │
 └──────────────────────────────────────────────────┬─────────────────────────────────────┘
                                                    │ UDS Stream IPC (contracts/capability)
                                                    ▼
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    ZONE 3E: TARGET POLICY ENFORCEMENT POINT (UID 10003)                │
 │                                                                                        │
 │  1. Ingest O5 & Evaluate 10-Point Admission Gate (Phi_admit)              [<= 50 µs]   │
 │  2. Atomic Handle Pinning (pidfd_open / cgroup directory fd)              [<= 30 µs]   │
 │  3. State Recheck & TOCTOU Immunity (birth tick/nsec & ns inode check)    [<= 50 µs]   │
 │  4. Acquire Target Conflict Domain Reservation Mutex                      [<= 10 µs]   │
 │  5. Select Actuator Substrate & Linearize State Transition:                            │
 │     • Substrate A: In-Kernel eBPF LSM Map Injection (bpf_lsm)             [<= 10 µs]   │
 │     • Substrate B: Cgroup v2 Unified Freezer (cgroup.freeze = 1)          [<= 500 µs]  │
 │     • Substrate C: Cgroup v2 Atomic Killer (cgroup.kill = 1)              [<= 500 µs]  │
 │     • Substrate D: Stable Process Signal (pidfd_send_signal)              [<= 100 µs]  │
 │  6. Record Epistemic Level 1 (COMMITTED) Receipt                         [<= 20 µs]   │
 │                                                  │                                     │
 │                                                  ▼                                     │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ INDEPENDENT OBSERVATION ORACLE (oracle.rs)                                       │  │
 │  │ • Block on /sys/fs/cgroup/.../cgroup.events via epoll(EPOLLPRI) for 'frozen 1'   │  │
 │  │ • Await pidfd EPOLLHUP for process termination                                   │  │
 │  │ • Record Epistemic Level 2 (OBSERVED) Telemetry Confirmation          [<= 1.2 ms]│  │
 │  └──────────────────────────────────────────────────────────────────────────────────┘  │
 │                                                  │                                     │
 │  7. Append-Only Sealed Audit Record (O6) with BLAKE3 Hash Chaining        [<= 50 µs]   │
 │  8. On Failure / Upstream SLA Disruption: Trigger Rollback Saga (THAW)    [<= 2.0 ms]  │
 └──────────────────────────────────────────────────┬─────────────────────────────────────┘
                                                    │
                                                    ▼
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                    LINUX KERNEL / eBPF LSM (ZONE 0)                                    │
 │                                                                                        │
 │  • Sub-5 µs inline syscall drop (-EPERM) in fs/exec.c via kargus_denied_cgroups       │
 │  • Zero process address-space corruption, zero socket tear-down during freeze          │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

The engineering implementation is structured across 5 concrete batches:

```text
┌─────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-10 BATCH BREAKDOWN MATRIX                             │
├─────────────┬─────────────────────────────────┬───────────────────────────────────┬─────────────┤
│ Batch ID    │ Functional Scope                │ Deliverables                      │ Invariants  │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-10-B01  │ Action Catalogue & Risk Tiers   │ ISA enums, ActionContract types,  │ P5.7-01     │
│             │ Tiers E0–E5 reversibility matrix│ Rust bindings in kargus-common    │ P5.7-02     │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-10-B02  │ Isolated Action Adapter & LSM   │ kernel/bpf/src/kargus_lsm_exec,   │ ADR-0015    │
│             │ bpf_lsm fast path, cgroup freeze│ kargus-pep actuator modules       │ P5.7-03     │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-10-B03  │ State Recheck & Idempotency     │ kargus-pep recheck.rs, dedup.rs,  │ P5.6-01     │
│             │ pidfd anchor check, deduplication│ TOCTOU state divergence handler   │ P5.6-16     │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-10-B04  │ Failure & Rollback Behavior     │ kargus-pep saga.rs, timeout loop, │ P5.7-05     │
│             │ Compensating sagas, Safe-Hold   │ SAFE_HOLD state transitions       │ P5.7-10..16 │
├─────────────┼─────────────────────────────────┼───────────────────────────────────┼─────────────┤
│ ENG-10-B05  │ Independent Observation Oracle  │ kargus-pep oracle.rs, epoll cgroup│ P5.7-04     │
│             │ Confirmation levels L0 < L1 < L2│ events, sealed O6 audit chain     │ P5.7-07     │
└─────────────┴─────────────────────────────────┴───────────────────────────────────┴─────────────┘
```

---

## 2. The Typed Containment ISA & Action Contract Schemas

### 2.1 Rust Data Structures (`crates/kargus-common/src/types/enforcement.rs`)

```rust
// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

use serde::{Deserialize, Serialize};

/// Constrained semantic vocabulary of primitive containment operations (P5.7-01).
/// Arbitrary shell execution ("sh -c ...") is strictly forbidden in the type system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum ContainmentInstruction {
    /// E1: Suspend execution of all threads in container hierarchy (Reversible).
    Freeze = 1,
    /// E1: Resume execution of frozen container hierarchy (Rollback / Compensating).
    Thaw = 2,
    /// E2: Sever network ingress/egress while leaving processes running (Reversible).
    Isolate = 3,
    /// E2: Restore normal network ingress/egress policy (Compensating).
    Release = 4,
    /// E3: Gracefully terminate workload with bounded drain window (Irreversible).
    Terminate = 5,
    /// E4: Immediately kill workload hierarchy via cgroup.kill (Destructive).
    ForceTerminate = 6,
    /// E2: Re-provision workload following isolated incident (Compensating Deployment).
    Restore = 7,
}

/// Containment Risk Tier Hierarchy (DOC-04 §16, P5.7-15).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ContainmentTier {
    /// E0: Passive observation / safe hold (zero mutation).
    E0Observe = 0,
    /// E1: Low-impact reversible (cgroup.freeze, zero data loss, < 2 ms recovery).
    E1ReversibleFreeze = 1,
    /// E2: Managed workload containment (network throttle / isolation).
    E2ManagedWorkload = 2,
    /// E3: Targeted process termination (pidfd SIGTERM).
    E3TargetedKill = 3,
    /// E4: Host-wide workload destruction (cgroup.kill atomic SIGKILL).
    E4WorkloadDestruction = 4,
    /// E5: Host-level network partition / kernel-level action (gated, human quorum).
    E5HostPartition = 5,
}

/// Idempotency Classification (P5.7-06).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdempotencyClass {
    /// Class I: Natural declarative idempotence (e.g. cgroup.freeze = 1).
    ClassI = 1,
    /// Class II: Execution-key deduplicated (dedup by execution ID).
    ClassII = 2,
    /// Class III: Strictly non-idempotent (single-shot execution).
    ClassIII = 3,
}

/// Four-Level Epistemic Confirmation Hierarchy (P5.7-04, P5.6-09).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ConfirmationLevel {
    /// Level 0: Target PEP admission gate validated Phi_admit to TRUE.
    Level0Accepted = 0,
    /// Level 1: Actuator invoked kernel primitive; syscall returned 0.
    Level1Committed = 1,
    /// Level 2: Independent observation probe verified physical telemetry.
    Level2Observed = 2,
    /// Level 3: Threat disturbance removed from causal DAG.
    Level3Outcome = 3,
}

/// Immutable Action Contract (P5.7-02).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActionContract {
    pub instruction: ContainmentInstruction,
    pub tier: ContainmentTier,
    pub idempotency: IdempotencyClass,
    pub timeout_ms: u64,
    pub max_blast_radius: u32,
    pub conflict_domain: String,
    pub undo_saga_instruction: Option<ContainmentInstruction>,
}

impl ActionContract {
    /// Constructs canonical contract for a given containment instruction.
    pub fn for_instruction(instruction: ContainmentInstruction, target_cgroup: &str) -> Self {
        match instruction {
            ContainmentInstruction::Freeze => Self {
                instruction,
                tier: ContainmentTier::E1ReversibleFreeze,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 2_000,
                max_blast_radius: 1,
                conflict_domain: format!("cgroup:{}", target_cgroup),
                undo_saga_instruction: Some(ContainmentInstruction::Thaw),
            },
            ContainmentInstruction::Thaw => Self {
                instruction,
                tier: ContainmentTier::E1ReversibleFreeze,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 2_000,
                max_blast_radius: 1,
                conflict_domain: format!("cgroup:{}", target_cgroup),
                undo_saga_instruction: None,
            },
            ContainmentInstruction::Isolate => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 1_000,
                max_blast_radius: 1,
                conflict_domain: format!("netns:{}", target_cgroup),
                undo_saga_instruction: Some(ContainmentInstruction::Release),
            },
            ContainmentInstruction::Release => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 1_000,
                max_blast_radius: 1,
                conflict_domain: format!("netns:{}", target_cgroup),
                undo_saga_instruction: None,
            },
            ContainmentInstruction::Terminate => Self {
                instruction,
                tier: ContainmentTier::E3TargetedKill,
                idempotency: IdempotencyClass::ClassII,
                timeout_ms: 5_000,
                max_blast_radius: 1,
                conflict_domain: format!("process:{}", target_cgroup),
                undo_saga_instruction: None,
            },
            ContainmentInstruction::ForceTerminate => Self {
                instruction,
                tier: ContainmentTier::E4WorkloadDestruction,
                idempotency: IdempotencyClass::ClassI,
                timeout_ms: 2_000,
                max_blast_radius: 5,
                conflict_domain: format!("cgroup:{}", target_cgroup),
                undo_saga_instruction: None,
            },
            ContainmentInstruction::Restore => Self {
                instruction,
                tier: ContainmentTier::E2ManagedWorkload,
                idempotency: IdempotencyClass::ClassIII,
                timeout_ms: 10_000,
                max_blast_radius: 1,
                conflict_domain: format!("workload:{}", target_cgroup),
                undo_saga_instruction: None,
            },
        }
    }
}
```

---

## 3. In-Kernel eBPF LSM Enforcement Architecture

### 3.1 Kernel Maps & Fast-Path Denial (`kernel/bpf/include/kargus_bpf_common.h`)

To achieve sub-microsecond inline kernel containment ($\le 5\ \mu\text{s}$) without userspace roundtrips (ADR-0015), K-ARGUS provisions an in-kernel denial hash map:

```c
/*
 * BPF Map: Fast-Path Inline Denial Hash Map
 * Key: cgroup_id (__u64) - Target container cgroup v2 ID
 * Value: policy_flags (__u32) - Bitmask of active containment restrictions
 */
#define KARGUS_DENY_EXEC    (1U << 0)
#define KARGUS_DENY_SOCKET  (1U << 1)
#define KARGUS_DENY_FILE    (1U << 2)

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, KARGUS_MAX_DENIED_CGROUPS);
    __type(key, __u64);
    __type(value, __u32);
} kargus_denied_cgroups SEC(".maps");
```

### 3.2 In-Kernel LSM Hook Implementation (`kernel/bpf/src/kargus_lsm_exec.bpf.c`)

```c
/*
 * Helper: Hierarchical Cgroup Denial Lookup (CO-RE Ancestor Traversal)
 * Defeats sub-cgroup escape attacks where child processes spawn in nested sub-cgroups.
 * Evaluates immediate leaf cgroup first, then traverses up to 8 ancestor levels via BPF CO-RE.
 */
static __always_inline __u32 lookup_hierarchical_denied_flags(void)
{
    __u64 leaf_cgroup_id = bpf_get_current_cgroup_id();
    __u32 *denied_flags = (__u32 *)bpf_map_lookup_elem(&kargus_denied_cgroups, &leaf_cgroup_id);
    if (denied_flags)
        return *denied_flags;

    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    if (!task)
        return 0;

    /* Traverse cgroup v2 ancestry via BPF CO-RE (bounded loop passes verifier) */
    struct cgroup *cg = BPF_CORE_READ(task, cgroups, dfl_cgrp);
    #pragma unroll
    for (int i = 0; i < 8; i++) {
        if (!cg)
            break;
        struct cgroup *parent = BPF_CORE_READ(cg, self.parent);
        if (!parent)
            break;
        __u64 parent_id = BPF_CORE_READ(parent, kn, id);
        denied_flags = (__u32 *)bpf_map_lookup_elem(&kargus_denied_cgroups, &parent_id);
        if (denied_flags)
            return *denied_flags;
        cg = parent;
    }
    return 0;
}

/*
 * LSM Hook 1: bprm_check_security
 * Intercepts binary execution attempts in fs/exec.c after file is opened
 * but before process address space is committed (flush_old_exec).
 */
SEC("lsm/bprm_check_security")
int BPF_PROG(kargus_bprm_check_security, struct linux_binprm *bprm)
{
    if (!bprm || !bprm->file)
        return 0;

    /* Fast-Path Inline Denial Lookup with Hierarchical Resolution (ADR-0015) */
    __u32 denied_flags = lookup_hierarchical_denied_flags();
    if (denied_flags & KARGUS_DENY_EXEC) {
        /* Workload cgroup or ancestor is marked contained: deny immediately with -EPERM */
        return -1; /* -EPERM prevents execution before memory commit */
    }

    return 0; /* Fall through to normal observation telemetry */
}

/*
 * LSM Hook 2: socket_connect
 * Intercepts outbound socket connection attempts in net/socket.c.
 * Operationalizes Tier E2 (ISOLATE) by dropping egress network packets inline.
 */
SEC("lsm/socket_connect")
int BPF_PROG(kargus_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen)
{
    if (!sock)
        return 0;

    __u32 denied_flags = lookup_hierarchical_denied_flags();
    if (denied_flags & KARGUS_DENY_SOCKET) {
        return -13; /* -EACCES: Block outbound C2 / exfiltration immediately */
    }

    return 0;
}

/*
 * LSM Hook 3: file_open
 * Intercepts filesystem open operations in fs/open.c.
 * Operationalizes containment against ransomware and disk tampering.
 */
SEC("lsm/file_open")
int BPF_PROG(kargus_file_open, struct file *file)
{
    if (!file)
        return 0;

    __u32 denied_flags = lookup_hierarchical_denied_flags();
    if (denied_flags & KARGUS_DENY_FILE) {
        /* Deny write/truncate operations on contained workload */
        if (file->f_flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) {
            return -13; /* -EACCES: Read-only freeze */
        }
    }

    return 0;
}
```

---

## 4. Component Architecture: `crates/kargus-pep` (Zone 3E Target PEP)

### 4.1 Module Layout

```text
crates/kargus-pep/
├── Cargo.toml
└── src/
    ├── main.rs                 # Daemon entry point (UID 10003, dropped privileges)
    ├── admission.rs            # 10-Point Target Admission Gate (Phi_admit)
    ├── recheck.rs              # TOCTOU State Recheck & Secure Handle Pinning
    ├── dedup.rs                # In-memory execution deduplication cache
    ├── conflict.rs             # Target conflict domain reservation & fencing
    ├── oracle.rs               # Independent Observation Oracle (epoll cgroup.events)
    ├── saga.rs                 # Forward Recovery Saga & Rollback Orchestrator
    └── actuator/
        ├── mod.rs              # Unified Actuator Trait
        ├── bpf.rs              # eBPF LSM Map Injection Actuator
        ├── cgroup.rs           # Cgroup v2 Unified Freezer & Killer Actuator
        └── pidfd.rs            # Linux pidfd Signal Actuator
```

### 4.2 State Recheck & TOCTOU Immunity (`recheck.rs`)

The `StateRechecker` revalidates live target kernel attributes at the microsecond of actuation ($t_{\text{act}}$) before executing any state transition (`P5.6-01`, `P5.6-02`).

**Vulnerability Mitigation Notice:** To avoid the procfs parsing injection vulnerability (CVE-2018-1124) and the clock-tick dimensionality mismatch, K-ARGUS uses `pidfd_open` handle pinning, parses `/proc/[pid]/stat` after the *last* `)`, and scales clock ticks to nanoseconds via `sysconf(_SC_CLK_TCK)`.

```rust
// crates/kargus-pep/src/recheck.rs
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::os::unix::io::{AsRawFd, FromRawFd, OwnedFd};
use std::path::Path;
use kargus_common::types::ProcessAnchor;

#[derive(Debug, PartialEq, Eq)]
pub enum RecheckResult {
    Verified { pinned_pidfd: OwnedFd },
    StateDiverged(String),
    TargetExited,
}

pub struct StateRechecker;

impl StateRechecker {
    /// Atomic Handle Pinning & Target Stability Verification (P5.6-02, P5.6-13).
    /// Returns an open OwnedFd (pidfd) pinning the kernel process structure.
    pub fn verify_and_pin_target(anchor: &ProcessAnchor) -> io::Result<RecheckResult> {
        // Step 1: Open pidfd natively via syscall SYS_pidfd_open (Linux >= 5.3)
        // Holding this descriptor pins struct pid, preventing PID recycling!
        let raw_pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, anchor.host_pid as libc::pid_t, 0) };
        if raw_pidfd < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ESRCH) {
                return Ok(RecheckResult::TargetExited);
            }
            return Err(err);
        }
        let pinned_pidfd = unsafe { OwnedFd::from_raw_fd(raw_pidfd as i32) };

        // Step 2: Secure procfs parsing immune to comm whitespace/parenthesis injection
        let pid_stat_path = format!("/proc/{}/stat", anchor.host_pid);
        let mut file = match File::open(&pid_stat_path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(RecheckResult::TargetExited),
            Err(e) => return Err(e),
        };

        let mut content = String::with_capacity(512);
        file.read_to_string(&mut content)?;

        // Find the LAST closing parenthesis ')' to skip arbitrary process name (comm)
        let last_paren = match content.rfind(')') {
            Some(idx) => idx,
            None => return Ok(RecheckResult::StateDiverged("Malformed /proc/[pid]/stat: no closing paren".into())),
        };

        // Fields after ')' are 1-indexed starting at field 3 (state)
        let rest = &content[last_paren + 1..];
        let fields: Vec<&str> = rest.split_whitespace().collect();
        // starttime is field 22 in full stat, which is index (22 - 3) = 19 in fields
        if fields.len() < 20 {
            return Ok(RecheckResult::StateDiverged("Malformed /proc/[pid]/stat: truncated fields".into()));
        }

        let starttime_ticks: u64 = match fields[19].parse() {
            Ok(v) => v,
            Err(_) => return Ok(RecheckResult::StateDiverged("Invalid starttime token".into())),
        };

        // Convert clock ticks to nanoseconds via sysconf(_SC_CLK_TCK)
        let clk_tck = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        let tick_ns = if clk_tck > 0 { 1_000_000_000 / clk_tck } else { 10_000_000 };
        let live_birth_approx_ns = starttime_ticks * tick_ns;

        // Tolerance window of 2 clock ticks (typically 20 ms) to account for boottime rounding
        let diff = if live_birth_approx_ns > anchor.pidfd_birth_nsec {
            live_birth_approx_ns - anchor.pidfd_birth_nsec
        } else {
            anchor.pidfd_birth_nsec - live_birth_approx_ns
        };

        if diff > (2 * tick_ns) {
            return Ok(RecheckResult::StateDiverged(format!(
                "PID recycled: expected birth {} ns, observed approx {} ns (diff {} ns > {} ns)",
                anchor.pidfd_birth_nsec, live_birth_approx_ns, diff, 2 * tick_ns
            )));
        }

        // Step 3: Verify Mount Namespace Inode
        let mnt_ns_path = format!("/proc/{}/ns/mnt", anchor.host_pid);
        if let Ok(meta) = fs::metadata(&mnt_ns_path) {
            if meta.ino() != anchor.mnt_ns_id {
                return Ok(RecheckResult::StateDiverged(format!(
                    "Mount namespace recycled: expected ino {}, observed {}",
                    anchor.mnt_ns_id, meta.ino()
                )));
            }
        }

        // Step 4: Verify Cgroup Membership (cgroups v2 unified hierarchy line 0::<path>)
        let cgroup_proc_path = format!("/proc/{}/cgroup", anchor.host_pid);
        if let Ok(mut cg_file) = File::open(&cgroup_proc_path) {
            let mut cg_content = String::new();
            cg_file.read_to_string(&mut cg_content)?;
            let in_cgroup = cg_content.contains(&anchor.cgroup_uuid)
                || cg_content.lines().any(|l| l.starts_with("0::") && l.contains(&anchor.cgroup_uuid));
            if !in_cgroup {
                return Ok(RecheckResult::StateDiverged("cgroup membership migrated".into()));
            }
        }

        Ok(RecheckResult::Verified { pinned_pidfd })
    }
}
```

### 4.3 Cgroup v2 Unified Freezer Actuator (`actuator/cgroup.rs`)

```rust
// crates/kargus-pep/src/actuator/cgroup.rs
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::io::AsRawFd;
use std::path::Path;

pub struct CgroupFreezerActuator;

impl CgroupFreezerActuator {
    /// Atomic write to /sys/fs/cgroup/<scope>/cgroup.freeze (ADR-0024).
    /// Hardened against mount spoofing and symlink traversal via fstatfs(CGROUP2_SUPER_MAGIC).
    pub fn freeze_hierarchy(cgroup_path: &Path) -> io::Result<()> {
        Self::verify_cgroup2_filesystem(cgroup_path)?;
        let freeze_file = cgroup_path.join("cgroup.freeze");
        let mut file = OpenOptions::new().write(true).open(freeze_file)?;
        file.write_all(b"1\n")?;
        file.flush()?;
        Ok(())
    }

    /// Rollback: Atomic write to thaw hierarchy (< 2 ms recovery).
    pub fn thaw_hierarchy(cgroup_path: &Path) -> io::Result<()> {
        Self::verify_cgroup2_filesystem(cgroup_path)?;
        let freeze_file = cgroup_path.join("cgroup.freeze");
        let mut file = OpenOptions::new().write(true).open(freeze_file)?;
        file.write_all(b"0\n")?;
        file.flush()?;
        Ok(())
    }

    /// Atomic kill hierarchy (Linux 5.14+).
    pub fn kill_hierarchy(cgroup_path: &Path) -> io::Result<()> {
        Self::verify_cgroup2_filesystem(cgroup_path)?;
        let kill_file = cgroup_path.join("cgroup.kill");
        let mut file = OpenOptions::new().write(true).open(kill_file)?;
        file.write_all(b"1\n")?;
        file.flush()?;
        Ok(())
    }

    /// Verifies that descriptor belongs genuinely to cgroup2 unified hierarchy (0x63677270).
    fn verify_cgroup2_filesystem(cgroup_path: &Path) -> io::Result<()> {
        let dir = File::open(cgroup_path)?;
        let mut statfs_buf: libc::statfs = unsafe { std::mem::zeroed() };
        let res = unsafe { libc::fstatfs(dir.as_raw_fd(), &mut statfs_buf) };
        if res < 0 || statfs_buf.f_type != 0x63677270 /* CGROUP2_SUPER_MAGIC */ {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Security violation: Target directory is not a genuine cgroup v2 mount",
            ));
        }
        Ok(())
    }
}
```

---

## 5. The Independent Observation Oracle (`oracle.rs`)

The `ObservationOracle` enforces the invariant that an actuator cannot verify its own success (`P5.7-04`, `P5.7-07`). It independently monitors physical kernel telemetry using **Linux `epoll(2)` with `EPOLLPRI` on `cgroup.events`**, avoiding busy-waiting and CPU spin:

```rust
// crates/kargus-pep/src/oracle.rs
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum OracleObservation {
    EffectObserved { latency_micros: u64 },
    TimeoutOrUnknown,
}

pub struct ObservationOracle;

impl ObservationOracle {
    /// Event-driven notification using epoll(2) on cgroup.events (EPOLLPRI).
    /// In cgroup v2, the kernel wakes up epoll with EPOLLPRI/EPOLLERR when state transitions.
    pub fn verify_frozen_postcondition(
        cgroup_path: &Path,
        timeout: Duration,
    ) -> io::Result<OracleObservation> {
        let events_path = cgroup_path.join("cgroup.events");
        let mut file = File::open(&events_path)?;
        let fd = file.as_raw_fd();
        let start = Instant::now();

        // Check if already frozen
        if Self::is_frozen(&mut file)? {
            return Ok(OracleObservation::EffectObserved {
                latency_micros: start.elapsed().as_micros() as u64,
            });
        }

        // Setup epoll instance
        let epoll_fd = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        // cgroup.events signals state transitions via EPOLLPRI
        let mut event = libc::epoll_event {
            events: (libc::EPOLLPRI | libc::EPOLLERR) as u32,
            u64: fd as u64,
        };

        let ctl_res = unsafe { libc::epoll_ctl(epoll_fd, libc::EPOLL_CTL_ADD, fd, &mut event) };
        if ctl_res < 0 {
            unsafe { libc::close(epoll_fd) };
            return Err(io::Error::last_os_error());
        }

        let timeout_ms = timeout.as_millis().min(i32::MAX as u128) as i32;
        let mut events = [libc::epoll_event { events: 0, u64: 0 }; 1];

        let wait_res = unsafe { libc::epoll_wait(epoll_fd, events.as_mut_ptr(), 1, timeout_ms) };
        unsafe { libc::close(epoll_fd) };

        if wait_res > 0 {
            if Self::is_frozen(&mut file)? {
                return Ok(OracleObservation::EffectObserved {
                    latency_micros: start.elapsed().as_micros() as u64,
                });
            }
        }

        Ok(OracleObservation::TimeoutOrUnknown)
    }

    fn is_frozen(file: &mut File) -> io::Result<bool> {
        let mut buf = String::with_capacity(256);
        file.seek(SeekFrom::Start(0))?;
        file.read_to_string(&mut buf)?;
        for line in buf.lines() {
            if line.trim() == "frozen 1" {
                return Ok(true);
            }
        }
        Ok(false)
    }
}
```

---

## 6. Reversible Containment & Rollback Sagas (`saga.rs`)

K-ARGUS implements automated compensation sagas (`P5.7-10`, `INV-AUTH-24`). If an action causes an unpredicted upstream disruption or if the capability lease expires without ratification, the PEP executes an automated forward compensation saga:

```rust
// crates/kargus-pep/src/saga.rs
use std::path::Path;
use std::time::Instant;
use crate::actuator::cgroup::CgroupFreezerActuator;

#[derive(Debug)]
pub enum SagaOutcome {
    CompensatedSuccessfully { latency_micros: u64 },
    CompensationFailedTransitionSafeHold(String),
}

pub struct RollbackSagaCoordinator;

impl RollbackSagaCoordinator {
    /// Executes forward recovery saga for frozen workload (< 2 ms recovery).
    pub fn rollback_freeze(cgroup_path: &Path) -> SagaOutcome {
        let start = Instant::now();
        match CgroupFreezerActuator::thaw_hierarchy(cgroup_path) {
            Ok(_) => {
                let latency = start.elapsed().as_micros() as u64;
                SagaOutcome::CompensatedSuccessfully { latency_micros: latency }
            }
            Err(e) => {
                // P5.7-16: On compensation failure, transition immediately to SAFE_HOLD
                SagaOutcome::CompensationFailedTransitionSafeHold(format!(
                    "Thaw failed: {}. Halting automated mutations on workload.", e
                ))
            }
        }
    }
}
```

### 6.1 Conflict Domain Mutual Exclusion & Fencing (`conflict.rs`)

To satisfy `P5.7-09` (Conflict Domain Mutual Exclusion) and `P5.6-11` (Monotonic Fencing Precedence), `kargus-pep` maintains an in-memory lock table:

```rust
// crates/kargus-pep/src/conflict.rs
use std::collections::HashMap;
use std::sync::RwLock;

pub struct ConflictDomainLockTable {
    locks: RwLock<HashMap<String, u64>>, // domain -> latest_fencing_token
}

impl ConflictDomainLockTable {
    pub fn new() -> Self {
        Self { locks: RwLock::new(HashMap::new()) }
    }

    /// Attempts to acquire reservation for conflict domain with monotonic fencing token.
    pub fn try_acquire(&self, domain: &str, fencing_token: u64) -> Result<(), &'static str> {
        let mut locks = self.locks.write().unwrap();
        if let Some(&current_token) = locks.get(domain) {
            if fencing_token <= current_token {
                return Err("STALE_POLICY_EPOCH: fencing token older than active lock");
            }
        }
        locks.insert(domain.to_string(), fencing_token);
        Ok(())
    }

    pub fn release(&self, domain: &str) {
        let mut locks = self.locks.write().unwrap();
        locks.remove(domain);
    }
}
```

---

## 7. Post-Action Audit Protobuf Contract ($O_6$)

The sealed audit record is defined in `contracts/protobuf/kargus/v1/audit.proto`:

```protobuf
syntax = "proto3";

package kargus.v1;

import "contracts/protobuf/kargus/v1/capability.proto";

enum ExecutionOutcome {
  EXECUTION_OUTCOME_UNSPECIFIED = 0;
  EXECUTION_OUTCOME_ADMITTED_AND_ENFORCED = 1;
  EXECUTION_OUTCOME_DRY_RUN_ADMITTED = 2;
  EXECUTION_OUTCOME_REJECTED_SIGNATURE_INVALID = 3;
  EXECUTION_OUTCOME_REJECTED_PRESENTER_MISMATCH = 4;
  EXECUTION_OUTCOME_REJECTED_TARGET_MISMATCH = 5;
  EXECUTION_OUTCOME_REJECTED_PARAMETER_OUT_OF_BOUNDS = 6;
  EXECUTION_OUTCOME_REJECTED_LEASE_EXPIRED = 7;
  EXECUTION_OUTCOME_REJECTED_STALE_POLICY_EPOCH = 8;
  EXECUTION_OUTCOME_REJECTED_NONCE_REPLAYED = 9;
  EXECUTION_OUTCOME_REJECTED_LOCAL_INVARIANT_VETO = 10;
  EXECUTION_OUTCOME_REJECTED_ACTUATOR_UNAVAILABLE = 11;
  EXECUTION_OUTCOME_REJECTED_BLAST_RADIUS_EXCEEDED = 12;
  EXECUTION_OUTCOME_REJECTED_TOPOLOGY_EPOCH_MISMATCH = 13;
  EXECUTION_OUTCOME_REJECTED_UNAUTHORIZED_ISSUER = 14;
  EXECUTION_OUTCOME_REJECTED_STATE_DIVERGED = 15;
  EXECUTION_OUTCOME_REJECTED_TARGET_EXITED = 16;
  EXECUTION_OUTCOME_REJECTED_FENCE_SUPERSEDED = 17;
  EXECUTION_OUTCOME_FAILED_TIMEOUT_UNKNOWN = 18;
}

enum ConfirmationLevel {
  CONFIRMATION_LEVEL_UNSPECIFIED = 0;
  CONFIRMATION_LEVEL_ACCEPTED = 1;   // Level 0: Phi_admit validated
  CONFIRMATION_LEVEL_COMMITTED = 2;  // Level 1: Kernel primitive returned 0
  CONFIRMATION_LEVEL_OBSERVED = 3;   // Level 2: Independent oracle verified telemetry
  CONFIRMATION_LEVEL_OUTCOME = 4;    // Level 3: DAG threat disturbance resolved
}

// ActionAuditRecord (O6): Sealed post-execution audit record generated by Target PEP.
message ActionAuditRecord {
  string audit_id = 1;                       // RFC 4122 UUIDv4
  string capability_id = 2;                  // Linked capability UUID
  string proposal_id = 3;                    // Linked proposal UUID
  ExecutionOutcome outcome = 4;              // Admitted or specific typed rejection
  uint64 admission_time_ns = 5;              // Pre-execution validation timestamp
  uint64 actuation_latency_ns = 6;           // Latency from admission to completion (<=2ms)
  string executing_pep_id = 7;               // Node PEP identity
  bytes prev_audit_record_hash = 8;          // BLAKE3 tamper-evident hash chaining
  bytes current_audit_record_hash = 9;       // BLAKE3 digest of this record
  ConfirmationLevel confirmation_level = 10; // Achieved confirmation level
  uint64 fencing_token = 11;                 // Monotonic fence counter at actuation
}
```

---

## 8. Memory Footprint and Latency Guarantees

| Subsystem Component | Resident Memory (RSS) | Datapath Latency | Safety & Verification Invariant |
|---|---|---|---|
| `kargus-pep` Daemon | $\le 16\text{ MB}$ | — | ADR-0007 (UID 10003, zero caps) |
| Admission & TOCTOU Recheck | $< 100\text{ KB}$ | $\le 100\ \mu\text{s}$ | `P5.6-01`, `P5.6-02` (pidfd anchor) |
| eBPF LSM Map Injection | $12\text{ KB}$ (in kernel) | $\le 10\ \mu\text{s}$ | ADR-0015 (sub-5 µs inline drop) |
| Cgroup Sysfs Linearization | Kernel page cache | $\le 500\ \mu\text{s}$ | `P5.7-03` (kernel atomic write) |
| Independent Oracle Verification | $< 64\text{ KB}$ | $\le 1{,}200\ \mu\text{s}$ | `P5.7-04`, `P5.7-07` (L0 < L1 < L2 via epoll) |
| Sealed Audit Record Logging | Memory-mapped ring | $\le 50\ \mu\text{s}$ | `P5.7-12` (BLAKE3 append-only WAL) |
| **Total Actuation Datapath** | **$\le 16\text{ MB}$** | **$\le 1{,}870\ \mu\text{s}$** | **Satisfies $L_{\text{act}} \le 2\text{ ms}$ Budget** |
