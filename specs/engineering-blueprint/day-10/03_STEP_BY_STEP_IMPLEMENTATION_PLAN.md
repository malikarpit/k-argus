# Day 10: Step-by-Step Implementation Plan — Phase ENG-10 Bounded Local Enforcement (eBPF LSM)

**Document Version:** `2.2.0-CANONICAL-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-10` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Roadmap Phase:** `ENG-10` (Bounded Local Enforcement via eBPF LSM)  
**Governing Invariants:** `P5.7-01` through `P5.7-16`, `P5.6-01` through `P5.6-16`, `ADR-0015`, `ADR-0017`, `ADR-0020`, `ADR-0024`, `REQ-ENF-001`, `REQ-ENF-002`, `REQ-BPF-001`  
**Execution Environment:** macOS Developer Host + Isolated Linux VM (`kargus-vm` via Lima)  

---

## 1. Phase Overview & Batch Structure

Phase `ENG-10` operationalizes target-side containment verification, atomic OS actuation via eBPF LSM and cgroups v2, and independent postcondition observation. It is organized into 5 sequential, dependency-ordered, test-driven batches:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-10 BATCH PIPELINE                            │
├────────────┬───────────────────────────────────────┬───────────────────┬───────────────┤
│ Batch ID   │ Title / Scope                         │ Owner Crate       │ Target Latency│
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-10-B01 │ Action Catalogue & Risk Tiers (E0–E5) │ kargus-common     │ < 10 µs       │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-10-B02 │ Isolated Action Adapter & eBPF LSM    │ kernel / pep      │ <= 500 µs     │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-10-B03 │ State Recheck & TOCTOU Idempotency    │ kargus-pep        │ <= 100 µs     │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-10-B04 │ Failure Modes & Compensating Sagas    │ kargus-pep        │ <= 2.0 ms     │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-10-B05 │ Independent Observation Oracle        │ kargus-pep / obs  │ <= 1.2 ms     │
└────────────┴───────────────────────────────────────┴───────────────────┴───────────────┘
```

---

## 2. Granular Batch Specifications

### Batch 1: ENG-10-B01 — Action Catalogue and Risk Tiers (E0–E5)
- **Primary Goal:** Formalize the Typed Containment ISA ($\mathcal{ISA}_{\text{contain}}$), Risk Tiers E0–E5, and immutable Action Contracts in `crates/kargus-common`.
- **Tasks:**
  1. Define `ContainmentInstruction` enum in `crates/kargus-common/src/types/enforcement.rs`: `Freeze`, `Thaw`, `Isolate`, `Release`, `Terminate`, `ForceTerminate`, `Restore`.
  2. Implement `ActionContract` struct with explicit fields: `instruction`, `tier`, `idempotency`, `timeout_ms`, `max_blast_radius`, `conflict_domain`, and `undo_saga_instruction`.
  3. Enforce compiler-checked restriction: arbitrary shell command execution (`sh -c`) is completely absent from the type system (`P5.7-01`).
  4. Implement privilege and safety matrix ensuring high-impact tiers E3–E5 are gated and cannot be triggered autonomously without explicit cryptographic escalation tokens (`P5.7-15`).
- **Deliverables:**
  - `crates/kargus-common/src/types/enforcement.rs`
  - Unit tests verifying contract invariants, serialization, and risk tier orderings.
- **Invariants Enforced:** `P5.7-01`, `P5.7-02`, `P5.7-06`, `P5.7-15`.

---

### Batch 2: ENG-10-B02 — Isolated Action Adapter with eBPF LSM
- **Primary Goal:** Implement kernel-native actuation adapters with sub-microsecond inline denial and cgroup v2 freezing.
- **Tasks:**
  1. Update `kernel/bpf/src/kargus_lsm_exec.bpf.c`:
     - Implement `lookup_hierarchical_denied_flags()` via BPF CO-RE ancestor traversal to prevent sub-cgroup containment escapes.
     - Implement `bpf_lsm_bprm_check_security` checking bitmask `(denied_flags & KARGUS_DENY_EXEC)` returning `-1` (`-EPERM`).
     - Implement `bpf_lsm_socket_connect` checking bitmask `(denied_flags & KARGUS_DENY_SOCKET)` returning `-13` (`-EACCES`).
     - Implement `bpf_lsm_file_open` checking bitmask `(denied_flags & KARGUS_DENY_FILE)` returning `-13` (`-EACCES`) on write attempts.
  2. Implement `CgroupFreezerActuator` in `crates/kargus-pep/src/actuator/cgroup.rs`:
     - Atomic write to `/sys/fs/cgroup/<scope>/cgroup.freeze` (Tier E1).
     - Atomic write to `/sys/fs/cgroup/<scope>/cgroup.kill` (Tier E4).
  3. Implement `PidfdActuator` in `crates/kargus-pep/src/actuator/pidfd.rs` utilizing `pidfd_send_signal` for race-free targeted signaling (Tier E3).
  4. Implement `BpfLsmActuator` in `crates/kargus-pep/src/actuator/bpf.rs` for dynamic zero-allocation map updates (`bpf_map_update_elem`) on `kargus_denied_cgroups`.
  5. Enforce Linux BPF verifier constraints: stack depth $\le 512$ bytes, bounded loops, zero heap allocation.
- **Deliverables:**
  - `kernel/bpf/src/kargus_lsm_exec.bpf.c`
  - `crates/kargus-pep/src/actuator/mod.rs`
  - `crates/kargus-pep/src/actuator/cgroup.rs`
  - `crates/kargus-pep/src/actuator/pidfd.rs`
  - `crates/kargus-pep/src/actuator/bpf.rs`
- **Invariants Enforced:** `ADR-0015`, `P5.7-03`, `P5.6-13`, `REQ-BPF-001`.

---

### Batch 3: ENG-10-B03 — State Recheck, Atomic Handle Pinning, and Idempotency
- **Primary Goal:** Eliminate Time-of-Check to Time-of-Use (TOCTOU) races and implement execution deduplication in `crates/kargus-pep`.
- **Tasks:**
  1. Implement `StateRechecker` in `crates/kargus-pep/src/recheck.rs`:
     - Open `pidfd = pidfd_open(host_pid, 0)` first to atomically pin the kernel process structure.
     - Parse `/proc/<pid>/stat` securely by searching for the *last* `)` to prevent process name injection attacks (CVE-2018-1124 class).
     - Convert `starttime` clock ticks to nanoseconds via `sysconf(_SC_CLK_TCK)` and verify match against capability anchor within clock-tick tolerance.
     - Verify mount namespace inode from `/proc/<pid>/ns/mnt` against $O_5.T.\text{mnt\_ns\_id}$.
     - Verify `/proc/<pid>/cgroup` matches $O_5.T.\text{cgroup\_uuid}$.
     - If state changed or process exited, reject with `ExecutionOutcome::REJECTED_TARGET_MISMATCH` or `TARGET_EXITED` without OS side-effects (`P5.6-01`, `P5.6-02`).
  2. Implement `DeduplicationStore` in `crates/kargus-pep/src/dedup.rs`:
     - In-memory cache keyed by $H(O_5.\text{capability\_id} \parallel \text{action\_digest})$.
     - Safely return cached receipts for Class I ($E\text{-I}$) and Class II ($E\text{-D}$) requests.
     - Reject duplicate Class III ($E\text{-N}$) actions (`P5.6-04`, `P5.6-06`).
  3. Implement `ConflictDomainLockTable` in `crates/kargus-pep/src/conflict.rs` acquiring target conflict reservation locks with monotonic fencing token precedence (`P5.7-09`, `P5.6-10`, `P5.6-11`).
- **Deliverables:**
  - `crates/kargus-pep/src/recheck.rs`
  - `crates/kargus-pep/src/dedup.rs`
  - `crates/kargus-pep/src/conflict.rs`
- **Invariants Enforced:** `P5.6-01` through `P5.6-16`.

---

### Batch 4: ENG-10-B04 — Failure Modes, D-State Timeout, and Compensating Sagas
- **Primary Goal:** Implement timeout handling, forward compensating sagas, and `SAFE_HOLD` fail-closed transitions in `crates/kargus-pep`.
- **Tasks:**
  1. Implement `RollbackSagaCoordinator` in `crates/kargus-pep/src/saga.rs`:
     - Forward compensation workflow for `Freeze` $\to$ `Thaw` in $< 2\text{ ms}$ (ADR-0024).
     - Forward compensation workflow for `Isolate` $\to$ `Release`.
  2. Implement timeout detection: if freezing hangs due to uninterruptible sleep (D-state) exceeding $\tau_{\text{freeze}} = 5.0\text{ s}$, transition to `PARTIAL_OR_UNKNOWN_EFFECT` (`P5.7-05`).
  3. Enforce `P5.7-16`: on failure of a compensating saga, automatically transition target workload to $\mathbf{SAFE\_HOLD}$ ($E_0$), halting further autonomous mutations.
  4. Ensure compensating actions require authenticated capability tokens (`P5.7-11`).
- **Deliverables:**
  - `crates/kargus-pep/src/saga.rs`
- **Invariants Enforced:** `P5.7-05`, `P5.7-10`, `P5.7-11`, `P5.7-16`, `ADR-0024`.

---

### Batch 5: ENG-10-B05 — Independent Observation Oracle
- **Primary Goal:** Implement independent telemetry verification and sealed post-action audit logging in `crates/kargus-pep`.
- **Tasks:**
  1. Implement `ObservationOracle` in `crates/kargus-pep/src/oracle.rs`:
     - Register `/sys/fs/cgroup/<scope>/cgroup.events` with `epoll(2)` listening for `EPOLLPRI` / `EPOLLERR`.
     - Wake up on event, parse `cgroup.events`, and assert `frozen 1`.
     - Monitor `pidfd` descriptors awaiting `EPOLLHUP` for process termination.
  2. Operationalize the Four-Level Confirmation Hierarchy (`P5.7-04`):
     - Emit Level 0 (Accepted), Level 1 (Committed), Level 2 (Observed), and Level 3 (Outcome) receipts.
     - Reject self-reported success: an action is never marked complete until Level 2 is verified.
  3. Emit sealed `ActionAuditRecord` ($O_6$) with BLAKE3 cryptographic hash chaining (`P5.7-12`, `INV-AUTH-14`).
- **Deliverables:**
  - `crates/kargus-pep/src/oracle.rs`
  - Integration tests validating independent oracle detection.
- **Invariants Enforced:** `P5.7-04`, `P5.7-07`, `P5.7-12`, `INV-AUTH-14`.

---

---

## 3. Test Strategy, Negative Matrix & Verification Commands

### 3.1 Exhaustive Negative & Boundary Test Matrix

To guarantee mathematical robustness and kernel-native race immunity, Phase `ENG-10` executes an explicit 8-scenario negative test matrix:

| Test ID | Vulnerability / Race Condition Tested | Test Setup & Adversarial Input | Expected Outcome & Invariant Assertion |
|---|---|---|---|
| `TEST-NEG-01` | **Procfs Comm Injection (CVE-2018-1124)** | Process sets `comm = "worker) 0 0 0 0 0"` via `prctl(PR_SET_NAME)`. | `StateRechecker` locates last `)` via `rfind(')')`, reads true `starttime`, immune to offset shift. |
| `TEST-NEG-02` | **Jiffies Dimensionality & Tick Skew** | Task boottime nanoseconds compared against `/proc/[pid]/stat` ticks. | Clock ticks scaled via `sysconf(_SC_CLK_TCK)`; tolerance bounded to $\pm 2$ ticks ($\le 20\text{ ms}$). |
| `TEST-NEG-03` | **PID Recycling & Handle Pinning** | Target process exits; OS reallocates same PID to innocent daemon. | Pinned `pidfd` holds original `struct pid`. `pidfd_send_signal` returns `ESRCH`; innocent task unharmed (`P5.6-02`). |
| `TEST-NEG-04` | **Cgroup Mount Spoofing / Symlinks** | Attacker bind-mounts tmpfs over `/sys/fs/cgroup` or creates symlinks. | `fstatfs` verifies `f_type == CGROUP2_SUPER_MAGIC` (`0x63677270`). Spoofed mounts rejected immediately. |
| `TEST-NEG-05` | **D-State Freeze Hang Timeout** | Target thread trapped in uninterruptible sleep (`TASK_UNINTERRUPTIBLE`). | `ObservationOracle` aborts after $\tau_{\text{freeze}} = 5.0\text{ s}$, transitions to `FAILED_TIMEOUT_UNKNOWN` (`P5.7-05`). |
| `TEST-NEG-06` | **Epoll Zero-Spin & Read-before-Wait** | Cgroup freezes before `epoll_ctl` or during quiescent phase. | Read-before-Wait returns `EffectObserved` immediately; epoll sleeps with 0% CPU spin during transition. |
| `TEST-NEG-07` | **Monotonic Fencing Split-Brain** | Out-of-order capability $O_5$ arrives with $F_{\text{cap}} \le F_{\text{target}}$. | Rejected with `REJECTED_FENCE_SUPERSEDED` by `ConflictDomainLockTable` (`P5.6-11`). |
| `TEST-NEG-08` | **eBPF LSM Multi-Hook Denial & Sub-Cgroups** | Target cgroup executes binary, initiates C2 socket, writes file, or spawns in sub-cgroup. | `bprm` drops with `-EPERM`, `socket_connect` drops with `-EACCES`, `file_open` drops with `-EACCES` across all descendant tasks. |

### 3.2 Verification Commands

1. **Unit & Negative Tests (Host & Disposable VM):**
   ```bash
   cargo test -p kargus-pep --test test_negative_matrix
   cargo test -p kargus-common --lib enforcement
   ```
2. **Kernel BPF Verifier & Bytecode Compilation:**
   ```bash
   make -C kernel/bpf syntax-check
   make -C kernel/bpf build-linux
   ```
3. **Lima Linux VM End-to-End Test (`kargus-vm`):**
   ```bash
   make vm-start
   make vm-smoke-pep
   ```
4. **Project Consistency Verification:**
   ```bash
   python3 tools/verify_project.py
   ```

---

## 4. Exit Gate Checklist for Phase ENG-10

- [ ] **E0–E2 Low-Impact Effects Reproducible:** Freezing, thawing, and eBPF LSM drops verified in disposable Linux environment.
- [ ] **E3–E5 High-Impact Gating:** Destructive termination requires explicit escalation capability; arbitrary shell execution is impossible.
- [ ] **eBPF LSM Verifier Pass:** BPF programs compile with stack depth $\le 512$ bytes and pass the Linux kernel verifier.
- [ ] **Target TOCTOU Immunity:** PID recycling, procfs injection, and state divergence reliably rejected before actuation.
- [ ] **Independent Oracle Operational:** Level 2 confirmation via native epoll `EPOLLPRI` required before emitting successful $O_6$ record.
- [ ] **Actuation Latency SLA Met:** $L_{\text{act}} \le 2\text{ ms}$ verified under nominal load.
- [ ] **Zero Memory Leaks:** AddressSanitizer and LeakSanitizer pass with 0 byte leak across 10,000 cycles.
- [ ] **Air-Gapped Consistency:** `python3 tools/verify_project.py` passes with zero errors.
