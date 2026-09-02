# Day 3: Kernel-to-Userspace Ring Buffer Pipeline & Event Reader
## Document 3: Step-by-Step Implementation Plan

**Document Version:** `2.1.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Phase Mapping:** MVP-0 / Phase ENG-02 (Batches `ENG-02-B03` & `ENG-02-B04`)  
**Author & Principal Architect:** **Arpit**  
**Prerequisites Completed:** Day 1 (LSM Probe C Code), Day 2 (640B Memory Layout, C & Rust Layout Verification, Isolated Lima VM `kargus-vm`).

---

## 1. Executive Implementation Summary

The objective of Day 3 is to bridge the Linux kernel eBPF LSM probe with userspace by implementing the **`kargus-ebpf`** loader/consumer crate and the **`kargus-obs`** Observation Broker daemon, culminating in an automated child workload oracle test that proves **100% detection rate and zero event loss**.

```text
┌────────────────────────────────────────────────────────────────────────────┐
│                           DAY 3 EXECUTION TIMELINE                         │
├────────────────────────────────────────────────────────────────────────────┤
│  BATCH 1: crates/kargus-ebpf implementation (C shim + Safe Rust poller)    │
│  BATCH 2: crates/kargus-obs daemon implementation (CLI + Signals + JSON)   │
│  BATCH 3: Oracle Verification Test Harness (Workload + Matcher)            │
│  BATCH 4: Makefile developer facade integration (vm-obs, vm-oracle)        │
│  BATCH 5: Full verification run inside kargus-vm & host invariant check   │
└────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Detailed Batch Plan

### Batch 1: Implement `crates/kargus-ebpf` (C Shim & Safe Rust Poller)

**Goal:** Create a robust, zero-copy Rust wrapper around the Linux kernel BPF ring buffer.

1. **Create C Shim Files:**
   - [`crates/kargus-ebpf/src/c/bpf_shim.h`](file:///Users/arpit/projects/k-mesh/crates/kargus-ebpf/src/c/bpf_shim.h)
   - [`crates/kargus-ebpf/src/c/bpf_shim.c`](file:///Users/arpit/projects/k-mesh/crates/kargus-ebpf/src/c/bpf_shim.c)
   - Manages `bpf_object__open_file()`, `bpf_object__load()`, `bpf_program__attach()`, and `ring_buffer__new()`.
   - Uses `bpf_map_lookup_elem()` to query cumulative drops from `kargus_drops` map.
2. **Build Configuration (`build.rs`):**
   - On Linux (`target_os = "linux"`): Compiles `bpf_shim.c` using `cc` crate, linking `-lbpf -lelf -lz`.
   - On macOS (`not(target_os = "linux")`): Bypasses C compilation, enabling mock mode.
3. **Implement Safe Rust Interface ([`crates/kargus-ebpf/src/lib.rs`](file:///Users/arpit/projects/k-mesh/crates/kargus-ebpf/src/lib.rs)):**
   - Defines `BpfObserver` and `BpfObserverError`.
   - Exposes `load_and_attach(path)` and `poll_events(timeout_ms, callback)`.
   - Uses `KargusEventRecord::from_bytes(&[u8])` to validate every received record safely.
   - Provides a synthetic mock generator when compiled on macOS for local unit testing and `cargo check`.

---

### Batch 2: Implement `crates/kargus-obs` Observation Daemon

**Goal:** Build the Zone 1 Ingress Observation Broker daemon.

1. **Update [`crates/kargus-obs/Cargo.toml`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/Cargo.toml):**
   - Add dependencies: `kargus-ebpf`, `kargus-common`, `serde`, `serde_json`.
2. **Implement Daemon Main Loop ([`crates/kargus-obs/src/main.rs`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/src/main.rs)):**
   - Parse arguments: `--bpf-obj`, `--timeout-ms`, `--count`, `--json`.
   - Install `AtomicBool` signal handler for clean `SIGINT` / `SIGTERM` interception.
   - Poll ring buffer events in a loop.
   - For each event:
     - Verify magic (`0x4B415247`).
     - Verify monotonic sequence number (`P6.1`).
     - Emit structured JSON observation record.
   - On exit:
     - Query and report total drops (`INV-E06`).
     - Print shutdown summary and exit with code 0.

---

### Batch 3: Implement Automated Child Workload & Oracle Test Suite (`ENG-02-B04`)

**Goal:** Provide an automated, deterministic verification harness comparing expected process executions against captured observations.

1. **Create Oracle Script ([`tools/oracle/bpf_oracle.py`](file:///Users/arpit/projects/k-mesh/tools/oracle/bpf_oracle.py)):**
   - Launches `kargus-obs` daemon in background.
   - Spawns three controlled canary child processes:
     - `/bin/date`
     - `/bin/echo "KARGUS_ORACLE_CANARY"`
     - `/bin/uname -m`
   - Collects observation records emitted by `kargus-obs`.
   - Validates that all three canaries were intercepted with correct PID, path, and non-zero `pidfd_birth_nsec`.
   - Validates `drops == 0`.
   - Emits structured oracle report:
     $$\text{expected}=3, \quad \text{received}=N, \quad \text{matched}=3, \quad \text{missed}=0, \quad \text{drops}=0$$

---

### Batch 4: Integrate Developer Commands in Root [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile)

**Goal:** Provide single-command execution for Day 3 verification.

1. Add targets:
   - `make vm-obs`: Runs `kargus-obs` daemon inside `kargus-vm`.
   - `make vm-oracle`: Executes the full automated workload oracle test inside `kargus-vm`.
   - `make test-obs`: Runs unit tests for `kargus-ebpf` and `kargus-obs` on the host.

---

### Batch 5: End-to-End Verification & Gate Certification

**Goal:** Execute full pipeline verification and certify Phase ENG-02 exit criteria.

1. Execute `make test-obs` on host.
2. Compile BPF probe inside VM (`make vm-bpf`).
3. Run oracle test inside VM (`make vm-oracle`).
4. Run project-wide invariant verification (`python3 tools/verify_project.py`).
5. Confirm all 987 invariants and 26 ADRs remain 100% verified.

---

## 3. Acceptance Criteria & Test Layer Mapping

| Batch | Test Layer | Acceptance Criteria | Failure Behavior |
|---|---|---|---|
| **Batch 1** | **L0, L1** | `kargus-ebpf` compiles on both macOS (mock) and Linux (`-lbpf`). | Missing libbpf produces typed error; malformed record does not crash. |
| **Batch 2** | **L3** | `kargus-obs` attaches to LSM hook inside VM and emits valid JSON. | Permission failure returns exit code 1 with actionable diagnostic. |
| **Batch 3** | **L5** | Oracle harness verifies $\text{Matched} == 3$, $\text{Missed} == 0$, $\text{Drops} == 0$. | Any missed canary causes oracle to exit with code 1 and dump diff. |
| **Batch 4** | **L0** | `make vm-oracle` runs cleanly in one command. | Non-zero exit on failure. |
| **Batch 5** | **System** | `python3 tools/verify_project.py` passes 100%. | Strict invariant checker blocks advancement. |

---

## 4. Phase ENG-02 Exit Gate Verification

Upon completion of Day 3:
- [ ] Controlled process execution event is observed through the intended eBPF LSM path.
- [ ] Event loss accounting is explicit, active, and observable (`INV-E06`).
- [ ] Malformed ring buffer records do not crash the reader.
- [ ] Results can be cleanly reproduced on fresh Linux VM runs.
- [ ] **Promotion Status:** Phase `ENG-02` transitions from `IN_PROGRESS` to `FUNCTIONALLY_VERIFIED`.
