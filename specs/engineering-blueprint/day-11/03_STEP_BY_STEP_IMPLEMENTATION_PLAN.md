# Day 11: Step-by-Step Implementation Plan — Phase ENG-11 Distributed Failure Behavior & Partition Resilience

**Document Version:** `2.1.0-CANONICAL-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-11` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Roadmap Phase:** `ENG-11` (Distributed Failure Behavior)  
**Governing Invariants:** `INV-P11-01` through `INV-P11-12`, `P6.2-01` through `P6.2-12`, `MR_1` through `MR_7`, `P9.4`, `P9.5`, `P7`, `REQ-FAIL-001`, `REQ-FAIL-002`  
**Execution Environment:** macOS Developer Host + Isolated Linux VM (`kargus-vm` via Lima) / Linux CI Runner  

---

## 1. Phase Overview & Batch Structure

Phase `ENG-11` validates and enforces distributed failure resilience, partition safety, crash recovery, and bounded resource constraints. It completes Maturity Increment **MVP-2: Distributed Mesh** and serves as the gateway to post-MVP empirical research campaigns.

The phase is executed across 5 sequential, dependency-ordered, test-driven batches:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-11 BATCH PIPELINE                            │
├────────────┬───────────────────────────────────────┬───────────────────┬───────────────┤
│ Batch ID   │ Title / Scope                         │ Owner Crate       │ Target Metric │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-11-B01 │ State Machine & Monotonic Epochs      │ kargus-common     │ < 10 µs epoch │
│            │ Monotonic counter, sliding window dedup│ kargus-pep        │ check latency │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-11-B02 │ Partition Policy & Degraded Autonomy  │ kargus-auth       │ <= 300 ms fail│
│            │ E3–E5 freeze, E0–E2 local protection  │ kargus-pep        │ detection     │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-11-B03 │ Netns Fault Injection Harness         │ testbed/netns/    │ 8 fault modes │
│            │ tc/netem link cage, iptables partition│ tools/fault_inj/  │ reproducible  │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-11-B04 │ Recovery Engine & History Checker     │ kargus-assess     │ < 5 ms recon; │
│            │ Metamorphic relations MR_1..MR_7 audit│ tools/history_chk/│ 0 violations  │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-11-B05 │ Bounded Resource Controller           │ kargus-broker     │ RSS <= 32 MB; │
│            │ Memory ceiling, queue backpressure    │ kargus-pep        │ CPU <= 0.5%   │
└────────────┴───────────────────────────────────────┴───────────────────┴───────────────┘
```

---

## 2. Granular Batch Specifications

### Batch 1: ENG-11-B01 — State Machine and Epochs
- **Primary Goal:** Implement persistent monotonic epoch tracking, sequence number deduplication, and anti-resurrection fencing to satisfy `P6.2-01`–`P6.2-12` and `REQ-FAIL-002`.
- **Tasks:**
  1. Create `crates/kargus-common/src/epoch.rs`:
     - Implement `PersistentEpochStore` using durable disk state (`/var/run/kargus/epoch.state`) with dual-slot ping-pong storage (Slot A at offset 0, Slot B at offset 24) and `libc::flock` exclusive locking.
     - Structure slots as `EpochSlot { generation: u64, epoch: u64, crc32: u32, _pad: u32 }` (24 bytes each, 48 bytes total) protected by CRC32 to eliminate crash-induced torn writes.
     - Select active slot by highest valid generation; fail closed on unrecoverable corruption (`Err`, anti-resurrection per Theorem 11.2 and `INV-P11-09`).
     - Add `current_epoch()` accessor and validation logic.
  2. Implement sliding-window sequence deduplicator in `crates/kargus-common/src/dedup.rs`:
     - Implement `SlidingBitmaskDeduplicator` with a 1,024-bit sliding window bitmask (`[u64; 16]`).
     - Enforce `MAX_FORWARD_WINDOW = 65_536` forward jump DoS protection and `1u64 << bit_idx` shift typing.
     - Implement `PerSenderDeduplicator` with full 1,024-bit window initialization (`seq.saturating_sub(DEDUP_WINDOW_BITS as u64)`) to prevent cross-sender sequence collision and premature packet expiration.
  3. Update `contracts/protobuf/kargus/v1/failure.proto`:
     - Define `EpochFencingHeader` binding `sender_epoch`, `target_epoch`, `sequence_number`, `issued_monotonic_ns`, `lease_duration_ns`, `epistemic_status`, `sender_node_id`, `target_node_id`, and `nonce_uuid`.
     - Define `PeerHeartbeat` binding `node_id`, `current_epoch`, `sequence_number`, `timestamp_ns`, `state_digest`, `fencing_token`, and Ed25519 `signature`.
  4. Integrate epoch verification into Target PEP admission gate ($\Phi_{\text{admit}}$) in `crates/kargus-pep/src/admission.rs`:
     - Predicate $\Phi_6$: Token epoch must match node epoch (`token_epoch == current_epoch`). Re-use of pre-restart tokens returns `ExecutionOutcome::RejectedStalePolicyEpoch`.
- **Deliverables:**
  - `crates/kargus-common/src/epoch.rs`
  - `crates/kargus-common/src/dedup.rs`
  - `contracts/protobuf/kargus/v1/failure.proto`
  - `crates/kargus-pep/src/admission.rs` (update)
  - Unit tests verifying monotonic persistence, duplicate detection, and epoch rejection.
- **Invariants Enforced:** `P6.2-01` through `P6.2-12`, `INV-P11-06`, `INV-P11-09`, `REQ-FAIL-002`.

---

### Batch 2: ENG-11-B02 — Partition Policy and Degraded Autonomy
- **Primary Goal:** Implement peer liveness monitoring, degraded containment mode, hard stale lease timeouts ($\tau_{\text{st}} \le 500\text{ ms}$), and E3–E5 partition freezing to satisfy `INV-P11-01`, `INV-P11-02`, `REQ-FAIL-001`, and `P5.5`.
- **Tasks:**
  1. Implement `PeerLivenessMonitor` in `crates/kargus-auth/src/liveness.rs`:
     - Periodic lightweight heartbeat emission every $\tau_{\text{hb}} = 100\text{ ms}$.
     - Failure detection after $K_{\text{fail}} = 3$ consecutive missed heartbeats ($300\text{ ms}$).
     - Emits `PartitionEvent::EnteredPartition` upon threshold expiry.
  2. Implement `PartitionPolicyController` in `crates/kargus-auth/src/partition_policy.rs`:
     - Universally reject uninitialized or unspecified actions (`ActionTypeUnspecified`) with fail-closed rejection regardless of partition state.
     - Enforce `PARTITION_FROZEN` rejection for all high-impact actions (Tiers E3 Network Isolate, E4 Process Terminate, E5 Node Drain) during active partition (`INV-P11-02`).
     - Permit low-blast-radius local actions (Tiers E0 Safe Hold, E1 Cgroup Freeze, E2 BPF LSM Block) with `DEGRADED_MODE` epistemic marker.
     - Validate token epoch against node epoch, rejecting stale tokens with `StaleEpochRejected` (Theorem 11.2, `INV-P11-09`).
  3. Implement hard stale authority lease timer:
     - Invalidate cached capability tokens when $t_{\text{now}} > t_{\text{issued}} + \tau_{\text{st}}$ ($\tau_{\text{st}} = 500\text{ ms}$).
  4. Implement asymmetric anti-flapping recovery dwell timer ($\tau_{\text{dwell}} = 5,000\text{ ms}$) per [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026).
- **Deliverables:**
  - `crates/kargus-auth/src/liveness.rs`
  - `crates/kargus-auth/src/partition_policy.rs`
  - Integration tests simulating network disconnection, verifying E3 freeze and E0–E2 execution.
- **Invariants Enforced:** `INV-P11-01`, `INV-P11-02`, `INV-P11-03`, `INV-P11-05`, `REQ-FAIL-001`, `ADR-0026`.

---

### Batch 3: ENG-11-B03 — Isolated Network Namespace Fault Injector
- **Primary Goal:** Build an air-gapped, zero-telemetry Linux network namespace testbed harness supporting the complete 8-class fault taxonomy (F1–F8) per Problem 11.
- **Tasks:**
  1. Create `testbed/netns/setup_topology.sh`:
     - Creates isolated namespaces `ns-node1`, `ns-node2`, and out-of-band monitoring namespace `ns-oracle`.
     - Links namespaces via Linux bridge `br-kargus` using `veth` pairs.
     - Configures non-conflicting IP allocations `10.200.1.0/24`.
  2. Create `testbed/netns/inject_fault.sh`:
     - Implements F1 Delay: `tc netem delay 250ms 50ms distribution normal`.
     - Implements F2 Loss: `tc netem loss 20%`.
     - Implements F3 Duplication: `tc netem duplicate 15%`.
     - Implements F4 Reordering: `tc netem delay 10ms reorder 25% 50%`.
     - Implements F5 Partition: bidirectional `iptables -I FORWARD -j DROP`.
     - Implements F6 Crash / Restart: send `SIGKILL` to target daemons, relaunch daemons, and assert monotonic epoch advancement (`epoch_post > epoch_pre`).
     - Implements F7 Resource Exhaustion: enforce cgroup v2 `memory.max = 32M` and `cpu.max = 50000 100000`.
     - Implements F8 Reconnection: flush partition drop rules and restore links for paraconsistent join.
     - Implements `clear` action for non-polluting teardown.
  3. Create `testbed/netns/run_fault_matrix.sh`:
     - Automated test runner executing trials across all fault combinations and emitting signed trial record JSONL files.
- **Deliverables:**
  - `testbed/netns/setup_topology.sh`
  - `testbed/netns/inject_fault.sh`
  - `testbed/netns/teardown_topology.sh`
  - `testbed/netns/run_fault_matrix.sh`
- **Invariants Enforced:** Problem 11 Fault Taxonomy (F1–F8), `ADR-0011`, `ADR-0016`.

---

### Batch 4: ENG-11-B04 — Recovery Engine and Metamorphic History Checker
- **Primary Goal:** Implement multi-stage safe reconnection protocol, causal state synchronization, and automated verification of metamorphic relations $MR_1$ through $MR_7$.
- **Tasks:**
  1. Implement `ReconnectionCoordinator` in `services/kargus-assess`:
     - Mutual epoch exchange and stale-epoch rejection handshake.
     - Causal DAG event ingestion with parent reference resolution.
     - Paraconsistent Join Operator ($\sqcup$) with multi-plane conflict mass retention ([ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019)).
     - Anti-resurrection check ($MR_7$): verify that recovery does not legalize expired authorities.
  2. Implement `HistoryLedgerRecorder` in `crates/kargus-common/src/history.rs`:
     - Append-only JSONL event logging binding timestamp, node ID, epoch, sequence, event type, epistemic status, and BLAKE3 hash digest.
     - Retains both successful and conflicting histories without cherry-picking (`INV-P11-12`).
  3. Create `tools/history_checker/checker.py`:
     - Automated invariant audit script checking recorded JSONL logs against:
       - `INV-P11-01` & $MR_2$ (No authority increase under failure; high-impact freeze)
       - `INV-P11-02` (Partition freeze for Tiers E3–E5)
       - `INV-P11-05` & $MR_5$ (Freshness decay / expired lease rejection)
       - `INV-P11-06` & $MR_1$ (Duplication non-amplification: no $N_{\text{eff}}$ inflation)
       - `INV-P11-09` & $MR_7$ (No authority resurrection across restarts)
       - `INV-P11-12` (Hash-chain pointer continuity and canonical cryptographic payload digest verification)
- **Deliverables:**
  - `crates/kargus-common/src/history.rs`
  - `tools/history_checker/checker.py`
  - Test suites verifying reconciliation idempotence and zero unauthorized executions.
- **Invariants Enforced:** `INV-P11-09` through `INV-P11-12`, `MR_1` through `MR_7`, `P9.4`, `P9.5`, `P7`.

---

### Batch 5: ENG-11-B05 — Bounded Resource Behavior and Backpressure Mechanics
- **Primary Goal:** Verify system behavior under memory, CPU, ring buffer, and socket exhaustion, enforcing resident memory ceilings ($\le 32\text{ MB}$) and CPU overhead limits ($\le 0.5\%$).
- **Tasks:**
  1. Configure static memory arenas in `crates/kargus-broker`:
     - Cap in-memory queue to 10,000 pending event envelopes ($\approx 8\text{ MB}$).
     - Cap deduplication store to 50,000 entries ($\approx 2\text{ MB}$).
  2. Implement backpressure signaling under queue saturation:
     - Drop excess telemetry when buffer fills; increment atomic drop counter `kargus_ringbuf_drops`.
     - Emit explicit `STREAM_DEGRADATION` log warning; never trigger unhandled panic or OOM crash.
  3. Verify local PEP independence:
     - Ensure Target PEP direct eBPF LSM and cgroup freezer operate reliably even under complete userspace event queue saturation.
  4. Implement CPU throttle in recovery loop:
     - Rate-limit post-partition state sync bursts to prevent CPU overhead exceeding $0.5\%$ nominal ceiling.
- **Deliverables:**
  - `crates/kargus-broker/src/backpressure.rs`
  - Integration stress tests verifying resident memory $\le 32\text{ MB}$ under sustained 100,000 events/sec load.
- **Invariants Enforced:** System Resource Ceilings (§1.5 of Roadmap), `INV-P11-01`.

---

## 3. Automated Verification Commands & Execution Runbook

To validate Phase `ENG-11`, execute the following automated verification suite:

### Step 1: Rust Unit and Invariant Verification
```bash
# Verify monotonic epoch persistence and sliding-window deduplication
cargo test --package kargus-common --lib epoch
cargo test --package kargus-common --lib dedup

# Verify Target PEP epoch fencing and anti-resurrection guards
cargo test --package kargus-pep --lib admission

# Verify Authorization Engine partition policy and E3–E5 freeze logic
cargo test --package kargus-auth --lib partition_policy
```

### Step 2: C++20 Causal DAG & Reconciliation Verification
```bash
# Verify paraconsistent state join and conflict mass retention
ctest --test-dir services/kargus-assess/build --output-on-failure
```

### Step 3: Linux Network Namespace Fault Injection Trials
```bash
# Initialize isolated network namespace topology
sudo testbed/netns/setup_topology.sh

# Run comprehensive fault matrix campaign (F1–F8)
sudo testbed/netns/run_fault_matrix.sh --output /tmp/kargus_trials.jsonl

# Teardown testbed topology
sudo testbed/netns/teardown_topology.sh
```

### Step 4: Metamorphic History & Safety Invariant Audit
```bash
# Audit recorded trial ledger against formal safety invariants
python3 tools/history_checker/checker.py /tmp/kargus_trials.jsonl
```

### Step 5: Overall Project Health & Contract Verification
```bash
# Run canonical repository verifier
python3 tools/verify_project.py
```

---

## 4. ENG-11 Exit Gate & MVP-2 Promotion Sign-Off Checklist

Before declaring Phase `ENG-11` complete and promoting the system to `INTEGRATION_VERIFIED` status, all exit gate criteria must be satisfied:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        PHASE ENG-11 EXIT GATE SIGN-OFF CHECKLIST                       │
├─────────────────────────────────────────────────────────────────────────────────┬──────┤
│ Criterion / Requirement                                                         │Status│
├─────────────────────────────────────────────────────────────────────────────────┼──────┤
│ 1. Safety properties checked during failure and recovery, not only steady state │ [ ]  │
│ 2. High-impact authority NEVER increases solely due to uncertainty (INV-P11-01) │ [ ]  │
│ 3. E3–E5 actions strictly freeze during network partition (INV-P11-02)          │ [ ]  │
│ 4. E0–E2 local containment actions continue autonomously with degraded marker   │ [ ]  │
│ 5. Monotonic epoch bumps advance across restart; zero authority resurrection    │ [ ]  │
│ 6. Duplicate messages suppressed; zero N_eff inflation (INV-P11-06, MR_1)       │ [ ]  │
│ 7. Reconciliation tests pass with complete recorded histories (INV-P11-12)     │ [ ]  │
│ 8. Metamorphic relations MR_1 through MR_7 audited with zero violations         │ [ ]  │
│ 9. Resident memory ceiling maintained <= 32 MB under resource exhaustion (F7)   │ [ ]  │
│ 10. CPU overhead <= 0.5% during steady state and fault recovery                 │ [ ]  │
│ 11. MVP-2 Promotion: System achieves INTEGRATION_VERIFIED status                │ [ ]  │
└─────────────────────────────────────────────────────────────────────────────────┴──────┘
```
