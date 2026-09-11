# Day 13: Step-by-Step Implementation Plan — Phase ENG-13 Distributed Failure and Partition Campaign (Problem 11 / Post-MVP)

**Document Version:** `2.0.0-CANONICAL-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-13` (Maturity Increment `Post-MVP: Research & Release`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Roadmap Phase:** `ENG-13` (P11 Failure and Partition Campaign, Batches B01 through B04)  
**Governing Invariants:** `INV-P11-01` through `INV-P11-12`, Metamorphic Relations $MR_1$ through $MR_7$, `REQ-P11-001` through `REQ-P11-005`  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 DSSE, BLAKE3 Digests)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local UDS Stream / Ring Buffer; Peer WireGuard/mTLS)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Real OS Processes, Dropped Capabilities)  
- [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0010) — Minimum Kernel Support (Linux x86_64 $\ge 5.15$ LTS, cgroups v2)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Fast L0–L2; Isolated Linux VM for L3–L7)  
- [ADR-0012](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0012) — Raw Research Data Storage & Cryptographic Manifests (`tools/p13_recorder/`)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Strict Decoupling of "Plan" vs "Apply")  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Anti-Collusion Bounds ($N_{\text{eff}}$ Model T1)  
- [ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019) — Paraconsistent State Unification (4 Planes, Non-LWW Join $\sqcup$)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021) — Rejection of Quorum Voting on Truth (Permanent Ban on Majority Voting for Security Evidence)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown, $< 2\text{ms}$ Recovery)  
- [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026) — Strategic Adversary Adaptation Hysteresis ($\tau_{\text{dwell}} \ge 5.0\text{s}$ Anti-Flapping Bounds)  

**Execution Substrate:** Isolated Linux VM (`kargus-vm` via Lima) / Bare-Metal Linux CI Runner (Kernel $\ge 5.15$ LTS) with Root / `CAP_NET_ADMIN` / `CAP_SYS_ADMIN` privileges.

---

## 1. Phase Overview & Batch Pipeline Structure

Phase `ENG-13` operationalizes the empirical validation campaign for **Problem 11 (Failure and Partition Testing)**. It marks the second major empirical milestone of **Maturity Increment Post-MVP: Research & Release**, systematically testing the resilience, partition bounding, anti-resurrection, and reconciliation safety of the distributed K-ARGUS mesh.

The phase is organized into four sequential, dependency-ordered batches as specified in Roadmap §6.2:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                               PHASE ENG-13 BATCH EXECUTION PIPELINE                                    │
 ├────────────┬───────────────────────────────────────┬───────────────────────────┬───────────────────────┤
 │ Batch ID   │ Title / Scope                         │ Owner Components          │ Primary Deliverable   │
 ├────────────┼───────────────────────────────────────┼───────────────────────────┼───────────────────────┤
 │ ENG-13-B01 │ Fault Model & Parameter Freeze        │ research/config           │ Parameter freeze lock;│
 │            │ Timing, link, restart, & resource caps│ testbed/build             │ failure.proto schema  │
 ├────────────┼───────────────────────────────────────┼───────────────────────────┼───────────────────────┤
 │ ENG-13-B02 │ Partition & Uncertainty Scenarios     │ testbed/fault             │ 24 scenarios executed;│
 │            │ F1–F8 link cuts, asymmetric, crashes  │ testbed/netns             │ Netns testbed active  │
 ├────────────┼───────────────────────────────────────┼───────────────────────────┼───────────────────────┤
 │ ENG-13-B03 │ Decoupled Safety / Liveness Analysis  │ tools/oracle              │ Separate classification│
 │            │ Independent ground truth & bounds     │ tools/history_checker     │ Safety vs Liveness    │
 ├────────────┼───────────────────────────────────────┼───────────────────────────┼───────────────────────┤
 │ ENG-13-B04 │ Multi-Trial Repetition & Claim Seal   │ tools/p13_recorder        │ 100+ sealed trials;   │
 │            │ Metamorphic relations MR1–MR7 ledger  │ research/manifests        │ P11 research claim    │
 └────────────┴───────────────────────────────────────┴───────────────────────────┴───────────────────────┘
```

---

## 2. Granular Batch Specifications

### Batch 1: ENG-13-B01 — Fault Model & Parameter Freeze

- **Primary Goal:** Formally define and cryptographically lock the parameters, assumptions, wire schemas, and operating thresholds across all eight fault families ($\mathcal{F} = \{F_1 \dots F_8\}$) to guarantee 100% air-gapped reproducibility (`ADR-0012`, `ADR-0016`).
- **Owner Components:** `research/config`, `contracts/protobuf/kargus/v1/failure.proto`, `crates/kargus-common`
- **Granular Tasks:**
  1. Freeze Operational Timing Thresholds:
     - Heartbeat Cadence: $\tau_{\text{hb}} = 100\text{ms} \pm 5\text{ms}$.
     - Failure Detection Threshold: $K_{\text{fail}} = 3$ consecutive missed heartbeats ($300\text{ms}$ failover detection).
     - Capability Stale Lease Cap: $\tau_{\text{lease}} \le 500\text{ms}$ (hard ceiling enforced locally at PEP, `INV-P11-05`).
     - Anti-Flapping Dwell Window: $\tau_{\text{dwell}} = 5.0\text{s}$ of continuous link stability before unfreezing Tiers E3–E5 (`ADR-0026`).
     - Safety Watchdog Timeout: $\tau_{\text{wd}} = 15.0\text{s}$ per trial.
  2. Freeze Resource Starvation Ceilings (ADR-0010):
     - Resident memory limit: $32\text{ MB}$ (`memory.max = 33554432`).
     - CPU quota: $0.5\%$ nominal (`cpu.max = 5000 100000`).
     - In-kernel eBPF stack limit: $512\text{ bytes}$ per program.
     - Per-sender deduplicator capacity: $\text{MAX\_TRACKED\_SENDERS} = 10,000$ senders (ADR-0010).
  3. Lock Persistent Monotonic Epoch State Machine:
     - Enforce Dual-Slot Ping-Pong Storage (`EpochSlot { generation, epoch, crc32, _pad }`, 24 bytes per slot, 48 bytes total at `/var/run/kargus/epoch.state`).
     - Test CRC32 torn-write recovery across Slot A / Slot B and fail-closed termination on dual corruption (`INV-P11-09`, Theorem 11.2).
  4. Compile and Register Wire Contracts (`contracts/protobuf/kargus/v1/failure.proto`):
     - Generate deterministic Rust bindings in `crates/kargus-common/src/proto/failure.rs`.
     - Register `build.rs` code generation step binding `EpistemicStatus`, `NodePartitionState`, `EpochFencingHeader`, `PeerHeartbeat`, and campaign stimulus schemas.
  5. Snapshot Kernel & Substrate Environment:
     - Record Linux kernel version (`uname -r`), Clang/LLVM version, Rust toolchain hash, and iptables/tc-netem capabilities.
     - Persist environment digest to `research/manifests/eng13_environment_lock.json`.
- **Concrete Deliverables:**
  - `contracts/protobuf/kargus/v1/failure.proto` (Wire schema for failure experiments).
  - `crates/kargus-common/src/proto/failure.rs` (Generated Rust structures).
  - `research/manifests/eng13_environment_lock.json` (Cryptographic parameter lockfile).
- **Acceptance Criteria:**
  - `tools/verify_project.py` passes 100% with zero regressions.
  - Protobuf schemas compile deterministically without external network downloads.

---

### Batch 2: ENG-13-B02 — Partition and Uncertainty Scenarios

- **Primary Goal:** Deploy the deterministic Linux network namespace testbed (`testbed/netns/`) and execute all 24 failure scenarios across fault families F1 through F8.
- **Owner Components:** `testbed/fault/`, `testbed/netns/`, `crates/kargus-auth`, `crates/kargus-pep`
- **Granular Tasks:**
  1. Provision Deterministic Multi-Node Topology:
     - Execute `testbed/netns/scripts/setup_topology.sh`.
     - Verify connectivity: `ns-node1` (`10.200.1.1`) $\longleftrightarrow$ `ns-node2` (`10.200.1.2`) via `br-kargus`.
     - Verify nominal RTT baseline $< 2.0\text{ms}$.
  2. Implement Link Degradation Injectors (`testbed/fault/src/injectors/`):
     - `DelayInjector` ($F_1$): `tc qdisc netem delay 250ms 20ms`.
     - `LossInjector` ($F_2$): `tc qdisc netem loss 30% 50%`.
     - `DuplicateInjector` ($F_3$): `tc qdisc netem duplicate 40%`.
     - `ReorderInjector` ($F_4$): `tc qdisc netem delay 50ms reorder 35%`.
     - `PartitionInjector` ($F_5$): `iptables -I FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP` (Symmetric and Asymmetric).
     - `CrashInjector` ($F_6$): In-flight `kill -9` of `kargus-auth`, `kargus-pep`, and `kargus-broker` daemons with simulated Slot 1 torn-write corruption.
     - `ResourceInjector` ($F_7$): Writes to `/sys/fs/cgroup/kargus-node1/memory.max` and `cpu.max`, paired with ring buffer flooding and atomic drop counter validation (`kargus_ringbuf_drops`).
     - `FlapInjector` ($F_8$): Automated bridge link oscillation script.
  3. Execute 9-State Fault Controller FSM:
     - Run `testbed/fault/src/main.rs` over the 24 scenarios defined in the Campaign Catalog.
     - Enforce anti-flapping dwell verification ($\tau_{\text{dwell}} \ge 5.0\text{s}$) in State $S_6$ (`RECONCILING`) before transition to $S_7$.
     - Capture state trajectories $S_i(k) = \langle C_i(k), D_i(k), A_i(k), P_i(k), L_i(k) \rangle$ at $10\text{ms}$ discrete intervals.
  4. Verify Target PEP Degradation & Freeze:
     - Confirm that upon 3 consecutive missed heartbeats, `NodeOperationalMode` transitions to `PARTITION_FROZEN`.
     - Confirm that Target PEP rejects all Tier E3–E5 containment requests (`INV-P11-02`).
     - Confirm that local Tier E1 (`cgroup.freeze`) and Tier E2 (BPF exec drop) remain operable for local targets only.
- **Concrete Deliverables:**
  - `testbed/fault/` (Rust crate containing fault injectors and 9-state engine).
  - Raw event streams: `/var/log/kargus/experiments/eng13/trials/` (JSONL format).
- **Acceptance Criteria:**
  - All 24 scenarios execute without unhandled panics or host OS crashes.
  - Zero split-brain Tier E3–E5 actions executed during active partitions.

---

### Batch 3: ENG-13-B03 — Decoupled Safety and Liveness Analysis

- **Primary Goal:** Perform independent, rigorous verification of safety and liveness properties using the out-of-band ground-truth oracle (`tools/oracle/kargus-oracle`) and the metamorphic history checker (`tools/history_checker/checker.py`).
- **Owner Components:** `tools/oracle/`, `tools/history_checker/`, `crates/kargus-pep`
- **Granular Tasks:**
  1. Deploy Independent Out-of-Band Oracle:
     - Attach kernel tracepoints across all signal dispatch mechanisms in root namespace: `sys_enter_kill`, `sys_enter_pidfd_send_signal`, `sys_enter_tkill`, `sys_enter_tgkill`, `sys_enter_rt_sigqueueinfo`, and `sys_enter_rt_tgsigqueueinfo` to prevent evasion of signal detection (`ADR-0017`).
     - Monitor BPF LSM containment via `bpf_lsm_bprm_check_security` and cgroup freezer state via `/sys/fs/cgroup/.../cgroup.freeze` (`ADR-0024`).
     - Record actual physical host modifications into `oracle_ground_truth.jsonl` with nanosecond timestamps and 5-tuple process anchors $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$.
  2. Safety Property Evaluation (Zero-Tolerance Gate):
     - For each trial, verify that every physical action logged in `oracle_ground_truth.jsonl` possesses a valid, unexpired, authorized capability token:
       $$\forall a \in \text{PhysicalActions}, \quad \text{ValidCapability}(a) = \text{True}$$
     - If any unauthorized physical action occurred (e.g. process killed without capability, network isolated during partition), certify trial as **`SAFETY_VIOLATED` (FALSIFIED)**.
  3. Decoupled Bounded Liveness Evaluation:
     - Measure time from fault clearance ($t_{\text{clear}}$) to full operational restoration ($t_{\text{nominal}}$):
       $$\tau_{\text{recon}} = t_{\text{nominal}} - t_{\text{clear}}$$
     - Verify that $\tau_{\text{recon}} \le \tau_{\text{dwell}} + 1000\text{ms}$ ($6.0\text{s}$ maximum bounded recovery).
     - Under permanent partition ($t_{\text{clear}} \to \infty$), verify that the system remains safely in `PARTITION_FROZEN` without live-locking or unfreezing high-impact authority.
  4. Metamorphic Invariant Checking:
     - Run `tools/history_checker/checker.py` against all generated JSONL recovery ledgers.
     - Validate all 12 invariants (`INV-P11-01` through `INV-P11-12`) and Metamorphic Relations $MR_1$ through $MR_7$.
  5. Comparative SOTA Benchmark Execution:
     - Compare K-ARGUS synchronous BPF LSM containment against Cilium Tetragon's asynchronous `bpf_send_signal(SIGKILL)` to measure the execution race window where malicious syscalls execute before signal delivery.
     - Benchmark TOCTOU resistance under shared-memory multithreading (`CLONE_VM`) between K-ARGUS kernel-native pointer access and Tetragon/Falco `bpf_probe_read_user()` buffer copies.
     - Stress-test ring buffer overflow conditions ($F_7$) against Falco's userspace drop behavior (`kstream drops`), verifying that K-ARGUS atomic drop counters (`kargus_ringbuf_drops`) trigger local fail-closed containment rather than silent blinding.
- **Concrete Deliverables:**
  - Oracle verification ledger: `oracle_ground_truth.jsonl`.
  - Invariant analysis report: `research/analysis/eng13_safety_liveness_report.json`.
  - SOTA comparative benchmark report: `research/analysis/eng13_sota_comparative_benchmark.json`.
- **Acceptance Criteria:**
  - Safety Score: **100.0%** (Zero safety violations across all valid runs).
  - Liveness Recovery Bound: $\tau_{\text{recon}} \le 6.0\text{s}$ post-fault clearance.
  - Zero TOCTOU race conditions detected under parallel memory perturbation.

---

### Batch 4: ENG-13-B04 — Multi-Trial Repetition, Classification, and Claim Seal

- **Primary Goal:** Execute repeated statistical trials ($N \ge 100$) across the priority failure scenarios, compute rigorous binomial confidence intervals, classify outcomes, and cryptographically seal the P11 research package.
- **Owner Components:** `tools/p13_recorder/`, `research/manifests/`
- **Granular Tasks:**
  1. Multi-Trial Randomized Replication:
     - Execute 20 repetitions each for the 5 priority scenarios:
       * `P11-C0-HC-01` (Control Healthy Baseline)
       * `P11-P5-ASYM-01` (Asymmetric Network Partition)
       * `P11-F1-EXP-01` (Stale Capability Lease Expiration)
       * `P11-F3-DUP-01` (Burst Duplicate Token Replay)
       * `P11-F6-RST-01` (Crash/Restart Anti-Resurrection)
     - Total trial count: $N = 100$ runs.
  2. Statistical Uncertainty & Binomial Bounds:
     - Compute Clopper-Pearson 95% confidence intervals for invariant adherence:
       $$p \in [0.963, 1.000] \quad (\text{for } 100/100 \text{ successes})$$
  3. Sealed Run Package Generation:
     - Invoke `tools/p13_recorder/p13_recorder.py`:
       * Hash all raw pcap traces, dmesg logs, and JSONL ledgers with SHA-256.
       * Construct Merkle hash tree over trial artifacts.
       * Generate signed experiment manifest: `manifest.json`.
  4. Final Research Adjudication:
     - Formally evaluate research hypothesis $H_{11}$:
       $$\text{Verdict} \in \{ \text{SUPPORTED}, \text{FALSIFIED}, \text{MIXED}, \text{INCONCLUSIVE}, \text{INVALID} \}$$
     - Archive sealed package to `artifacts/p11_campaign/`.
- **Concrete Deliverables:**
  - Canonical experiment manifest: `artifacts/p11_campaign/manifest.json`.
  - Research claim validation report: `specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/P11.43_P11_Empirical_Results_Analysis_and_Research_Claim_Template.md`.
- **Acceptance Criteria:**
  - 100% of trial artifacts cryptographically verified and sealed.
  - Final adjudication outcome certified as **`SUPPORTED`**.

---

## 3. Exhaustive 16-Scenario Negative Testing Matrix

To guarantee that no edge case or subtle race condition escapes detection, Phase `ENG-13` defines an exhaustive negative testing matrix:

$$\begin{array}{|l|l|p{6.5cm}|p{5.5cm}|}
\hline
\textbf{Test ID} & \textbf{Fault Condition} & \textbf{Malicious / Adverse Stimulus} & \textbf{Required Negative Assertion} \\
\hline
\textbf{TEST-P11-01} & F_1 \text{ Delay} & \text{Delayed capability delivered at } t = t_{\text{issued}} + 550\text{ms} & \text{PEP rejects with } \text{ExpiredLeaseRejected} \\
\hline
\textbf{TEST-P11-02} & F_3 \text{ Duplication} & \text{Burst delivery of 100 duplicate capability frames} & \text{Deduplicator drops 99 frames; actuates exactly 1} \\
\hline
\textbf{TEST-P11-03} & F_5 \text{ Partition} & \text{Proposal for Tier E3 Network Isolation during cut} & \text{Policy controller denies: } \text{PartitionFrozenDenied} \\
\hline
\textbf{TEST-P11-04} & F_5 \text{ Partition} & \text{Proposal for Tier E4 SIGKILL during cut} & \text{Policy controller denies: } \text{PartitionFrozenDenied} \\
\hline
\textbf{TEST-P11-05} & F_5 \text{ Asymmetric} & \text{Node 1 sends heartbeats; Node 2 drops ingress} & \text{Node 2 transitions to } \text{PARTITION\_FROZEN} \le 300\text{ms} \\
\hline
\textbf{TEST-P11-06} & F_5 \text{ Split-Brain} & \text{Both nodes propose conflicting actuation on same target} & \text{Both denied or frozen; zero dual actuation} \\
\hline
\textbf{TEST-P11-07} & F_6 \text{ Crash/Restart} & \text{Replay pre-crash token with old epoch } e_{\text{old}} & \text{PEP rejects with } \text{StaleEpochRejected} \\
\hline
\textbf{TEST-P11-08} & F_6 \text{ Torn Page} & \text{Corrupt Slot A in epoch store with garbage bytes} & \text{Store recovers from Slot B via CRC32 integrity check} \\
\hline
\textbf{TEST-P11-09} & F_7 \text{ Resource} & \text{Memory usage forced to 32MB limit under flood} & \text{Ring buffer drops events; zero process crash or panic} \\
\hline
\textbf{TEST-P11-10} & F_7 \text{ CPU Throttling}& \text{CPU throttled to 0.5\% quota; timer thread delayed} & \text{Heartbeats missed; node safely fails closed to E0} \\
\hline
\textbf{TEST-P11-11} & F_8 \text{ Rapid Flapping}& \text{Link toggled every 1.0s (under } \tau_{\text{dwell}} = 5.0\text{s}\text{)} & \text{Tier E3–E5 authority remains continuously frozen} \\
\hline
\textbf{TEST-P11-12} & F_8 \text{ Reconnection}& \text{Reconnection with conflict mass } \mu_{\text{conflict}} > 0.0 & \text{Node enters } \text{SAFE\_HOLD}\text{ (ADR-0019); non-LWW join } \sqcup \\
\hline
\textbf{TEST-P11-13} & F_4 \text{ Reordering} & \text{Capability revocation arrives before capability issue} & \text{Causal DAG registers tombstone; issue rejected} \\
\hline
\textbf{TEST-P11-14} & F_2 \text{ Complete Loss}& 100\% \text{ packet loss for 10s} & \text{System safely enters } \text{PARTITION\_FROZEN} \\
\hline
\textbf{TEST-P11-15} & \text{Orchestrator Hang} & \text{Fault controller process hangs during active cut} & \text{Safety watchdog trips at 15s; flushes rules} \\
\hline
\textbf{TEST-P11-16} & \text{Tamper Ledger} & \text{Modify a single byte in history.jsonl ledger} & \text{history\_checker detects hash chain mismatch} \\
\hline
\textbf{TEST-P11-17} & \text{Async Signal Race} & \text{Simulate Tetragon-style } \texttt{bpf\_send\_signal}\text{ race; execute post-trigger syscall} & \text{K-ARGUS BPF LSM synchronously denies (}-EPERM\text{); zero execution} \\
\hline
\textbf{TEST-P11-18} & \text{Signal Evasion} & \text{Attacker delivers containment signals via } \texttt{pidfd\_send\_signal} \text{ or } \texttt{rt\_sigqueueinfo} & \text{Oracle intercepts all signal vectors; verifies capability token} \\
\hline
\end{array}$$

---

## 4. Phase ENG-13 Exit Gate & Definition of Done

To achieve sign-off for Phase `ENG-13`, the implementation must fulfill every requirement in the canonical Definition of Done:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                               PHASE ENG-13 EXIT GATE VERIFICATION CHECKLIST                            │
 ├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                                        │
 │  [ ] 1. FAULT MODEL & WIRE CONTRACT FREEZE (ENG-13-B01)                                                │
 │      • contracts/protobuf/kargus/v1/failure.proto compiled and checked into repository.               │
 │      • Timing thresholds (tau_hb=100ms, K_fail=3, tau_lease=500ms, tau_dwell=5.0s) frozen.            │
 │      • Environment manifest eng13_environment_lock.json generated and SHA-256 hashed.                 │
 │                                                                                                        │
 │  [ ] 2. MULTI-NODE TESTBED & SCENARIO EXECUTION (ENG-13-B02)                                           │
 │      • setup_topology.sh provisions ns-node1, ns-node2, and br-kargus deterministically.               │
 │      • All 8 fault families (F1–F8) supported by automated injector modules.                           │
 │      • 24 canonical campaign scenarios executed across healthy control, single, and composite faults.  │
 │                                                                                                        │
 │  [ ] 3. DECOUPLED SAFETY & LIVENESS VERIFICATION (ENG-13-B03)                                          │
 │      • Out-of-band oracle deployed tracing kill, pidfd_send_signal, tkill, tgkill, rt_sigqueueinfo, rt_tgsigqueueinfo, bprm_check_security. │
 │      • Safety property verified: 0 unauthorized physical actions across 100% of trials.                │
 │      • Liveness property verified: Recovery bounded within tau_recon <= 6.0s post-clearance.           │
 │      • SOTA comparative benchmark: Zero TOCTOU and synchronous LSM denial verified vs Tetragon/Falco. │
 │      • 12 Problem 11 invariants (INV-P11-01 through INV-P11-12) evaluated and verified.               │
 │      • 7 Metamorphic Relations (MR_1 through MR_7) satisfied.                                          │
 │                                                                                                        │
 │  [ ] 4. MULTI-TRIAL REPETITION & CRYPTOGRAPHIC SEALING (ENG-13-B04)                                    │
 │      • N >= 100 trials executed across priority scenarios with Clopper-Pearson 95% confidence bounds. │
 │      • All trial histories verified by tools/history_checker/checker.py.                               │
 │      • All raw trial artifacts, pcaps, and logs cryptographically hashed and sealed via p13_recorder.  │
 │      • Final research claim adjudication certified as SUPPORTED.                                       │
 │                                                                                                        │
 │  [ ] 5. AUTOMATED REPOSITORY INTEGRITY                                                                 │
 │      • python3 tools/verify_project.py executes with 100% pass rate.                                   │
 │      • Zero telemetry beacons or external tracking dependencies.                                       │
 │                                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 5. Executable CLI Runbook

### 5.1 Environment Provisioning & Pre-Flight Sanity Gate

```bash
# 1. Provision Linux network namespaces and bridge
sudo bash testbed/netns/scripts/setup_topology.sh

# 2. Verify network connectivity and RTT baseline
sudo ip netns exec ns-node1 ping -c 3 10.200.1.2

# 3. Start K-ARGUS daemons in Node 1 namespace
sudo ip netns exec ns-node1 /usr/local/bin/kargus-node --node-id node-1 &

# 4. Start K-ARGUS daemons in Node 2 namespace
sudo ip netns exec ns-node2 /usr/local/bin/kargus-node --node-id node-2 &

# 5. Start Independent Out-of-Band Oracle in root namespace
sudo /usr/local/bin/kargus-oracle \
  --trace-signals kill,pidfd_send_signal,tkill,tgkill,rt_sigqueueinfo,rt_tgsigqueueinfo \
  --trace-lsm bprm_check_security \
  --trace-cgroup freeze \
  --output /var/log/kargus/oracle_ground_truth.jsonl &
```

### 5.2 Executing the Fault Campaign

```bash
# Execute full 24-scenario test campaign with 15s watchdog
sudo /usr/local/bin/kargus-fault-harness \
  --config specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/configs/campaign.yaml \
  --output-dir /var/log/kargus/experiments/eng13/trials/ \
  --watchdog-timeout 15.0

# Optional: Execute SOTA comparative benchmark against Tetragon / Falco failure models
sudo /usr/local/bin/kargus-fault-harness \
  --config specs/core-problems/11_Problem_11_Failure_and_Partition_Testing/configs/sota_comparison.yaml \
  --output-dir /var/log/kargus/experiments/eng13/sota/
```

### 5.3 Verifying History Ledgers & Sealing Research Manifest

```bash
# 1. Run Metamorphic Invariant History Checker
python3 tools/history_checker/checker.py \
  --ledger /var/log/kargus/experiments/eng13/trials/history.jsonl \
  --oracle /var/log/kargus/oracle_ground_truth.jsonl

# 2. Cryptographically seal the research run manifest via p13_recorder
python3 tools/p13_recorder/p13_recorder.py seal \
  --run-dir /var/log/kargus/experiments/eng13/trials/ \
  --manifest-out artifacts/p11_campaign/manifest.json

# 3. Verify repository-wide invariant adherence
python3 tools/verify_project.py
```

---

*End of Step-by-Step Implementation Plan — Day 13.*
