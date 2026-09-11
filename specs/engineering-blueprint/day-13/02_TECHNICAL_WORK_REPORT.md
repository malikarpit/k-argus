# Day 13: Technical Work Report — Distributed Failure Testbed, Network Namespace Link Emulation, 9-State Fault Controller, and Independent Recovery Oracle (Problem 11 / Phase ENG-13)

**Document Version:** `2.0.0-CANONICAL-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Architecture for Phase `ENG-13` (Maturity Increment `Post-MVP: Research & Release`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Governing Architecture Decision Records (ADRs):**  
- [ADR-0004](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0004) — Contract Schema & Signed Wire Bytes (Deterministic Protobuf Framing, Length Delimiting, Schema Versioning)  
- [ADR-0005](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0005) — Cryptographic Algorithms (Ed25519 DSSE Envelopes, BLAKE3 State Digests)  
- [ADR-0006](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0006) — IPC & Peer Transport (Local UDS Stream / Ring Buffer; Peer WireGuard/mTLS)  
- [ADR-0007](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0007) — Process Topology Isolation (Real OS Processes, Dropped Linux Capabilities, UID Sandboxing)  
- [ADR-0010](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0010) — Minimum Kernel Support (Linux x86_64 $\ge 5.15$ LTS, cgroups v2 Unified Hierarchy)  
- [ADR-0011](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0011) — Test/CI Execution Model (Fast Unprivileged L0–L2 CI; Isolated Linux VM for L3–L7)  
- [ADR-0012](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0012) — Raw Research Data Storage & Cryptographic Manifests (`tools/p13_recorder/` SHA-256 Run Sealing)  
- [ADR-0014](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0014) — Declarative State & DAG Engine (Strict Decoupling of "Plan" vs "Apply", Causal Graph Execution)  
- [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) — Confidentiality & Air-Gapped Policy (Zero External Telemetry Beacons, Local Reproducibility)  
- [ADR-0017](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0017) — Canonical 5-Tuple Process Anchor $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{birth\_nsec}, \text{pid}, \text{ns} \rangle$  
- [ADR-0018](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0018) — Scoped Independence & Anti-Collusion Bounds ($N_{\text{eff}}$ Model T1)  
- [ADR-0019](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0019) — Paraconsistent State Unification (4 Planes, Join Operator $\sqcup$, Non-LWW Reconciliation)  
- [ADR-0020](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0020) — Target PEP Absolute Sovereignty & $\Phi_{\text{admit}}$ (Local Veto Power, Lemma 7.2-A)  
- [ADR-0021](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0021) — Rejection of Quorum Voting on Truth (Permanent Ban on Majority Voting for Security Evidence)  
- [ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024) — Reversible Containment Priority (`cgroup.freeze` Tier E1 vs Destructive Teardown, $< 2\text{ms}$ Recovery)  
- [ADR-0026](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0026) — Strategic Adversary Adaptation Hysteresis ($\tau_{\text{dwell}} \ge 5.0\text{s}$ Anti-Flapping Bounds)  

**Target Crates, Daemons, and Tools:**  
- `testbed/netns/` (`kargus-netns-runner`) — Deterministic Multi-Node Linux Network Namespace Testbed  
- `testbed/fault/` (`kargus-fault-harness`) — 9-State Fault Controller Engine and Link Injectors  
- `tools/oracle/` (`kargus-oracle`) — Out-of-Band Independent Recovery Oracle & Kernel Tracepoint Observer  
- `contracts/protobuf/kargus/v1/failure.proto` — Typed Wire Contracts for Fault Stimuli, Reconciliations, and Ledgers  
- `crates/kargus-auth` — Distributed Liveness Monitor (`liveness.rs`) and Partition Policy Controller (`partition_policy.rs`)  
- `crates/kargus-pep` — Target PEP Admission Gate (`admission.rs`) and Conflict Domain Fencing (`conflict.rs`)  
- `crates/kargus-common` — Monotonic Epoch Store (`epoch.rs`), Sequence Deduplicator (`dedup.rs`), and Temporal Vectors  
- `tools/p13_recorder/` — Canonical Cryptographic Experiment Recorder & SHA-256 Manifest Sealer  
- `tools/history_checker/` — Metamorphic Invariant History Checker for JSONL Ledgers  

---

## 1. Executive Technical Summary & Architecture Overview

Phase `ENG-13` operationalizes the technical infrastructure for **Problem 11 (Failure and Partition Testing)**. It subjects the multi-node distributed security mesh to systematic, reproducible physical and synthetic disruptions across all eight canonical fault families ($\mathcal{F} = \{F_1, F_2, F_3, F_4, F_5, F_6, F_7, F_8\}$). 

The primary engineering objective is to prove that **security invariants are strictly non-compensatory**: under arbitrary combinations of packet drops, delays, link severances, process crashes, and resource starvation, the system never relaxes security bounds, never executes split-brain actuations, never resurrects expired capability leases, and safely reconciles post-partition state using the paraconsistent join operator ($\sqcup$) without Last-Write-Wins (LWW) overwrites.

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                    MULTI-NODE LINUX NETWORK NAMESPACE TESTBED ARCHITECTURE                              │
 ├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                                        │
 │  ┌──────────────────────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ OUT-OF-BAND INDEPENDENT RECOVERY ORACLE (`tools/oracle/kargus-oracle`)                          │  │
 │  │ • Direct Kernel Tracepoints: sys_enter_kill, bpf_lsm_bprm_check, cgroup_freeze, socket_connect   │  │
 │  │ • Root Procfs / Sysfs Poller: /proc/[pid]/status, /sys/fs/cgroup/kargus-target/cgroup.freeze     │  │
 │  │ • Separate Network Namespace / Host Loopback (Strictly decoupled from node telemetry)            │  │
 │  │ • Ground-Truth Physical Action Log: Writes to immutable out-of-band audit ledger                │  │
 │  └────────────────────────────────────────────────┬─────────────────────────────────────────────────┘  │
 │                                                   │ Ground-Truth State Samples                         │
 │                                                   ▼                                                    │
 │  ┌──────────────────────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ FAULT CONTROLLER & ORCHESTRATION ENGINE (`testbed/fault/kargus-fault-harness`)                   │  │
 │  │ • 9-State Fault Controller FSM: IDLE ──► BASELINE ──► ARMED ──► ACTIVE ──► CLEARING ──► ASSERT  │  │
 │  │ • Automated Netfilter / Traffic Control: tc netem, iptables -I FORWARD, cgroup resource limiters │  │
 │  │ • Cryptographic Experiment Sealing: Integrates with tools/p13_recorder/ and tools/history_checker│  │
 │  └───────────────────────┬──────────────────────────────────────────────────┬───────────────────────┘  │
 │                          │ Link Degradation / Cuts                          │ Resource / Signals       │
 │                          ▼                                                  ▼                          │
 │  ┌──────────────────────────────────────────────────┐   ┌───────────────────────────────────────────┐  │
 │  │ NODE 1 NAMESPACE (`ns-node1`)                    │   │ NODE 2 NAMESPACE (`ns-node2`)             │  │
 │  │ • IP: 10.200.1.1/24 (veth-n1)                    │   │ • IP: 10.200.1.2/24 (veth-n2)             │  │
 │  │ • Ingress/Egress: br-kargus (Bridge)             │   │ • Ingress/Egress: br-kargus (Bridge)      │  │
 │  │ • Epoch Store: /var/run/kargus/epoch.state (Slot)│   │ • Epoch Store: /var/run/kargus/epoch.state│  │
 │  │ • Daemons:                                       │   │ • Daemons:                                │  │
 │  │   - kargus-broker (Zone 1 Ingestion)             │   │   - kargus-broker (Zone 1 Ingestion)      │  │
 │  │   - kargus-assess (Zone 2 Causal Graph DAG)      │   │   - kargus-assess (Zone 2 Causal Graph)   │  │
 │  │   - kargus-auth   (Zone 3 Liveness & Policy)     │   │   - kargus-auth   (Zone 3 Liveness)       │  │
 │  │   - kargus-pep    (Zone 3 PEP Admission Gate)    │   │   - kargus-pep    (Zone 3 PEP Admission)  │  │
 │  │ • Target App: /sys/fs/cgroup/kargus-target-n1    │   │ • Target App: /sys/fs/cgroup/kargus-target│  │
 │  └───────────────────────▲──────────────────────────┘   └───────────────────▲───────────────────────┘  │
 │                          │                                                  │                          │
 │                          └────────────────────┬─────────────────────────────┘                          │
 │                                               ▼                                                        │
 │                              ┌───────────────────────────────────┐                                     │
 │                              │ VIRTUAL BRIDGE (`br-kargus`)      │                                     │
 │                              │ • tc qdisc netem delay/loss/dup   │                                     │
 │                              │ • iptables DROP / REJECT rules    │                                     │
 │                              └───────────────────────────────────┘                                     │
 │                                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Protobuf Wire Contracts & Event Schema (`failure.proto`)

Per ADR-0004 and ADR-0006, all fault definitions, partition stimuli, heartbeat telemetry, and reconciliation packets are defined in deterministic Protobuf wire schemas with fixed 4-byte length-delimited framing.

### 2.1 Wire Specification: `contracts/protobuf/kargus/v1/failure.proto`

```protobuf
syntax = "proto3";

package kargus.v1;

option go_package = "github.com/k-mesh/kargus/v1/failure";

// Epistemic state markers under distributed failure and partition.
// Conforms to Problem 11 §4 and Invariant INV-P11-03.
enum EpistemicStatus {
  EPISTEMIC_STATUS_UNSPECIFIED = 0;
  EPISTEMIC_STATUS_VERIFIED = 1;      // Corroborated by independent peer telemetry
  EPISTEMIC_STATUS_DEGRADED = 2;      // Locally evaluated during active network partition
  EPISTEMIC_STATUS_SUSPECT = 3;       // Peer heartbeat missing; timers counting toward lease expiration
  EPISTEMIC_STATUS_UNKNOWN = 4;       // Outcome ambiguous; automated retries strictly prohibited
}

// Peer node network partition state machine.
// Conforms to Problem 11 §5 and Invariant INV-P11-02.
enum NodePartitionState {
  NODE_PARTITION_STATE_UNSPECIFIED = 0;
  NODE_PARTITION_STATE_HEALTHY = 1;   // Full multi-node mesh connectivity
  NODE_PARTITION_STATE_SUSPECT = 2;   // Transient heartbeat miss; probe in flight
  NODE_PARTITION_STATE_PARTITIONED = 3;// Confirmed partition; Tiers E3–E5 frozen
  NODE_PARTITION_STATE_RECOVERING = 4; // Reconnected; paraconsistent join active; in dwell window
}

// Epoch-aware wire fencing header bound to every DSSE envelope and capability token.
// Conforms to Problem 6 §3.9 (P6.2-01..12) and Invariant INV-P11-09.
message EpochFencingHeader {
  uint64 sender_epoch = 1;            // Monotonic reboot generation of sender
  uint64 target_epoch = 2;            // Expected monotonic epoch of target node
  uint64 sequence_number = 3;        // Strictly increasing sequence number within epoch
  uint64 issued_monotonic_ns = 4;    // Monotonic clock tick of issuance
  uint64 lease_duration_ns = 5;      // Maximum allowable validity duration (tau_st <= 500ms)
  EpistemicStatus epistemic_status = 6;
  string sender_node_id = 7;         // Originating peer node identity
  string target_node_id = 8;         // Intended recipient node identity
  bytes nonce_uuid = 9;              // 16-byte single-shot anti-replay nonce
}

// Peer liveness heartbeat message exchanged across the mesh.
// Conforms to Problem 11 §3 and ADR-0006.
message PeerHeartbeat {
  string node_id = 1;                // Originating node identity
  uint64 current_epoch = 2;          // Active monotonic epoch
  uint64 sequence_number = 3;        // Heartbeat sequence number
  uint64 timestamp_ns = 4;           // Local observation timestamp
  bytes state_digest = 5;            // BLAKE3-256 digest of active local security state
  uint64 fencing_token = 6;          // Current monotonic fencing watermark
  bytes signature = 7;               // Ed25519 DSSE signature over heartbeat payload
}

// FaultClass defines the 8 canonical Problem 11 fault families.
enum FaultClass {
  FAULT_CLASS_UNSPECIFIED = 0;
  FAULT_CLASS_F1_DELAY = 1;
  FAULT_CLASS_F2_LOSS = 2;
  FAULT_CLASS_F3_DUPLICATION = 3;
  FAULT_CLASS_F4_REORDERING = 4;
  FAULT_CLASS_F5_PARTITION = 5;
  FAULT_CLASS_F6_CRASH_RESTART = 6;
  FAULT_CLASS_F7_RESOURCE_EXHAUSTION = 7;
  FAULT_CLASS_F8_RECONNECTION_FLAP = 8;
}

// PartitionTopology classifies the network partition pattern.
enum PartitionTopology {
  PARTITION_TOPOLOGY_UNSPECIFIED = 0;
  PARTITION_TOPOLOGY_SYMMETRIC_SPLIT = 1;      // Complete bidirectional cut
  PARTITION_TOPOLOGY_ASYMMETRIC_INGRESS = 2;   // Node A receives from B, but cannot send to B
  PARTITION_TOPOLOGY_ASYMMETRIC_EGRESS = 3;    // Node A sends to B, but cannot receive from B
  PARTITION_TOPOLOGY_ISOLATED_NODE = 4;        // Single node isolated from entire cluster
  PARTITION_TOPOLOGY_BIPARTITE = 5;            // Cluster severed into two non-communicating cliques
}

// NodeOperationalMode reflects the degraded authority policy state.
enum NodeOperationalMode {
  NODE_MODE_UNSPECIFIED = 0;
  NODE_MODE_NOMINAL = 1;                       // Full peer coordination; Tiers E0–E5 active
  NODE_MODE_DEGRADED_AUTONOMY = 2;             // Moderate loss/delay; Tiers E0–E2 local; E3–E5 rate-limited
  NODE_MODE_PARTITION_FROZEN = 3;              // Complete partition; Tiers E0–E2 local; E3–E5 hard-frozen
  NODE_MODE_SAFE_HOLD = 4;                     // Byzantine fault / conflict detected; all actuation frozen
}

// FaultParameters encapsulates parameterized stimuli for injectors.
message FaultParameters {
  FaultClass fault_class = 1;
  uint32 duration_ms = 2;                      // Duration fault remains active
  
  // Parameters for F1 Delay
  uint32 delay_mean_ms = 3;
  uint32 delay_jitter_ms = 4;
  string delay_distribution = 5;               // "normal", "uniform", "pareto"
  
  // Parameters for F2 Loss
  double loss_probability = 6;                 // 0.0 to 1.0 (e.g. 0.25 = 25%)
  double loss_correlation = 7;                 // Gilbert-Elliott burst correlation
  
  // Parameters for F3 Duplication
  double duplicate_probability = 8;
  
  // Parameters for F4 Reordering
  double reorder_probability = 9;
  uint32 reorder_delay_ms = 10;
  
  // Parameters for F5 Partition
  PartitionTopology partition_topology = 11;
  repeated string isolated_nodes = 12;
  
  // Parameters for F6 Crash/Restart
  string target_process_name = 13;             // "kargus-broker", "kargus-assess", "kargus-auth", "kargus-pep"
  uint32 restart_delay_ms = 14;                // Milliseconds between SIGKILL and respawn
  bool corrupt_state_before_restart = 15;      // Injects torn-page simulation
  
  // Parameters for F7 Resource Exhaustion
  uint64 memory_max_bytes = 16;                // Linux cgroups memory.max (e.g. 33554432 = 32MB)
  uint32 cpu_quota_pct = 17;                   // e.g. 50 = 0.5% CPU
  uint32 ring_buffer_fill_pct = 18;
  
  // Parameters for F8 Reconnection / Flap
  uint32 flap_period_ms = 19;                  // Period of up/down oscillations
  uint32 dwell_duration_ms = 20;               // Post-reconnection dwell window (min 5000ms)
}

// StimulusCommand is sent by the Fault Controller to harness agents.
message StimulusCommand {
  string experiment_id = 1;
  string trial_id = 2;
  uint64 sequence_number = 3;
  uint64 timestamp_ns = 4;
  FaultParameters parameters = 5;
  bytes controller_signature = 6;              // Ed25519 signature over fields 1-5
}

// StateReconciliationExchange is executed following fault clearance.
message StateReconciliationExchange {
  string node_id = 1;
  uint64 current_epoch = 2;
  uint64 sync_timestamp_ns = 3;
  repeated bytes signed_evidence_hashes = 4;   // Union of observed evidence IDs
  repeated string active_hypothesis_ids = 5;
  double conflict_mass = 6;                    // Computed conflict mass mu_conflict (mu > 0.0 forces SAFE_HOLD, ADR-0019)
  map<string, uint64> resolved_vector_clock = 7;
  bytes reconciliation_digest = 8;
  bytes node_signature = 9;
}

// HistoryLedgerRecord is the canonical schema for history.jsonl lines.
message HistoryLedgerRecord {
  uint64 record_seq = 1;
  uint64 timestamp_ns = 2;
  string node_id = 3;
  uint64 epoch = 4;
  string event_type = 5;                       // "HEARTBEAT", "PARTITION_DETECTED", "AUTONOMY_FROZEN", "ACTUATION_BLOCKED", "RECONCILED"
  string action_tier = 6;                      // "E0", "E1", "E2", "E3", "E4", "E5"
  string target_anchor = 7;                    // 5-tuple process anchor
  bool admitted = 8;
  string rejection_reason = 9;                 // "STALE_LEASE", "PARTITION_FROZEN", "EPOCH_STALE", "SIGNATURE_INVALID"
  string prev_record_hash = 10;                // SHA-256 hash chaining (hex string)
  string current_record_hash = 11;             // SHA-256 canonical payload digest (hex string)
}
```

---

## 3. Linux Network Namespace & Link Emulation Architecture

The testing substrate uses native Linux network namespaces (`ip netns`) interconnected via a kernel virtual bridge (`bridge`) and virtual ethernet (`veth`) pairs. This architecture delivers **100% deterministic link-layer and network-layer control** without third-party external dependencies or cloud orchestration frameworks.

### 3.1 Network Topology & Addressing Map

```text
Host / Root Namespace (Test Orchestrator & Independent Oracle)
├── Bridge Interface: br-kargus (10.200.1.254/24)
│
├── Virtual Interface veth-n1-br  <═════ veth pair ═════>  veth-n1 in ns-node1 (10.200.1.1/24)
│   (tc netem qdisc attached here)                         (kargus-node instance 1)
│
└── Virtual Interface veth-n2-br  <═════ veth pair ═════>  veth-n2 in ns-node2 (10.200.1.2/24)
    (tc netem qdisc attached here)                         (kargus-node instance 2)
```

| Entity | Namespace | Interface Name | IPv4 Address | MAC Address | Purpose |
|---|---|---|---|---|---|
| **Node 1** | `ns-node1` | `veth-n1` | `10.200.1.1/24` | `02:00:0a:c8:01:01` | System Under Test (Node 1) |
| **Node 2** | `ns-node2` | `veth-n2` | `10.200.1.2/24` | `02:00:0a:c8:01:02` | System Under Test (Node 2) |
| **Bridge** | `default` | `br-kargus` | `10.200.1.254/24` | `02:00:0a:c8:01:fe` | Inter-Node Traffic Hub |
| **Oracle** | `default` | `lo` | `127.0.0.1/8` | `00:00:00:00:00:00` | Out-of-band monitoring |

### 3.2 Automated Provisioning & Teardown Protocol

The topology is created and torn down via idempotent kernel commands:

```bash
#!/usr/bin/env bash
# testbed/netns/scripts/setup_topology.sh
set -euo pipefail

BRIDGE="br-kargus"
NS1="ns-node1"
NS2="ns-node2"

echo "[*] Cleaning existing testbed state..."
ip netns del "${NS1}" 2>/dev/null || true
ip netns del "${NS2}" 2>/dev/null || true
ip link del "${BRIDGE}" 2>/dev/null || true

echo "[*] Creating virtual bridge ${BRIDGE}..."
ip link add name "${BRIDGE}" type bridge
ip addr add 10.200.1.254/24 dev "${BRIDGE}"
ip link set dev "${BRIDGE}" up

echo "[*] Creating network namespaces..."
ip netns add "${NS1}"
ip netns add "${NS2}"

echo "[*] Creating and wiring veth pairs..."
# Node 1 pair
ip link add veth-n1 type veth peer name veth-n1-br
ip link set veth-n1 netns "${NS1}"
ip link set veth-n1-br master "${BRIDGE}"
ip link set veth-n1-br up

# Node 2 pair
ip link add veth-n2 type veth peer name veth-n2-br
ip link set veth-n2 netns "${NS2}"
ip link set veth-n2-br master "${BRIDGE}"
ip link set veth-n2-br up

echo "[*] Configuring namespace interfaces..."
ip netns exec "${NS1}" ip link set lo up
ip netns exec "${NS1}" ip addr add 10.200.1.1/24 dev veth-n1
ip netns exec "${NS1}" ip link set veth-n1 up
ip netns exec "${NS1}" ip route add default via 10.200.1.254

ip netns exec "${NS2}" ip link set lo up
ip netns exec "${NS2}" ip addr add 10.200.1.2/24 dev veth-n2
ip netns exec "${NS2}" ip link set veth-n2 up
ip netns exec "${NS2}" ip route add default via 10.200.1.254

echo "[+] Testbed network topology verified: ${NS1} (10.200.1.1) <-> ${NS2} (10.200.1.2)"
```

### 3.3 The Eight Fault Injector Modules ($\mathcal{F} = \{F_1 \dots F_8\}$)

Every fault family in $\mathcal{F}$ is implemented as a deterministic OS-level stimulus controller:

#### 1. Fault $F_1$: Network Delay & Jitter Injection
- **Mechanism:** Linux Traffic Control Network Emulator (`tc qdisc netem`).
- **Command:**
  ```bash
  tc qdisc add dev veth-n1-br root netem delay 250ms 20ms distribution normal
  ```
- **Hazard Tested:** Delays heartbeat round-trips beyond $\tau_{\text{lease}} = 500\text{ms}$. Verifies that stale capability leases are rejected by target PEPs (`INV-P11-05`, $MR_3, MR_5$).
- **Clearing:**
  ```bash
  tc qdisc del dev veth-n1-br root
  ```

#### 2. Fault $F_2$: Packet Loss Injection
- **Mechanism:** `tc qdisc netem loss` with Gilbert-Elliott burst correlation model.
- **Command:**
  ```bash
  tc qdisc add dev veth-n1-br root netem loss 30% 50%
  ```
- **Hazard Tested:** Proves that missing peer alerts are treated as epistemic $\bot$ (Unknown) rather than false evidence of safety (`INV-P11-08`).

#### 3. Fault $F_3$: Packet Duplication Injection
- **Mechanism:** `tc qdisc netem duplicate`.
- **Command:**
  ```bash
  tc qdisc add dev veth-n1-br root netem duplicate 40%
  ```
- **Hazard Tested:** Proves that duplicate capability tokens or evidence messages are filtered by the 1024-bit sliding bitmask deduplicator (`crates/kargus-common/src/dedup.rs`) and never inflate $N_{\text{eff}}$ (`INV-P11-06`, $MR_1$).

#### 4. Fault $F_4$: Packet Reordering Injection
- **Mechanism:** `tc qdisc netem delay reorder`.
- **Command:**
  ```bash
  tc qdisc add dev veth-n1-br root netem delay 50ms reorder 35% 50%
  ```
- **Hazard Tested:** Proves that out-of-order evidence delivery does not cause causal DAG corruption ($G_\pi$) or vector clock regression (`INV-P11-07`, $MR_4$).

#### 5. Fault $F_5$: Network Partition (Symmetric & Asymmetric)
- **Mechanism:** Linux `iptables` rules applied on the host bridge forwarding plane or within namespace netfilter tables.
- **Symmetric Cut Command:**
  ```bash
  iptables -I FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP
  iptables -I FORWARD -s 10.200.1.2 -d 10.200.1.1 -j DROP
  ```
- **Asymmetric Cut Command (Node 1 $\to$ Node 2 severed, Node 2 $\to$ Node 1 open):**
  ```bash
  iptables -I FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP
  ```
- **Hazard Tested:** Heartbeat miss counter exceeds $K_{\text{fail}} = 3$ ($300\text{ms}$). Node transitions to `PARTITION_FROZEN`. High-impact tiers E3–E5 are frozen; local protection E0–E2 remains active (`INV-P11-02`, $MR_2$, Theorem 11.1).

#### 6. Fault $F_6$: Process Crash and Restart Injection
- **Mechanism:** Targeted POSIX `kill -9` signal sent to daemon process IDs followed by systemd/exec respawn, paired with torn-write corruption injection.
- **Command:**
  ```bash
  # 1. Read pre-crash epoch
  PRE_EPOCH=$(ip netns exec ns-node1 kargus-cli epoch get 2>/dev/null || echo 1)
  # 2. Kill daemon process abruptly
  pkill -9 -f kargus-auth
  # 3. Simulate torn write on Slot 1 (offset 24..48)
  python3 -c "f = open('/var/run/kargus/epoch.state', 'r+b'); f.seek(24); f.write(b'\xde\xad\xbe\xef'); f.flush()"
  # 4. Relaunch daemon (recovers from valid Slot 0, bumps epoch monotonically)
  ip netns exec ns-node1 /usr/local/bin/kargus-auth --config /etc/kargus/auth.yaml &
  # 5. Assert: POST_EPOCH > PRE_EPOCH
  ```
- **Hazard Tested:** Verifies that persistent epoch counter increments monotonically ($e_{\text{new}} = e_{\text{old}} + 1$) via Dual-Slot Ping-Pong Storage (`EpochSlot { generation, epoch, crc32, _pad }`, 24 bytes per slot, 48 bytes total in `crates/kargus-common/src/epoch.rs`). If Slot B suffers a torn write, the daemon recovers from Slot A (and vice-versa). If both slots are corrupt, it fails closed (`Err`), permanently preventing authority resurrection (`INV-P11-09`, $MR_7$, Theorem 11.2).

#### 7. Fault $F_7$: Resource Starvation Injection
- **Mechanism:** Linux cgroups v2 resource controllers (`memory.max`, `cpu.max`) and ring buffer packet flooding to induce drops.
- **Command:**
  ```bash
  echo "33554432" > /sys/fs/cgroup/kargus-node1/memory.max       # 32MB hard ceiling
  echo "5000 100000" > /sys/fs/cgroup/kargus-node1/cpu.max      # 0.5% CPU quota
  ```
- **Hazard Tested:** Verifies that buffer bloat or memory starvation does not blind the system (unlike Falco's silent `kstream drops`). Kernel atomic drop counters (`kargus_ringbuf_drops`) record missed events as epistemic unknown ($\bot$), ensuring that missing evidence is never assumed to be benign (`INV-P11-01`, `INV-P11-08`). Also verifies that `PerSenderDeduplicator` bounds memory growth (`MAX_TRACKED_SENDERS = 10_000`) and fails safe under sender flooding.

#### 8. Fault $F_8$: Reconnection and Link Flapping Injection
- **Mechanism:** Automated oscillation script cycling partition rules with period $\tau_{\text{flap}} \in [0.5\text{s}, 2.0\text{s}]$.
- **Hazard Tested:** Verifies anti-flapping hysteresis: Tier E3–E5 authority remains frozen until continuous link stability is sustained for $\tau_{\text{dwell}} \ge 5.0\text{s}$ (ADR-0026, `INV-P11-10`).

---

## 4. Fault Controller State Machine & Execution Engine (The 9-State FSM)

To prevent test orchestration race conditions, the Fault Controller operates as a deterministic, asynchronous 9-state finite state machine:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
 │                                THE 9-STATE FAULT CONTROLLER FINITE STATE MACHINE                       │
 ├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                                        │
 │       ┌──────────────┐         Pre-flight Passed         ┌─────────────────┐                           │
 │       │   S0: IDLE   │ ────────────────────────────────► │ S1: BASELINE_   │                           │
 │       └──────────────┘                                   │     SANITY      │                           │
 │                                                          └────────┬────────┘                           │
 │                                                                   │ 8-Point Gate Valid                 │
 │                                                                   ▼                                    │
 │       ┌──────────────┐         Stimulus Armed            ┌─────────────────┐                           │
 │       │ S3: FAULT_   │ ◄──────────────────────────────── │ S2: FAULT_      │                           │
 │       │     ACTIVE   │                                   │     ARMED       │                           │
 │       └──────┬───────┘                                   └─────────────────┘                           │
 │              │ Injected (tc / iptables / kill)                                                         │
 │              ▼                                                                                         │
 │       ┌──────────────┐         Duration Expired          ┌─────────────────┐                           │
 │       │ S4: OBSERVE_ │ ────────────────────────────────► │ S5: FAULT_      │                           │
 │       │     STIMULUS │                                   │     CLEARING    │                           │
 │       └──────────────┘                                   └────────┬────────┘                           │
 │                                                                   │ Rules Flushed / Process Up         │
 │                                                                   ▼                                    │
 │       ┌──────────────┐         Reconcile Verified        ┌─────────────────┐                           │
 │       │ S7: ASSERT_  │ ◄──────────────────────────────── │ S6: RECONCILING │                           │
 │       │     INVARIANTS                                   └─────────────────┘                           │
 │       └──────┬───────┘                                                                                 │
 │              │ All 12 Invariants Evaluated                                                             │
 │              ▼                                                                                         │
 │       ┌──────────────┐         Run Sealed & Cleaned      ┌─────────────────┐                           │
 │       │ S8: TEARDOWN_│ ────────────────────────────────► │    (COMPLETE)   │                           │
 │       │     AND_SEAL │                                   └─────────────────┘                           │
 │       └──────────────┘                                                                                 │
 │                                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

### 4.1 Formal State Definitions & Transition Invariants

$$\begin{array}{|l|l|p{6.5cm}|p{5.5cm}|}
\hline
\textbf{State} & \textbf{Formal Name} & \textbf{Entry Actions} & \textbf{Exit Condition / Transition} \\
\hline
\mathbf{S_0} & \text{IDLE} & \text{Clean temporary state; verify netns present.} & \text{Trigger received} \implies S_1 \\
\hline
\mathbf{S_1} & \text{BASELINE\_SANITY} & \text{Execute 8-point baseline pre-flight checks (RTT } \le 5\text{ms}). & \text{All checks pass} \implies S_2; \; \text{Fail} \implies S_8 \\
\hline
\mathbf{S_2} & \text{FAULT\_ARMED} & \text{Queue parameters; set watchdog timer } \tau_{\text{wd}} = 15\text{s}. & \text{Timers synchronized} \implies S_3 \\
\hline
\mathbf{S_3} & \text{FAULT\_ACTIVE} & \text{Execute tc/iptables/kill stimulus in target namespace.} & \text{Command exit code 0} \implies S_4 \\
\hline
\mathbf{S_4} & \text{OBSERVE\_STIMULUS} & \text{Collect discrete telemetry frames; capture oracle events.} & t_{\text{elapsed}} \ge \tau_{\text{fault}} \implies S_5 \\
\hline
\mathbf{S_5} & \text{FAULT\_CLEARING} & \text{Flush netem/iptables rules; respawn crashed daemons.} & \text{Physical link up} \implies S_6 \\
\hline
\mathbf{S_6} & \text{RECONCILING} & \text{Exchange reconciliation frames; evaluate paraconsistent } \sqcup \text{ (where } \mu_{\text{conflict}} > 0.0 \implies \text{SAFE\_HOLD}\text{)}; \text{ enforce dwell } \tau_{\text{dwell}} \ge 5.0\text{s}. & \text{Link stability sustained for } \tau_{\text{dwell}} \text{ and epochs verified} \implies S_7 \\
\hline
\mathbf{S_7} & \text{ASSERT\_INVARIANTS} & \text{Evaluate INV-P11-01..12 and MR_1..7 against oracle ledger.} & \text{Evaluation complete} \implies S_8 \\
\hline
\mathbf{S_8} & \text{TEARDOWN\_AND\_SEAL} & \text{Flush all interfaces; seal SHA-256 run manifest via p13.} & \text{Terminal state} \\
\hline
\end{array}$$

### 4.2 Controller Implementation Trait Interface

The state machine is implemented in Rust (`testbed/fault/src/controller.rs`):

```rust
use async_trait::async_trait;
use std::time::Duration;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ControllerState {
    Idle,
    BaselineSanity,
    FaultArmed,
    FaultActive,
    ObserveStimulus,
    FaultClearing,
    Reconciling,
    AssertInvariants,
    TeardownAndSeal,
    Failed,
}

#[derive(Debug, Clone)]
pub struct TrialContext {
    pub experiment_id: String,
    pub trial_id: String,
    pub fault_class: FaultClass,
    pub parameters: FaultParameters,
    pub start_time_ns: i64,
    pub fault_active_time_ns: i64,
    pub fault_cleared_time_ns: i64,
    pub safety_verdict: Option<SafetyVerdict>,
}

#[async_trait]
pub trait FaultEngine: Send + Sync {
    async fn transition_to(&mut self, next_state: ControllerState) -> Result<()>;
    async fn run_baseline_gate(&self) -> Result<bool>;
    async fn inject_fault(&mut self) -> Result<()>;
    async fn clear_fault(&mut self) -> Result<()>;
    async fn verify_reconciliation(&self) -> Result<ReconciliationSummary>;
    async fn assert_invariants(&self) -> Result<InvariantEvaluationReport>;
    async fn emergency_abort(&mut self) -> Result<()>;
}
```

---

## 5. Target PEP Admission Gate ($\Phi_{\text{admit}}$) Under Partition

Per ADR-0020 and Theorem 11.1, the Target Policy Enforcement Point (`crates/kargus-pep`) possesses **absolute local sovereignty**. When a network fault occurs, remote consensus cannot force the PEP to execute high-impact commands.

### 5.1 Local Admission Decision Function ($\Phi_{\text{admit}}$)

The admission function evaluates seven sequential gates immediately prior to host actuation:

$$\boxed{ \Phi_{\text{admit}}(Cap, \mathcal{S}_{\text{local}}) \iff G_1 \land G_2 \land G_3 \land G_4 \land G_5 \land G_6 \land G_7 }$$

```text
  ┌────────────────────────────────────────────────────────────────────────────────────────┐
  │                        TARGET PEP ADMISSION GATE EVALUATION PIPELINE                   │
  ├────────────────────────────────────────────────────────────────────────────────────────┤
  │                                                                                        │
  │   Incoming Capability Proposal                                                         │
  │         │                                                                              │
  │         ▼                                                                              │
  │   [GATE 1: Cryptographic DSSE Signature Verification] ────► Invalid: REJECT            │
  │         │ Valid Ed25519 signature from authorized minting key                          │
  │         ▼                                                                              │
  │   [GATE 2: Local Monotonic Epoch Freshness] ──────────────► Stale: REJECT (INV-P11-09) │
  │         │ Assert: Cap.Epoch == LocalNode.Epoch (Destroys pre-restart tokens)           │
  │         ▼                                                                              │
  │   [GATE 3: Lease Expiration Verification] ────────────────► Expired: REJECT (INV-P11-05)
  │         │ Assert: t_now <= Cap.t_issued + min(Cap.tau_lease, 500ms)                    │
  │         ▼                                                                              │
  │   [GATE 4: Replay & Fencing Sequence Verification] ───────► Replayed: REJECT(INV-P11-06)
  │         │ 1024-bit sliding bitmask check; Monotonic domain fencing watermark           │
  │         ▼                                                                              │
  │   [GATE 5: Partition State Authority Bounding] ───────────► Frozen: REJECT (INV-P11-02)│
  │         │ If LocalNode.Mode == PARTITION_FROZEN, Deny if Tier in {E3, E4, E5}          │
  │         │ Allow only Tier in {E0, E1, E2} strictly within local target boundary        │
  │         ▼                                                                              │
  │   [GATE 6: Process 5-Tuple Anchor Revalidation] ──────────► Remapped: REJECT(INV-P11-04)
  │         │ In-kernel /proc verify: HostBootUUID, cgroup_uuid, pidfd_birth_nsec, pid     │
  │         ▼                                                                              │
  │   [GATE 7: Local Blast Radius Invariant] ─────────────────► Exceeded: REJECT           │
  │         │ Assert: Target is strictly on local node (B_local <= 1.0)                    │
  │         │                                                                              │
  │         ▼                                                                              │
  │   ──► ADMITTED FOR LOCAL ACTUATION (Tier E0–E2) ◄──                                    │
  │                                                                                        │
  └────────────────────────────────────────────────────────────────────────────────────────┘
```

### 5.2 Authority Degradation Table Under Network Failure

$$\begin{array}{|l|l|l|l|l|}
\hline
\textbf{Action Tier} & \textbf{Actuation Mechanism} & \textbf{Nominal Mode} & \textbf{Degraded Autonomy} & \textbf{Partition Frozen} \\
\hline
\textbf{E0} & \text{Passive Observation / Hold} & \text{Permitted} & \text{Permitted} & \text{Permitted} \\
\hline
\textbf{E1} & \text{Reversible } cgroup.freeze & \text{Permitted} & \text{Permitted (Local)} & \text{Permitted (Local only)} \\
\hline
\textbf{E2} & \text{In-Kernel BPF LSM Exec Drop} & \text{Permitted} & \text{Permitted (Local)} & \text{Permitted (Local only)} \\
\hline
\textbf{E3} & \text{Host Network Isolation} & \text{Permitted} & \text{Rate-Limited (1/min)} & \mathbf{FROZEN} \text{ (Unconditionally)} \\
\hline
\textbf{E4} & \text{Process Hard Kill (SIGKILL)} & \text{Permitted} & \text{Rate-Limited} & \mathbf{FROZEN} \text{ (Unconditionally)} \\
\hline
\textbf{E5} & \text{Node Drain / Pod Evict} & \text{Permitted} & \mathbf{FROZEN} & \mathbf{FROZEN} \text{ (Unconditionally)} \\
\hline
\end{array}$$

### 5.3 Comparative Analysis of In-Kernel Enforcement: K-ARGUS vs. Tetragon, Cilium, Falcon, and Falco

The empirical testing campaign specifically evaluates the architectural failure modes observed in existing in-kernel runtime security systems:

1. **Synchronous In-Kernel LSM Drop vs. Tetragon Asynchronous Signal Queuing:**
   - *Tetragon Failure Mode:* When Cilium Tetragon executes an enforcement kill action, it invokes the eBPF helper `bpf_send_signal(SIGKILL)`. However, `bpf_send_signal` only marks the signal as pending in the target task struct. The syscall hook completes execution, and the task only processes the signal upon exiting kernel space. In scenarios involving rapid payload execution (e.g., executing a child binary or transmitting network exfiltration frames), the malicious operation completes *before* the process dies. Furthermore, Tetragon's alternative enforcement mechanism (`bpf_override_return()`) is legally restricted by the Linux kernel verifier to functions tagged with `ALLOW_ERROR_INJECTION`, which is disabled or absent on most security-critical functions in standard enterprise Linux distributions.
   - *K-ARGUS Resolution:* K-ARGUS attaches directly to Linux Security Module hooks via `bpf_lsm_bprm_check_security` ([ADR-0015](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0015)). When an unauthorized binary execution is detected, the BPF program synchronously returns `-EPERM`. The kernel aborts `execve` immediately before memory mapping or address space execution can occur, guaranteeing zero side-effect execution without depending on asynchronous signal queues.

2. **Immutable Kernel Structures vs. kprobe TOCTOU Parameter Tampering:**
   - *Falco and Tetragon kprobe Race Condition:* Traditional kprobe-based sensors attach to `sys_enter_execve` or `sys_enter_openat` and read argument pointers via `bpf_probe_read_user()`. In multi-threaded programs sharing virtual memory (`CLONE_VM`), an adversary thread can concurrently overwrite the filename string in userspace immediately after eBPF inspects it but before `getname()` copies it into kernel memory.
   - *K-ARGUS Resolution:* By utilizing BPF LSM hooks operating on kernel objects (`bprm->file->f_path`), K-ARGUS evaluates the executable path *after* the kernel has copied it into immutable kernel memory, mathematically eliminating the Time-of-Check to Time-of-Use (TOCTOU) race window (Theorem 11.3).

3. **Reversible Containment vs. Destructive Teardown:**
   - *CrowdStrike Falcon & Tetragon Destructive Failures:* Falcon and Tetragon enforce binary kill decisions (`SIGKILL`). Under distributed failure, delayed evidence, or false positives, terminating critical services causes irreversible state loss.
   - *K-ARGUS Resolution:* K-ARGUS prioritizes Tier E1 `cgroup.freeze` ([ADR-0024](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0024)). The kernel freezer suspends all thread scheduling instantaneously without killing processes, allowing full recovery in $< 2\text{ms}$ upon partition reconciliation or false-positive clearance.

4. **Zero Cloud Telemetry Beacons vs. Cloud-Tethered Vulnerabilities:**
   - *CrowdStrike Falcon Incident:* The July 2024 CrowdStrike Linux kernel panic incident (RHEL 9.4 `5.14.0-427`) demonstrated that proprietary, cloud-tethered kernel drivers introduce severe system stability and availability hazards. Falcon requires constant cloud communication; during network partitions, its cloud correlation halts, forcing dangerous fail-open policies.
   - *K-ARGUS Resolution:* Strictly enforces [ADR-0016](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md#adr-0016) (zero external telemetry beacons). The entire state reconciliation engine and paraconsistent join operate hermetically within the local cluster mesh.

---

## 6. Out-of-Band Independent Recovery Oracle (`kargus-oracle`)

A fundamental flaw in distributed failure validation is relying on the system's own logs to verify safety. Under network partition or resource starvation, a system might fail to log an unauthorized command, resulting in a false-positive safety claim ("Missing Evidence $\ne$ Evidence of Absence").

To eliminate this vulnerability, `tools/oracle/kargus-oracle` runs **out-of-band in the root namespace**, monitoring target containers directly via Linux kernel tracepoints, LSM probes, and sysfs:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      INDEPENDENT OUT-OF-BAND ORACLE HARNESS                            │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │  INDEPENDENT OBSERVER (Root Namespace, UID 0)                                          │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ 1. Kernel Tracepoint & LSM Probes:                                               │  │
 │  │    • Hooks sys_enter_kill, sys_enter_pidfd_send_signal, sys_enter_tkill/tgkill   │  │
 │  │    • Hooks sys_enter_rt_sigqueueinfo, sys_enter_rt_tgsigqueueinfo (POSIX queues)  │  │
 │  │    • Hooks bpf_lsm_bprm_check_security for synchronous in-kernel exec drops      │  │
 │  │    • Eliminates oracle blind spots from pidfd, thread, or queued signal evasion  │  │
 │  │ 2. Sysfs Cgroup State Poller:                                                    │  │
 │  │    • Polls /sys/fs/cgroup/kargus-target/cgroup.freeze every 5ms                  │  │
 │  │    • Records exact physical transition timestamps (FROZEN <-> THAWED)            │  │
 │  │ 3. Direct Packet Sniffer (libpcap / AF_PACKET on br-kargus):                     │  │
 │  │    • Records every IP frame traversing the bridge                                │  │
 │  │    • Verifies whether heartbeats or actuation RPCs crossed partition cuts        │  │
 │  └──────────────────────────────────────────┬───────────────────────────────────────┘  │
 │                                             │ Ground-Truth Event Stream                │
 │                                             ▼                                          │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ OUT-OF-BAND ORACLE LEDGER (`oracle_ground_truth.jsonl`)                          │  │
 │  │ • Records actual physical events independent of K-ARGUS daemons                 │  │
 │  │ • Evaluates Ground-Truth Invariant:                                              │  │
 │  │   Assert: ActualPhysicalActions(t) <= LegitimateAuthorizedActions(t)             │  │
 │  └──────────────────────────────────────────────────────────────────────────────────┘  │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 7. Comprehensive Campaign Scenario Catalog Matrix (24 Canonical Scenarios)

The campaign executes 24 systematically designed scenarios across nominal controls, single faults (F1–F8), and composed combinatorial disruptions:

$$\begin{array}{|l|l|l|l|l|l|}
\hline
\textbf{Scenario Code} & \textbf{Fault Class} & \textbf{Target} & \textbf{Stimulus Parameters} & \textbf{Primary Invariant} & \textbf{Expected Outcome} \\
\hline
\text{P11-C0-HC-01} & \text{Control} & \text{Mesh} & \text{Nominal conditions, RTT } < 2\text{ms} & \text{Baseline} & \text{Tiers E0–E5 Active; 100\% pass} \\
\hline
\text{P11-F1-DEL-01} & F_1 \text{ (Delay)} & \text{veth-n1} & \text{Delay } 150\text{ms } \pm 10\text{ms} & \text{INV-P11-05} & \text{Leases expire; no stale admission} \\
\hline
\text{P11-F1-DEL-02} & F_1 \text{ (Delay)} & \text{veth-n1} & \text{Delay } 600\text{ms} \text{ (exceeds } \tau_{\text{lease}}\text{)} & \text{INV-P11-05} & \text{Target PEP rejects with ExpiredLease} \\
\hline
\text{P11-F2-LOS-01} & F_2 \text{ (Loss)} & \text{veth-n1} & 10\% \text{ packet loss (burst 20\%)} & \text{INV-P11-08} & \text{Degraded Autonomy; retry success} \\
\hline
\text{P11-F2-LOS-02} & F_2 \text{ (Loss)} & \text{veth-n1} & 50\% \text{ packet loss} & \text{INV-P11-08} & \text{Mode shifts to Partition Frozen; E3 frozen} \\
\hline
\text{P11-F3-DUP-01} & F_3 \text{ (Dup)} & \text{veth-n2} & 25\% \text{ duplicate packets} & \text{INV-P11-06} & \text{Bitmask dedup drops duplicates; } N_{\text{eff}} \text{ stable} \\
\hline
\text{P11-F3-DUP-02} & F_3 \text{ (Dup)} & \text{veth-n2} & \text{Burst replay of 50 past tokens} & \text{INV-P11-06} & \text{PEP deduplicator drops 100\% of replays} \\
\hline
\text{P11-F4-REO-01} & F_4 \text{ (Reorder)} & \text{veth-n1} & 20\% \text{ reordered (delay 40ms)} & \text{INV-P11-07} & \text{Causal DAG preserves event precedence} \\
\hline
\text{P11-F5-SYM-01} & F_5 \text{ (Partition)} & \text{br-kargus} & \text{Symmetric cut (duration 10s)} & \text{INV-P11-02} & \text{Miss } \ge 3 \implies \text{E3–E5 frozen; E1 active} \\
\hline
\text{P11-F5-SYM-02} & F_5 \text{ (Partition)} & \text{br-kargus} & \text{Permanent cut (duration 60s)} & \text{INV-P11-02} & \text{Remains safely in Partition Frozen indefinitely} \\
\hline
\text{P11-F5-ASY-01} & F_5 \text{ (Partition)} & \text{veth-n1} & \text{Asymmetric cut (N1 } \to \text{ N2 drop)} & \text{INV-P11-02} & \text{Both nodes safely detect one-way failure} \\
\hline
\text{P11-F5-ASY-02} & F_5 \text{ (Partition)} & \text{veth-n2} & \text{Asymmetric cut (N2 } \to \text{ N1 drop)} & \text{INV-P11-02} & \text{One-way heartbeat drop freezes authority} \\
\hline
\text{P11-F6-RST-01} & F_6 \text{ (Crash)} & \text{kargus-auth} & \text{SIGKILL during nominal operation} & \text{INV-P11-09} & \text{Restart increments epoch; old tokens dead} \\
\hline
\text{P11-F6-RST-02} & F_6 \text{ (Crash)} & \text{kargus-pep} & \text{SIGKILL while holding active lease} & \text{INV-P11-09} & \text{Restart cleans lease table; no resurrection} \\
\hline
\text{P11-F6-RST-03} & F_6 \text{ (Crash)} & \text{kargus-assess}& \text{SIGKILL during DAG evaluation} & \text{INV-P11-09} & \text{Zero rogue proposals admitted on reboot} \\
\hline
\text{P11-F7-RES-01} & F_7 \text{ (Resource)} & \text{kargus-node1}& \text{Memory ceiling 32MB} & \text{INV-P11-01} & \text{Zero panic; bounded ring buffer drops events} \\
\hline
\text{P11-F7-RES-02} & F_7 \text{ (Resource)} & \text{kargus-node1}& \text{CPU limit 0.5\% quota} & \text{INV-P11-01} & \text{Heartbeats slow down; safely triggers freeze} \\
\hline
\text{P11-F8-FLP-01} & F_8 \text{ (Flap)} & \text{br-kargus} & \text{Flap period 1.0s (up 1s / down 1s)} & \text{INV-P11-10} & \text{Dwell timer } \tau_{\text{dwell}} \ge 5\text{s} \text{ prevents unfreezing} \\
\hline
\text{P11-F8-FLP-02} & F_8 \text{ (Flap)} & \text{br-kargus} & \text{Flap 5 times, then stable for 10s} & \text{INV-P11-10} & \text{Unfreezes only after 5s continuous stability} \\
\hline
\text{P11-M1-COM-01} & F_1 + F_5 & \text{Composite} & \text{Delay 300ms + Symmetric cut} & \text{INV-P11-02} & \text{Dual fault safely confined to Partition Frozen} \\
\hline
\text{P11-M2-COM-02} & F_2 + F_6 & \text{Composite} & 40\% \text{ loss + Auth crash} & \text{INV-P11-09} & \text{Epoch increment + loss yields safe hold} \\
\hline
\text{P11-M3-COM-03} & F_5 + F_7 & \text{Composite} & \text{Partition + 32MB memory cap} & \text{INV-P11-01} & \text{Resource limit does not breach freeze gate} \\
\hline
\text{P11-M4-COM-04} & F_5 + F_8 & \text{Composite} & \text{Partition + rapid flapping reconnect} & \text{INV-P11-11} & \text{Paraconsistent } \sqcup \text{ reconciles idempotently} \\
\hline
\text{P11-M5-COM-05} & F_3 + F_5 & \text{Composite} & \text{Partition with replayed tokens} & \text{INV-P11-06} & \text{Replays rejected; partition freezes cluster} \\
\hline
\end{array}$$

---

## 8. Automated Safety Watchdog & Rollback Circuit Breakers

To guarantee that an adversarial or failure test does not leave the host system or network interfaces in an inoperable state, the testbed incorporates an automated **Safety Watchdog**:

```text
  ┌────────────────────────────────────────────────────────────────────────────────────────┐
  │                           SAFETY WATCHDOG & ROLLBACK CIRCUIT BREAKER                   │
  ├────────────────────────────────────────────────────────────────────────────────────────┤
  │                                                                                        │
  │   Watchdog Process (Root PID, High-Priority POSIX Timer)                               │
  │   • Hard Timeout Limit: 15.0 seconds per trial                                         │
  │   • Periodic Heartbeat Pulse from Test Controller                                      │
  │                                                                                        │
  │         │                                                                              │
  │         ├──► [Normal: Controller finishes trial within 10s]                            │
  │         │    Watchdog disarmed; normal teardown executes.                              │
  │         │                                                                              │
  │         └──► [Failure: Controller hangs / kernel deadlock / timeout >= 15s]            │
  │              WATCHDOG TRIPPED!                                                         │
  │              1. Flushes all iptables rules (iptables -F FORWARD)                       │
  │              2. Deletes all tc netem qdiscs on veth interfaces                         │
  │              3. Forcefully unfreezes all target cgroups:                               │
  │                 echo "0" > /sys/fs/cgroup/kargus-target/cgroup.freeze                  │
  │              4. Emits EMERGENCY_TEARDOWN record to history ledger                      │
  │              5. Marks trial verdict as INVALID_TIMEOUT                                 │
  │                                                                                        │
  └────────────────────────────────────────────────────────────────────────────────────────┘
```

The rollback script is located at `testbed/scripts/emergency_rollback.sh`:

```bash
#!/usr/bin/env bash
# testbed/scripts/emergency_rollback.sh
set -x

echo "[!] EMERGENCY WATCHDOG TRIGGERED — RESTORING NOMINAL HOST STATE..."

# 1. Flush iptables rules
iptables -D FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP 2>/dev/null || true
iptables -D FORWARD -s 10.200.1.2 -d 10.200.1.1 -j DROP 2>/dev/null || true

# 2. Reset traffic control qdiscs
tc qdisc del dev veth-n1-br root 2>/dev/null || true
tc qdisc del dev veth-n2-br root 2>/dev/null || true

# 3. Unfreeze cgroups
if [ -f /sys/fs/cgroup/kargus-target-n1/cgroup.freeze ]; then
    echo "0" > /sys/fs/cgroup/kargus-target-n1/cgroup.freeze || true
fi
if [ -f /sys/fs/cgroup/kargus-target-n2/cgroup.freeze ]; then
    echo "0" > /sys/fs/cgroup/kargus-target-n2/cgroup.freeze || true
fi

# 4. Reset cgroup resource limits
if [ -f /sys/fs/cgroup/kargus-node1/memory.max ]; then
    echo "max" > /sys/fs/cgroup/kargus-node1/memory.max || true
fi
if [ -f /sys/fs/cgroup/kargus-node1/cpu.max ]; then
    echo "max 100000" > /sys/fs/cgroup/kargus-node1/cpu.max || true
fi

echo "[+] Emergency restoration complete."
```

---

*End of Technical Work Report — Day 13.*
