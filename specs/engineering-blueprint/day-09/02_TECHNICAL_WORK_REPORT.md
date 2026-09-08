# Day 09: Technical Work Report — Architecture, Schemas, and Implementation of Capability Authorization and Target Admission ($\Phi_{\text{admit}}$)

**Document Version:** `2.0.0-ULTIMATE-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Architecture for Phase `ENG-09` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Target Crates & Components:**  
- `crates/kargus-auth` — Zone 3A Capability Minting & Policy Authority Service  
- `crates/kargus-pep` — Zone 3E Target Policy Enforcement Point & Admission Gate  
- `contracts/protobuf/kargus/v1/proposal.proto` — Action Proposal Contract ($O_4$)  
- `contracts/protobuf/kargus/v1/capability.proto` — 10-Tuple Containment Capability Contract ($O_5$)  
- `contracts/protobuf/kargus/v1/audit.proto` — Post-Execution Action Audit Contract ($O_6$)  
- `services/kargus-assess` — Zone 2 Assessment Pipeline Bridge  

---

## 1. Executive Technical Summary

Phase `ENG-09` implements the cryptographic and institutional boundary that decouples unprivileged analytical assessment from privileged kernel actuation. 

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                        ZONE 2: ANALYTICAL ASSESSMENT (UID 65534)                       │
 │  Incremental Evidence Graph ──> N_eff Fusion ──> Counterfactual do(A) Simulation       │
 │                                                  │                                     │
 │                                                  ▼                                     │
 │                                      ActionProposalObject (O4)                         │
 └──────────────────────────────────────────────────┼─────────────────────────────────────┘
                                                    │ UDS Stream IPC (contracts/proposal)
                                                    ▼
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                        ZONE 3A: POLICY AUTHORITY (UID 10002)                           │
 │  1. Ingest Proposal O4 & Verify Consequence Certificate Digest                         │
 │  2. Evaluate Declarative Policy Ruleset & Autonomy Tier Bounds                         │
 │  3. Mint 10-Tuple ContainmentCapability (I, P, T, A, B, R, E, V, N, O)                 │
 │  4. DSSE Sign with Authority Ed25519 Private Key                                       │
 │                                                  │                                     │
 │                                                  ▼                                     │
 │                                      CapabilityToken (O5)                              │
 └──────────────────────────────────────────────────┼─────────────────────────────────────┘
                                                    │ UDS Stream IPC (contracts/capability)
                                                    ▼
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                        ZONE 3E: TARGET POLICY ENFORCEMENT POINT (UID 10003)            │
 │  1. Verify Ed25519 DSSE Signature (Phi_1)                                              │
 │  2. Verify Presenter Proof-of-Possession DPoP (Phi_2)                                  │
 │  3. Verify Immutable 5-Tuple Process Anchor (Phi_3)                                    │
 │  4. Verify Canonical Action Digest & Parameter Bounds (Phi_4)                          │
 │  5. Verify Lease Freshness Window Delta t <= 10s (Phi_5)                               │
 │  6. Verify Policy & Topology Epochs (Phi_6)                                            │
 │  7. Verify Monotonic Sequence & Sliding Replay Cache (Phi_7)                           │
 │  8. Evaluate Target Local Invariant Veto (Phi_8)                                       │
 │  9. Check Actuator Precondition Readiness (Phi_9)                                      │
 │ 10. Check Max Blast Radius Bound (Phi_10)                                              │
 │                                                                                        │
 │  [PASS] ──> Invoke Actuator (Dry-Run or E1 cgroup.freeze) ──> ActionAuditRecord (O6)   │
 │  [FAIL] ──> Immediate Veto (Zero OS Mutation)             ──> ActionAuditRecord (O6)   │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Formal Protobuf Wire Schemas

### 2.1 `contracts/protobuf/kargus/v1/proposal.proto` ($O_4$)
```protobuf
syntax = "proto3";

package kargus.v1;

import "contracts/protobuf/kargus/v1/common.proto";

enum ContainmentActionType {
  ACTION_TYPE_UNSPECIFIED = 0;
  ACTION_TYPE_SAFE_HOLD = 1;          // E0: Observation hold & monitoring
  ACTION_TYPE_CGROUP_FREEZE = 2;      // E1: Reversible cgroup v2 freeze (<2ms restore)
  ACTION_TYPE_BPF_LSM_BLOCK = 3;       // E2: In-kernel LSM packet/exec drop
  ACTION_TYPE_NETWORK_ISOLATE = 4;     // E3: Host veth/TC rate limit & isolation
  ACTION_TYPE_PROCESS_TERMINATE = 5;   // E4: Hard SIGKILL (Human/Strict gated)
  ACTION_TYPE_NODE_DRAIN = 6;          // E5: Fleet-level node quarantine
}

// ActionProposalObject (O4): Emitted by Zone 2 Analytical Assessment.
// STRICT INVARIANT: Carries ZERO intrinsic execution authority (INV-AUTH-01).
message ActionProposalObject {
  string proposal_id = 1;                     // RFC 4122 UUIDv4
  ProcessAnchor target_process = 2;           // 5-Tuple immutable process anchor
  ContainmentActionType action_type = 3;      // Proposed containment action class
  double estimated_availability_impact = 4;  // Predicted SLA loss in [0.0, 1.0]
  double estimated_security_benefit = 5;     // Threat containment gain in [0.0, 1.0]
  repeated string supporting_evidence_ids = 6;// Upstream evidence references
  string consequence_certificate_hash = 7;   // SHA-256 digest of SCM do(A) cert
  uint64 proposal_time_ns = 8;               // Syscall entry timestamp t_e
  string analytical_model_version = 9;       // e.g. "T1-v2.1.0"
}
```

### 2.2 `contracts/protobuf/kargus/v1/capability.proto` ($O_5$)
```protobuf
syntax = "proto3";

package kargus.v1;

import "contracts/protobuf/kargus/v1/common.proto";
import "contracts/protobuf/kargus/v1/proposal.proto";

message ParameterBounds {
  uint64 max_duration_ms = 1;                // Hard lease limit (default <= 10,000ms)
  bool allow_kill_signal = 2;                // Strictly false for autonomous actions
  bool preserve_volatile_state = 3;          // Obligatory state preservation flag
  uint64 bandwidth_floor_kbps = 4;           // Minimum bandwidth floor for throttling
}

message FreshnessEpochs {
  uint64 policy_epoch = 1;                   // Minimum global policy version counter
  uint64 topology_epoch = 2;                 // Cluster topology incarnation counter
}

message ValidityWindow {
  uint64 not_before_ns = 1;                  // UNIX epoch timestamp in nanoseconds
  uint64 not_after_ns = 2;                   // not_after_ns - not_before_ns <= 10s
}

// CapabilityToken (O5): Scoped 10-tuple capability token minted by Zone 3 Authority.
message CapabilityToken {
  string capability_id = 1;                  // RFC 4122 UUIDv4
  string issuer_authority_id = 2;            // Zone 3A authority identifier
  string presenter_spiffe_id = 3;            // Presenter identity (e.g. spiffe://...)
  bytes presenter_key_hash = 4;              // SHA-256 of presenter public key
  ProcessAnchor target_process = 5;          // Canonical 5-Tuple Process Anchor
  ContainmentActionType action_type = 6;     // Finite allow-listed action class
  bytes canonical_action_digest = 7;         // SHA-256 digest of action parameters
  ParameterBounds parameter_bounds = 8;      // Mathematical limits on actuation
  string consequence_cert_hash = 9;          // Bound Problem 4 consequence cert hash
  FreshnessEpochs epochs = 10;               // Freshness generation epochs
  ValidityWindow validity = 11;              // Strict validity window
  uint64 target_sequence_number = 12;        // Strictly monotonic sequence counter
  string nonce_uuid = 13;                    // Anti-replay single-shot UUID
  uint32 blast_radius_max_nodes = 14;        // Blast radius ceiling (default 1)
  string undo_saga_id = 15;                  // Saga compensation workflow ID
  bytes authority_signature = 16;            // Ed25519 signature over DSSE PAE
}
```

### 2.3 `contracts/protobuf/kargus/v1/audit.proto` ($O_6$)
```protobuf
syntax = "proto3";

package kargus.v1;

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
}
```

---

## 3. Component Architecture: `crates/kargus-auth` (Zone 3A Authority)

`kargus-auth` executes as an unprivileged, non-root process (`UID 10002`) with zero Linux capabilities and seccomp sandboxing. It ingests proposals via a Unix Domain Socket, performs declarative policy evaluation, and mints DSSE-signed capability tokens.

### 3.1 Module Structure
- `src/lib.rs` — Authority library interface and types.
- `src/proposal.rs` — `ActionProposal` deserialization and validation.
- `src/policy.rs` — Declarative `PolicyRuleSet` evaluator.
- `src/minter.rs` — `CapabilityMinter` constructing 10-tuples and Ed25519 DSSE signing.
- `src/main.rs` — Daemon entrypoint listening on `/run/kargus/kargus-auth.sock`.

### 3.2 Canonical Action Serialization ($A_{\text{canon}}$)
To prevent argument injection or schema ambiguity, action digests are calculated over deterministic canonical byte strings:
$$A_{\text{canon}} = \text{SHA-256}\Big( \text{ActionType} \parallel \text{Subsystem} \parallel \text{TargetPID} \parallel \text{MaxDurationMs} \Big)$$

### 3.3 DSSE Pre-Authentication Encoding (PAE)
Following in-toto DSSE specifications:
$$\text{PAE}(\text{"application/vnd.kargus.capability+proto"}, \text{wire\_bytes}) = \text{"DSSEv1 "} \parallel \text{len}(type) \parallel \text{" "} \parallel type \parallel \text{" "} \parallel \text{len}(payload) \parallel \text{" "} \parallel payload$$
The Ed25519 signature is generated strictly over this canonical representation.

---

## 4. Component Architecture: `crates/kargus-pep` (Zone 3E Target PEP)

`kargus-pep` executes on the target node (`UID 10003`) with restricted capabilities (`CAP_SYS_ADMIN` restricted to cgroup filesystem writes, or `CAP_BPF`).

### 4.1 Module Structure
- `src/lib.rs` — PEP library interface and admission types.
- `src/admission.rs` — The 10-Point Admission Gate evaluating $\Phi_{\text{admit}}$.
- `src/replay.rs` — Monotonic sequence counter and bounded sliding-window replay filter ($O(1)$ memory).
- `src/dry_run.rs` — Dry-run decision trace generator.
- `src/actuator.rs` — In-kernel actuators (Tier E1 `cgroup.freeze` write with rollback timer).
- `src/audit.rs` — Sealed $O_6$ audit log generator with BLAKE3 cryptographic hash chaining.
- `src/main.rs` — Daemon entrypoint listening on `/run/kargus/kargus-pep.sock`.

### 4.2 The 10-Point Admission Logic (`admission.rs`)
```rust
pub struct AdmissionContext<'a> {
    pub local_boot_uuid: [u8; 16],
    pub local_node_id: &'a str,
    pub min_policy_epoch: u64,
    pub current_topology_epoch: u64,
    pub current_time_ns: u64,
    pub authority_public_key: &'a [u8; 32],
    pub dry_run_mode: bool,
    pub actuator_ready: bool,
}

pub fn evaluate_admission(
    token: &CapabilityToken,
    proof_of_possession: Option<&[u8]>,
    replay_tracker: &mut ReplayTracker,
    ctx: &AdmissionContext,
) -> ExecutionOutcome;
```

---

## 5. Memory Footprint and Latency Guarantees

1. **Memory Budget:**
   - `kargus-auth` Resident Set Size: $\le 3.5\text{ MB}$ (budget: $\le 4.0\text{ MB}$).
   - `kargus-pep` Resident Set Size: $\le 3.0\text{ MB}$ (budget: $\le 4.0\text{ MB}$).
   - Replay cache: Fixed ring buffer of $1{,}024$ recent UUID nonces per target ($\approx 16\text{ KB}$), bounding memory strictly.
2. **Latency Budget:**
   - $L_{\text{auth}}$ (Proposal parsing + policy match + Ed25519 sign): $\le 150\ \mu\text{s}$ (budget: $\le 500\ \mu\text{s}$).
   - $L_{\text{admit}}$ (10-point admission validation + Ed25519 verify): $\le 45\ \mu\text{s}$ (budget: $\le 50\ \mu\text{s}$).
   - $L_{\text{act}}$ (cgroup write + audit record creation): $\le 400\ \mu\text{s}$ (budget: $\le 2{,}000\ \mu\text{s}$).
   - Total End-to-End Latency: $\le 600\ \mu\text{s}$, comfortably below the system target.
