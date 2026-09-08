# Day 09: Step-by-Step Implementation Plan — Phase ENG-09 Capability Authorization and Target Admission Gate

**Document Version:** `2.0.0-ULTIMATE-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Roadmap for Phase `ENG-09` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Roadmap Phase:** `ENG-09` (Authorization and Capabilities)  
**Governing Invariants:** `INV-AUTH-01` through `INV-AUTH-25`, `P5.1` through `P5.8`, `REQ-AUTH-001`, `REQ-ENF-001`  

---

## 1. Phase Overview & Batch Structure

Phase `ENG-09` delivers the capability authorization boundary separating analytical consequence proposals ($O_4$) from privileged target execution. It is structured into 5 sequential, rigorously validated batches:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 PHASE ENG-09 BATCH PIPELINE                            │
├────────────┬───────────────────────────────────────┬───────────────────┬───────────────┤
│ Batch ID   │ Title / Scope                         │ Owner Crate       │ Target Latency│
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-09-B01 │ Separate Proposal from Authority      │ kargus-common     │ < 10 µs       │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-09-B02 │ 10-Tuple Capability Schema & Minter   │ kargus-auth       │ <= 300 µs     │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-09-B03 │ Target-Side Admission Gate (Phi_admit)│ kargus-pep        │ <= 50 µs      │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-09-B04 │ Deny-by-Default & Negative Matrix     │ kargus-pep / auth │ <= 50 µs      │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-09-B05 │ Dry-Run Trace & E2E Integration Suite │ kargus-pep / mesh │ <= 500 µs E2E │
└────────────┴───────────────────────────────────────┴───────────────────┴───────────────┘
```

---

## 2. Granular Batch Specifications

### Batch 1: ENG-09-B01 — Separate Proposal from Authority
- **Primary Goal:** Enforce the Plan $\to$ Apply separation boundary in the type system and process isolation layer.
- **Tasks:**
  1. Synchronize `proto/kargus/v1/proposal.proto` and compile Rust types via `prost` into `crates/kargus-common`.
  2. Define `ActionProposalObject` ($O_4$) rust structs with strict non-executable semantics.
  3. Guarantee through Rust type safety that `ActionProposalObject` cannot be passed into actuator execution functions.
  4. Validate OS process boundary: `kargus-assess` (UID 65534) $\ne$ `kargus-auth` (UID 10002) $\ne$ `kargus-pep` (UID 10003).
- **Deliverables:**
  - `crates/kargus-common/src/types/proposal.rs`
  - Unit tests verifying compile-time separation.
- **Invariants Enforced:** `INV-AUTH-01`, `INV-AUTH-02`, `REQ-ARCH-001`, `REQ-ARCH-002`.

---

### Batch 2: ENG-09-B02 — Capability Schema (10-Tuple) & Minting Engine
- **Primary Goal:** Implement the full 10-Tuple Capability Token ($O_5$) schema and DSSE Ed25519 minting engine in `crates/kargus-auth`.
- **Tasks:**
  1. Synchronize `proto/kargus/v1/capability.proto` with the 10 dimensions: $\langle I, P, T, A_{\text{canon}}, \mathcal{B}_{\text{param}}, \mathcal{R}_{\text{cert}}, \mathcal{E}_{\text{epoch}}, \mathcal{V}_{\text{fresh}}, N_{\text{mono}}, \mathcal{O}_{\text{exec}} \rangle$.
  2. Implement canonical action serialization $A_{\text{canon}}$ using SHA-256.
  3. Implement declarative policy evaluator (`PolicyEngine`) verifying proposal consequence certificates and risk thresholds.
  4. Implement `CapabilityMinter` using `ed25519-dalek` to sign DSSE Pre-Authentication Encodings (`PAE`).
  5. Enforce zeroize on private key material and air-gapped reproducibility.
- **Deliverables:**
  - `crates/kargus-auth/src/policy.rs`
  - `crates/kargus-auth/src/minter.rs`
  - `crates/kargus-auth/src/canonical.rs`
- **Invariants Enforced:** `INV-AUTH-04`, `INV-AUTH-07`, `INV-AUTH-08`, `INV-AUTH-09`, `INV-AUTH-11`, `INV-AUTH-20`, `INV-AUTH-25`.

---

### Batch 3: ENG-09-B03 — Independent Target-Side Validation Gate ($\Phi_{\text{admit}}$)
- **Primary Goal:** Implement the 10-Point Admission Predicate in `crates/kargus-pep` with local sovereignty veto power.
- **Tasks:**
  1. Implement `TargetAdmissionGate` evaluating:
     - $\Phi_1$: Cryptographic Ed25519 DSSE signature verification.
     - $\Phi_2$: Presenter Proof-of-Possession (DPoP) key hash verification.
     - $\Phi_3$: Immutable 5-Tuple Process Anchor match.
     - $\Phi_4$: Canonical action digest match and parameter bounds compliance.
     - $\Phi_5$: Temporal freshness window ($\Delta t \le 10{,}000\text{ ms}$).
     - $\Phi_6$: Global policy epoch ($e_{\text{policy}} \ge e_{\text{local}}$) and topology epoch match.
     - $\Phi_7$: Monotonic sequence counter and sliding-window replay filter.
     - $\Phi_8$: Target local invariant veto (Lemma 7.2-A).
     - $\Phi_9$: Actuator readiness (cgroup v2 path exists and writable).
     - $\Phi_{10}$: Maximum blast radius bound compliance.
  2. Implement `ReplayTracker` using a bounded ring buffer of $1{,}024$ nonces per target ($O(1)$ lookup, zero heap allocation).
  3. Ensure a single predicate failure returns a typed `ExecutionOutcome::REJECTED_*` without mutating kernel state.
- **Deliverables:**
  - `crates/kargus-pep/src/admission.rs`
  - `crates/kargus-pep/src/replay.rs`
- **Invariants Enforced:** `INV-AUTH-10`, `INV-AUTH-12`, `INV-AUTH-13`, `INV-AUTH-15`, `P5.6-01`–`P5.6-16`.

---

### Batch 4: ENG-09-B04 — Deny-by-Default & Comprehensive Negative Test Matrix
- **Primary Goal:** Subject the authorization and admission engine to the 16 threat vectors ($T_{12}$ to $T_{27}$).
- **Tasks:**
  1. Author the 16 targeted adversarial test scenarios:
     - Test 1: Forged proposal without consequence certificate ($T_{12}$) $\implies$ Rejected by Authority.
     - Test 2: In-flight capability theft without presenter private key ($T_{13}$) $\implies$ Rejected by $\Phi_2$.
     - Test 3: Stale expired lease ($t > t_{\text{expire}}$) ($T_{14}$) $\implies$ Rejected by $\Phi_5$.
     - Test 4: Cross-target replay to wrong container ($T_{15}$) $\implies$ Rejected by $\Phi_3$.
     - Test 5: Parameter escalation (freeze duration manipulated) ($T_{16}$) $\implies$ Rejected by $\Phi_4$.
     - Test 6: Stale policy epoch after revocation ($T_{19}, T_{20}$) $\implies$ Rejected by $\Phi_6$.
     - Test 7: Nonce and sequence replay ($T_{26}$) $\implies$ Rejected by $\Phi_7$.
     - Test 8: Target process PID re-use with different `pidfd_birth_nsec` ($T_{25}$) $\implies$ Rejected by $\Phi_3$.
     - Test 9: Actuator path unavailable ($T_{24}$) $\implies$ Rejected by $\Phi_9$.
     - Test 10: Blast radius exceeded ($T_{23}$) $\implies$ Rejected by $\Phi_{10}$.
  2. Enforce fail-closed deny-by-default behavior across all missing, partial, or malformed inputs.
- **Deliverables:**
  - `crates/kargus-pep/tests/test_negative_matrix.rs`
- **Invariants Enforced:** `INV-AUTH-03`, `INV-AUTH-06`, `INV-AUTH-12`, `INV-AUTH-18`, `INV-AUTH-23`.

---

### Batch 5: ENG-09-B05 — Dry-Run Decision Trace, Sealed Audit Records, and E2E Integration
- **Primary Goal:** Implement deterministic dry-run tracing and sealed tamper-evident post-action audit logging.
- **Tasks:**
  1. Implement `DryRunTracer` in `crates/kargus-pep`: emits full evaluation trace with zero kernel side effects (`INV-AUTH-05`).
  2. Synchronize `proto/kargus/v1/audit.proto` and implement `AuditLogger`: generates sealed `ActionAuditRecord` ($O_6$) with BLAKE3 hash chaining.
  3. Construct 8 golden JSON fixtures in `contracts/fixtures/day-09/`:
     - `valid_freeze_proposal.json`
     - `valid_freeze_capability.json`
     - `valid_admitted_audit_record.json`
     - `invalid_expired_capability.json`
     - `invalid_replayed_nonce.json`
     - `invalid_tampered_parameter.json`
     - `invalid_mismatched_target.json`
     - `dry_run_decision_trace.json`
  4. Author end-to-end integration test linking Zone 2 Proposal $\to$ Zone 3A Minter $\to$ Zone 3E PEP Admission $\to$ Audit Record.
  5. Measure and assert performance budgets: $L_{\text{auth}} \le 500\ \mu\text{s}$, $L_{\text{admit}} \le 50\ \mu\text{s}$, RSS $\le 4\text{ MB}$.
- **Deliverables:**
  - `crates/kargus-pep/src/dry_run.rs`
  - `crates/kargus-pep/src/audit.rs`
  - `contracts/fixtures/day-09/*.json`
  - `crates/kargus-pep/tests/test_e2e_authorization.rs`
- **Invariants Enforced:** `INV-AUTH-05`, `INV-AUTH-14`, `INV-AUTH-21`, `P7.1`.

---

## 3. Exit Gate Checklist for Phase ENG-09

Before declaring Phase `ENG-09` complete, all the following criteria must pass:
- [ ] **Type System Isolation:** `ActionProposalObject` cannot be passed to any actuator function.
- [ ] **Process Boundary:** `kargus-assess`, `kargus-auth`, and `kargus-pep` run as separate processes with distinct UIDs.
- [ ] **10-Tuple Schema:** Capability tokens bind all 10 mathematical dimensions.
- [ ] **10-Point Admission:** All 10 predicates of $\Phi_{\text{admit}}$ pass in positive tests and individually block in negative tests.
- [ ] **Replay Protection:** Replayed nonces and out-of-order sequences fail with `REJECTED_NONCE_REPLAYED`.
- [ ] **Ultra-Short Lease:** Capabilities older than $10{,}000\text{ ms}$ fail with `REJECTED_LEASE_EXPIRED`.
- [ ] **Dry-Run Trace:** Dry-run produces identical admission trace with zero OS filesystem writes.
- [ ] **Sealed Audit:** Every admission evaluation emits a BLAKE3-chained `ActionAuditRecord`.
- [ ] **Latency Budget:** $L_{\text{auth}} \le 500\ \mu\text{s}$, $L_{\text{admit}} \le 50\ \mu\text{s}$.
- [ ] **Memory Ceiling:** Resident set size $\le 4.0\text{ MB}$ for each daemon.
- [ ] **Zero Telemetry & Local Air-Gapped:** Passes `python3 tools/verify_project.py` with 0 telemetry beacons.
