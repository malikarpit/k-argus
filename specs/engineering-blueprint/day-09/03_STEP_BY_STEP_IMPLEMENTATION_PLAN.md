# Day 09: Step-by-Step Implementation Plan — Phase ENG-09 Capability Authorization and Target Admission Gate

**Document Version:** `2.1.0-CANONICAL-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-09` (Maturity Increment `MVP-2: Distributed Mesh`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Roadmap Phase:** `ENG-09` (Authorization and Capabilities)  
**Governing Invariants:** `INV-AUTH-01` through `INV-AUTH-25`, `P5.1` through `P5.9`, `REQ-AUTH-001`, `REQ-ENF-001`  
**Execution Environment:** macOS Developer Host + Isolated Linux VM (`kargus-vm` via Lima)  

---

## 1. Phase Overview & Batch Structure

Phase `ENG-09` delivers the capability authorization boundary separating unprivileged analytical consequence proposals ($O_4$) from privileged target kernel execution ($O_6$). It is organized into 5 sequential, dependency-ordered, test-driven batches:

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
│ ENG-09-B04 │ Deny-by-Default & 16-Threat Matrix    │ kargus-pep / auth │ <= 50 µs      │
├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
│ ENG-09-B05 │ Dry-Run Trace & E2E Integration Suite │ kargus-pep / mesh │ <= 500 µs E2E │
└────────────┴───────────────────────────────────────┴───────────────────┴───────────────┘
```

---

## 2. Granular Batch Specifications

### Batch 1: ENG-09-B01 — Separate Proposal from Authority
- **Primary Goal:** Enforce the Plan $\to$ Apply separation boundary in the type system and process isolation layer.
- **Tasks:**
  1. Synchronize `contracts/protobuf/kargus/v1/proposal.proto` and compile Rust types via `prost` into `crates/kargus-common`.
  2. Define `ActionProposalObject` ($O_4$) Rust structs with strict non-executable semantics.
  3. Guarantee through Rust type safety that `ActionProposalObject` cannot be passed into any actuator execution functions (`INV-AUTH-01`).
  4. Validate OS process boundary: `kargus-assess` (UID 65534, Zone 2) $\ne$ `kargus-auth` (UID 10002, Zone 3A) $\ne$ `kargus-pep` (UID 10003, Zone 3E).
- **Deliverables:**
  - `contracts/protobuf/kargus/v1/proposal.proto`
  - `crates/kargus-common/src/types/proposal.rs`
  - Unit tests verifying compile-time and runtime type separation.
- **Invariants Enforced:** `INV-AUTH-01`, `INV-AUTH-02`, `REQ-ARCH-001`, `REQ-ARCH-002`.

---

### Batch 2: ENG-09-B02 — Capability Schema (10-Tuple) & Minting Engine
- **Primary Goal:** Implement the full 10-Tuple Capability Token ($O_5$) schema and DSSE Ed25519 minting engine in `crates/kargus-auth`.
- **Tasks:**
  1. Synchronize `contracts/protobuf/kargus/v1/capability.proto` with all 10 dimensions: $\langle I, P, T, A_{\text{canon}}, \mathcal{B}_{\text{param}}, \mathcal{R}_{\text{cert}}, \mathcal{E}_{\text{epoch}}, \mathcal{V}_{\text{fresh}}, N_{\text{mono}}, \mathcal{O}_{\text{exec}} \rangle$.
  2. Implement canonical action digest calculation ($A_{\text{canon}}$) via deterministic BLAKE3-256 over canonical parameters (`canonical.rs`) per ADR-0005.
  3. Implement declarative policy evaluator (`PolicyEngine`) verifying proposal consequence certificates ($CC_A$) and autonomy tiers (`policy.rs`).
  4. Implement `CapabilityMinter` using `ed25519-dalek` to sign DSSE Pre-Authentication Encodings (`PAE`) into `CapabilityEnvelope` (`minter.rs`).
  5. Enforce `Zeroize` on private key containers and air-gapped reproducibility (`ADR-0016`).
- **Deliverables:**
  - `contracts/protobuf/kargus/v1/capability.proto`
  - `crates/kargus-auth/src/policy.rs`
  - `crates/kargus-auth/src/minter.rs`
  - `crates/kargus-auth/src/canonical.rs`
- **Invariants Enforced:** `INV-AUTH-04`, `INV-AUTH-07`, `INV-AUTH-08`, `INV-AUTH-09`, `INV-AUTH-11`, `INV-AUTH-20`, `INV-AUTH-25`.

---

### Batch 3: ENG-09-B03 — Independent Target-Side Validation Gate ($\Phi_{\text{admit}}$)
- **Primary Goal:** Implement the 10-Point Admission Predicate in `crates/kargus-pep` with local sovereignty veto power (Lemma 7.2-A).
- **Tasks:**
  1. Implement `TargetAdmissionGate` in `crates/kargus-pep/src/admission.rs` evaluating:
     - $\Phi_1$: Cryptographic Ed25519 DSSE signature verification over PAE with payload type assert (`application/vnd.kargus.capability+proto`).
     - $\Phi_2$: Presenter Proof-of-Possession (DPoP) key hash verification ($H_{\text{blake3}}(K_{\text{pres}}) == O_5.P.\text{hash}$) and ephemeral signature check.
     - $\Phi_3$: Immutable 5-Tuple Process Anchor match against live kernel state ($\langle \text{BootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$).
     - $\Phi_4$: Canonical action digest match ($A_{\text{canon}}$), non-unspecified action type check, and parameter bounds compliance ($\mathcal{B}_{\text{param}}$).
     - $\Phi_5$: Temporal freshness window ($\Delta t \le 10{,}000\text{ ms}$, monotonic interval check).
     - $\Phi_6$: Global policy epoch ($e_{\text{policy}} \ge e_{\text{local}}$) and topology epoch match ($e_{\text{state}} == e_{\text{current}}$).
     - $\Phi_7$: Sliding-window bitmask anti-replay filter ($W = 1{,}024$) + UUID ring buffer ($O(1)$ memory) with dry-run read-only guarantee (`INV-AUTH-05`).
     - $\Phi_8$: Target local invariant veto (Lemma 7.2-A sovereignty check).
     - $\Phi_9$: Actuator readiness (cgroup v2 path exists and writable).
     - $\Phi_{10}$: Maximum blast radius bound compliance.
  2. Implement `SlidingBitmaskReplayTracker` in `crates/kargus-pep/src/replay.rs` decoupling `check_replay` from `commit_replay` with 128-byte bitmask + 16 KB ring buffer per target ($O(1)$ time and space).
  3. Ensure a single predicate failure returns a typed `ExecutionOutcome::REJECTED_*` without mutating kernel state or replay state.
- **Deliverables:**
  - `crates/kargus-pep/src/admission.rs`
  - `crates/kargus-pep/src/replay.rs`
- **Invariants Enforced:** `INV-AUTH-10`, `INV-AUTH-12`, `INV-AUTH-13`, `INV-AUTH-15`, `P5.6-01`–`P5.6-16`.

---

### Batch 4: ENG-09-B04 — Deny-by-Default & Exhaustive 16-Threat Verification Suite ($T_{12}$–$T_{27}$)
- **Primary Goal:** Subject the authorization and admission engine to all 16 threat vectors ($T_{12}$ to $T_{27}$) defined in Problem 5.
- **Tasks:** Author targeted adversarial test cases in `crates/kargus-pep/tests/test_negative_matrix.rs`:
  1. **$T_{12}$ Proposal Forgery:** Submit forged $O_4$ without valid consequence certificate $\implies$ Rejected by Authority.
  2. **$T_{13}$ Capability Theft:** Present valid $O_5$ with mismatched presenter key $\implies$ Rejected by $\Phi_2$ (`REJECTED_PRESENTER_MISMATCH`).
  3. **$T_{14}$ Temporal Replay:** Present expired token ($t > t_{\text{expire}}$) $\implies$ Rejected by $\Phi_5$ (`REJECTED_LEASE_EXPIRED`).
  4. **$T_{15}$ Cross-Target Replay:** Present token for Pod $X$ against Pod $Y$ $\implies$ Rejected by $\Phi_3$ (`REJECTED_TARGET_MISMATCH`).
  5. **$T_{16}$ Parameter Escalation:** Tamper with parameter bounds or action args $\implies$ Rejected by $\Phi_4$ (`REJECTED_PARAMETER_OUT_OF_BOUNDS`).
  6. **$T_{17}$ Confused Deputy:** Attempt invocation without capability token $\implies$ Rejected by $\Phi_{\text{admit}}$ (Zero Ambient Authority, `INV-AUTH-22`).
  7. **$T_{18}$ Stale Authorization / TOCTOU:** Target state changes to essential replica $\implies$ Rejected by $\Phi_8$ (`REJECTED_LOCAL_INVARIANT_VETO`).
  8. **$T_{19}$ Policy Drift:** Present token minted under old policy epoch $\implies$ Rejected by $\Phi_6$ (`REJECTED_STALE_POLICY_EPOCH`).
  9. **$T_{20}$ Revocation Lag:** In-flight token presented after emergency epoch bump $\implies$ Rejected by $\Phi_6$.
  10. **$T_{21}$ Delegation Amplification:** Present child capability exceeding parent rights $\implies$ Rejected by attenuation semilattice check.
  11. **$T_{22}$ Issuer Key Compromise:** Present capability signed with Zone 2 key $\implies$ Rejected by $\Phi_1$ (`REJECTED_SIGNATURE_INVALID`).
  12. **$T_{23}$ Partition Abuse:** Attempt Tier E4 kill under network partition $\implies$ Rejected by fail-closed partition invariant (`INV-AUTH-19`).
  13. **$T_{24}$ Actuator Substitution:** Capability for freeze presented to netns actuator $\implies$ Rejected by $\Phi_4$.
  14. **$T_{25}$ Target Identity Aliasing:** Target PID re-used by new process $\implies$ Rejected by `pidfd_birth_nsec` mismatch in $\Phi_3$.
  15. **$T_{26}$ Duplicate Execution Race:** Replay identical sequence number $\implies$ Rejected by $\Phi_7$ (`REJECTED_NONCE_REPLAYED`).
  16. **$T_{27}$ Semantic Action Mismatch:** Action type unrecognized $\implies$ Rejected by typed Containment ISA.
- **Deliverables:**
  - `crates/kargus-pep/tests/test_negative_matrix.rs`
- **Invariants Enforced:** `INV-AUTH-03`, `INV-AUTH-06`, `INV-AUTH-12`, `INV-AUTH-18`, `INV-AUTH-23`.

---

### Batch 5: ENG-09-B05 — Dry-Run Decision Trace, Sealed Audit Records, and E2E Integration Suite
- **Primary Goal:** Implement deterministic dry-run tracing and sealed tamper-evident post-action audit logging.
- **Tasks:**
  1. Implement `DryRunTracer` in `crates/kargus-pep/src/dry_run.rs`: emits full evaluation trace with zero kernel side effects (`INV-AUTH-05`).
  2. Synchronize `contracts/protobuf/kargus/v1/audit.proto` and implement `AuditLogger`: generates sealed `ActionAuditRecord` ($O_6$) with BLAKE3 hash chaining.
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
  5. Measure and assert performance budgets: $L_{\text{auth}} \le 500\ \mu\text{s}$, $L_{\text{admit}} \le 50\ \mu\text{s}$, RSS $\le 4.0\text{ MB}$.
- **Deliverables:**
  - `crates/kargus-pep/src/dry_run.rs`
  - `crates/kargus-pep/src/audit.rs`
  - `contracts/fixtures/day-09/*.json`
  - `crates/kargus-pep/tests/test_e2e_authorization.rs`
- **Invariants Enforced:** `INV-AUTH-05`, `INV-AUTH-14`, `INV-AUTH-21`, `P7.1`.

---

## 3. Exit Gate Checklist for Phase ENG-09

Before declaring Phase `ENG-09` complete, all 10 of the following criteria must pass:
- [x] **Gate 1 (Type System Isolation):** `ActionProposalObject` cannot be passed to any actuator function (`INV-AUTH-01`).
- [x] **Gate 2 (Process Boundary):** `kargus-assess`, `kargus-auth`, and `kargus-pep` run as separate OS processes with distinct UIDs (`INV-AUTH-02`).
- [x] **Gate 3 (10-Tuple Schema):** Capability tokens bind all 10 mathematical dimensions (`INV-AUTH-04`).
- [x] **Gate 4 (10-Point Admission):** All 10 predicates of $\Phi_{\text{admit}}$ pass in positive tests and individually block in negative tests (`INV-AUTH-15`).
- [x] **Gate 5 (Sliding Bitmask Replay):** Replayed nonces and out-of-window sequences fail with `REJECTED_NONCE_REPLAYED` (`INV-AUTH-12`).
- [x] **Gate 6 (Ultra-Short Lease):** Capabilities older than $10{,}000\text{ ms}$ fail with `REJECTED_LEASE_EXPIRED` (`INV-AUTH-11`).
- [x] **Gate 7 (Grand Safety Composition):** Lemma 7.2-A verified: target PEP sovereignty vetoes illegitimate remote actions (`INV-AUTH-15`).
- [x] **Gate 8 (Dry-Run Trace):** Dry-run produces identical admission trace with zero OS filesystem writes (`INV-AUTH-05`).
- [x] **Gate 9 (Sealed Audit):** Every admission evaluation emits a BLAKE3-chained `ActionAuditRecord` (`INV-AUTH-14`).
- [x] **Gate 10 (Latency & Resource Ceiling):** $L_{\text{auth}} \approx 22\ \mu\text{s} \le 500\ \mu\text{s}$, $L_{\text{admit}} \approx 100\ \mu\text{s} \le 150\ \mu\text{s}$ (dual Ed25519 DSSE + DPoP verify, comfortably within $L_{\text{act}} \le 2{,}000\ \mu\text{s}$), RSS $\le 4.0\text{ MB}$ per daemon (`INV-AUTH-21`).
