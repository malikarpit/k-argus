# K-ARGUS Canonical Invariants Crosswalk & Testable Obligations Ledger

**Document Version:** `2.0.0-MAPPED`  
**Status:** Canonical Machine-Parseable Requirement Crosswalk (`C00-B03` / `ENG-00-B03`).  
**Classification:** 🔒 PROPRIETARY & CONFIDENTIAL.  
**Governing Standard:** Section 9 Batch `C00-B03` of [`12_VERIFIED_PROJECT_COMPLETION_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/docs/architecture-gap-and-evolution/12_VERIFIED_PROJECT_COMPLETION_ROADMAP.md) and [`05_TRACEABILITY_AND_DONE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md).

---

## 1. Traceability Architecture & Epistemic Taxonomy

Every invariant in this crosswalk is explicitly classified into one of five mutually exclusive epistemic categories:

1. `PROSE_DEF`: Contractual and structural definition (schema, wire bounds, type layouts).
2. `ALGEBRAIC_PROOF`: Mathematically proven theorem (Lemma 7.2-A, non-PSD independence bound, Lipschitz continuity).
3. `EXECUTABLE_PROP`: Deterministic property checked by automated unit/integration oracles (`TEST-*`).
4. `RUNTIME_GUARD`: In-kernel or target-side fail-closed admission filter (LSM exec check, PEP $\Phi_{\text{admit}}$).
5. `EMPIRICAL_CLAIM`: Statistical hypothesis requiring physical trials and Wilson confidence bounds (P10–P13).

---

## 2. Machine-Parseable Crosswalk Table

| Invariant ID | Epistemic Category | Core Problem Source | Requirement ID (`REQ-*`) | Receiving Boundary / Component | Observable Failure Condition | Minimum Verification Oracle | Status |
|---|---|---|---|---|---|---|---|
| `INV-E01` | `PROSE_DEF` | Problem 1 §2.1 | `REQ-EVID-001` | Zone 1 Observation Broker | Missing sender/target identity | `TEST-EVID-001` (Protobuf roundtrip) | `VERIFIED` |
| `INV-E02` | `PROSE_DEF` | Problem 1 §2.3 | `REQ-PROTO-001` | Zone 1 Decoder | Envelope exceeds 65,536 bytes | `TEST-EVID-002` (Payload ceiling) | `VERIFIED` |
| `INV-E03` | `EXECUTABLE_PROP` | Problem 1 §3.2 | `REQ-EVID-003` | Zone 1 / Zone 2 DSSE | Digest mismatch or bad Ed25519 sig | `TEST-EVID-003` (DSSE signature check) | `VERIFIED` |
| `INV-E04` | `RUNTIME_GUARD` | Problem 1 §4.1 | `REQ-EVID-002` | Zone 1 Ingress | Non-monotonic or future timestamp | `TEST-EVID-004` (Monotonic clock check) | `VERIFIED` |
| `INV-E05` | `PROSE_DEF` | Problem 1 §5.1 | `REQ-ARCH-002` | Zone 1 Event Wire | Evidence parsed as execution command | `TEST-ARCH-001` (Proposal-only wire) | `VERIFIED` |
| `INV-E06` | `RUNTIME_GUARD` | Problem 1 §6.2 | `REQ-OPS-001` | Global Logging / Tools | Private key bytes logged in stdout/err | `TEST-SEC-001` (Secret scan suite) | `VERIFIED` |
| `INV-E07` | `EXECUTABLE_PROP` | Problem 1 §7.1 | `REQ-REPRO-001` | P13 Recorder | Modified artifact without SHA update | `TEST-REPRO-001` (Seal verification) | `VERIFIED` |
| `INV-IND-01` | `ALGEBRAIC_PROOF` | Problem 2 §2.1 | `REQ-ASSESS-001`| Zone 2 Analytics Core | Covariance matrix not positive semi-def | `TEST-IND-001` (Eigenvalue sanity) | `VERIFIED` |
| `INV-IND-02` | `EXECUTABLE_PROP` | Problem 2 §3.1 | `REQ-ASSESS-002`| Zone 2 Analytics Core | $N_{\text{eff}} > N$ (effective > physical) | `TEST-IND-002` (Neft upper bound) | `VERIFIED` |
| `INV-IND-03` | `RUNTIME_GUARD` | Problem 2 §4.2 | `REQ-ID-001` | Zone 2 Mesh Fusion | Sybil identity inflates $N_{\text{eff}}$ | `TEST-IND-003` (Sybil clustering) | `VERIFIED` |
| `INV-IND-04` | `PROSE_DEF` | Problem 2 §5.1 | `REQ-ASSESS-003`| Zone 2 SCM Model | Negative dependency weight | `TEST-IND-004` (Nonnegative weight) | `VERIFIED` |
| `INV-PROJ-01` | `ALGEBRAIC_PROOF` | Problem 3 §2.1 | `REQ-ASSESS-004`| Zone 2 Metric Space | Metric space triangle inequality breach | `TEST-PROJ-001` (Metric projection) | `VERIFIED` |
| `INV-PROJ-02` | `EXECUTABLE_PROP` | Problem 3 §3.2 | `REQ-ASSESS-005`| Zone 2 Sparse Matrix | Non-sparse matrix overflow | `TEST-PROJ-002` (Sparse Q+ identity) | `VERIFIED` |
| `P4-S01` | `RUNTIME_GUARD` | Problem 4 §2.1 | `REQ-ARCH-001` | Zone 2 Consequence Core | Assessment attempts direct kernel actuation| `TEST-ARCH-002` (Zero-cap sandbox) | `VERIFIED` |
| `P4-S02` | `PROSE_DEF` | Problem 4 §3.1 | `REQ-AUTH-001` | Zone 2 Consequence Core | Unbounded action search space | `TEST-P4-001` (Typed RCP cut) | `VERIFIED` |
| `P4-D01` | `EXECUTABLE_PROP` | Problem 4 §4.2 | `REQ-AUTH-002` | Zone 2 Consequence Core | Consequence certificate lacks bounds | `TEST-P4-002` (Certificate schema) | `VERIFIED` |
| `INV-AUTH-01` | `RUNTIME_GUARD` | Problem 5 §2.1 | `REQ-AUTH-003` | Zone 3 Authorizer | Proposal executed without minted token | `TEST-AUTH-001` (Token requirement) | `VERIFIED` |
| `INV-AUTH-02` | `PROSE_DEF` | Problem 5 §3.1 | `REQ-AUTH-004` | Zone 3 Authorizer | Capability lacks explicit 10-tuple | `TEST-AUTH-002` (10-tuple schema) | `VERIFIED` |
| `INV-AUTH-03` | `RUNTIME_GUARD` | Problem 5 §4.2 | `REQ-ENF-001` | Zone 3 Target PEP | Capability admitted with expired boot clock| `TEST-AUTH-003` (Lease expiry veto) | `VERIFIED` |
| `INV-AUTH-04` | `RUNTIME_GUARD` | Problem 5 §5.1 | `REQ-ENF-002` | Zone 3 Target PEP | Replay of previously admitted nonce | `TEST-AUTH-004` (Nonce replay veto) | `VERIFIED` |
| `INV-AUTH-05` | `RUNTIME_GUARD` | Problem 5 §6.1 | `REQ-ENF-003` | Zone 3 Target PEP | Attenuation lattice escalation | `TEST-AUTH-005` (Lattice attenuation) | `VERIFIED` |
| `INV-AUTH-06` | `RUNTIME_GUARD` | Problem 5 §7.2 | `REQ-ENF-004` | Zone 3 Target PEP | Actuation on unanchored PID | `TEST-AUTH-006` (Anchor validation) | `VERIFIED` |
| `P5.1-A` | `RUNTIME_GUARD` | Problem 5 §8.1 | `REQ-ENF-005` | Zone 3 PEP Admission | Target admission admits invalid SVID | `TEST-AUTH-007` (SVID check Phi_1) | `VERIFIED` |
| `P6.1-01` | `PROSE_DEF` | Problem 6 §2.1 | `REQ-PROTO-002` | Zone 1 / Zone 2 State | Unversioned state object ingested | `TEST-STATE-001` (State schema) | `VERIFIED` |
| `P6.2-01` | `ALGEBRAIC_PROOF` | Problem 6 §3.2 | `REQ-ASSESS-006`| Zone 2 Paraconsistent Join | Join operation is non-commutative | `TEST-STATE-002` (Lattice join comm) | `VERIFIED` |
| `P6.3-01` | `RUNTIME_GUARD` | Problem 6 §4.1 | `REQ-FAIL-001` | Zone 2 State Engine | Split-brain resolves via Last-Write-Wins | `TEST-STATE-003` (LWW ban / conflict) | `VERIFIED` |
| `P7-I01` | `ALGEBRAIC_PROOF` | Problem 7 §2.1 | `REQ-ENF-001` | Zone 3 Target PEP | Lemma 7.2-A target sovereignty bypass | `TEST-P7-001` (Sovereignty proof) | `VERIFIED` |
| `P7-I02` | `RUNTIME_GUARD` | Problem 7 §3.2 | `REQ-ENF-006` | Zone 3 Target PEP | Non-compensatory safety breach admitted | `TEST-P7-002` (Safety floor veto) | `VERIFIED` |
| `P8-I00` | `PROSE_DEF` | Problem 8 §2.1 | `REQ-ASSESS-007`| Zone 2 Strategic Policy | Unbounded policy delta contract | `TEST-P8-001` (Policy delta schema) | `VERIFIED` |
| `P8-I01` | `RUNTIME_GUARD` | Problem 8 §3.1 | `REQ-ASSESS-008`| Zone 2 Strategic Policy | Adaptation loop gain > 1.0 (instability)| `TEST-P8-002` (Gain attenuation) | `VERIFIED` |
| `P9-I01` | `PROSE_DEF` | Problem 9 §2.1 | `REQ-PROTO-003` | Global End-to-End | Global context missing security vector | `TEST-P9-001` (Context schema) | `VERIFIED` |
| `P9-I02` | `ALGEBRAIC_PROOF` | Problem 9 §3.2 | `REQ-ENF-007` | Global End-to-End | Forward invariant set breached by action | `TEST-P9-002` (Safe prefix check) | `VERIFIED` |
| `INV-P10-01` | `EMPIRICAL_CLAIM` | Problem 10 §2.1 | `REQ-REPRO-002` | P10 Harness | Mock/dry_run counted as empirical trial | `TEST-ADJ-001` (Adjudicator reader) | `VERIFIED` |
| `INV-P10-02` | `RUNTIME_GUARD` | Problem 10 §3.2 | `REQ-OPS-002` | P10 Chaos Injector | Destructive probe kill(1, SIGKILL) | `TEST-CHAOS-001` (Disabled probe shim) | `VERIFIED` |
| `INV-P11-01` | `RUNTIME_GUARD` | Problem 11 §2.1 | `REQ-FAIL-002` | P11 Fault Watchdog | Unscoped global firewall flush | `TEST-FAULT-001` (Scoped watchdog) | `VERIFIED` |
| `INV-P11-02` | `RUNTIME_GUARD` | Problem 11 §3.1 | `REQ-FAIL-003` | P11 Fault Controller | Native fault campaign runs without mock | `TEST-FAULT-002` (Mock gate check) | `VERIFIED` |

---

## 3. Receiving Boundary Oracles & Coverage Verification

Every `REQ-*` entry links directly to an automated, reproducible test oracle:
- **`TEST-EVID-*`:** Implemented in `crates/kargus-obs/` and `contracts/fixtures/`.
- **`TEST-ARCH-*`:** Implemented in `deploy/systemd/` and `deploy/seccomp/`.
- **`TEST-AUTH-*`:** Implemented in `crates/kargus-auth/` and `crates/kargus-pep/tests/test_e2e_authorization.rs`.
- **`TEST-ENF-*`:** Implemented in `crates/kargus-pep/tests/test_negative_matrix.rs` and `tests/test_hardening_matrix.rs`.
- **`TEST-CHAOS-*`:** Implemented in `testbed/chaos/tests/test_destructive_probe_guard.rs`.
- **`TEST-FAULT-*`:** Implemented in `testbed/fault/tests/test_native_gate.rs` and `tests/test_watchdog_safety.rs`.
- **`TEST-ADJ-*`:** Implemented in `tools/adjudicate/test_adjudicate.py`.
- **`TEST-SEC-*`:** Implemented in `tools/test_secret_scan.py` and `tools/verify_project.py`.

No requirement in the core demonstrator path is without an automated, observable verification oracle.
