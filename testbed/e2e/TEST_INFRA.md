# K-ARGUS End-to-End (E2E) Test Infrastructure Specification

**Document ID:** `TEST-INFRA-2026-01`  
**License & Status:** Apache-2.0 — Public Open-Source Documentation — K-ARGUS Test Architecture  
**Release Target:** K-ARGUS v1.0.0 Production Hardening & E2E Validation  
**Location:** `.agents/teamwork/test_writer_e2e_1/TEST_INFRA.md` & `testbed/e2e/TEST_INFRA.md`

---

## 1. Executive Summary & Purpose

This document defines the architecture, design principles, test oracle derivation methodology, execution harness, and verification gates for the comprehensive End-to-End (E2E) test suite of the K-ARGUS zero-trust autonomous containment platform.

The E2E test suite validates the system against the 20 engineering features (F01–F20) established in:
- `docs/REMEDIATION_PLAN_NON_DISPLAY_LIMITATIONS.md`
- `.agents/teamwork/orchestrator_2/PROJECT.md`
- `specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md` through `06_Evidence_Event_and_Protocol_Specification.md`
- `AGENTS.md` (K-ARGUS Agent Operating Contract)

---

## 2. Testing Methodology: 4-Tier Test Pyramid

The E2E suite adopts an opaque-box, requirement-driven 4-tier testing hierarchy designed to guarantee functional completeness, robustness under extreme and adversarial boundaries, cross-subsystem interface integrity, and operational resilience under real-world workloads.

```
       ▲
      / \
     /   \     Tier 4: Real-World Application Scenarios (Realistic Workloads, Multi-Stage E2E)
    /-----\
   /       \    Tier 3: Cross-Feature Pairwise Integrations (M1 ↔ M6 Interface Contracts)
  /---------\
 /           \   Tier 2: Boundary & Corner Cases (>=5 tests per feature: Buffer limits, corruptions, timeouts)
/-------------\
Tier 1: Feature Coverage (>=5 tests per feature: Primary behavior & happy path for F01..F20)
====================================================================================================
```

### 2.1 Tier 1: Feature Coverage (F01–F20)
- **Objective:** Exhaustively test the specified happy-path and primary functional contracts of each feature F01 through F20.
- **Quota:** At least 5 distinct test cases per feature (Minimum 100 tests total).
- **Scope:**
  - F01: SEC-AUDIT-001 canonical length-prefixed framing and preimage collision prevention.
  - F02: Inverted WAL crash recovery ordering and `KGAUDT02` atomic rotation.
  - F03: ADR-0018 Theorem 1 positive definiteness on non-negative orthant.
  - F04: Peer-Zero fail-closed empty frame rejection (`UnexpectedEmptyFrame`).
  - F05: Forward compensating action contracts and autonomous lease expiration thaw sagas.
  - F06: Dual-architecture BPF header segregation (`x86_64` vs `arm64`) and makefile selection.
  - F07: Split preflight gates T2a (`--build-only`) and T2b (`--runtime-only`).
  - F08: Stage 8 secret quarantine scanning and negative assertion exemption.
  - F09: Zero-copy Ed25519 C-FFI chunked streaming and batch verification ABI.
  - F10: Assessor crypto offload worker pool (`AssessorThreadPool`) and lock-free SPSC queue.
  - F11: Multi-modality BPF sensors (`socket_connect`, `file_open`, `task_alloc`/`free`, XDP) with stack $\le 80$B.
  - F12: Canonical 56-byte process anchor binding and ring buffer drop counter fail-closed accounting.
  - F13: Zone 2 two-pass journal replay with completed proposal pre-indexing.
  - F14: Semantic pin reconciliation and automated work pin retirement across crash cuts.
  - F15: Zone 2 daemon recovery lifecycle (`CLOSED -> RESTORING -> READY`) and `SO_PEERCRED` checks.
  - F16: Closed-form continuous support calculus ($N_{\text{eff}}$) without Higham PSD clipping.
  - F17: Mesh `SpiffeVerifier` intermediate CA chain validation and SAN extraction.
  - F18: Native SPIFFE Workload API client, `ArcSwap` rotation, and 4 MiB socket tuning.
  - F19: Multi-schema scenario run record intake parser in release adjudication engine.
  - F20: Statistical claim evaluation (RC-01..RC-20) and Master Gate adjudication (G1..G10).

### 2.2 Tier 2: Boundary & Corner Cases (F01–F20)
- **Objective:** Subject every feature to extreme values, edge conditions, buffer limits, malformed inputs, truncation, and corruption.
- **Quota:** At least 5 distinct test cases per feature (Minimum 100 tests total).
- **Edge Conditions Tested:**
  - Maximum string bound overflow (`MAX_AUDIT_STRING_LEN = 4096`).
  - Truncated WAL files, zero-length files, flipped bits in record checksums, missing anchor heads.
  - Extreme correlation values ($R_{ij} = 0.0$, $R_{ij} = 1.0$, missingness defaults $R^+ = 1.0$).
  - Malformed wire frames (oversized frames, truncated length headers, interleaved invalid bytes).
  - Bounded lease expirations, zero-duration leases, reentrant thaw attempts, irreversible action vetoes.
  - Architecture mismatch detection, missing header definitions, compiler flag permutations.
  - Preflight environment mocks with missing kernel subsystems (missing BTF, missing cgroup v2).
  - Private key pattern mutations, base64 fragments, comment variations in quarantine tests.
  - Corrupted Ed25519 signatures, points with non-zero torsion, truncated public keys, batch verify with invalid elements.
  - SPSC queue overflow, full queue backpressure, high contention, worker thread exhaustion.
  - Excessive socket paths, unresolvable inodes, rapid fork storms triggering lifecycle throttle.
  - Drop counter overflow/wraparound, null boot UUIDs, pidfd birth timestamp anomalies.
  - Out-of-order journal commits, orphaned admissions, journal entries with unknown opcode tags.
  - Pinned records with non-existent evidence IDs, double release attempts, archive capacity limits.
  - Rapid SIGKILL crash cycles, connections during `RESTORING` state, spoofed peer UIDs.
  - Non-symmetric correlation matrices, ill-conditioned weight vectors, extreme scale differences.
  - Deep certificate hierarchies (5+ intermediates), expired intermediates, path length violations.
  - Socket buffer allocation failures, SPIRE agent socket connection refusals, rapid key rotations.
  - Corrupted run records, missing required metrics, negative latencies, malformed JSON schemas.
  - Borderline metric thresholds (e.g., latency exactly $20.0\ \mu\text{s}$, CPU overhead exactly $0.50\%$).

### 2.3 Tier 3: Cross-Feature Pairwise Integrations
- **Objective:** Verify interface contracts and data handoffs between pairs of dependent features across milestones M1–M6.
- **Key Integration Pairs:**
  - `F01 ↔ F02`: Canonical audit hash records written to WAL with `KGAUDT02` magic and recovered with reader validation.
  - `F01 ↔ F05`: Forward compensating sagas and lease states bound to length-prefixed audit trail hashes.
  - `F03 ↔ F16`: Theoretical Theorem 1 properties verified against the numerical output of the continuous $N_{\text{eff}}$ engine.
  - `F04 ↔ F17`: Fail-closed empty frame rejection operating over intermediate-CA TLS connections.
  - `F04 ↔ F18`: Length-delimited streaming across physical sockets tuned with 4 MiB buffers and TCP_NODELAY.
  - `F06 ↔ F07`: Architecture-segregated headers validated against Gate T2a build preflight tools.
  - `F09 ↔ F10`: Zero-copy Ed25519 C-FFI streaming verified as the workload inside `AssessorThreadPool`.
  - `F11 ↔ F12`: Multi-modality BPF events emitting canonical 56-byte process anchors and drop counters.
  - `F13 ↔ F14`: Two-pass replay generating deduplicated completed set used by semantic pin reconciliation.
  - `F14 ↔ F15`: Semantic pin retirement executed inside the `RESTORING` state of the daemon lifecycle.
  - `F18 ↔ F19`: Physical mesh trial runs producing valid `kargus.performance.run.v1` schema records.
  - `F19 ↔ F20`: Multi-schema intake parser feeding raw measurements into statistical claim evaluators.

### 2.4 Tier 4: Real-World Application Scenarios
- **Objective:** Emulate end-to-end, multi-stage production scenarios exercising the complete datapath across all four trust zones.
- **Scenarios:**
  1. *Kernel-to-PEP End-to-End Containment*: Malicious process execution observed by eBPF (`bprm_check_security`), bound to 56B process anchor, signed with Ed25519 DSSE envelope, streamed to Zone 2, assessed via continuous support calculus, authorized in Zone 3, and contained at PEP with compensatory lease and canonical audit logging.
  2. *Assessor Crash & SIGKILL Recovery Cut*: High-throughput event ingestion suddenly interrupted by SIGKILL; daemon restarts, executes two-pass replay, auto-retires completed pins, transitions `CLOSED -> RESTORING -> READY`, and resumes without duplicate proposals or memory leaks.
  3. *Multi-Modality Lateral Movement Containment*: Attacker executes binary, attempts unauthorized socket connect, writes to sensitive file, and forks child; multi-modality probes detect multi-stage sequence, fuse evidence with drop accounting, and enforce progressive containment (E1 freeze -> E2 network drop).
  4. *Multi-Node Mesh Intermediate CA Rotation*: Distributed mesh of nodes operating with SPIFFE identities; intermediate CA certificates dynamically rotated via `ArcSwap` without dropping connections or failing message authentication.
  5. *Automated Post-MVP Release Adjudication Campaign*: Full regression run ingesting 20 real trial records across performance, adversarial, and partition benchmarks, evaluating all 20 claims and 10 Master Gates, generating signed `RELEASE_DECISION.json` with `GO` status.

---

## 3. Test Oracles & Authoritative Expected Outputs

Every test derives its expected outcome from authoritative foundation documents, mathematical theorems, or reference implementations:

| Feature Area | Authoritative Source | Oracle Derivation Method |
|---|---|---|
| F01 (Audit Framing) | `SPEC-REMED-2026-01` §2.1; BLAKE3 spec | Explicit BLAKE3 over length-prefixed bytes; collision verification via combinatorial tuple generation. |
| F02 (WAL Recovery) | `SPEC-REMED-2026-01` §2.2 | Reader-before-writer state machine; binary validation of `KGAUDT02` magic and file length invariants. |
| F03, F16 (Calculus) | `Problem 2 §3`; Theorem 1 Proof | Analytical closed-form formula $N_{\text{eff}} = (\sum w_i)^2 / (\mathbf{w}^T R \mathbf{w})$; Cauchy-Schwarz bounds. |
| F04 (Peer-Zero) | `SPEC-REMED-2026-01` §1.2; ADR-0006 | Zero-byte frame rejection oracle yielding `UnexpectedEmptyFrame`; stream teardown check. |
| F05 (Actions) | `INV-AUTH-24`; `Problem 5 §9` | Reversible vs irreversible matrix; autonomous timeout simulation with saga assertion. |
| F06, F07 (Toolchain) | ADR-0010; `tools/deployment/` | Static architecture header AST validation; CLI exit code and schema oracle for Gates T2a/T2b. |
| F08 (Quarantine) | `tools/verify_project.py` Stage 8 | AST-based scanner oracle with SHA-256 fixture registry validation. |
| F09, F10 (Crypto) | RFC 8032; `ed25519-dalek` hazmat | Standard Ed25519 test vectors; zero-copy buffer verification and C-ABI return code mapping. |
| F11, F12 (Sensors) | Linux BPF LSM spec; DOC-06 | 56B process anchor layout verification; 640B event record struct packing; drop delta oracle. |
| F13, F14, F15 (Assess) | `services/kargus-assess` Tasks 2.5–2.8 | Two-pass deduplication index; pin lifecycle state machine; `SO_PEERCRED` UID match oracle. |
| F17, F18 (Mesh) | SPIFFE Workload API spec; RFC 5280 | X.509 certificate path validation oracle; TCP socket option verification (`SO_RCVBUF`, `TCP_NODELAY`). |
| F19, F20 (Adjudication)| `specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md` | Statistical test oracles (Student's t, percentile bounds); Master Gate logic predicates (G1–G10). |

---

## 4. Test Infrastructure Architecture

### 4.1 Directory Layout
```
testbed/e2e/
├── __init__.py
├── run_e2e.py                   # Master test runner CLI
├── TEST_INFRA.md                # Infrastructure specification
├── common/                      # Shared test utilities & oracles
│   ├── __init__.py
│   ├── assertions.py            # Custom assertion helpers
│   ├── crypto_oracle.py         # Ed25519 & BLAKE3 cryptographic oracles
│   ├── process_anchor.py        # 56B anchor serialization & validation
│   ├── event_record.py          # 640B raw event record parser
│   ├── uds_transport.py         # Frame encoding & Peer-Zero transport mock
│   ├── wal_codec.py             # KGAUDT01/02 binary WAL codec & verifier
│   └── fixtures.py              # Test certs, keys, and schemas
├── tier1_feature/               # 20 feature test suites (>=5 tests each)
├── tier2_boundary/              # 20 boundary test suites (>=5 tests each)
├── tier3_cross_feature/         # 12 cross-feature integration suites
└── tier4_realworld/             # 5 end-to-end multi-stage application scenarios
```

### 4.2 Test Runner Capabilities (`run_e2e.py`)
- **Independent Execution:** Requires only standard Python 3.9+ with zero external network dependencies.
- **Granular Filtering:**
  - `--tier <1|2|3|4|all>`: Run specific test tiers.
  - `--feature <F01..F20>`: Filter by specific feature ID.
  - `--test <pattern>`: Match test names by regex or substring.
- **Structured Reporting:** Outputs test results in human-readable colored console summary and JSON format (`testbed/e2e/e2e_results.json`).
- **Strict Exit Codes:** Exits `0` on 100% pass, non-zero on any failure or unhandled error.

---

## 5. Verification & Acceptance Gates

The E2E test suite must satisfy the following acceptance criteria:
1. **Total Test Count:** $\ge 240$ total tests across all 4 tiers.
2. **Tier 1 Quota:** $\ge 100$ tests ($\ge 5$ tests per feature for F01 through F20).
3. **Tier 2 Quota:** $\ge 100$ tests ($\ge 5$ tests per feature for F01 through F20).
4. **Tier 3 Quota:** $\ge 25$ tests across 12 cross-feature integration pairs.
5. **Tier 4 Quota:** $\ge 15$ tests across 5 real-world scenarios.
6. **Pass Rate:** 100% passing tests under `python3 testbed/e2e/run_e2e.py`.
7. **Clean Verification:** Zero flaky tests, zero race conditions, zero network dependencies.
