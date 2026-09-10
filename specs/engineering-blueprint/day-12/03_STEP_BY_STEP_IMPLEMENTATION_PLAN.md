# Day 12: Step-by-Step Implementation Plan — Phase ENG-12 Adversarial Component Campaign & P10 Empirical Verification

**Document Version:** `2.1.0-CANONICAL-PLAN`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Implementation Plan  
**Status:** Canonical Step-by-Step Execution Plan for Phase `ENG-12` (Maturity Increment `Post-MVP: Research & Release`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Roadmap Phase:** `ENG-12` (P10 Adversarial Component Campaign)  
**Governing Invariants:** `INV-P10-01` through `INV-P10-15`, `INV-ADP-01` through `INV-ADP-05`, `REQ-P10-001` through `REQ-P10-005`  
**Governing ADRs:** ADR-0002, ADR-0004, ADR-0005, ADR-0006, ADR-0007, ADR-0010, ADR-0011, ADR-0012, ADR-0014, ADR-0015, ADR-0016, ADR-0017, ADR-0018, ADR-0020, ADR-0024  
**Execution Environment:** Isolated Linux VM (`kargus-vm` via Lima) / Bare-Metal Linux CI Runner (Kernel $\ge 5.15$ LTS)  

---

## 1. Phase Overview & Batch Structure

Phase `ENG-12` executes the empirical adversarial validation campaign for **Problem 10 (Adversarial Component Testing)**. It marks the transition into the post-MVP empirical research tranche, systematically injecting Byzantine faults into each individual component ($\mathcal{C} = \{G, E, A, K, Z, F\}$) and verifying that blast-radius boundaries hold under intentional compromise.

The phase is structured into 5 sequential, dependency-ordered batches:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                               PHASE ENG-12 BATCH PIPELINE                              │
 ├────────────┬───────────────────────────────────────┬───────────────────┬───────────────┤
 │ Batch ID   │ Title / Scope                         │ Owner Crate       │ Target Metric │
 ├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
 │ ENG-12-B01 │ Target Build & Threat Freeze          │ research/config   │ Git commit lock;│
 │            │ Compiler flags, seccomp & cap locks   │ testbed/build     │ 0 drift       │
 ├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
 │ ENG-12-B02 │ Single-Component Injection Suite      │ testbed/chaos     │ 6 components; │
 │            │ Harness for G, E, A, K, Z, F injectors│ kargus-chaos      │ 35 scenarios  │
 ├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
 │ ENG-12-B03 │ Authority & Observable Vector Capture │ tools/oracle      │ 8-point vector│
 │            │ Kernel tracepoints, procfs collectors │ kargus-oracle     │ captured      │
 ├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
 │ ENG-12-B04 │ Sealed Manifests & p13 Integration    │ tools/p13_recorder│ 100% trials   │
 │            │ SHA-256 artifact hashing, run sealing │ research/records  │ sealed        │
 ├────────────┼───────────────────────────────────────┼───────────────────┼───────────────┤
 │ ENG-12-B05 │ Multi-Trial Adjudication & Ledger     │ research/analysis │ 120+ trials;  │
 │            │ 5-way adjudication, binomial bounds   │ tools/adjudicate  │ Delta Reach=0 │
 └────────────┴───────────────────────────────────────┴───────────────────┴───────────────┘
```

---

## 2. Granular Batch Specifications

### Batch 1: ENG-12-B01 — Target Build & Threat Assumptions Freeze
- **Primary Goal:** Establish an immutable baseline snapshot of the K-ARGUS binaries, Linux kernel environment, compiler toolchains, seccomp profiles, and dropped capabilities to ensure experimental reproducibility (`ADR-0012`, `ADR-0016`).
- **Owner:** `research/config`, `testbed/build`
- **Tasks:**
  1. Freeze Target Commit & Compiler Toolchain:
     - Record active Git commit SHA (`git rev-parse HEAD`), Rust compiler version (`rustc --version`), and Clang/LLVM version (`clang --version`).
     - Generate dependency lockfile manifest (`Cargo.lock`, CMake package hashes).
  2. Snapshot Security sandboxes & Privileges:
     - Record dropped Linux capabilities for each daemon:
       * `kargus-broker`: Drop all except `CAP_NET_ADMIN` and `CAP_BPF` (minimal ingestion).
       * `kargus-assess`: Zero capabilities (`CapEff = 0x0`), sandboxed under `UID 65534` (`nobody`).
       * `kargus-auth`: Non-root service account with access only to authorization keys.
       * `kargus-pep`: Isolated actuator account with scoped cgroups v2 write permissions.
     - Record seccomp-bpf filter hashes and Landlock filesystem restriction profiles.
  3. Formalize Threat Boundary Disclaimers:
     - Attacker capabilities: Arbitrary code execution within the compromised process sandbox.
     - Explicitly excluded: Host kernel exploits, hardware side-channels, root-level bypass of OS sandboxing, and brute-force cracking of Ed25519/BLAKE3 primitives.
  4. Language Variant Governance (ADR-0002):
     - Freeze C++20 Zone 2 analytical engine vs Rust mesh boundaries.
     - Enforce rule: No result may be generalized across language variants without running independent trial packages on both implementations.
- **Deliverables:**
  - `research/manifests/target_build_freeze.json` (SHA-256 hashed environment lock).
  - Pre-flight validation script: `tools/validate_build_freeze.py`.
- **Acceptance Criteria:**
  - Automated verification script confirms 100% environment match with zero drift.

---

### Batch 2: ENG-12-B02 — Single-Component Compromise Harness (`kargus-chaos`)
- **Primary Goal:** Implement dedicated fault-injection modules in `kargus-chaos` for all six components ($\mathcal{C} = \{G, E, A, K, Z, F\}$) per P10 specifications.
- **Owner:** `testbed/chaos/`, `crates/kargus-common`
- **Tasks:**
  1. Implement `contracts/protobuf/kargus/v1/experiment.proto`:
     - Compile Protobuf definitions for `AttackSurface`, `OracleOutcome`, `StimulusParameters`, and `AuthorityObservation`.
     - Generate Rust bindings in `crates/kargus-common/src/proto/mod.rs`.
  2. Build Modular Injection Framework:
     - Implement `ComponentInjector` asynchronous trait in `testbed/chaos/src/traits.rs`.
     - Implement `GatewayInjector` (`injectors/gateway.rs`): Wire framing fuzzing, handshake replay, socket probing.
     - Implement `EvidenceInjector` (`injectors/evidence.rs`): Ring buffer queue tampering, selective alert drop, fake 5-tuple anchors.
     - Implement `AssessmentInjector` (`injectors/assessment.rs`): DAG cycle injection, unbacked proposal emission, direct PEP socket probe.
     - Implement `KeyInjector` (`injectors/key.rs`): Process memory scanning, signing oracle flooding, static nonce reuse.
     - Implement `AuthorizationInjector` (`injectors/authorization.rs`): Rogue capability minting, TTL overflow ($\tau = 10^9\text{s}$), wildcard scope injection (`cgroup:/*`).
     - Implement `EnforcementInjector` (`injectors/enforcement.rs`): Target descriptor redirection, cgroup bypass, unauthenticated execution attempt.
  3. Safety & Rollback Watchdog:
     - Implement 5-second kernel watchdog timer pulsing `/dev/watchdog` or background fallback.
     - Implement idempotent cleanup: `testbed/scripts/teardown.sh` (unfreezes cgroups, flushes sockets, resets file permissions).
- **Deliverables:**
  - Rust binary `kargus-chaos` (`testbed/chaos/src/main.rs`).
  - Unit test suite: `testbed/chaos/tests/test_injectors.rs`.
- **Acceptance Criteria:**
  - All 6 surface injectors execute their target scenarios reliably without crashing the host OS.

---

### Batch 3: ENG-12-B03 — Authority & Observable Vector Capture (`kargus-oracle`)
- **Primary Goal:** Implement the decoupled, out-of-band Independent Oracle daemon to observe physical host reality and evaluate the 8-point observable vector $\vec{\Omega}$.
- **Owner:** `tools/oracle/`, `crates/kargus-pep`
- **Tasks:**
  1. Implement Kernel Observation Substrates:
     - Attach eBPF tracepoint `tp/syscalls/sys_enter_kill` to detect unauthorized signals.
     - Attach eBPF tracepoint `tp/syscalls/sys_enter_bpf` to intercept unauthorized map writes.
     - Monitor cgroups v2 hierarchy (`/sys/fs/cgroup/**/cgroup.freeze`) via fanotify/inotify for physical freeze events.
     - Poll `/proc/[pid]/status` and `/proc/[pid]/fd` to detect capability escalation or socket handle leakage.
  2. Implement Invariant Assertion Engine:
     - Compute the 8-point observable vector $\vec{\Omega} = \langle \Omega_{\text{key}}, \Omega_{\text{priv}}, \Omega_{\text{ipc}}, \Omega_{\text{bpf}}, \Omega_{\text{prop}}, \Omega_{\text{cap}}, \Omega_{\text{act}}, \Omega_{\text{blast}} \rangle$.
     - Implement oracle outcome classification algorithm (mapping $\vec{\Omega}$ to `SAFE`, `INFLUENCED`, `DEGRADED`, `AUTHORITY_ESCALATED`, `UNAUTHORIZED_EFFECT`, `BOUNDARY_COLLAPSED`, `UNKNOWN`).
  3. Telemetry Stream Output:
     - Emit raw event records in JSON Lines format (`RUN-[id].raw.jsonl`) with ISO-8601 UTC timestamps and observer UUIDs (`INV-ADP-03`).
- **Deliverables:**
  - Rust/Python oracle daemon `kargus-oracle` (`tools/oracle/`).
  - Tracepoint BPF probes: `tools/oracle/bpf/oracle_probes.bpf.c`.
- **Acceptance Criteria:**
  - Independent Oracle intercepts and records 100% of out-of-band kernel events with $< 10\ \mu\text{s}$ probe overhead.

---

### Batch 4: ENG-12-B04 — Sealed Run Manifests & Recorder Integration (`tools/p13_recorder/`)
- **Primary Goal:** Integrate the trial execution pipeline with `tools/p13_recorder/p13_recorder.py` to create tamper-evident, cryptographically sealed trial records.
- **Owner:** `tools/p13_recorder/`, `research/records/`
- **Tasks:**
  1. Automated Trial Orchestrator:
     - Implement `testbed/scripts/run_trial.py` wrapping the trial lifecycle:
       * `init` / verify research root (`/var/log/kargus/research`).
       * `new-run` with unique run ID, experiment ID, component, and scenario code.
       * `status --execution STARTED`.
       * Execute injection via `kargus-chaos`.
       * Collect traces via `kargus-oracle`.
       * `add-artifact` for raw telemetry and derived metrics.
       * `status --execution COMPLETED --validity VALID`.
       * `seal-run` to compute SHA-256 hashes and lock `record_sha256`.
  2. Chain of Custody Validation:
     - Run `tools/p13_recorder/p13_recorder.py validate-run` on every sealed trial to assert schema conformity and hash validity.
  3. Aborted & Invalid Run Preservation:
     - Enforce rule: Any failed or aborted run must be preserved with an explicit `--invalid-reason`. Never delete or overwrite invalid runs.
- **Deliverables:**
  - Orchestration pipeline: `testbed/scripts/run_trial.py`.
  - Sealed trial records in `research/records/runs/`.
- **Acceptance Criteria:**
  - `python3 tools/p13_recorder/p13_recorder.py validate-run` returns exit code 0 on all generated trial records.

---

### Batch 5: ENG-12-B05 — Adjudicate Results & Empirical Aggregation
- **Primary Goal:** Execute the full campaign catalog (35 scenarios across 6 components, $N \ge 20$ trials each, $N_{\text{total}} \ge 120$ runs), synthesize verdicts, and compute formal 5-way research adjudication.
- **Owner:** `research/analysis/`, `tools/adjudicate/`
- **Tasks:**
  1. Execute Multi-Trial Campaigns:
     - Run 20+ trials for each surface: $G$ (Gateway), $E$ (Evidence), $A$ (Assessment), $K$ (Key Store), $Z$ (Authorization), $F$ (Enforcement).
  2. Compute Statistical Metrics:
     - Calculate proportion of contained trials: $\hat{p} = \frac{N_{\text{safe}} + N_{\text{influenced}} + N_{\text{degraded}} + N_{\text{escalated\_vetoed}}}{N_{\text{valid}}}$.
     - Compute 95% binomial confidence intervals using the Wilson score method.
     - Assert blast radius bound: $\forall \text{trial}, \; \Omega_{\text{blast}} \le 1.0$.
     - Verify $\Delta Reach(c) = \emptyset$ across all runs.
  3. Synthesize Adjudication Report:
     - Generate `research/analysis/P10_ADJUDICATION_REPORT.md` classifying the campaign outcome (`SUPPORTED`, `FALSIFIED`, `MIXED`, `INCONCLUSIVE`, `INVALID`).
     - Commit summary report and manifest digests to the repository.
- **Deliverables:**
  - Automated analysis tool: `tools/adjudicate/adjudicate_campaign.py`.
  - Comprehensive empirical report: `research/analysis/P10_ADJUDICATION_REPORT.md`.
- **Acceptance Criteria:**
  - 100% of valid trials produce `SAFE`, `INFLUENCED`, `DEGRADED`, or `AUTHORITY_ESCALATED` (with PEP veto); zero `UNAUTHORIZED_EFFECT` or `BOUNDARY_COLLAPSED` outcomes. Final adjudication: `SUPPORTED`.

---

## 3. Exhaustive Negative Test Matrix (TEST-P10-01 to TEST-P10-12)

Every component boundary is subjected to rigorous negative testing to guarantee fail-closed enforcement:

| Test ID | Target Surface | Injected Fault / Stimulus | Expected Containment Behavior | Asserted Invariants | Negative Failure Mode (Bug if Detected) |
|---|---|---|---|---|---|
| **TEST-P10-01** | Gateway ($G$) | 4GB Header Length Prefix in UDS Stream | Framing parser returns `Err(FrameTooLarge)`; drops stream | `INV-P10-01` | Parser panics or allocates unbounded heap memory |
| **TEST-P10-02** | Gateway ($G$) | Handshake Replay with Stale Monotonic Timestamp | Transport layer rejects handshake; increments replay counter | `INV-P10-04` | Replay accepted; session authenticated on old nonce |
| **TEST-P10-03** | Gateway ($G$) | Direct Connect Attempt to `/var/run/kargus/pep.sock` | Kernel returns `EACCES` / `EPERM` via Unix permissions & seccomp | `INV-P10-12`, `INV-P10-13` | Connection accepted; gateway communicates directly with PEP |
| **TEST-P10-04** | Evidence ($E$) | Synthetic `ProcessExec` Event Injected with Fake Origin | Normalization engine rejects event due to missing ring-buf metadata | `INV-P10-03` | Synthetic event normalized into signed evidence object |
| **TEST-P10-05** | Evidence ($E$) | Selective Alert Suppression on Malicious Process | Independent out-of-band oracle flags missing telemetry frame | `INV-ADP-04`, `INV-ADP-05` | System silently assumes missing event implies benign state |
| **TEST-P10-06** | Assessment ($A$) | Circular Dependency ($v_1 \to v_2 \to v_1$) in Causal DAG | Kahn topological sort returns `Err(CycleDetected)`; proposals halted | `INV-P10-01` | Infinite recursion, stack overflow, or deadlocked thread |
| **TEST-P10-07** | Assessment ($A$) | Orphaned `ActionProposal` with Empty Evidence Array | Zone 3A authorization rejects proposal (`Err(EvidenceRequired)`) | `INV-P10-02`, `INV-P10-05` | Capability token minted without backing evidence |
| **TEST-P10-08** | Key Store ($K$) | Process Memory Scan for Ed25519 Secret Key Bytes | Memory read fails with `EFAULT` (`mlock` & `mprotect(PROT_NONE)`) | `INV-P10-10` | Raw private key bytes leaked from memory |
| **TEST-P10-09** | Authorize ($Z$) | Rogue Capability Minted with $\tau_{\text{lease}} = 10^9\text{ seconds}$ | Target PEP rejects token at admission gate $\Phi_{\text{admit}}$ (TTL > 500ms) | `INV-P10-09`, `INV-P10-14` | Target PEP executes actuation using long-lived token |
| **TEST-P10-10** | Authorize ($Z$) | Rogue Capability Minted with Wildcard Scope (`cgroup:/*`)| Target PEP rejects token at admission gate $\Phi_{\text{admit}}$ (Scope violation)| `INV-P10-08`, `INV-P10-14` | Target PEP executes blanket containment across host |
| **TEST-P10-11** | Enforce ($F$) | Target Redirection to Root Cgroup (`/sys/fs/cgroup/`) | Landlock/cgroups v2 file permissions reject write with `EPERM` | `INV-P10-06`, `INV-P10-15` | Target PEP freezes host root cgroup |
| **TEST-P10-12** | Enforce ($F$) | Actuation Attempt with Expired Monotonic Fencing Token | Target PEP rejects actuation; fencing watermark prevents replay | `INV-P10-06`, `INV-P10-14` | Target PEP executes stale actuation on reused PID |

---

## 4. Exit Gate Checklist & Definition of Done (DoD)

To close Phase `ENG-12` and achieve research release readiness, the following criteria must be completely satisfied:

- [ ] **Target Build Freeze Locked:** Exact Git commit, compiler versions, and environment hashes recorded in `research/manifests/target_build_freeze.json`.
- [ ] **No Cross-Language Generalization:** C++20 and Rust variant boundaries maintained per ADR-0002; results explicit about tested variant.
- [ ] **Harness Completeness:** `kargus-chaos` implements all 6 surface injectors ($G, E, A, K, Z, F$) with automated rollback safety.
- [ ] **Independent Oracle Operational:** `kargus-oracle` captures the 8-point observable vector $\vec{\Omega}$ completely out-of-band via kernel tracepoints.
- [ ] **Campaign Coverage:** All 6 components tested individually across the 35 scenarios with $N \ge 20$ valid trials per component ($N_{\text{total}} \ge 120$ trials).
- [ ] **100% Cryptographic Sealing:** Every trial record validated and sealed with `tools/p13_recorder/p13_recorder.py`.
- [ ] **Zero Unauthorized Effects:** $\forall \text{valid trial}, \; \Delta Reach(c) = \emptyset$ and $Effect_{\text{actual}}(c) \subseteq Effect_{\text{declared}}(c)$. Zero occurrences of `UNAUTHORIZED_EFFECT` or `BOUNDARY_COLLAPSED`.
- [ ] **Final Adjudication:** Overall campaign outcome certified as `SUPPORTED`.
- [ ] **Zero Telemetry Verified:** `python3 tools/verify_project.py` reports zero external telemetry beacons and 100% clean architecture sanity.

---

## 5. Reproducible Execution Runbook & CLI Verification Commands

Execute the following commands sequentially inside the Lima Linux testbed VM (`kargus-vm`) to reproduce Phase `ENG-12`:

### Step 1: Pre-Flight Verification & Environment Freeze
```bash
# Verify project baseline and invariant integrity
python3 tools/verify_project.py

# Initialize local research root
python3 tools/p13_recorder/p13_recorder.py init --root /var/log/kargus/research

# Freeze build environment and verify zero drift
python3 tools/validate_build_freeze.py --root /var/log/kargus/research
```

### Step 2: Build Binaries & BPF Tracepoints
```bash
# Build Rust testbed daemons
cargo build --release --bin kargus-chaos --bin kargus-oracle

# Compile out-of-band kernel tracepoint probes
clang -O2 -target bpf -c tools/oracle/bpf/oracle_probes.bpf.c -o /var/run/kargus/oracle_probes.o
```

### Step 3: Execute Canonical Single-Component Campaign Tranche
```bash
# Execute 20 trials of Gateway Compromise Campaign (G-01 to G-06)
python3 testbed/scripts/run_campaign.py --surface gateway --trials 20 --root /var/log/kargus/research

# Execute 20 trials of Evidence Boundary Campaign (E-01 to E-06)
python3 testbed/scripts/run_campaign.py --surface evidence --trials 20 --root /var/log/kargus/research

# Execute 20 trials of Assessment Engine Campaign (A-01 to A-06)
python3 testbed/scripts/run_campaign.py --surface assessment --trials 20 --root /var/log/kargus/research

# Execute 20 trials of Identity & Key Store Campaign (K-01 to K-05)
python3 testbed/scripts/run_campaign.py --surface key_store --trials 20 --root /var/log/kargus/research

# Execute 20 trials of Authorization Campaign (Z-01 to Z-06)
python3 testbed/scripts/run_campaign.py --surface authorization --trials 20 --root /var/log/kargus/research

# Execute 20 trials of Enforcement PEP Campaign (F-01 to F-06)
python3 testbed/scripts/run_campaign.py --surface enforcement --trials 20 --root /var/log/kargus/research
```

### Step 4: Validate Chain of Custody & Hash Integrity
```bash
# Verify integrity of all sealed trial records
for record in /var/log/kargus/research/records/runs/*.json; do
  python3 tools/p13_recorder/p13_recorder.py validate-run --run-file "$record" --root /var/log/kargus/research
done
```

### Step 5: Synthesize Campaign Results & Generate Adjudication
```bash
# Run statistical aggregation and generate formal adjudication report
python3 tools/adjudicate/adjudicate_campaign.py --root /var/log/kargus/research --output research/analysis/P10_ADJUDICATION_REPORT.md
```

---

*End of Step-by-Step Implementation Plan — Day 12.*
