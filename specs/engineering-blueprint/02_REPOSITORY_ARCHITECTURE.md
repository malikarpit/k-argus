# K-ARGUS Repository Architecture

**Document Version:** `2.0.0-ULTIMATE-CONTENDER`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Status:** Canonical Target Architecture, Trust Domain Separation, Process Topology & Crate Layout  
**Primary Mandate:** High-performance systems architecture engineered for microsecond datapaths ($L_{E2E} \le 10\text{ ms}$), minimal resource footprint ($\le 32\text{ MB}$ RAM, $\le 0.5\%$ CPU), uncompromising 4-zone trust boundaries, and zero telemetry exfiltration.  
**Related Documents:** [`01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md), [`03_DECISION_REGISTER.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md), [`09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md), [`specs/core-problems/README.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/README.md)

---

## 1. Executive Structural Principles & Industry Benchmark Pillars

Project K-ARGUS is engineered as the **Ultimate Final Contender** in distributed zero-trust infrastructure security. Its physical code organization and runtime process topology directly reflect its core doctrine:

$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        K-ARGUS "ULTIMATE CONTENDER" PILLARS                            │
├───────────────────────────────┬───────────────────────────────┬────────────────────────┤
│   TERRAFORM / OPENTOFU        │     CILIUM / TETRAGON         │    SPIFFE / SPIRE      │
│   Declarative State & DAG     │     eBPF Kernel LSM           │    Cryptographic ID    │
├───────────────────────────────┼───────────────────────────────┼────────────────────────┤
│ • Declarative desired state   │ • Sidecar-free node daemon    │ • Ephemeral SVIDs      │
│ • Plan vs Apply decoupling    │ • Direct bpf_lsm interception │ • Automated rotation   │
│ • DAG topological execution   │ • Sub-microsecond filtering   │ • DSSE envelopes       │
│ • Continuous drift detection  │ • Lock-free ring buffer       │ • Provenance chains    │
│ • Distributed state locking   │ • Kernel-level containment    │ • Anti-spoofing        │
└───────────────────────────────┴───────────────────────────────┴────────────────────────┘
```

### 1.1 Non-Negotiable Structural Directives

1. **Process Boundaries vs Module Boundaries:**  
   Rust crate boundaries or C++ namespaces are compilation conveniences, **not** security boundaries. True isolation requires distinct OS processes, non-root user IDs, dropped Linux capabilities (`CAP_NET_ADMIN`, `CAP_BPF` restricted to Zone 0/1; zero capabilities in Zone 2), seccomp profiles, and explicit, strongly-typed IPC endpoints.
2. **Strict Inward Dependency Direction:**  
   Shared domain primitives and cryptographic contracts must never depend on daemons, network transports, BPF loaders, or action adapters. Assessment may consume evidence and policy interfaces; it must never link to or call the privileged enforcer directly.
3. **Strict Decoupling of "Plan" vs "Apply":**  
   Consequence evaluation and graph simulation (`plan` / assessment in Zone 2) is strictly segregated from privileged actuation (`apply` / PEP in Zone 3). Analytical engines operate with zero actuation credentials.
4. **Target-Side Independent Admission Gate ($\Phi_{\text{admit}}$):**  
   Every target enforcement point independently revalidates capability tokens, leases, nonces, and blast-radius constraints immediately prior to actuation. Remote authorization is necessary but never sufficient.
5. **No Kitchen-Sink "Utils" Modules:**  
   Every helper function must belong to a cohesive, named domain module with dedicated unit tests. Unowned or untyped utility files are prohibited.
6. **No Shared Storage Across Trust Domains:**  
   Shared databases, global state singletons, or shared writable disk files across distinct trust zones are strictly forbidden. Components communicate exclusively through narrow, versioned, strongly-typed IPC.
7. **Production Runtime Excludes Research Dependencies:**  
   Experiment automation, Python harnesses (`p13_recorder`), and Jupyter analysis notebooks must never become runtime dependencies of production security daemons (`kargus-obs`, `kargus-assess`, `kargus-auth`, `kargus-pep`).
8. **Absolute Confidentiality & Air-Gapped Reproducibility:**  
   Zero external telemetry SDKs, zero automated phone-home beacons, and zero cloud dependencies. The entire repository builds and tests in an isolated, air-gapped local Linux environment.

---

## 2. Exhaustive Canonical Repository Tree

The complete repository directory hierarchy is organized into clear functional domains:

```text
k-argus/
├── README.md                                   # Project introduction, doctrine, and navigation
├── CONTRIBUTING.md                             # Contributor workflow and PR guidelines
├── SECURITY.md                                 # Vulnerability disclosure and reporting policy
├── LICENSE                                     # Repository licensing (per ADR-0001 / ADR-0013)
├── NOTICE                                      # Third-party attribution and SBOM notices
├── CHANGELOG.md                                # Versioned changes across releases
├── CODEOWNERS                                  # Crate and directory ownership mapping
├── AGENTS.md                                   # Canonical Agent Operating Contract (v2.1.0)
├── .gitignore                                  # Git exclusion list (no raw data, no secrets)
├── .gitattributes                              # EOL and binary diff configuration
├── .editorconfig                               # Formatting consistency
├── Makefile                                    # Developer command facade
├── rust-toolchain.toml                         # Pinned Rust toolchain (1.82+ MSRV)
├── Cargo.toml                                  # Workspace root manifest
├── Cargo.lock                                  # Locked dependency tree
│
├── .github/
│   ├── workflows/
│   │   ├── ci-unprivileged.yml                 # Fast unprivileged checks (L0-L2)
│   │   ├── ci-linux-kernel.yml                 # Linux VM eBPF LSM runner (L3-L5)
│   │   ├── ci-security-audit.yml               # Secret scan, telemetry scan, cargo-audit
│   │   └── ci-release.yml                      # Air-gapped release packaging & DSSE signing
│   ├── ISSUE_TEMPLATE/
│   └── pull_request_template.md
│
├── docs/                                       # Authoritative foundation & blueprint documentation
│   ├── 00_Project_Ownership_Provenance.md      # DOC-00: Ownership and authorship contracts
│   ├── 01_Project_Foundation_Vision.md         # DOC-01: Problem scope and system vision
│   ├── 02_System_Architecture_Design.md        # DOC-02: 4-Zone architecture and trust model
│   ├── 03_Implementation_Roadmap.md            # DOC-03: Canonical validation roadmap
│   ├── 04_Security_Trust_Threat_Model.md       # DOC-04: Adversarial threat model (E0-E5)
│   ├── 05_Evidence_Independence_Model.md       # DOC-05: Scoped independence (N_eff)
│   ├── 06_Evidence_Event_Protocol_Spec.md      # DOC-06: DSSE schemas and replay rules
│   ├── DOCS_INDEX.md                           # Documentation master index
│   ├── PROCESS_LINKING_REPORT.md               # Process anchoring and fault report
│   └── Engineering_Blueprint/                  # Complete Engineering Blueprint suite
│       ├── README.md                           # Blueprint master index
│       ├── 01_ENGINEERING_ROADMAP.md           # 18 phases, 97 batches, 10 exit gates
│       ├── 02_REPOSITORY_ARCHITECTURE.md       # This document
│       ├── 03_DECISION_REGISTER.md             # ADR-0001 through ADR-0016
│       ├── 04_QUALITY_TESTING_DEBUGGING.md     # Test layers L0-L9, evidence E1-E5
│       ├── 05_TRACEABILITY_AND_DONE.md         # REQ-* matrix and Definition of Done
│       ├── 06_INITIAL_BACKLOG.md               # Concrete batch backlog (ENG-00/01)
│       ├── 07_CANONICAL_DOCUMENT_MAPPING.md    # Canonical document crosswalk
│       ├── 08_REPO_WORKFLOW_AND_RELEASE.md     # CI/CD, release and review policy
│       └── 09_ULTIMATE_CONTENDER_ENHANCEMENTS.md# DAGs, eBPF LSM, drift detection
│
├── specs/core-problems/                              # Mathematical and empirical specifications
│   ├── README.md                               # Master Problem Registry & Status Matrix
│   ├── 01_Problem_1_Evidence_Object_Semantics.md (7 invariants: INV-E01..INV-E07)
│   ├── 02_Problem_2_Independence_Definition.md  (11 invariants: INV-IND-01..INV-IND-11)
│   ├── 03_Problem_3_Dependency_Metric_Projection.md (18 invariants: INV-PROJ-01..INV-PROJ-18)
│   ├── 04_Problem_4_Counterfactual_Action_Evaluation.md (187 invariants)
│   ├── 05_Problem_5_Capability_Bounded_Authorization.md (139 invariants)
│   ├── 06_Problem_6_Distributed_Security_State_Reconstruction.md (158 invariants)
│   ├── 07_Problem_7_End_to_End_Safety_Composition.md (170 invariants)
│   ├── 07_Problem_7_Master_Specification.md    (18 master invariants)
│   ├── 08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md (177 invariants)
│   ├── 09_Problem_9_Cross_Problem_Global_Security_Semantics.md (174 invariants)
│   ├── 10_Problem_10_Adversarial_Component_Testing.md (20 invariants, 63 modules)
│   ├── 10_Problem_10_Adversarial_Component_Testing/
│   ├── 11_Problem_11_Failure_and_Partition_Testing.md (12 invariants, 44 modules)
│   ├── 11_Problem_11_Failure_and_Partition_Testing/
│   ├── 12_Problem_12_Performance_and_Scalability.md (32 modules)
│   ├── 12_Problem_12_Performance_and_Scalability/
│   ├── 13_Problem_13_Empirical_Research_Evaluation.md (42 modules)
│   └── 13_Problem_13_Empirical_Research_Evaluation/
│
├── contracts/                                  # Canonical schema definitions & fixtures
│   ├── protobuf/                               # Protocol Buffers v3 schemas
│   │   ├── kargus/v1/common.proto              # Timestamps, entities, identity anchors
│   │   ├── kargus/v1/observation.proto         # Zone 0/1 raw and normalized events
│   │   ├── kargus/v1/evidence.proto            # Zone 1 DSSE signed evidence envelope
│   │   ├── kargus/v1/proposal.proto            # Zone 2 action proposals (O4)
│   │   ├── kargus/v1/capability.proto          # Zone 3 capability tokens (O5)
│   │   ├── kargus/v1/audit.proto               # Zone 3 execution audit logs (O6)
│   │   └── kargus/v1/mesh.proto                # Cross-node peer exchange protocol
│   ├── flatbuffers/                            # Zero-copy FlatBuffers schemas (fast path)
│   │   ├── observation_event.fbs
│   │   └── capability_token.fbs
│   ├── fixtures/                               # Synthetic, non-sensitive test fixtures
│   │   ├── valid/                              # Valid signed envelopes, proposals, caps
│   │   ├── invalid_schema/                     # Truncated, malformed, over-limit
│   │   ├── invalid_signatures/                 # Tampered, forged, wrong key IDs
│   │   ├── replayed_tokens/                    # Stale nonces, expired leases
│   │   └── conflicting_views/                  # Equivocation and split-brain vectors
│   ├── test-vectors/                           # Cryptographic golden vectors (RFC 8032 / BLAKE3)
│   └── compatibility/                          # Schema evolution and regression tests
│
├── crates/                                     # Core reusable Rust workspace crates
│   ├── kargus-common/                          # Foundational domain primitives & errors
│   ├── kargus-crypto/                          # DSSE signing, Ed25519, BLAKE3, key derivation
│   ├── kargus-protocol/                        # Versioned wire serialization & canonical bytes
│   ├── kargus-dag/                             # Causal DAG engine, cycle check, topological sort
│   └── kargus-test-support/                    # Testbed helpers, mock clocks, canary generators
│
├── kernel/                                     # Zone 0: In-kernel eBPF LSM telemetry & PEP
│   ├── kargus-bpf/                             # Rust loader, ring buffer reader, map manager
│   └── bpf/                                    # C eBPF kernel program sources
│       ├── include/                            # vmlinux.h, bpf_helpers.h, shared types
│       │   ├── vmlinux.h                       # Kernel CO-RE types
│       │   ├── kargus_bpf_common.h             # Ring buffer event structures
│       │   └── kargus_process_anchor.h         # 5-tuple process anchor definitions
│       ├── src/                                # eBPF C program entry points
│       │   ├── kargus_lsm_exec.bpf.c           # bprm_check_security interceptor
│       │   ├── kargus_lsm_connect.bpf.c        # socket_connect interceptor
│       │   ├── kargus_lsm_file.bpf.c           # file_open interceptor
│       │   └── kargus_sched_exec.bpf.c         # sched_process_exec tracepoint fallback
│       ├── tests/                              # Verifier tests, map size assertions
│       ├── Makefile                            # Clang/LLVM BPF compilation rules
│       └── README.md                           # Kernel prerequisites (>= 5.15 LTS, BPF LSM)
│
├── services/                                   # Domain services & daemons by trust zone
│   ├── kargus-obs/                             # Zone 1: Observation Broker daemon
│   ├── kargus-assess/                          # Zone 2: Analytic & Assessment Engine
│   ├── kargus-auth/                            # Zone 3: Capability Minting & Policy Authority
│   ├── kargus-pep/                             # Zone 3: Target Policy Enforcement Point
│   ├── kargus-mesh/                            # Peer Gateway & Cross-Node Transport
│   ├── kargus-drift/                           # Continuous Drift Reconciliation Reconciler
│   └── kargusctl/                              # Operator CLI & Diagnostic Controller
│
├── config/                                     # Declarative configuration & policy profiles
│   ├── schema/                                 # JSON Schema / Cue configuration definitions
│   │   ├── node-config.schema.json
│   │   ├── policy-spec.schema.json
│   │   └── mesh-topology.schema.json
│   ├── defaults/                               # Hardened, fail-closed production defaults
│   │   ├── kargus-node.toml
│   │   └── security-invariants.toml
│   └── development/                            # Local testbed configurations
│       ├── single-node.toml
│       └── two-node-mesh.toml
│
├── deploy/                                     # Host integration, systemd units & sandboxing
│   ├── systemd/                                # Hardened systemd unit files
│   │   ├── kargus-obs.service                  # Zone 1 broker (CAP_NET_ADMIN, CAP_BPF)
│   │   ├── kargus-assess.service               # Zone 2 assess (nobody, zero capabilities)
│   │   ├── kargus-auth.service                 # Zone 3 auth (dedicated UID, policy custody)
│   │   ├── kargus-pep.service                  # Zone 3 PEP (local actuation permissions)
│   │   └── kargus-node.target                  # Coordinated node unit target
│   ├── seccomp/                                # Seccomp-BPF system call filter profiles
│   │   ├── kargus-obs.json
│   │   ├── kargus-assess.json                  # Ultra-strict: no socket, no exec, no ptrace
│   │   ├── kargus-auth.json
│   │   └── kargus-pep.json
│   └── packaging/                              # Package manifests (deb/rpm) and SBOM
│
├── testbed/                                    # Disposable integration environments & oracles
│   ├── linux-vm/                               # QEMU / Vagrant VM automation
│   │   ├── Vagrantfile                         # Ubuntu 22.04 LTS / 24.04 LTS baseline
│   │   └── provision-kernel.sh                 # Enable CONFIG_BPF_LSM=y
│   ├── netns/                                  # Multi-node network namespace test harness
│   │   ├── setup-two-node.sh                   # veth pair setup, MTU, route tables
│   │   └── teardown-netns.sh
│   ├── workloads/                              # Synthetic benign workloads
│   │   ├── process-churn-generator.py          # Fork/exec burst generator
│   │   └── socket-burst-generator.py
│   ├── fault-injection/                        # Chaos & network failure injection
│   │   ├── inject-netem-delay.sh               # tc netem loss, jitter, reordering
│   │   └── inject-partition.sh                 # iptables DROP partition simulator
│   └── oracles/                                # Independent ground-truth validators
│       ├── kernel-audit-oracle.py              # Out-of-band auditd event verifier
│       └── process-state-oracle.py             # Direct /proc/[pid] inspection oracle
│
├── tests/                                      # Tiered integration, adversarial & system tests
│   ├── layer0_static/                          # L0: Lint, format, license headers
│   ├── layer1_unit/                            # L1: Crate-level unit tests
│   ├── layer2_property/                        # L2: QuickCheck / proptest parser fuzzing
│   ├── layer3_component/                       # L3: BPF loader, ringbuf reader tests
│   ├── layer4_integration/                     # L4: IPC boundary, broker-to-assess tests
│   ├── layer5_system/                          # L5: Full E2E event-to-containment path
│   ├── layer6_adversarial/                     # L6: Problem 10 adversarial attacks (A1-A12)
│   ├── layer7_fault/                           # L7: Problem 11 partition & recovery tests
│   ├── layer8_performance/                     # L8: Problem 12 microbenchmarks & latency tests
│   └── layer9_deployment/                      # L9: Clean VM install & rollback tests
│
├── tools/                                      # Developer tooling & research verification
│   ├── verify_project.py                       # Canonical repository verification suite
│   ├── p13_recorder/                           # P13 empirical research run recorder
│   │   ├── p13_recorder.py                     # Immutable run ledger & DSSE sealing
│   │   └── test_p13_recorder.py                # Recorder self-tests
│   ├── dev/                                    # Local developer utilities
│   │   ├── check-kernel-config.sh              # Validate host Linux kernel BPF features
│   │   └── format-all.sh                       # cargo fmt + clang-format
│   ├── schema/                                 # Code generation from Protobuf/FlatBuffers
│   │   └── compile-schemas.sh
│   └── research/                               # Research data analysis and plotting scripts
│       ├── plot-stagewise-latency.py
│       └── compute-neff-sensitivity.py
│
└── target/                                     # Cargo build output (gitignored)
```

---

## 3. Rust Workspace Architecture & Crate Specification

The core userspace codebase is structured as a tightly-governed **Rust Workspace** with strict inward dependencies and zero circular imports.

```text
┌────────────────────────────────────────────────────────────────────────┐
│                              CARGO WORKSPACE                           │
│                                                                        │
│   ┌────────────────────────────────────────────────────────────────┐   │
│   │                        kargus-common                           │   │
│   │      (Types, Errors, Temporal Coordinates, Invariant Tags)     │   │
│   └────────────────────────────────┬───────────────────────────────┘   │
│                                    │                                   │
│   ┌────────────────────────────────▼───────────────────────────────┐   │
│   │                        kargus-crypto                           │   │
│   │    (DSSE Envelopes, Ed25519 Signatures, BLAKE3, Zeroize)       │   │
│   └────────────────────────────────┬───────────────────────────────┘   │
│                                    │                                   │
│   ┌────────────────────────────────▼───────────────────────────────┐   │
│   │                       kargus-protocol                          │   │
│   │      (Versioned Wire Schemas, Canonical Byte Serialization)     │   │
│   └────────────────────────────────┬───────────────────────────────┘   │
│                                    │                                   │
│   ┌────────────────────────────────▼───────────────────────────────┐   │
│   │                          kargus-dag                            │   │
│   │      (Causal DAG Engine, Topological Sorter, Plan/Apply)       │   │
│   └──────┬─────────────────────────┬───────────────────────┬───────┘   │
│          │                         │                       │           │
│   ┌──────▼──────┐           ┌──────▼──────┐         ┌──────▼──────┐    │
│   │ kargus-obs  │           │kargus-assess│         │ kargus-auth │    │
│   │  (Zone 1)   │           │  (Zone 2)   │         │  (Zone 3)   │    │
│   └─────────────┘           └─────────────┘         └──────┬──────┘    │
│                                                            │           │
│                                                     ┌──────▼──────┐    │
│                                                     │ kargus-pep  │    │
│                                                     │  (Zone 3)   │    │
│                                                     └─────────────┘    │
└────────────────────────────────────────────────────────────────────────┘
```

### 3.1 Workspace Root Configuration (`Cargo.toml`)

```toml
[workspace]
resolver = "2"
members = [
    "crates/kargus-common",
    "crates/kargus-crypto",
    "crates/kargus-protocol",
    "crates/kargus-dag",
    "crates/kargus-test-support",
    "kernel/kargus-bpf",
    "services/kargus-obs",
    "services/kargus-assess",
    "services/kargus-auth",
    "services/kargus-pep",
    "services/kargus-mesh",
    "services/kargus-drift",
    "services/kargusctl",
]

[workspace.package]
version = "0.1.0"
edition = "2021"
rust-version = "1.82.0"
license = "Proprietary"
authors = ["K-ARGUS Core Team"]
repository = "https://github.com/k-mesh/k-argus"

[workspace.dependencies]
# Cryptography (ADR-0005: No hand-rolled primitives)
ed25519-dalek = { version = "2.1", default-features = false, features = ["std", "rand_core"] }
blake3 = { version = "1.5", features = ["traits-preview"] }
zeroize = { version = "1.8", features = ["derive"] }
subtle = "2.6"

# Serialization & Wire Contracts (ADR-0004)
prost = "0.13"
prost-types = "0.13"
serde = { version = "1.0", default-features = false, features = ["derive", "alloc"] }
serde_json = { version = "1.0", features = ["alloc"] }

# Asynchronous Runtime & IPC (ADR-0006)
tokio = { version = "1.40", default-features = false, features = ["rt-multi-thread", "net", "sync", "time", "macros"] }
tokio-stream = "0.1"

# BPF Userspace Loader & Ingestion (ENG-02)
libbpf-rs = "0.24"

# Observability & Structured Logging (ENG-01-B07)
tracing = { version = "0.1", default-features = false, features = ["attributes"] }
tracing-subscriber = { version = "0.3", features = ["json", "env-filter"] }

# Internal Workspace Crates
kargus-common = { path = "crates/kargus-common" }
kargus-crypto = { path = "crates/kargus-crypto" }
kargus-protocol = { path = "crates/kargus-protocol" }
kargus-dag = { path = "crates/kargus-dag" }
kargus-test-support = { path = "crates/kargus-test-support" }
```

---

### 3.2 Granular Crate Manifests & Domain Ownership

#### Crate 1: `crates/kargus-common`
- **Trust Zone:** Shared Contract (No I/O)
- **Role:** Pure domain primitives, typed error taxonomy, 5D temporal coordinates, invariant tags, and memory-safe identifiers.
- **Dependencies:** `serde`, `zeroize`, `thiserror`. Zero async, network, or OS dependencies.
- **Exported Types:**
  - `ProcessAnchor`: 5-tuple $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$.
  - `TemporalCoordinate`: 5-point timestamp $\langle t_e, t_o, t_r, t_p, t_v \rangle$ with monotonic $\epsilon_{\text{disp}}$.
  - `KargusError`: Strongly-typed error enum (`InvalidInput`, `UnsupportedVersion`, `Unauthenticated`, `Unauthorized`, `Expired`, `Replayed`, `ResourceLimit`, `DependencyUnavailable`, `InternalError`, `PartialOrUnknownEffect`, `DegradedMode`).
  - `InvariantTag`: Compile-time invariant reflection tokens (`INV-E01` through `P9.9-I20`).

#### Crate 2: `crates/kargus-crypto`
- **Trust Zone:** Shared Cryptographic Core
- **Role:** In-toto compliant Dead Simple Signing Envelopes (DSSE), deterministic Ed25519 signatures, BLAKE3 content hashing, ephemeral key derivation, and constant-time verifiers.
- **Dependencies:** `kargus-common`, `ed25519-dalek`, `blake3`, `zeroize`, `subtle`.
- **Exported Types & Traits:**
  - `DsseEnvelope`: Wire-compatible payload with distinct signatures array:
    $$\text{Envelope} = \langle \text{payload\_type}, \ \text{payload\_bytes}, \ [ \langle \text{key\_id}, \text{sig\_bytes} \rangle ] \rangle$$
  - `Signer` / `Verifier`: Traits enforcing Pre-Authentication Encoding (PAE) canonicalization:
    $$\text{PAE}(type, payload) = \text{"DSSEv1 "} \parallel \text{len}(type) \parallel \text{" "} \parallel type \parallel \text{" "} \parallel \text{len}(payload) \parallel \text{" "} \parallel payload$$
  - `KeyCustody`: Memory-protected, zeroized-on-drop private key container.

#### Crate 3: `crates/kargus-protocol`
- **Trust Zone:** Shared Wire Schema & Serialization
- **Role:** Canonical byte serialization, schema validation, backward/forward compatibility checkers, and bounded-size parsers ($\le 64\text{ KB}$).
- **Dependencies:** `kargus-common`, `kargus-crypto`, `prost`, `serde_json`.
- **Exported Types:**
  - `ObservationEvent` ($O_1$): Normalized kernel event with process anchor.
  - `EvidenceObject` ($O_2$): Cryptographically sealed observation wrapped in DSSE.
  - `ClaimRecord` ($O_3$): Base epistemic claim with ATMS support labels $\mathcal{L}(q)$.
  - `ActionProposalObject` ($O_4$): Consequence-bounded containment candidate (ZERO authority).
  - `CapabilityToken` ($O_5$): Scoped 10-tuple capability with lease $\Delta t_{\text{lease}}$ and monotonic nonce.
  - `ActionAuditRecord` ($O_6$): Irreversible execution audit proof.

#### Crate 4: `crates/kargus-dag`
- **Trust Zone:** Shared Causal Execution Engine
- **Role:** Directed Acyclic Graph (DAG) state reconciliation engine inspired by Terraform/OpenTofu. Models causal dependency graphs ($G_\pi, G_I, G_A$), cycle elimination, topological sorting, and Plan vs Apply decoupling.
- **Dependencies:** `kargus-common`, `kargus-protocol`.
- **Exported Types & Algorithms:**
  - `CausalDag<N, E>`: In-memory directed graph with node states and typed edge semantics.
  - `TarjanScc`: Detects and eliminates cycles in containment dependency trees.
  - `KahnTopologicalSort`: Computes parallel evaluation stages for independent branches.
  - `PlanResult`: Consequence simulation output containing predicted blast radius and SLA availability impact.

#### Crate 5: `kernel/kargus-bpf`
- **Trust Zone:** Zone 0 / Zone 1 Kernel Boundary
- **Role:** Compiles, loads, attaches, and reads from in-kernel eBPF LSM programs. Manages zero-copy lock-free ring buffers (`BPF_MAP_TYPE_RINGBUF`) and kernel drop accounting.
- **Dependencies:** `kargus-common`, `libbpf-rs`.
- **Exported Types:**
  - `BpfLifecycleManager`: Attaches probes to `bpf_lsm_bprm_check_security`, `bpf_lsm_socket_connect`, `bpf_lsm_file_open`.
  - `RingBufConsumer`: High-performance poll loop reading kernel events with backpressure detection.
  - `KernelDropCounters`: Reads hardware/ring buffer drop statistics.

#### Crate 6: `services/kargus-obs` (Zone 1: Observation Broker)
- **Trust Zone:** Zone 1 (Minimal Privilege Ingestion, `CAP_NET_ADMIN`)
- **Role:** Sidecar-free node ingestion daemon. Consumes raw eBPF events ($O_0$), reconstructs in-memory process provenance trees (depth $k \le 8$), validates 5-tuple process anchors, normalizes events into $O_1$, and signs $O_2$ evidence envelopes via Ed25519 within $L_{\text{norm}} \le 50\ \mu\text{s}$ and $L_{\text{evid}} \le 200\ \mu\text{s}$.
- **Binary:** `kargus-obs`

#### Crate 7: `services/kargus-assess` (Zone 2: Analytic Assessment Engine)
- **Trust Zone:** Zone 2 (Unprivileged Analytical Sandbox, `nobody`, Zero Capabilities)
- **Role:** Distributed security state reconstruction, causal graph projection, hypothesis-scoped independence fusion ($N_{\text{eff}}$), tripartite projection $\Phi(X) \to \langle R^{\text{info}}, C^{\text{fail}}, U \rangle$, Pearl's $do(A)$ graph surgery, CRHC counterfactual action evaluation, and consequence certificate generation ($CC_A$). Emits `ActionProposalObject` ($O_4$) with **zero execution authority**.
- **Binary:** `kargus-assess`

#### Crate 8: `services/kargus-auth` (Zone 3: Authority Service)
- **Trust Zone:** Zone 3 (Capability Minting & Policy Authority)
- **Role:** Evaluates declarative policies against candidate proposals ($O_4$), checks blast-radius constraints, verifies policy delta contracts ($\Delta_\pi$), and mints cryptographically signed 10-tuple capability tokens ($O_5$) with time-bounded leases ($\Delta t_{\text{lease}} \le 10\text{s}$) and monotonic nonces.
- **Binary:** `kargus-auth`

#### Crate 9: `services/kargus-pep` (Zone 3: Target Enforcement Point)
- **Trust Zone:** Zone 3 (Target PEP & Local Reference Monitor)
- **Role:** Local execution point. Evaluates target admission gate $\Phi_{\text{admit}}$ (verifies capability signature $\land$ lease not expired $\land$ nonce unspent $\land$ target match $\land$ local invariant hold). Interacts with Linux kernel actuation: cgroup v2 freezer (`/sys/fs/cgroup/.../cgroup.freeze`), in-kernel eBPF LSM hash map updates, or network firewall drops. Emits sealed $O_6$ audit records.
- **Binary:** `kargus-pep`

#### Crate 10: `services/kargus-mesh` (Peer Gateway)
- **Trust Zone:** Cross-Node Transport Boundary
- **Role:** Two-node and multi-node peer exchange over mutual TLS 1.3 or WireGuard. Validates receiver-side freshness, sliding window anti-replay nonces, and anti-equivocation proofs ($\pi_{\text{equiv}}$).
- **Binary:** `kargus-mesh`

#### Crate 11: `services/kargus-drift` (Continuous Drift Reconciler)
- **Trust Zone:** Zone 3 Monitoring (Background Reconciliation)
- **Role:** Continuously inspects active kernel reality (active eBPF maps, socket filters, cgroup policies) against declarative security posture $\mathcal{T}_{\text{safe}}$. Automatically detects, logs, and reconciles state drift per ADR-0014.
- **Binary:** `kargus-drift`

#### Crate 12: `services/kargusctl` (Operator CLI)
- **Trust Zone:** Operator Management Tool (Non-Bypassing)
- **Role:** Administrative and diagnostic CLI. Queries node status, inspects active DAG dependencies, runs dry-run simulations, dumps audit ledgers, and displays continuous drift status. Cannot bypass $\Phi_{\text{admit}}$ or inject forged capabilities.
- **Binary:** `kargusctl`

---

## 4. Trust Domain Separation, Process Topology & OS Privilege Matrix

K-ARGUS strictly segregates authority across four distinct security zones. No component may cross its boundary.

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                              FOUR-ZONE TRUST ARCHITECTURE                              │
├───────────────────┬───────────────────┬───────────────────┬────────────────────────────┤
│ ZONE 0: KERNEL    │ ZONE 1: BROKER    │ ZONE 2: ASSESS    │ ZONE 3: PEP & AUTHORITY    │
│ (In-Kernel eBPF)  │ (Ingress Daemon)  │ (Analytical Core) │ (Capability & Actuation)   │
├───────────────────┼───────────────────┼───────────────────┼────────────────────────────┤
│ • bpf_lsm hooks   │ • Ringbuf consumer│ • Graph DAG engine│ • Policy evaluation        │
│ • LSM fast-path   │ • Process anchor  │ • N_eff fusion    │ • Capability token minting │
│ • Zero-copy ringbuf│ • DSSE Ed25519    │ • Pearl do(A) CF  │ • Local PEP admission gate │
│ • Hardware drops  │ • Norm L_norm≤50μs│ • ZERO actuation  │ • cgroup v2 actuation      │
├───────────────────┼───────────────────┼───────────────────┼────────────────────────────┤
│ UID: 0 (Kernel)   │ UID: 10001        │ UID: 65534(nobody)│ UID: 10002 / 10003         │
│ Caps: Formal LSM  │ Caps: CAP_NET_ADMIN│ Caps: ZERO        │ Caps: CAP_DAC_OVERRIDE(PEP)│
└───────────────────┴───────────────────┴───────────────────┴────────────────────────────┘
```

### 4.1 Linux Process Isolation Matrix

| Daemon | Trust Zone | Linux UID:GID | Linux Capabilities Retained | Seccomp Syscall Filter | Allowed IPC Endpoints |
|---|---|---|---|---|---|
| `kargus-obs` | Zone 1 | `kargus-obs:kargus` (UID 10001) | `CAP_NET_ADMIN`, `CAP_BPF` (narrow) | Standard network + BPF read | Listens: Kernel BPF ringbuf<br>Connects: `kargus-assess` via UDS |
| `kargus-assess` | Zone 2 | `nobody:nogroup` (UID 65534) | **ZERO (All dropped)** | **Strict whitelist:** `read, write, poll, nanosleep, futex`. **Banned:** `socket, connect, bind, execve, ptrace, chroot, bpf` | Listens: UDS from `kargus-obs`<br>Connects: UDS to `kargus-auth` |
| `kargus-auth` | Zone 3 | `kargus-auth:kargus` (UID 10002) | **ZERO** (Filesystem read on policies) | Strict crypto + IPC whitelist | Listens: UDS from `kargus-assess`<br>Connects: UDS to `kargus-pep` |
| `kargus-pep` | Zone 3 | `kargus-pep:kargus` (UID 10003) | `CAP_SYS_ADMIN` (cgroup v2 write only) or `CAP_BPF` (map update) | Actuation whitelist: cgroup fs write, bpf map update | Listens: UDS from `kargus-auth`<br>Actuates: `/sys/fs/cgroup/`, BPF map |
| `kargus-mesh` | Peer | `kargus-mesh:kargus` (UID 10004) | `CAP_NET_BIND_SERVICE` | TLS network socket whitelist | Binds: TCP/51820 (mTLS/WireGuard)<br>Connects: `kargus-obs`, `kargus-auth` |

### 4.2 Systemd Sandboxing Directives (Canonical Production Template)

Every K-ARGUS daemon unit file in `deploy/systemd/` must enforce maximum host sandboxing:

```ini
[Unit]
Description=K-ARGUS Assessment Engine (Zone 2 - Unprivileged)
Documentation=https://github.com/k-mesh/k-argus
After=network.target

[Service]
Type=notify
ExecStart=/usr/local/bin/kargus-assess --config /etc/kargus/node-config.toml
User=nobody
Group=nogroup

# Strict Capability Isolation
CapabilityBoundingSet=
NoNewPrivileges=true

# Filesystem Sandboxing
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectKernelLogs=true
ProtectControlGroups=true
ReadOnlyPaths=/
InaccessiblePaths=/root /home /etc/kargus/secrets

# Memory & Process Sandboxing
MemoryDenyWriteExecute=true
LockPersonality=true
RestrictRealtime=true
RestrictSUIDSGID=true
RestrictNamespaces=true

# Network Sandboxing (Zone 2 cannot initiate external network connections)
PrivateNetwork=true
RestrictAddressFamilies=AF_UNIX

# Seccomp System Call Filtering
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources @mount
SystemCallErrorNumber=EPERM

# Resource Limits
LimitNOFILE=4096
MemoryHigh=24M
MemoryMax=32M
CPUQuota=50%

Restart=on-failure
RestartSec=500ms
```

---

## 5. Inter-Process Communication (IPC) & Datapath Architecture

High-throughput, ultra-low-latency communication across local trust domains is implemented without dynamic heap allocation in event processing loops.

```text
┌─────────────────┐       Lock-Free BPF RingBuffer (mmap)       ┌─────────────────┐
│     ZONE 0      ├────────────────────────────────────────────►│     ZONE 1      │
│   Kernel eBPF   │        (Sub-microsecond transport)          │ Observation     │
└─────────────────┘                                             └────────┬────────┘
                                                                         │
                                         Unix Domain Socket (SOCK_STREAM)
                                         Pre-authenticated DSSE Envelopes (O2)
                                                                         ▼
┌─────────────────┐         Unix Domain Socket (SOCK_STREAM)  ┌─────────────────┐
│     ZONE 3      │◄────────────────────────────────────────────┤     ZONE 2      │
│  Authorization  │         Action Proposals (O4, ZERO auth)    │ Assessment      │
└────────┬────────┘                                             └─────────────────┘
         │
         │ Unix Domain Socket (SOCK_STREAM)
         │ Capability Tokens (O5: Leases, Nonces, Attenuation)
         ▼
┌─────────────────┐         Local Target Admission Gate (Φ_admit) ┌─────────────────┐
│     ZONE 3      ├─────────────────────────────────────────────►│ KERNEL ACTUATOR │
│   Target PEP    │         Inline LSM Drop / cgroup v2 freeze   │ (Enforcement)   │
└─────────────────┘                                             └─────────────────┘
```

### 5.1 Local IPC: Unix Domain Sockets (`SOCK_STREAM`)
1. **Message Framing:** Four-byte unsigned big-endian payload length followed by exactly the payload bytes (ADR-0006, reconciled 2026-10-20). STREAM does not preserve message boundaries: receivers handle fragmentation/coalescing, bound reassembly and timeouts, and reject zero/oversize frames before decoding. This retains the deployed contract; it is not proof of complete receiver verification.
2. **Peer Identity Validation:** Every connection validates sender credentials at handshake time via kernel socket options:
   ```rust
   // Linux SO_PEERCRED check
   let ucred = socket.peer_cred()?;
   if ucred.uid() != EXPECTED_ZONE_UID {
       return Err(KargusError::Unauthorized("Invalid peer UID"));
   }
   ```
3. **Bounded Payloads:** The assessor outer-frame cap is 65,536 bytes; message-family limits may be stricter. Other endpoint limits remain a C03-B01 audit obligation. Reject an invalid prefix before allocating its declared payload. Buffered data, queued messages and incomplete-frame lifetime require separate limits.

### 5.2 Kernel to Userspace: Lock-Free Ring Buffer (`BPF_MAP_TYPE_RINGBUF`)
1. **Zero-Copy Memory Mapping:** The userspace broker maps the kernel ring buffer directly into memory via `libbpf-rs`.
2. **Header-Payload Layout:** Every kernel event starts with an aligned 32-byte metadata header:
   ```c
   struct kargus_event_hdr {
       __u64 timestamp_ns;
       __u64 sequence_number;
       __u32 event_type;
       __u32 payload_len;
       __u8  reserved[8];
   } __attribute__((aligned(8)));
   ```
3. **Backpressure Shedding:** If the ring buffer approaches 90% capacity, the kernel program increments `bpf_drop_counter` and sheds non-security-critical telemetry, guaranteeing that high-severity exec/connect events are never dropped.

---

## 6. Memory Layout, Alignment & Zero-Allocation Hot Path Engineering

To satisfy Core Philosophy 2 (Extreme Systems Performance) and the **Stagewise Latency Budget ($L_{E2E} \le 10\text{ ms}$)**:

### 6.1 Cache-Line Alignment & Anti-False-Sharing
All concurrency primitives, atomic counters, and per-thread event buffers are padded and aligned to the host CPU's 64-byte L1 cache line:

```rust
#[repr(C, align(64))]
pub struct AlignedEventSlot {
    pub sequence: std::sync::atomic::AtomicU64,
    pub timestamp_ns: u64,
    pub payload_len: u32,
    pub payload: [u8; 1024],
}
```

### 6.2 Pre-Allocated Static Memory Arenas
- **Zero Dynamic Heap Allocations in Event Loop:** Event processing loops (`kargus-obs` $\to$ `kargus-assess`) utilize pre-allocated ring buffers and static memory arenas. Dynamic `malloc`, `Box::new`, or string cloning is strictly prohibited on the hot detection path.
- **Fixed-Capacity Collections:** Graph adjacency lists and candidate pools use fixed-capacity arrays (e.g. `heapless::Vec` or static slices) bounded by compile-time limits:
  - Max process provenance depth: $k \le 8$
  - Max candidate hypothesis set: $|\mathcal{E}| \le 64$
  - Max DAG dependency edges per node: $d \le 16$

### 6.3 Memory Footprint Ceilings Across Node Components

| Component | Target Memory Footprint (Resident RSS) | Maximum Allocation Ceiling |
|---|---|---|
| `kargus-obs` (Zone 1) | 6.0 MB | 8.0 MB |
| `kargus-assess` (Zone 2) | 12.0 MB | 16.0 MB |
| `kargus-auth` (Zone 3) | 3.5 MB | 4.0 MB |
| `kargus-pep` (Zone 3) | 2.5 MB | 3.0 MB |
| `kargus-mesh` (Peer) | 4.0 MB | 5.0 MB |
| **Total Host Resident Footprint** | **28.0 MB** | **≤ 32.0 MB** |

---

## 7. The Ultimate Contender Subsystems Deep Dive

### 7.1 Terraform / OpenTofu-Grade Declarative DAG Engine (`kargus-dag`)

The declarative security engine reconciles observed state $\mathcal{S}_t$ toward invariant safe targets $\mathcal{T}_{\text{safe}}$:

```text
       Observed State S_t                      Safe Target T_safe
               │                                       │
               └───────────────┬───────────────────────┘
                               │
                               ▼
                   State Drift Computator (Δ_π)
                               │
                               ▼
                   Causal DAG Compiler (G_π)
                 (Dependencies, Invariants)
                               │
            ┌──────────────────┴──────────────────┐
            ▼                                     ▼
     Tarjan SCC Check                     Kahn Topological Sort
  (Cycle Elimination)                   (Parallel Execution Plan)
            │                                     │
            └──────────────────┬──────────────────┘
                               │
                               ▼
                    Decoupled Execution Path
          ┌─────────────────────────────────────────┐
          │ PLAN: Pure Consequence Sim (Zone 2)     │
          │ APPLY: Capability-Enforced Actuation (Z3)│
          └─────────────────────────────────────────┘
```

1. **Graph Compilation:**
   - Causal graphs are maintained as three coupled DAGs:
     - Policy Graph $G_\pi$: Active rules, allowable transitions, and dwell times $\tau_d$.
     - Influence Graph $G_I$: Peer trust weights and decay factors $w_i$.
     - Living Assurance Graph $G_A$: Continuous proof dependencies and metamorphic relations.
2. **Cycle Elimination (Tarjan's SCC):**
   - Containment dependencies must be acyclic. If an action $A_1$ (isolate node) depends on $A_2$ (sync state) which depends on $A_1$, the compiler identifies the strongly connected component and rejects the action before actuation.
3. **Plan vs Apply Decoupling:**
   - **Plan Phase:** Read-only simulation. Zone 2 computes the minimal cuts, evaluates fluid queue dynamics, and checks whether containment will cause cascade failures.
   - **Apply Phase:** Zone 3 mints capability tokens and executes actions atomically using distributed state locking to prevent split-brain policy transitions.

---

### 7.2 Cilium / Tetragon-Grade In-Kernel eBPF LSM Interception (`kargus-bpf`)

Eliminates proxy latency and sidecar memory overhead by embedding containment logic directly in the Linux kernel:

```text
User Sycall: execve("/bin/malicious_tool")
       │
       ▼
Linux Kernel: security_bprm_check()
       │
       ▼
eBPF LSM Program: kargus_lsm_exec.bpf.c
       │
       ├─► 1. Extract 5-tuple Process Anchor <BootUUID, cgroup_uuid, birth_nsec, pid, ns>
       │
       ├─► 2. Lookup In-Kernel Hash Map: bpf_map_lookup_elem(&quarantine_cgroups, ...)
       │
       ├─► MATCH FOUND?
       │     ├── YES: Return -EPERM (Blocked in ≤ 5 μs; process NEVER loads)
       │     └── NO:  Pass to kernel exec logic
       │
       └─► 3. Emit Event to BPF RingBuffer (Async notification to Zone 1 userspace)
```

1. **LSM Hooks Attached:**
   - `bpf_lsm_bprm_check_security`: Intercepts and denies binary loading.
   - `bpf_lsm_socket_connect`: Intercepts and denies egress socket connections before TCP SYN packet leaves the host.
   - `bpf_lsm_file_open`: Prevents sensitive configuration/credential file exfiltration.
2. **Canonical Kernel Process Anchoring:**
   To permanently prevent PID-rollover race conditions, every process event is bound to:
   $$\text{Anchor}(P) = \langle \text{HostBootUUID}, \ \text{cgroup\_uuid}, \ \text{pidfd\_birth\_nsec}, \ \text{host\_pid}, \ \text{mnt\_ns\_id} \rangle$$
   The kernel program computes a 64-bit BLAKE3/SipHash over this tuple to track processes across fork/exec churn.

---

### 7.3 Continuous Drift Detection Engine (`kargus-drift`)

Security is not evaluated solely upon alert triggers. A background reconciliation loop periodically validates kernel reality against declared specifications:

1. **Inspection Scan:** Every 1,000 ms, `kargus-drift` iterates active eBPF map entries, cgroup v2 configurations, and socket filters.
2. **Drift Detection:** Compares active kernel policies against the latest signed declarative policy bundle $\mathcal{T}_{\text{safe}}$.
3. **Reconciliation Action:**
   - If unauthorized policy drift is detected (e.g. an attacker removed a cgroup block), `kargus-drift` logs an immediate security alert (`ALERT_POLICY_DRIFT`) and triggers automatic repair via the PEP.

---

## 8. ADR-0002 Accepted Assessment Language Topology

The repository owner accepted **C++20 Zone 2 with Rust security boundaries** on 2026-10-20. This supersedes the historical open language choice. The canonical analytical core is `services/kargus-assess/`; Rust broker, cryptographic validation, mesh, authorization and PEP services retain separate operating-system processes. Language-neutral schemas remain in `contracts/protobuf/kargus/v1/` with existing mirrored schema compatibility checks.

C++ namespaces and Rust crates are build boundaries. Independent UIDs, capability removal, bounded authenticated IPC and target-side admission provide the security boundaries. Zone 2 emits proposals without execution authority. The current CAP_SYS_PTRACE deployment mismatch must be resolved and verified under C04-B01 before expanded analysis.

No parallel canonical Rust assessment engine is planned. P10 results are specific to the tested implementation, compiler flags and isolation configuration; they cannot be generalized to a different language variant. The owner closed language allocation only, leaving semantic correctness, performance, Linux isolation and downstream maturity gates open. See the decision register and `docs/project-state/decision-reconciliation.md`.

---

## 9. Build System, Toolchain & CI Pipeline Topology

### 9.1 Build Facade (`Makefile`)

The top-level `Makefile` provides a standardized interface for developers, CI runners, and air-gapped testbeds:

```makefile
.PHONY: all build check test bpf clean verify lint

all: check build test verify

check:
	cargo check --workspace --all-targets

lint:
	cargo fmt --all -- --check
	cargo clippy --workspace --all-targets -- -D warnings
	python3 tools/verify_project.py

build:
	cargo build --workspace

bpf:
	$(MAKE) -C kernel/bpf

test:
	cargo test --workspace
	python3 -m unittest discover tools/p13_recorder

verify:
	python3 tools/verify_project.py

vendor:
	cargo vendor vendor/ > .cargo/config.toml
```

### 9.2 CI/CD Layering Strategy
1. **Tier 1: Fast Unprivileged PR Gate (macOS / Linux, < 2 min):**
   - Formatter, Clippy, static license checks, schema round-trip tests, `tools/verify_project.py`, unit tests (L0–L2).
2. **Tier 2: Linux Isolated Kernel VM Runner (< 10 min):**
   - Boots disposable Ubuntu kernel VM (Linux >= 5.15 LTS with `CONFIG_BPF_LSM=y`).
   - Compiles eBPF C programs, loads programs via `kargus-bpf`, runs kernel process execution assertions, testbed network namespace tests (L3–L5).
3. **Tier 3: Nightly Research & Hardening Matrix (< 45 min):**
   - Full adversarial attack suites (P10), partition and failure injection (P11), performance microbenchmarks (P12), sealed research run manifests via `tools/p13_recorder` (L6–L8).

---

## 10. Traceability & Invariant Mapping Matrix

Every crate and directory maps explicitly to Core Problems specifications and formal invariants:

| Crate / Component | Owner Trust Zone | Core Problem Spec | Formal Invariants Preserved | Key Requirements (`REQ-*`) |
|---|---|---|---|---|
| `kernel/kargus-bpf` | Zone 0 (Kernel) | Problem 1, DOC-02 | `INV-E01`, `INV-E02`, `INV-E04`, `INV-E07` | `REQ-BPF-001`, `REQ-BPF-002` |
| `crates/kargus-crypto` | Zone 1 / Zone 3 | Problem 1, DOC-06 | `INV-E01`, `INV-E03`, `INV-E04`, `INV-AUTH-04` | `REQ-EVID-003`, `REQ-ID-001` |
| `crates/kargus-protocol` | Shared | Problem 1, Problem 6 | `INV-E01`–`INV-E07`, `P6.1-01`–`P6.1-12` | `REQ-PROTO-001`, `REQ-PROTO-002` |
| `crates/kargus-dag` | Zone 2 / Zone 3 | Problem 4, Problem 8 | `P4-S01`..`P4-S10`, `P8.3-I01`..`P8.3-I18` | `REQ-ARCH-001`, `REQ-ARCH-002` |
| `services/kargus-obs` | Zone 1 (Broker) | Problem 1, Problem 6 | `INV-E01`–`INV-E07`, `P6.1-01`..`P6.1-24` | `REQ-EVID-001`, `REQ-EVID-002` |
| `services/kargus-assess`| Zone 2 (Analytics)| Problems 2, 3, 4, 7 | `INV-IND-*`, `INV-PROJ-*`, `P4.*`, `P7.*` | `REQ-ASSESS-001`, `REQ-ARCH-001` |
| `services/kargus-auth` | Zone 3 (Authority)| Problem 5, Problem 8 | `INV-AUTH-01`–`INV-AUTH-25`, `P8.7-I*` | `REQ-AUTH-001`, `REQ-AUTH-002` |
| `services/kargus-pep`  | Zone 3 (PEP)      | Problem 5, Problem 7 | `P5.1-E`, `P5.1-F`, `P5.6-*`, `P7-I01`..`18` | `REQ-ENF-001`, `REQ-ENF-002` |
| `services/kargus-mesh` | Peer Gateway     | Problem 6, Problem 11| `P6.6-*`, `P6.7-*`, `INV-P11-01`..`12` | `REQ-FAIL-001`, `REQ-FAIL-002` |
| `services/kargus-drift`| Zone 3 (Reconcile)| Problem 9, ADR-0014  | `P9-I01`..`P9-I20`, `P9.9-I01`..`20` | `REQ-OPS-001`, `REQ-ARCH-002` |
| `tools/p13_recorder`  | Research Tooling | Problem 13, DOC-03   | Gates 1–5, $Evidence \to Claim$ Ledger | `REQ-REPRO-001`, `REQ-REPRO-002` |

---

## 11. Staged Execution Plan: What to Build First

To prevent premature sprawl, directory creation is phased strictly according to the maturity increments in [`01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md):

1. **Step 1 (ENG-00 / MVP-0):** Close `ADR-0001` (provenance) and freeze initial wire schemas in `contracts/protobuf/`.
2. **Step 2 (ENG-01 / MVP-0):** Initialize the minimal workspace: `Cargo.toml`, `crates/kargus-common`, `crates/kargus-crypto`, `deploy/systemd/`, and CI baselines.
3. **Step 3 (ENG-02 / MVP-0):** Implement in-kernel eBPF LSM probe in `kernel/bpf/` and userspace ringbuf reader in `kernel/kargus-bpf/`. Achieve first real kernel process execution event.
4. **Step 4 (ENG-03 / MVP-1):** Build `services/kargus-obs` for process tree normalization and DSSE evidence signing.
5. **Step 5 (ENG-04 / MVP-1):** Implement `crates/kargus-dag` prototype with cycle detection and topological sorting.
6. **Step 6 (ENG-05 / MVP-1):** Connect local security loop from kernel event to assessment proposal.

Do not create empty stub directories for downstream phases (ENG-06 through ENG-17) until their respective predecessor gates are verified via `python3 tools/verify_project.py`.
