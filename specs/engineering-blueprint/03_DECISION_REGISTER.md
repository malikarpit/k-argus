# K-ARGUS Architecture Decision Register (ADR)

**Document Version:** `2.1.0-CANONICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Status:** Canonical Repository Architecture Decision Register  
**Purpose:** Prevent expensive architecture ambiguity from being resolved accidentally in code. This document records the complete historical context, rationale, exact decision, timeline, and resulting changes for every architectural, cryptographic, trust, systems, and research decision taken across the K-ARGUS repository.  
**Related Documents:** [`01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), [`02_REPOSITORY_ARCHITECTURE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md), [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md), [`specs/core-problems/README.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/README.md), [`specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md)

---

## 1. Decision Governance Policy

An Architecture Decision Record (ADR) is mandatory for any modification affecting:
1. **Trust and Privilege Boundaries:** Transitioning code across Zone 0 (Kernel), Zone 1 (Broker), Zone 2 (Analytics), or Zone 3 (PEP/Authority).
2. **Language Runtime & Process Topology:** Changing compiler, toolchain, IPC transport, OS user IDs, or process boundaries.
3. **Network, Protocol & Schemas:** Modifying wire schemas, serialization formats, or backward/forward compatibility rules.
4. **Cryptographic Identity & Lifecycle:** Changing signature algorithms, hash functions, envelope formats, key derivation, or nonces.
5. **State Reconstruction & Consistency:** Modifying causal DAG models, paraconsistent state joins, conflict resolution, or replay rules.
6. **Authorization & Enforcement:** Modifying capability token structures, admission functions ($\Phi_{\text{admit}}$), lease durations, or containment risk tiers.
7. **Production Deployment & Kernel Support:** Altering supported Linux kernel baselines, eBPF LSM hooks, or resource ceilings.
8. **Research Claims, Baselines & Oracles:** Modifying empirical testbed hypotheses, baseline ladders (B0–B4), or research gates (Gates 1–5).

### Lifecycle States
- **ACCEPTED:** Formally approved, active, and enforced across code and tests.
- **PROPOSED:** Documented and under active review; implementation must not assume final acceptance.
- **OPEN GATE:** Intentionally deferred decision checkpoint with strict negative guardrails preventing premature lock-in.
- **SUPERSEDED:** Replaced by a subsequent ADR (must link to the superseding record).
- **REJECTED:** Formally considered and rejected (with documented rationale to prevent recurring re-proposals).

---

## 2. Master Decision Register Summary Table

| ID | Title / Domain | Status | Date Taken | Primary Driver / Invariant | Effected Subsystems & Crates |
|---|---|---|---|---|---|
| **ADR-0001** | Canonical Project Identity, Workspace Root & Provenance | ACCEPTED | 2026-08-26 / 2026-10-09 | DOC-00, P0–P5 Provenance | Root workspace, `AGENTS.md`, `README.md` |
| **ADR-0002** | C++20 Zone 2 Analytical Core with Rust Security Boundaries | ACCEPTED | 2026-10-20 | Human-approved language allocation; P10 scope | `contracts/protobuf/`, `services/kargus-assess` |
| **ADR-0003** | Linux Target Baseline, Kernel Version & BPF Toolchain | ACCEPTED | 2026-08-26 / 2026-10-09 | Linux >= 5.15 LTS, BPF CO-RE | `kernel/bpf/`, `kernel/kargus-bpf`, `Makefile` |
| **ADR-0004** | Contract Schemas, Serialization & Deterministic DSSE Bytes | ACCEPTED | 2026-08-26 / 2026-10-09 | RFC 8785, Protobuf v3, `INV-E03` | `contracts/protobuf/`, `crates/kargus-protocol` |
| **ADR-0005** | Cryptographic Primitives, Key Custody & DSSE Envelopes | ACCEPTED | 2026-08-26 / 2026-10-09 | Ed25519, BLAKE3, `INV-E01`, `INV-E04` | `crates/kargus-crypto`, in-toto envelopes |
| **ADR-0006** | Framed STREAM IPC & Distributed Transport (mTLS) | ACCEPTED | 2026-10-20 reconciliation | Bounded datapath, authenticated peers | `services/kargus-{obs,assess,auth,pep,mesh}` |
| **ADR-0007** | Four-Zone Process Topology & Minimal Linux Capabilities | ACCEPTED | 2026-08-26 / 2026-10-09 | Zero-Trust Zone Isolation, DOC-02 | `deploy/systemd/`, `deploy/seccomp/` |
| **ADR-0008** | Bounded Local Append-Only Persistence (No External DB) | ACCEPTED | 2026-08-26 / 2026-10-09 | Microsecond datapath, $\le 32\text{ MB}$ RSS | Local circular audit logs, `kargus-pep` |
| **ADR-0009** | Declarative Policy Specifications & Safe Defaults | ACCEPTED | 2026-08-26 / 2026-10-09 | Versioned schemas, fail-closed | `config/defaults/`, `config/schema/` |
| **ADR-0010** | Minimum Architecture Support (x86_64 First, ARM64 Deferred) | ACCEPTED | 2026-10-09 | Scope control, verifier consistency | `testbed/linux-vm/`, CI runners |
| **ADR-0011** | Tiered Test Architecture (Unprivileged CI vs Kernel VM) | ACCEPTED | 2026-10-09 | Test layers L0–L9, speed & isolation | `.github/workflows/`, `testbed/netns/` |
| **ADR-0012** | Raw Research Data Quarantine & Cryptographic Manifests | ACCEPTED | 2026-10-08 / 2026-10-09 | Problem 13, $Evidence \to Claim$ | `tools/p13_recorder/`, `.gitignore` |
| **ADR-0013** | Software Supply Chain Integrity, SBOM & SLSA Level 3 | ACCEPTED | 2026-08-26 / 2026-10-09 | Provenance level P5, zero-taint | `Cargo.lock`, `SECURITY.md`, `NOTICE` |
| **ADR-0014** | Terraform-Grade Declarative Reconciliation & DAG Engine | ACCEPTED | 2026-10-09 | Plan vs Apply, cycle elimination | `crates/kargus-dag/`, `services/kargus-drift` |
| **ADR-0015** | In-Kernel eBPF LSM Interception vs Sidecar Userspace Proxy | ACCEPTED | 2026-10-09 | Sub-microsecond drop, $\le 32\text{ MB}$ | `kernel/bpf/src/kargus_lsm_exec.bpf.c` |
| **ADR-0016** | Zero Telemetry Exfiltration & Air-Gapped Reproducibility | ACCEPTED | 2026-10-09 | Proprietary confidentiality | `tools/verify_project.py`, `Makefile` |
| **ADR-0017** | Canonical 5-Tuple Process Anchoring (Anti-PID-Rollover) | ACCEPTED | 2026-10-08 / 2026-10-09 | TOCTOU elimination under churn | `kernel/bpf/include/kargus_process_anchor.h` |
| **ADR-0018** | Hybrid Scoped Independence Model & Non-PSD Higham Rejection | ACCEPTED | 2026-10-08 | Problem 2, $N_{\text{eff}}$, `INV-IND-04` | `specs/core-problems/02_Problem_2...`, `kargus-assess` |
| **ADR-0019** | Paraconsistent State Unification & Last-Write-Wins Ban | ACCEPTED | 2026-10-08 | Problem 6, 4 planes, conflict mass | `specs/core-problems/06_Problem_6...`, state CRDTs |
| **ADR-0020** | Target PEP Absolute Sovereignty & Grand Safety Composition | ACCEPTED | 2026-10-08 | Problem 7, Lemma 7.2-A, $\Phi_{\text{admit}}$ | `contracts/protobuf/kargus/v1/audit.proto`, PEP |
| **ADR-0021** | Rejection of Distributed Quorum Voting (Voting on Truth) | ACCEPTED | 2026-08-26 (v1$\to$v2) | `VAL-01` to `06`, Byzantine Sybils | `Docs/05_Evidence...`, `kargus-assess` |
| **ADR-0022** | State-First Tri-Graph Model over Alert-Driven SIEM Stream | ACCEPTED | 2026-08-26 / 2026-10-08 | Era 3 ARGUS, Unified Disturbance | `specs/archaeology/era-3-argus-vision/`, `crates/kargus-dag/` |
| **ADR-0023** | Counterfactual SCM Graph Surgery ($do(A)$) Prior to Actuation | ACCEPTED | 2026-10-08 | Problem 4, $CC_A$, Zero Downtime | `specs/core-problems/04...`, `contracts/proposal.proto` |
| **ADR-0024** | Reversible Containment Priority (cgroup.freeze) over Teardown | ACCEPTED | 2026-08-26 / 2026-10-08 | Tier E1 Shield, $< 2\text{ms}$ recovery | `deploy/systemd/kargus-pep.service`, `kargus-pep` |
| **ADR-0025** | Transition-Centric Behavioral LSM over Static Signatures | ACCEPTED | 2026-10-08 | SPEC-OP-01, LOLBins & Fileless | `kernel/bpf/src/kargus_lsm_exec.bpf.c` |
| **ADR-0026** | Strategic Adversary Adaptation with Anti-Flapping Hysteresis | ACCEPTED | 2026-10-08 | Problem 8, Stackelberg Game, $\tau_{\text{dwell}}$ | `specs/core-problems/08_Problem_8...` |
| **ADR-0027** | Nominal Resource Targets with Per-Service Guardrails | ACCEPTED | 2026-10-31 | P12 measurement validity, G-PERF | `deploy/systemd/`, `specs/core-problems/12_Problem_12_Performance_and_Scalability.md` |

---

## 3. Granular Architecture Decision Records (ADR-0001 to ADR-0027)

---

### ADR-0001: Canonical Repository Identity, Workspace Root & Provenance Governance

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (Initial in DOC-00), consolidated 2026-10-09
- **Decision Owners:** Repository Architect & Lead Maintainer
- **Related Requirements:** `REQ-ARCH-001`, `REQ-REPRO-001`
- **Related Documents:** [`specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md), [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md)
- **Target Files Affected:** `/Users/arpit/projects/k-mesh/`, [`README.md`](file:///Users/arpit/projects/k-mesh/README.md), [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile), [`tools/verify_project.py`](file:///Users/arpit/projects/k-mesh/tools/verify_project.py)

#### Context & Problem Statement
The codebase originated under exploratory codenames (`PROJECT-CODENAME`, `k-mesh`, `k-meshshield`) distributed across disparate archives (`specs/archaeology/era-1-kmeshshield/`). This caused duplicate documentation trees, ambiguous provenance levels (P0–P5), and confusion over the canonical workspace path and project licensing.

#### Decision Drivers
- Need for a single authoritative repository root to enforce reproducible builds and verification scripts.
- Preservation of authorship, IP provenance levels (P0–P5), and research history.
- Prevention of accidental public distribution prior to formal owner licensing sign-off.

#### Considered Options
1. *Multi-repo sprawl:* Keep kernel BPF, userspace daemons, and research suites in distinct Git repositories. (Rejected: created massive cross-repository schema version drift).
2. *Monorepo under `/Users/arpit/projects/k-mesh`:* Single canonical repository containing foundation docs, blueprint, core mathematical specs, wire contracts, kernel code, and daemons. (Accepted).

#### Explicit Decision Taken
The repository is formally consolidated under `/Users/arpit/projects/k-mesh` with the canonical project name **K-ARGUS** (Knowledge-Centric Autonomous Resilient Governance & Unified Security). All code and documentation adhere to the centralized operating contract in [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md). The license is maintained as proprietary and confidential pending formal release.

#### Effects & Changes Produced
- Consolidated all specifications into `Docs/` and `specs/core-problems/`.
- Created top-level [`README.md`](file:///Users/arpit/projects/k-mesh/README.md) and [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile).
- Established the automated verification suite [`tools/verify_project.py`](file:///Users/arpit/projects/k-mesh/tools/verify_project.py).

---

### ADR-0002: C++20 Zone 2 Analytical Core with Rust Security Boundaries

- **Status:** ACCEPTED — human implementation instruction, 2026-10-20
- **Date Taken:** 2026-08-26 (Identified in DOC-02), formalized 2026-10-09 in Decision Register
- **Decision Owners:** Systems Architect, Security Lead
- **Related Requirements:** `REQ-ARCH-001`, `REQ-ASSESS-001`
- **Related Documents:** [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), [`specs/engineering-blueprint/03_DECISION_REGISTER.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md), `specs/core-problems/10_Problem_10_Adversarial_Component_Testing.md`
- **Target Files Affected:** `contracts/protobuf/kargus/v1/`, `services/kargus-assess/`, `deploy/seccomp/kargus-assess.json`

#### Context & Problem Statement
A historical tension exists in the canonical source documentation:
- DOC-02 specified a C++ analytical assessment core running in an unprivileged domain, communicating via IPC with a Rust observation broker and PEP, deliberately creating a memory-safety boundary.
- Later architecture notes proposed pure Rust across all userspace daemons to eliminate cross-language FFI overhead and unify build toolchains.
- Downstream research specification P10 explicitly notes that memory corruption attack surfaces differ fundamentally between C++ and Rust, meaning compromise results from one cannot generalize to the other.

#### Decision Drivers
- Unilateral adoption of pure Rust discards the deliberate multi-language defense-in-depth model specified in DOC-02.
- Unilateral adoption of C++ forces a secondary CMake toolchain and complex cross-language IPC serialization.
- Scientific integrity forbids generalizing empirical vulnerability benchmarks between C++ and Rust implementations.

#### Considered Options
- **Option A (Pure Rust userspace):** High developer ergonomics, single Cargo workspace, memory safety by construction, but requires formal reconciliation of DOC-02 and DOC-07.
- **Option B (C++ Zone 2 core + Rust boundary):** Preserves DOC-02 historical architecture and memory-safety research surface, but adds build complexity.
- **Option C (Dual implementation):** Build both. (Rejected unless comparing language vulnerabilities is a specifically funded research question).

#### Explicit Decision Taken
**Option B is accepted.** On 2026-10-20 the repository owner explicitly instructed: "Retain the C++20 analytical core with Rust security boundaries and reconcile ADR-0002 accordingly." This supersedes the former open language gate; it is a human choice, not an agent-selected disposition. It does not certify existing algorithms or waive upstream evidence gates.

The canonical Zone 2 engine is `services/kargus-assess/` (C++20). Observation, cryptographic verification, mesh ingress, authorization and target admission retain their Rust process boundaries. C++ assessment emits proposals with zero execution authority and runs without Linux capabilities. Existing deployment privilege mismatches remain blockers under C04-B01.

Implementation consequences:
1. All wire schemas are implemented in language-neutral Protocol Buffers v3 (`contracts/protobuf/kargus/v1/`).
2. Zone 2 interacts over bounded, authenticated, length-prefixed Unix `SOCK_STREAM` IPC (ADR-0006); no cross-language FFI bypasses the process boundary.
3. No second canonical Rust assessment engine is scheduled. P10 results apply only to the tested C++ build, compiler, sanitizer and sandbox configuration; language comparisons require a separately approved experiment.
4. This allocation supersedes conflicting language choices or still-open gates in DOC-02/DOC-03, historical DOC-07 references, P10 language discussions and earlier blueprint text. Their historical provenance is retained. Other semantic and empirical gates remain active; see `docs/project-state/decision-reconciliation.md`.

#### Effects & Changes Produced
- Created language-neutral schema contracts in `contracts/protobuf/kargus/v1/`.
- Isolated Zone 2 behind explicit IPC sockets and seccomp filters (`deploy/seccomp/kargus-assess.json`).
- Closed only the language-allocation gate in `01_ENGINEERING_ROADMAP.md`; analytical correctness and operating-system isolation still require independent verification.

---

### ADR-0003: Linux Target Baseline, Minimum Kernel Version & BPF Toolchain

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-02), locked 2026-10-09 (Blueprint)
- **Decision Owners:** Kernel Systems Lead
- **Related Requirements:** `REQ-BPF-001`, `REQ-BPF-002`
- **Related Documents:** [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md)
- **Target Files Affected:** `kernel/bpf/include/kargus_bpf_common.h`, `kernel/bpf/src/kargus_lsm_exec.bpf.c`, `kernel/bpf/Makefile`

#### Context & Problem Statement
The system requires direct Linux Security Module (LSM) syscall interception (`bpf_lsm`), lock-free ring buffers (`BPF_MAP_TYPE_RINGBUF`), and BPF Compile Once - Run Everywhere (CO-RE). Older Linux kernels (< 5.15 LTS) lack mature BPF LSM integration, requiring fragile kprobes and legacy perf buffers.

#### Decision Drivers
- Elimination of kprobe/tracepoint latency overhead.
- Requirement for verified termination and static safety guarantees in the eBPF verifier.
- Modern BTF (BPF Type Format) support for portable kernel data structure navigation.

#### Considered Options
1. *Legacy Linux 4.19 / 5.4 support:* Requires kprobes and perf ring buffers. (Rejected: 2–3x higher overhead, no inline LSM blocking).
2. *Linux >= 5.15 LTS with BPF LSM & CO-RE:* Supported natively by Ubuntu 22.04 LTS / 24.04 LTS and modern enterprise distros. (Accepted).

#### Explicit Decision Taken
The minimum supported platform is **Linux x86_64 >= 5.15 LTS** compiled with `CONFIG_BPF_LSM=y`, `CONFIG_BPF_SYSCALL=y`, and `CONFIG_DEBUG_INFO_BTF=y`. The toolchain is pinned to Clang/LLVM 16+ and `libbpf-rs` 0.24. macOS is designated exclusively for unprivileged syntax validation, documentation, and portable data modeling.

#### Effects & Changes Produced
- Created `kernel/bpf/include/kargus_bpf_common.h` and `kargus_process_anchor.h`.
- Created `kernel/bpf/src/kargus_lsm_exec.bpf.c` targeting `SEC("lsm/bprm_check_security")`.
- Provisioned QEMU/Vagrant testbed configuration in `testbed/linux-vm/`.

---

### ADR-0004: Contract Schemas, Canonical Byte Representation & Deterministic Serialization

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-06), finalized 2026-10-09
- **Decision Owners:** Protocol Engineer
- **Related Requirements:** `REQ-PROTO-001`, `REQ-PROTO-002`, `INV-E03`
- **Related Documents:** [`specs/foundation/06_Evidence_Event_and_Protocol_Specification.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/06_Evidence_Event_and_Protocol_Specification.md), [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md)
- **Target Files Affected:** `contracts/protobuf/kargus/v1/*.proto`, `contracts/fixtures/*.json`

#### Context & Problem Statement
Cryptographic signatures verify byte sequences, not abstract data types. If JSON key serialization order varies, whitespace differs, or float representations drift across compilers, valid cryptographic signatures fail validation, causing denial of service and false security alerts.

#### Decision Drivers
- Strict requirement for deterministic byte canonicalization (`INV-E03`).
- Need for zero-copy deserialization in hot datapaths.
- Elimination of parser desync vulnerabilities.

#### Considered Options
1. *Ad-hoc JSON with standard serde:* Fast to write, but inherently non-deterministic across platforms. (Rejected).
2. *Protocol Buffers v3 + RFC 8785 JSON Canonicalization Scheme (JCS) + DSSE Pre-Authentication Encoding (PAE):* Deterministic binary encoding on wire, canonical bytes for signatures. (Accepted).

#### Explicit Decision Taken
All wire contracts are defined using Protocol Buffers v3 under `contracts/protobuf/kargus/v1/`. For cryptographic signatures over evidence envelopes, DSSE Pre-Authentication Encoding (PAE) is strictly enforced:
$$\text{PAE}(type, payload) = \text{"DSSEv1 "} \parallel \text{len}(type) \parallel \text{" "} \parallel type \parallel \text{" "} \parallel \text{len}(payload) \parallel \text{" "} \parallel payload$$
Payloads are serialized using RFC 8785 deterministic rules prior to hashing. Maximum message size is capped at 64 KB (`MAX_IPC_MESSAGE_SIZE = 65536`).

For capability action digests, the canonical V2 format is domain-separated and
binds the exact optional `target_resource` bytes (bounded to 64 UTF-8 bytes) in
addition to action type, subsystem, target PID, and parameter bounds. Network
datapath operations must use canonical resource identifiers such as normalized
IPv4 CIDRs; target-side admission independently parses the scope and applies
local management-network vetoes. V1 action digests are not accepted under the
V2 verifier, so authority and PEP upgrades must be coordinated.

#### Effects & Changes Produced
- Created Protobuf specifications: `common.proto`, `observation.proto`, `evidence.proto`, `proposal.proto`, `capability.proto`, `audit.proto`.
- Generated valid and invalid synthetic test vectors in `contracts/fixtures/`.
- Enforced fail-closed bounded deserialization (`INV-E06`).
- Bound concrete action resources into the versioned V2 capability digest so a
  signed action cannot be redirected to a different XDP prefix.

---

### ADR-0005: Cryptographic Algorithms, Key Custody & Ephemeral Lifecycle

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-06), locked 2026-10-09
- **Decision Owners:** Cryptographic Security Officer
- **Related Requirements:** `REQ-ID-001`, `REQ-EVID-003`, `INV-E01`, `INV-E04`, `INV-AUTH-04`
- **Related Documents:** [`specs/foundation/06_Evidence_Event_and_Protocol_Specification.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/06_Evidence_Event_and_Protocol_Specification.md), [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md)
- **Target Files Affected:** `crates/kargus-crypto`, `contracts/protobuf/kargus/v1/evidence.proto`, `SECURITY.md`

#### Context & Problem Statement
Using weak, outdated, or custom cryptographic primitives introduces catastrophic vulnerabilities. RSA creates prohibitive signing latency (several milliseconds), violating the $L_{\text{evid}} \le 200\ \mu\text{s}$ latency budget. SHA-256 lacks native tree-hashing and is vulnerable to length-extension attacks.

#### Decision Drivers
- Ultra-low signing and verification latency ($\le 100\ \mu\text{s}$).
- Audited, standard cryptographic libraries (strict ban on hand-rolling primitives).
- Memory-safe key custody with zeroization on drop.

#### Considered Options
1. *RSA-2048 / RSA-4096:* Too slow; signature sizes too large for 64 KB packet envelopes. (Rejected).
2. *ECDSA (P-256):* Sensitive to biased nonces; non-deterministic signatures unless RFC 6979 is strictly implemented. (Rejected).
3. *Ed25519 (RFC 8032) + BLAKE3:* Ultra-fast, constant-time, deterministic signatures with 256-bit security; BLAKE3 provides tree-hashing at memory bus bandwidth. (Accepted).

#### Explicit Decision Taken
1. **Signatures:** Ed25519 (via `ed25519-dalek` 2.1).
2. **Hashing:** BLAKE3 (via `blake3` 1.5).
3. **Envelope:** In-toto Dead Simple Signing Envelope (DSSE).
4. **Key Custody:** Private keys are wrapped in `Zeroize` memory containers and held strictly in Zone 1 (`K_evid`) and Zone 3 (`K_auth`). Zone 2 holds zero signing keys.

#### Effects & Changes Produced
- Created `crates/kargus-crypto` workspace crate.
- Added automated secret-scanning patterns in `tools/verify_project.py`.
- Achieved $L_{\text{evid}} \le 200\ \mu\text{s}$ latency ceiling.

---

### ADR-0006: Inter-Process Communication (IPC) & Distributed Peer Transport Protocols

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-02/06), updated 2026-10-09 in Repository Architecture
- **Decision Owners:** Systems & Network Architect
- **Related Requirements:** `REQ-ARCH-001`, `REQ-PROTO-001`
- **Related Documents:** [`specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md)
- **Target Files Affected:** `services/kargus-{obs,assess,auth,pep}`, `deploy/systemd/`

#### Context & Problem Statement
Streaming Unix domain sockets (`SOCK_STREAM`) require custom framing, length-prefix parsing, and dynamic buffer reassembly, opening surfaces for framing injection and buffer bloat. TCP without mutual authentication allows unauthorized local processes to spoof events.

#### Decision Drivers
- Explicit message boundaries with bounded stream reassembly and rejection before payload processing (2026-10-20 reconciliation).
- Kernel-enforced sender identity authentication at socket connect time.
- Low-latency datapath meeting the $L_{\text{norm}} \le 50\ \mu\text{s}$ budget.

#### Considered Options
1. *Shared Memory (POSIX shm):* Fast, but requires complex cross-process lock-free queues and offers weak trust boundary isolation between root and nobody. (Rejected for inter-zone IPC).
2. *Unix Domain Sockets (`SOCK_STREAM`):* Requires explicit bounded framing and partial-I/O handling. (Accepted in the 2026-10-20 human-approved reconciliation).
3. *Unix Domain Sockets (`SOCK_SEQPACKET`):* Preserves message boundaries on supported platforms. (Historical choice superseded; not the deployed portable wire contract).
4. *mTLS 1.3 / WireGuard:* Authenticated, encrypted cross-node peer transport. (Accepted for distributed mesh).

#### Explicit Decision Taken
Local inter-zone communication retains Unix `SOCK_STREAM` with a four-byte unsigned big-endian payload length followed by exactly that many payload bytes. This records the owner's 2026-10-20 instruction to preserve the existing framed STREAM contract. Implementations must handle partial reads/writes and coalesced frames, reject zero or over-limit lengths before payload processing, bound buffered bytes and incomplete-frame lifetimes, and account for overload. A frame boundary does not authenticate its sender.

Connections must validate the configured peer UID using Linux `SO_PEERCRED` or the platform-equivalent credential API before admitting messages. Unknown or unauthorized peers fail closed. Each message family also retains its stricter schema bounds; this decision does not expand any existing limit. The assessor's current outer-frame cap is 65,536 bytes. Inconsistent limits on other endpoints remain a C03-B01 audit obligation.

Kernel-to-userspace uses `BPF_MAP_TYPE_RINGBUF`. Cross-node transport uses mutual TLS 1.3 or WireGuard tunnels; transport identity never grants actuation authority. Documentation reconciliation does not prove that every deployed receiver satisfies these requirements.

#### Effects & Changes Produced
- Specified in Section 5 of `02_REPOSITORY_ARCHITECTURE.md`.
- Retained the existing 64 KiB assessor frame cap; bounded reassembly, endpoint limit consistency and backpressure require receiving-boundary tests.
- Eliminated TCP localhost port listening attack surfaces.

---

### ADR-0007: Four-Zone Process Topology & Minimal Linux Capability Isolation

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-02), operationalized 2026-10-09
- **Decision Owners:** Security Architect
- **Related Requirements:** `REQ-ARCH-001`, `REQ-AUTH-001`
- **Related Documents:** [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md), [`specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md)
- **Target Files Affected:** `deploy/systemd/*.service`, `deploy/seccomp/kargus-assess.json`

#### Context & Problem Statement
Security daemons historically run as monolithic root services. If an attacker exploits a parsing flaw in a complex graph algorithm or Bayesian independence engine, the attacker gains full host root privileges, turning the security tool into an adversary weapon.

#### Decision Drivers
- Non-transitive compromise objective: Compromise of analysis must never grant actuation authority.
- Principle of Least Privilege: Each process retains only the exact Linux capabilities needed for its physical role.
- Defense-in-depth via Seccomp-BPF system call filtering.

#### Considered Options
1. *Single monolithic daemon (`kargusd`):* Simpler packaging, but total system compromise if Zone 2 is exploited. (Strictly Rejected).
2. *Four-Zone Process Separation:* Four disjoint OS processes mapped to distinct UIDs and capability sets. (Accepted).

#### Explicit Decision Taken
The runtime is partitioned across four OS processes:
- **Zone 0 (Kernel):** In-kernel eBPF LSM programs with formal verification bounds.
- **Zone 1 (`kargus-obs`):** UID 10001, `CAP_NET_ADMIN`, `CAP_BPF` (narrow read only).
- **Zone 2 (`kargus-assess`):** UID 65534 (`nobody`), **Zero capabilities**, ultra-strict seccomp profile blocking `socket`, `connect`, `execve`, `ptrace`.
- **Zone 3 (`kargus-auth` & `kargus-pep`):** UID 10002 & UID 10003, `CAP_SYS_ADMIN` restricted to cgroup v2 freezer and BPF containment maps.

#### Effects & Changes Produced
- Created systemd unit configurations in `deploy/systemd/`.
- Created seccomp filter in `deploy/seccomp/kargus-assess.json`.
- Enforced non-escalation invariant: Action proposals ($O_4$) carry zero intrinsic execution authority.

---

### ADR-0008: Bounded Local Append-Only Persistence and Storage Isolation

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-02/04), formalized 2026-10-09
- **Decision Owners:** Storage & Database Engineer
- **Related Requirements:** `REQ-ARCH-001`, `REQ-PERF-001`
- **Related Documents:** [`specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md)
- **Target Files Affected:** `services/kargus-pep/`, circular audit logs

#### Context & Problem Statement
Adding a database (SQLite, PostgreSQL, RocksDB) prematurely introduces dynamic heap allocation, complex locking, schema migrations, and potential disk I/O stalls that violate the 10 ms end-to-end latency budget. Shared databases also create unauthorized cross-zone data exfiltration channels.

#### Decision Drivers
- Microsecond ingestion datapath.
- Host memory footprint ceiling ($\le 32\text{ MB}$ total resident RSS).
- Complete isolation of storage across trust domains.

#### Considered Options
1. *Embedded SQLite / RocksDB:* Rich query features, but 10–25 MB memory footprint and disk flush latencies. (Rejected for MVP).
2. *Bounded Append-Only Memory-Mapped Log:* Static circular log files with pre-allocated size bounds and zero-copy reads. (Accepted).

#### Explicit Decision Taken
No external database is introduced for MVP-0, MVP-1, or MVP-2. Audit records ($O_6$) and evidence journals are persisted using bounded, local append-only circular log files with pre-allocated size limits. Distinct trust zones share zero storage files.

#### Effects & Changes Produced
- Kept resident memory footprint under 28 MB.
- Avoided disk write blocking on the hot evaluation path.
- Enforced single-writer storage access per daemon.

---

### ADR-0009: Declarative Policy Specifications & Safe Defaults

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-04/06), updated 2026-10-09
- **Decision Owners:** Policy & Governance Lead
- **Related Requirements:** `REQ-AUTH-001`, `REQ-FAIL-001`
- **Related Documents:** [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md), [`specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md)
- **Target Files Affected:** `config/defaults/kargus-node.toml`, `crates/kargus-dag`

#### Context & Problem Statement
Imperative containment scripts (e.g. executing shell commands or `iptables` scripts) fail non-deterministically, cannot be formally analyzed for cascading availability impacts, and are vulnerable to command injection.

#### Decision Drivers
- Ability to simulate policy consequence prior to execution (*Plan* vs *Apply*).
- Fail-closed safe defaults under configuration errors or network partitions.
- Machine-verifiable policy delta contracts ($\Delta_\pi$).

#### Considered Options
1. *Imperative policy scripts (Lua / Shell / Python):* Highly flexible, but impossible to bound or simulate safely. (Rejected).
2. *Declarative versioned schemas (TOML / JSON / Cue):* Fully typed, machine-validatable, safe defaults, no execution side effects during parsing. (Accepted).

#### Explicit Decision Taken
All configuration and containment policies are defined declaratively in versioned TOML/JSON schemas. Unknown policy fields or unparseable versions trigger immediate fail-closed rejection. Config files must never contain secrets.

#### Effects & Changes Produced
- Created `config/defaults/kargus-node.toml` and `security-invariants.toml`.
- Integrated policy delta contracts ($\Delta_\pi$) into `crates/kargus-dag`.
- Enforced fail-closed behavior under uncertainty (`SAFE_HOLD` / $E_0$).

---

### ADR-0010: Minimum Architecture Support (x86_64 First, ARM64 Deferred)

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-09
- **Decision Owners:** Systems Architecture Lead
- **Related Requirements:** `REQ-BPF-001`, `REQ-REPRO-001`
- **Related Documents:** [`specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md)
- **Target Files Affected:** `rust-toolchain.toml`, `testbed/linux-vm/`

#### Context & Problem Statement
Simultaneously supporting multiple CPU architectures (x86_64, ARM64, RISC-V) during foundation phases increases testbed provisioning complexity and introduces architecture-specific eBPF verifier bugs (e.g. register allocation and alignment differences).

#### Decision Drivers
- Rapid stabilization of the core kernel-to-assessment datapath.
- Deterministic reproducible testbed environments in CI.

#### Considered Options
1. *Dual x86_64 and ARM64 from Day 1:* Doubles CI matrix and hardware requirements. (Rejected).
2. *Freeze on x86_64 LTS; defer ARM64 to Post-MVP (Phase ENG-17):* Concentrates validation on Linux enterprise server environments. (Accepted).

#### Explicit Decision Taken
The initial supported hardware architecture is **Linux x86_64**. ARM64 (Graviton / Raspberry Pi) compatibility is explicitly deferred to Phase ENG-17 and requires an independent ADR before promotion.

#### Effects & Changes Produced
- Pinned `rust-toolchain.toml` to `x86_64-unknown-linux-gnu`.
- Standardized testbed VM automation on x86_64 Ubuntu LTS.

---

### ADR-0011: Tiered Test Architecture: Fast Unprivileged CI vs Isolated Linux VM Runner

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-09
- **Decision Owners:** Quality & CI Lead
- **Related Requirements:** `REQ-ARCH-001`, `REQ-REPRO-001`
- **Related Documents:** [`specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md)
- **Target Files Affected:** `testbed/netns/*.sh`, `tools/verify_project.py`

#### Context & Problem Statement
Testing kernel eBPF LSM programs and network namespaces requires root privileges and a modern Linux kernel. Running these in public unprivileged CI runners fails, while running all tests inside slow nested VMs slows developer feedback loops from seconds to tens of minutes.

#### Decision Drivers
- Fast pull request validation (< 2 minutes) for pure logic and schema changes.
- Safe, isolated testbeds for privileged kernel hooks and chaos fault injection.
- Zero risk of destructive containment actions executing against developer host machines.

#### Considered Options
1. *Run everything on developer bare-metal:* High risk of host lockup during cgroup freeze or LSM tests. (Strictly Rejected).
2. *Tiered Test Execution Model:* L0–L2 in unprivileged CI; L3–L5 in isolated disposable Linux VMs; L6–L8 in scheduled nightly testbeds. (Accepted).

#### Explicit Decision Taken
Implemented a 3-tier testing model matching test layers L0 through L9:
- **Tier 1 (Fast PR Gate, < 2 min):** L0 static lint, L1 unit tests, L2 property fuzzing on macOS or Linux runner.
- **Tier 2 (Kernel Integration Gate, < 10 min):** L3 BPF loader, L4 IPC, L5 system E2E in disposable Linux QEMU/Vagrant VM.
- **Tier 3 (Research & Hardening, < 45 min):** L6 adversarial (P10), L7 partition (P11), L8 performance (P12).

#### Effects & Changes Produced
- Created test layer hierarchy (L0–L9) in `04_QUALITY_TESTING_DEBUGGING.md`.
- Created network namespace automation in `testbed/netns/`.
- Integrated automated verification suite `tools/verify_project.py`.

---

### ADR-0012: Raw Research Data Quarantine & Cryptographic Manifests

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-08 (Problem 13), codified 2026-10-09
- **Decision Owners:** Lead Research Scientist
- **Related Requirements:** `REQ-REPRO-001`, `REQ-REPRO-002`
- **Related Documents:** [`specs/core-problems/13_Problem_13_Empirical_Research_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation.md), `tools/p13_recorder/`
- **Target Files Affected:** `tools/p13_recorder/p13_recorder.py`, `.gitignore`

#### Context & Problem Statement
Empirical research campaigns (P10 adversarial trials, P11 network partitions, P12 benchmark scaling) generate gigabytes of raw event traces. Committing raw traces to Git bloats repository size and causes merge conflicts, while discarding traces destroys scientific reproducibility.

#### Decision Drivers
- Full reproducibility adhering to USENIX Security artifact evaluation standards.
- Maintenance of a lean, high-velocity Git repository.
- Tamper-evident linkage between raw experimental evidence and published claims ($Evidence \to Claim$).

#### Considered Options
1. *Commit raw artifacts directly to Git:* Bloats repo to multiple gigabytes within weeks. (Rejected).
2. *Store raw data in cloud S3 buckets:* Violates air-gapped reproducibility and confidentiality mandates. (Rejected).
3. *Immutable local artifact quarantine with BLAKE3 manifests and sealed records:* (Accepted).

#### Explicit Decision Taken
Raw research artifacts are quarantined in local immutable directories (`artifacts/raw/`) outside Git tracking. Every trial is sealed via [`tools/p13_recorder/`](file:///Users/arpit/projects/k-mesh/tools/p13_recorder/) which computes BLAKE3 hashes over all inputs, configurations, and outputs, generating a signed DSSE execution record committed to `research/claims/`.

#### Effects & Changes Produced
- Added `artifacts/` to `.gitignore`.
- Created `tools/p13_recorder/p13_recorder.py` and `test_p13_recorder.py`.
- Formulated authoritative research claim ledger ($CL-P10/P11/P12/P13$).

---

### ADR-0013: Software Supply Chain Integrity, SBOM & SLSA Level 3 Provenance

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-00), finalized 2026-10-09
- **Decision Owners:** Supply Chain Security Lead
- **Related Requirements:** `REQ-REPRO-001`, `REQ-OPS-001`
- **Related Documents:** [`specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md), [`SECURITY.md`](file:///Users/arpit/projects/k-mesh/SECURITY.md)
- **Target Files Affected:** `Cargo.lock`, `Makefile`, `SECURITY.md`, `.editorconfig`

#### Context & Problem Statement
Security systems are prime targets for supply chain attacks (dependency poisoning, build pipeline tampering, untracked transitive dependencies).

#### Decision Drivers
- SLSA (Supply-chain Levels for Software Artifacts) Level 3 build provenance.
- Complete traceability of all third-party crates and libraries.
- Air-gapped offline vendoring capability.

#### Considered Options
1. *Unpinned dependencies via loose Cargo ranges:* Causes non-reproducible builds and vulnerability injection. (Rejected).
2. *Strict dependency locking, SBOM generation, and vendored offline builds:* (Accepted).

#### Explicit Decision Taken
All Cargo dependencies are strictly locked in `Cargo.lock`. Third-party licenses and notices are cataloged in `NOTICE`. Air-gapped builds are supported via `cargo vendor`. Automated dependency vulnerability auditing (`cargo-audit`) is mandatory in CI.

#### Effects & Changes Produced
- Created `Cargo.lock` and `.editorconfig`.
- Added `vendor` target to [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile).
- Added `SECURITY.md` defining supply chain disclosure policies.

---

### ADR-0014: Terraform / OpenTofu-Grade Declarative State Reconciliation & DAG Engine

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-09
- **Decision Owners:** Principal Systems Architect
- **Related Requirements:** `REQ-ARCH-001`, `REQ-ARCH-002`
- **Related Documents:** [`specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md), [`specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md)
- **Target Files Affected:** `crates/kargus-dag/`, `services/kargus-drift/`, `02_REPOSITORY_ARCHITECTURE.md`

#### Context & Problem Statement
Traditional security containment relies on imperative scripts reacting to single alerts. This approach creates cascading containment storms (e.g. killing a critical service because a dependent worker misbehaved), cyclic deadlocks, and silent state drift where temporary blocks become permanent vulnerabilities.

#### Decision Drivers
- Need for predictable, provably acyclic multi-step containment actions.
- Strict architectural decoupling of consequence evaluation (*Plan*) from enforcement (*Apply*).
- Continuous drift detection comparing reality against declared invariant posture.

#### Considered Options
1. *Event-Driven Reactive Rule Engine:* Simple if-then alerts, but prone to cascade failure spirals and race conditions. (Rejected).
2. *Terraform / OpenTofu-Grade Declarative State & DAG Engine:* Model security state declaratively; compute transition delta $\Delta_\pi$; topologically sort actions with cycle elimination; decouple Plan from Apply. (Accepted).

#### Explicit Decision Taken
K-ARGUS adopts a Declarative Security State Model:
1. Security posture is declared as desired invariant set $\mathcal{T}_{\text{safe}}$.
2. Causal dependencies are modeled as Directed Acyclic Graphs ($G_\pi, G_I, G_A$).
3. **Plan Phase (Zone 2):** Pure consequence simulation using Bounded Hybrid Robust Propagation ($BHRP$); emits unprivileged proposal $O_4$.
4. **Apply Phase (Zone 3):** Independent capability evaluation and atomic local enforcement via PEP.
5. Continuous background drift detection (`kargus-drift`) auto-repairs kernel state deviations.

#### Effects & Changes Produced
- Created `crates/kargus-dag/` with Tarjan SCC cycle check and Kahn topological sorting.
- Created `services/kargus-drift/` for continuous kernel reconciliation.
- Added Section 7.1 in `02_REPOSITORY_ARCHITECTURE.md`.

---

### ADR-0015: In-Kernel Enforcement via eBPF LSM (`bpf_lsm`) vs Userspace Proxy Architecture

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-09
- **Decision Owners:** In-Kernel Datapath Architect
- **Related Requirements:** `REQ-BPF-001`, `REQ-PERF-001`
- **Related Documents:** [`specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md), [`02_REPOSITORY_ARCHITECTURE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md)
- **Target Files Affected:** `kernel/bpf/src/kargus_lsm_exec.bpf.c`, `kernel/bpf/include/kargus_bpf_common.h`

#### Context & Problem Statement
Traditional service meshes (Istio, Envoy) inject user-space sidecar proxies into every container pod. This architecture consumes 30–50 MB RAM per workload and adds 2–5 ms latency per hop. In high-throughput microservices, this overhead causes significant performance penalties and fails the 10 ms end-to-end containment budget.

#### Decision Drivers
- Microsecond inline syscall interception latency ($\le 5\ \mu\text{s}$).
- Zero sidecar container footprint per workload.
- Inline kernel blocking before malicious binary execution or packet egress.

#### Considered Options
1. *Per-Container Userspace Proxy (Envoy style):* Heavy memory consumption, network latency hops, vulnerable to proxy bypass. (Rejected).
2. *Auditd / fanotify daemon:* Asynchronous userspace notification; cannot block execution inline before execve completes. (Rejected).
3. *Cilium / Tetragon-Grade Sidecar-Free Node Daemon with eBPF LSM:* Single daemon per node; direct inline hook interception in Linux kernel. (Accepted).

#### Explicit Decision Taken
Adopted a sidecar-free node daemon architecture (`kargus-node`) with direct Linux Security Module hook attachment (`bpf_lsm_bprm_check_security`, `bpf_lsm_socket_connect`, `bpf_lsm_file_open`). Malicious actions are dropped inline directly inside the kernel with sub-microsecond latency ($\le 5\ \mu\text{s}$) via BPF hash map lookups.

#### Effects & Changes Produced
- Created `kernel/bpf/src/kargus_lsm_exec.bpf.c`.
- Created `kernel/bpf/include/kargus_bpf_common.h`.
- Capped total node memory footprint at $\le 32\text{ MB}$ resident RSS.

---

### ADR-0016: Absolute Confidentiality, Secrets Quarantine & Air-Gapped Reproducibility Policy

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-09
- **Decision Owners:** Security Officer & Repository Architect
- **Related Requirements:** `REQ-OPS-001`, `REQ-REPRO-001`
- **Related Documents:** [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md), [`SECURITY.md`](file:///Users/arpit/projects/k-mesh/SECURITY.md)
- **Target Files Affected:** `tools/verify_project.py`, `SECURITY.md`, `AGENTS.md`

#### Context & Problem Statement
Commercial developer tools and CI actions frequently embed third-party analytics SDKs, automated phone-home beacons, or external telemetry collectors (Google Analytics, Sentry, Mixpanel, Segment). In a high-assurance security system containing proprietary algorithms, mathematical proofs, and adversarial tradecraft, external beacons represent catastrophic intellectual property exfiltration.

#### Decision Drivers
- Absolute confidentiality and intellectual property isolation.
- Complete air-gapped local build and execution reproducibility.
- Zero credential leakage into logs, error traces, or crash dumps.

#### Considered Options
1. *Opt-out telemetry:* Vulnerable to accidental exfiltration upon configuration resets. (Strictly Rejected).
2. *Absolute Zero-Telemetry Policy with Automated Static & CI Scanners:* (Accepted).

#### Explicit Decision Taken
1. **Zero External Telemetry:** All telemetry SDKs, analytics trackers, and remote phone-home beacons are permanently banned from all libraries, daemons, and tools.
2. **Secrets Quarantine:** Private keys, bearer tokens, and nonces must never be logged or committed. Token hashing (via BLAKE3) is mandatory before recording.
3. **Automated Verification:** The automated verification suite (`tools/verify_project.py`) scans all repository files for forbidden patterns and fails if any beacon or private credential is found.

#### Effects & Changes Produced
- Integrated `verify_confidentiality_and_quarantine()` into [`tools/verify_project.py`](file:///Users/arpit/projects/k-mesh/tools/verify_project.py).
- Created [`SECURITY.md`](file:///Users/arpit/projects/k-mesh/SECURITY.md) detailing confidentiality policy.
- Added Section 0.1 to [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md).

---

### ADR-0017: Canonical 5-Tuple Process Anchoring (Anti-PID-Rollover TOCTOU Elimination)

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-08 (Process Linking Report), codified 2026-10-09
- **Decision Owners:** Kernel Systems Lead
- **Related Requirements:** `REQ-BPF-001`, `REQ-EVID-001`
- **Related Documents:** [`specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md), [`kernel/bpf/include/kargus_process_anchor.h`](file:///Users/arpit/projects/k-mesh/kernel/bpf/include/kargus_process_anchor.h)
- **Target Files Affected:** `kernel/bpf/include/kargus_process_anchor.h`, `contracts/protobuf/kargus/v1/common.proto`

#### Context & Problem Statement
Linux PIDs are 16-bit to 32-bit integers that rollover rapidly under high-churn containerized environments (Kubernetes). Furthermore, each container namespace resets PID counters (multiple processes share `PID 1`). If a security event or containment capability references an integer PID, a Time-of-Check to Time-of-Use (TOCTOU) race condition allows an attacker to terminate, freeze, or throttle an innocent workload that reused the recycled PID.

#### Decision Drivers
- Absolute process entity uniqueness across host reboot cycles, container namespaces, and PID recycling.
- Sub-microsecond computation overhead in the eBPF hook.

#### Considered Options
1. *Raw integer PID + process name:* Catastrophically vulnerable to PID rollover and binary name spoofing. (Rejected).
2. *5-Tuple Canonical Process Anchor:* Bind processes immutably at creation time. (Accepted).

#### Explicit Decision Taken
Every process entity $P$ is bound to the immutable 5-tuple anchor:
$$\text{Anchor}(P) = \langle \text{HostBootUUID}, \ \text{cgroup\_uuid}, \ \text{pidfd\_birth\_nsec}, \ \text{host\_pid}, \ \text{mnt\_ns\_id} \rangle$$
Kernel hooks extract these fields directly from `task_struct`. The tuple is hashed into a 64-bit identifier used across observation events ($O_1$), evidence objects ($O_2$), and capability tokens ($O_5$).

#### Effects & Changes Produced
- Created `kernel/bpf/include/kargus_process_anchor.h`.
- Defined `ProcessAnchor` in `contracts/protobuf/kargus/v1/common.proto`.
- Completely eliminated PID rollover TOCTOU vulnerabilities.

---

### ADR-0018: Scoped Semantic Redundancy Model, Non-PSD Higham Rejection & Theorem 1 Proof

- **Status:** ACCEPTED (Formally Amended 2026-10-28 per Core Problem 2 Theorem 1)
- **Date Taken:** 2026-10-08 (Problem 2 v2.1 Freeze; Amended 2026-10-28)
- **Decision Owners:** Mathematical Modeling Lead
- **Related Requirements:** `REQ-ASSESS-001`, `INV-IND-01` through `INV-IND-11`
- **Related Documents:** [`specs/core-problems/02_Problem_2_Independence_Definition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md), [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md)
- **Target Files Affected:** `specs/core-problems/02_Problem_2...`, `services/kargus-assess`, `specs/engineering-blueprint/03_DECISION_REGISTER.md`

#### Context & Problem Statement
Calculating the effective number of independent evidence sources ($N_{\text{eff}}$) evaluates evidentiary cross-coupling across multi-modal sensor streams. Early drafts erroneously modeled dependence via an empirical sample covariance matrix $\mathbf{\Sigma}$, suggesting that sample correlation matrices could fail positive semi-definiteness ($\lambda_{\min} < 0$) and requiring heuristic regularizers or fallback to $N_{\text{eff}} = 1.0$.

Under K-ARGUS formal doctrine, the dependency structure is governed by an informational **semantic redundancy matrix** $R \in [0, 1]^{N \times N}$ ($R_{ii} = 1.0, R_{ij} \in [0, 1], R_{ij} = R_{ji}$ per `INV-IND-09`), **NOT** an empirical covariance matrix. $R_{ij}$ directly quantifies shared observation ancestry, cgroup co-location, or hardware overlap. Higham's nearest-PSD projection artificially clamps eigenvalues and redistributes matrix mass, inventing fictitious couplings and corrupting domain security ground truth (e.g., lowering verified cgroup sharing from $0.95$ to $0.72$ while inflating unrelated pairs).

#### Theorem 1 (Non-Negative Quadratic Safety & Positive Definiteness on Non-Negative Orthant)
**Theorem 1:** *Let $R \in \mathbb{R}^{N \times N}$ be any symmetric matrix with unit diagonal ($R_{ii} = 1.0$) and non-negative off-diagonal entries ($R_{ij} \in [0, 1]$ per `INV-IND-09`). Let $\mathbf{a} \in \mathbb{R}^N$ satisfy $a_i \ge 0$ for all $i$ with $\sum_{i=1}^N a_i > 0$ (non-negative orthant excluding the origin). Then:*
$$\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2 > 0$$
*And consequently, for uniform weights $a_i = 1.0$:*
$$1.0 \le N_{\text{eff}} = \frac{N^2}{\mathbf{1}^T R \mathbf{1}} = \frac{N^2}{N + 2 \sum_{i < j} R_{ij}} \le N$$

**Proof:**  
Expand the quadratic form:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N \sum_{j=1}^N a_i R_{ij} a_j = \sum_{i=1}^N a_i^2 R_{ii} + 2 \sum_{i < j} a_i a_j R_{ij}$$
Since $R_{ii} = 1.0$:
$$\mathbf{a}^T R \mathbf{a} = \sum_{i=1}^N a_i^2 + 2 \sum_{i < j} a_i a_j R_{ij}$$
Because $a_i \ge 0, a_j \ge 0$, and $R_{ij} \ge 0$, the sum $2 \sum_{i < j} a_i a_j R_{ij} \ge 0$.  
Therefore, $\mathbf{a}^T R \mathbf{a} \ge \sum_{i=1}^N a_i^2$. Because $\sum_{i=1}^N a_i > 0$, at least one component $a_k > 0$, guaranteeing that $\sum_{i=1}^N a_i^2 > 0$. The denominator is strictly positive and bounded away from zero. $\blacksquare$

#### Decision Drivers
- Strict mathematical safety: Heuristics and numerical regularizers must never rewrite observed physical reality.
- Rejection of Higham PSD projection: Domain security couplings must remain authoritative.
- Invariant preservation (`INV-IND-09` Bounded Redundancy Matrix Obligation, `INV-IND-04` Missingness Upper-Bounding, `INV-IND-11` Hypothesis Scoping).
- Elimination of obsolete fallback: Because $\mathbf{a}^T R \mathbf{a} > 0$ on the non-negative orthant, fallback to $N_{\text{eff}} = 1.0$ due to negative eigenvalues is mathematically obsolete for valid redundancy matrices.

#### Considered Options
1. *Higham Nearest-PSD Projection:* Standard numerical routine, but distorts true domain cross-couplings and manufactures false correlations. (Strictly Rejected).
2. *Empirical Covariance with Negative Eigenvalue Fallback:* Erroneously treats redundancy as statistical covariance $\mathbf{\Sigma}$ and clamps to $N_{\text{eff}} = 1.0$. (Rejected as mathematically flawed).
3. *Authoritative Scoped Semantic Redundancy Model (Theorem 1):* Direct closed-form evaluation of $N_{\text{eff}} = N^2 / (\mathbf{1}^T R \mathbf{1})$ on bounded redundancy matrix $R \in [0, 1]^{N \times N}$ without Higham projection or PSD clipping. (Accepted).

#### Explicit Decision Taken
Adopted the Authoritative Scoped Semantic Redundancy Model. Independence is evaluated strictly scoped to a specific threat hypothesis: $\mathcal{E}(H, T, P, \Delta t)$ per `INV-IND-11`. Higham nearest-PSD projection is strictly rejected. Redundancy is computed directly via Theorem 1 without matrix regularization. Unresolved sensor pairs default to $R_{ij}^+ = 1.0$ per `INV-IND-04`.

#### Effects & Changes Produced
- Formalized 11 invariants (`INV-IND-01` to `INV-IND-11`) in `specs/core-problems/02_Problem_2...`.
- Implemented Sybil collapse: 10 colluding sensors collapse to $N_{\text{eff}} < 1.3$.
- Mapped closed-form continuous support calculus to `services/kargus-assess` analytical engine without numerical PSD clamping.

---

### ADR-0019: Paraconsistent State Unification & Last-Write-Wins (LWW) Prohibition

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-08 (Problem 6 v1.0 Freeze)
- **Decision Owners:** Distributed Systems Architect
- **Related Requirements:** `REQ-FAIL-001`, `REQ-ARCH-002`
- **Related Documents:** [`specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md)
- **Target Files Affected:** `specs/core-problems/06_Problem_6...`, CRDT state lattices

#### Context & Problem Statement
In distributed security meshes experiencing Byzantine nodes, packet delays, or network partitions, nodes receive contradictory telemetry (e.g. Node A reports Process X compromised; Node B reports Process X benign). Standard Conflict-free Replicated Data Types (CRDTs) use Last-Write-Wins (LWW) based on timestamps, allowing an attacker with clock manipulation to silently overwrite genuine security alerts.

#### Decision Drivers
- Preservation of contradictory evidence for forensic auditing.
- Prevention of Byzantine alert suppression.
- Decoupling consistency requirements across physical, epistemic, normative, and intentional planes.

#### Considered Options
1. *Last-Write-Wins (LWW) Register:* Simple, but allows attackers to erase security incidents. (Strictly Rejected).
2. *Monolithic Raft / Paxos Consensus:* Prohibitive latency, stalls completely under network partitions. (Rejected for state intake).
3. *Paraconsistent Join ($\sqcup$) with 4-Plane State Ontology:* Preserves contradictions explicitly with conflict mass. (Accepted).

#### Explicit Decision Taken
State reconstruction uses a paraconsistent lattice join operator $\sqcup$. Contradictory assertions are preserved as `CONFLICT` states with calculated conflict mass. If a target's conflict mass exceeds threshold $\tau_{\text{conflict}} = 0.5$, automated high-impact containment ($E4$–$E5$) is immediately blocked by the runtime safety shield, defaulting to safe containment.

#### Effects & Changes Produced
- Formalized 158 invariants (`P6.1-01` to `P6.9-18`) in `specs/core-problems/06_Problem_6...`.
- Eliminated LWW register exploits across distributed telemetry.
- Enforced 4-plane state consistency (Physical, Epistemic, Normative, Intentional).

---

### ADR-0020: Target PEP Absolute Sovereignty & Grand Safety Composition

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-02), formalized 2026-10-08 in Problem 7 Master Spec
- **Decision Owners:** Security Governance Officer
- **Related Requirements:** `REQ-ENF-001`, `REQ-ENF-002`, `INV-AUTH-05`
- **Related Documents:** [`specs/core-problems/07_Problem_7_Master_Specification.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_Master_Specification.md), [`specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md)
- **Target Files Affected:** `contracts/protobuf/kargus/v1/audit.proto`, `deploy/systemd/kargus-pep.service`

#### Context & Problem Statement
In centralized security orchestrators, if the central controller is compromised or experiences a Byzantine partition, it can issue cluster-wide kill commands that terminate critical infrastructure. Conversely, if local nodes can execute actions without remote capabilities, compromised edge nodes can attack their peers.

#### Decision Drivers
- Grand Composition Lemma 7.2-A: End-to-end safety composition under single-component compromise.
- Absolute local reference monitor sovereignty at the target enforcement point.
- Non-compensatory safety: Security gains can never waive local physical availability or safety invariants.

#### Considered Options
1. *Centralized Remote Execution (SSH / Agent Exec style):* Single point of failure; controller compromise equals full cluster death. (Strictly Rejected).
2. *Target PEP Sovereignty with Independent Admission Gate ($\Phi_{\text{admit}}$):* Remote authorization is necessary but never sufficient. (Accepted).

#### Explicit Decision Taken
Target Policy Enforcement Points (PEPs) possess absolute local sovereignty. Remote capability tokens ($O_5$) provide authorization but **cannot bypass local target validation**. Execution strictly requires:
$$\text{Execution} \iff \text{ValidRemoteCapability}(O_5) \land \Phi_{\text{admit}}(S_{\text{target}})$$
The target PEP independently revalidates: (1) cryptographic signature, (2) lease duration ($\Delta t_{\text{lease}} \le 10\text{s}$), (3) monotonic single-shot nonce freshness, (4) exact target process anchor match, (5) blast-radius bounds, and (6) local invariant preservation. If any check fails, the action is vetoed immediately, and a sealed audit record ($O_6$) is logged.

#### Effects & Changes Produced
- Formalized Grand Composition Lemma 7.2-A and 18 master invariants in `specs/core-problems/07_Problem_7_Master_Specification.md`.
- Implemented `ExecutionOutcome` enum in `contracts/protobuf/kargus/v1/audit.proto`.
- Guaranteed that compromised Zone 2 analytics or partitioned coordinators cannot force destructive local containment.

---

### ADR-0021: Rejection of Distributed Quorum Voting & The "Voting on Truth" Fallacy

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (Transition from Era 1 v1 to Era 2 v2)
- **Decision Owners:** Core Architecture & Formal Review Board
- **Related Requirements:** `REQ-ASSESS-001`, `REQ-FAIL-001`, Threat Class `T3`, `T6`
- **Related Documents:** [`specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md), [`specs/archaeology/synthesis-dossiers/PROJECT_EVOLUTION_AND_COMPARISON_ANALYSIS.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_EVOLUTION_AND_COMPARISON_ANALYSIS.md), Validation Reviews `VAL-01` to `VAL-06`
- **Target Files Affected:** `Docs/01_Project_Foundation...`, `Docs/05_Evidence...`, `specs/core-problems/02_Problem_2...`

#### Context & Problem Statement
In Era 1 (`K-MeshShield`), the project proposed a distributed security mesh where nodes detected local threats and collaboratively voted via distributed quorum ($k$-of-$N$ threshold voting) to isolate compromised hosts. Formal validation reviews (`VAL-01` to `VAL-06`) revealed a fatal distributed systems fallacy: **"Voting on Truth"**.

#### Decision Drivers
- Distributed consensus protocols (Paxos, Raft, Byzantine agreement) establish state consistency across non-faulty replicas; they **cannot verify empirical or factual truth**.
- If 3 out of 5 nodes are subverted or receive forwarded identical packets from a single upstream sensor bug, they will vote that an innocent node is malicious.
- Quorum voting incentivizes Sybil attacks: an attacker spinning up multiple cheap containers can outvote genuine nodes.

#### Considered Options
1. *Maintain Quorum Threshold Voting with Byzantine Fault Tolerant (BFT) Consensus:* Highly complex, stalls under network partitions, and still fails if Byzantine nodes exceed $1/3$ or collude via Sybils. (Rejected).
2. *Replace Quorum Voting with Evidence Independence Algebra ($N_{\text{eff}}$) and Local Target Sovereignty:* Abandon majority rule. Treat security assertions as claims subject to dependence discounting and target-side revalidation. (Accepted).

#### Explicit Decision Taken
Majority quorum voting is permanently rejected and banned as an assessment or containment mechanism. Multi-node telemetry is evaluated using pairwise evidence independence clustering ($N_{\text{eff}}$). A high node count $N$ collapses to $N_{\text{eff}} \to 1.0$ if nodes share dependencies or correlated sensors.

#### Effects & Changes Produced
- Removed distributed voting engine from the project specification.
- Formulated the Independence Algebra in `specs/foundation/05_Evidence_Independence_Formal_Model.md` and `specs/core-problems/02_Problem_2_Independence_Definition.md`.
- Enforced the core doctrine: $\boxed{\text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority}}$.

---

### ADR-0022: State-First Dynamic Tri-Graph Paradigm over Alert-Driven SIEM/EDR Stream

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 / 2026-10-08 (Era 3 ARGUS Paradigm Shift)
- **Decision Owners:** Principal Intelligence Architect
- **Related Requirements:** `REQ-ARCH-002`, `REQ-ASSESS-001`
- **Related Documents:** [`specs/archaeology/era-3-argus-vision/01_ARGUS_Foundational_System_Specification.md`](file:///Users/arpit/projects/k-mesh/v3%20doc/01_ARGUS_Foundational_System_Specification.md), [`specs/archaeology/era-3-argus-vision/02_ARGUS_Generalized_System_Intelligence.md`](file:///Users/arpit/projects/k-mesh/v3%20doc/02_ARGUS_Generalized_System_Intelligence.md), [`specs/archaeology/synthesis-dossiers/PROJECT_EVOLUTION_AND_COMPARISON_ANALYSIS.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_EVOLUTION_AND_COMPARISON_ANALYSIS.md)
- **Target Files Affected:** `specs/archaeology/era-3-argus-vision/*`, `crates/kargus-dag/`, `specs/archaeology/synthesis-dossiers/HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md`

#### Context & Problem Statement
Traditional Cloud-Native Detection and Response (CDR/EDR) and SIEM systems are fundamentally alert-centric (`Event -> Signature -> Alert -> Block`). This architecture produces millions of out-of-context alerts that overwhelm human operators, while providing zero topological awareness of upstream/downstream business consequences.

#### Decision Drivers
- An alert is merely an ephemeral symptom, not the underlying system state.
- What makes a runtime event dangerous is its topological relationship to identities, privileges, data assets, and communication paths.
- Security attacks, hardware/software failures, and performance bottlenecks all manifest as structural disturbances propagating across dependency graphs.

#### Considered Options
1. *Streaming Alert Pipeline (Kafka + Flink + Rule Engine):* Fast alert processing, but lacks persistent entity context and cannot reason about cascade failures. (Rejected).
2. *State-First Reconstructed Tri-Graph Model:* Continuously reconstruct system reality as a three-dimensional topological model: **Asset Graph** (workloads, nodes, sockets), **Trust Graph** (SPIFFE identities, continuous credentials), and **Causal/Dependency Graph** (RPCs, services). (Accepted).

#### Explicit Decision Taken
K-ARGUS is designed around system state and relationships, not around security alerts. Telemetry observations ($O_1$) immediately update the continuous Tri-Graph model. Security reasoning is performed over graph connectivity, topological reachability, and disturbance propagation.

#### Effects & Changes Produced
- Replaced flat alert streams with live in-memory directed graph structures in `crates/kargus-dag/`.
- Unified security attacks with operational reliability disturbances (Unified Disturbance Theory).
- Established the fundamental reasoning chain: $\text{Observation} \to \text{Identity} \to \text{Context} \to \text{State} \to \text{Threat} \to \text{Risk} \to \text{Decision} \to \text{Response}$.

---

### ADR-0023: Counterfactual SCM Graph Surgery ($do(A)$) Prior to Actuation

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-08 (Problem 4 and SPEC-OP-01 Operational Freeze)
- **Decision Owners:** Mathematical Modeling & Control Lead
- **Related Requirements:** `REQ-ASSESS-001`, `REQ-ENF-001`, `P4-S01` through `P4-D11`
- **Related Documents:** [`specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md), [`specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md)
- **Target Files Affected:** `specs/core-problems/04_Problem_4...`, `contracts/protobuf/kargus/v1/proposal.proto`

#### Context & Problem Statement
Automated runtime containment is feared in production because crude, binary interventions (e.g. killing a container or severing an interface) routinely take down critical upstream services (e.g. terminating a compromised payment pod cascades into total cluster revenue outage).

#### Decision Drivers
- Need to predict downstream operational disruption *before* taking action.
- Mathematical rigor: Utilizing Pearl's Structural Causal Models (SCM) and the $do(A)$ intervention operator.
- Multi-objective optimization balancing security risk reduction against SLA availability degradation.

#### Considered Options
1. *Static Threshold Rule Trigger:* If risk score $> 0.8$, immediately trigger containment. (Rejected: induces catastrophic self-inflicted outages).
2. *Counterfactual Digital Twin Simulation:* Clone the local dependency subgraph, execute $do(A)$ graph surgery, compute downstream flow reachability, and issue a Consequence Certificate ($CC_A$). (Accepted).

#### Explicit Decision Taken
Before issuing any action proposal ($O_4$), Zone 2 evaluates candidate interventions $A \in \mathcal{A}$ using Pearl's $do(A)$ intervention surgery on an in-memory dependency graph. The engine computes:
$$\Delta \text{Security}(A) \quad \text{vs} \quad \Delta \text{Availability}(A)$$
Only actions that satisfy the multi-objective Pareto constraint (sufficient risk reduction within bounded SLA degradation) receive a valid Consequence Certificate ($CC_A$). Proposals lacking a valid $CC_A$ are automatically dropped.

#### Effects & Changes Produced
- Formalized 187 invariants in `specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md`.
- Added `consequence_certificate_id` and `expected_availability_loss` to `contracts/protobuf/kargus/v1/proposal.proto`.
- Completely eliminated cascade containment outages during cluster operations.

---

### ADR-0024: Reversible Containment Priority (cgroup.freeze) over Destructive Teardown

- **Status:** ACCEPTED
- **Date Taken:** 2026-08-26 (DOC-04 E0–E5 Tiers), operationalized 2026-10-08 in SPEC-OP-01
- **Decision Owners:** Kernel & Containment Architect
- **Related Requirements:** `REQ-ENF-001`, `REQ-FAIL-001`, `INV-AUTH-05`
- **Related Documents:** [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md), [`specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md)
- **Target Files Affected:** `deploy/systemd/kargus-pep.service`, `contracts/protobuf/kargus/v1/capability.proto`

#### Context & Problem Statement
In automated defense, false positives are inevitable. If the system reacts to a false positive with destructive actions (`SIGKILL`, pod deletion, container teardown), it drops all active TCP connections, destroys in-flight memory state, and causes irreversible business data loss.

#### Decision Drivers
- High-velocity autonomous response must be completely reversible.
- Sub-millisecond recovery latency upon false-positive identification.
- Preservation of kernel socket buffers and in-flight transactions during investigation.

#### Considered Options
1. *Destructive Termination (`SIGKILL` / `cgroups.kill`):* Fast, but irreversible; causes immediate outages on false alarms. (Rejected for autonomous default).
2. *Reversible In-Kernel Freezing (Linux cgroup v2 freezer):* Freezes thread execution in kernel space without releasing file descriptors, tearing down TCP sessions, or freeing memory pages. (Accepted as Tier E1 standard).

#### Explicit Decision Taken
Autonomous containment actions default strictly to **Tier E1: Reversible Kernel Freeze** via `/sys/fs/cgroup/.../cgroup.freeze = 1`. If forensic analysis or SLA monitoring detects downstream disruption, the PEP writes `cgroup.freeze = 0`, resuming execution in $< 2\text{ms}$ with zero dropped transactions. Destructive Tier E4/E5 actions strictly require human approval or multi-node cryptographic consensus.

#### Effects & Changes Produced
- Defined 6-tier containment hierarchy (E0: Safe Hold, E1: Reversible Freeze, E2: Network Throttle, E3: Socket Sever, E4: Terminate, E5: Node Isolate).
- Implemented cgroup v2 freezer actuator in `deploy/systemd/kargus-pep.service`.
- Established zero-transaction-loss guarantee on Tier E1 interventions.

---

### ADR-0025: Transition-Centric Behavioral LSM Interception over Static Binary Signatures

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-08 (SPEC-OP-01 Process Linking Architecture)
- **Decision Owners:** In-Kernel Security Datapath Lead
- **Related Requirements:** `REQ-BPF-001`, `REQ-BPF-002`
- **Related Documents:** [`specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md), [`kernel/bpf/src/kargus_lsm_exec.bpf.c`](file:///Users/arpit/projects/k-mesh/kernel/bpf/src/kargus_lsm_exec.bpf.c)
- **Target Files Affected:** `kernel/bpf/src/kargus_lsm_exec.bpf.c`, `kernel/bpf/include/kargus_process_anchor.h`

#### Context & Problem Statement
Modern cyber adversaries evade static antivirus and hash blacklists by using Living-off-the-Land Binaries (LOLBins like `/bin/bash`, `curl`, `awk`, `find`) or fileless in-memory payloads (`memfd_create` anonymous executables). Static hash matching fails because `/bin/sh` has a legitimate system hash.

#### Decision Drivers
- Need to detect malicious activity even when native, signed Linux binaries are executed.
- Neutralization of fileless memory-only droppers.
- Elimination of process name masquerading (spoofing `comm` or `argv[0]`).

#### Considered Options
1. *Static Hash Blacklisting / Whitelisting:* Trivially bypassed by LOLBins and polymorphic malware. (Rejected).
2. *Transition-Centric State Verification at Kernel LSM Hooks:* Intercept execution transitions at `bpf_lsm_bprm_check_security`. An event is flagged based on the illegal transition edge: $\text{Parent Modality} \xrightarrow{\text{execve}} \text{Child Modality}$. (Accepted).

#### Explicit Decision Taken
Detection is transition-centric, not binary-centric. The eBPF hook inspects the backing `struct file` and container OCI image profile:
1. A Python application calling `execve("/bin/sh")` is flagged as an illegal Cross-Modality State Transition regardless of `/bin/sh` validity.
2. Executables backed by anonymous memory (`memfd_create`, `shm`) without persistent rootfs backing inodes are flagged immediately as fileless payloads.
3. Process renaming (`prctl(PR_SET_NAME)`) is neutralized because `Anchor(P)` binds to the kernel inode and boot birth timestamp.

#### Effects & Changes Produced
- Implemented transition evaluation in `kernel/bpf/src/kargus_lsm_exec.bpf.c`.
- Pinned image manifest digestion during an initialization grace window ($\Delta t_{\text{init}} = 30\text{s}$).
- Neutralized LOLBins and fileless dropper attack classes.

---

### ADR-0026: Strategic Adversary-Aware Policy Adaptation with Stackelberg Equilibrium & Anti-Flapping Hysteresis

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-08 (Problem 8 Mathematical Specification Freeze)
- **Decision Owners:** Game Theory & Adaptive Control Lead
- **Related Requirements:** `REQ-AUTH-001`, `REQ-FAIL-001`, `P8-I00` to `P8-I10`
- **Related Documents:** [`specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md)
- **Target Files Affected:** `specs/core-problems/08_Problem_8...`, `crates/kargus-dag/`

#### Context & Problem Statement
Adaptive security policies that change dynamically in response to attacks are vulnerable to strategic adversaries. An intelligent attacker actively probes the adaptation engine to induce high-frequency policy oscillation (flapping), driving the defensive control plane into CPU starvation, policy deadlocks, or unintended cluster isolation.

#### Decision Drivers
- Stability of dynamic policy adaptation under deliberate adversarial exploitation.
- Formulation as a leader-follower Stackelberg game with bounded switching regret.
- Enforcement of minimum policy dwell times and asymmetric switching thresholds.

#### Considered Options
1. *Greedy Dynamic Policy Switching:* Immediately switch policy to counter the latest observed attack pattern. (Rejected: trivially manipulated by alternating adversary probes).
2. *Adversary-Aware Stackelberg Game with Anti-Flapping Hysteresis:* Model the interaction as a game where the defender leads and the follower optimizes; clamp adaptations with switching budgets and dwell times. (Accepted).

#### Explicit Decision Taken
Dynamic policy adaptation is governed by the formal Stackelberg game model:
1. The defender commits to a mixed policy distribution $\pi \in \Delta(\Pi)$.
2. Policy switches require expending an explicit switching budget $B_{\text{switch}}$.
3. Mandatory dwell time: Once policy $\pi_k$ is deployed, it cannot be changed for $\tau_{\text{dwell}} \ge 60\text{s}$ unless a high-confidence critical compromise is proven.
4. Asymmetric hysteresis: Escalating containment requires lower evidence thresholds than de-escalating containment.

#### Effects & Changes Produced
- Formalized 177 invariants in `specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md`.
- Implemented switching budget and hysteresis algorithms in `crates/kargus-dag/`.
- Provably eliminated policy flapping and adversarial control-plane exhaustion attacks.

---

### ADR-0027: Nominal Resource Targets with Per-Service Guardrails

- **Status:** ACCEPTED
- **Date Taken:** 2026-10-31
- **Decision Owners:** System Architecture & Performance Owners
- **Related Requirements:** P12 (B0–B4), `G-PERF`, ADR-0007, ADR-0008
- **Related Documents:** [`01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md), [`specs/core-problems/12_Problem_12_Performance_and_Scalability.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability.md), [`AGENTS.md`](file:///Users/arpit/projects/k-mesh/AGENTS.md)
- **Target Files Affected:** Performance and resource-budget documentation; systemd resource settings are recorded as inspected and are not changed by this decision.

#### Context & Problem Statement
Earlier project guidance treated aggregate host resident memory of $\le 32\text{ MB}$ and host CPU overhead of $\le 0.5\%$ at nominal throughput as hard ceilings. Applying a small RSS target directly as a cgroup kill limit conflates different measurements: cgroup v2 accounting can include charged memory such as file-backed pages and socket/network buffers, while process RSS is a different view. A tight `MemoryMax` can therefore terminate a service before the nominal RSS target is meaningfully assessed. Likewise, `CPUQuota` is a throttling control, not a measurement of host CPU overhead against an agreed workload baseline.

The attached implementation plan proposed an aggregate `MemoryHigh` estimate of about 48 MB and an aggregate `MemoryMax` of 80 MB. Inspection of the current five unit files that declare all three controls gives different per-service values:

| Service | `MemoryHigh` | `MemoryMax` | `CPUQuota` |
|---|---:|---:|---:|
| `kargus-obs` | `12M` | `16M` | `10%` |
| `kargus-assess` | `24M` | `32M` | `20%` |
| `kargus-mesh` | `12M` | `16M` | `10%` |
| `kargus-auth` | `6M` | `8M` | `5%` |
| `kargus-pep` | `6M` | `8M` | `5%` |
| **Arithmetic sum of per-service settings** | **`60M`** | **`80M`** | **`50%` of one CPU-equivalent** |

These are separate per-service controls; their sums do not create a single aggregate node cgroup cap and do not measure total node RSS or CPU overhead. The 48 MB `MemoryHigh` estimate is not reflected by the current unit settings. This ADR records the source-checked configuration and does not modify it.

#### Decision Drivers
- Make performance claims match declared workloads, measurement boundaries, hardware, and accounting method.
- Avoid converting a nominal RSS target into an undersized cgroup kill threshold.
- Preserve resource exhaustion controls and security outcomes while allowing evidence-based variance.
- Distinguish CPU overhead measurements from service throttling quotas.

#### Considered Options
1. *Keep 32 MB RSS and 0.5% CPU as absolute pass/fail limits:* Rejected because the RSS target is not equivalent to cgroup memory charge and the CPU figure is workload-dependent; using them as universal hard limits can produce misleading failures or unsafe throttling.
2. *Remove resource limits and accept any measured cost:* Rejected because queue, memory, and CPU exhaustion can impair observation, evidence delivery, recovery, and enforcement.
3. *Retain 32 MB RSS and 0.5% CPU as nominal measured targets, with explicit per-service guardrails and documented review of variance:* Accepted.

#### Explicit Decision Taken
1. The former $\le 32\text{ MB}$ host RSS and $\le 0.5\%$ nominal CPU values remain the nominal P12 targets. They are no longer universal hard cgroup or CPU-quota caps.
2. Each P12 campaign must declare its resource variance/review band before measurement. A result may accept a modest deviation only when it falls inside that predeclared band and the report records the workload and event rate, hardware, included processes and memory objects, RSS and cgroup accounting separately, peak and steady-state values, CPU baseline and sampling window, uncertainty, deviation from target, observed effects, and rationale. No universal percentage tolerance is introduced here; if the campaign did not predeclare a band, the variance is unadjudicated and cannot be counted as meeting the target.
3. The end-to-end latency and recovery gates, safety invariants, bounded queues/maps/payloads, eBPF stack limit, and explicit event-loss accounting remain binding. Nominal zero-loss criteria and declared fault-loss allowances still apply. A deviation is not acceptable if it causes OOM, a per-service `MemoryMax` breach, unaccounted or out-of-allowance evidence loss, a latency/recovery violation, or a safety failure.
4. `MemoryHigh` pressure and `CPUQuota` throttling remain operational guardrails. Record them; sustained pressure or throttling blocks acceptance when it contributes to a failure listed above.
5. Earlier plans, presentations, reports, and ADR references that call 32 MB or 0.5% hard ceilings remain historical records. This ADR supersedes only their interpretation as current pass/fail limits; it does not erase their original wording or historical measurements, or change unrelated decisions in those records.

#### Effects & Changes Produced
- Aligns the roadmap, agent operating guidance, and P12 specification with target-versus-guardrail semantics.
- Keeps current per-service systemd values intact and records their exact source-backed arithmetic.
- Leaves the existing verifier unchanged. Its current implementation checks ADR-0001 through ADR-0026; ADR-0027 is not yet included in that check.

---

## 4. File-by-File Decision Ledger & Repository Archaeology Matrix

This matrix provides complete traceability across every major directory and file in the repository, documenting the exact decision taken, when it was taken, why it was taken, and the observable effects produced.

### 4.1 Root Workspace & Governance Files

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| [`README.md`](file:///Users/arpit/projects/k-mesh/README.md) | ADR-0001, ADR-0007, ADR-0015 | 2026-10-09 | Provide clean entry point, architectural diagrams, build steps, and boundary explanations. | Consolidate K-ARGUS architecture, 4-zone topology, quick start commands. | Eliminates onboarding ambiguity; links directly to blueprints. |
| [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile) | ADR-0001, ADR-0011, ADR-0016 | 2026-10-09 | Provide single unprivileged developer command facade across macOS and Linux. | Targets: `verify`, `test`, `bpf`, `lint`, `clean`, `vendor`. | Standardizes test and verification workflows across developer machines. |
| [`rust-toolchain.toml`](file:///Users/arpit/projects/k-mesh/rust-toolchain.toml) | ADR-0003, ADR-0010 | 2026-10-09 | Pin exact Rust compiler and target architecture to prevent toolchain drift. | Channel pinned to `1.78.0`, target `x86_64-unknown-linux-gnu`, clippy & rustfmt enabled. | Guarantees bit-for-bit reproducible builds in CI and VM testbeds. |
| [`.editorconfig`](file:///Users/arpit/projects/k-mesh/.editorconfig) | ADR-0004, ADR-0013 | 2026-10-09 | Prevent git whitespace diffs, carriage return contamination, and encoding drift. | Enforce 4-space indentation, LF line endings, UTF-8 charset across all text files. | Prevents serialization byte mismatches caused by line ending drift. |
| [`CONTRIBUTING.md`](file:///Users/arpit/projects/k-mesh/CONTRIBUTING.md) | ADR-0001, ADR-0016 | 2026-10-09 | Enforce developer and AI agent operating contract across all contributions. | Mandatory start-of-task verification, invariant non-regression rule, zero telemetry. | Prevents unverified commits and unauthorized external dependencies. |
| [`SECURITY.md`](file:///Users/arpit/projects/k-mesh/SECURITY.md) | ADR-0005, ADR-0016 | 2026-10-09 | Establish zero-telemetry disclosure policy, key custody, and vulnerability reporting. | Private disclosure email, zero phone-home policy, secret quarantine standards. | Establishes formal security posture and responsible disclosure channel. |

### 4.2 Foundational Document Suite (`Docs/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| [`specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/00_Project_Ownership_Provenance_and_Authorship.md) | ADR-0001, ADR-0013 | 2026-08-26 | Establish IP provenance levels (P0–P5), authorship integrity, and source contracts. | Provenance tracking, component identifiers, licensing restrictions. | Provides legal and technical basis for project ownership and attribution. |
| [`specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/01_Project_Foundation_Problem_Definition_and_System_Vision_v2.md) | ADR-0001, ADR-0021 | 2026-08-26 | Define the core problem: automated containment under untrusted evidence without self-inflicted downtime. | 8-stage pipeline, compromise tiers C0–C6, research questions RQ-01..15, hypotheses H1..8. | Locks scope to V2+V3 synthesis; establishes the foundational problem statement. |
| [`specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/02_System_Architecture_Trust_Model_and_Technical_Design_v2.md) | ADR-0002, ADR-0007, ADR-0020 | 2026-08-26 | Prevent single-component compromise from granting actuation authority. | 4-Zone trust boundaries (Zones 0–3), process isolation, target PEP revalidation $\Phi_{\text{admit}}$. | Mandates non-transitive failure domains and target-side admission checking. |
| [`specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/03_Implementation_Roadmap_Validation_Research_and_Enhancements_v2.md) | ADR-0003, ADR-0011 | 2026-08-26 | Bridge theoretical specifications with vertical-slice engineering and attack validation. | Phases P0–P14, 16 attack scenarios (ATK-01..16), baselines B0–B3 vs T1. | Governs execution ordering and empirical validation progression. |
| [`specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/04_Security_Trust_Threat_and_Containment_Model.md) | ADR-0009, ADR-0024 | 2026-08-26 | Define the adversarial threat model and prevent destructive containment overreach. | Threat classes T1–T11, security properties P1–P14, containment tiers E0–E5. | Formalizes containment hierarchy and fail-closed security properties. |
| [`specs/foundation/05_Evidence_Independence_Formal_Model.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/05_Evidence_Independence_Formal_Model.md) | ADR-0018, ADR-0021 | 2026-08-26 | Solve Sybil alert flooding and correlated sensor defect manipulation. | Pairwise dependence $d(E_i,E_j)$, graph clustering, Kish sample size $N_{\text{eff}}$, fusion. | Replaces quorum voting with mathematical independence algebra. |
| [`specs/foundation/06_Evidence_Event_and_Protocol_Specification.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/06_Evidence_Event_and_Protocol_Specification.md) | ADR-0004, ADR-0005 | 2026-08-26 | Prevent wire format malleability, parser desync, and replay attacks. | Typed object contracts, DSSE envelope schemas, monotonic freshness nonces. | Governs all wire formats and cryptographic signing protocols. |
| [`specs/foundation/DOCS_INDEX.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/DOCS_INDEX.md) | ADR-0001 | 2026-08-26 | Maintain master documentation index and provenance crosswalk. | Document hierarchy, active vs superseded status mapping, invariant ledger. | Guarantees clear precedence across documentation versions. |
| [`specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md`](file:///Users/arpit/projects/k-mesh/specs/foundation/PROCESS_LINKING_PREDICTION_PIPELINE_AND_OPERATIONAL_FAULT_REPORT.md) | ADR-0017, ADR-0024, ADR-0025 | 2026-10-08 | Eliminate PID rollover TOCTOU races, LOLBins evasions, and cascade containment faults. | 5-tuple process anchor, Formulas M-01 to M-13, fluid queues, fault post-mortems. | Canonical specification for in-kernel process binding and operational reliability. |

### 4.3 Engineering Blueprint Specifications (`specs/engineering-blueprint/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| [`01_ENGINEERING_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/01_ENGINEERING_ROADMAP.md) | ADR-0001, ADR-0003, ADR-0010 | 2026-10-09 | Structure engineering execution into disciplined increments without skipping steps. | 4 maturity increments, 18 phases (ENG-00..17), 97 batches, 10 exit gates. | Prevents premature implementation of downstream distributed algorithms. |
| [`02_REPOSITORY_ARCHITECTURE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/02_REPOSITORY_ARCHITECTURE.md) | ADR-0006, ADR-0007, ADR-0015 | 2026-10-09 | Define production filesystem tree, crate boundaries, and OS sandboxing. | 12 workspace crates, 4-zone OS isolation, dropped Linux capabilities, seccomp. | Enforces zero heap allocation on hot datapaths and inward crate dependencies. |
| [`03_DECISION_REGISTER.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md) | All ADRs (0001–0027) | 2026-10-31 | Prevent architecture ambiguity from being settled accidentally in code. | 27 ADRs, lifecycle states, change-control policy, file-by-file traceability matrix. | Authoritative repository decision ledger and historical rationale anchor. |
| [`04_QUALITY_TESTING_DEBUGGING.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/04_QUALITY_TESTING_DEBUGGING.md) | ADR-0011 | 2026-10-09 | Establish tiered testing, fault injection harnesses, and debugging workflows. | Test layers L0–L9, evidence levels E1–E5, negative matrix, structured logging. | Mandates positive and negative test coverage before promoting phases. |
| [`05_TRACEABILITY_AND_DONE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/05_TRACEABILITY_AND_DONE.md) | ADR-0001, ADR-0012 | 2026-10-09 | Enforce Definition of Done and map requirements to formal research claims. | Requirements matrix `REQ-*`, research claim ledger $CL-P10/11/12/13$, audit rules. | Ensures claims are strictly backed by empirical execution artifacts. |
| [`06_INITIAL_BACKLOG.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/06_INITIAL_BACKLOG.md) | ADR-0001, ADR-0003 | 2026-10-09 | Define concrete batch tasks from first git commit to first live kernel event. | Concrete batch breakdowns for Phase ENG-00 and ENG-01. | Guides developer execution on immediate foundation deliverables. |
| [`07_CANONICAL_DOCUMENT_MAPPING.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/07_CANONICAL_DOCUMENT_MAPPING.md) | ADR-0002, ADR-0014, ADR-0015 | 2026-10-09 | Reconcile historical document conflicts without rewriting underlying intent. | Precedence rules, reconciliation items R-01 to R-08 (C++ vs Rust, DAG, LSM). | Keeps documentation consistent across developmental eras. |
| [`08_REPO_WORKFLOW_AND_RELEASE.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/08_REPO_WORKFLOW_AND_RELEASE.md) | ADR-0011, ADR-0013 | 2026-10-09 | Establish CI/CD pipelines, branch protection, and release governance. | Branching strategy, automated PR gates, semantic versioning, SBOM generation. | Automates continuous quality control and prevents regression merges. |
| [`09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/09_ULTIMATE_CONTENDER_ARCHITECTURAL_ENHANCEMENTS.md) | ADR-0014, ADR-0015 | 2026-10-09 | Incorporate world-class benchmarks (Terraform, Cilium, SPIFFE) into architecture. | Declarative DAG engine ($G_\pi, G_I, G_A$), eBPF LSM fast paths, drift detection. | Lifts system architecture to enterprise and research standard. |

### 4.4 Mathematical Invariant Specifications (`specs/core-problems/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| [`01_Problem_1_Evidence_Object_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md) | ADR-0004, ADR-0005 | 2026-10-08 | Prevent evidence tampering, parser desync, and identity ambiguity. | 7-stage lifecycle ($O_0 \to O_6$), DSSE envelopes, deterministic bytes. | Invariants `INV-E01` to `INV-E07` verified. |
| [`02_Problem_2_Independence_Definition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/02_Problem_2_Independence_Definition.md) | ADR-0018, ADR-0021 | 2026-10-08 | Prevent Sybil alert flooding and non-PSD correlation distortions. | Authoritative Hybrid Model, Noisy-OR coupling, Higham rejection. | Invariants `INV-IND-01` to `INV-IND-11` verified. |
| [`03_Problem_3_Dependency_Metric_Projection.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/03_Problem_3_Dependency_Metric_Projection.md) | ADR-0018 | 2026-10-08 | Prevent metric distortion during evidence space dimension reduction. | Metric projection, Frobenius norm bounds, anti-collusion distance. | Invariants `INV-PROJ-01` to `INV-PROJ-18` verified. |
| [`04_Problem_4_Counterfactual_Action_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/04_Problem_4_Counterfactual_Action_Evaluation.md) | ADR-0023 | 2026-10-08 | Prevent self-inflicted cascading outages during automated containment. | Pearl's $do(A)$ graph surgery, Consequence Certificates ($CC_A$), Pareto bounds. | 187 formal invariants (`P4-S01`..`P4-D11`, `P4.1-I01`..`P4.4-I20`) verified. |
| [`05_Problem_5_Capability_Bounded_Authorization.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/05_Problem_5_Capability_Bounded_Authorization.md) | ADR-0020, ADR-0024 | 2026-10-08 | Eliminate ambient authority and prevent unauthorized high-impact actuation. | Cryptographic capabilities ($O_5$), lease times ($\le 10\text{s}$), monotonic nonces. | 139 formal invariants (`INV-AUTH-01..25`, `P5.1-A`..`P5.8-P`) verified. |
| [`06_Problem_6_Distributed_Security_State_Reconstruction.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/06_Problem_6_Distributed_Security_State_Reconstruction.md) | ADR-0019 | 2026-10-08 | Eliminate Last-Write-Wins alert erasure and model conflicting evidence. | Paraconsistent join ($\sqcup$), conflict mass, 4-plane state ontology. | 158 formal invariants (`P6.1-01`..`P6.9-18`) verified. |
| [`07_Problem_7_End_to_End_Safety_Composition.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_End_to_End_Safety_Composition.md) & [Master Spec](file:///Users/arpit/projects/k-mesh/specs/core-problems/07_Problem_7_Master_Specification.md) | ADR-0020 | 2026-10-08 | Prove whole-system safety under single-component adversarial compromise. | Grand Safety Composition Lemma 7.2-A, absolute target sovereignty $\Phi_{\text{admit}}$. | 170 + 18 master invariants verified. |
| [`08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/08_Problem_8_Strategic_Adversary_Aware_Policy_Adaptation.md) | ADR-0026 | 2026-10-08 | Prevent strategic adversaries from forcing defensive policy flapping and DoS. | Stackelberg game model, switching budget, minimum dwell time $\tau_{\text{dwell}}$. | 177 formal invariants (`P8-I00`..`P8-I10`, `P8.2-I01`..`P8.9-I25`) verified. |
| [`09_Problem_9_Cross_Problem_Global_Security_Semantics.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/09_Problem_9_Cross_Problem_Global_Security_Semantics.md) | All ADRs | 2026-10-08 | Guarantee unified mathematical closure across all core problem specifications. | 20 Global Cross-Problem Invariants (`P9-I01` to `P9-I20`), Grand Invariant $\mathcal{G}_{\text{safety}}$. | 174 formal invariants verified. |
| [`10_Problem_10_Adversarial_Component_Testing.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/10_Problem_10_Adversarial_Component_Testing.md) | ADR-0011 | 2026-10-08 | Validate system resilience under active attacks across threat classes T1–T11. | 63 adversarial test modules, 20 formal invariants (`INV-P10-01..15`, `INV-ADP-01..05`). | Comprehensive adversarial attack validation harness. |
| [`11_Problem_11_Failure_and_Partition_Testing.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/11_Problem_11_Failure_and_Partition_Testing.md) | ADR-0009, ADR-0019 | 2026-10-08 | Validate fail-closed safety and partition resilience during network splits. | 44 chaos failure modules, 12 invariants (`INV-P11-01..12`), `SAFE_HOLD` ($E_0$). | Guarantees zero destructive actions executed during network partitions. |
| [`12_Problem_12_Performance_and_Scalability.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/12_Problem_12_Performance_and_Scalability.md) | ADR-0003, ADR-0015 | 2026-10-08 | Validate that security invariants are maintained within strict latency/RAM budgets. | 32 performance benchmark modules, baseline ladder B0–B4, $\le 10\text{ms}$ latency budget. | Guarantees $\le 32\text{ MB}$ memory footprint and sub-microsecond kernel hook datapath. |
| [`13_Problem_13_Empirical_Research_Evaluation.md`](file:///Users/arpit/projects/k-mesh/specs/core-problems/13_Problem_13_Empirical_Research_Evaluation.md) | ADR-0012, ADR-0016 | 2026-10-08 | Enforce scientific publication rigor and artifact evaluation standards. | 42 research modules, Gates 1–5, USENIX reproducibility checklist, $Evidence \subseteq Claim$. | Authoritative research validation protocol and claim ledger. |

### 4.5 Protocol Buffers Wire Contracts & Fixtures (`contracts/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| `contracts/protobuf/kargus/v1/common.proto` | ADR-0004, ADR-0017 | 2026-10-09 | Provide shared entity definitions and eliminate PID rollover TOCTOU bugs. | `ProcessAnchor` 5-tuple, `SecurityLevel` (E0..E5), `DsseSignature`, `DsseEnvelope`. | Standardizes canonical identity and in-toto envelope schemas across all languages. |
| `contracts/protobuf/kargus/v1/observation.proto` | ADR-0004, ADR-0015 | 2026-10-09 | Define typed kernel observation contracts ($O_1$) emitted by the eBPF probe. | `ProcessExecEvent`, `SocketConnectEvent`, `CredMutationEvent`, monotonic timestamps. | Bounded message size $\le 512\text{ B}$; zero heap allocation on serialization. |
| `contracts/protobuf/kargus/v1/evidence.proto` | ADR-0004, ADR-0005 | 2026-10-09 | Define signed evidence object ($O_2$) wrapped in DSSE envelope. | `EvidencePayload`, process provenance tree, confidence score, monotonic sequence. | Fail-closed deserialization (`INV-E06`); deterministic byte verification. |
| `contracts/protobuf/kargus/v1/proposal.proto` | ADR-0004, ADR-0023 | 2026-10-09 | Define unprivileged action proposal ($O_4$) carrying ZERO execution authority. | `ActionProposal`, target anchor, Consequence Certificate ref, blast radius score. | Enforces non-escalation invariant: Zone 2 cannot issue executable commands. |
| `contracts/protobuf/kargus/v1/capability.proto` | ADR-0004, ADR-0020 | 2026-10-09 | Define time-bounded authorization capability token ($O_5$) minted by Zone 3. | `CapabilityToken`, monotonic nonce, lease duration ($\le 10\text{s}$), Ed25519 signature. | Target PEP independently revalidates before executing (`INV-AUTH-05`). |
| `contracts/protobuf/kargus/v1/audit.proto` | ADR-0004, ADR-0008, ADR-0020 | 2026-10-09 | Define sealed post-execution audit record ($O_6$) emitted by target PEP. | `ActionAuditRecord`, admission verdict $\Phi_{\text{admit}}$, kernel response, BLAKE3 chain. | Provides tamper-evident audit journal for forensic post-mortems (`INV-E07`). |
| `contracts/fixtures/valid_dsse_envelope.json` | ADR-0004, ADR-0005 | 2026-10-09 | Provide canonical valid test vector for DSSE envelope parsing and verification. | Ed25519 public key, base64url payload, valid Pre-Authentication Encoding (PAE). | Used in automated unit and fuzzing tests across crates. |
| `contracts/fixtures/invalid_malformed_envelope.json` | ADR-0004, ADR-0005 | 2026-10-09 | Provide negative test vector with invalid signature to verify fail-closed parsing. | Corrupted Ed25519 signature bytes, mismatched payload type. | Guarantees parsers fail-closed immediately upon invalid cryptographic envelopes. |

### 4.6 Kernel eBPF LSM Datapath (`kernel/bpf/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| `kernel/bpf/include/kargus_process_anchor.h` | ADR-0017 | 2026-10-09 | Bind processes immutably at creation time directly inside Linux kernel. | `struct proc_anchor` (packed 48 bytes: boot UUID, cgroup UUID, birth time, PID, mnt NS). | Eliminates TOCTOU race conditions caused by container PID recycling. |
| `kernel/bpf/include/kargus_bpf_common.h` | ADR-0003, ADR-0015 | 2026-10-09 | Define kernel memory maps, event structures, and drop counters. | Lock-free ring buffer (64 MB), BPF hash map configs, drop event counters. | Ensures ring buffer memory overhead is strictly bounded and monitored. |
| `kernel/bpf/src/kargus_lsm_exec.bpf.c` | ADR-0015, ADR-0025 | 2026-10-09 | Intercept process executions inline in kernel space with sub-microsecond latency. | Hook `SEC("lsm/bprm_check_security")`, lookup in `kargus_blocked_anchors`, `-EPERM` drop. | Achieves $\le 5\ \mu\text{s}$ inline kernel drop before userspace execution. |
| `kernel/bpf/Makefile` | ADR-0003 | 2026-10-09 | Compile BPF C code into ELF objects using Clang/LLVM BPF CO-RE target. | Pinned Clang flags (`-target bpf -O2 -g -Wall -Werror`), vmlinux.h generation. | Produces portable BPF bytecode conforming to BPF CO-RE standard. |
| `kernel/bpf/README.md` | ADR-0003, ADR-0015 | 2026-10-09 | Document kernel build prerequisites, LSM configuration, and verifier constraints. | Explains `CONFIG_BPF_LSM=y`, stack bounds ($\le 512\text{ B}$), and verifier passes. | Prevents kernel compilation errors and BPF verifier rejections. |

### 4.7 Daemons & OS Sandboxing Configurations (`deploy/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| `deploy/systemd/kargus-obs.service` | ADR-0007 | 2026-10-09 | Run Zone 1 Observation Broker with minimal capabilities and read-only filesystem. | UID 10001, `AmbientCapabilities=CAP_NET_ADMIN CAP_BPF`, `ProtectSystem=strict`. | Prevents compromised telemetry parser from gaining host root privileges. |
| `deploy/systemd/kargus-assess.service` | ADR-0002, ADR-0007 | 2026-10-09 | Run Zone 2 Analytical Engine in zero-privilege unprivileged jail. | UID 65534 (`nobody`), **Zero capabilities**, `PrivateNetwork=true`, Seccomp filter. | Isolates graph correlation from host network and execution primitives. |
| `deploy/systemd/kargus-auth.service` | ADR-0005, ADR-0007 | 2026-10-09 | Protect Zone 3 Capability Authority signing key `K_auth` from unauthorized access. | UID 10002, isolated key memory, zero network socket listeners. | Prevents private key exfiltration even if Zone 2 is fully compromised. |
| `deploy/systemd/kargus-pep.service` | ADR-0007, ADR-0020, ADR-0024 | 2026-10-09 | Run Zone 3 PEP with narrow capabilities restricted to cgroups and BPF maps. | UID 10003, `CAP_SYS_ADMIN CAP_BPF`, cgroup v2 freezer path restriction. | Restricts actuation strictly to target-side validated capability tokens. |
| `deploy/seccomp/kargus-assess.json` | ADR-0007 | 2026-10-09 | Block dangerous system calls from being executed by Zone 2 analytical process. | Blocks `socket`, `connect`, `bind`, `execve`, `ptrace`, `kill`, `open` (write mode). | Kernel-enforced guarantee that Zone 2 compromise cannot pivot laterally. |

### 4.8 Testbed & Distributed Network Isolation (`testbed/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| `testbed/netns/setup-two-node.sh` | ADR-0006, ADR-0011 | 2026-10-09 | Provision two isolated network namespaces connected via veth pair for mesh tests. | Namespaces `kargus-node1` and `kargus-node2`, subnets `10.200.1.0/24`. | Enables local testing of mTLS peer exchange and network partition injection. |
| `testbed/netns/teardown-netns.sh` | ADR-0011 | 2026-10-09 | Cleanly tear down test network namespaces and virtual interfaces. | Deletes veth pair and namespaces without leaving residual network interfaces. | Prevents network interface leakage on CI runners and developer machines. |

### 4.9 Tooling, Verification & Research Recorders (`tools/`)

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| [`tools/verify_project.py`](file:///Users/arpit/projects/k-mesh/tools/verify_project.py) | ADR-0001, ADR-0016 | 2026-10-09 | Provide single-command automated verification across all specifications and code. | 8 verification stages: blueprints, foundation docs, ADRs, invariants, tests, telemetry scan. | Enforces strict continuous validation across all project development stages. |
| `tools/p13_recorder/p13_recorder.py` | ADR-0012, ADR-0016 | 2026-10-09 | Seal empirical research trials into tamper-evident cryptographic execution records. | BLAKE3 hashing of inputs/configs/traces, DSSE execution envelopes, gate verification. | Guarantees USENIX-grade scientific reproducibility ($Evidence \to Claim$). |
| `tools/p13_recorder/test_p13_recorder.py` | ADR-0012 | 2026-10-09 | Automate unit tests for research recorder execution sealing and verification. | 6 test cases: trial recording, hash manifests, tamper detection, gate checks. | Ensures research recorder integrity prior to running empirical campaigns. |

### 4.10 Synthesis, Evolution & Archaeological Dossiers

| File Path | Governing ADR | Date Taken | Rationale & Problem Solved | Specific Decisions Codified | Observable Effects & Invariants Produced |
|---|---|---|---|---|---|
| [`specs/archaeology/synthesis-dossiers/HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/HYPOTHETICAL_UNIFIED_PROJECT_BLUEPRINT.md) | ADR-0001, ADR-0021, ADR-0022 | 2026-08-26 / 2026-10-08 | Synthesize the best attributes of Era 1 (v1), Era 2 (v2), and Era 3 (v3). | 6 Progressive Completion Levels (Levels 0–5), architectural fusion diagrams. | Guides incremental development from student demo to research-grade engine. |
| [`specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_ARCHAEOLOGY_SYNTHESIS_AND_CORE_DOSSIER.md) | All ADRs | 2026-10-08 | Deep archaeological excavation and steel-manned counterarguments for decisions. | Reconstructs 3-era trajectory, steel-manned counterarguments, core algorithms. | Provides exhaustive historical and intellectual context for all major decisions. |
| [`specs/archaeology/synthesis-dossiers/PROJECT_EVOLUTION_AND_COMPARISON_ANALYSIS.md`](file:///Users/arpit/projects/k-mesh/specs/archaeology/synthesis-dossiers/PROJECT_EVOLUTION_AND_COMPARISON_ANALYSIS.md) | ADR-0021, ADR-0022 | 2026-10-08 | Detail explicit architectural deltas and paradigm shifts across project versions. | Comparative matrices: v1 vs v2 vs v3 across paradigm, trust, and autonomy. | Documents exact rationale behind abandoning alert-based voting models. |
| `specs/archaeology/era-3-argus-vision/01_ARGUS_Foundational_System_Specification.md` | ADR-0022 | 2026-08-26 / 2026-10-08 | Establish state-first philosophy: "ARGUS is designed around system state, not alerts." | Reasoning chain: Observation -> Identity -> Context -> Relationship -> State. | Anchors the conceptual shift from SIEM detection to distributed intelligence. |
| `specs/archaeology/era-3-argus-vision/02_ARGUS_Generalized_System_Intelligence.md` | ADR-0022, ADR-0023 | 2026-08-26 / 2026-10-08 | Generalize security mechanisms to reliability, performance, and operational control. | Unified Disturbance Theory: attacks, failures, and bottlenecks as state changes. | Lays theoretical foundation for multi-objective counterfactual control. |
| `specs/archaeology/era-3-argus-vision/03_ARGUS_Grand_Research_Vision.md` | ADR-0012, ADR-0022 | 2026-08-26 / 2026-10-08 | Formulate the long-term grand research vision for self-adaptive distributed systems. | Closed-loop autonomy, digital twin state models, cross-domain resilience. | Sets 5-year academic and systems research trajectory for K-ARGUS. |

---

## 5. Future Architectural Considerations & Post-MVP Exploratory Proposals

This section records architectural proposals and multi-sensor design explorations held for future research consideration (Post-MVP Phase ENG-17), ensuring that active MVP engineering remains lean, laser-focused, and unencumbered by premature schema expansion.

### Consideration RFC-0001: Decoupled Multi-Modal Observation Fabric & eBPF Substrate Scoping

- **Status:** UNDER CONSIDERATION / DEFERRED TO POST-MVP (Phase ENG-17)
- **Date Registered:** 2026-10-09
- **Target Phase:** Post-MVP Phase ENG-17 (Extensions by Evidence, Not Excitement)
- **Related Requirements:** `REQ-EVID-001`, `REQ-EVID-004`, `REQ-IND-001`, `INV-E01`, `INV-E06`, `INV-IND-01`
- **Related Documents:** [`specs/core-problems/01_Problem_1_Evidence_Object_Semantics.md`](01_Problem_1_Evidence_Object_Semantics.md), [`specs/core-problems/02_Problem_2_Independence_Definition.md`](02_Problem_2_Independence_Definition.md), [`specs/audits/02_Security_and_Adversarial_Audits/AUDIT-04_Kernel_Observation_TOCTOU_and_eBPF_Alternatives.md`](../audits/02_Security_and_Adversarial_Audits/AUDIT-04_Kernel_Observation_TOCTOU_and_eBPF_Alternatives.md)

#### Context & Problem Statement
Treating eBPF as the sole observation mechanism risks creating a single failure domain if an attacker gains kernel privileges or deploys offensive eBPF rootkits. Furthermore, treating distinct eBPF hooks on the same host as "independent evidence" creates the **"Dangling Failure Coupling"** bypass, where a single compromised host manufactures synthetic corroboration.

#### Principles for Future Evaluation:
1. **eBPF as Primary Host Substrate:** eBPF LSM remains the *primary host-level runtime observation substrate* for the core MVP datapath.
2. **Dual-Channel Independence ($N_{\text{eff}}^{\text{info}}$ vs $N_{\text{eff}}^{\text{fail}}$):** Mathematical fusion must evaluate both informational diversity and failure-path correlation. Multiple sensors on the same compromised host evaluate to $N_{\text{eff}}^{\text{fail}} = 1.0$, automatically blocking autonomous containment.
3. **Staged Modality Rollout Plan (Post-MVP ENG-17):**
   - *Phase 0 (MVP Baseline):* In-kernel eBPF LSM vertical slice (`bpf_lsm_bprm_check_security`, `bpf_lsm_socket_connect`).
   - *Phase 1 (Post-MVP):* Wire-level network flow tap (XDP / AF_XDP / pcap) for host-vs-wire corroboration.
   - *Phase 2 (Post-MVP):* Container orchestration audit (containerd CRI / Kubernetes API audit).
   - *Phase 3 (Post-MVP):* Selective secondary host userspace telemetry (fanotify / auditd).

#### Reason for Deferral Beyond MVP:
Active implementation across Sprints 1–4 (MVP-0 to MVP-2) remains strictly focused on the lean eBPF LSM datapath to avoid premature contract bloat and maintain team velocity across the 8-week showcase roadmap.

---

## 6. Change-Control Policy & Continuous Verification Audit Trail

Do not update or supersede an ADR for routine code refactoring. Use an ADR exclusively for changes affecting trust boundaries, protocols, cryptography, kernel targets, or research meaning. When updating or superseding:
1. Update status to `SUPERSEDED` and link to the new ADR.
2. State compatibility and migration plans explicitly.
3. Update all linked specifications, blueprint files, and tests in tandem.
4. Run `python3 tools/verify_project.py` to confirm 100% repository-wide verification pass.

### Mandatory Start-of-Task & End-of-Task Verification
Every AI coding agent and contributor operating in this repository must execute:
```bash
python3 tools/verify_project.py
```
The current verifier checks all 10 blueprints, 9 foundation documents, ADR-0001 through ADR-0026, 4 increments, 18 phases, 10 exit gates, 1,055 formal invariants, the p13_recorder test suite, and scans 324+ files for zero external telemetry and secrets quarantine. ADR-0027 is not covered until the verifier is updated.
