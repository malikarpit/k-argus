# K-ARGUS Canonical Technology Stack & Architecture Map

**Document Version:** `1.0.0-CANONICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL**  
**Status:** Authoritative Repository Technology Architecture Specification  
**Governing ADRs:** ADR-0002 (Zone 2 Language Compartmentalization Gate), ADR-0003 (Linux & BPF Toolchain), ADR-0004 (Contract Schemas), ADR-0005 (Cryptographic Primitives), ADR-0006 (IPC & Transport), ADR-0007 (Process Isolation), ADR-0014 (DAG Engine), ADR-0015 (eBPF LSM Fast Paths).

---

## 1. Architectural Overview & Technology Matrix

K-ARGUS is an enterprise-grade, zero-trust distributed security mesh engineered for sub-10ms kernel-to-containment latency. The codebase is organized into four strictly segregated trust zones (Zones 0 through 3), operating across a unified technology stack:

```text
┌────────────────────────────────────────────────────────────────────────────────────────────────────────┐
│                                 K-ARGUS SYSTEM ARCHITECTURE & TECH STACK                               │
├────────────────────────────────────────────────────────────────────────────────────────────────────────┤
│                                                                                                        │
│   ZONE 0: KERNEL / eBPF                                                                                │
│   Language: C99 / Clang BPF CO-RE | Kernel: Linux >= 5.15 LTS (Ubuntu 24.04 / Kernel 6.8)              │
│   Tech: bpf_lsm hooks, BPF_MAP_TYPE_RINGBUF, BTF, Per-CPU drop counters                                │
│   Path: kernel/bpf/                                                                                    │
│                                      │                                                                 │
│                                      ▼ (Lock-Free Ring Buffer, L_obs <= 5 μs)                          │
│                                                                                                        │
│   ZONE 1: OBSERVATION BROKER (Ingress Daemon)                                                          │
│   Language: Rust 1.84+ (Async Tokio) | UID: 10001 (CAP_BPF only)                                       │
│   Tech: Aya / libbpf-rs, in-toto DSSE, Ed25519 (ring), BLAKE3, Protobuf (prost)                        │
│   Path: crates/kargus-ebpf, crates/kargus-obs                                                          │
│                                      │                                                                 │
│                                      ▼ (Mutual TLS 1.3 / Length-Delimited Protobuf, L_dist <= 2 ms)    │
│                                                                                                        │
│   ZONE 2: ANALYTICAL ASSESSMENT ENGINE (Epistemic State & DAG)                                         │
│   Language: C++20 (services/kargus-assess) or Pure Rust 1.84+ (ADR-0002)                               │
│   Tech: Boost.Graph / petgraph, N_eff Independence Fusion (T1), Eigen, ASan/UBSan                      │
│   Path: services/kargus-assess / crates/kargus-assess                                                  │
│                                      │                                                                 │
│                                      ▼ (ActionProposal Object — ZERO Execution Authority)              │
│                                                                                                        │
│   ZONE 3A: CAPABILITY AUTHORITY SERVICE                                                                │
│   Language: Rust 1.84+ | UID: 10002                                                                    │
│   Tech: 10-Tuple Capability Minting, Policy Evaluator, Ed25519 signing (L_auth <= 500 μs)              │
│   Path: crates/kargus-auth                                                                             │
│                                      │                                                                 │
│                                      ▼ (Scoped Capability Token: TTL <= 500 ms, Nonce)                 │
│                                                                                                        │
│   ZONE 3E: TARGET PEP (Policy Enforcement Point)                                                       │
│   Language: Rust 1.84+ | UID: 10003                                                                    │
│   Tech: 10-Point Admission Gate (Φ_admit), Linux cgroup v2 (cgroup.freeze), Rollback Sagas (L_act <= 2ms) │
│   Path: crates/kargus-pep                                                                              │
│                                                                                                        │
└────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Granular Technology Breakdown by Component

### 2.1 Zone 0: In-Kernel Datapath
* **Where It Lives:** [`kernel/bpf/`](file:///Users/arpit/projects/k-mesh/kernel/bpf/)
* **Language:** **C (C99 with GNU Extensions for BPF)**
* **Compiler / Toolchain:** Clang / LLVM 18+, `llvm-strip`, `bpftool`, Linux Kernel Headers.
* **Core Kernel Subsystems:**
  - **Linux Security Modules (LSM):** Direct kernel hook attachment via `bpf_lsm_bprm_check_security` (LSM syscall interception without ptrace overhead).
  - **Compile Once – Run Everywhere (CO-RE):** Utilizes `vmlinux.h` and BPF Type Format (BTF) for kernel version portability without runtime compiler dependencies.
  - **Lock-Free Ring Buffer:** `BPF_MAP_TYPE_RINGBUF` with zero-copy memory-mapped consumer interface.
  - **Telemetry Drop Counters:** `BPF_MAP_TYPE_PERCPU_ARRAY` tracking dropped kernel records under burst contention.
* **Constraints Enforced:**
  - Stack usage strictly $\le 512\text{ bytes}$ per program.
  - Zero unbounded loops (verifiable bounded execution).
  - Zero floating-point instructions.

---

### 2.2 Zone 1: Ingress Observation Broker
* **Where It Lives:** [`crates/kargus-ebpf`](file:///Users/arpit/projects/k-mesh/crates/kargus-ebpf/), [`crates/kargus-obs`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/)
* **Language:** **Rust (Edition 2021, Pinned Toolchain 1.84+)**
* **Frameworks & Crates:**
  | Crate / Library | Version | Purpose in Project |
  |---|---|---|
  | `aya` / `libbpf-rs` | `0.13` / `0.23` | BPF bytecode loader, map initialization, and zero-copy ring buffer poller |
  | `tokio` | `1.42` (`features = ["full"]`) | Asynchronous runtime for concurrent event ingestion and peer streaming |
  | `prost` / `prost-types` | `0.13` | High-performance Protocol Buffers v3 code generator and wire serializer |
  | `ring` / `ed25519-dalek` | `0.17` / `2.1` | Constant-time Ed25519 digital signature generation and verification |
  | `blake3` | `1.5` | Cryptographic hashing for 5-tuple process anchors and payload digests |
  | `thiserror` | `2.0` | Zero-overhead, strongly-typed internal domain errors |
  | `tracing` / `tracing-subscriber` | `0.3` | Structured, zero-alloc JSON logging with correlation IDs |
* **Privilege & Security Profile:**
  - Runs under dedicated service account (`UID 10001: kargus-obs`).
  - Dropped Linux capabilities: retains only `CAP_BPF` and `CAP_PERFMON`.
  - Service unit: [`deploy/systemd/kargus-obs.service`](file:///Users/arpit/projects/k-mesh/deploy/systemd/kargus-obs.service).

---

### 2.3 Zone 2: Analytical Assessment & DAG Engine
* **Where It Lives:** `services/kargus-assess/` (C++20 Variant) / [`crates/kargus-assess`](file:///Users/arpit/projects/k-mesh/crates/kargus-assess/) (Rust Variant)
* **Governing Decision:** **ADR-0002** (Language Compartmentalization Gate — C++20 Analytical Core)
* **Language & Standard:** **C++20 (`-std=c++20`)** (Clang 18+ / GCC 13+)
* **Build System:** **CMake 3.28+** with Ninja generator
* **Libraries & Toolchain:**
  | Library / Framework | Version / Standard | Purpose in Component |
  |---|---|---|
  | **Google Protocol Buffers C++** | `protobuf 25+` / `v3` | Fast wire serialization/deserialization over Unix domain socket IPC (`SOCK_SEQPACKET`) |
  | **Boost.Graph** / Adjacency DAG | `Boost 1.83+` / Custom STL | Directed Acyclic Graph (DAG) causal modeling, topological sort, Kahn's cycle detection |
  | **Eigen** / Dense Matrix math | `Eigen 3.4+` | Pairwise independence matrix calculations ($N_{\text{eff}}$ anti-collusion discounting) |
  | **libseccomp** | `2.5+` | Runtime enforcement of strict zero-privilege syscall filter |
  | **Google Test (`gtest`)** | `1.14+` | Unit testing and property testing for graph algorithms |
* **Sanitizers & Memory Safety Verification:**
  - **AddressSanitizer (ASan):** `-fsanitize=address` enabled on all debug and CI test builds to detect out-of-bounds access and use-after-free bugs.
  - **UndefinedBehaviorSanitizer (UBSan):** `-fsanitize=undefined` enforcing strict arithmetic and pointer validity.
  - **LeakSanitizer (LSan):** Validates zero memory leakage across long-running analytical loops.
* **Key Algorithmic Implementations:**
  - **Candidate Independence Model T1 ($N_{\text{eff}}$):** Pairwise dependence metrics $d_{ij} \in [0, 1]$, hierarchical clustering, and anti-collusion evidence discounting.
  - **Counterfactual Action Evaluation ($do(A)$):** Structural causal DAG surgery predicting SLA impact and security gain.
  - **Plan vs Apply Separation:** Strictly generates unprivileged `ActionProposalObject` (O4); contains **ZERO** execution code or OS mutation APIs.
* **Privilege & Security Profile:**
  - Runs under unprivileged user (`UID 65534: nobody`).
  - Strict Linux Seccomp filter ([`deploy/seccomp/kargus-assess.json`](file:///Users/arpit/projects/k-mesh/deploy/seccomp/kargus-assess.json)): blocks `execve`, `socket`, `bind`, `connect`, and all filesystem write syscalls.
  - Service unit: [`deploy/systemd/kargus-assess.service`](file:///Users/arpit/projects/k-mesh/deploy/systemd/kargus-assess.service).

---

### 2.4 Zone 3: Capability Authority & Target PEP
* **Where It Lives:** [`crates/kargus-auth`](file:///Users/arpit/projects/k-mesh/crates/kargus-auth/), [`crates/kargus-pep`](file:///Users/arpit/projects/k-mesh/crates/kargus-pep/)
* **Language:** **Rust (Edition 2021)**
* **Frameworks & Crates:**
  | Crate / Library | Version | Purpose in Project |
  |---|---|---|
  | `ring` | `0.17` | Capability token digital signing (Zone 3 Authority private key) |
  | `rand` / `getrandom` | `0.8` / `0.2` | Cryptographically secure pseudo-random number generator for capability nonces |
  | `nix` | `0.29` | Safe POSIX and Linux API bindings for cgroup and process verification |
* **Key Subsystems:**
  - **10-Tuple Capability Minting:** $\langle I, P, T, A, B, R, E, V, N, O \rangle$ with monotonic expiry $\le 500\text{ ms}$.
  - **10-Point Admission Gate ($\Phi_{\text{admit}}$):** Independent local verification of authority signature, lease expiry, nonce freshness, and TOCTOU state recheck.
  - **Cgroups v2 Actuator:** Direct atomic write of `"1"` to `/sys/fs/cgroup/<scope>/cgroup.freeze` for instant, non-destructive, sub-2ms containment.
* **Privilege Profile:**
  - Authority: `UID 10002: kargus-auth`.
  - Target PEP: `UID 10003: kargus-pep` with write permissions restricted strictly to `/sys/fs/cgroup/kargus/`.

---

### 2.5 Distributed Mesh Transport & Cryptographic Identity
* **Where It Lives:** [`proto/kargus/v1/`](file:///Users/arpit/projects/k-mesh/proto/kargus/v1/), [`crates/kargus-obs/src/transport/`](file:///Users/arpit/projects/k-mesh/crates/kargus-obs/src/transport/)
* **Languages & Wire Schemas:**
  - **Protocol Buffers v3 (`.proto`):** Canonical, language-neutral data contracts:
    * `common.proto`: 5-tuple process anchor and identity definitions.
    * `observation.proto`: Raw kernel observation wire format.
    * `evidence.proto`: in-toto Dead Simple Signing Envelope (DSSE) schema.
    * `proposal.proto`: Analytic consequence proposals.
    * `capability.proto`: 10-Tuple capability tokens.
  - **Transport Security:** Mutual TLS 1.3 (`rustls` + `tokio-rustls`).
  - **Identity Standard:** SPIFFE / SPIRE compatible ephemeral X.509 SVIDs with automated key rotation.
  - **Wire Format:** Length-delimited Protocol Buffer frames over streaming mTLS sockets.

---

### 2.6 Operator CLI & Inspection Tools
* **Where It Lives:** [`crates/kargus-cli`](file:///Users/arpit/projects/k-mesh/crates/kargus-cli/)
* **Language:** **Rust (Edition 2021)**
* **Frameworks & Crates:**
  | Crate / Library | Version | Purpose in Project |
  |---|---|---|
  | `clap` | `4.5` (`derive`) | Command-line argument parsing and subcommands |
  | `tabled` | `0.17` | Formatted ASCII terminal tables for zone inspection and telemetry |
  | `colored` | `2.2` | ANSI terminal styling and status badges |
* **CLI Surface:**
  - `kargus status`: Inspects all 4 zones, eBPF LSM hook status, and drop counters.
  - `kargus trace <event-id>`: End-to-end audit trace from kernel hook to cgroup freeze.
  - `kargus testbed spawn-workloads`: Provisions victim and benign sibling containers.
  - `kargus testbed inject-attack`: Triggers synthetic privilege escalation exploit.
  - `kargus testbed partition`: Simulates network severance and verifies fail-closed invariants.

---

### 2.7 Verification, Testbed & Research Tooling
* **Where It Lives:** [`tools/`](file:///Users/arpit/projects/k-mesh/tools/), [`testbed/`](file:///Users/arpit/projects/k-mesh/testbed/)
* **Languages:** **Python 3.10+ & POSIX Bash**
* **Frameworks & Tooling:**
  - **Verification Suite:** [`tools/verify_project.py`](file:///Users/arpit/projects/k-mesh/tools/verify_project.py) (8-stage automated repository integrity auditor).
  - **Research Run Recorder:** [`tools/p13_recorder/`](file:///Users/arpit/projects/k-mesh/tools/p13_recorder/) (USENIX empirical trial recorder with SHA-256 manifests and oracle verification).
  - **Network Namespace Harness:** [`testbed/netns/`](file:///Users/arpit/projects/k-mesh/testbed/netns/) using Linux `iproute2` (`ip netns`, `ip link`, `veth`) and `tc` / `netem` for network latency and packet loss simulation.
  - **macOS Virtualization:** [`testbed/lima/kargus-vm.yaml`](file:///Users/arpit/projects/k-mesh/testbed/lima/kargus-vm.yaml) using Lima (Apple `Virtualization.framework` + `virtiofs` running Ubuntu 24.04 LTS ARM64).

---

## 3. Technology Selection Rationales (Why These Choices?)

| Technology Chosen | Considered Alternatives | Why the Selection Was Made |
|---|---|---|
| **Rust 1.84+ (Userspace: Zones 1, 3, CLI)** | C++, Go | **Zero GC pauses** (Go’s garbage collector causes latency jitter that violates the $L_{E2E} \le 10\text{ ms}$ budget). **Memory safety** on all privileged boundaries (Zones 1, 3A, 3E). |
| **C++20 (Zone 2 Analytical Core)** | Pure Rust | **Architectural Compartmentalization & Adversarial Research (ADR-0002)**. Isolates complex DAG algorithms and matrix independence solvers inside a zero-privilege jail (`nobody`, zero caps, seccomp). Empirically proves that even an arbitrary RCE in the analytical engine cannot escalate privileges or forge capability tokens. |
| **C99 / Clang CO-RE (eBPF)** | Rust (`aya-bpf`) | Upstream Linux kernel verifier compatibility. C with `vmlinux.h` is the industry standard for Tetragon and Cilium; maximally portable across Linux 5.15+ LTS distributions. |
| **DSSE + Ed25519 + BLAKE3** | JWT, JSON Web Signatures (JWS) | **No canonicalization malleability**. JWS/JWT has severe JSON whitespace/float signature malleability flaws. In-toto DSSE signs pre-authenticated byte strings (`PAE`). BLAKE3 is 5x faster than SHA-256. |
| **cgroup v2 Freeze** | `SIGKILL`, iptables DROP | **Reversible containment with sub-2ms recovery**. Freezing a cgroup pauses execution without killing processes or losing memory state (ADR-0024). Can be thawed in $<2\text{ ms}$ if an alert is cleared. |
| **Protocol Buffers v3** | JSON, MessagePack | Strongly typed, versioned wire schemas with backward/forward field compatibility. Zero dynamic string parsing overhead in hot datapath. |
| **mTLS 1.3 (`rustls`)** | OpenSSL, WireGuard | `rustls` is 100% memory-safe Rust with zero historical buffer overflow vulnerabilities. Native integration into Tokio async event loops. |
| **Lima (macOS Virtualization)** | Docker Desktop, UTM GUI | Headless, terminal-driven, starts in 5 seconds. Uses native Apple `Virtualization.framework` and `virtiofs` for zero-copy file sharing between macOS host and Linux kernel. |

---

## 4. Complete Technology Map by Directory

```text
k-mesh/
├── kernel/bpf/                      <- [C99 / Clang BPF CO-RE]
│   ├── include/                     <- Linux BPF C headers (kargus_process_anchor.h)
│   └── src/                         <- In-kernel LSM hooks (kargus_lsm_exec.bpf.c)
├── proto/kargus/v1/                 <- [Protocol Buffers v3]
│   ├── common.proto                 <- 5-tuple process anchor schemas
│   ├── observation.proto            <- Normalized event schema
│   ├── evidence.proto               <- DSSE in-toto envelope schema
│   ├── proposal.proto               <- Consequence action proposal schema
│   └── capability.proto             <- 10-tuple capability token schema
├── services/                        <- [C++20 Analytical Services (ADR-0002)]
│   └── kargus-assess/               <- CMake 3.28+ C++20 Analytical Engine (Boost.Graph, Eigen, Protobuf)
├── crates/                          <- [Rust 1.84+ Workspace]
│   ├── kargus-common/               <- Shared types, BLAKE3, DSSE Ed25519 pre-auth encoder
│   ├── kargus-ebpf/                 <- Aya / libbpf-rs BPF loader & ring buffer reader
│   ├── kargus-obs/                  <- Ingress observation broker, Protobuf normalizer, mTLS transport
│   ├── kargus-assess/               <- petgraph DAG engine, N_eff independence fusion (Rust variant)
│   ├── kargus-auth/                 <- 10-Tuple capability minting authority, policy evaluation
│   ├── kargus-pep/                  <- 10-Point admission gate (Φ_admit), cgroup v2 freeze actuator
│   └── kargus-cli/                  <- clap-based operator management CLI
├── deploy/                          <- [Linux Production Deployment]
│   ├── systemd/                     <- Linux systemd unit files with capability drops
│   └── seccomp/                     <- Linux Seccomp JSON filter profiles
├── testbed/                         <- [Testing & Multi-Node Simulation]
│   ├── netns/                       <- POSIX Bash + Linux iproute2 (ip netns, veth, tc/netem)
│   └── lima/                        <- Lima YAML config (Apple Virtualization.framework, Ubuntu 24.04)
└── tools/                           <- [Validation & Research Recording]
    ├── verify_project.py            <- Python 3.10+ 8-stage repository integrity validator
    └── p13_recorder/                <- Python 3.10+ empirical research run recorder & test suite
```
