# Solution 05: Standalone Daemons Wiring & Unix Domain Socket Lifecycle

**ID:** `SOL-05`  
**Classification:** Daemon Architecture & Process Boundary Operationalization  
**Owner Subsystems:** 
- Zone 3A Authority (`kargus-auth`)
- Zone 3E Target PEP (`kargus-pep`)
**Governing Documents & ADRs:**
- ADR-0006: Local Inter-Process Communication (Unix Domain Sockets)
- ADR-0007: Operating System Process Topology & Zone Isolation
- ADR-0015: Sidecar-Free Node Daemon & In-Kernel LSM Interception
- ADR-0020: Target PEP Absolute Sovereignty & Admission Gate $\Phi_{\text{admit}}$
- ADR-0024: Reversible Containment Priority (`cgroup.freeze`)

---

## 1. Problem Statement & Operational Gap

In MVP-1 / MVP-2 development:
1. `crates/kargus-auth/src/main.rs` was a minimal 6-line stub printing a banner and exiting immediately. Zone 3A could not run as an independent daemon or serve capability minting requests over local IPC.
2. `crates/kargus-pep/src/main.rs` initialized the pipeline data structures but terminated immediately without binding a listening socket, accepting IPC requests, or handling termination signals.
3. Neither binary provided CLI parameter parsing (`--help`, `--socket-path`, `--key-file`, `--cgroup-root`, `--daemon`), preventing real end-to-end integration tests between Zone 1 (`kargus-obs`), Zone 2 (`kargus-assess`), Zone 3A (`kargus-auth`), and Zone 3E (`kargus-pep`) without unit-test harness wrappers.

---

## 2. Engineered Architecture & Specifications

### 2.1 Zone 3A Capability Authority Daemon (`kargus-auth`)
- **Process Identity:** UID 10002 (`kargus-auth`), zero ambient authority.
- **Responsibilities:**
  - Secure Key Initialization: Load Ed25519 signing key via `--key-file` with 0600 permission checks, or generate ephemeral OS CSPRNG key with audit warning.
  - CLI Interface:
    - `-h`, `--help`: Comprehensive usage and security invariant documentation.
    - `--key-file <PATH>`: Path to Ed25519 private key seed (32 raw bytes or hex-encoded).
    - `--socket-path <PATH>`: Unix domain socket path (default `/tmp/kargus-auth.sock`).
    - `--daemon`: Run persistent IPC listener loop.
  - IPC Server Protocol:
    - Standard Unix Domain Stream Socket (`AF_UNIX`, `SOCK_STREAM`).
    - Length-delimited protobuf request/response framing (4-byte big-endian length prefix).
    - Accepts `ActionProposalObject`, validates policy rules, generates `CapabilityToken`, signs DSSE envelope, and returns signed token.
  - Signal Handling:
    - Traps `SIGINT` and `SIGTERM` via `libc::signal` / atomic flag.
    - Gracefully shuts down, drains active requests, and unlinks socket path.

### 2.2 Zone 3E Target PEP Daemon (`kargus-pep`)
- **Process Identity:** UID 10003 (`kargus-pep`), `CAP_SYS_ADMIN` or privileged eBPF attachment for kernel actuators.
- **Responsibilities:**
  - Pipeline Initialization:
    - `ConflictDomainLockTable`: Monotonic fencing and per-cgroup exclusion locks.
    - `DeduplicationStore`: LRU dedup with Class I/II/III replay rejection.
    - `AuditLogger`: Tamper-evident hash-chained audit log emitter.
    - `BpfLsmActuator`: In-kernel eBPF LSM fast-path hook enforcer.
    - `TargetPepPipeline`: Full 6-stage containment coordinator.
  - CLI Interface:
    - `-h`, `--help`: Complete usage, admission gate $\Phi_{\text{admit}}$ summary, and invariants.
    - `--socket-path <PATH>`: Unix domain socket path (default `/tmp/kargus-pep.sock`).
    - `--cgroup-root <PATH>`: Cgroup v2 unified mount path (default `/sys/fs/cgroup`).
    - `--auth-pubkey <HEX>`: 32-byte hex-encoded Ed25519 verifying key of Zone 3A authority.
    - `--daemon`: Run persistent socket listener loop.
  - IPC Server Protocol:
    - Length-delimited protobuf / JSON envelope containing capability token, presenter proof of possession (DPoP), and target context.
    - Evaluates 10-point admission gate ($\Phi_1$ through $\Phi_{10}$).
    - Atomically pins target pidfd and verifies procfs attributes (starttime ticks, mount ns ino).
    - Executes containment (`cgroup.freeze` / LSM denial).
    - Emits immutable audit record and returns execution outcome receipt.
  - Lifecycle:
    - Clean signal trap and socket unlink on termination.

---

## 3. Implementation Plan
1. Implement full daemon runtime in `crates/kargus-auth/src/main.rs`.
2. Implement full daemon runtime in `crates/kargus-pep/src/main.rs`.
3. Validate compilation on both macOS and inside the Linux VM (`cargo check --bins`).
4. Validate `--help` and CLI execution inside Lima VM.
