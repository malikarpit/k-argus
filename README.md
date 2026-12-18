<div align="center">

# K-ARGUS

**Four-zone Linux eBPF LSM runtime security mesh and capability-bounded containment engine — built in Rust, C++20, and C.**

[![CI](https://github.com/malikarpit/k-argus/actions/workflows/ci.yml/badge.svg)](https://github.com/malikarpit/k-argus/actions/workflows/ci.yml)
[![Security Audit](https://github.com/malikarpit/k-argus/actions/workflows/security.yml/badge.svg)](https://github.com/malikarpit/k-argus/actions/workflows/security.yml)
[![Interactive Lab & Console](https://github.com/malikarpit/k-argus/actions/workflows/pages.yml/badge.svg)](https://malikarpit.github.io/k-argus/)
[![Release](https://img.shields.io/github/v/release/malikarpit/k-argus?color=38bdf8)](https://github.com/malikarpit/k-argus/releases/tag/v0.1.0)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green.svg)](LICENSE)
[![Rust 1.78+](https://img.shields.io/badge/rust-1.78%2B-orange.svg)](Cargo.toml)
[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](services/kargus-assess/CMakeLists.txt)
[![Linux eBPF LSM](https://img.shields.io/badge/kernel-Linux%20eBPF%20LSM-informational.svg)](kernel/bpf/README.md)

<br />

**[Interactive Architecture Lab & Simulator](https://malikarpit.github.io/k-argus/)** &nbsp;&bull;&nbsp; **[Live Operator Console](https://malikarpit.github.io/k-argus/console/)** &nbsp;&bull;&nbsp; **[Architecture](#architecture--four-zone-trust-boundaries)** &nbsp;&bull;&nbsp; **[Benchmarks](#measured-benchmarks--verification-results)** &nbsp;&bull;&nbsp; **[Threat Model](#threat-model--honest-platform-scope)** &nbsp;&bull;&nbsp; **[Quick Start](#quick-start)** &nbsp;&bull;&nbsp; **[Docs](docs/README.md)**

</div>

---

## Why K-ARGUS?

Most host security agents collapse kernel observation, threat scoring, and process/network enforcement into a single privileged daemon. A false positive, spoofed telemetry stream, or parser bug inside that daemon can freeze healthy workloads or expand privileged execution authority.

**K-ARGUS** enforces strict cryptographic separation across **four isolated OS trust zones**:

$$\text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution}$$

| Dimension | Traditional Single-Daemon EDR | K-ARGUS Four-Zone Architecture |
| :--- | :--- | :--- |
| **Analyzer Compromise** | Compromised detector holds root actuation privileges | **Zone 2 (`kargus-assess`) is unprivileged** with zero kernel/cgroup sockets; emits zero-authority proposals (`O4`) |
| **Process Identity** | Naked PID matching vulnerable to rapid PID recycling | **56-byte 5-tuple kernel anchor** (`boot_uuid`, `cgroup_v2_ino`, `pidfd_birth_nsec`, `host_pid`, `mnt_ns_id`) |
| **Cross-Node Evidence** | Trusted TLS transport conflated with trusted payload | **Ed25519 DSSE + BLAKE3** envelopes over SPIFFE mTLS 1.3 with bounded multisig fan-out (`<= 8`) |
| **Enforcement Safety** | Direct kill/freeze commands from central server | **Leased, nonce-bound capabilities (`O5`)** independently re-verified by target-local **PEP `Φ_admit` veto gate** |

### Key Verified Highlights

- **5 / 5 GitHub Actions CI jobs green** across Rust, C++20, C eBPF ABI, Node/Python Display Unit, and Canonical Verifier
- **1,151** Rust tests passing across **16** workspace crates (`cargo fmt` + `cargo clippy -- -D warnings` clean)
- **119 / 119** C++20 Zone 2 assessment core CTest suites + **6 / 6** daemon integration tests passing
- **223.35 µs/call** DSSE Ed25519 cross-ABI verification (OpenSSL 3.x ↔ `ed25519-dalek`) with **0 hot-path heap allocations** and **0 KB RSS delta** over 2,500 burst calls
- **640-byte** zero-false-sharing Zone 0 kernel ring buffer record (`10 × 64B` cache lines, verified by `7/7` compile-time `_Static_assert` checks)

---

## Live Interactive Lab & Operator Console

Explore K-ARGUS directly in your browser (zero install, zero external runtime dependencies):

- **[Interactive Architecture Lab → malikarpit.github.io/k-argus](https://malikarpit.github.io/k-argus/):** Play through **4 live adversarial containment vs. fail-closed veto scenarios** (`O1 → O6`), inspect exact cryptographic wire payloads at every zone boundary, and explore the **64-byte cache-line `kargus_event_record` ABI byte-grid**.
- **[Full Operator Console (`Display_unit`) → malikarpit.github.io/k-argus/console/](https://malikarpit.github.io/k-argus/console/):** Inspect the 10-node Cell-07 cryptographic peering topology, scrub the 6-minute forensic timeline, and compare **ADMITTED** vs. **PEP VETO** branches.

<table>
  <tr>
    <td width="50%">
      <a href="https://malikarpit.github.io/k-argus/console/">
        <img src="Display_unit/dashboard_dark.png" alt="K-ARGUS Operator Console dark mode showing Cell-07 cryptographic peering topology" />
      </a>
      <p align="center"><sub><b>Operator Console (Dark Mode)</b> — Cell-07 peering atlas, local evidence limits &amp; forensic timeline</sub></p>
    </td>
    <td width="50%">
      <a href="https://malikarpit.github.io/k-argus/console/">
        <img src="Display_unit/trace_theater_light.png" alt="K-ARGUS Trace Theater showing signed evidence hops across trust zones" />
      </a>
      <p align="center"><sub><b>Trace Theater (Light Mode)</b> — Step-by-step signed evidence relay &amp; local trust-boundary audit</sub></p>
    </td>
  </tr>
</table>

---

## Architecture & Four-Zone Trust Boundaries

Single-component compromise must never expand privileged action authority. Zone 2 (`services/kargus-assess`) runs unprivileged and emits pure analytical proposals ($O_4$) carrying **zero execution authority**; Zone 3E (`kargus-pep`) independently verifies every capability token ($\Phi_{\text{admit}}$) immediately before actuation.

```mermaid
flowchart LR
    subgraph Z0["Zone 0: Linux Kernel"]
        direction TB
        BPF["eBPF LSM & XDP Probes<br/>kernel/bpf/<br/>64B Cache-Line Ring Buffer"]
    end

    subgraph Z1["Zone 1: Observation & Mesh"]
        direction TB
        OBS["kargus-obs · kargus-mesh<br/>5-Tuple Process Anchor<br/>DSSE Ed25519 + BLAKE3<br/>SPIFFE mTLS 1.3"]
    end

    subgraph Z2["Zone 2: Unprivileged Assessor"]
        direction TB
        ASSESS["services/kargus-assess (C++20)<br/>Causal DAG & CRDT State<br/>Counterfactual Evaluation<br/>ZERO Execution Authority"]
    end

    subgraph Z3A["Zone 3A: Policy Authority"]
        direction TB
        AUTH["kargus-auth<br/>Independent Policy Check<br/>Scoped Capability Minting<br/>Lease · Nonce · Blast Cap"]
    end

    subgraph Z3E["Zone 3E: Target PEP"]
        direction TB
        PEP["kargus-pep<br/>Admission Gate Phi_admit<br/>cgroup v2 / LSM / XDP<br/>BLAKE3 Audit Chain"]
    end

    BPF -- "O1 Raw Event" --> OBS
    OBS -- "O2 Signed DSSE" --> ASSESS
    ASSESS -- "O4 Proposal + CC_A" --> AUTH
    AUTH -- "O5 Capability Token" --> PEP
    PEP -. "O6 Sealed Audit" .-> OBS

    classDef z0 fill:#3b1219,stroke:#f87171,stroke-width:2px,color:#fecaca
    classDef z1 fill:#1e1b4b,stroke:#818cf8,stroke-width:2px,color:#e0e7ff
    classDef z2 fill:#064e3b,stroke:#34d399,stroke-width:2px,color:#d1fae5
    classDef z3a fill:#451a03,stroke:#f59e0b,stroke-width:2px,color:#fef3c7
    classDef z3e fill:#0c4a6e,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe

    class BPF z0
    class OBS z1
    class ASSESS z2
    class AUTH z3a
    class PEP z3e
```

### Cryptographic Object Pipeline ($O_1 \to O_6$)

```mermaid
flowchart LR
    O1["O1 Observation<br/>5-Tuple ProcessAnchor<br/>512B Modality Payload"]
    O2["O2 Signed Evidence<br/>DSSE Ed25519 Envelope<br/>BLAKE3 Content Digest"]
    O4["O4 Action Proposal<br/>Consequence Certificate<br/>No Execution Privilege"]
    O5["O5 Capability Token<br/>Scoped Target + Lease<br/>Anti-Replay Nonce"]
    O6["O6 Audit Record<br/>Post-Actuation Proof<br/>BLAKE3 Hash Chain"]

    O1 --> O2 --> O4 --> O5 --> O6

    classDef obj1 fill:#1e293b,stroke:#94a3b8,stroke-width:1.5px,color:#f1f5f9
    classDef obj2 fill:#1e1b4b,stroke:#818cf8,stroke-width:1.5px,color:#e0e7ff
    classDef obj4 fill:#064e3b,stroke:#34d399,stroke-width:1.5px,color:#d1fae5
    classDef obj5 fill:#451a03,stroke:#f59e0b,stroke-width:1.5px,color:#fef3c7
    classDef obj6 fill:#0c4a6e,stroke:#38bdf8,stroke-width:2px,color:#e0f2fe

    class O1 obj1
    class O2 obj2
    class O4 obj4
    class O5 obj5
    class O6 obj6
```

### Zone-to-Codebase Privilege Map

| Zone | Components | Language | Privilege Boundary | If Compromised |
| :--- | :--- | :---: | :--- | :--- |
| **Zone 0** | [`kernel/bpf/`](kernel/bpf/README.md), [`crates/kargus-ebpf/`](crates/kargus-ebpf/), [`crates/kargus-loader/`](crates/kargus-loader/) | C / Rust | Ring-0 eBPF LSM/XDP probes (`CAP_BPF` loader) | Explicit non-goal (requires kernel boot integrity) |
| **Zone 1** | [`crates/kargus-obs/`](crates/kargus-obs/), [`crates/kargus-mesh/`](crates/kargus-mesh/) | Rust | Unprivileged observation & mTLS relay | Can emit false evidence only; cannot mint capabilities or actuate |
| **Zone 2** | [`services/kargus-assess/`](services/kargus-assess/), [`crates/kargus-assess/`](crates/kargus-assess/) | C++20 / Rust | Unprivileged sandboxed assessor | Zero actuation sockets; forged proposals rejected by Zone 3A |
| **Zone 3A** | [`crates/kargus-auth/`](crates/kargus-auth/), [`crates/kargus-crypto/`](crates/kargus-crypto/) | Rust | Isolated policy authority (no host execution) | Target-local PEP still enforces blast-radius & essential-service veto |
| **Zone 3E** | [`crates/kargus-pep/`](crates/kargus-pep/) | Rust | Scoped target actuator (`cgroup.freeze`, XDP LPM) | Blast-capped to local host; every action sealed in BLAKE3 WAL |
| **Console** | [`site/`](site/), [`Display_unit/`](Display_unit/README.md) | HTML/JS/Py | Strictly read-only browser UI | Zero signing keys, zero actuation APIs, zero kernel socket access |

---

## Measured Benchmarks & Verification Results

All measurements below were captured locally with release builds (`clang++`, `rustc`, `Python 3.14`, `Node 20+`) and verified continuously in GitHub Actions:

### 1. Measured Runtime & Memory Microbenchmarks

| Benchmark / Binary | Workload | Measured Result | Memory / Allocation Behavior |
| :--- | :--- | :--- | :--- |
| `kargus_d07_adversarial_stress` (C++20 ↔ Rust C ABI) | 2,500 DSSE Ed25519 verifications (OpenSSL 3.x ↔ `ed25519-dalek`) | **558.38 ms total** (**223.35 µs/call**, ~4,477/sec) | **0** hot-path heap allocations across 100 calls; RSS `14,448 KB → 14,448 KB` (**0 KB delta**) |
| `kargus_f7_adversarial_stress` (C++20 Window Pool) | 1,000-event sustained analytical stream + expiry prune | **374 ms total** (**2,673.8 events/sec**) | **0** leaked slots; **0 bytes** retained after window prune |
| `make test-bpf-layout` (Zone 0 Kernel ABI) | Static `sizeof` / `offsetof` verification | **7 / 7 passed (100%)** | `kargus_process_anchor_raw` = **56 B**, `kargus_event_record` = **640 B** (`anchor` @ offset **64**, `payload` @ offset **128**) |

### 2. Automated Verification Suite Summary

| Subsystem | Command | Observed Result |
| :--- | :--- | :--- |
| **Rust Workspace (16 crates)** | `cargo test --workspace` + `fmt` + `clippy -- -D warnings` | **1,151 tests passed**, 0 warnings |
| **C++20 Assessment Core** | `ctest --test-dir services/kargus-assess/build --output-on-failure` | **119 / 119 suites passed (100%)** |
| **C++20 Daemon Integration** | `pytest services/kargus-assess/tests` | **6 / 6 passed** |
| **Zone 0 BPF Struct Layout** | `make test-bpf-layout` | **7 / 7 passed (100%)** |
| **Display Unit (Node + Backend)** | `npm test && npm run check` + `pytest Display_unit/backend/tests` | **124 passed** (0 failed, 15 archive-only skipped) + **31 backend passed** + `SHA256SUMS.txt` OK |
| **Canonical Verifier & Crypto** | `python3 tools/verify_project.py` + `tools/p13_recorder` | **All 8 stages passed**, **61 / 61** P13 crypto tests, secret/telemetry quarantine clean |

<details>
<summary><b>Inspect Sample <code>make demo</code> &amp; CLI Topology Output</b></summary>

```text
$ cargo run -q -p kargus-cli -- version
kargus-cli v0.1.0
Architecture: Zero-Trust Defense Mesh (ADR-0001 to ADR-0026)
Provenance: Signed SLSA v1.0 Provenance

$ cargo run -q -p kargus-cli -- status
================================================================================
  K-ARGUS System IPC & Trust Zone Topology Status (v0.1.0)
================================================================================
  [OFFLINE] Observation Broker       Zone 1 Ingress         /run/kargus-obs/events.sock
  [OFFLINE] Assessor DAG Ingress     Zone 2 Analytics (C++) /run/kargus-assess/obs.sock
  [OFFLINE] Authority Proposal       Zone 3A Auth           /run/kargus-auth/proposals.sock
  [OFFLINE] Target PEP Actuator      Zone 3E Target PEP     /run/kargus/pep.sock
  [OFFLINE] Privileged Loader        Zone 0 Loader          /run/kargus/loader.sock
```

</details>

---

## Threat Model & Honest Platform Scope

| Threat / Scenario | K-ARGUS Guarantee |
| :--- | :--- |
| **Compromised Zone 2 analyzer / spoofed proposal** | **Defended:** Zone 2 runs unprivileged with zero actuation sockets; Zone 3A (`kargus-auth`) and Zone 3E (`kargus-pep`) independently re-verify policy, leases, nonces, and blast-radius bounds. |
| **Cross-node DSSE tampering, replay, or multisig DoS** | **Defended:** Fail-closed Ed25519 + BLAKE3 verification, crash-safe `SlidingBitmaskReplayTracker`, strict single-URI SPIFFE SAN validation, and bounded signature fan-out (`>8` signatures rejected in $O(1)$). |
| **Unbounded state / memory exhaustion in assessor** | **Defended:** Bounded analytical window pools, deterministic target/byte saturation rejection before WAL writes, and bounded LRU eviction. |
| **Essential-service self-DoS / stale cluster topology** | **Defended:** Zone 3E target-local PEP (`Φ_admit`) independently vetoes freezes targeting essential services or exceeding local blast-radius caps, even for valid Authority tokens. |
| **Already-compromised host kernel (ring-0 rootkit)** | **Explicit Non-Goal:** Live eBPF LSM enforcement assumes kernel integrity at boot (pair with Secure Boot / IMA / TPM attestation). |

**Platform Scope:** All Rust crates, C++20 assessment tests, portable Zone 0 BPF struct alignment tests, Python verifiers, the interactive `site/` lab, and the `Display_unit` console build and pass on **Linux and macOS**. Live eBPF LSM/XDP program compilation and kernel attachment require **Linux `>= 5.15`** with `CONFIG_BPF_LSM=y`, `CONFIG_DEBUG_INFO_BTF=y`, and `libbpf-dev`.

---

## Repository Layout

| Path | Contents |
| :--- | :--- |
| [`crates/`](crates/) | 12 core Rust crates (`kargus-common`, `kargus-protocol`, `kargus-crypto`, `kargus-ebpf`, `kargus-loader`, `kargus-obs`, `kargus-mesh`, `kargus-assess`, `kargus-auth`, `kargus-pep`, `kargus-cli`, `kargus-benchmark`) |
| [`services/kargus-assess/`](services/kargus-assess/) | Zone 2 C++20 causal DAG, paraconsistent state, counterfactual evaluator, durable receiver, and 119 CTest suites |
| [`kernel/bpf/`](kernel/bpf/) | Zone 0 Linux eBPF LSM (`bprm_check_security`, `socket_connect`), XDP dual-stack LPM headers, and cache-line alignment tests |
| [`proto/kargus/v1/`](proto/kargus/v1/) & [`contracts/`](contracts/) | Versioned Protobuf v3 wire contracts (`O1`–`O6`) and cross-language DSSE test fixtures |
| [`site/`](site/) & [`Display_unit/`](Display_unit/README.md) | Interactive Architecture Lab (`site/`) + zero-dependency Visual Operator Console (`Display_unit/`) |
| [`testbed/`](testbed/) & [`scripts/`](scripts/) | Chaos, fault-injection, network-namespace (`netns`), Lima VM harnesses, and `scripts/demo.sh` |
| [`deploy/`](deploy/) & [`package/`](package/) | Hardened `systemd` service units, seccomp filters, and Debian/RPM packaging specs |
| [`docs/`](docs/README.md) & [`specs/`](specs/engineering-blueprint/03_DECISION_REGISTER.md) | Curated guides, requirements, engineering solutions (`SOL-01`..`05`), verification reports, 27 ADRs, and formal problem specs (`P1`–`P13`) |

---

## Quick Start

```bash
git clone https://github.com/malikarpit/k-argus.git
cd k-argus

# 0. One-command 60-second showcase demo (CLI + BPF ABI + key rotation + PEP)
make demo

# 1. Rust workspace (16 crates, 1,151 tests)
cargo test --workspace

# 2. C++20 Zone 2 assessment core (119 CTest suites)
cargo build --release -p kargus-crypto
cmake -S services/kargus-assess -B services/kargus-assess/build -DCMAKE_BUILD_TYPE=Release
cmake --build services/kargus-assess/build -j
ctest --test-dir services/kargus-assess/build --output-on-failure

# 3. Zone 0 BPF struct alignment tests
make test-bpf-layout

# 4. Operator console tests & canonical verifier
(cd Display_unit/app && npm test && npm run check)
python3 tools/verify_project.py
```

See [`docs/getting-started/quickstart.md`](docs/getting-started/quickstart.md) and [`docs/README.md`](docs/README.md) for full build instructions, Linux VM workflows, and protocol references.

---

## Security, Contributing & License

- **Security:** See [`SECURITY.md`](SECURITY.md) to report vulnerabilities privately via GitHub Security Advisories.
- **Contributing:** See [`CONTRIBUTING.md`](CONTRIBUTING.md), [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md), and [`SUPPORT.md`](SUPPORT.md).
- **License:** Released under the [Apache License 2.0](LICENSE).
