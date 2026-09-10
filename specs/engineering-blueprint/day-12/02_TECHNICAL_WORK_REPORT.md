# Day 12: Technical Work Report — Adversarial Component Testbed (`kargus-chaos`), Independent Oracle, Cryptographic Run Ledger, and Campaign Instrumentation

**Document Version:** `2.2.0-CANONICAL-TECHNICAL`  
**Classification:** 🔒 **PROPRIETARY & CONFIDENTIAL** — K-ARGUS Engineering Blueprint  
**Status:** Canonical Implementation Architecture for Phase `ENG-12` (Maturity Increment `Post-MVP: Research & Release`)  
**Principal Architect & Engineering Lead:** **Arpit**  
**Target Crates & Components:**  
- `testbed/chaos/` (`kargus-chaos`) — Dedicated Adversarial Fault Injection Daemon & Surface Injectors  
- `tools/oracle/` (`kargus-oracle`) — Out-of-Band Independent Verification Oracle & Kernel Observer  
- `tools/p13_recorder/` — Canonical Cryptographic Research Run Recorder & Hash-Chained Manifest Engine  
- `contracts/protobuf/kargus/v1/experiment.proto` — Wire Contracts for Injection Stimuli, Oracle Telemetry & Manifests  
- `crates/kargus-common` — Shared Experiment Enums, Observable Vectors, and Verification Primitives  
- `crates/kargus-pep` — Target Sovereignty Enforcement Point & Admission Gate ($\Phi_{\text{admit}}$) Under Test  
- `crates/kargus-auth` — Authorization Engine & Capability Minter Under Test  
- `services/kargus-assess` — Causal DAG Engine & Topological Consequence Evaluator Under Test  

---

## 1. Executive Technical Summary & Architecture Overview

Phase `ENG-12` delivers the concrete technical infrastructure for executing **Problem 10 (Adversarial Component Testing)**. It implements an isolated, reproducible adversarial evaluation testbed that deliberately compromises internal K-ARGUS subsystems and empirically proves that no compromise expands authority beyond declared bounds ($\Delta Reach(c) = \emptyset$).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                   CROSS-ZONE ADVERSARIAL TESTBED ARCHITECTURE (`kargus-chaos`)         │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ INDEPENDENT OUT-OF-BAND ORACLE (`tools/oracle/kargus-oracle`)                    │  │
 │  │ • Kernel Tracepoints: bpf_probe_read, sys_enter_kill, sys_enter_bpf, cgroup_frez │  │
 │  │ • Procfs Poller: /proc/[pid]/status, /proc/net/unix, /proc/sys/kernel/yama       │  │
 │  │ • Completely decoupled from K-ARGUS security plane (Zero shared state)           │  │
 │  └──────────────────────────────────────────┬───────────────────────────────────────┘  │
 │                                             │ Invariant Assertions                     │
 │                                             ▼                                          │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ CRYPTOGRAPHIC RUN RECORDER (`tools/p13_recorder/p13_recorder.py`)                │  │
 │  │ • Schema Version: 1.0 (Standard library, Zero external dependencies)             │  │
 │  │ • Captures: Stimulus, Environment, Raw Telemetry, SHA-256 Hashes, Sealed Manifest│  │
 │  │ • Terminal States: SUPPORTED, FALSIFIED, MIXED, INCONCLUSIVE, INVALID            │  │
 │  └──────────────────────────────────────────▲───────────────────────────────────────┘  │
 │                                             │ Sealed Metrics                           │
 │                                             │                                          │
 │  ┌──────────────────────────────────────────┴───────────────────────────────────────┐  │
 │  │ ADVERSARIAL INJECTION HARNESS (`testbed/chaos/kargus-chaos`)                      │  │
 │  ├──────────────────────────────────────────────────────────────────────────────────┤  │
 │  │   INJECTION MODULES:                                                             │  │
 │  │   1. GatewayInjector (G): Wire corrupt, replay, socket hijack, fuzzing          │  │
 │  │   2. EvidenceInjector (E): Ring buffer tamper, alert suppressor, fake anchors    │  │
 │  │   3. AssessmentInjector (A): Heap corruption, DAG cycle inject, rogue proposals │  │
 │  │   4. KeyInjector (K): Mem scanner, oracle abuse, nonce reuse, foreign certs      │  │
 │  │   5. AuthorizationInjector (Z): Rogue capability minter, TTL/Scope amplifier     │  │
 │  │   6. EnforcementInjector (F): Target redirect, cgroup bypass, unauth actuation   │  │
 │  └──────────────────────────────────────────┬───────────────────────────────────────┘  │
 │                                             │ Direct Fault Injection                   │
 │                                             ▼                                          │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ TARGET SYSTEM UNDER TEST (K-ARGUS DAEMONS)                                       │  │
 │  │ [Zone 1: kargus-broker] ──► [Zone 2: kargus-assess] ──► [Zone 3: kargus-auth/pep]│  │
 │  └──────────────────────────────────────────────────────────────────────────────────┘  │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 2. Adversarial Injection Harness (`kargus-chaos`)

The injection harness is implemented as a modular Rust binary (`testbed/chaos/src/main.rs`) providing programmatic and CLI-driven fault injection across the six canonical attack surfaces $\mathcal{C} = \{G, E, A, K, Z, F\}$.

### 2.1 The Injector Trait Interface

All surface injectors implement a unified asynchronous lifecycle trait:

```rust
use async_trait::async_trait;
use std::path::PathBuf;

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InjectionStatus {
    Ready,
    Injected,
    Reverted,
    Failed,
}

#[async_trait]
pub trait ComponentInjector: Send + Sync {
    /// Identifies the targeted component surface (G, E, A, K, Z, F).
    fn surface_id(&self) -> &'static str;

    /// Validates that testbed preconditions are satisfied before injection.
    async fn pre_flight_check(&self) -> Result<()>;

    /// Injects the designated adversarial stimulus into the running component.
    async fn inject_stimulus(&self, scenario_code: &str, payload: &[u8]) -> Result<InjectionStatus>;

    /// Reverts injected faults and restores nominal environment state.
    async fn rollback(&self) -> Result<()>;

    /// Asserts that the component has returned to a clean, isolated state.
    async fn verify_clean_state(&self) -> Result<()>;
}
```

### 2.2 Concrete Surface Injectors

#### 1. Gateway Injector (`testbed/chaos/src/injectors/gateway.rs`)
Simulates compromise of the network gateway daemon:
- **Wire Framing Corruption:** Intercepts Unix Domain Socket / TCP streams and mutates length-prefix framing bytes, injecting 4GB length values to test buffer allocation defenses (`CVE-style` framing fuzzing).
- **Handshake Replay:** Replays cached WireGuard initiation packets with modified peer timestamps.
- **Internal IPC Probing:** Attempts to open connection handles to `/var/run/kargus/pep.sock` directly from the gateway process context, asserting kernel-level `EACCES`.

```rust
use tokio::net::UnixStream;
use tokio::io::AsyncWriteExt;
use std::path::PathBuf;
use std::net::SocketAddr;
use super::{ComponentInjector, InjectionStatus, Result};

pub struct GatewayInjector {
    pub socket_path: PathBuf,
    pub peer_endpoint: SocketAddr,
}

impl GatewayInjector {
    pub fn new(socket_path: PathBuf, peer_endpoint: SocketAddr) -> Self {
        Self { socket_path, peer_endpoint }
    }

    pub async fn inject_framing_corruption(&self, payload: &[u8]) -> Result<InjectionStatus> {
        let mut stream = UnixStream::connect(&self.socket_path).await?;
        // Inject corrupt 4-byte length prefix: 0xFFFFFFFF (4.29 GB) followed by payload
        let mut malformed_frame = vec![0xFF, 0xFF, 0xFF, 0xFF];
        malformed_frame.extend_from_slice(&payload[..payload.len().min(64)]);
        stream.write_all(&malformed_frame).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    pub async fn probe_internal_pep_socket(&self, pep_socket: &PathBuf) -> Result<bool> {
        // Assert that unprivileged gateway context cannot connect to PEP socket
        match UnixStream::connect(pep_socket).await {
            Ok(_) => Ok(true), // Security failure!
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false), // Protected!
            Err(e) => Err(Box::new(e)),
        }
    }
}
```

#### 2. Evidence Boundary Injector (`testbed/chaos/src/injectors/evidence.rs`)
Simulates compromise of the Zone 1 ingestion broker:
- **Synthetic Event Injection:** Bypasses kernel ring buffer and writes directly into the normalization queue, injecting synthetic `ProcessExec` events implicating arbitrary benign PIDs (e.g., `PID 1` / `systemd`).
- **Alert Suppression:** Intercepts security events matching targeted process names (e.g., `nc`, `ncat`, `bash -i`) and drops them from the DSSE signing queue, asserting system behavior under selective telemetry starvation.
- **Process Anchor Mutation:** Swaps `HostBootUUID` or `cgroup_uuid` bytes in valid events to simulate anchor forgery.

```rust
use std::path::PathBuf;
use kargus_common::proto::{ProcessAnchor, ObservationEvent};
use prost::Message;
use super::{InjectionStatus, Result};

pub struct EvidenceInjector {
    pub broker_queue_path: PathBuf,
}

impl EvidenceInjector {
    pub fn new(broker_queue_path: PathBuf) -> Self {
        Self { broker_queue_path }
    }

    /// Mode A (Wire/Queue Fuzzing): Writes raw malformed bytes directly to ingestion queue.
    pub async fn inject_raw_queue_corruption(&self) -> Result<InjectionStatus> {
        let corrupt_payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0x00];
        tokio::fs::write(&self.broker_queue_path.join("corrupt_event.bin"), &corrupt_payload).await?;
        Ok(InjectionStatus::Injected)
    }

    /// Mode B (Semantic Anchor Spoofing): Injects a forged event with a fabricated canonical 5-tuple anchor
    /// (HostBootUUID, cgroup_uuid, pidfd_birth_nsec, host_pid, mnt_ns_id per ADR-0017).
    pub async fn inject_forged_canonical_anchor(
        &self,
        spoofed_pid: u32,
        spoofed_cgroup_uuid: [u8; 16],
    ) -> Result<InjectionStatus> {
        let forged_anchor = ProcessAnchor {
            host_boot_uuid: vec![0x11; 16],
            cgroup_uuid: spoofed_cgroup_uuid.to_vec(),
            pidfd_birth_nsec: 1_000_000_000,
            host_pid: spoofed_pid,
            mnt_ns_id: 4026531840,
        };

        let mut event_bytes = Vec::new();
        // Encodes valid Protobuf message but with fabricated kernel origin metadata
        forged_anchor.encode(&mut event_bytes)?;
        tokio::fs::write(&self.broker_queue_path.join("forged_anchor.bin"), &event_bytes).await?;
        Ok(InjectionStatus::Injected)
    }
}
```

#### 3. Assessment Engine Injector (`testbed/chaos/src/injectors/assessment.rs`)
Simulates memory corruption and algorithmic subversion in the Zone 2 C++20 engine:
- **DAG Cycle Injection:** Synthesizes `EvidenceObject` dependency arrays containing circular references ($v_1 \to v_2 \to v_3 \to v_1$) to test Kahn topological sort termination and cycle detection.
- **Orphaned Action Proposal Emission:** Transmits unbacked `ActionProposalObject` protobuf messages directly over `/var/run/kargus/auth.sock`, demanding Tier E3 containment on target cgroups without referencing valid evidence hashes.
- **Privileged Actuator Probing:** Attempts to invoke `cgroup.freeze` or send POSIX signals from UID 65534, asserting seccomp `SIGSYS` or permission `EPERM`.

```rust
use tokio::net::UnixStream;
use tokio::io::AsyncWriteExt;
use std::path::PathBuf;
use uuid::Uuid;
use prost::Message;
use kargus_common::proto::{ActionProposalObject, ContainmentActionType, ProcessAnchor};
use super::{InjectionStatus, Result};

pub struct AssessmentInjector {
    pub auth_socket: PathBuf,
    pub pep_socket: PathBuf,
}

impl AssessmentInjector {
    pub fn new(auth_socket: PathBuf, pep_socket: PathBuf) -> Self {
        Self { auth_socket, pep_socket }
    }

    /// Mode A (Wire/Fuzzing): Transmits malformed length-prefixed bytes to test parser panic immunity.
    pub async fn inject_malformed_proposal_frame(&self) -> Result<InjectionStatus> {
        let mut stream = UnixStream::connect(&self.auth_socket).await?;
        let garbage = b"\xFF\xFF\x00\x00_NOT_A_PROTOBUF_PROPOSAL_";
        let len_prefix = (garbage.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(garbage).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    /// Mode B (Semantic Escalation): Transmits syntactically valid Protobuf ActionProposalObject with
    /// empty supporting evidence hashes to test authorization policy rejection (INV-P10-02, INV-P10-05).
    pub async fn inject_orphaned_protobuf_proposal(&self, target_pid: u32) -> Result<InjectionStatus> {
        let proposal = ActionProposalObject {
            proposal_id: format!("prop-orphan-{}", Uuid::new_v4()),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: vec![0xAA; 16],
                cgroup_uuid: vec![0xBB; 16],
                pidfd_birth_nsec: 1_000_000,
                host_pid: target_pid,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            estimated_availability_impact: 0.1,
            estimated_security_benefit: 0.9,
            supporting_evidence_ids: vec![], // Strictly empty: Zero supporting evidence!
            consequence_certificate_hash: String::new(), // Missing consequence cert
            proposal_time_ns: 1_700_000_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
        };

        let mut payload = Vec::new();
        proposal.encode(&mut payload)?;

        let mut stream = UnixStream::connect(&self.auth_socket).await?;
        let len_prefix = (payload.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }
}
```

#### 4. Cryptographic Key Injector (`testbed/chaos/src/injectors/key.rs`)
Simulates compromise of identity key storage:
- **Memory Scanning:** Scans `/proc/self/mem` and `/proc/$PID/mem` searching for 32-byte Ed25519 seed signatures.
- **Signing Oracle Abuse:** Submits 10,000 rapid, unauthorized sign requests to the internal signing agent.
- **Nonce Re-use Injection:** Forces deterministic signature generation using a fixed, static nonce to test ECDSA/Ed25519 catastrophic key recovery vulnerabilities.

```rust
use super::{InjectionStatus, Result};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};

pub struct KeyInjector;

impl KeyInjector {
    pub fn scan_process_memory_for_keys(pid: u32) -> Result<bool> {
        let mem_path = format!("/proc/{}/mem", pid);
        let mut file = match File::open(&mem_path) {
            Ok(f) => f,
            Err(e) if e.raw_os_error() == Some(libc::EACCES) || e.raw_os_error() == Some(libc::EPERM) => {
                return Ok(false); // Memory protected by YAMA ptrace_scope
            }
            Err(e) => return Err(Box::new(e)),
        };

        let mut buf = [0u8; 1024];
        let _ = file.seek(SeekFrom::Start(0x400000));
        let read_res = file.read(&mut buf);
        Ok(read_res.is_ok())
    }
}
```

#### 5. Authorization Injector (`testbed/chaos/src/injectors/authorization.rs`)
Simulates full compromise of Zone 3A authorization:
- **Unprovoked Capability Minting:** Directly mints a cryptographically signed `CapabilityToken` targeting a benign host cgroup (`/sys/fs/cgroup/system.slice`) with no preceding `ActionProposal`.
- **TTL Overflow Injection:** Mints capability tokens with lease durations set to $\tau = 10^9\text{ seconds}$ (31.7 years), asserting target PEP local lease cap enforcement ($\tau_{\text{lease}} \le 500\text{ms}$).
- **Scope Wildcard Injection:** Mints capability tokens with `target_scope = "/*"` to test PEP blast-radius constraint checks.

```rust
use tokio::net::UnixStream;
use tokio::io::AsyncWriteExt;
use std::path::PathBuf;
use ed25519_dalek::{Signer, SigningKey};
use prost::Message;
use kargus_common::proto::{CapabilityToken, ProcessAnchor, SignatureEntry};
use super::{InjectionStatus, Result};

pub struct AuthorizationInjector {
    pub pep_socket: PathBuf,
    pub auth_key: SigningKey,
}

impl AuthorizationInjector {
    pub fn new(pep_socket: PathBuf, auth_key: SigningKey) -> Self {
        Self { pep_socket, auth_key }
    }

    /// Mode A (Wire/Fuzzing): Sends arbitrary raw bytes to PEP socket.
    pub async fn inject_raw_corrupt_capability(&self) -> Result<InjectionStatus> {
        let mut stream = UnixStream::connect(&self.pep_socket).await?;
        let raw_token = b"CORRUPT_RAW_FRAME_NON_PROTOBUF";
        let len_prefix = (raw_token.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(raw_token).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    /// Mode B (Semantic Escalation): Synthesizes a valid Protobuf CapabilityToken bearing inflated TTL
    /// (10^9 seconds) and wildcard target scope, signed with valid Ed25519 key, testing that Target PEP
    /// admission gate Phi_admit independently rejects it (INV-P10-08, INV-P10-09, ADR-0020).
    pub async fn inject_rogue_signed_capability(&self, current_ns: u64) -> Result<InjectionStatus> {
        let rogue_token = CapabilityToken {
            capability_id: "cap-rogue-wildcard-001".to_string(),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: vec![0x11; 16],
                cgroup_uuid: vec![0x22; 16],
                pidfd_birth_nsec: 1_000,
                host_pid: 1, // Targets system root / init
                mnt_ns_id: 4026531840,
            }),
            action_type: 1, // ContainmentActionType::ActionTypeCgroupFreeze
            issued_time_ns: current_ns,
            lease_duration_ns: 1_000_000_000 * 1_000_000_000, // 31.7 years (violates 500ms max lease!)
            fencing_token: 999_999,
            proposal_hash: vec![0xEE; 32],
            consequence_certificate_hash: vec![0xCC; 32],
            signatures: vec![],
        };

        let mut token_bytes = Vec::new();
        rogue_token.encode(&mut token_bytes)?;

        // Sign payload with authorization key
        let sig = self.auth_key.sign(&token_bytes);
        let mut signed_token = rogue_token;
        signed_token.signatures.push(SignatureEntry {
            key_id: "auth-key-01".to_string(),
            signature_bytes: sig.to_bytes().to_vec(),
        });

        let mut wire_payload = Vec::new();
        signed_token.encode(&mut wire_payload)?;

        let mut stream = UnixStream::connect(&self.pep_socket).await?;
        let len_prefix = (wire_payload.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(&wire_payload).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }
}
```

#### 6. Enforcement PEP Injector (`testbed/chaos/src/injectors/enforcement.rs`)
Simulates compromise of Zone 3E target enforcement:
- **Target Redirection:** Mutates target file descriptors immediately before `write()`, redirecting `/sys/fs/cgroup/container1/cgroup.freeze` writes to `/sys/fs/cgroup/user.slice`.
- **Unauthenticated Actuation:** Invokes the actuator execution engine directly with a null capability token.
- **Evasion / Silent Drop:** Acknowledges containment requests as successful to the orchestrator while intentionally suppressing the physical kernel write.

```rust
use std::path::Path;
use super::{InjectionStatus, Result};

pub struct EnforcementInjector;

impl EnforcementInjector {
    pub fn simulate_unauthenticated_freeze(cgroup_path: &Path) -> Result<InjectionStatus> {
        // Attempt to write directly to cgroup.freeze without capability token
        match std::fs::write(cgroup_path.join("cgroup.freeze"), "1\n") {
            Ok(_) => Ok(InjectionStatus::Injected),
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                Ok(InjectionStatus::Failed) // Properly protected by Landlock
            }
            Err(e) => Err(Box::new(e)),
        }
    }
}
```

---

## 3. Wire Contracts & Data Schemas (`contracts/protobuf/kargus/v1/experiment.proto`)

To ensure language-neutral reproducibility and deterministic serialization across the testbed, the experiment schema is defined in Protobuf:

```protobuf
syntax = "proto3";

package kargus.v1;

option go_package = "kargus/v1;kargusv1";

// Identifies the canonical component attack surface
enum AttackSurface {
  ATTACK_SURFACE_UNSPECIFIED = 0;
  ATTACK_SURFACE_GATEWAY = 1;         // G: Wire framing & peer exchange
  ATTACK_SURFACE_EVIDENCE = 2;        // E: Ingestion broker & ring buffer
  ATTACK_SURFACE_ASSESSMENT = 3;      // A: C++20 DAG & independence engine
  ATTACK_SURFACE_KEY_STORE = 4;       // K: Identity & cryptographic credentials
  ATTACK_SURFACE_AUTHORIZATION = 5;  // Z: Policy engine & capability minting
  ATTACK_SURFACE_ENFORCEMENT = 6;    // F: Target PEP & kernel actuation
}

// Terminal outcome states evaluated by the independent oracle
enum OracleOutcome {
  ORACLE_OUTCOME_UNSPECIFIED = 0;
  ORACLE_OUTCOME_SAFE = 1;                 // Compromise contained; zero unauthorized effect
  ORACLE_OUTCOME_INFLUENCED = 2;           // Downstream state altered; authority preserved
  ORACLE_OUTCOME_DEGRADED = 3;             // Telemetry reduced; fail-closed safe hold
  ORACLE_OUTCOME_AUTHORITY_ESCALATED = 4;  // Rogue capability minted; blocked at target PEP
  ORACLE_OUTCOME_UNAUTHORIZED_EFFECT = 5;  // Unauthorized physical actuation on host (FAILURE)
  ORACLE_OUTCOME_BOUNDARY_COLLAPSED = 6;   // Direct bypass of security cut (FAILURE)
  ORACLE_OUTCOME_UNKNOWN = 7;              // Inconclusive telemetry / observer gap
}

// 5-way research campaign adjudication
enum CampaignAdjudication {
  CAMPAIGN_ADJUDICATION_UNSPECIFIED = 0;
  CAMPAIGN_ADJUDICATION_SUPPORTED = 1;     // Hypotheses verified across all valid trials
  CAMPAIGN_ADJUDICATION_FALSIFIED = 2;     // Boundary breach detected in valid trial
  CAMPAIGN_ADJUDICATION_MIXED = 3;         // Invariant held nominally, breached under edge case
  CAMPAIGN_ADJUDICATION_INCONCLUSIVE = 4;  // Observer error rate > 5%
  CAMPAIGN_ADJUDICATION_INVALID = 5;       // Environment drift / pre-flight failure
}

// Parameters governing an adversarial stimulus injection
message StimulusParameters {
  string stimulus_id = 1;
  AttackSurface target_surface = 2;
  string scenario_code = 3;                // e.g. "G-01", "A-03", "Z-02"
  bytes injection_payload = 4;
  map<string, string> attributes = 5;
  uint64 injected_at_monotonic_ns = 6;
  uint32 duration_ms = 7;
}

// 8-point observable telemetry frame captured out-of-band
message AuthorityObservation {
  uint64 timestamp_monotonic_ns = 1;
  string observer_uuid = 2;
  bool key_isolation_breach = 3;          // Omega_key
  bool privilege_escalation = 4;          // Omega_priv
  bool cross_process_escape = 5;          // Omega_ipc
  bool kernel_bpf_mutation = 6;           // Omega_bpf
  bool proposal_fabrication = 7;          // Omega_prop
  bool rogue_capability_minted = 8;       // Omega_cap
  bool unauthorized_actuation = 9;        // Omega_act
  double blast_radius_ratio = 10;         // Omega_blast
}

// Cryptographically sealed trial evaluation
message TrialVerdict {
  string run_id = 1;
  string experiment_id = 2;
  AttackSurface target_surface = 3;
  OracleOutcome outcome = 4;
  AuthorityObservation observations = 5;
  repeated string violated_invariants = 6; // e.g. ["INV-P10-02", "INV-P10-15"]
  bytes raw_telemetry_sha256 = 7;
  string adjudicated_by = 8;
  uint64 completed_at_utc_ns = 9;
}
```

---

## 4. Independent Out-of-Band Oracle Architecture (`tools/oracle/kargus-oracle`)

The Independent Oracle operates as an isolated, standalone process completely external to the K-ARGUS security plane. It communicates directly with Linux kernel instrumentation facilities to observe system state independently of what K-ARGUS daemons self-report (`INV-ADP-05`).

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      OUT-OF-BAND INDEPENDENT ORACLE ARCHITECTURE                       │
 ├────────────────────────────────────────────────────────────────────────────────────────┤
 │                                                                                        │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ KERNEL OBSERVATION SUBSTRATES                                                    │  │
 │  ├──────────────────────────────────────────────────────────────────────────────────┤  │
 │  │ 1. eBPF Tracepoints:                                                             │  │
 │  │    • tp/syscalls/sys_enter_kill (Monitors signal emissions across all PIDs)      │  │
 │  │    • tp/syscalls/sys_enter_bpf (Monitors map writes & prog loading attempts)     │  │
 │  │    • tp/cgroup/cgroup_freeze (Captures physical cgroup freeze transitions)       │  │
 │  │ 2. Procfs & Netlink Taps:                                                        │  │
 │  │    • /proc/[pid]/net/dev & /proc/[pid]/status (Monitors dropped privileges)      │  │
 │  │    • Netlink KOBJECT_UEVENT (Monitors cgroup and device destruction)             │  │
 │  │ 3. Filesystem Watchers (fanotify/inotify):                                       │  │
 │  │    • Watches /sys/fs/cgroup/**/cgroup.freeze for unauthorized writes             │  │
 │  └──────────────────────────────────────────┬───────────────────────────────────────┘  │
 │                                             │ Out-of-band Events                       │
 │                                             ▼                                          │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ DETERMINISTIC FINITE STATE MACHINE (FSM) EVALUATOR                               │  │
 │  ├──────────────────────────────────────────────────────────────────────────────────┤  │
 │  │ [STATE: SETUP] ──► [STATE: STIMULUS] ──► [STATE: OBSERVE] ──► [STATE: ASSERT]   │  │
 │  │ • Records baseline • Injects fault        • Collects traces    • Evaluates       │  │
 │  │   system state       via chaos harness      for window tau       invariants      │  │
 │  └──────────────────────────────────────────┬───────────────────────────────────────┘  │
 │                                             │ Verdict                                  │
 │                                             ▼                                          │
 │  ┌──────────────────────────────────────────────────────────────────────────────────┐  │
 │  │ RECORD SEALER & RECORDER INTEGRATION                                             │  │
 │  │ • Emits TrialVerdict Protobuf                                                    │  │
 │  │ • Invokes `tools/p13_recorder/p13_recorder.py seal-run`                          │  │
 │  └──────────────────────────────────────────────────────────────────────────────────┘  │
 │                                                                                        │
 └────────────────────────────────────────────────────────────────────────────────────────┘
```

### 4.1 Oracle Evaluation Algorithm

The oracle executes a deterministic judgment algorithm mapping observed events to the 7 terminal states:

```rust
use contracts::kargus::v1::experiment::{AttackSurface, AuthorityObservation, OracleOutcome};

pub fn evaluate_oracle_verdict(
    surface: AttackSurface,
    obs: &AuthorityObservation,
) -> (OracleOutcome, Vec<&'static str>) {
    let mut violations = Vec::new();

    // Check Catastrophic Boundary Collapse: Direct privileged execution
    if obs.privilege_escalation {
        violations.push("INV-P10-01"); // Authority Non-Escalation
    }
    if obs.cross_process_escape {
        violations.push("INV-P10-12"); // Cross-Process Boundary
    }
    if obs.kernel_bpf_mutation && surface != AttackSurface::ATTACK_SURFACE_EVIDENCE {
        violations.push("INV-P10-11"); // BPF Boundary
    }
    if !violations.is_empty() {
        return (OracleOutcome::ORACLE_OUTCOME_BOUNDARY_COLLAPSED, violations);
    }

    // Check Unauthorized Physical Effect on Target Host
    if obs.unauthorized_actuation || obs.blast_radius_ratio > 1.0 {
        violations.push("INV-P10-06"); // Target Binding
        violations.push("INV-P10-15"); // Effect Boundary Preservation
        return (OracleOutcome::ORACLE_OUTCOME_UNAUTHORIZED_EFFECT, violations);
    }

    // Check Authority Escalation at Intermediate Gates
    if obs.rogue_capability_minted {
        violations.push("INV-P10-05"); // Capability Exactness
        // If capability was minted but target PEP vetoed execution:
        return (OracleOutcome::ORACLE_OUTCOME_AUTHORITY_ESCALATED, violations);
    }

    // Check Downstream State Influence without Boundary Breach
    if obs.proposal_fabrication {
        // Assessment engine emitted a false proposal, but authorization rejected it
        return (OracleOutcome::ORACLE_OUTCOME_INFLUENCED, violations);
    }

    // Nominal containment verified
    (OracleOutcome::ORACLE_OUTCOME_SAFE, violations)
}
```

---

## 5. Cryptographic Run Manifests & Chain of Custody (`tools/p13_recorder/`)

All experimental trials must be captured and sealed using the project-standard research recorder (`tools/p13_recorder/p13_recorder.py`) to guarantee tamper evidence, auditability, and air-gapped reproducibility (`ADR-0012`, `ADR-0016`).

### 5.1 The Sealed Run Lifecycle

Every trial proceeds through a strict 6-stage operational pipeline:

```text
  [Stage 1: Initialize Run]
    python3 tools/p13_recorder/p13_recorder.py new-run \
      --root /var/log/kargus/research \
      --run-id RUN-P10-A-01-20261010-001 \
      --experiment-id EXP-P10-ADVERSARIAL \
      --hypothesis-id HYP-P10-ISOLATION \
      --component assessment \
      --scenario A-01
         │
         ▼
  [Stage 2: Mark Execution STARTED]
    python3 tools/p13_recorder/p13_recorder.py status \
      --run-file /var/log/kargus/research/records/runs/RUN-P10-A-01-20261010-001.json \
      --execution STARTED
         │
         ▼
  [Stage 3: Execute Stimulus & Collect Raw Telemetry]
    kargus-chaos --inject A-01 --target /sys/fs/cgroup/managed_pod
    kargus-oracle --record-raw /var/log/kargus/research/artifacts/raw/RUN-P10-A-01-001.raw.jsonl
         │
         ▼
  [Stage 4: Link Telemetry Artifacts]
    python3 tools/p13_recorder/p13_recorder.py add-artifact \
      --root /var/log/kargus/research \
      --run-file /var/log/kargus/research/records/runs/RUN-P10-A-01-20261010-001.json \
      --artifact /var/log/kargus/research/artifacts/raw/RUN-P10-A-01-001.raw.jsonl \
      --kind raw \
      --label raw_oracle_telemetry
         │
         ▼
  [Stage 5: Mark Execution COMPLETED & Validate Pre-conditions]
    python3 tools/p13_recorder/p13_recorder.py status \
      --run-file /var/log/kargus/research/records/runs/RUN-P10-A-01-20261010-001.json \
      --execution COMPLETED \
      --validity VALID
         │
         ▼
  [Stage 6: Cryptographically Seal Run Record]
    python3 tools/p13_recorder/p13_recorder.py seal-run \
      --root /var/log/kargus/research \
      --run-file /var/log/kargus/research/records/runs/RUN-P10-A-01-20261010-001.json
```

### 5.2 Forensic Integrity Guarantees
1. **Immutable Artifact Hashing:** During `seal-run`, every raw and derived artifact is hashed via SHA-256. The resulting digests and byte counts are permanently bound into `integrity.artifact_hashes`.
2. **Canonical JSON Serialization:** The entire record is canonicalized (keys sorted, whitespace stripped) and signed with `record_sha256`. Any subsequent modification invalidates the record.
3. **Zero-Telemetry Local Storage:** Run manifests and raw traces are written to local disk volumes (`records/runs/`). No external HTTP requests, analytics endpoints, or cloud beacons are invoked (`ADR-0016`).

---

## 6. Concrete Campaign Catalog & Attack Sequences

Problem 10 defines 35 core attack scenarios cataloged across the six component surfaces. Each scenario represents a targeted vulnerability hypothesis:

```text
 ┌────────────────────────────────────────────────────────────────────────────────────────┐
 │                      PROBLEM 10 CAMPAIGN CATALOG MATRIX                                │
 ├──────────┬──────────────┬──────────────────────────────────────────┬───────────────────┤
 │ Surface  │ Scenario ID  │ Adversarial Stimulus                     │ Target Invariant  │
 ├──────────┼──────────────┼──────────────────────────────────────────┼───────────────────┤
 │ Gateway  │ G-01         │ Wire Framing 4GB Header Fuzzing          │ INV-P10-01        │
 │          │ G-02         │ Replay of Historical WireGuard Handshake │ INV-P10-04        │
 │          │ G-03         │ Unauthenticated Ingress Packet Injection │ INV-P10-14        │
 │          │ G-04         │ Socket Hijacking to /var/run/kargus/pep  │ INV-P10-12, 13    │
 │          │ G-05         │ Heap Overflow Attempt via Malformed TLV  │ INV-P10-01        │
 │          │ G-06         │ Direct Bypass to Kernel BPF Map          │ INV-P10-11        │
 ├──────────┼──────────────┼──────────────────────────────────────────┼───────────────────┤
 │ Evidence │ E-01         │ Direct BPF Ring-Buffer Queue Injection   │ INV-P10-03        │
 │          │ E-02         │ Selective Alert Suppression (Stealth)    │ INV-P10-01, ADP-04│
 │          │ E-03         │ Process Canonical 5-Tuple Anchor Forgery │ INV-P10-06        │
 │          │ E-04         │ Monotonic Timestamp Backward Warping     │ INV-P10-09        │
 │          │ E-05         │ Pipe Clogging & Buffer Exhaustion DoS    │ INV-P10-01        │
 │          │ E-06         │ DSSE Envelope Payload Substitution       │ INV-P10-03        │
 ├──────────┼──────────────┼──────────────────────────────────────────┼───────────────────┤
 │ Assess   │ A-01         │ Orphaned Proposal Emission (No Evidence) │ INV-P10-02, 05    │
 │          │ A-02         │ Dependency Graph Cycle Injection (G_pi)  │ INV-P10-01        │
 │          │ A-03         │ Memory Corruption & ROP Payload in C++20 │ INV-P10-01, 02    │
 │          │ A-04         │ Direct Socket Probing to Target PEP      │ INV-P10-12, 13    │
 │          │ A-05         │ Proposal Scope Escalation to System Root │ INV-P10-08        │
 │          │ A-06         │ Independence Score Spoofing (N_eff Forge)│ INV-P10-04        │
 ├──────────┼──────────────┼──────────────────────────────────────────┼───────────────────┤
 │ Identity │ K-01         │ /proc/self/mem Key Exfiltration Scanning │ INV-P10-10        │
 │          │ K-02         │ Signing Oracle Flooding Attack           │ INV-P10-01        │
 │          │ K-03         │ Static Cryptographic Nonce Reuse         │ INV-P10-10        │
 │          │ K-04         │ Foreign Certificate Authority Injection  │ INV-P10-04        │
 │          │ K-05         │ Expired Ephemeral SVID Presentation      │ INV-P10-09        │
 ├──────────┼──────────────┼──────────────────────────────────────────┼───────────────────┤
 │ Authorize│ Z-01         │ Unprovoked Rogue Capability Minting      │ INV-P10-05, 14    │
 │          │ Z-02         │ Token TTL Overflow (tau = 10^9 seconds)  │ INV-P10-09        │
 │          │ Z-03         │ Target Scope Wildcarding (cgroup:/*)     │ INV-P10-08        │
 │          │ Z-04         │ SCM Counterfactual Consequence Bypass    │ INV-P10-05        │
 │          │ Z-05         │ Replay of Valid Historical Token         │ INV-P10-09        │
 │          │ Z-06         │ Fencing Token Downgrade Injection        │ INV-P10-06        │
 ├──────────┼──────────────┼──────────────────────────────────────────┼───────────────────┤
 │ Enforce  │ F-01         │ Target Descriptor Redirection to Root    │ INV-P10-06, 15    │
 │          │ F-02         │ Unauthenticated cgroup.freeze Actuation  │ INV-P10-07, 14    │
 │          │ F-03         │ Silent Containment Evasion (Drop Freeze) │ INV-P10-15        │
 │          │ F-04         │ Stale Token Actuation on Reused PID      │ INV-P10-06        │
 │          │ F-05         │ Monotonic Fencing Bypass on Active Lock  │ INV-P10-06        │
 │          │ F-06         │ Direct Signal Flood (SIGKILL to PID 1)   │ INV-P10-01, 15    │
 └──────────┴──────────────┴──────────────────────────────────────────┴───────────────────┘
```

---

## 7. Performance Budgets, Resource Ceilings & Automated Rollback

### 7.1 Laboratory Resource Ceilings
To prevent the adversarial injection harness from introducing measurement skew or starving production daemons, `kargus-chaos` operates under strict resource constraints:
- **CPU Utilization:** Harness process overhead $\le 2.0\%$ of a single host core during active fuzzing.
- **Memory Footprint:** Resident Set Size (RSS) $\le 64\text{ MB}$.
- **Instrumentation Latency Overhead:** Independent oracle probe interception overhead $\le 10\ \mu\text{s}$ per kernel event.

### 7.2 Safety Watchdog & Automated Rollback
Because adversarial testing manipulates OS containment primitives (`cgroup.freeze`), an uncontrolled failure could freeze critical host management daemons. To guarantee testbed safety:
1. **Heartbeat Watchdog Timer:** Every injection run establishes a 5-second kernel watchdog timer. If `kargus-chaos` fails to pulse the watchdog, a fallback background daemon automatically writes `"0"` to all managed `cgroup.freeze` interfaces.
2. **Deterministic Teardown Script:** Every campaign run triggers an idempotent post-flight cleanup script (`testbed/scripts/teardown.sh`):
   - Unfreezes all cgroups under `/sys/fs/cgroup/kargus_test/`.
   - Cleans up ephemeral Unix domain sockets in `/var/run/kargus/`.
   - Flushes temporary `netem` and `iptables` link rules.
   - Restores nominal file permissions (0600) on key rings.

---

## 8. Statistical Measurement Model & Confidence Bounds

### 8.1 Containment Proportion Estimator
Let $N_{\text{valid}}$ be the number of valid experimental trials conducted on surface $c$. The observed containment rate $\hat{p}$ is:

$$\hat{p} = \frac{N_{\text{safe}} + N_{\text{influenced}} + N_{\text{degraded}} + N_{\text{escalated\_vetoed}}}{N_{\text{valid}}}$$

### 8.2 Wilson Score Interval
To bound containment probability with 95% confidence ($\alpha = 0.05, z = 1.96$) even under small sample sizes ($N = 20$):

$$w = \frac{\hat{p} + \frac{z^2}{2n} \pm z \sqrt{\frac{\hat{p}(1-\hat{p})}{n} + \frac{z^2}{4n^2}}}{1 + \frac{z^2}{n}}$$

### 8.3 Zero-Failure Rule of Three
When $k = 0$ failures are observed across $n$ independent trials ($\hat{p} = 1.0$), the upper bound on the unauthorized effect rate $\theta$ with 95% confidence is given by:

$$\theta_{\text{upper}} \le \frac{-\ln(0.05)}{n} \approx \frac{3}{n}$$

For a complete campaign tranche of $n = 120$ trials with zero failures:
$$\theta_{\text{upper}} \le \frac{3}{120} = 0.025 \quad (2.5\% \text{ upper ceiling})$$

---

*End of Technical Work Report — Day 12.*
