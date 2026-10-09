# K-ARGUS / K-MESH — Production Hardening & Architectural Specification Report
## Cross-Host Freshness, Durable Replay Lifecycle & Kernel Enforcement Trust Chain

**Classification:** PROPRIETARY & CONFIDENTIAL — Architectural Oversight & Code Specification  
**Document ID:** `DOC-REP-PROD-HARD-2026-10`  
**Target Systems:** K-ARGUS Linux Node Daemon (`kargus-node`), K-MESH Consensus Gateway (`kargus-mesh`), PEP Actuators (`kargus-pep`)  
**Baseline Git Commit:** [`3ec0cce`](file:///Users/arpit/projects/k-mesh/crates/kargus-mesh/src/transport.rs) on branch `main`  
**Governing Invariants:** `INV-E01..07`, `INV-IND-01..11`, `INV-AUTH-01..25`, `P4-S01..D11`, `P6.1-01..P6.9-18`, ADR-0003, ADR-0015, ADR-0017, ADR-0020, ADR-0024  

---

## 1. Executive Summary & Problem Scope

Following the systematic implementation of fixes `FIX-001` through `FIX-055`, the core datapath of Project K-ARGUS operates with zero-copy eBPF ring buffer ingestion, DSSE Ed25519 evidence signing, versioned LPM trie XDP packet filtering, and target-scoped durable replay.

However, full production closure across air-gapped distributed deployments requires resolving **two critical trust-boundary workstreams**:

```
                       ┌────────────────────────────────────────────────────────┐
                       │          ZERO-TRUST CROSS-HOST SECURITY LOOP           │
                       └────────────────────────────────────────────────────────┘
                                                    │
                 ┌──────────────────────────────────┴──────────────────────────────────┐
                 ▼                                                                     ▼
┌─────────────────────────────────────────────────┐   ┌─────────────────────────────────────────────────┐
│   WORKSTREAM 1: CROSS-HOST FRESHNESS & REPLAY   │   │   WORKSTREAM 2: KERNEL-ENFORCEMENT TRUST CHAIN  │
│      (FIX-001/002/020/039/042/043/045/053/054)  │   │      (FIX-003/008/010/014/029/034/041/049/052)  │
├─────────────────────────────────────────────────┤   ├─────────────────────────────────────────────────┤
│ • Cross-host clock uncertainty (adjtimex/NTP)   │   │ • Dedicated, privileged BPF loader/provisioner  │
│ • Challenge-response nonce fallback (no-clock)  │   │ • Bytecode hash verification & BTF validation   │
│ • Replay capacity lifecycle (fencing vs LRU)    │   │ • Sub-tick process birth binding via pidfd      │
│ • Bounded durable equivocation proof retention  │   │ • RFC 5280 strict SPIFFE path validation        │
│ • Pre-journal rollout incarnation fencing       │   │ • Action-specific readiness & cgroup.events poll│
└─────────────────────────────────────────────────┘   └─────────────────────────────────────────────────┘
```

### Core Doctrine
$$\boxed{ \text{Authentication} \ne \text{Trust} \quad\land\quad \text{Evidence} \ne \text{Authority} \quad\land\quad \text{Assessment} \ne \text{Execution} }$$
$$\boxed{ \text{Freshness} \ne (\Delta t_{\text{wall}} \le \epsilon) \quad\land\quad \text{Attachment} \ne \text{Program Integrity} }$$

---

## 2. Linux Kernel Mechanics & The Physics of Distributed Time

### 2.1 The Four Linux Clock Domains & Their Exploitable Failure Modes

Linux kernel architecture maintains four distinct hardware/kernel timekeeping domains. Conflating these domains in security policy introduces critical vulnerabilities:

| Kernel Clock Domain | Kernel Helper / Syscall | Frequency / Slewing | Suspend / Hibernation | Vulnerability / Failure Mode in Distributed Security |
|---|---|---|---|---|
| `CLOCK_REALTIME` | `bpf_ktime_get_real_ns()` / `clock_gettime(CLOCK_REALTIME)` | Stepped & slewed by NTP/PTP (`adjtimex`) | Pauses or jumps on resume | **Time-travel & replay attacks:** Attacker manipulates host NTP/PTP or system time steps backward, re-validating expired capabilities. |
| `CLOCK_MONOTONIC` | `bpf_ktime_get_ns()` / `clock_gettime(CLOCK_MONOTONIC)` | Slewed by NTP frequency adjustments; monotonic | **Stops during suspend!** | **Causality inversion & stale lease survival:** Suspended virtual machine retains active containment lease across host sleep; fails to advance. |
| `CLOCK_BOOTTIME` | `bpf_ktime_get_boot_ns()` / `clock_gettime(CLOCK_BOOTTIME)` | Slewed by NTP frequency adjustments; monotonic | **Advances during suspend** (`total_sleep_time`) | **Safe for local leases, invalid across hosts:** Monotonic counter has zero common origin between Node A and Node B. |
| `CLOCK_TAI` | `clock_gettime(CLOCK_TAI)` | International Atomic Time (fixed offset from TAI) | Pauses on suspend | Lacks leap-second discontinuities, but still depends on local host NTP synchronization. |

### 2.2 Kernel Clock Quality Ingestion via `adjtimex(2)` / `ntp_gettimex`

Linux kernel maintains internal synchronization error bounds derived from the NTP/PTP phase-locked loop (PLL/FLL) in `kernel/time/ntp.c`. Userspace can fallibly sample this state via `adjtimex(2)`:

```c
struct timex {
    unsigned int modes;     /* mode selector */
    long         offset;    /* time offset (usec) */
    long         freq;      /* frequency offset (scaled PPM) */
    long         maxerror;  /* maximum error (usec) */
    long         esterror;  /* estimated error (usec) */
    int          status;    /* clock status bits (STA_UNSYNC, STA_CLOCKERR) */
    long         constant;  /* PLL time constant */
    long         precision; /* clock precision (usec) (read-only) */
    long         tolerance; /* clock frequency tolerance (PPM) (read-only) */
    struct timeval time;    /* current time (read-only, except for ADJ_SETOFFSET) */
    long         tick;      /* microseconds between clock ticks */
    ...
};
```

#### The Kernel Clock Uncertainty Bound Formulation ($\mathcal{U}_{\text{clock}}$)
Let $t_{\text{raw}}$ be the local `CLOCK_REALTIME` reading sampled in user space. The true UTC physical coordinate $t_{\text{UTC}}$ lies within the bounded interval:
$$I_{\text{UTC}} = \left[ t_{\text{raw}} - \mathcal{U}_{\text{clock}}, \; t_{\text{raw}} + \mathcal{U}_{\text{clock}} \right]$$
where:
$$\mathcal{U}_{\text{clock}} = \text{maxerror} + \text{esterror} + \Delta t_{\text{read}} + (\tau_{\text{sample}} \times \text{tolerance})$$

If `timex.status & STA_UNSYNC` is true, the kernel clock has lost synchronization. In standard Linux kernels, `maxerror` accumulates at a drift rate of **500 PPM ($500\ \mu\text{s}/\text{sec}$)**.

```
       Host Clock Valid [± 50ms]            Degraded Synchronization               STA_UNSYNC / Disconnected
  ┌─────────────────────────────────┐   ┌───────────────────────────────┐   ┌────────────────────────────────────────┐
  │   U_clock <= 50ms (Normal)      │   │   50ms < U_clock <= 500ms     │   │   U_clock > 500ms OR STA_UNSYNC        │
  │ • Evaluate UTC validity window  │   │ • Accept low-impact telemetry │   │ • REJECT pure timestamp capability     │
  │ • Admitted directly             │   │ • Require Challenge-Response  │   │ • REQUIRE TARGET CHALLENGE-RESPONSE    │
  │                                 │   │   for containment actions     │   │ • Enter SAFE_HOLD if partitioned       │
  └─────────────────────────────────┘   └───────────────────────────────┘   └────────────────────────────────────────┘
```

### 2.3 Target-Side Challenge-Response Protocol (Zero-Clock Dependency)

When clock uncertainty $\mathcal{U}_{\text{clock}} > \mathcal{U}_{\text{threshold}}$ (e.g. $50\text{ ms}$) or during network partitions, timestamp comparisons fail closed. The target PEP enforces absolute freshness via **Challenge-Response Nonce Binding**:

$$\Phi_{\text{admit\_challenge}}(\mathcal{C}, \mathcal{N}_{\text{target}}) = \begin{cases}
\text{Admitted}, & \text{if } \text{Sig}_{\text{auth}}(\mathcal{C}) \text{ valid} \land \mathcal{C}.\text{target\_nonce} == \mathcal{N}_{\text{target}} \land (t_{\text{now\_boot}} - t_{\text{issued\_boot}} \le \Delta t_{\text{challenge\_ttl}}) \\
\text{Rejected}, & \text{otherwise}
\end{cases}$$

1. Target PEP generates 128-bit cryptographic challenge nonce $\mathcal{N}_{\text{target}}$ bound to its local boot-time monotonic coordinate $t_{\text{target\_boot}}$.
2. Requesting broker transmits $\mathcal{N}_{\text{target}}$ inside `ActionProposalObject`.
3. Authority Zone 3A signs capability token explicitly binding `target_challenge_nonce = \mathcal{N}_{\text{target}}`.
4. Target PEP verifies that the returned nonce matches its pending challenge and that elapsed time in **local `CLOCK_BOOTTIME`** is $\le 2,000\text{ ms}$.
5. **Security Property:** Wall-clock synchronization between host nodes is **completely eliminated** from the security predicate.

---

## 3. Comparative Systems Analysis: K-ARGUS vs. Tetragon vs. Falco

To establish K-ARGUS as the definitive standard in zero-trust systems security, its architecture is evaluated against the industry leaders in runtime security and kernel telemetry: **Cilium/Tetragon** and **Sysdig/Falco**.

### 3.1 Ten-Vector Architectural Comparison Matrix

| Architectural Vector | Sysdig / Falco (v0.38+) | Cilium / Tetragon (v1.1+) | K-ARGUS / K-MESH (v2.1 Contender Standard) |
|---|---|---|---|
| **1. Primary Kernel Interception** | Syscall tracepoints (`sys_enter_*`, `sys_exit_*`) via ring buffer / kernel module | Inline eBPF LSM hooks (`bpf_lsm_*`), kprobes, and tracepoints | **Inline `bpf_lsm` hooks (`bpf_lsm_bprm_check_security`, `bpf_lsm_socket_connect`, `bpf_lsm_file_open`) + XDP driver ring buffer** |
| **2. Enforcement Capability** | Reactive userspace alert; kill via userspace SIGKILL or gVisor sandbox | In-kernel synchronous SIGKILL via `bpf_send_signal` or LSM `-EPERM` | **Dual-Path: In-kernel sub-microsecond LSM/XDP fast drops ($\le 2\ \mu\text{s}$) + target-side sovereign capability admission ($\Phi_{\text{admit}}$)** |
| **3. Process Anchoring** | `/proc/<pid>` backfilling + numeric PID/TGID (Vulnerable to PID recycling) | In-kernel `execve_map` tracking `exec_id` cookie + parent hierarchy | **Canonical 5-Tuple Anchor: $\langle \text{HostBootUUID}, \text{cgroup\_id}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$** |
| **4. Sub-Tick PID Birth Granularity** | Tick-quantized (`USER_HZ` / 10ms); blind to sub-tick spawn races | BPF ktime cookie generated at execve entry | **Pinned `pidfd` descriptor handle + in-kernel nanosecond timestamp + nsfs inode verification** |
| **5. Cryptographic Provenance** | None (Raw JSON / protobuf event over local gRPC / stdout) | Mutual TLS between Tetragon daemon and gRPC collector | **DSSE signed envelopes (Ed25519 + BLAKE3) conforming to in-toto specifications; tamper-evident proof chains** |
| **6. Replay & Equivocation State** | In-memory stream; duplicate events accepted without barrier | Ephemeral in-memory stream buffers | **Crash-consistent, generation-ordered WAL & snapshot journal; domain-separated ADR-0017 BLAKE3 index keys** |
| **7. Clock Skew & Partition Handling** | Assumes monotonic host clock; no cross-node consensus | Relies on Kubernetes/host wall clock synchronization | **5-Point Temporal Coordinate ($\mathcal{T}$), `adjtimex` uncertainty bounds, target-side challenge-response fallback** |
| **8. Actuator Containment Reversibility** | Irreversible process termination (`kill -9`) | Process termination (`bpf_send_signal`) | **Prioritized Tier E1 Reversible Cgroup Freeze (`cgroup.freeze`) with asynchronous `cgroup.events` confirmation** |
| **9. Ingestion Syscall Overhead** | `epoll_wait` on event buffer per batch | Ring buffer poll / busy drain | **Hybrid Zero-Syscall Ringbuffer Ingestion (`ring_buffer__consume` busy-drain + epoll sleep fallback, flags=0)** |
| **10. Memory & Resource Guarantee** | > 150 MB resident memory typical in production | 50–100 MB resident memory typical | **$\le 32\text{ MB}$ strict resident memory ceiling, 16 MiB weighted queue budget, bounded static tables** |

### 3.2 Deep Dive: Tetragon's `execve_map` & `exec_id` Cookie

Tetragon eliminates `/proc` scraping races by generating an in-kernel execution cookie at `bprm_execve`:

```c
/* Cilium Tetragon pattern: bpf/process/bpf_process.h */
struct msg_exec {
    __u64 exec_id;       /* (bpf_ktime_get_ns() & 0xFFFFFFFF) | ((__u64)bpf_get_prandom_u32() << 32) */
    __u64 ppid;
    __u32 pid;
    __u32 tid;
    ...
};
```

**Where K-ARGUS Advances Beyond Tetragon:**
Tetragon's `exec_id` cookie is purely kernel-local. When process telemetry crosses host boundaries or persists across node reboots, the ephemeral 64-bit cookie loses global collision resistance.  
K-ARGUS solves this via **ADR-0017 Process Anchoring**:
$$\mathcal{K}_{\text{target}} = \text{BLAKE3-Derive-Key}\left( \text{HostBootUUID} \mathbin{\Vert} \text{cgroup\_id} \mathbin{\Vert} t_{\text{birth\_ns}} \mathbin{\Vert} \text{host\_pid} \mathbin{\Vert} \text{mnt\_ns\_id} \right)$$
This yields a **globally collision-resistant 256-bit identifier** that remains cryptographically bound across the distributed mesh, through host reboot cycles, and across Linux container namespace boundaries.

### 3.3 Deep Dive: Falco's Thread Table & PID Wrap-Around Pitfalls

Falco relies on a userspace "thread table" populated by parsing `/proc` during initialization and updating it from syscall tracepoints (`sys_enter_clone`, `sys_exit_execve`, `sys_enter_sched_process_exit`).

**The Two Failure Modes Falco Experiences:**
1. **The Short-Lived Process Race:** A container spawns `sh -c "cat /etc/shadow | nc ..."` and exits in $< 3\text{ ms}$. Before Falco's userspace process receives the event and attempts to inspect `/proc/<pid>/cgroup` or open its namespace, the process is dead. Falco emits an alert with `container_id = unknown` and `user = unknown`.
2. **PID Recycling Ambiguity:** When processes churn rapidly, the Linux PID counter wraps around (e.g. 32,768). An innocent workload spawned 2 minutes later reuses the exact same PID. Any retrospective enforcement directed at `PID` terminates the innocent workload.

**K-ARGUS Architectural Resolution:**
- **Zero Userspace Scraping on Event Ingestion:** All process coordinates (`cgroup_id`, `mnt_ns_id`, `pid`, `ppid`, `uid`, `gid`, `comm`) are extracted **atomically in the kernel LSM probe** using CO-RE helpers (`bpf_get_current_cgroup_id()`, `bpf_get_current_task()`, `bpf_d_path()`) and emitted directly into the lock-free ring buffer.
- **Pinned `pidfd` File Handles:** When target-side rechecks occur, K-ARGUS uses `pidfd_open(pid, 0)`. The resulting file descriptor pins the kernel's `struct pid` allocation; the kernel will **never reuse that process identity** as long as the descriptor remains open, completely eliminating PID wrap-around attacks.

---

## 4. Workstream 1: Cross-Host Freshness & Durable Replay Lifecycle

### 4.1 Bounded Capacity Lifecycle: The Flaw of LRU & The Fencing Protocol

#### Mathematical Proof: Vulnerability of LRU Eviction in Replay State
Let $\mathcal{R}$ be a replay store with maximum capacity $C$ entries. Suppose $\mathcal{R}$ implements Least-Recently-Used (LRU) eviction.
1. Target $\mathcal{T}_0$ is admitted at sequence number $s_0 = 100$, recorded in $\mathcal{R}$.
2. An adversary observes $M$ valid transactions or synthesizes $C$ benign process targets $\mathcal{T}_1, \mathcal{T}_2, \dots, \mathcal{T}_C$.
3. As each $\mathcal{T}_i$ is committed, $\mathcal{T}_0$ is evicted from $\mathcal{R}$ because it is the least recently accessed entry.
4. The adversary retransmits the previously accepted capability token $\mathcal{C}_0$ with sequence number $s_0 = 100$.
5. Because $\mathcal{T}_0$ is absent from $\mathcal{R}$, the admission gate initializes $\mathcal{T}_0$'s sequence tracker to base state and **admits the replayed capability**.
$$\boxed{ \text{LRU Eviction} \implies \text{Replay Resistance Complexity } O(C) \text{ (Broken)} }$$

#### The Canonical Solution: Cryptographically Audited Incarnation Fencing
K-ARGUS strictly prohibits LRU eviction. Storage capacity is managed through **Three Invariant Gates**:

```
                               ┌────────────────────────────────────────────────────────┐
                               │           REPLAY STORAGE CAPACITY MANAGEMENT           │
                               └────────────────────────────────────────────────────────┘
                                                            │
                 ┌──────────────────────────────────────────┼──────────────────────────────────────────┐
                 ▼                                          ▼                                          ▼
┌─────────────────────────────────┐        ┌─────────────────────────────────┐        ┌─────────────────────────────────┐
│   GATE 1: IMMUNITY WINDOW       │        │   GATE 2: VERIFIED RETIREMENT   │        │   GATE 3: INCARNATION FENCE     │
├─────────────────────────────────┤        ├─────────────────────────────────┤        ├─────────────────────────────────┤
│ Any target record whose token   │        │ A target record is eligible for │        │ Pre-journal nodes or nodes      │
│ validity window (10s max lease) │        │ compaction ONLY when:           │        │ recovering from total loss      │
│ has not expired in BOTH UTC and │        │ 1. Host process has terminated  │        │ publish a new IncarnationUUID;  │
│ CLOCK_BOOTTIME is IMMUNE to     │        │ 2. cgroup is destroyed          │        │ all older peer sessions are     │
│ deletion. Eviction is refused.  │        │ 3. Signed TOMBSTONE is recorded │        │ fenced and renegotiated.        │
└─────────────────────────────────┘        └─────────────────────────────────┘        └─────────────────────────────────┘
```

### 4.2 Bounded Durable Equivocation Proof Retention

`DurableMeshReplayStore` records BLAKE3 content digests in the WAL to achieve high throughput and compact disk storage. However, constructing a signed DSSE Equivocation Certificate requires the physical competing frames.

#### Vault Architecture Specification
- **Storage Subdirectory:** `/var/lib/kargus/kargus-mesh/proof-vault/`
- **File Format:** Content-addressed file naming: `<peer_spiffe_sha256>_<sequence_dot>_<content_digest_hex>.dsse`
- **Capacity Bound:** At most $K = 4$ full frames retained per peer identity ($64 \times 4 \times 64\text{ KiB} \le 16\text{ MiB}$ resident ceiling).
- **Atomic Persistence:** Each frame is written to a temporary sibling file, `fsync()`ed, renamed atomically, and the parent directory is `fsync()`ed.
- **Eviction Invariant:** If the vault is full, older verified non-conflicting frames are pruned **only if** their dot is older than the peer's high-watermark minus the 2,048-dot sliding window.

---

## 5. Workstream 2: Identity-to-Kernel-Enforcement Trust Chain

### 5.1 The Privileged Trusted BPF Loader (`kargus-loader`)

#### Threat Model: Why PEP Must Not Load BPF Code
If the target PEP daemon (`kargus-pep`) possesses `CAP_BPF` or `CAP_SYS_ADMIN` to load arbitrary BPF programs, a compromise of the PEP (e.g. through a memory corruption bug in IPC parsing) allows the adversary to load malicious BPF programs, disable kernel LSM hooks, or hijack network sockets.

#### Separation of Privilege Architecture
To enforce strict Zone Isolation, BPF lifecycle management is isolated into a dedicated root-owned, ephemeral daemon: `kargus-loader`.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 KARGUS-LOADER (Privileged)                              │
│                                                                                        │
│  1. Verifies SHA-256 Digest of ELF Probes against Immutable Package Manifest           │
│  2. Validates Kernel BTF (/sys/kernel/btf/vmlinux) CO-RE Relocations                   │
│  3. Performs bpf_prog_load() & bpf_link_create()                                       │
│  4. Pins Programs & Maps to /sys/fs/bpf/kargus/ (Mode 0600, Owner root)                │
│  5. Delegates Map File Descriptors via Unix Domain Socket SCM_RIGHTS to kargus-pep     │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │ SCM_RIGHTS (File Descriptor Passing)
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                  KARGUS-PEP (Unprivileged)                             │
│                                                                                        │
│  • Holds ZERO ambient capabilities (AmbientCapabilities=, CapabilityBoundingSet=)      │
│  • Inspects pinned link/map integrity via BPF_OBJ_GET_INFO_BY_FD                       │
│  • Updates denial rules using passed map descriptors under exclusive process lock     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

#### Verification Pipeline Steps in `kargus-loader`:
1. **ELF Digest Attestation:** Computes BLAKE3/SHA-256 of `/usr/lib/kargus/bpf/kargus_lsm_exec.bpf.o` and compares against the cryptographically signed release manifest `/etc/kargus/manifest.sig`.
2. **BTF CO-RE Compatibility:** Reads `/sys/kernel/btf/vmlinux`; verifies that `struct task_struct`, `struct css_set`, and `struct cgroup` contain all required offset fields.
3. **Map Pinning & Fencing:** Opens `/sys/fs/bpf/kargus/kargus_denied_cgroups_v2`. Enforces single-writer ownership via file advisory lock (`flock(LOCK_EX | LOCK_NB)`).

### 5.2 Closing the Sub-Tick Process Birth Ambiguity via `pidfd`

Linux `/proc/<pid>/stat` exposes process start time in field 22 (`starttime`), quantized in system jiffies (`USER_HZ`, typically 100 ticks/sec or $10\text{ ms}$).

#### The Attack Vector: Sub-Tick Process Collision
1. Legitimate workload container spawns process $P_1$ with PID 4096 at $t = 10.001\text{s}$.
2. $P_1$ exits at $t = 10.005\text{s}$.
3. Adversary spawns malicious process $P_2$ which is allocated recycled PID 4096 at $t = 10.008\text{s}$.
4. Both $P_1$ and $P_2$ share the exact same `starttime` bucket in `/proc/4096/stat` ($1000\text{ ticks}$).
5. A policy targeting $P_1$ erroneously admits or binds actions to $P_2$.

#### The K-ARGUS Resolution:
```
  Target Identification Request
               │
               ▼
  1. Open pidfd_open(pid, 0)
     ├── Obtains non-recycled kernel refcount on struct pid
     └── Fails immediately with ESRCH if process exited
               │
               ▼
  2. Pin /proc/<pid>/ descriptor via openat(pidfd, ...)
     └── O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW
               │
               ▼
  3. Validate nsfs mount namespace descriptor
     └── Verify fstatfs(mnt_fd).f_type == 0x6e736673
               │
               ▼
  4. Compare Canonical 5-Tuple process anchor
     └── HostBootUUID + cgroup_id + pidfd_birth_nsec + host_pid + mnt_ns_id
```

### 5.3 RFC 5280 Compliant SPIFFE X.509-SVID Validation

Under the **SPIFFE Standards Specification (Section 5: X.509-SVID)**, target verification must enforce strict structural constraints that exceed standard Web PKI rules:

1. **Exact Single URI SAN:** The certificate MUST contain exactly one Subject Alternative Name, which MUST be a URI in the format `spiffe://<trust-domain>/<workload-id>`. IP addresses, DNS names, and email addresses are **strictly forbidden**.
2. **RFC 5280 Path Validation:**
   - Path length constraints (`pathLenConstraint`) must be strictly honored across intermediate certificates.
   - All intermediate CA certificates MUST have `basicConstraints.is_ca == true` and `keyUsage.keyCertSign == true`.
   - Leaf SVID MUST have `basicConstraints.is_ca == false` (or omitted) and `keyUsage.digitalSignature == true`.
3. **Rust PKI Engine Implementation:** Integration using `webpki` / `rustls-pki-types` ensuring zero unsafe OpenSSL memory bindings.

### 5.4 Asynchronous Cgroup Freezing & `cgroup.events` Completion

In Linux Control Group v2, writing `"1"` to `cgroup.freeze` initiates state transition; the kernel freezes member tasks asynchronously. A successful `write()` syscall does **NOT** indicate that member tasks have stopped executing!

#### Completion Verification State Machine:
```
  Initiate Freeze: write(cgroup.freeze, "1\n")
               │
               ▼
  Open cgroup.events with O_RDONLY | O_CLOEXEC
               │
               ▼
  Loop with monotonic deadline (timeout = 50ms):
     ├── Read cgroup.events into bounded buffer
     ├── Parse "frozen 1"
     │     ├── If "frozen 1" present: RETURN SUCCESS (Admitted & Frozen)
     │     └── If "frozen 0": poll(POLLPRI | POLLERR, remaining_timeout)
     └── On timeout: RETURN TIMEOUT (State Unknown / Fail-Closed)
```

---

## 6. Concrete Code Specifications

### 6.1 Protobuf Protocol Extensions (`proto/kargus/v1/`)

#### Extended Wire Contracts (`proto/kargus/v1/common.proto`):
```protobuf
syntax = "proto3";

package kargus.v1;

// ClockQuality: Explicit uncertainty coordinates derived from Linux adjtimex(2)
message ClockQuality {
  // Local wall-clock timestamp in nanoseconds since Unix epoch
  uint64 wall_time_unix_ns = 1;

  // Maximum uncertainty bound in nanoseconds (maxerror + esterror)
  uint64 uncertainty_bound_ns = 2;

  // Clock synchronization state (0 = Synchronized, 1 = Degraded, 2 = Unsynchronized / STA_UNSYNC)
  uint32 sync_status = 3;

  // Host boot UUID of the timekeeping node
  string host_boot_uuid = 4;

  // Incremental node restart/incarnation counter
  uint64 incarnation_epoch = 5;
}

// ChallengeCoordinate: Zero-clock freshness proof
message ChallengeCoordinate {
  // 16-byte random challenge nonce generated by the target PEP
  bytes challenge_nonce = 1;

  // Target-local monotonic boottime when challenge was issued
  uint64 target_boottime_issued_ns = 2;

  // Maximum allowed challenge round-trip TTL in milliseconds
  uint32 challenge_ttl_ms = 3;
}
```

#### Extended Capability Token (`proto/kargus/v1/capability.proto`):
```protobuf
message CapabilityToken {
  // Existing fields 1..10 retained...

  // Optional target-side challenge nonce for zero-clock freshness verification
  bytes target_challenge_nonce = 11;

  // Clock quality assertion of the issuing authority minter
  ClockQuality minter_clock_quality = 12;

  // Target incarnation epoch required for admission
  uint64 required_target_incarnation = 13;
}
```

### 6.2 Rust Implementation Interfaces

#### 1. Clock Quality Assessor (`crates/kargus-common/src/clock.rs`)
```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockSyncState {
    Synchronized,
    Degraded { uncertainty_ns: u64 },
    Unsynchronized,
}

#[derive(Debug, Clone)]
pub struct ClockAssessment {
    pub wall_unix_ns: u64,
    pub monotonic_ns: u64,
    pub boottime_ns: u64,
    pub uncertainty_ns: u64,
    pub sync_state: ClockSyncState,
}

pub trait ClockQualityAssessor: Send + Sync {
    /// Evaluates Linux adjtimex and returns the current time coordinates with certified bounds.
    fn assess_clock(&self) -> std::io::Result<ClockAssessment>;
}
```

#### 2. Trusted BPF Loader Manifest (`crates/kargus-loader/src/manifest.rs`)
```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfProbeManifest {
    pub expected_lsm_exec_sha256: [u8; 32],
    pub expected_xdp_filter_sha256: [u8; 32],
    pub required_kernel_version_major: u32,
    pub required_kernel_version_minor: u32,
    pub pinned_maps_directory: PathBuf,
}
```

#### 3. Strict RFC 5280 SPIFFE Validator (`crates/kargus-auth/src/spiffe_validator.rs`)
```rust
pub struct StrictSpiffeValidator {
    expected_trust_domain: String,
    trusted_roots: webpki::RootCertStore,
}

impl StrictSpiffeValidator {
    pub fn validate_svid(&self, leaf_der: &[u8], intermediates: &[&[u8]]) -> Result<String, SpiffeValidationError> {
        // 1. Verify RFC 5280 certificate chain using webpki
        // 2. Extract and verify SAN extension
        // 3. Enforce exactly one URI SAN matching spiffe://<trust-domain>/<path>
        // 4. Reject if DNS SAN or IP SAN exists
    }
}
```

---

## 7. Phased Implementation Roadmap & Rollout Sequence

To maintain continuous verification and avoid regressions against the 1,055 semantic invariants, execution is organized into **Three Phased Batches**:

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ BATCH 1: Cross-Host Clock Uncertainty & Target Challenge Protocol (ENG-04 / ENG-09)   │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Implement `ClockQualityAssessor` wrapping Linux `adjtimex(2)` in `kargus-common`.    │
│ 2. Extend Protobuf schemas in `contracts/protobuf` and `proto/kargus/v1`.              │
│ 3. Add `target_challenge_nonce` evaluation in `kargus-pep::admission`.                 │
│ 4. Wire challenge-response generation into `TargetPepPipeline`.                        │
│ 5. Verification: Mock `adjtimex` clock skew test suite; verify zero-clock admission.   │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ BATCH 2: Replay Storage Compaction Fencing & Full Proof Vault (ENG-06 / ENG-10)       │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Implement `DurableEquivocationProofStore` in `kargus-mesh` (bounded 16 MiB vault). │
│ 2. Add cryptographically audited TOMBSTONE records to `PersistentTargetSequenceStore`. │
│ 3. Implement Incarnation Fencing protocol for first-upgrade peer migrations.           │
│ 4. Verification: Power-loss simulation; verify corrupt records fail closed.             │
└────────────────────────────────────────────────────────────────────────────────────────┘
                                            │
                                            ▼
┌────────────────────────────────────────────────────────────────────────────────────────┐
│ BATCH 3: Identity-to-Kernel Trust Chain & Dedicated BPF Loader (ENG-03 / ENG-10)      │
├────────────────────────────────────────────────────────────────────────────────────────┤
│ 1. Implement privileged `kargus-loader` daemon with bytecode hash verification.        │
│ 2. Wire SCM_RIGHTS file descriptor delegation between `kargus-loader` and PEP.        │
│ 3. Bind target rechecks to `pidfd` descriptor in `kargus-pep::recheck`.                │
│ 4. Implement asynchronous `cgroup.events` polling state machine in `CgroupActuator`.   │
│ 5. Implement strict RFC 5280 `webpki` SPIFFE certificate chain validator.              │
│ 6. Verification: Execute `verify_project.py`; run negative hardening matrix L4–L7.     │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

---

## 8. Requirements Traceability Matrix

| Requirement ID | Finding ID | Invariant ID | Target Component | Architectural Benchmark Closed |
|---|---|---|---|---|
| `REQ-TIME-001` | FIX-002, FIX-020 | `INV-E03`, `P6.7-01` | `kargus-common::clock` | Linux `adjtimex` uncertainty bounds & `CLOCK_BOOTTIME` separation |
| `REQ-TIME-002` | FIX-039, FIX-042 | `INV-AUTH-03`, `P5.5-11` | `kargus-auth`, `kargus-pep` | Target-side challenge nonce fallback for degraded clock regimes |
| `REQ-REPLAY-001` | FIX-001, FIX-045 | `INV-KEY-05`, `P6.7-03` | `kargus-pep::replay` | Crash-consistent WAL, single-writer flock, fsync directory ordering |
| `REQ-REPLAY-002` | FIX-053, FIX-054 | ADR-0017, `INV-AUTH-14` | `kargus-auth::sequences` | Persistent target sequence allocation via ADR-0017 BLAKE3 key |
| `REQ-REPLAY-003` | FIX-043, FIX-055 | `P6.7-04`, `INV-E04` | `kargus-mesh` | 16 MiB proof vault; auditable tombstones; strict ban on LRU eviction |
| `REQ-KERN-001` | FIX-003, FIX-034 | ADR-0015, `P7.2-02` | `kargus-loader` | Bytecode hash attestation, BTF CO-RE validation, atomic map pinning |
| `REQ-KERN-002` | FIX-014, FIX-021 | ADR-0017, `P7.3-01` | `kargus-pep::recheck` | Pinned `pidfd` liveness, nsfs inode verification, sub-tick resolution |
| `REQ-KERN-003` | FIX-017, FIX-047 | ADR-0024, `P7.4-01` | `kargus-pep::cgroup` | Asynchronous `cgroup.events` polling; verified `frozen 1` postcondition |
| `REQ-AUTH-001` | FIX-008, FIX-049 | ADR-0020, `INV-AUTH-04` | `kargus-auth::spiffe` | RFC 5280 strict single URI SAN validation via `webpki` |
