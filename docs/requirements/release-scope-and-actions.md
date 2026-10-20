# K-ARGUS Core Release Scope & Admissible Action Catalog

**Document Version:** `1.0.0-CANONICAL`  
**Status:** Canonical Release Scope & Admissible Action Specification (`C00-B04` / `ENG-00-B04`).  
**Classification:** 🔒 PROPRIETARY & CONFIDENTIAL.  
**Governing Standard:** Section 9 Batch `C00-B04` of [`12_VERIFIED_PROJECT_COMPLETION_ROADMAP.md`](file:///Users/arpit/projects/k-mesh/docs/architecture-gap-and-evolution/12_VERIFIED_PROJECT_COMPLETION_ROADMAP.md) and [`03_DECISION_REGISTER.md`](file:///Users/arpit/projects/k-mesh/specs/engineering-blueprint/03_DECISION_REGISTER.md).

---

## 1. Supported Release Platform & Target Matrix

| Component | In-Scope Production Target | Development / Emulation Target | Unsupported / Deferred |
|---|---|---|---|
| **OS Kernel** | Linux x86_64 $\ge$ 5.15 LTS (BTF + BPF LSM enabled) | Ubuntu 24.04 Linux 6.8 ARM64 (`lima-kargus-vm`) | Linux < 5.15, non-LSM kernels |
| **Zone 0 (eBPF)** | Clang BPF CO-RE, `bpf_lsm` hooks, `BPF_MAP_TYPE_RINGBUF` | Local compilation and static layout tests | kprobes/tracepoints in critical path |
| **Zone 1 (Broker)** | Rust 1.94.1 (`CAP_NET_ADMIN`, unprivileged UID) | Darwin/Linux portable Rust (`kargus-obs`) | Root execution, raw socket sniffing |
| **Zone 2 (Analytics)**| C++20 Analytical Engine (`kargus-assess`), systemd zero-cap | Darwin Apple Clang / Linux Clang 18 | Any ambient capability, direct actuation |
| **Zone 3 (Auth/PEP)**| Rust 1.94.1 Target PEP (`kargus-pep`), independent $\Phi_{\text{admit}}$ | Local Unix sockets and mock actuators | Bypassing PEP target sovereignty |
| **Local IPC** | Unix Domain Socket `SOCK_STREAM` + 4-byte length framing | Local stream sockets | SEQPACKET, shared memory without validation |
| **Peer Transport** | mTLS / WireGuard with SPIFFE/SPIRE SVID authentication | Loopback network namespaces | Plaintext gossip, unauthenticated broadcast |

---

## 2. Admissible Action Catalog & Symmetric Reversible Recovery

Every containment action permitted for autonomous execution in the primary loop must be strictly reversible and carry a symmetric recovery operation:

```text
┌─────────────────────────────────┬─────────────────────────────────┬──────────────────────┐
│   Containment Action (Forward)  │    Reversible Recovery (Undo)   │    Containment Tier  │
├─────────────────────────────────┼─────────────────────────────────┼──────────────────────┤
│ 1: CGROUP_FREEZE                │ 7: CGROUP_THAW                  │ Tier E1 (< 2ms)      │
│ 2: BPF_LSM_BLOCK                │ 9: BPF_LSM_RELEASE              │ Tier E2 (Microsecond)│
│ 3: NETWORK_ISOLATE              │ 8: NETWORK_RELEASE              │ Tier E3 (< 5ms)      │
│ 6: SAFE_HOLD (Default fallback) │ N/A (Zero side-effects)         │ Tier E0 (Passive)    │
└─────────────────────────────────┴─────────────────────────────────┴──────────────────────┘
```

### 2.1 Autonomous Admissible Actions (Class A)
1. **`ACTION_TYPE_SAFE_HOLD` (Wire value: 6):**
   - *Behavior:* Observation hold, telemetry escalation, zero system disruption.
   - *Target:* Any suspect process anchor.
   - *Recovery:* Automatic expiration without mutation.
2. **`ACTION_TYPE_CGROUP_FREEZE` (Wire value: 1) $\leftrightarrow$ `ACTION_TYPE_CGROUP_THAW` (Wire value: 7):**
   - *Behavior:* Freezes cgroup v2 execution via unified freezer hierarchy.
   - *Verification:* Must verify transition in `/sys/fs/cgroup/.../cgroup.events` (`frozen 1`).
   - *Recovery:* Capability-authorized thaw restores processes to running state within $\le 2\text{ ms}$.
3. **`ACTION_TYPE_BPF_LSM_BLOCK` (Wire value: 2) $\leftrightarrow$ `ACTION_TYPE_BPF_LSM_RELEASE` (Wire value: 9):**
   - *Behavior:* In-kernel LSM hook rejects unauthorized exec/connect/write syscalls (-EPERM/-EACCES).
   - *Recovery:* Explicit lease expiry in `CLOCK_BOOTTIME` or capability-scoped removal of deny flags.
4. **`ACTION_TYPE_NETWORK_ISOLATE` (Wire value: 3) $\leftrightarrow$ `ACTION_TYPE_NETWORK_RELEASE` (Wire value: 8):**
   - *Behavior:* In-kernel XDP filter drops malicious traffic from suspect IP prefix.
   - *Recovery:* Scoped removal of the specific LPM trie prefix; management subnet traffic is immune.

### 2.2 Strictly Non-Autonomous / Human-Gated Actions (Class B)
Autonomous execution of these actions by the analytics engine or authorizer is **formally prohibited**:
1. **`ACTION_TYPE_PROCESS_TERMINATE` (Wire value: 4):** Hard `SIGKILL`. Irreversible. Requires `require_human_override = true` and authenticated admin signature.
2. **`ACTION_TYPE_NODE_DRAIN` (Wire value: 5):** Fleet-level host isolation. Requires multi-party governance approval.

---

## 3. Explicitly Disabled & Out-of-Scope Subsystems

To preserve epistemic honesty and prevent scope creep, the following components are formally classified as disabled/experimental for the core release:
- **PMU Microarchitectural Inference:** Hardware performance counter estimates cannot substantiate security ground truth.
- **ML / GNN / RAG Autonomous Decision Authority:** Machine learning heuristics may only provide advisory hints to Zone 2; they carry zero authority to authorize capabilities or bypass $\Phi_{\text{admit}}$.
- **Unscoped Host Cleanup in Watchdogs:** Global firewall flushing (`iptables -F`) and recursive cgroup thawing without disposable ownership bindings are permanently removed.
