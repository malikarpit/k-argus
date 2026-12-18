# K-ARGUS Operational Fault, Containment & Recovery Runbook

**License & Status:** Apache-2.0 — Public Open-Source Documentation — Canonical Operations Runbook  
**Target Systems:** K-ARGUS v0.4.0 Production Deployments  
**Governing Standard:** ADR-0007, ADR-0008, ADR-0009, ADR-0010, ADR-0015, ADR-0017, ADR-0020, ADR-0024  
**Primary Operators:** Site Reliability Engineers (SRE), Security Operations Center (SOC), Kernel Engineers  

---

## 1. Operating Scope, Platform Support & Non-Supported Environments

### 1.1 Supported Production Target
- **Operating System:** Linux distributions with systemd (Debian 12+ / Ubuntu 22.04+ / RHEL 9+ / Rocky Linux 9+).
- **Kernel Baseline:** Linux $\ge 5.15\text{ LTS}$ (x86_64 and aarch64/ARM64).
- **Mandatory Kernel Features:**
  - cgroup v2 unified hierarchy with freezer controller enabled (`cgroup.freeze`).
  - BPF CO-RE (Compile-Once Run-Everywhere) via BTF (`/sys/kernel/btf/vmlinux`).
  - In-Kernel BPF LSM (`CONFIG_BPF_LSM=y`, `lsm=...,bpf` in kernel commandline).
  - Unprivileged user namespaces / non-root daemon execution.

### 1.2 Explicitly Non-Supported Environments
- **Darwin / macOS:** Development and contract-testing host only. In-kernel eBPF LSM and cgroup v2 are non-functional on Darwin; mock and synthetic backends execute for unit and integration verification.
- **Pre-5.15 Linux Kernels:** Kernels lacking `bpf_lsm` or cgroup v2 freezer cannot enforce sub-microsecond inline vetoes or reversible containment without proxy interception.
- **Uncalibrated Hardware PMU Actuation:** Hardware PMU performance counters are strictly advisory and must never actuate direct PEP containment without cross-validated Zone 1 observation and Zone 3 capability admission.

---

## 2. Process Architecture & Topology Isolation

K-ARGUS runs as a multi-daemon, sidecar-free node system with strict 4-zone privilege separation:

| Daemon Name | Trust Domain | Linux User / Group | Capabilities | Seccomp Profile | Systemd Unit |
|---|---|---|---|---|---|
| `kargus-obs` | Zone 1 (Observation Broker) | `_kargus-obs:_kargus` | `CAP_NET_ADMIN`, `CAP_BPF` | System-call filter | `kargus-obs.service` |
| `kargus-mesh` | Zone 1M (Peer Transport) | `_kargus-mesh:_kargus` | `CAP_NET_BIND_SERVICE` | Restrictive | `kargus-mesh.service` |
| `kargus-assess` | Zone 2 (Analytical Core) | `nobody:nogroup` | **Zero (`CAP_DROP`)** | Strict Whitelist (`deploy/seccomp/kargus-assess.json`) | `kargus-assess.service` |
| `kargus-auth` | Zone 3A (Capability Minte) | `_kargus-auth:_kargus` | None | Strict Whitelist | `kargus-auth.service` |
| `kargus-pep` | Zone 3E (Target Enforcement) | `_kargus-pep:_kargus` | `CAP_SYS_ADMIN`, `CAP_BPF` | Containment whitelist | `kargus-pep.service` |

---

## 3. Threat Containment & Reversible Recovery Procedures

### 3.1 Tier 1: Reversible Process Containment (Sub-2ms SLA)
When an authorized containment CapabilityToken is minted for workload $W$, target PEP applies reversible cgroup freeze:

1. **Activation Command:**
   ```bash
   # Target PEP autonomously writes to cgroup.freeze
   echo "1" > /sys/fs/cgroup/kargus/workloads/<cgroup_uuid>/cgroup.freeze
   ```
2. **Verification of Frozen State:**
   ```bash
   cat /sys/fs/cgroup/kargus/workloads/<cgroup_uuid>/cgroup.freeze
   # Output must equal: 1
   cat /sys/fs/cgroup/kargus/workloads/<cgroup_uuid>/cgroup.events
   # Output must contain: frozen 1
   ```
3. **Reversible Thaw / Recovery:**
   Once security state reconciles or human operator authorizes release:
   ```bash
   echo "0" > /sys/fs/cgroup/kargus/workloads/<cgroup_uuid>/cgroup.freeze
   ```
   *Measured Recovery Latency SLA:* $\le 2.0\text{ ms}$ (Measured: $0.586\text{ ms}$ to $1.149\text{ ms}$).

### 3.2 Tier 2: Uninterruptible Sleep (D-State) Timeout & XDP Escalation
If a malicious process resides in uninterruptible sleep (`TASK_UNINTERRUPTIBLE` / D-state) during a syscall (e.g. hung NFS/fuse mount), cgroup freeze cannot complete immediately:
- **Watchdog Timeout:** PEP starts a $200\text{ ms}$ timer.
- **Fail-Safe Fallback:** If `cgroup.events` does not report `frozen 1` within $200\text{ ms}$, PEP immediately shifts to in-kernel fast-path packet drop via eBPF XDP/TC filter to sever network capability without killing the host.

---

## 4. Operational Partition & Split-Brain Safe-Hold Handling

Under network partitions or Byzantine peer divergence ($\mu_{\text{conf}} \ge 0.70$):
1. **Autonomous Safe-Hold Transition ($E_0$):**
   - Daemon nodes immediately refuse to expand authorization authority.
   - Capability minting stops; existing capability tokens expire after their strictly bounded TTL (default: $500\text{ ms}$).
2. **Replay Rejection on Broker Restart:**
   - Broker restart resets in-memory nonces, but replay prevention maps and epoch keys prevent replayed capability tokens from being accepted by target PEPs.
   - All historical nonces are rejected ($100.0\%$ rejection verified).
3. **Partition Clearance:**
   - When heartbeats resume and consensus latency stabilizes below $50\text{ ms}$, nodes transition from $E_0$ (`SAFE_HOLD`) to $E_1$ (`STABILIZING`), re-synchronizing peer states before permitting new actuations.

---

## 5. State Drift Reconciliation & Audit Procedures

Background reconciliation loops periodically audit kernel reality against desired declarative policy:
```bash
# Query active reconciliation drift status via CLI
kargus-cli reconciler status --json

# Trigger synchronous declarative reconciliation dry-run
kargus-cli reconciler diff --policy /etc/kargus/policy.json
```
If unintended drift is detected (e.g. an eBPF LSM probe was unattached by an administrative tool):
- Reconciler emits an alert with 5-point temporal coordinate $\mathcal{T}$.
- In `reconcile_mode: auto`, the actuator re-attaches the LSM program within $500\text{ ms}$ (measured: $0.02\text{ ms}$).

---

## 6. Offline Package Management: Install, Upgrade, Rollback & Purge

### 6.1 Clean Offline Installation
```bash
# Debian / Ubuntu
dpkg -i --force-confold dist/kargus_0.4.0_amd64.deb

# RHEL / Rocky
rpm -Uvh --replacepkgs dist/kargus-0.4.0-1.x86_64.rpm
```
- No external network access is required or attempted during package installation.
- System users `_kargus-obs`, `_kargus-mesh`, `_kargus-auth`, `_kargus-pep` are created if not present.
- Systemd units are enabled in inactive state; system administrator starts services explicitly.

### 6.2 Safe In-Place Upgrade
- Upgrades preserve `/etc/kargus/policy.json` (marked as `conffiles`).
- Cryptographic epoch keys and active session journals in `/var/lib/kargus/` are retained.
- Running daemons are reloaded gracefully using socket-activated handoff.

### 6.3 Monotonic Rollback Invariant
- Rolling back the binary package to an earlier version is supported, but **downgrading security epochs is strictly rejected**:
  $$\boxed{ \pi_{\text{new}} \le \pi_{\text{current}} \implies \text{REJECTED} }$$
- An older binary cannot execute tokens signed under an invalidated epoch key.

### 6.4 Clean Purge
```bash
# Debian / Ubuntu
apt-get purge kargus

# RHEL / Rocky
rpm -e kargus
```
- Purge removes all installed binaries, units, and default configs.
- Reversible cgroups are thawed to prevent stranded system freezes.
- Service accounts are removed per system policy.

---

## 7. Emergency Contacts & Escalation Matrix
- **Security Engineering Lead:** Arpit
- **Security Invariant Escalation:** `#kargus-core-sec`
- **Audit Verification:** `python3 tools/verify_project.py`
