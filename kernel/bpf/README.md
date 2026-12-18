# K-ARGUS Kernel BPF Subsystem (Zone 0)

**License & Status:** Apache-2.0 — Public Open-Source Documentation  
**Role:** In-kernel Linux Security Module (LSM) hooks and lock-free event streaming.  
**Prerequisites:** Linux kernel >= 5.15 LTS compiled with `CONFIG_BPF_LSM=y`, `CONFIG_BPF_SYSCALL=y`, and `CONFIG_DEBUG_INFO_BTF=y`.

## Architectural Rules
1. **Zero Policy Evaluation:** In-kernel probes perform inline drop checks based on pre-populated BPF maps, but do not perform complex graph evaluation or heuristic scoring.
2. **Microsecond Latency:** Target inline drop latency $\le 5\ \mu\text{s}$.
3. **Canonical Process Anchors:** Every event binds to $\langle \text{HostBootUUID}, \text{cgroup\_uuid}, \text{pidfd\_birth\_nsec}, \text{host\_pid}, \text{mnt\_ns\_id} \rangle$.
