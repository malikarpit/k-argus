# K-ARGUS Isolated Linux Development VM (Lima)

**Classification:** Development Testbed & Kernel Emulation Environment  
**Storage Location:** `/Users/arpit/projects/k-mesh/.lima/`  
**Guest Workspace Mount:** `/workspace/k-mesh` (pointing exclusively to `/Users/arpit/projects/k-mesh`)

---

## 1. Storage Location & Zero-Interference Isolation Architecture

To ensure that the Linux development VM never monitors, accesses, or interferes with other tasks or personal data on your Mac, this environment is strictly sandboxed.

### 1.1 Where the VM Lives
- **All VM files, disk images, sockets, and logs are stored in:**
  ```text
  /Users/arpit/projects/k-mesh/.lima/
  ```
- This directory is completely local to the `k-mesh` repository and is excluded from git tracking via `.gitignore`.
- Deleting or resetting the VM requires only `rm -rf /Users/arpit/projects/k-mesh/.lima` without leaving any residual files elsewhere on macOS.

### 1.2 Zero-Interference & Isolation Guarantees
1. **No Host Home Access (`~` Unmounted):**
   - Standard Lima templates mount the user's entire home directory (`~`), which exposes Mac Desktop, Documents, Downloads, SSH keys (`~/.ssh`), and other projects.
   - **K-ARGUS Stripped Mount:** In [`kargus-vm.yaml`](file:///Users/arpit/projects/k-mesh/testbed/lima/kargus-vm.yaml), the home directory mount is removed entirely. The VM is granted access **strictly and exclusively** to `/Users/arpit/projects/k-mesh`, mounted inside the VM at `/workspace/k-mesh`.
   - The VM cannot read, search, or alter any files outside of the `k-mesh` repository.

2. **In-Kernel eBPF LSM Sandbox:**
   - The eBPF LSM programs, ring buffers, and tracepoints developed in K-ARGUS run strictly inside the **guest Linux kernel** (Ubuntu 24.04 LTS, Apple Virtualization Framework `vz`).
   - The macOS XNU kernel and native Mac processes are never probed, hooked, or monitored.

3. **Isolated Networking:**
   - The VM communicates via isolated user-mode NAT (`vzNAT`).
   - It cannot sniff, intercept, or promiscuously monitor your Mac's physical Wi-Fi or Ethernet interfaces.

4. **Resource Bounds:**
   - **CPUs:** 4 virtual cores
   - **Memory:** 4 GiB RAM ceiling
   - **Disk:** 20 GiB sparse virtual disk (expands on demand inside `.lima/`)

---

## 2. Quick Start & Operational Commands

All commands automatically use the project-local `.lima` directory via the root [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile).

### 2.1 Starting the VM
```bash
make vm-start
```
*Or via CLI:*
```bash
LIMA_HOME="/Users/arpit/projects/k-mesh/.lima" /opt/homebrew/bin/limactl start --name=kargus-vm --tty=false testbed/lima/kargus-vm.yaml
```

### 2.2 Opening a Shell in the VM
```bash
make vm-shell
```
Once inside:
```bash
cd /workspace/k-mesh
cat /sys/kernel/security/lsm # confirms 'bpf' is active
```

### 2.3 Running Builds & Verification Tests Inside the VM
```bash
# Check VM running status
make vm-status

# Compile BPF CO-RE program and auto-generate vmlinux.h inside the VM
make vm-bpf

# Run in-kernel memory layout verification
make vm-smoke

# Run repository test suite inside the VM
make vm-test
```

### 2.4 Stopping the VM
```bash
make vm-stop
```

### 2.5 Sourcing VM Environment Variables (Optional)
If you wish to use `limactl` directly in your host terminal shell:
```bash
source testbed/lima/vm-env.sh
limactl list
limactl shell kargus-vm
```

---

## 3. Kernel & System Tunings Configured for K-ARGUS

The VM is pre-configured with critical kernel and subsystem parameters required by K-ARGUS ADRs:

1. **eBPF Program Runtime Metrics (`kernel.bpf_stats_enabled = 1`):**
   - Automatically records execution count and runtime nanoseconds for all attached BPF programs, enabling verification of the $\le 5\ \mu\text{s}$ observation datapath budget ($L_{\text{obs}}$, ADR-0015).
2. **Mesh Network Forwarding (`net.ipv4.ip_forward = 1`):**
   - Enables IP routing between isolated network namespaces (`testbed/netns/setup-two-node.sh`) for two-node mesh peer testing (ENG-06).
3. **Zero-Trust Hardened eBPF (`kernel.unprivileged_bpf_disabled = 2`):**
   - Restricts BPF syscall operations strictly to privileged callers (`CAP_BPF`/`CAP_SYS_ADMIN`), conforming to ADR-0007.
4. **Cgroups v2 Subtree Delegation (`cpuset cpu io memory pids`):**
   - Enables hierarchical cgroup v2 control for canonical 5-tuple process anchoring (`cgroup_uuid`, ADR-0017) and reversible containment via `cgroup.freeze` (ADR-0024).
5. **Toolchains Installed & Ready:**
   - C / eBPF: `clang`, `llvm-strip`, `bpftool`, `libbpf-dev`, `libelf-dev`, `zlib1g-dev`
   - Rust: `cargo`, `rustc` (Stable)
   - C++20: `g++`, `cmake`, `ninja-build`

---

## 4. Configuration Files Summary
- [`testbed/lima/kargus-vm.yaml`](file:///Users/arpit/projects/k-mesh/testbed/lima/kargus-vm.yaml): Declarative VM definition (VZ engine, kernel packages, eBPF LSM GRUB boot flags, sysctl parameters, cgroup delegation, isolated mount).
- [`testbed/lima/vm-env.sh`](file:///Users/arpit/projects/k-mesh/testbed/lima/vm-env.sh): Environment script binding `LIMA_HOME` to `/Users/arpit/projects/k-mesh/.lima`.
- [`Makefile`](file:///Users/arpit/projects/k-mesh/Makefile): Automated developer facade targets (`vm-start`, `vm-shell`, `vm-stop`, `vm-status`, `vm-bpf`, `vm-smoke`, `vm-test`).

