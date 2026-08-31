# macOS Developer & Testing Guide for K-ARGUS

**Purpose:** Comprehensive guide for developing and testing K-ARGUS on macOS machines.  
**Target Audience:** Core engineering team (Engineers 1, 2, and 3).  
**Key Problem:** macOS uses the Darwin kernel (XNU), which **lacks** the Linux eBPF LSM subsystem (`bpf_lsm`), Linux cgroups v2 (`cgroup.freeze`), Linux network namespaces (`ip netns`), and Linux seccomp filters.

---

## 1. The 3-Tier Testing Architecture

To enable rapid local development while ensuring 100% fidelity with the target Linux kernel, we follow the tiered workflow used by systems projects like Cilium and Tetragon:

```text
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                        K-ARGUS 3-TIER MAC TESTING ARCHITECTURE                         │
├────────────────────────────────┬───────────────────────────────┬───────────────────────┤
│ Tier 1: Mac Inner Dev Loop     │ Tier 2: Local Linux Kernel VM │ Tier 3: Multi-Node    │
│ (0 to 2 seconds)               │ (5 to 10 seconds)             │ Showcase Testbed      │
├────────────────────────────────┼───────────────────────────────┼───────────────────────┤
│ • Native macOS terminal        │ • Lima VM / OrbStack / Docker │ • 2-Node Netns bridge │
│ • Cargo check & unit tests     │ • Real Linux Kernel 6.8+      │ • Real attack inject  │
│ • Cross-compile BPF bytecode   │ • Real eBPF LSM verifier      │ • Real cgroup freeze  │
│ • Mock synthetic event stream  │ • Real ring buffer & drops    │ • Real net partition  │
│ • 100% of Zone 2 analytics     │ • Root privilege isolation    │ • Sub-10ms E2E trace  │
└────────────────────────────────┴───────────────────────────────┴───────────────────────┘
```

---

## 2. Engineer-by-Engineer Testing Matrix

### Engineer 1: Kernel eBPF LSM & Ingress Datapath (Zone 0 & Zone 1)
* **The Challenge:** macOS cannot run Linux eBPF programs or load LSM hooks.
* **The Solution:**
  1. **Inner Loop on Mac (Syntax & Cross-Compilation):**
     Mac's native Clang can compile eBPF C code directly to the `bpf` target:
     ```bash
     clang -target bpf -O2 -g -c kernel/bpf/src/kargus_lsm_exec.bpf.c -o /tmp/test.o
     ```
     This validates C syntax, struct memory alignments, and BPF helper signatures in <1 second without leaving macOS.
  2. **Real Kernel Verification (Inside Lima VM):**
     To run the eBPF verifier, attach the LSM hook, and test ring buffer events:
     ```bash
     lima make bpf-build
     lima sudo make smoke
     ```
     The smoke harness spawns a child process inside the Linux VM, catches the event in the kernel, and validates receipt in `kargus-obs`.

---

### Engineer 2: Core Analytics, DAG Engine & Cryptography (Zone 2)
* **The Challenge:** Complex graph mathematics, $N_{\text{eff}}$ anti-collusion algorithms, and DSSE signing.
* **The Solution:**
  1. **100% Native on macOS:**
     Zone 2 is pure, memory-safe Rust with zero Linux kernel API dependencies. Engineer 2 works **entirely on macOS** without needing a VM for daily development:
     ```bash
     # Run all unit tests, proptest property suites, and invariant checks natively
     cargo test -p kargus-common
     cargo test -p kargus-assess
     python3 tools/verify_project.py
     ```
     Runs in under 2 seconds on Apple Silicon.

---

### Engineer 3: Distributed Mesh, Authority, PEP & Testbed (Zone 3)
* **The Challenge:** Needs Linux network namespaces (`ip netns`), cgroups v2 (`cgroup.freeze`), and veth pairs for mesh exchange and containment.
* **The Solution:**
  1. **Protocol & Admission Logic on Mac:**
     The 10-tuple capability minting (`crates/kargus-auth`) and the 10-point admission predicate ($\Phi_{\text{admit}}$ in `crates/kargus-pep`) run natively on Mac using mock cgroup tables:
     ```bash
     cargo test -p kargus-auth
     cargo test -p kargus-pep
     ```
  2. **Real Network Namespaces & Cgroup Freeze (Inside Lima VM):**
     Inside the Linux VM, run the automated testbed scripts:
     ```bash
     # 1. Initialize two isolated network namespaces connected via veth
     lima sudo ./testbed/netns/setup-two-node.sh

     # 2. Test mTLS peer exchange across namespaces
     lima sudo make testbed-run-exchange

     # 3. Test real cgroup freeze actuation
     lima sudo make testbed-run-containment

     # 4. Test network partition fail-closed behavior
     lima sudo ./testbed/netns/fault_injector.sh --partition
     ```

---

## 3. Fast Setup: 3 Options for Local Linux Kernel on Mac

### Option A (Recommended): Lima (Linux Virtual Machines on macOS)
Lima is the lightweight, open-source standard for running Linux on macOS with native Apple Virtualization.framework and VirtioFS:

1. **Install Lima:**
   ```bash
   brew install lima
   ```
2. **Start the K-ARGUS VM:**
   ```bash
   limactl start testbed/lima/kargus-vm.yaml
   ```
   *(Boots an Ubuntu 24.04 VM with Kernel 6.8+, eBPF LSM, cgroup v2, and netns enabled, automatically mounting your project directory).*
3. **Run Commands from your Mac Terminal:**
   ```bash
   lima make bpf-build
   lima sudo make smoke
   ```

### Option B: OrbStack
If you already use [OrbStack](https://orbstack.dev/):
- Create an Ubuntu 24.04 machine in 2 seconds via the OrbStack UI or CLI:
  ```bash
  orb create ubuntu:24.04 kargus-vm
  orb -m kargus-vm sudo make smoke
  ```

### Option C: Docker Desktop / Devcontainer
Run an isolated privileged container utilizing Docker's Linux VM backend:
```bash
docker run --rm -it --privileged -v $(pwd):/workspace -w /workspace ubuntu:24.04 bash
```

---

## 4. Final Showcase Execution on Mac

For the final 3-engineer showcase, you do **not** need separate physical machines. The entire demonstration runs from your Mac terminal executing against the local Linux VM:

```bash
# In your Mac terminal:
$ lima sudo make netns-up
$ lima kargus status
$ lima kargus testbed spawn-workloads
$ lima kargus testbed inject-attack --container victim-worker --exec "/tmp/evil_shell"
# -> Shows live sub-10ms eBPF LSM interception, DSSE signing, mTLS exchange,
#    N_eff fusion, and cgroup.freeze containment!
```
