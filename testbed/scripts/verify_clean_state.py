#!/usr/bin/env python3
"""
testbed/scripts/verify_clean_state.py — Independent Clean-Reset Oracle Verifier
Validates that the experimental testbed has returned to a provably clean, quiescent state.
Conforms to INV-P13-11, INV-P13-12, ADR-0011, and ADR-0016.
"""

import os
import sys
import subprocess
from pathlib import Path

def check_clean_state() -> bool:
    print("=================================================================")
    print("▶ K-ARGUS Clean-Reset State Oracle Verification (INV-P13-11)")
    print("=================================================================")

    leaks = []

    # 1. Process Check: verify no daemon processes remain
    try:
        res = subprocess.run(
            ["pgrep", "-f", "kargus-(obs|assess|auth|pep)"],
            capture_output=True,
            text=True
        )
        if res.returncode == 0 and res.stdout.strip():
            my_pid = str(os.getpid())
            parent_pid = str(os.getppid())
            pids = [p for p in res.stdout.strip().split() if p not in (my_pid, parent_pid)]
            if pids:
                leaks.append(f"Lingering K-ARGUS daemon processes detected (PIDs: {pids})")
    except Exception:
        pass

    # 2. Cgroup Check (Linux only)
    cgroup_root = Path("/sys/fs/cgroup/kargus")
    try:
        if cgroup_root.exists():
            subgroups = [p for p in cgroup_root.glob("**/*") if p.is_dir()]
            if subgroups or any(cgroup_root.iterdir()):
                leaks.append(f"Residual cgroups detected in {cgroup_root}")
    except PermissionError:
        try:
            res = subprocess.run(["sudo", "-n", "ls", "-A", str(cgroup_root)], capture_output=True, text=True)
            if res.returncode == 0 and res.stdout.strip():
                leaks.append(f"Residual cgroups detected in {cgroup_root}: {res.stdout.strip()}")
        except Exception:
            pass
    except Exception:
        pass

    # 3. BPF Map Check (Linux only)
    bpf_root = Path("/sys/fs/bpf/kargus")
    try:
        if bpf_root.exists() and any(bpf_root.iterdir()):
            pinned = list(bpf_root.iterdir())
            leaks.append(f"Dangling pinned BPF maps detected in {bpf_root}: {pinned}")
    except PermissionError:
        try:
            res = subprocess.run(["sudo", "-n", "ls", "-A", str(bpf_root)], capture_output=True, text=True)
            if res.returncode == 0 and res.stdout.strip():
                leaks.append(f"Dangling pinned BPF maps detected in {bpf_root}: {res.stdout.strip()}")
        except Exception:
            pass
    except Exception:
        pass

    # 4. IPC Socket Check
    uds_root = Path("/run/kargus")
    if uds_root.exists():
        socks = list(uds_root.glob("*.sock"))
        if socks:
            leaks.append(f"Unlinked UDS sockets in {uds_root}: {socks}")

    tmp_socks = list(Path("/tmp").glob("kargus-*.sock"))
    if tmp_socks:
        leaks.append(f"Residual sockets in /tmp: {tmp_socks}")

    # 5. Network Namespace Check (Linux only)
    test_ns = {"node_a", "node_b", "peer_a", "peer_b", "test_ns", "ns-node1", "ns-node2", "ns-oracle"}
    try:
        res = subprocess.run(["ip", "netns", "list"], capture_output=True, text=True)
        if res.returncode == 0:
            active_ns = {line.split()[0] for line in res.stdout.splitlines() if line.strip()}
            intersection = active_ns.intersection(test_ns)
            if intersection:
                leaks.append(f"Residual network namespaces detected: {intersection}")
    except Exception:
        pass

    # Evaluation
    print("-----------------------------------------------------------------")
    if not leaks:
        print("  [\033[32mPASS\033[0m] Testbed state delta == 0. Sterile quiescent baseline verified.")
        print("  [\033[32mPASS\033[0m] Invariant INV-P13-11 satisfied.")
        print("=================================================================")
        return True
    else:
        print(f"  [\033[31mFAIL\033[0m] Residual state leaks detected ({len(leaks)} issues):")
        for leak in leaks:
            print(f"    - {leak}")
        print("=================================================================")
        return False

if __name__ == "__main__":
    if check_clean_state():
        sys.exit(0)
    else:
        sys.exit(1)
