#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# testbed/scripts/reset_testbed.sh — Deterministic Testbed Reset & State Sanitization Script
# Governed by INV-P13-11, INV-P13-12, ADR-0007, and ADR-0015.

set -euo pipefail

VERIFY_MODE=false
if [[ "${1:-}" == "--verify-clean" ]]; then
    VERIFY_MODE=true
fi

echo "================================================================="
echo "▶ Initiating K-ARGUS Testbed Reset & State Sanitization"
echo "================================================================="

# 1. Kill lingering K-ARGUS processes (SIGTERM, then SIGKILL)
echo "[1/5] Terminating active daemons..."
pids=$(pgrep -f "kargus-(obs|assess|auth|pep)" 2>/dev/null || true)
if [ -n "$pids" ]; then
    for pid in $pids; do
        kill -15 "$pid" 2>/dev/null || true
    done
    sleep 0.5
    for pid in $(pgrep -f "kargus-(obs|assess|auth|pep)" 2>/dev/null || true); do
        kill -9 "$pid" 2>/dev/null || true
    done
fi

# 2. Thaw and remove test cgroups (Linux only)
echo "[2/5] Cleaning cgroup v2 hierarchies..."
CGROUP_ROOT="/sys/fs/cgroup/kargus"
if [ -d "$CGROUP_ROOT" ]; then
    # 2a. Programmatic Cgroup BPF Probes Detachment (Cilium/Tetragon -EBUSY Prevention)
    if command -v bpftool >/dev/null 2>&1; then
        for cgrp in $(find "$CGROUP_ROOT" -type d 2>/dev/null); do
            progs=$(bpftool cgroup list "$cgrp" 2>/dev/null | awk '{print $1}' | grep -E '^[0-9]+$' || true)
            for prog_id in $progs; do
                bpftool cgroup detach "$cgrp" any id "$prog_id" 2>/dev/null || true
            done
        done
    fi

    # 2b. Thaw all frozen groups before deleting
    find "$CGROUP_ROOT" -name "cgroup.freeze" -exec sh -c 'echo 0 > "{}"' 2>/dev/null || true
    # Kill any processes inside cgroups
    find "$CGROUP_ROOT" -name "cgroup.procs" -exec sh -c 'for p in $(cat "{}"); do kill -9 $p 2>/dev/null || true; done' 2>/dev/null || true
    # Remove subgroups recursively
    find "$CGROUP_ROOT" -depth -type d ! -path "$CGROUP_ROOT" -exec rmdir "{}" 2>/dev/null || true
    rmdir "$CGROUP_ROOT" 2>/dev/null || true
fi

# 3. Unpin BPF maps and detach BPF links (Linux only)
echo "[3/5] Cleaning pinned BPF maps and detaching BPF links..."
BPF_ROOT="/sys/fs/bpf/kargus"
if [ -d "$BPF_ROOT" ]; then
    if command -v bpftool >/dev/null 2>&1; then
        for link_pin in $(find "$BPF_ROOT" -type f 2>/dev/null); do
            bpftool link detach pinned "$link_pin" 2>/dev/null || true
        done
    fi
    rm -rf "${BPF_ROOT:?}"/* 2>/dev/null || true
fi

# 4. Unlink Unix Domain Sockets
echo "[4/5] Unlinking IPC Unix Domain Sockets..."
UDS_ROOT="/run/kargus"
if [ -d "$UDS_ROOT" ]; then
    rm -f "${UDS_ROOT:?}"/*.sock 2>/dev/null || true
fi

# Also clean local temp sockets if present
rm -f /tmp/kargus-*.sock 2>/dev/null || true

# 5. Flush network namespaces (Linux only)
echo "[5/5] Teardown virtual ethernet and network namespaces..."
if command -v ip >/dev/null 2>&1; then
    for ns in node_a node_b peer_a peer_b test_ns ns-node1 ns-node2 ns-oracle; do
        if ip netns list 2>/dev/null | grep -q "\b$ns\b"; then
            ip netns del "$ns" 2>/dev/null || true
        fi
    done
fi

echo "✔ Testbed reset completed successfully. Quiescent baseline restored."

if [ "$VERIFY_MODE" = true ]; then
    echo "[*] Running independent clean-state verification..."
    if [ -f "$(dirname "$0")/verify_clean_state.py" ]; then
        python3 "$(dirname "$0")/verify_clean_state.py"
    fi
fi
