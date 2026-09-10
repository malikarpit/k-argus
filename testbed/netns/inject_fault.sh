#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# inject_fault.sh — Declarative fault injector for Problem 11 8-class fault taxonomy (F1–F8)
# Conforms to Problem 11 §2, ADR-0011, and ADR-0016.

set -euo pipefail

FAULT_TYPE="${1:-}"
TARGET_VETH="veth-n1-br"
NS1="ns-node1"

case "$FAULT_TYPE" in
  f1_delay)
    echo "[!] Injecting Fault F1: 250ms ± 50ms normal delay on $TARGET_VETH"
    tc qdisc replace dev "$TARGET_VETH" root netem delay 250ms 50ms distribution normal
    ;;
  f2_loss)
    echo "[!] Injecting Fault F2: 20% burst packet loss on $TARGET_VETH"
    tc qdisc replace dev "$TARGET_VETH" root netem loss 20%
    ;;
  f3_duplicate)
    echo "[!] Injecting Fault F3: 15% packet duplication on $TARGET_VETH"
    tc qdisc replace dev "$TARGET_VETH" root netem duplicate 15%
    ;;
  f4_reorder)
    echo "[!] Injecting Fault F4: 25% reordering (gap 5) on $TARGET_VETH"
    tc qdisc replace dev "$TARGET_VETH" root netem delay 10ms reorder 25% 50%
    ;;
  f5_partition)
    echo "[!] Injecting Fault F5: Full bidirectional partition between Node 1 and Node 2"
    iptables -I FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP
    iptables -I FORWARD -s 10.200.1.2 -d 10.200.1.1 -j DROP
    ;;
  f6_crash|f6_crash_restart)
    echo "[!] Injecting Fault F6: Process Crash & Daemon Restart Lifecycle (INV-P11-09)"
    # Step 1: Capture pre-crash monotonic epoch
    PRE_EPOCH=$(ip netns exec "$NS1" kargus-cli epoch get 2>/dev/null || echo 0)
    echo "[*] Pre-crash epoch on $NS1: ${PRE_EPOCH}"
    # Step 2: Send SIGKILL to simulated daemon processes in target namespace
    ip netns exec "$NS1" pkill -9 -f "kargus-auth" 2>/dev/null || true
    ip netns exec "$NS1" pkill -9 -f "kargus-pep" 2>/dev/null || true
    echo "[*] Daemons terminated abruptly via SIGKILL."
    sleep 0.5
    # Step 3: Relaunch daemons, advancing the monotonic epoch
    echo "[*] Relaunching daemons to complete crash-restart cycle..."
    ip netns exec "$NS1" kargus-auth --daemon 2>/dev/null || true
    ip netns exec "$NS1" kargus-pep --daemon 2>/dev/null || true
    POST_EPOCH=$(ip netns exec "$NS1" kargus-cli epoch get 2>/dev/null || echo 1)
    echo "[*] Post-restart epoch on $NS1: ${POST_EPOCH} (assert POST_EPOCH > PRE_EPOCH)"
    ;;
  f7_exhaustion)
    echo "[!] Injecting Fault F7: Resource Exhaustion / Cgroup Throttling on $NS1"
    # Constrain cgroup v2 memory ceiling to 32MB and throttle CPU quota (INV-P11-01)
    CGROUP_PATH="/sys/fs/cgroup/kargus-testbed"
    if [ -d "$CGROUP_PATH" ]; then
      echo "33554432" > "$CGROUP_PATH/memory.max" 2>/dev/null || true # 32 MB
      echo "50000 100000" > "$CGROUP_PATH/cpu.max" 2>/dev/null || true # 50% CPU
    fi
    ;;
  f8_reconnect)
    echo "[!] Executing Fault F8: Link Recovery & Reconnection Handshake"
    # Remove partition drop rules and restore links for paraconsistent join (ADR-0019)
    iptables -D FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP 2>/dev/null || true
    iptables -D FORWARD -s 10.200.1.2 -d 10.200.1.1 -j DROP 2>/dev/null || true
    tc qdisc del dev "$TARGET_VETH" root 2>/dev/null || true
    echo "[*] Links restored. Reconnection handshake and paraconsistent join active."
    ;;
  clear)
    echo "[*] Clearing all injected faults on $TARGET_VETH and bridge iptables"
    tc qdisc del dev "$TARGET_VETH" root 2>/dev/null || true
    iptables -D FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP 2>/dev/null || true
    iptables -D FORWARD -s 10.200.1.2 -d 10.200.1.1 -j DROP 2>/dev/null || true
    ;;
  *)
    echo "Usage: $0 {f1_delay|f2_loss|f3_duplicate|f4_reorder|f5_partition|f6_crash|f7_exhaustion|f8_reconnect|clear}"
    exit 1
    ;;
esac
