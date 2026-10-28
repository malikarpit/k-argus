#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# teardown-ten-node.sh — Destroys 10-node network namespace mesh testbed
# Conforms to ADR-0011, ADR-0016, and Phase ENG-06.

set -euo pipefail

NODE_COUNT=10
BRIDGE="br-kargus-10"
SUBNET="10.200.10"
NS_PREFIX="kargus-node"
NS_ORACLE="kargus-oracle"

echo "======================================================================"
echo " K-ARGUS 10-Node Mesh Topology Teardown"
echo "======================================================================"

# Kill any lingering kargus-mesh processes
echo "[1/4] Terminating any running mesh daemons..."
pkill -f "kargus-mesh" 2>/dev/null || true
sleep 0.5

# Delete all node namespaces
echo "[2/4] Removing node namespaces..."
for i in $(seq 1 $NODE_COUNT); do
    ip netns del "${NS_PREFIX}-${i}" 2>/dev/null || true
done
ip netns del "$NS_ORACLE" 2>/dev/null || true

# Delete bridge
echo "[3/4] Removing bridge $BRIDGE..."
ip link del "$BRIDGE" 2>/dev/null || true

# Flush any iptables FORWARD rules from fault injection
echo "[4/4] Flushing residual iptables rules..."
for i in $(seq 1 $NODE_COUNT); do
    for j in $(seq 1 $NODE_COUNT); do
        if [ "$i" != "$j" ]; then
            iptables -D FORWARD -s "${SUBNET}.${i}" -d "${SUBNET}.${j}" -j DROP 2>/dev/null || true
        fi
    done
done

# Clean up state directories
rm -rf /tmp/kargus-node-*-state 2>/dev/null || true
rm -rf /tmp/kargus-10node-certs 2>/dev/null || true
rm -f /tmp/kargus-node-*.log 2>/dev/null || true

echo ""
echo "======================================================================"
echo " TEARDOWN COMPLETE: All namespaces, bridge, and state removed."
echo "======================================================================"
