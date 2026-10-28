#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# setup-ten-node.sh — Creates isolated 10-node Linux network namespace mesh testbed
# Conforms to ADR-0004, ADR-0005, ADR-0006, ADR-0011, ADR-0016, and Phase ENG-06.
#
# Network Topology:
#   Central bridge: br-kargus-10 (10.200.10.254/24)
#   Node 1..10:     kargus-node-{1..10} at 10.200.10.{1..10}/24
#   Oracle:         kargus-oracle at 10.200.10.250/24 (out-of-band monitoring)
#
# All nodes share the same L2 bridge domain, enabling full-mesh L3 reachability.
# Isolation is enforced by namespace boundaries; cross-namespace traffic requires
# explicit bridge forwarding.

set -euo pipefail

NODE_COUNT=10
BRIDGE="br-kargus-10"
SUBNET="10.200.10"
NS_PREFIX="kargus-node"
NS_ORACLE="kargus-oracle"

echo "======================================================================"
echo " K-ARGUS 10-Node Distributed Mesh Network Namespace Topology Builder"
echo "======================================================================"
echo "[INFO] Node count: $NODE_COUNT"
echo "[INFO] Bridge:     $BRIDGE ($SUBNET.254/24)"
echo "[INFO] Subnet:     $SUBNET.0/24"
echo "[INFO] Oracle:     $NS_ORACLE ($SUBNET.250/24)"
echo ""

# ── Phase 1: Cleanup any pre-existing topology ──────────────────────────────
echo "[1/4] Cleaning up pre-existing topology..."
for i in $(seq 1 $NODE_COUNT); do
    ip netns del "${NS_PREFIX}-${i}" 2>/dev/null || true
done
ip netns del "$NS_ORACLE" 2>/dev/null || true
ip link del "$BRIDGE" 2>/dev/null || true
echo "  ✓ Pre-existing namespaces and bridge removed."

# ── Phase 2: Create central bridge ──────────────────────────────────────────
echo "[2/4] Creating central bridge $BRIDGE..."
ip link add name "$BRIDGE" type bridge
ip link set dev "$BRIDGE" up
ip addr add "$SUBNET.254/24" dev "$BRIDGE"
echo "  ✓ Bridge $BRIDGE created at $SUBNET.254/24."

# ── Phase 3: Create node namespaces and wire to bridge ──────────────────────
echo "[3/4] Creating $NODE_COUNT node namespaces with veth pairs..."
for i in $(seq 1 $NODE_COUNT); do
    NS="${NS_PREFIX}-${i}"
    VETH="veth-n${i}"
    VETH_BR="veth-n${i}-br"
    NODE_IP="${SUBNET}.${i}"

    # Create namespace
    ip netns add "$NS"

    # Create veth pair
    ip link add "$VETH" type veth peer name "$VETH_BR"

    # Move node-side veth into namespace
    ip link set "$VETH" netns "$NS"

    # Attach bridge-side veth to bridge
    ip link set "$VETH_BR" master "$BRIDGE"
    ip link set "$VETH_BR" up

    # Configure IP inside namespace
    ip netns exec "$NS" ip addr add "${NODE_IP}/24" dev "$VETH"
    ip netns exec "$NS" ip link set dev "$VETH" up
    ip netns exec "$NS" ip link set dev lo up

    echo "  ✓ Node ${i}: ${NS} at ${NODE_IP}/24 (dev ${VETH})"
done

# ── Phase 4: Create oracle namespace (out-of-band monitor) ──────────────────
echo "[4/4] Creating oracle namespace $NS_ORACLE..."
    ip netns add "$NS_ORACLE"
    ip link add "veth-oracle" type veth peer name "veth-oracle-br"
    ip link set "veth-oracle" netns "$NS_ORACLE"
ip link set "veth-oracle-br" master "$BRIDGE"
ip link set "veth-oracle-br" up
ip netns exec "$NS_ORACLE" ip addr add "$SUBNET.250/24" dev "veth-oracle"
ip netns exec "$NS_ORACLE" ip link set dev "veth-oracle" up
ip netns exec "$NS_ORACLE" ip link set dev lo up
echo "  ✓ Oracle: $NS_ORACLE at $SUBNET.250/24"

# ── Summary ─────────────────────────────────────────────────────────────────
echo ""
echo "======================================================================"
echo " 10-NODE MESH TOPOLOGY INITIALIZED SUCCESSFULLY"
echo "======================================================================"
echo ""
echo " Bridge: $BRIDGE ($SUBNET.254/24)"
echo " Nodes:"
for i in $(seq 1 $NODE_COUNT); do
    echo "   [${i}] ${NS_PREFIX}-${i} at ${SUBNET}.${i}/24"
done
echo "   [O] $NS_ORACLE at $SUBNET.250/24"
echo ""
echo " Full-mesh L3 reachability via bridge. Each node is network-isolated"
echo " by namespace boundary. Partition injection via iptables/tc available."
echo "======================================================================"
