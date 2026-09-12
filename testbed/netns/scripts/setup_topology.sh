#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# setup_topology.sh — Automated Linux network namespace testbed for Problem 11 (F1–F8)
# Conforms to ADR-0011, ADR-0016, and Phase ENG-11-B03.

set -euo pipefail

BRIDGE="br-kargus"
NS1="ns-node1"
NS2="ns-node2"
NS_ORA="ns-oracle"

echo "[*] Initializing K-ARGUS Network Namespace Topology..."

# Clean up existing namespaces
ip netns del "$NS1" 2>/dev/null || true
ip netns del "$NS2" 2>/dev/null || true
ip netns del "$NS_ORA" 2>/dev/null || true
ip link del "$BRIDGE" 2>/dev/null || true

# Create bridge
ip link add name "$BRIDGE" type bridge
ip link set dev "$BRIDGE" up
ip addr add 10.200.1.254/24 dev "$BRIDGE"

# Create namespaces
ip netns add "$NS1"
ip netns add "$NS2"
ip netns add "$NS_ORA"

# Wire ns-node1
ip link add veth-n1 type veth peer name veth-n1-br
ip link set veth-n1 netns "$NS1"
ip link set veth-n1-br master "$BRIDGE"
ip link set veth-n1-br up
ip netns exec "$NS1" ip addr add 10.200.1.1/24 dev veth-n1
ip netns exec "$NS1" ip link set dev veth-n1 up
ip netns exec "$NS1" ip link set dev lo up

# Wire ns-node2
ip link add veth-n2 type veth peer name veth-n2-br
ip link set veth-n2 netns "$NS2"
ip link set veth-n2-br master "$BRIDGE"
ip link set veth-n2-br up
ip netns exec "$NS2" ip addr add 10.200.1.2/24 dev veth-n2
ip netns exec "$NS2" ip link set dev veth-n2 up
ip netns exec "$NS2" ip link set dev lo up

# Wire ns-oracle (out-of-band monitoring)
ip link add veth-ora type veth peer name veth-ora-br
ip link set veth-ora netns "$NS_ORA"
ip link set veth-ora-br master "$BRIDGE"
ip link set veth-ora-br up
ip netns exec "$NS_ORA" ip addr add 10.200.1.250/24 dev veth-ora
ip netns exec "$NS_ORA" ip link set dev veth-ora up
ip netns exec "$NS_ORA" ip link set dev lo up

echo "[+] Topology Ready: 10.200.1.1 <-> 10.200.1.2 via $BRIDGE (Oracle at 10.200.1.250)"
