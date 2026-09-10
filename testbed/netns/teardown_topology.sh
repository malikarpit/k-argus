#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# teardown_topology.sh — Cleans up network namespaces, veth pairs, and bridge for Problem 11 testbed.
# Conforms to ADR-0011, ADR-0016, and Phase ENG-11-B03.

set -euo pipefail

BRIDGE="br-kargus"
NS1="ns-node1"
NS2="ns-node2"
NS_ORA="ns-oracle"

echo "[*] Tearing down K-ARGUS Network Namespace Topology..."

# Delete namespaces (this automatically tears down veth interfaces inside them)
ip netns del "$NS1" 2>/dev/null || true
ip netns del "$NS2" 2>/dev/null || true
ip netns del "$NS_ORA" 2>/dev/null || true

# Delete bridge interface
ip link del "$BRIDGE" 2>/dev/null || true

# Flush any lingering iptables FORWARD rules
iptables -D FORWARD -s 10.200.1.1 -d 10.200.1.2 -j DROP 2>/dev/null || true
iptables -D FORWARD -s 10.200.1.2 -d 10.200.1.1 -j DROP 2>/dev/null || true

echo "[+] Cleanup complete. Network namespace topology destroyed."
