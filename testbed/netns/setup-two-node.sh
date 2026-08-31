#!/usr/bin/env bash
# setup-two-node.sh — Creates isolated two-node Linux network namespace testbed

set -euo pipefail

NODE_A="kargus-node-a"
NODE_B="kargus-node-b"
VETH_A="veth-a"
VETH_B="veth-b"

echo "Creating network namespaces: $NODE_A, $NODE_B..."
ip netns add "$NODE_A" 2>/dev/null || true
ip netns add "$NODE_B" 2>/dev/null || true

echo "Creating veth pair..."
ip link add "$VETH_A" type veth peer name "$VETH_B" 2>/dev/null || true

echo "Attaching veth interfaces to namespaces..."
ip link set "$VETH_A" netns "$NODE_A"
ip link set "$VETH_B" netns "$NODE_B"

echo "Configuring IP addresses (Node A: 10.200.1.1/24, Node B: 10.200.1.2/24)..."
ip netns exec "$NODE_A" ip addr add 10.200.1.1/24 dev "$VETH_A"
ip netns exec "$NODE_A" ip link set dev "$VETH_A" up
ip netns exec "$NODE_A" ip link set dev lo up

ip netns exec "$NODE_B" ip addr add 10.200.1.2/24 dev "$VETH_B"
ip netns exec "$NODE_B" ip link set dev "$VETH_B" up
ip netns exec "$NODE_B" ip link set dev lo up

echo "Two-node network namespace testbed successfully initialized."
