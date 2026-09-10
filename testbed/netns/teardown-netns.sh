#!/usr/bin/env bash
# teardown-netns.sh — Tears down isolated two-node Linux network namespace testbed

set -euo pipefail

NODE_A="kargus-node-a"
NODE_B="kargus-node-b"

echo "Tearing down network namespaces: $NODE_A, $NODE_B..."
ip netns del "$NODE_A" 2>/dev/null || true
ip netns del "$NODE_B" 2>/dev/null || true
echo "Network namespace testbed cleaned up."
