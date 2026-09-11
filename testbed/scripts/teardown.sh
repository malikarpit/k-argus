#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# teardown.sh — Idempotent safety rollback and cleanup for kargus-chaos testbed
# Conforms to Problem 10 §6.1, ADR-0011, and ADR-0016.

set -euo pipefail

echo "[*] Executing K-ARGUS Testbed Emergency Rollback and Cleanup..."

# 1. Unfreeze any frozen cgroups in testbed
CGROUP_ROOT="/sys/fs/cgroup/kargus-testbed"
if [ -d "$CGROUP_ROOT" ]; then
  find "$CGROUP_ROOT" -name "cgroup.freeze" -exec sh -c 'echo "0" > "$1" 2>/dev/null || true' _ {} \;
  echo "[+] Unfroze all managed testbed cgroups."
fi

# 2. Flush injected fault markers and queues
CHAOS_QUEUE="/var/run/kargus/chaos"
if [ -d "$CHAOS_QUEUE" ]; then
  rm -f "$CHAOS_QUEUE"/*.bin "$CHAOS_QUEUE"/*.marker 2>/dev/null || true
  echo "[+] Flushed chaos queue markers."
fi

# 3. Clean any temporary test sockets
rm -f /tmp/kargus_chaos_*.sock /tmp/kargus_test_*.sock 2>/dev/null || true

# 4. Terminate any orphaned testbed injector processes
pkill -f "kargus-chaos" 2>/dev/null || true

echo "[+] Testbed teardown and rollback complete. State restored to nominal."
