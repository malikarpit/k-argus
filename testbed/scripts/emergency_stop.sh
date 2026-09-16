#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# testbed/scripts/emergency_stop.sh — Emergency Kill-Switch Watchdog
# Governed by INV-P13-11. Immediately aborts runaway workloads within <= 1.0s.

set -euo pipefail

echo "================================================================="
echo "🚨 EMERGENCY STOP INITIATED: Halting all active K-ARGUS processes!"
echo "================================================================="

# 1. Immediate termination of K-ARGUS binaries
if command -v killall >/dev/null 2>&1; then
    killall -9 kargus-obs kargus-assess kargus-auth kargus-pep 2>/dev/null || true
fi
pkill -9 -f "kargus-(obs|assess|auth|pep)" 2>/dev/null || true

# 2. Terminate runaway test/campaign orchestrators
pkill -9 -f "run_campaign.py" 2>/dev/null || true
pkill -9 -f "run_trial.py" 2>/dev/null || true
pkill -9 -f "run_p11_campaign.py" 2>/dev/null || true
pkill -9 -f "run_p12_campaign.py" 2>/dev/null || true

# 3. Thaw all frozen cgroups to avoid D-state process deadlocks
if [ -d "/sys/fs/cgroup" ]; then
    find /sys/fs/cgroup -name "cgroup.freeze" -exec sh -c 'echo 0 > "{}"' 2>/dev/null || true
fi

# 4. Remove active lock/socket files
rm -f /run/kargus/*.sock /tmp/kargus-*.sock 2>/dev/null || true

echo "✔ All execution arrested. Target containers thawed."
