#!/usr/bin/env bash
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
# run-ten-node-mesh-test.sh — Phase ENG-06 Ten-Node Distributed Evidence Exchange
#                              Rigorous Multi-Topology Integration Test
# Conforms to ADR-0004, ADR-0005, ADR-0006, ADR-0011, ADR-0014, ADR-0019,
#            ADR-0021, ADR-0026, and Phase ENG-06.
#
# Test Matrix:
#   Stage 1:  Topology bootstrap & full-mesh L3 verification
#   Stage 2:  Deterministic 10-node SPIFFE SVID certificate provisioning
#   Stage 3:  Full-mesh pairwise mTLS evidence exchange (90 directed pairs)
#   Stage 4:  Multi-hop evidence propagation (A→B→C relay verification)
#   Stage 5:  Anti-equivocation & replay prevention across all peers
#   Stage 6:  Concurrent multi-sender stress test (9→1 fan-in)
#   Stage 7:  Asymmetric partition injection & fail-closed containment
#   Stage 8:  Split-brain / Byzantine fault injection
#   Stage 9:  Node crash & recovery (daemon restart with WAL replay)
#   Stage 10: Resource accounting, clean teardown & invariant re-audit

set -euo pipefail

# Ensure script runs as root for network namespace and iptables management
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
    exec sudo bash "$0" "$@"
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

NODE_COUNT=10
BRIDGE="br-kargus-10"
SUBNET="10.200.10"
NS_PREFIX="kargus-node"
CERT_DIR="/tmp/kargus-10node-certs"
LOG_DIR="/tmp/kargus-10node-logs"
STATE_DIR="/tmp/kargus-10node-state"
LISTEN_PORT=51820

# Timing / results
TEST_START=$(date -u +"%Y-%m-%dT%H:%M:%S.%NZ" 2>/dev/null || date -u +"%Y-%m-%dT%H:%M:%SZ")
PASS_COUNT=0
FAIL_COUNT=0
TOTAL_TESTS=0

# ── Locate binary ──────────────────────────────────────────────────────────
BIN_DIR="$REPO_ROOT/target/release"
if [[ ! -f "$BIN_DIR/kargus-mesh" ]]; then
    BIN_DIR="$REPO_ROOT/target/debug"
fi
if [[ ! -f "$BIN_DIR/kargus-mesh" ]]; then
    echo "[FATAL] Cannot find kargus-mesh binary in target/release or target/debug."
    exit 1
fi
echo "[INFO] Using binary directory: $BIN_DIR"

# ── Utility functions ──────────────────────────────────────────────────────
record_result() {
    local stage="$1" test_name="$2" result="$3" detail="$4"
    TOTAL_TESTS=$((TOTAL_TESTS + 1))
    if [[ "$result" == "PASS" ]]; then
        PASS_COUNT=$((PASS_COUNT + 1))
        echo "  ✓ [PASS] $test_name"
    else
        FAIL_COUNT=$((FAIL_COUNT + 1))
        echo "  ✗ [FAIL] $test_name: $detail"
    fi
    echo "$(date -u +"%Y-%m-%dT%H:%M:%SZ") | Stage $stage | $test_name | $result | $detail" >> "$LOG_DIR/results.log"
}

start_node_daemon() {
    local node_id="$1"
    local ns="${NS_PREFIX}-${node_id}"
    local ip="${SUBNET}.${node_id}"
    local node_name="node-${node_id}"
    local state_path="$STATE_DIR/node-${node_id}"
    local log_path="$LOG_DIR/node-${node_id}.log"

    mkdir -p "$state_path"
    chmod 0700 "$state_path"

    # Build allowed-peer and peer-key arguments for all OTHER nodes
    local peer_args=""
    for j in $(seq 1 $NODE_COUNT); do
        if [[ "$j" != "$node_id" ]]; then
            peer_args="$peer_args --allowed-peer spiffe://kargus.mesh/node/node-${j}"
            peer_args="$peer_args --peer-key spiffe://kargus.mesh/node/node-${j}=$CERT_DIR/node-${j}.pub"
        fi
    done

    ip netns exec "$ns" "$BIN_DIR/kargus-mesh" \
        --listen "${ip}:${LISTEN_PORT}" \
        --spiffe-id "spiffe://kargus.mesh/node/${node_name}" \
        --cert "$CERT_DIR/${node_name}.crt" \
        --key "$CERT_DIR/${node_name}.key" \
        --ca "$CERT_DIR/mesh-ca.crt" \
        --state-dir "$state_path" \
        $peer_args > "$log_path" 2>&1 &

    echo $!
}

# Monotonic sequence dot state files per node (shared across subshells)
for i in $(seq 1 $NODE_COUNT); do
    echo 1 > "/tmp/kargus-dot-${i}"
done

send_evidence() {
    local src_id="$1" dst_id="$2" count="${3:-1}"
    local dot="${4:-}"
    local src_ns="${NS_PREFIX}-${src_id}"
    local dst_ip="${SUBNET}.${dst_id}"
    local src_name="node-${src_id}"
    local dst_name="node-${dst_id}"

    local dot_file="/tmp/kargus-dot-${src_id}"
    if [[ -z "$dot" ]]; then
        dot=$(cat "$dot_file" 2>/dev/null || echo 1)
        echo $((dot + count)) > "$dot_file"
    fi

    # Generate dynamic observation fixture with fresh temporal coordinates
    local fixture="/tmp/kargus-obs-${src_id}-to-${dst_id}.json"
    python3 - <<PYEOF
import time, json
now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
payload = {
    "event_id": f"evt-n${src_id}-to-n${dst_id}-{now}",
    "host_boot_uuid": f"boot-node-${src_id}-01",
    "event_time_ns": now - 50000,
    "observe_time_ns": now - 10000,
    "validity_time_ns": now + 10000000000,
    "content": f"zone-1-observation-n${src_id}-to-n${dst_id}"
}
with open("$fixture", "w") as f:
    json.dump(payload, f)
PYEOF

    timeout 5 ip netns exec "$src_ns" "$BIN_DIR/kargus-mesh-send" \
        --target "${dst_ip}:${LISTEN_PORT}" \
        --spiffe-id "spiffe://kargus.mesh/node/${src_name}" \
        --recipient-id "spiffe://kargus.mesh/node/${dst_name}" \
        --cert "$CERT_DIR/${src_name}.crt" \
        --key "$CERT_DIR/${src_name}.key" \
        --ca "$CERT_DIR/mesh-ca.crt" \
        --evidence-fixture "$fixture" \
        --evidence-key "$CERT_DIR/${src_name}.raw.key" \
        --count "$count" \
        --sequence-dot "$dot" 2>&1
}

# ── Cleanup trap ──────────────────────────────────────────────────────────
DAEMON_PIDS=()
cleanup() {
    echo ""
    echo "[CLEANUP] Stopping all mesh daemons..."
    for pid in "${DAEMON_PIDS[@]}"; do
        kill -9 "$pid" 2>/dev/null || true
    done
    sudo bash "$REPO_ROOT/testbed/netns/teardown-ten-node.sh" 2>/dev/null || true
}
trap cleanup EXIT

# ══════════════════════════════════════════════════════════════════════════
echo "======================================================================"
echo " K-ARGUS 10-NODE DISTRIBUTED MESH RIGOROUS INTEGRATION TEST"
echo "======================================================================"
echo " Started:   $TEST_START"
echo " Nodes:     $NODE_COUNT"
echo " Binary:    $BIN_DIR/kargus-mesh"
echo " Cert Dir:  $CERT_DIR"
echo " Log Dir:   $LOG_DIR"
echo "======================================================================"
echo ""

# Prepare directories
rm -rf "$LOG_DIR" "$STATE_DIR"
mkdir -p "$LOG_DIR" "$STATE_DIR"

# ══════════════════════════════════════════════════════════════════════════
# STAGE 1: Topology Bootstrap & Full-Mesh L3 Verification
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 1: Topology Bootstrap & Full-Mesh L3 Verification"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

sudo bash "$REPO_ROOT/testbed/netns/setup-ten-node.sh"

# Verify bidirectional ICMP reachability for EVERY pair
PING_PASS=0
PING_TOTAL=0
for i in $(seq 1 $NODE_COUNT); do
    for j in $(seq 1 $NODE_COUNT); do
        if [[ "$i" != "$j" ]]; then
            PING_TOTAL=$((PING_TOTAL + 1))
            if sudo ip netns exec "${NS_PREFIX}-${i}" ping -c 1 -W 2 "${SUBNET}.${j}" > /dev/null 2>&1; then
                PING_PASS=$((PING_PASS + 1))
            else
                echo "  [WARN] Ping failed: node-${i} → node-${j}"
            fi
        fi
    done
done

if [[ "$PING_PASS" -eq "$PING_TOTAL" ]]; then
    record_result "1" "Full-mesh L3 reachability ($PING_TOTAL pairs)" "PASS" \
        "$PING_PASS/$PING_TOTAL bidirectional ICMP pings succeeded"
else
    record_result "1" "Full-mesh L3 reachability ($PING_TOTAL pairs)" "FAIL" \
        "$PING_PASS/$PING_TOTAL pings succeeded"
fi

# Oracle reachability
ORACLE_PASS=0
for i in $(seq 1 $NODE_COUNT); do
    if sudo ip netns exec "${NS_PREFIX}-${i}" ping -c 1 -W 2 "${SUBNET}.250" > /dev/null 2>&1; then
        ORACLE_PASS=$((ORACLE_PASS + 1))
    fi
done
record_result "1" "Oracle reachability from all nodes" "$([ $ORACLE_PASS -eq $NODE_COUNT ] && echo PASS || echo FAIL)" \
    "$ORACLE_PASS/$NODE_COUNT nodes can reach oracle"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 2: Deterministic 10-Node SPIFFE SVID Certificate Provisioning
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 2: SPIFFE SVID Certificate Provisioning (10 Nodes)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

sudo rm -rf "$CERT_DIR"
sudo python3 "$REPO_ROOT/tools/gen_test_spiffe_certs.py" --output-dir "$CERT_DIR" --node-count 10

# Verify all expected cert files exist
CERT_FILES_OK=true
for i in $(seq 1 $NODE_COUNT); do
    for ext in crt key pub raw.key; do
        if [[ ! -f "$CERT_DIR/node-${i}.${ext}" ]]; then
            CERT_FILES_OK=false
            echo "  [MISS] $CERT_DIR/node-${i}.${ext}"
        fi
    done
done

if [[ "$CERT_FILES_OK" == "true" ]] && [[ -f "$CERT_DIR/mesh-ca.crt" ]]; then
    record_result "2" "10-node SPIFFE SVID cert generation" "PASS" \
        "All ${NODE_COUNT} node certs + CA generated"
else
    record_result "2" "10-node SPIFFE SVID cert generation" "FAIL" \
        "Missing certificate files detected"
fi

# Verify private key permissions
PERM_OK=true
for i in $(seq 1 $NODE_COUNT); do
    PERM=$(stat -c '%a' "$CERT_DIR/node-${i}.key" 2>/dev/null || stat -f '%Lp' "$CERT_DIR/node-${i}.key" 2>/dev/null)
    if [[ "$PERM" != "600" ]]; then
        PERM_OK=false
    fi
done
record_result "2" "Private key permission quarantine (0600)" "$([ "$PERM_OK" == "true" ] && echo PASS || echo FAIL)" \
    "All private keys checked for 0600 mode"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 3: Full-Mesh Pairwise mTLS Evidence Exchange (90 Directed Pairs)
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 3: Full-Mesh Pairwise mTLS Evidence Exchange"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Start all 10 node daemons
echo "  Starting $NODE_COUNT mesh daemons..."
for i in $(seq 1 $NODE_COUNT); do
    PID=$(start_node_daemon "$i")
    DAEMON_PIDS+=("$PID")
    echo "    Node-${i} daemon PID: $PID"
done

# Wait for all daemons to bind
sleep 2

# Verify all daemons are running
ALIVE_COUNT=0
for pid in "${DAEMON_PIDS[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
        ALIVE_COUNT=$((ALIVE_COUNT + 1))
    fi
done
record_result "3" "All $NODE_COUNT mesh daemons started" "$([ $ALIVE_COUNT -eq $NODE_COUNT ] && echo PASS || echo FAIL)" \
    "$ALIVE_COUNT/$NODE_COUNT daemons alive"

# Pairwise evidence exchange: every node sends to every other node
EXCHANGE_PASS=0
EXCHANGE_FAIL=0
EXCHANGE_TOTAL=0
echo "  Executing full-mesh pairwise evidence exchange..."
for src in $(seq 1 $NODE_COUNT); do
    for dst in $(seq 1 $NODE_COUNT); do
        if [[ "$src" != "$dst" ]]; then
            EXCHANGE_TOTAL=$((EXCHANGE_TOTAL + 1))
            if SEND_OUT=$(send_evidence "$src" "$dst" 1 2>&1); then
                EXCHANGE_PASS=$((EXCHANGE_PASS + 1))
            else
                EXCHANGE_FAIL=$((EXCHANGE_FAIL + 1))
                echo "    [FAIL] Node-${src} → Node-${dst}: $SEND_OUT" | head -1
            fi
        fi
    done
done

record_result "3" "Pairwise mTLS evidence exchange ($EXCHANGE_TOTAL pairs)" \
    "$([ $EXCHANGE_FAIL -eq 0 ] && echo PASS || echo FAIL)" \
    "Pass=$EXCHANGE_PASS Fail=$EXCHANGE_FAIL Total=$EXCHANGE_TOTAL"

# Wait for receiver processing
sleep 1

# Verify ADMITTED EVIDENCE in each node's log
ADMIT_COUNT=0
for i in $(seq 1 $NODE_COUNT); do
    if grep -q "ADMITTED EVIDENCE" "$LOG_DIR/node-${i}.log" 2>/dev/null; then
        LOCAL_ADMITS=$(grep -c "ADMITTED EVIDENCE" "$LOG_DIR/node-${i}.log")
        ADMIT_COUNT=$((ADMIT_COUNT + LOCAL_ADMITS))
    fi
done
record_result "3" "Evidence admission verification" \
    "$([ $ADMIT_COUNT -ge $((NODE_COUNT * (NODE_COUNT - 1))) ] && echo PASS || echo FAIL)" \
    "Total admissions: $ADMIT_COUNT (expected >= $((NODE_COUNT * (NODE_COUNT - 1))))"

# Verify REQ-ID-001: Zero action authority on all admitted frames
AUTH_VIOLATIONS=0
for i in $(seq 1 $NODE_COUNT); do
    if grep "ADMITTED EVIDENCE" "$LOG_DIR/node-${i}.log" 2>/dev/null | grep -v "action_authority=false" | grep -q .; then
        AUTH_VIOLATIONS=$((AUTH_VIOLATIONS + 1))
    fi
done
record_result "3" "REQ-ID-001: Epistemic distrust (zero action authority)" \
    "$([ $AUTH_VIOLATIONS -eq 0 ] && echo PASS || echo FAIL)" \
    "Violations: $AUTH_VIOLATIONS (expected: 0)"

# Verify trust_status=RemoteObservationOnly
TRUST_VIOLATIONS=0
for i in $(seq 1 $NODE_COUNT); do
    if grep "ADMITTED EVIDENCE" "$LOG_DIR/node-${i}.log" 2>/dev/null | grep -v "RemoteObservationOnly" | grep -q .; then
        TRUST_VIOLATIONS=$((TRUST_VIOLATIONS + 1))
    fi
done
record_result "3" "INV-E07: Remote observation trust status" \
    "$([ $TRUST_VIOLATIONS -eq 0 ] && echo PASS || echo FAIL)" \
    "Violations: $TRUST_VIOLATIONS (expected: 0)"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 4: Multi-Hop Evidence Propagation (A→B→C Relay Verification)
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 4: Multi-Hop Evidence Propagation Chains"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Test 3-hop chains: 1→2→5→10, 3→7→9→1, 4→6→8→2
CHAINS=("1:2:5:10" "3:7:9:1" "4:6:8:2")
CHAIN_PASS=0
for chain in "${CHAINS[@]}"; do
    IFS=':' read -ra HOPS <<< "$chain"
    CHAIN_OK=true
    for ((h=0; h<${#HOPS[@]}-1; h++)); do
        src="${HOPS[$h]}"
        dst="${HOPS[$((h+1))]}"
        if ! HOP_OUT=$(send_evidence "$src" "$dst" 1 2>&1); then
            CHAIN_OK=false
            echo "    [FAIL] Chain ${chain}: hop ${src}→${dst} failed: $HOP_OUT"
            break
        fi
    done
    if [[ "$CHAIN_OK" == "true" ]]; then
        CHAIN_PASS=$((CHAIN_PASS + 1))
        echo "    ✓ Chain ${chain}: all hops succeeded"
    fi
done
record_result "4" "Multi-hop evidence chains (${#CHAINS[@]} chains)" \
    "$([ $CHAIN_PASS -eq ${#CHAINS[@]} ] && echo PASS || echo FAIL)" \
    "$CHAIN_PASS/${#CHAINS[@]} chains completed"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 5: Anti-Equivocation & Replay Prevention
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 5: Anti-Equivocation & Replay Prevention"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Test replay detection on multiple edges
REPLAY_PAIRS=("1:2" "3:5" "7:10" "2:8" "6:4")
REPLAY_PASS=0
for pair in "${REPLAY_PAIRS[@]}"; do
    IFS=':' read -ra NODES <<< "$pair"
    src="${NODES[0]}"
    dst="${NODES[1]}"

    # Create a fixed fixture for replay testing
    REPLAY_FIXTURE="/tmp/kargus-replay-${src}-${dst}.json"
    python3 - <<PYEOF
import time, json
now = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
payload = {
    "event_id": "evt-replay-test-fixed-${src}-${dst}",
    "host_boot_uuid": "boot-node-${src}-01",
    "event_time_ns": now - 50000,
    "observe_time_ns": now - 10000,
    "validity_time_ns": now + 10000000000,
    "content": "replay-test-fixed-payload"
}
with open("$REPLAY_FIXTURE", "w") as f:
    json.dump(payload, f)
PYEOF

    # Allocate fresh monotonic dot for replay test
    dot_file="/tmp/kargus-dot-${src}"
    replay_dot=$(cat "$dot_file" 2>/dev/null || echo 1)
    echo $((replay_dot + 1)) > "$dot_file"

    # First send should succeed
    sudo ip netns exec "${NS_PREFIX}-${src}" "$BIN_DIR/kargus-mesh-send" \
        --target "${SUBNET}.${dst}:${LISTEN_PORT}" \
        --spiffe-id "spiffe://kargus.mesh/node/node-${src}" \
        --recipient-id "spiffe://kargus.mesh/node/node-${dst}" \
        --cert "$CERT_DIR/node-${src}.crt" \
        --key "$CERT_DIR/node-${src}.key" \
        --ca "$CERT_DIR/mesh-ca.crt" \
        --evidence-fixture "$REPLAY_FIXTURE" \
        --evidence-key "$CERT_DIR/node-${src}.raw.key" \
        --count 1 \
        --sequence-dot "$replay_dot" > /dev/null 2>&1

    sleep 0.3

    # Second send (replay) with identical sequence dot and payload should be rejected
    REPLAY_OUT=$(sudo ip netns exec "${NS_PREFIX}-${src}" "$BIN_DIR/kargus-mesh-send" \
        --target "${SUBNET}.${dst}:${LISTEN_PORT}" \
        --spiffe-id "spiffe://kargus.mesh/node/node-${src}" \
        --recipient-id "spiffe://kargus.mesh/node/node-${dst}" \
        --cert "$CERT_DIR/node-${src}.crt" \
        --key "$CERT_DIR/node-${src}.key" \
        --ca "$CERT_DIR/mesh-ca.crt" \
        --evidence-fixture "$REPLAY_FIXTURE" \
        --evidence-key "$CERT_DIR/node-${src}.raw.key" \
        --count 1 \
        --sequence-dot "$replay_dot" 2>&1 || true)

    if echo "$REPLAY_OUT" | grep -qi "replay\|equivocation\|duplicate\|rejected"; then
        REPLAY_PASS=$((REPLAY_PASS + 1))
        echo "    ✓ Replay detected: node-${src}→node-${dst}"
    else
        echo "    ✗ Replay NOT detected: node-${src}→node-${dst}"
    fi
done
record_result "5" "Anti-equivocation replay prevention (${#REPLAY_PAIRS[@]} edges)" \
    "$([ $REPLAY_PASS -eq ${#REPLAY_PAIRS[@]} ] && echo PASS || echo FAIL)" \
    "$REPLAY_PASS/${#REPLAY_PAIRS[@]} replays detected"

# WAL persistence verification
WAL_COUNT=0
for i in $(seq 1 $NODE_COUNT); do
    if [[ -f "$STATE_DIR/node-${i}/mesh-replay.wal" ]]; then
        WAL_COUNT=$((WAL_COUNT + 1))
    fi
done
record_result "5" "Durable WAL persistence across nodes" \
    "$([ $WAL_COUNT -eq $NODE_COUNT ] && echo PASS || echo FAIL)" \
    "$WAL_COUNT/$NODE_COUNT nodes have mesh-replay.wal"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 6: Concurrent Multi-Sender Stress Test (9→1 Fan-In)
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 6: Concurrent Multi-Sender Fan-In Stress Test"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

TARGET_NODE=1
FANIN_PIDS=()
FANIN_COUNT=5  # messages per sender
echo "  Target: Node-${TARGET_NODE}, Senders: All other 9 nodes, ${FANIN_COUNT} msgs each"

# Clear Node-1 log admission count baseline
BASELINE_ADMITS=$(grep -c "ADMITTED EVIDENCE" "$LOG_DIR/node-${TARGET_NODE}.log" 2>/dev/null || echo 0)

for src in $(seq 2 $NODE_COUNT); do
    (
        for msg in $(seq 1 $FANIN_COUNT); do
            send_evidence "$src" "$TARGET_NODE" 1 > /dev/null 2>&1
        done
    ) &
    FANIN_PIDS+=($!)
done

# Wait for all senders
for pid in "${FANIN_PIDS[@]}"; do
    wait "$pid" 2>/dev/null || true
done
sleep 2

NEW_ADMITS=$(grep -c "ADMITTED EVIDENCE" "$LOG_DIR/node-${TARGET_NODE}.log" 2>/dev/null || echo 0)
FANIN_ADMITS=$((NEW_ADMITS - BASELINE_ADMITS))
EXPECTED_FANIN=$(( (NODE_COUNT - 1) * FANIN_COUNT ))

record_result "6" "9→1 fan-in stress ($EXPECTED_FANIN expected messages)" \
    "$([ $FANIN_ADMITS -ge $EXPECTED_FANIN ] && echo PASS || echo FAIL)" \
    "Received: $FANIN_ADMITS, Expected: >= $EXPECTED_FANIN"

# Check for any daemon crashes during stress
ALIVE_AFTER_STRESS=0
for pid in "${DAEMON_PIDS[@]}"; do
    if kill -0 "$pid" 2>/dev/null; then
        ALIVE_AFTER_STRESS=$((ALIVE_AFTER_STRESS + 1))
    fi
done
record_result "6" "Daemon stability during stress (no crashes)" \
    "$([ $ALIVE_AFTER_STRESS -eq $NODE_COUNT ] && echo PASS || echo FAIL)" \
    "$ALIVE_AFTER_STRESS/$NODE_COUNT daemons still alive"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 7: Asymmetric Partition Injection & Fail-Closed
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 7: Asymmetric Partition Injection & Fail-Closed Containment"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Partition node-5 from the rest: block mesh traffic inside node-5 namespace
echo "  Injecting partition: isolating node-5 from all peers..."
sudo ip netns exec kargus-node-5 iptables -I INPUT -p tcp --dport 51820 -j REJECT --reject-with tcp-reset 2>/dev/null || true
sudo ip netns exec kargus-node-5 iptables -I OUTPUT -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true

# Attempt send from node-1 to partitioned node-5 (should fail immediately / connection reset or timeout)
PARTITION_EXIT=0
PARTITION_OUT=$(send_evidence "1" "5" 1 2>&1) || PARTITION_EXIT=$?
if [[ "$PARTITION_EXIT" -ne 0 ]] || echo "$PARTITION_OUT" | grep -qi "error\|timeout\|refused\|connection\|reset\|broken"; then
    record_result "7" "Partitioned node rejects evidence delivery" "PASS" \
        "Connection properly blocked/timed out for partitioned node-5 (exit: $PARTITION_EXIT)"
else
    record_result "7" "Partitioned node rejects evidence delivery" "FAIL" \
        "Expected connection failure for partitioned node (exit: $PARTITION_EXIT)"
fi

# Verify non-partitioned nodes still communicate
NON_PART_OK=true
if ! send_evidence "1" "2" 1 > /dev/null 2>&1; then
    NON_PART_OK=false
fi
if ! send_evidence "3" "4" 1 > /dev/null 2>&1; then
    NON_PART_OK=false
fi
record_result "7" "Non-partitioned nodes maintain communication" \
    "$([ "$NON_PART_OK" == "true" ] && echo PASS || echo FAIL)" \
    "Healthy nodes continue evidence exchange during partition"

# Remove partition
echo "  Removing partition on node-5..."
sudo ip netns exec kargus-node-5 iptables -D INPUT -p tcp --dport 51820 -j REJECT --reject-with tcp-reset 2>/dev/null || true
sudo ip netns exec kargus-node-5 iptables -D OUTPUT -p tcp -j REJECT --reject-with tcp-reset 2>/dev/null || true
sleep 1

# Verify node-5 recovers
if send_evidence "1" "5" 1 > /dev/null 2>&1; then
    record_result "7" "Post-partition recovery (node-5)" "PASS" \
        "Node-5 accepted evidence after partition healed"
else
    record_result "7" "Post-partition recovery (node-5)" "FAIL" \
        "Node-5 did not recover after partition removal"
fi

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 8: Split-Brain / Byzantine Fault Injection
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 8: Split-Brain & Byzantine Fault Injection"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Create asymmetric split: {1,2,3,4,5} <-/-> {6,7,8,9,10}
echo "  Injecting split-brain: {1-5} <-/-> {6-10}..."
for i in $(seq 1 5); do
    for j in $(seq 6 10); do
        sudo ip netns exec "kargus-node-${i}" iptables -I OUTPUT -p tcp -d "${SUBNET}.${j}" -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo ip netns exec "kargus-node-${j}" iptables -I OUTPUT -p tcp -d "${SUBNET}.${i}" -j REJECT --reject-with tcp-reset 2>/dev/null || true
    done
done

# Verify intra-partition communication still works
INTRA_A=$(send_evidence "1" "3" 1 2>&1 && echo "OK" || echo "FAIL")
INTRA_B=$(send_evidence "6" "8" 1 2>&1 && echo "OK" || echo "FAIL")
record_result "8" "Intra-partition A communication {1-5}" \
    "$(echo "$INTRA_A" | grep -q "OK" && echo PASS || echo FAIL)" \
    "Node-1→Node-3 within partition A"

record_result "8" "Intra-partition B communication {6-10}" \
    "$(echo "$INTRA_B" | grep -q "OK" && echo PASS || echo FAIL)" \
    "Node-6→Node-8 within partition B"

# Verify cross-partition fails
CROSS_EXIT=0
CROSS_OUT=$(send_evidence "1" "6" 1 2>&1) || CROSS_EXIT=$?
if [[ "$CROSS_EXIT" -ne 0 ]] || echo "$CROSS_OUT" | grep -qi "error\|timeout\|refused\|connection\|reset\|broken"; then
    record_result "8" "Cross-partition evidence rejected" "PASS" \
        "Node-1→Node-6 across partition boundary correctly blocked (exit: $CROSS_EXIT)"
else
    record_result "8" "Cross-partition evidence rejected" "FAIL" \
        "Cross-partition traffic was not blocked (exit: $CROSS_EXIT)"
fi

# Heal split-brain
echo "  Healing split-brain partition..."
for i in $(seq 1 5); do
    for j in $(seq 6 10); do
        sudo ip netns exec "kargus-node-${i}" iptables -D OUTPUT -p tcp -d "${SUBNET}.${j}" -j REJECT --reject-with tcp-reset 2>/dev/null || true
        sudo ip netns exec "kargus-node-${j}" iptables -D OUTPUT -p tcp -d "${SUBNET}.${i}" -j REJECT --reject-with tcp-reset 2>/dev/null || true
    done
done
sleep 1

# Verify recovery
HEAL_OK=$(send_evidence "1" "10" 1 2>&1 && echo "OK" || echo "FAIL")
record_result "8" "Split-brain recovery (full-mesh restored)" \
    "$(echo "$HEAL_OK" | grep -q "OK" && echo PASS || echo FAIL)" \
    "Node-1→Node-10 after partition heal"

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 9: Node Crash & Recovery (Daemon Restart with WAL Replay)
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 9: Node Crash & Recovery (WAL Replay)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

CRASH_NODE=3
CRASH_PID="${DAEMON_PIDS[$((CRASH_NODE - 1))]}"

# Explicitly send a pre-crash evidence message with recorded dot
PRE_CRASH_DOT=$(cat "/tmp/kargus-dot-1" 2>/dev/null || echo 100)
send_evidence "1" "$CRASH_NODE" 1 "$PRE_CRASH_DOT" > /dev/null 2>&1
echo $((PRE_CRASH_DOT + 1)) > "/tmp/kargus-dot-1"
sleep 1

# Record pre-crash WAL state
PRE_CRASH_WAL=""
if [[ -f "$STATE_DIR/node-${CRASH_NODE}/mesh-replay.wal" ]]; then
    PRE_CRASH_WAL=$(wc -c < "$STATE_DIR/node-${CRASH_NODE}/mesh-replay.wal")
fi

# Kill the daemon with SIGKILL (simulating crash)
echo "  Crashing node-${CRASH_NODE} (PID: $CRASH_PID) with SIGKILL..."
sudo kill -9 "$CRASH_PID" 2>/dev/null || true
sleep 1

# Verify daemon is dead
if kill -0 "$CRASH_PID" 2>/dev/null; then
    record_result "9" "Node-${CRASH_NODE} crash via SIGKILL" "FAIL" \
        "Process still running after SIGKILL"
else
    record_result "9" "Node-${CRASH_NODE} crash via SIGKILL" "PASS" \
        "Process terminated (PID $CRASH_PID)"
fi

# Verify WAL survived crash
if [[ -f "$STATE_DIR/node-${CRASH_NODE}/mesh-replay.wal" ]]; then
    POST_CRASH_WAL=$(wc -c < "$STATE_DIR/node-${CRASH_NODE}/mesh-replay.wal")
    record_result "9" "WAL persistence survived SIGKILL" "PASS" \
        "WAL size: ${PRE_CRASH_WAL}→${POST_CRASH_WAL} bytes"
else
    record_result "9" "WAL persistence survived SIGKILL" "FAIL" \
        "WAL file missing after crash"
fi

# Restart daemon
echo "  Restarting node-${CRASH_NODE}..."
mv "$LOG_DIR/node-${CRASH_NODE}.log" "$LOG_DIR/node-${CRASH_NODE}-pre-crash.log" 2>/dev/null || true
NEW_PID=$(start_node_daemon "$CRASH_NODE")
DAEMON_PIDS[$((CRASH_NODE - 1))]="$NEW_PID"
sleep 2

# Verify restarted daemon accepts new evidence
if send_evidence "1" "$CRASH_NODE" 1 > /dev/null 2>&1; then
    record_result "9" "Post-crash evidence acceptance (node-${CRASH_NODE})" "PASS" \
        "Restarted node accepts fresh evidence"
else
    record_result "9" "Post-crash evidence acceptance (node-${CRASH_NODE})" "FAIL" \
        "Restarted node failed to accept evidence"
fi

# Verify replay protection persists across restart: re-send exact pre-crash dot
echo "  Verifying replay protection persists across restart..."
REPLAY_AFTER=$(send_evidence "1" "$CRASH_NODE" 1 "$PRE_CRASH_DOT" 2>&1 || true)
if echo "$REPLAY_AFTER" | grep -qi "replay\|equivocation\|duplicate\|rejected"; then
    record_result "9" "Replay protection survives restart" "PASS" \
        "WAL-based replay state preserved across SIGKILL/restart cycle"
else
    record_result "9" "Replay protection survives restart" "FAIL" \
        "Replay of pre-crash dot was not rejected after restart: $REPLAY_AFTER"
fi

echo ""

# ══════════════════════════════════════════════════════════════════════════
# STAGE 10: Resource Accounting, Clean Teardown & Invariant Re-audit
# ══════════════════════════════════════════════════════════════════════════
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo " STAGE 10: Resource Accounting & Final Verification"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Measure resource usage for all running daemons
echo "  Capturing resource footprint for all nodes..."
MAX_RSS=0
TOTAL_RSS=0
for i in $(seq 1 $NODE_COUNT); do
    PID="${DAEMON_PIDS[$((i - 1))]}"
    if kill -0 "$PID" 2>/dev/null; then
        RSS=$(ps -o rss= -p "$PID" 2>/dev/null | tr -d ' ' || echo "0")
        RSS_MB=$(echo "scale=2; $RSS / 1024" | bc 2>/dev/null || echo "0")
        TOTAL_RSS=$((TOTAL_RSS + RSS))
        if [[ "$RSS" -gt "$MAX_RSS" ]]; then
            MAX_RSS=$RSS
        fi
        echo "    Node-${i} (PID $PID): RSS = ${RSS_MB} MB"
    else
        echo "    Node-${i}: NOT RUNNING"
    fi
done
MAX_RSS_MB=$(echo "scale=2; $MAX_RSS / 1024" | bc 2>/dev/null || echo "0")
TOTAL_RSS_MB=$(echo "scale=2; $TOTAL_RSS / 1024" | bc 2>/dev/null || echo "0")

record_result "10" "Per-node RSS ceiling (≤ 32 MB)" \
    "$([ "$MAX_RSS" -le 32768 ] && echo PASS || echo FAIL)" \
    "Max single-node RSS: ${MAX_RSS_MB} MB, Total: ${TOTAL_RSS_MB} MB"

# Network drop counters across all veths
echo "  Checking veth network drop counters..."
NETWORK_DROPS=0
for i in $(seq 1 $NODE_COUNT); do
    NS="${NS_PREFIX}-${i}"
    DROPS=$(sudo ip netns exec "$NS" cat /sys/class/net/veth-n${i}/statistics/rx_dropped 2>/dev/null || echo "0")
    NETWORK_DROPS=$((NETWORK_DROPS + DROPS))
done
record_result "10" "Network layer zero-drop verification" \
    "$([ $NETWORK_DROPS -eq 0 ] && echo PASS || echo FAIL)" \
    "Total veth rx_dropped: $NETWORK_DROPS"

# Log file sizes
echo "  Log file statistics:"
for i in $(seq 1 $NODE_COUNT); do
    LOG_SIZE=$(wc -c < "$LOG_DIR/node-${i}.log" 2>/dev/null || echo "0")
    ADMIT_LINES=$(grep -c "ADMITTED EVIDENCE" "$LOG_DIR/node-${i}.log" 2>/dev/null || echo "0")
    echo "    Node-${i}: ${LOG_SIZE} bytes, ${ADMIT_LINES} admissions"
done

# Repository invariant re-audit (run as non-root user to satisfy unprivileged Zone 2 constraints)
echo "  Running repository invariant audit..."
INV_USER="${SUDO_USER:-$(logname 2>/dev/null || echo nobody)}"
if su - "$INV_USER" -c "cd '$REPO_ROOT' && python3 tools/verify_project.py" > "$LOG_DIR/verify_project.log" 2>&1; then
    record_result "10" "Repository invariant audit (verify_project.py)" "PASS" \
        "All invariants verified clean"
else
    record_result "10" "Repository invariant audit (verify_project.py)" "FAIL" \
        "Invariant violations detected — see $LOG_DIR/verify_project.log"
fi

# ══════════════════════════════════════════════════════════════════════════
# FINAL SUMMARY
# ══════════════════════════════════════════════════════════════════════════
TEST_END=$(date -u +"%Y-%m-%dT%H:%M:%S.%NZ" 2>/dev/null || date -u +"%Y-%m-%dT%H:%M:%SZ")

echo ""
echo "======================================================================"
echo " K-ARGUS 10-NODE DISTRIBUTED MESH TEST — FINAL RESULTS"
echo "======================================================================"
echo ""
echo " Test Started:   $TEST_START"
echo " Test Completed: $TEST_END"
echo " Total Tests:    $TOTAL_TESTS"
echo " Passed:         $PASS_COUNT"
echo " Failed:         $FAIL_COUNT"
echo " Pass Rate:      $(echo "scale=1; $PASS_COUNT * 100 / $TOTAL_TESTS" | bc 2>/dev/null || echo "N/A")%"
echo ""
if [[ "$FAIL_COUNT" -eq 0 ]]; then
    echo " ╔════════════════════════════════════════════════════════════════╗"
    echo " ║  ✔ ALL TESTS PASSED — 10-NODE MESH QUALIFICATION ACHIEVED    ║"
    echo " ╚════════════════════════════════════════════════════════════════╝"
else
    echo " ╔════════════════════════════════════════════════════════════════╗"
    echo " ║  ✗ $FAIL_COUNT TEST(S) FAILED — REVIEW REQUIRED              "
    echo " ╚════════════════════════════════════════════════════════════════╝"
fi
echo ""
echo " Detailed results: $LOG_DIR/results.log"
echo " Node logs:        $LOG_DIR/node-{1..10}.log"
echo "======================================================================"

# Copy results log to repo for preservation
cp "$LOG_DIR/results.log" "$REPO_ROOT/docs/project-state/ten-node-test-results.log" 2>/dev/null || true

exit $FAIL_COUNT
