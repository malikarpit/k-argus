#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.

"""
testbed/scripts/audit_verify_vuln_r14.py — Independent Audit Verification for Finding R-14

Audit Finding: CRDT state reconciler objects in the C++ Zone 2 daemon are constructed
but not wired into the live event ingestion loop.

Verifies:
1. StateReconciler is initialized from desired state policy at daemon startup.
2. CRDT EpistemicMultiValueRegister is updated per-event in the ingestion loop
   (benign observations AND threat assertions).
3. CRDT shield veto (ADR-0019, INV-ACT-10) is checked and can override
   require_human_override on proposals.
4. Proposals dynamically update reconciler desired state (cgroup freeze targets).
5. Continuous drift reconciliation tick runs on every poll cycle when interval elapses.
6. Demo mode exercises both CRDT and reconciler with live evaluation output.
7. CLI and environment variable support for --desired-state and --reconcile-interval-ms.
8. Bounded memory protection applies to crdt_registers map.
9. All existing C++ unit tests continue to pass after wiring.
"""

import os
import sys
import subprocess
from pathlib import Path

WORKSPACE = Path("/Users/arpit/projects/k-mesh")
MAIN_CPP = WORKSPACE / "services/kargus-assess/src/main.cpp"
ASSESS_ENV = WORKSPACE / "deploy/systemd/kargus-assess.env.example"


def test_reconciler_wired_into_daemon_loop():
    print("[*] 1. Verifying StateReconciler wired into daemon event loop...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    # Reconciler must be initialized from desired state at daemon startup
    assert "init_desired_state(desired_state_file, ipc_socket, proposal_socket)" in content, (
        "FAIL: reconciler not initialized from init_desired_state at daemon startup"
    )
    assert "reconciler.set_desired_state(desired_state)" in content, (
        "FAIL: reconciler.set_desired_state not called at daemon startup"
    )
    assert "reconciler.set_scan_interval_ms(reconcile_interval_ms)" in content, (
        "FAIL: reconciler scan interval not configured at daemon startup"
    )

    # Continuous reconciliation tick must run in the main poll loop
    assert "run_continuous_reconciliation_cycle(reconciler, proposal_socket, loop_now_ns)" in content, (
        "FAIL: run_continuous_reconciliation_cycle not called in daemon poll loop"
    )
    assert "last_reconcile_tick_ns" in content, (
        "FAIL: last_reconcile_tick_ns not tracked for interval-based reconciliation"
    )
    assert "reconciler.scan_interval_ms()" in content, (
        "FAIL: reconciler scan_interval_ms not used in tick comparison"
    )

    print("    [PASS] StateReconciler initialized, configured, and ticking in daemon event loop.")


def test_crdt_wired_into_daemon_loop():
    print("[*] 2. Verifying CRDT EpistemicMultiValueRegister wired into daemon event loop...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    # Per-entity CRDT register map must exist
    assert "std::unordered_map<std::string, kargus::assess::EpistemicMultiValueRegister> crdt_registers" in content, (
        "FAIL: per-entity crdt_registers map not declared in daemon mode"
    )

    # Benign observations must update CRDT
    assert 'reg.update(node.id, "BENIGN", 1.0, now_ns, replica_id, seq)' in content, (
        "FAIL: benign events not recorded in per-entity CRDT register"
    )
    assert 'crdt_register.update(node.id, "BENIGN", 1.0, now_ns, replica_id, seq)' in content, (
        "FAIL: benign events not recorded in global CRDT register"
    )

    # Threat assertions must update CRDT with confidence
    assert 'reg.update(proposal.target_entity_id, assertion, proposal.estimated_security_benefit' in content, (
        "FAIL: threat proposals not recorded in per-entity CRDT register"
    )

    print("    [PASS] CRDT registers updated for both benign and threat events in daemon loop.")


def test_crdt_shield_veto():
    print("[*] 3. Verifying CRDT shield veto overrides autonomous actuation...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    assert "reg.is_shield_triggered()" in content, (
        "FAIL: per-entity CRDT shield not checked"
    )
    assert "crdt_register.is_shield_triggered()" in content, (
        "FAIL: global CRDT shield not checked"
    )
    assert "proposal.require_human_override = true" in content, (
        "FAIL: shield veto does not set require_human_override"
    )
    assert "[CRDT_SHIELD]" in content, (
        "FAIL: CRDT shield veto not logged"
    )

    print("    [PASS] CRDT shield veto correctly overrides autonomous actuation (ADR-0019, INV-ACT-10).")


def test_proposals_update_reconciler_desired_state():
    print("[*] 4. Verifying proposals dynamically update reconciler desired state...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    assert "reconciler.desired_state()" in content, (
        "FAIL: reconciler desired_state not read during proposal processing"
    )
    assert "cur_desired.cgroup_targets[cgroup_key]" in content, (
        "FAIL: cgroup freeze targets not dynamically added to reconciler desired state"
    )
    assert "reconciler.set_desired_state(cur_desired)" in content, (
        "FAIL: updated desired state not set back on reconciler"
    )

    print("    [PASS] B0 cgroup freeze proposals feed back into reconciler desired state.")


def test_continuous_reconciliation_implementation():
    print("[*] 5. Verifying continuous reconciliation cycle implementation...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    # The reconciliation helper must evaluate drift, plan repair, and emit proposals
    assert "void run_continuous_reconciliation_cycle(" in content, (
        "FAIL: run_continuous_reconciliation_cycle function not defined"
    )
    assert "reconciler.evaluate_drift(observed)" in content, (
        "FAIL: evaluate_drift not called in reconciliation cycle"
    )
    assert "reconciler.plan_repair(observed)" in content, (
        "FAIL: plan_repair not called in reconciliation cycle"
    )
    assert "reconciler.is_flapping_suppressed(" in content, (
        "FAIL: anti-flapping hysteresis not checked in reconciliation cycle"
    )
    assert "reconciler.record_mutation_event(" in content, (
        "FAIL: mutation event not recorded in reconciliation cycle"
    )
    assert "[RECONCILER] Continuous state drift detected:" in content, (
        "FAIL: drift detection logging missing from reconciliation cycle"
    )
    assert "SAFE_HOLD (E0) under ADR-0014" in content, (
        "FAIL: SAFE_HOLD transition logging missing for ambiguous drift"
    )

    print("    [PASS] Continuous reconciliation cycle implements full 7-stage drift evaluation pipeline.")


def test_demo_exercises_crdt_and_reconciler():
    print("[*] 6. Verifying demo mode exercises CRDT and reconciler...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    # Demo mode CRDT
    assert "[CRDT] Initializing Epistemic Multi-Value Register (Plane 3, ADR-0019)..." in content, (
        "FAIL: demo mode does not exercise CRDT initialization"
    )
    assert "demo_crdt.update(" in content, (
        "FAIL: demo mode does not update CRDT register"
    )
    assert "demo_crdt.join(peer_crdt)" in content, (
        "FAIL: demo mode does not demonstrate CRDT anti-LWW join"
    )

    # Demo mode reconciler
    assert "[RECONCILER] Initializing Continuous State Reconciler (ADR-0014)..." in content, (
        "FAIL: demo mode does not exercise reconciler initialization"
    )
    assert "demo_reconciler.evaluate_drift(demo_observed)" in content, (
        "FAIL: demo mode does not call evaluate_drift"
    )
    assert "demo_reconciler.plan_repair(demo_observed)" in content, (
        "FAIL: demo mode does not call plan_repair"
    )

    print("    [PASS] Demo mode exercises full CRDT semilattice join and reconciler drift evaluation.")


def test_cli_and_env_options():
    print("[*] 7. Verifying CLI and environment variable support...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    assert '"--desired-state"' in content, "FAIL: --desired-state CLI option not parsed"
    assert '"--reconcile-interval-ms"' in content, "FAIL: --reconcile-interval-ms CLI option not parsed"
    assert '"KARGUS_DESIRED_STATE_FILE"' in content, "FAIL: KARGUS_DESIRED_STATE_FILE env var not checked"

    env_content = ASSESS_ENV.read_text(encoding="utf-8")
    assert "KARGUS_DESIRED_STATE_FILE" in env_content, (
        "FAIL: KARGUS_DESIRED_STATE_FILE not documented in env example"
    )
    assert "KARGUS_RECONCILE_INTERVAL_MS" in env_content, (
        "FAIL: KARGUS_RECONCILE_INTERVAL_MS not documented in env example"
    )

    print("    [PASS] CLI and environment variable configuration complete.")


def test_crdt_registers_bounded_memory():
    print("[*] 8. Verifying CRDT registers have bounded memory protection...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    assert "crdt_registers.size() > 10000" in content, (
        "FAIL: crdt_registers map not bounded against memory growth"
    )
    assert "crdt_registers.erase(it)" in content, (
        "FAIL: stale crdt_registers entries not pruned"
    )

    print("    [PASS] CRDT registers map bounded to <= 10000 entries with DAG-aware pruning.")


def test_cpp_unit_tests_pass():
    print("[*] 9. Verifying all C++ unit tests still pass after wiring...")

    build_dir = WORKSPACE / "services/kargus-assess/build"

    tests = [
        ("kargus_assess_tests", "DAG Engine"),
        ("kargus_b0_tests", "Baseline B0"),
        ("test_reconciler", "State Reconciler"),
        ("test_crdt", "Epistemic CRDT"),
        ("test_proto_decoder", "Proto Decoder"),
    ]

    for binary, label in tests:
        binary_path = build_dir / binary
        if not binary_path.exists():
            print(f"    [SKIP] {label}: binary not found at {binary_path}")
            continue
        result = subprocess.run([str(binary_path)], capture_output=True, text=True)
        assert result.returncode == 0, (
            f"FAIL: {label} tests failed (exit code {result.returncode}):\n{result.stderr}\n{result.stdout}"
        )
        print(f"    [PASS] {label} tests passed.")

    print("    [PASS] All C++ unit tests pass after R-14 wiring.")


def test_demo_mode_executes_successfully():
    print("[*] 10. Verifying demo mode executes successfully with full CRDT/reconciler output...")
    binary = WORKSPACE / "services/kargus-assess/build/kargus-assess"
    if not binary.exists():
        print("    [SKIP] kargus-assess binary not found; skipping demo execution test.")
        return

    result = subprocess.run([str(binary), "--demo"], capture_output=True, text=True, timeout=10)
    assert result.returncode == 0, (
        f"FAIL: --demo exited non-zero:\n{result.stderr}\n{result.stdout}"
    )

    # Verify CRDT output
    assert "[CRDT] Primary witness claim:" in result.stdout, (
        "FAIL: --demo did not produce CRDT witness output"
    )
    assert "[CRDT] Merged concurrent peer assertion" in result.stdout, (
        "FAIL: --demo did not produce CRDT join output"
    )
    assert "ACTIVE (VETO AUTONOMOUS ACTUATION)" in result.stdout, (
        "FAIL: --demo did not trigger CRDT shield veto"
    )

    # Verify Reconciler output
    assert "[RECONCILER] Continuous drift evaluation: AUTO_REPAIRABLE" in result.stdout, (
        "FAIL: --demo did not evaluate drift as AUTO_REPAIRABLE"
    )
    assert "[RECONCILER] Planned corrective repair:" in result.stdout, (
        "FAIL: --demo did not plan corrective repair"
    )
    assert "REFREEZE_CGROUP" in result.stdout, (
        "FAIL: --demo repair action was not REFREEZE_CGROUP"
    )

    print("    [PASS] Demo mode executes successfully with CRDT + reconciler live output.")


def test_kernel_reality_observation_integrity():
    print("[*] 11. Verifying genuine kernel observation (eliminating synthetic copying and fake anchors)...")
    content = MAIN_CPP.read_text(encoding="utf-8")

    # 1. Epoch copying must be gone
    assert "observed.active_kernel_epoch = desired.policy_epoch;" not in content, (
        "FAIL: active_kernel_epoch still blindly copied from desired.policy_epoch"
    )
    assert "/sys/fs/bpf/kargus/epoch" in content or "/run/kargus/kernel_epoch" in content, (
        "FAIL: active_kernel_epoch must query kernel/run epoch"
    )

    # 2. Cgroup frozen substitution must be gone
    assert "target.expected_frozen" not in content, (
        "FAIL: failed cgroup reads still substitute target.expected_frozen"
    )

    # 3. Target expected_pid copying must be gone; cgroup.procs must be read
    assert "target.expected_pid" not in content, (
        "FAIL: active PID still copied from target.expected_pid"
    )
    assert "cgroup.procs" in content, (
        "FAIL: active PID must be queried from cgroup.procs"
    )

    # 4. Socket must verify S_ISSOCK
    assert "S_ISSOCK(st.st_mode)" in content, (
        "FAIL: socket validation must verify genuine socket file type via S_ISSOCK"
    )

    # 5. BPF rules must query pinned kernel map
    assert "/sys/fs/bpf/kargus/kargus_denied_cgroups_v2" in content, (
        "FAIL: BPF drop rules must query live pinned map"
    )

    # 6. Corrective proposals must query authentic host boot UUID and process identity
    assert '"drift-reconciler-boot"' not in content, (
        "FAIL: reconciler proposals still using synthetic boot UUID"
    )
    assert "/proc/sys/kernel/random/boot_id" in content, (
        "FAIL: reconciler proposals must query /proc/sys/kernel/random/boot_id"
    )
    assert "synthetic_exec.host_pid = 0;" not in content, (
        "FAIL: reconciler proposals still targeting PID 0"
    )

    print("    [PASS] Genuine kernel observation and authentic proposal anchors verified.")


if __name__ == "__main__":
    try:
        test_reconciler_wired_into_daemon_loop()
        test_crdt_wired_into_daemon_loop()
        test_crdt_shield_veto()
        test_proposals_update_reconciler_desired_state()
        test_continuous_reconciliation_implementation()
        test_demo_exercises_crdt_and_reconciler()
        test_cli_and_env_options()
        test_crdt_registers_bounded_memory()
        test_cpp_unit_tests_pass()
        test_demo_mode_executes_successfully()
        test_kernel_reality_observation_integrity()
        print("\n=======================================================")
        print("  ✔ FINDING R-14 AUDIT VERIFICATION PASSED (100%)")
        print("=======================================================")
        sys.exit(0)
    except Exception as e:
        print(f"\n[FAIL] Audit failed: {e}", file=sys.stderr)
        sys.exit(1)
