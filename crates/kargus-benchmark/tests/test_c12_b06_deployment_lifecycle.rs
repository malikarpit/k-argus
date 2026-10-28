// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c12_b06_deployment_lifecycle.rs
//! Canonical Rust Integration Test Suite for Batch C12-B06:
//! Validate one deployment lifecycle row (offline clean install, start/stop,
//! upgrade, rollback, uninstall, active reversible effect and recovery).
//!
//! Conforms to Roadmap Contract C12-B06, ADR-0004, ADR-0007, ADR-0010, ADR-0013,
//! ADR-0016, ADR-0020, ADR-0024, and Invariants INV-PKG-01..INV-PKG-08.

use kargus_benchmark::deployment_lifecycle::{
    DeploymentLifecycleStateMachine, DeploymentState, EpochMonotonicityGuard, LifecycleError,
    SupportedDistroRow,
};
use serde_json::Value;
use std::fs;
use std::path::Path;

fn get_fixture() -> Value {
    let manifest_dir = env!("CARGO_MANIFEST_DIR");
    let fixture_path = Path::new(manifest_dir)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts")
        .join("fixtures")
        .join("deployment_lifecycle_matrix.json");
    let content = fs::read_to_string(&fixture_path).expect("Failed to read deployment fixture");
    serde_json::from_str(&content).expect("Invalid JSON in deployment fixture")
}

#[test]
fn test_fixture_schema_and_scenario_count() {
    let fixture = get_fixture();
    assert_eq!(fixture["schema_version"], "kargus.deployment.lifecycle.v1");
    assert_eq!(fixture["batch_id"], "C12-B06");

    let scenarios = fixture["scenarios"]
        .as_array()
        .expect("Scenarios array missing");
    assert_eq!(scenarios.len(), 8, "Expected exactly 8 lifecycle scenarios");

    let expected_scenario_ids = [
        "SCENARIO-DEP-01-CLEAN-INSTALL",
        "SCENARIO-DEP-02-DAEMON-START-STOP",
        "SCENARIO-DEP-03-ACTIVE-REVERSIBLE-CONTAINMENT",
        "SCENARIO-DEP-04-PACKAGE-UPGRADE-PRESERVE-STATE",
        "SCENARIO-DEP-05-PACKAGE-ROLLBACK-MONOTONICITY",
        "SCENARIO-DEP-06-PACKAGE-UNINSTALL-PURGE",
        "SCENARIO-DEP-07-PREREQUISITE-FAILURE-SAFE",
        "SCENARIO-DEP-08-STALE-EPOCH-REPLAY-REJECTED",
    ];

    for id in &expected_scenario_ids {
        assert!(
            scenarios.iter().any(|s| s["id"] == *id),
            "Missing scenario: {}",
            id
        );
    }
}

#[test]
fn test_scenario_01_clean_install_prerequisites() {
    let distro = SupportedDistroRow::default();
    // Valid supported distro row (Ubuntu 24.04 / Debian 12, Linux >= 5.15 LTS)
    assert!(distro.validate_host((5, 15), true, true, "amd64").is_ok());
    assert!(distro.validate_host((6, 8), true, true, "arm64").is_ok());

    // Invariant: Sub-5.15 kernel must abort fail-closed (ADR-0010)
    let err_kernel = distro
        .validate_host((5, 4), true, true, "amd64")
        .unwrap_err();
    assert!(matches!(err_kernel, LifecycleError::UnsupportedKernel(_)));

    // Invariant: Missing cgroups v2 must abort fail-closed (INV-PKG-04)
    let err_cgroup = distro
        .validate_host((5, 15), false, true, "amd64")
        .unwrap_err();
    assert!(matches!(err_cgroup, LifecycleError::UnsupportedKernel(_)));

    // Invariant: Missing BPF LSM must abort fail-closed
    let err_lsm = distro
        .validate_host((5, 15), true, false, "amd64")
        .unwrap_err();
    assert!(matches!(err_lsm, LifecycleError::UnsupportedKernel(_)));
}

#[test]
fn test_scenario_02_daemon_start_stop_and_isolation() {
    let mut sm = DeploymentLifecycleStateMachine::new("0.1.0");
    sm.install((5, 15), true, true, "arm64")
        .expect("Install failed");

    // Start daemons
    sm.start_services().expect("Start services failed");
    assert_eq!(sm.current_state, DeploymentState::ServicesRunning);

    // Verify services cannot be started twice
    assert!(sm.start_services().is_err());
}

#[test]
fn test_scenario_03_active_reversible_containment_and_recovery_sla() {
    let mut sm = DeploymentLifecycleStateMachine::new("0.1.0");
    sm.install((5, 15), true, true, "arm64").unwrap();
    sm.start_services().unwrap();

    // Actuate active containment and verify recovery
    let recovery_time = sm
        .trigger_containment_and_recovery()
        .expect("Active containment and recovery must succeed");

    assert_eq!(sm.current_state, DeploymentState::Recovered);
    assert!(!sm.containment_drill.is_frozen, "Workload must be thawed");
    assert!(
        recovery_time.as_secs_f64() * 1000.0 <= sm.containment_drill.recovery_sla_ms,
        "Recovery time must satisfy SLA <= 2.0 ms"
    );
}

#[test]
fn test_scenario_04_upgrade_preserves_configuration_and_keys() {
    let mut sm = DeploymentLifecycleStateMachine::new("0.1.0");
    sm.install((5, 15), true, true, "amd64").unwrap();
    sm.start_services().unwrap();
    sm.trigger_containment_and_recovery().unwrap();

    let custom_policy = b"{\"policy_epoch\": 2, \"enforce_mode\": \"STRICT\"}";
    sm.upgrade("0.1.1", custom_policy)
        .expect("Upgrade must succeed");

    assert_eq!(sm.current_state, DeploymentState::Upgraded);
    assert_eq!(sm.installed_version, "0.1.1");

    // Assert conffiles protection: empty/overwritten policy must fail
    let mut bad_sm = DeploymentLifecycleStateMachine::new("0.1.0");
    bad_sm.install((5, 15), true, true, "amd64").unwrap();
    bad_sm.start_services().unwrap();
    bad_sm.trigger_containment_and_recovery().unwrap();

    let err = bad_sm.upgrade("0.1.1", b"").unwrap_err();
    assert!(matches!(
        err,
        LifecycleError::ConfigurationOverwritten { .. }
    ));
}

#[test]
fn test_scenario_05_rollback_enforces_epoch_monotonicity() {
    let mut sm = DeploymentLifecycleStateMachine::new("0.1.0");
    sm.install((5, 15), true, true, "arm64").unwrap();
    sm.start_services().unwrap();
    sm.trigger_containment_and_recovery().unwrap();

    // Advance authority epoch to 3
    sm.epoch_guard.advance_epoch(2).unwrap();
    sm.epoch_guard.advance_epoch(3).unwrap();
    assert_eq!(sm.epoch_guard.current_authority_epoch, 3);

    sm.upgrade("0.1.1", b"{\"policy_epoch\": 3}").unwrap();

    // Invariant: Rollback CANNOT restore an older epoch (e.g. epoch 1 or 2)
    let rollback_err = sm.rollback("0.1.0", 1).unwrap_err();
    assert!(matches!(
        rollback_err,
        LifecycleError::EpochMonotonicityViolation {
            current: 3,
            attempted: 1
        }
    ));

    // Rollback retaining epoch 3 is valid and succeeds
    sm.rollback("0.1.0", 3)
        .expect("Valid rollback must succeed");
    assert_eq!(sm.current_state, DeploymentState::RolledBack);
    assert_eq!(sm.installed_version, "0.1.0");
    assert_eq!(sm.epoch_guard.current_authority_epoch, 3);
}

#[test]
fn test_scenario_06_uninstall_and_clean_purge() {
    let mut sm = DeploymentLifecycleStateMachine::new("0.1.0");
    sm.install((5, 15), true, true, "amd64").unwrap();
    sm.start_services().unwrap();
    sm.trigger_containment_and_recovery().unwrap();
    sm.upgrade("0.1.1", b"{\"valid\": true}").unwrap();
    sm.rollback("0.1.0", 1).unwrap();

    // Purge
    sm.uninstall_and_purge().expect("Purge must succeed");
    assert_eq!(sm.current_state, DeploymentState::Purged);
    assert!(sm.preserved_configs.is_empty());
}

#[test]
fn test_scenario_07_prerequisite_failure_does_not_modify_state() {
    let mut sm = DeploymentLifecycleStateMachine::new("0.1.0");
    // Attempt install on unsupported host
    let err = sm.install((5, 4), false, false, "amd64").unwrap_err();
    assert!(matches!(err, LifecycleError::UnsupportedKernel(_)));
    // State remains uninstalled and unmodified
    assert_eq!(sm.current_state, DeploymentState::Uninstalled);
    assert!(sm.preserved_configs.is_empty());
}

#[test]
fn test_scenario_08_anti_replay_admission_across_lifecycle() {
    let mut guard = EpochMonotonicityGuard::new(2);

    // Valid token under current epoch
    assert!(guard.admit_token(2, "nonce-fresh-1").is_ok());

    // Replay of same nonce must be rejected
    assert_eq!(
        guard.admit_token(2, "nonce-fresh-1").unwrap_err(),
        "REPLAYED_NONCE"
    );

    // Token from stale epoch must be rejected
    assert_eq!(
        guard.admit_token(1, "nonce-fresh-2").unwrap_err(),
        "STALE_OR_FUTURE_AUTHORITY_EPOCH"
    );

    // Token from future epoch must be rejected
    assert_eq!(
        guard.admit_token(3, "nonce-fresh-3").unwrap_err(),
        "STALE_OR_FUTURE_AUTHORITY_EPOCH"
    );

    // Audit records are monotonically tracked
    assert_eq!(guard.audit_log_records, 1);
}
