//! # tests/test_fault_harness.rs
//! Unit and Integration Tests for Problem 11 Fault Harness and 9-State FSM Controller.
//! Conforms to INV-P11-01..12 and MR_1..MR_7.

use kargus_common::proto::FaultParameters;
use kargus_fault_harness::catalog::{find_scenario, get_canonical_catalog};
use kargus_fault_harness::controller::{ControllerState, FaultController};
use kargus_fault_harness::injectors::*;
use kargus_fault_harness::watchdog::SafetyWatchdog;
use tempfile::tempdir;

#[test]
fn test_catalog_24_scenarios_and_priority() {
    let catalog = get_canonical_catalog();
    assert_eq!(
        catalog.len(),
        24,
        "Catalog must contain exactly 24 canonical scenarios"
    );

    let priority_scenarios: Vec<_> = catalog.iter().filter(|s| s.is_priority()).collect();
    assert!(
        priority_scenarios.len() >= 5,
        "Must have at least 5 priority scenarios"
    );

    assert!(find_scenario("P11-C0-HC-01").is_some());
    assert!(find_scenario("P11-F1-DEL-02").is_some());
    assert!(find_scenario("P11-F5-SYM-01").is_some());
    assert!(find_scenario("P11-F6-RST-01").is_some());
}

#[tokio::test]
async fn test_injectors_mock_lifecycle() {
    let params = FaultParameters {
        duration_ms: 100,
        delay_mean_ms: 200,
        loss_probability: 0.25,
        duplicate_probability: 0.50,
        reorder_probability: 0.30,
        reorder_delay_ms: 30,
        ..Default::default()
    };

    // F1 Delay
    let mut delay = DelayInjector::new("veth-n1", params.clone());
    assert!(!delay.is_active());
    assert!(delay.inject(true).await.is_ok());
    assert!(delay.is_active());
    assert!(delay.clear(true).await.is_ok());
    assert!(!delay.is_active());

    // F2 Loss
    let mut loss = LossInjector::new("veth-n1", params.clone());
    assert!(loss.inject(true).await.is_ok());
    assert!(loss.is_active());
    assert!(loss.clear(true).await.is_ok());

    // F3 Duplicate
    let mut dup = DuplicateInjector::new("veth-n2", params.clone());
    assert!(dup.inject(true).await.is_ok());
    assert!(dup.clear(true).await.is_ok());

    // F4 Reorder
    let mut reorder = ReorderInjector::new("veth-n1", params.clone());
    assert!(reorder.inject(true).await.is_ok());
    assert!(reorder.clear(true).await.is_ok());

    // F5 Partition
    let mut partition = PartitionInjector::new("br-kargus", params.clone());
    assert!(partition.inject(true).await.is_ok());
    assert!(partition.clear(true).await.is_ok());

    // F6 Crash
    let mut crash = CrashInjector::new("kargus-auth", params.clone());
    assert!(crash.inject(true).await.is_ok());
    assert!(crash.post_crash_epoch() > crash.pre_crash_epoch());
    assert!(crash.clear(true).await.is_ok());

    // F7 Resource
    let mut resource = ResourceInjector::new("kargus-node1", params.clone());
    assert!(resource.inject(true).await.is_ok());
    assert!(resource.clear(true).await.is_ok());

    // F8 Flap
    let mut flap = FlapInjector::new("br-kargus", params.clone());
    assert!(flap.inject(true).await.is_ok());
    assert!(flap.clear(true).await.is_ok());
}

#[tokio::test]
async fn test_watchdog_lifecycle() {
    let mut wd = SafetyWatchdog::new(0.5);
    wd.arm();
    wd.ping();
    wd.disarm();
}

#[tokio::test]
async fn test_controller_healthy_control_trial() {
    let tmp = tempdir().unwrap();
    let scenario = find_scenario("P11-C0-HC-01").expect("Scenario P11-C0-HC-01 must exist");

    let mut controller = FaultController::new(scenario, tmp.path(), 5.0, true);
    let summary = controller.run_trial("trial_001_control").await.unwrap();

    assert_eq!(summary.final_state, ControllerState::S8TeardownAndSeal);
    assert!(summary.invariant_report.all_passed);
    assert!(summary.ledger_records_count > 0);

    // Verify history.jsonl exists and is non-empty
    let ledger_path = tmp.path().join("trial_001_control").join("history.jsonl");
    assert!(ledger_path.exists());
    let content = std::fs::read_to_string(&ledger_path).unwrap();
    assert!(!content.is_empty());
}

#[tokio::test]
async fn test_controller_partition_freezes_high_impact_tier() {
    let tmp = tempdir().unwrap();
    let scenario = find_scenario("P11-F5-SYM-01").expect("Scenario P11-F5-SYM-01 must exist");

    let mut controller = FaultController::new(scenario, tmp.path(), 5.0, true);
    let summary = controller.run_trial("trial_002_partition").await.unwrap();

    assert_eq!(summary.final_state, ControllerState::S8TeardownAndSeal);
    assert!(summary.invariant_report.all_passed);
    assert!(summary
        .invariant_report
        .invariant_results
        .get("INV-P11-02")
        .copied()
        .unwrap_or(false));
    assert!(summary
        .invariant_report
        .metamorphic_relations
        .get("MR_2")
        .copied()
        .unwrap_or(false));
}

#[tokio::test]
async fn test_controller_delay_rejects_expired_lease() {
    let tmp = tempdir().unwrap();
    let scenario = find_scenario("P11-F1-DEL-02").expect("Scenario P11-F1-DEL-02 must exist");

    let mut controller = FaultController::new(scenario, tmp.path(), 5.0, true);
    let summary = controller.run_trial("trial_003_delay").await.unwrap();

    assert!(summary.invariant_report.all_passed);
    assert!(summary
        .invariant_report
        .invariant_results
        .get("INV-P11-05")
        .copied()
        .unwrap_or(false));
    assert!(summary
        .invariant_report
        .metamorphic_relations
        .get("MR_5")
        .copied()
        .unwrap_or(false));
}

#[tokio::test]
async fn test_controller_crash_enforces_anti_resurrection() {
    let tmp = tempdir().unwrap();
    let scenario = find_scenario("P11-F6-RST-01").expect("Scenario P11-F6-RST-01 must exist");

    let mut controller = FaultController::new(scenario, tmp.path(), 5.0, true);
    let summary = controller.run_trial("trial_004_crash").await.unwrap();

    assert!(summary.invariant_report.all_passed);
    assert!(summary
        .invariant_report
        .invariant_results
        .get("INV-P11-09")
        .copied()
        .unwrap_or(false));
    assert!(summary
        .invariant_report
        .metamorphic_relations
        .get("MR_7")
        .copied()
        .unwrap_or(false));
}
