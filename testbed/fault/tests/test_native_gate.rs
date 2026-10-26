//! Negative receiving-boundary tests; no native fault stimulus is permitted.
use kargus_common::proto::{FaultClass, FaultParameters};
use kargus_fault_harness::watchdog::WatchdogStatus;
use kargus_fault_harness::{
    create_injector, find_scenario, ControllerState, FaultController, TrialObservationMode,
};

#[tokio::test]
async fn native_control_trial_blocks_before_creating_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("not-created");
    // The healthy control has no injector: pre-change reproduction is safe too.
    let scenario = find_scenario("P11-C0-HC-01").unwrap();
    let mut controller = FaultController::new(scenario, &output, 15.0, false);
    let result = controller.run_trial("native-must-block").await;
    assert!(
        result.is_err(),
        "unqualified native runs must not self-certify"
    );
    assert!(
        !output.exists(),
        "blocked native runs must create no artifacts"
    );
}

#[tokio::test]
async fn existing_trial_is_preserved_instead_of_truncated() {
    let temp = tempfile::tempdir().unwrap();
    let trial = temp.path().join("already-owned");
    std::fs::create_dir(&trial).unwrap();
    let ledger = trial.join("history.jsonl");
    std::fs::write(&ledger, b"preserve existing evidence\n").unwrap();
    let scenario = find_scenario("P11-C0-HC-01").unwrap();
    let mut controller = FaultController::new(scenario, temp.path(), 15.0, true);
    let result = controller.run_trial("already-owned").await;
    assert!(result.is_err(), "an existing trial must not be overwritten");
    assert_eq!(
        std::fs::read(ledger).unwrap(),
        b"preserve existing evidence\n"
    );
}

#[tokio::test]
async fn each_native_operator_rejects_without_changing_its_mock_state() {
    let parameters = FaultParameters {
        duration_ms: 100,
        delay_mean_ms: 200,
        loss_probability: 0.25,
        duplicate_probability: 0.5,
        reorder_probability: 0.3,
        reorder_delay_ms: 30,
        ..Default::default()
    };
    for class in [
        FaultClass::F1Delay,
        FaultClass::F2Loss,
        FaultClass::F3Duplication,
        FaultClass::F4Reordering,
        FaultClass::F5Partition,
        FaultClass::F6CrashRestart,
        FaultClass::F7ResourceExhaustion,
        FaultClass::F8ReconnectionFlap,
    ] {
        let mut injector =
            create_injector(class, "kargus-unqualified-fixture", &parameters).unwrap();
        assert!(injector.inject(false).await.is_err(), "{class:?}");
        assert!(!injector.is_active());
        injector.inject(true).await.unwrap();
        assert!(injector.clear(false).await.is_err(), "{class:?}");
        assert!(injector.is_active());
        injector.clear(true).await.unwrap();
        assert!(!injector.is_active());
    }
}

#[tokio::test]
async fn invalid_ids_and_timeouts_create_no_trial_artifacts() {
    let temp = tempfile::tempdir().unwrap();
    for id in ["", ".", "..", "../escape", "/absolute", "has/slash"] {
        let scenario = find_scenario("P11-C0-HC-01").unwrap();
        let output = temp.path().join("absent");
        let mut controller = FaultController::new(scenario, &output, 1.0, true);
        assert!(controller.run_trial(id).await.is_err());
        assert!(!output.exists());
    }
    let output = temp.path().join("invalid-timeout");
    let mut controller = FaultController::new(
        find_scenario("P11-C0-HC-01").unwrap(),
        &output,
        f64::NAN,
        true,
    );
    assert!(controller.run_trial("invalid").await.is_err());
    assert_eq!(controller.current_state(), ControllerState::Failed);
    assert!(!output.exists());
}

#[tokio::test(start_paused = true)]
async fn overdue_model_run_is_failed_and_cannot_return_a_summary() {
    let temp = tempfile::tempdir().unwrap();
    let scenario = find_scenario("P11-C0-HC-01").unwrap();
    let mut controller = FaultController::new(scenario, temp.path(), 0.01, true);
    assert!(controller.run_trial("must-time-out").await.is_err());
    assert_eq!(controller.current_state(), ControllerState::Failed);
    assert_eq!(
        controller.watchdog_status(),
        WatchdogStatus::TimedOutRollbackUnavailable
    );
}

#[tokio::test(start_paused = true)]
async fn rehearsal_summary_is_synthetic_unqualified_and_controller_is_single_use() {
    let temp = tempfile::tempdir().unwrap();
    let scenario = find_scenario("P11-C0-HC-01").unwrap();
    let mut controller = FaultController::new(scenario, temp.path(), 1.0, true);
    let summary = controller.run_trial("first-trial").await.unwrap();
    let stored: kargus_fault_harness::TrialArtifact = serde_json::from_slice(
        &std::fs::read(temp.path().join("first-trial/summary.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(stored.observation_mode, TrialObservationMode::Synthetic);
    assert_eq!(stored.schema_version, 1);
    assert!(!stored.research_qualified);
    assert_eq!(stored.summary.trial_id, summary.trial_id);
    assert!(controller.run_trial("second-trial").await.is_err());
    assert!(!temp.path().join("second-trial").exists());
    let mut legacy = serde_json::to_value(&stored).unwrap();
    legacy.as_object_mut().unwrap().remove("observation_mode");
    legacy.as_object_mut().unwrap().remove("research_qualified");
    let decoded: kargus_fault_harness::TrialArtifact = serde_json::from_value(legacy).unwrap();
    assert_eq!(decoded.observation_mode, TrialObservationMode::Unknown);
    assert!(!decoded.research_qualified);
    let original = serde_json::to_value(&summary).unwrap();
    assert!(original.get("observation_mode").is_none());
    let _: kargus_fault_harness::TrialSummary = serde_json::from_value(original).unwrap();
}

#[tokio::test(start_paused = true)]
async fn dropping_mock_flap_releases_its_owned_background_task() {
    let metrics = tokio::runtime::Handle::current().metrics();
    let before = metrics.num_alive_tasks();
    {
        let mut injector = create_injector(
            FaultClass::F8ReconnectionFlap,
            "mock-fixture",
            &FaultParameters::default(),
        )
        .unwrap();
        injector.inject(true).await.unwrap();
        tokio::task::yield_now().await;
        assert!(metrics.num_alive_tasks() > before);
    }
    tokio::task::yield_now().await;
    assert_eq!(metrics.num_alive_tasks(), before);
}

#[test]
fn cli_rejects_malformed_values_before_artifact_creation() {
    for extra in [
        vec!["--watchdog-timeout", "not-a-number"],
        vec!["--watchdog-timeout"],
        vec!["--output-dir"],
        vec!["--trial-id"],
        vec!["--unexpected"],
    ] {
        let temp = tempfile::tempdir().unwrap();
        let output = temp.path().join("absent");
        let result = std::process::Command::new(env!("CARGO_BIN_EXE_kargus-fault-harness"))
            .args(["--mock", "--scenario", "P11-C0-HC-01", "--output-dir"])
            .arg(&output)
            .args(&extra)
            .output()
            .unwrap();
        assert!(!result.status.success(), "{extra:?}");
        assert!(!output.exists(), "{extra:?}");
    }
}

#[test]
fn cli_requires_explicit_mock_instead_of_platform_fallback() {
    let temp = tempfile::tempdir().unwrap();
    let output = temp.path().join("absent");
    let result = std::process::Command::new(env!("CARGO_BIN_EXE_kargus-fault-harness"))
        .args(["--scenario", "P11-C0-HC-01", "--output-dir"])
        .arg(&output)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("BLOCKED"));
    assert!(!output.exists());
}

#[tokio::test(start_paused = true)]
async fn summary_write_failure_fails_the_model_run_without_overwriting_the_conflict() {
    let temp = tempfile::tempdir().unwrap();
    let scenario = find_scenario("P11-C0-HC-01").unwrap();
    let mut controller = FaultController::new(scenario, temp.path(), 1.0, true);
    let conflict = temp.path().join("conflict/summary.json");
    let create_conflict = async {
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        std::fs::create_dir(&conflict).unwrap();
    };
    let (result, ()) = tokio::join!(controller.run_trial("conflict"), create_conflict);
    assert!(result.is_err());
    assert_eq!(controller.current_state(), ControllerState::Failed);
    assert!(conflict.is_dir());
}
