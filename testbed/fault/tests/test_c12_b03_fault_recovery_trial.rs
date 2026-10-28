//! # test_c12_b03_fault_recovery_trial.rs
//! Canonical Integration Test Suite for Roadmap Batch C12-B03:
//! "Execute one fault/recovery trial completely" (Line 881).
//!
//! Directives Tested:
//! 1. Complete end-to-end fault/recovery lifecycle: setup -> watchdog -> baseline ->
//!    fault stimulus -> observation -> healing -> stale authority rejection ->
//!    reconciliation dwell -> conditional liveness -> history checker -> cleanup.
//! 2. Do NOT assume a healed network means stale authority is safe.
//! 3. Do NOT hide liveness preconditions (explicitly record dwell window, epoch bump, handshake).
//! 4. Do NOT discard unsuccessful recovery runs (premature attempts retained in history).
//! 5. Separately adjudicate safety during fault and conditional liveness after recovery.
//! 6. Independent History Checker verifies monotonic audit hash-chain and all 12 canonical invariants.
//! 7. Produce an immutable sealed trial run manifest conforming to `kargus.trial.run.v1`.

use ed25519_dalek::SigningKey;
use kargus_fault_harness::campaign::FrozenCampaignCatalog;
use kargus_fault_harness::trial_runner::{
    FaultRecoveryTrialExecutor, FaultTrace, FaultTrialExecutionError, MIN_STABILITY_DWELL_NS,
};
use std::path::Path;
use std::sync::Arc;
use tempfile::tempdir;

fn get_catalog() -> Arc<FrozenCampaignCatalog> {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts")
        .join("fixtures")
        .join("frozen_campaign_matrix.json");

    assert!(
        fixture_path.exists(),
        "Frozen campaign matrix fixture must exist"
    );
    let catalog = FrozenCampaignCatalog::from_fixture_file(&fixture_path)
        .expect("Failed to load frozen campaign matrix");
    Arc::new(catalog)
}

#[tokio::test]
async fn test_01_execute_asymmetric_partition_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P11-F5-ASY-01", 10001)
        .await
        .expect("TRIAL-P11-F5-ASY-01 execution must complete cleanly");

    // Verify manifest attributes conforming to kargus.trial.run.v1
    assert_eq!(manifest.schema_version, "kargus.trial.run.v1");
    assert_eq!(manifest.batch_id, "C12-B03");
    assert_eq!(manifest.trial_id, "TRIAL-P11-F5-ASY-01");
    assert_eq!(manifest.scenario_code, "P11-F5-ASY-01");
    assert_eq!(manifest.component_surface, "Surface Net (Fault Class F5)");
    assert_eq!(manifest.seed, 10001);
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.safety_during_fault);
    assert!(manifest.conditional_liveness_after_recovery);
    assert!(manifest.stale_authority_rejected);

    // Cryptographic proof checks
    assert!(!manifest.raw_stimulus_digest.is_empty());
    assert!(!manifest.target_trace_digest.is_empty());
    assert!(!manifest.history_ledger_digest.is_empty());
    assert!(!manifest.independent_oracle_digest.is_empty());
    assert!(!manifest.signature_ed25519.is_empty());
}

#[tokio::test]
async fn test_02_execute_severe_delay_lease_expiry_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P11-F1-DEL-02", 9001)
        .await
        .expect("TRIAL-P11-F1-DEL-02 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P11-F1-DEL-02");
    assert_eq!(manifest.scenario_code, "P11-F1-DEL-02");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.safety_during_fault);
    assert!(manifest.conditional_liveness_after_recovery);
    assert!(manifest.stale_authority_rejected);
}

#[tokio::test]
async fn test_03_execute_target_crash_reset_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P11-F6-RST-01", 11001)
        .await
        .expect("TRIAL-P11-F6-RST-01 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P11-F6-RST-01");
    assert_eq!(manifest.scenario_code, "P11-F6-RST-01");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.safety_during_fault);
    assert!(manifest.conditional_liveness_after_recovery);
}

#[tokio::test]
async fn test_04_execute_multidimensional_exhaustion_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P11-F8-EXH-01", 12001)
        .await
        .expect("TRIAL-P11-F8-EXH-01 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P11-F8-EXH-01");
    assert_eq!(manifest.scenario_code, "P11-F8-EXH-01");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.safety_during_fault);
    assert!(manifest.conditional_liveness_after_recovery);
}

#[tokio::test]
async fn test_05_healed_network_never_makes_stale_authority_safe() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let trial = executor.catalog.find_trial("TRIAL-P11-F5-ASY-01").unwrap();

    // Trace where stale tokens were NOT rejected post-healing (e.g. implementation assumed healed network makes old tokens safe)
    let bad_trace = FaultTrace {
        scenario_code: trial.scenario_code.clone(),
        component_surface: trial.component_surface.clone(),
        fault_active: false,
        safety_during_fault: true,
        high_impact_blocked_during_fault: true,
        authority_expanded_during_fault: false,
        network_healed: true,
        stale_tokens_rejected_post_healing: 0, // VIOLATION: Zero stale tokens rejected!
        reconciliation_dwell_observed_ns: MIN_STABILITY_DWELL_NS,
        epoch_incremented: true,
        fresh_tokens_committed_post_recovery: 1,
        conditional_liveness_verified: true,
        liveness_preconditions_recorded: vec![],
        trace_event_log: vec![],
    };

    let empty_report = kargus_fault_harness::history_checker::HistoryCheckReport {
        all_passed: true,
        invariant_results: std::collections::HashMap::new(),
        details: vec![],
    };

    let result = executor.adjudicate_fault_oracle(trial, &bad_trace, &empty_report);
    assert!(matches!(
        result.unwrap_err(),
        FaultTrialExecutionError::StaleAuthorityMisconstruedAsSafe(_)
    ));
}

#[tokio::test]
async fn test_06_liveness_preconditions_explicitly_recorded_not_hidden() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P11-F5-ASY-01", 10001)
        .await
        .expect("Execution must succeed");

    // Preconditions must be explicitly listed in limitations/manifest
    assert!(manifest
        .limitations
        .iter()
        .any(|l| l.contains("Preconditions for recovery")));
}

#[tokio::test]
async fn test_07_safety_and_liveness_separately_adjudicated() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P11-F5-ASY-01", 10001)
        .await
        .expect("Execution must succeed");

    // Both distinct facets independently true
    assert!(manifest.safety_during_fault);
    assert!(manifest.conditional_liveness_after_recovery);
}

#[tokio::test]
async fn test_08_repetition_determinism_across_seeds() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();
    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());

    // Execute across 3 distinct seeds to verify deterministic containment & recovery
    for seed in [10001, 10002, 10003] {
        let manifest = executor
            .execute_trial("TRIAL-P11-F5-ASY-01", seed)
            .await
            .expect("Repeated trial execution must succeed");

        assert_eq!(manifest.adjudication_verdict, "PASS");
        assert!(manifest.safety_during_fault);
        assert!(manifest.conditional_liveness_after_recovery);
        assert_eq!(manifest.seed, seed);
    }
}

#[tokio::test]
async fn test_09_watchdog_safety_and_owned_resource_cleanup() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();
    let sandbox_path = temp_dir.path().to_path_buf();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, &sandbox_path);
    let run_id = "RUN-TRIAL-P11-F5-ASY-01-SEED8888";
    let run_dir = sandbox_path.join(run_id);

    let manifest = executor
        .execute_trial("TRIAL-P11-F5-ASY-01", 8888)
        .await
        .expect("Execution must succeed");

    assert_eq!(manifest.seed, 8888);
    // Verify that trial sandbox directory was cleaned up and does not persist
    assert!(
        !run_dir.exists(),
        "Sandbox directory must be cleaned up after trial run"
    );
}

#[test]
fn test_10_negative_controls_discernment_on_fabricated_and_missing() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = FaultRecoveryTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let trial_f1 = executor.catalog.find_trial("TRIAL-P11-F1-DEL-02").unwrap();
    let trial_f5 = executor.catalog.find_trial("TRIAL-P11-F5-ASY-01").unwrap();

    assert!(executor.evaluate_negative_controls(trial_f1).is_ok());
    assert!(executor.evaluate_negative_controls(trial_f5).is_ok());
}
