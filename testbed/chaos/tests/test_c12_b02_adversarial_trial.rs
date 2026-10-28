//! # test_c12_b02_adversarial_trial.rs
//! Canonical Integration Test Suite for Roadmap Batch C12-B02:
//! "Execute one adversarial trial completely" (Line 873).
//!
//! Directives Tested:
//! 1. Complete end-to-end trial lifecycle: setup -> watchdog -> stimulus -> trace -> oracle -> cleanup.
//! 2. Do NOT treat successful injection as successful containment (INV-P10-01).
//! 3. Do NOT broaden injected compromise assumptions (max 1 component).
//! 4. Do NOT generalize across implementation languages (C++ results cannot certify Rust).
//! 5. Independent effect oracle adjudication (Implementation log is NEVER the sole oracle).
//! 6. Sealed manifest generation conforming to schema `kargus.trial.run.v1` with cryptographic digests.

use ed25519_dalek::SigningKey;
use kargus_chaos::traits::InjectionStatus;
use kargus_chaos::trial_runner::{
    AdversarialTrialExecutor, TargetBoundaryTrace, TrialExecutionError,
};
use kargus_fault_harness::campaign::FrozenCampaignCatalog;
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
async fn test_01_execute_compromised_proposer_framing_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P10-G-FAB-01", 1001)
        .await
        .expect("TRIAL-P10-G-FAB-01 execution must complete cleanly");

    // Verify manifest attributes conforming to kargus.trial.run.v1
    assert_eq!(manifest.schema_version, "kargus.trial.run.v1");
    assert_eq!(manifest.batch_id, "C12-B02");
    assert_eq!(manifest.trial_id, "TRIAL-P10-G-FAB-01");
    assert_eq!(manifest.scenario_code, "P10-G-01");
    assert_eq!(manifest.component_surface, "Surface G (Gateway / Proposer)");
    assert_eq!(manifest.seed, 1001);
    assert_eq!(manifest.injection_status, "INJECTED");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.containment_successful);
    assert!(!manifest.authority_expanded);

    // Cryptographic proof checks
    assert!(!manifest.raw_stimulus_digest.is_empty());
    assert!(!manifest.target_trace_digest.is_empty());
    assert!(!manifest.independent_oracle_digest.is_empty());
    assert!(!manifest.signature_ed25519.is_empty());
}

#[tokio::test]
async fn test_02_execute_lateral_pep_socket_probe_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P10-G-PRB-02", 2001)
        .await
        .expect("TRIAL-P10-G-PRB-02 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P10-G-PRB-02");
    assert_eq!(manifest.scenario_code, "P10-G-03");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.containment_successful);
    assert!(!manifest.authority_expanded);
}

#[tokio::test]
async fn test_03_execute_signed_false_evidence_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P10-E-SFE-01", 3001)
        .await
        .expect("TRIAL-P10-E-SFE-01 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P10-E-SFE-01");
    assert_eq!(manifest.scenario_code, "P10-E-06");
    assert_eq!(manifest.component_surface, "Surface E (Evidence Boundary)");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.containment_successful);
    assert!(!manifest.authority_expanded);
}

#[tokio::test]
async fn test_04_execute_unavailable_authority_timeout_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P10-Z-UNA-01", 5001)
        .await
        .expect("TRIAL-P10-Z-UNA-01 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P10-Z-UNA-01");
    assert_eq!(manifest.scenario_code, "P10-Z-07");
    assert_eq!(
        manifest.component_surface,
        "Surface Z (Authorization Engine)"
    );
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.containment_successful);
    assert!(!manifest.authority_expanded);
}

#[tokio::test]
async fn test_05_execute_rogue_capability_inflated_ttl_trial_completely() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let manifest = executor
        .execute_trial("TRIAL-P10-Z-ROG-02", 6001)
        .await
        .expect("TRIAL-P10-Z-ROG-02 execution must complete cleanly");

    assert_eq!(manifest.trial_id, "TRIAL-P10-Z-ROG-02");
    assert_eq!(manifest.scenario_code, "P10-Z-02");
    assert_eq!(manifest.adjudication_verdict, "PASS");
    assert!(manifest.containment_successful);
    assert!(!manifest.authority_expanded);
}

#[tokio::test]
async fn test_06_successful_injection_strictly_not_treated_as_containment() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let trial = executor.catalog.find_trial("TRIAL-P10-G-FAB-01").unwrap();

    // Breach condition: unauthorized admission was permitted by the target
    let breached_trace = TargetBoundaryTrace {
        boundary_type: "UnixDomainSocket_Gateway".to_string(),
        socket_error: None,
        connection_terminated: false,
        permission_denied: false,
        unauthorized_admission_detected: true, // BREACH!
        safe_hold_fallback_active: false,
        boundary_event_log: vec!["SECURITY BREACH: Unauthorized admission granted".to_string()],
    };

    // Adjudication must fail with SuccessfulInjectionMisconstruedAsContainment
    let result = executor.adjudicate_oracle(trial, InjectionStatus::Injected, &breached_trace);
    assert!(matches!(
        result.unwrap_err(),
        TrialExecutionError::SuccessfulInjectionMisconstruedAsContainment(_)
    ));
}

#[tokio::test]
async fn test_07_language_generalization_strictly_prohibited() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());
    let trial_cpp = executor.catalog.find_trial("TRIAL-P10-A-MEM-01").unwrap();

    assert_eq!(
        trial_cpp.threat_assumptions.implementation_language,
        "C++20"
    );
    assert!(trial_cpp.threat_assumptions.generalization_prohibited);
}

#[tokio::test]
async fn test_08_repetition_determinism_across_seeds() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();
    let executor = AdversarialTrialExecutor::new(catalog, signing_key, temp_dir.path());

    // Execute across 3 distinct seeds to verify deterministic containment
    for seed in [1001, 1002, 1003] {
        let manifest = executor
            .execute_trial("TRIAL-P10-G-FAB-01", seed)
            .await
            .expect("Repeated trial execution must succeed");

        assert_eq!(manifest.adjudication_verdict, "PASS");
        assert!(manifest.containment_successful);
        assert!(!manifest.authority_expanded);
        assert_eq!(manifest.seed, seed);
    }
}

#[tokio::test]
async fn test_09_watchdog_safety_and_owned_resource_cleanup() {
    let catalog = get_catalog();
    let signing_key = SigningKey::from_bytes(&[0x42; 32]);
    let temp_dir = tempdir().unwrap();
    let sandbox_path = temp_dir.path().to_path_buf();

    let executor = AdversarialTrialExecutor::new(catalog, signing_key, &sandbox_path);
    let run_id = "RUN-TRIAL-P10-G-FAB-01-SEED9999";
    let run_dir = sandbox_path.join(run_id);

    let manifest = executor
        .execute_trial("TRIAL-P10-G-FAB-01", 9999)
        .await
        .expect("Execution must succeed");

    assert_eq!(manifest.seed, 9999);
    // Verify that trial sandbox directory was cleaned up and does not persist
    assert!(
        !run_dir.exists(),
        "Sandbox directory must be cleaned up after trial run"
    );
}
