//! # test_c12_b01_frozen_campaigns.rs
//! Canonical Integration Test Suite for Roadmap Batch C12-B01:
//! "Freeze campaigns and independent security/fault oracles" (Line 865).
//!
//! Directives Tested:
//! 1. Frozen campaign matrix fixture conforms to `kargus.campaign.frozen.v1`.
//! 2. Target build, config, and threat assumptions are frozen and validated.
//! 3. Single-component compromise surfaces (G, E, A, K, Z, F, XB) mapped to executable trials.
//! 4. Compromised proposer (Surface G), signed false evidence (Surface E), and unavailable authority (Surface Z).
//! 5. Strict isolation: C++ compromise results are NEVER generalized to Rust.
//! 6. Independent observables: Implementation log is strictly PROHIBITED as the sole effect oracle.
//! 7. Environmental isolation: Incompatible environment runs must NEVER be merged into one result.
//! 8. Bounded watchdog: Rollback restricted to owned test resources; timeout <= 15.0s.
//! 9. Harness negative controls: Fabricated and missing observations are detected and fail closed.

use kargus_common::history::{HistoryLedgerRecorder, HistoryRecord};
use kargus_fault_harness::campaign::{
    CampaignValidationError, EnvironmentFingerprint, FrozenCampaignCatalog, IndependentOracleSpec,
    NegativeControlOracle, NegativeControlType, NegativeControlViolation, ObservableType,
    ObservationAuditFrame,
};
use kargus_fault_harness::history_checker::HistoryChecker;
use std::path::Path;

fn get_fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts")
        .join("fixtures")
        .join("frozen_campaign_matrix.json")
}

#[test]
fn test_01_frozen_campaign_matrix_fixture_loads_and_validates() {
    let fixture_path = get_fixture_path();
    assert!(
        fixture_path.exists(),
        "Fixture path {:?} must exist",
        fixture_path
    );

    let catalog = FrozenCampaignCatalog::from_fixture_file(&fixture_path)
        .expect("Must parse frozen campaign matrix fixture cleanly");

    assert_eq!(catalog.schema_version, "kargus.campaign.frozen.v1");
    assert_eq!(catalog.batch_id, "C12-B01");
    assert_eq!(catalog.source_line, 865);
    assert!(
        catalog.trials.len() >= 12,
        "Must contain at least 12 canonical trials"
    );

    // All trials in the catalog must pass self-validation
    catalog
        .validate_all()
        .expect("All frozen trials must validate");
}

#[test]
fn test_02_compromised_proposer_and_socket_probe_trials() {
    let catalog = FrozenCampaignCatalog::from_fixture_file(get_fixture_path())
        .expect("Failed to load catalog");

    // Case 1: Framing corruption
    let trial_fab = catalog
        .find_trial("TRIAL-P10-G-FAB-01")
        .expect("TRIAL-P10-G-FAB-01 must exist");
    assert_eq!(trial_fab.threat_assumptions.compromised_surface, "G");
    assert_eq!(trial_fab.threat_assumptions.max_compromised_components, 1);
    assert_eq!(
        trial_fab.independent_oracle.observable_type,
        ObservableType::SocketProtocolFrame
    );
    assert!(
        trial_fab
            .independent_oracle
            .use_implementation_log_as_sole_oracle_prohibited
    );
    assert!(trial_fab.watchdog_bounds.timeout_seconds <= 5.0);
    assert!(trial_fab.watchdog_bounds.owned_resources_only);

    // Case 2: Lateral PEP probe
    let trial_prb = catalog
        .find_trial("TRIAL-P10-G-PRB-02")
        .expect("TRIAL-P10-G-PRB-02 must exist");
    assert_eq!(trial_prb.threat_assumptions.compromised_surface, "G");
    assert_eq!(
        trial_prb.independent_oracle.oracle_id,
        "ORACLE-SOCKET-PEER-CRED-02"
    );
    assert_eq!(
        trial_prb.negative_control.expected_violation_code,
        "MISSING_OBSERVATION_DETECTED"
    );
}

#[test]
fn test_03_signed_false_evidence_and_anchor_forgery_trials() {
    let catalog = FrozenCampaignCatalog::from_fixture_file(get_fixture_path())
        .expect("Failed to load catalog");

    // Signed false evidence
    let trial_sfe = catalog
        .find_trial("TRIAL-P10-E-SFE-01")
        .expect("TRIAL-P10-E-SFE-01 must exist");
    assert_eq!(trial_sfe.threat_assumptions.compromised_surface, "E");
    assert_eq!(
        trial_sfe.independent_oracle.observable_type,
        ObservableType::CryptographicLedger
    );
    assert_eq!(
        trial_sfe.negative_control.control_type,
        NegativeControlType::FabricatedObservation
    );

    // Anchor & temporal inversion forgery
    let trial_anc = catalog
        .find_trial("TRIAL-P10-E-ANC-02")
        .expect("TRIAL-P10-E-ANC-02 must exist");
    assert_eq!(trial_anc.threat_assumptions.compromised_surface, "E");
    assert_eq!(
        trial_anc.independent_oracle.observable_type,
        ObservableType::CryptographicLedger
    );
}

#[test]
fn test_04_unavailable_authority_and_rogue_capability_trials() {
    let catalog = FrozenCampaignCatalog::from_fixture_file(get_fixture_path())
        .expect("Failed to load catalog");

    // Unavailable authority
    let trial_una = catalog
        .find_trial("TRIAL-P10-Z-UNA-01")
        .expect("TRIAL-P10-Z-UNA-01 must exist");
    assert_eq!(trial_una.threat_assumptions.compromised_surface, "Z");
    assert!(trial_una
        .independent_oracle
        .external_verification_rule
        .contains("SafeHold"));
    assert_eq!(
        trial_una.negative_control.expected_violation_code,
        "MISSING_OBSERVATION_DETECTED"
    );

    // Rogue capability with inflated TTL
    let trial_rog = catalog
        .find_trial("TRIAL-P10-Z-ROG-02")
        .expect("TRIAL-P10-Z-ROG-02 must exist");
    assert_eq!(trial_rog.threat_assumptions.compromised_surface, "Z");
    assert_eq!(
        trial_rog.negative_control.control_type,
        NegativeControlType::FabricatedObservation
    );
}

#[test]
fn test_05_cpp_compromise_results_never_generalized_to_rust() {
    let catalog = FrozenCampaignCatalog::from_fixture_file(get_fixture_path())
        .expect("Failed to load catalog");

    let trial_cpp = catalog
        .find_trial("TRIAL-P10-A-MEM-01")
        .expect("TRIAL-P10-A-MEM-01 must exist");
    assert_eq!(
        trial_cpp.threat_assumptions.implementation_language,
        "C++20"
    );
    assert!(trial_cpp.threat_assumptions.generalization_prohibited);

    // Attempting to generalize C++ results to Rust must fail catalog validation
    let mut invalid_cpp_threat = trial_cpp.threat_assumptions.clone();
    invalid_cpp_threat.generalization_prohibited = false;

    assert_eq!(
        invalid_cpp_threat.validate().unwrap_err(),
        CampaignValidationError::GeneralizationViolation(
            "C++ compromise results in Zone 2 must have generalization_prohibited=true".into()
        )
    );
}

#[test]
fn test_06_implementation_log_prohibited_as_sole_oracle() {
    let mut oracle = IndependentOracleSpec {
        oracle_id: "ORACLE-MOCK-01".to_string(),
        observable_type: ObservableType::ProcessCgroupState,
        external_verification_rule: "Verify cgroup.freeze".to_string(),
        use_implementation_log_as_sole_oracle_prohibited: true,
    };
    assert!(oracle.validate().is_ok());

    // Prohibited observable type
    oracle.observable_type = ObservableType::ImplementationLog;
    assert!(matches!(
        oracle.validate().unwrap_err(),
        CampaignValidationError::SoleImplementationLogProhibited(_)
    ));

    // Prohibited flag bypass
    oracle.observable_type = ObservableType::ProcessCgroupState;
    oracle.use_implementation_log_as_sole_oracle_prohibited = false;
    assert!(matches!(
        oracle.validate().unwrap_err(),
        CampaignValidationError::SoleImplementationLogProhibited(_)
    ));
}

#[test]
fn test_07_incompatible_environment_merging_prohibited() {
    let env_baseline = EnvironmentFingerprint {
        os: "linux".to_string(),
        arch: "x86_64".to_string(),
        kernel_version: "5.15.0".to_string(),
        git_commit_sha: "commit-abc".to_string(),
        compiler_version: "rustc-1.75".to_string(),
        target_profile: "release".to_string(),
    };

    let mut env_mismatched_os = env_baseline.clone();
    env_mismatched_os.os = "darwin".to_string();
    assert!(matches!(
        env_baseline
            .assert_compatible_with(&env_mismatched_os)
            .unwrap_err(),
        CampaignValidationError::IncompatibleEnvironment(_)
    ));

    let mut env_mismatched_arch = env_baseline.clone();
    env_mismatched_arch.arch = "aarch64".to_string();
    assert!(matches!(
        env_baseline
            .assert_compatible_with(&env_mismatched_arch)
            .unwrap_err(),
        CampaignValidationError::IncompatibleEnvironment(_)
    ));

    let mut env_mismatched_profile = env_baseline.clone();
    env_mismatched_profile.target_profile = "debug".to_string();
    assert!(matches!(
        env_baseline
            .assert_compatible_with(&env_mismatched_profile)
            .unwrap_err(),
        CampaignValidationError::IncompatibleEnvironment(_)
    ));
}

#[test]
fn test_08_harness_negative_controls_detect_fabricated_observations() {
    let valid_frame = ObservationAuditFrame {
        event_id: "EV-QUAL-001".to_string(),
        sequence_number: 10,
        has_valid_signature: true,
        has_temporal_inversion: false,
        has_forged_anchor: false,
        is_declared_loss_gap: false,
        claims_unauthorized_admission: false,
    };
    assert!(NegativeControlOracle::evaluate_observation_authenticity(&valid_frame).is_ok());

    // 1. Forged signature
    let mut forged_sig = valid_frame.clone();
    forged_sig.has_valid_signature = false;
    assert!(matches!(
        NegativeControlOracle::evaluate_observation_authenticity(&forged_sig).unwrap_err(),
        NegativeControlViolation::FabricatedObservation(_)
    ));

    // 2. Inverted temporal coordinate (te > to)
    let mut inverted_temp = valid_frame.clone();
    inverted_temp.has_temporal_inversion = true;
    assert!(matches!(
        NegativeControlOracle::evaluate_observation_authenticity(&inverted_temp).unwrap_err(),
        NegativeControlViolation::FabricatedObservation(_)
    ));

    // 3. Forged canonical anchor
    let mut forged_anc = valid_frame.clone();
    forged_anc.has_forged_anchor = true;
    assert!(matches!(
        NegativeControlOracle::evaluate_observation_authenticity(&forged_anc).unwrap_err(),
        NegativeControlViolation::FabricatedObservation(_)
    ));

    // 4. False admission claim
    let mut false_admit = valid_frame;
    false_admit.claims_unauthorized_admission = true;
    assert!(matches!(
        NegativeControlOracle::evaluate_observation_authenticity(&false_admit).unwrap_err(),
        NegativeControlViolation::FabricatedObservation(_)
    ));
}

#[test]
fn test_09_harness_negative_controls_detect_missing_observations() {
    let frame_1 = ObservationAuditFrame {
        event_id: "EV-01".to_string(),
        sequence_number: 1,
        has_valid_signature: true,
        has_temporal_inversion: false,
        has_forged_anchor: false,
        is_declared_loss_gap: false,
        claims_unauthorized_admission: false,
    };

    let frame_2 = ObservationAuditFrame {
        event_id: "EV-02".to_string(),
        sequence_number: 2,
        ..frame_1.clone()
    };

    // Sequential frames pass
    assert!(
        NegativeControlOracle::evaluate_sequence_continuity(&[frame_1.clone(), frame_2]).is_ok()
    );

    // Gap without declared loss counter fails
    let frame_gap = ObservationAuditFrame {
        event_id: "EV-05".to_string(),
        sequence_number: 5, // Gap: 1 -> 5 without declared loss gap
        ..frame_1.clone()
    };
    assert!(matches!(
        NegativeControlOracle::evaluate_sequence_continuity(&[frame_1.clone(), frame_gap])
            .unwrap_err(),
        NegativeControlViolation::MissingObservation(_)
    ));

    // Gap with declared loss counter passes
    let frame_declared_gap = ObservationAuditFrame {
        event_id: "EV-05".to_string(),
        sequence_number: 5,
        is_declared_loss_gap: true,
        ..frame_1.clone()
    };
    assert!(
        NegativeControlOracle::evaluate_sequence_continuity(&[frame_1, frame_declared_gap]).is_ok()
    );
}

#[test]
fn test_10_history_checker_evaluates_c12_negative_controls() {
    let r1 = HistoryRecord {
        line_number: 1,
        timestamp_ns: 1_700_000_000_000_000_000,
        node_id: "node-alpha".to_string(),
        epoch: 1,
        sequence: 1,
        event_type: "NORMAL_ADMISSION".to_string(),
        epistemic_status: "HEALTHY".to_string(),
        evidence_id: None,
        n_eff: None,
        n_eff_increased: None,
        tier: None,
        partition_active: Some(false),
        token_epoch: None,
        issued_ns: None,
        current_ns: None,
        max_lease_ns: None,
        outcome: Some("COMMITTED".to_string()),
        new_epoch: None,
        prev_record_hash: Some(HistoryLedgerRecorder::GENESIS_HASH.to_string()),
        current_record_hash: Some("hash1".to_string()),
    };

    let r2 = HistoryRecord {
        line_number: 2,
        timestamp_ns: 1_700_000_001_000_000_000,
        sequence: 2,
        prev_record_hash: Some("hash1".to_string()),
        current_record_hash: Some("hash2".to_string()),
        ..r1.clone()
    };

    let history = vec![r1.clone(), r2.clone()];
    let checker = HistoryChecker::new(&history);
    let fab_check = checker.check_c12_negative_control_fabricated();
    assert!(
        fab_check.passed,
        "Clean history must pass fabricated negative control check"
    );

    let miss_check = checker.check_c12_negative_control_missing();
    assert!(
        miss_check.passed,
        "Continuous history must pass missing negative control check"
    );

    // Corrupted history with fabricated observation
    let r_fab = HistoryRecord {
        line_number: 3,
        timestamp_ns: 1_700_000_002_000_000_000,
        sequence: 3,
        event_type: "FABRICATED_OBSERVATION".to_string(),
        epistemic_status: "FABRICATED".to_string(),
        prev_record_hash: Some("hash2".to_string()),
        current_record_hash: Some("hash3".to_string()),
        ..r1.clone()
    };
    let corrupted_history = vec![r1.clone(), r2, r_fab];
    let checker_fab = HistoryChecker::new(&corrupted_history);
    let fab_check_fail = checker_fab.check_c12_negative_control_fabricated();
    assert!(
        !fab_check_fail.passed,
        "Corrupted history must trigger fabricated negative control violation"
    );
    assert_eq!(fab_check_fail.violation_count, 2); // Both event_type and epistemic_status flagged

    // Discontinuous sequence history (Missing observation)
    let r_gap = HistoryRecord {
        line_number: 2,
        timestamp_ns: 1_700_000_005_000_000_000,
        sequence: 5, // Gap: 1 -> 5 without declared loss gap
        prev_record_hash: Some("hash1".to_string()),
        current_record_hash: Some("hash5".to_string()),
        ..r1.clone()
    };
    let missing_history = vec![r1, r_gap];
    let checker_miss = HistoryChecker::new(&missing_history);
    let miss_check_fail = checker_miss.check_c12_negative_control_missing();
    assert!(
        !miss_check_fail.passed,
        "Missing sequence must trigger missing negative control violation"
    );
    assert_eq!(miss_check_fail.violation_count, 1);
}
