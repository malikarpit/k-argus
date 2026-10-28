// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c11_b01_feedback_reassessment.rs
//! Integration and verification suite for Roadmap Milestone C11-B01:
//! "Feed receipts and independent observations back into state."
//!
//! Conforms to:
//! - Roadmap Contract C11-B01:
//!   "Deliver authenticated receipt events, preserve commit/postcondition/objective distinctions,
//!   and trigger reassessment on lifecycle, state, evidence, topology and lease changes.
//!   Targets: PEP receipt channel, assessor input/reconciler, audit schema and controller trace.
//!   Do not: let receipt delivery mint new authority, equate PMU silence with benignness,
//!   or lose original conflicting observations.
//!   Done/oracle: dropped/reordered/duplicate receipts, stale target restart and failed postcondition
//!   cause correct scoped re-evaluation; missed feedback cannot extend effect leases.
//!   Dependency/rollback: C10; fall back to bounded independent reconciliation while explicit feedback is degraded."
//! - ADR-0014, ADR-0017, ADR-0019, ADR-0020, ADR-0024, ADR-0026
//! - Invariants INV-AUTH-01..05, INV-AUTH-07, INV-ACT-10, INV-P11-01..04, P5.7-04, P5.7-06, SEC-PRIV-02, SEC-TOCTOU-04

use std::fs;
use std::path::Path;

use kargus_common::{ConfirmationLevel, ExecutionOutcome, ProcessAnchor};
use kargus_pep::actuator::recovery::{ContainmentLeaseRecord, LeaseState};
use kargus_pep::feedback::{
    AuthenticatedReceiptEvent, FeedbackError, PmuActivityAssessment, ReassessmentAction,
    ReassessmentFeedbackProcessor, ReassessmentTriggerReason, TriTierStatus,
};
use kargus_pep::transaction::{TransactionalExecutionState, TransactionalFeedbackReceipt};
use serde_json::Value;

const TEST_SECRET: &[u8] = b"kargus-test-secret-c11-b01-2026";
const TEST_BOOT_UUID: &str = "11111111-1111-1111-1111-111111111111";

fn create_sample_receipt(
    receipt_id: &str,
    target_resource: &str,
    final_state: TransactionalExecutionState,
    outcome: ExecutionOutcome,
    level: ConfirmationLevel,
    observation: &str,
) -> TransactionalFeedbackReceipt {
    TransactionalFeedbackReceipt {
        receipt_id: receipt_id.to_string(),
        saga_id: format!("saga-{}", receipt_id),
        capability_id: format!("cap-{}", receipt_id),
        proposal_id: format!("prop-{}", receipt_id),
        target_resource: target_resource.to_string(),
        initial_state: TransactionalExecutionState::Prepared,
        final_state,
        outcome,
        confirmation_level: level,
        oracle_observation: observation.to_string(),
        fallback_attempted: false,
        fallback_passed_admission: false,
        prepared_at_ns: 1_000_000,
        admitted_at_ns: 2_000_000,
        committed_at_ns: 3_000_000,
        completed_at_ns: 4_000_000,
    }
}

// =============================================================================
// Test 1: Golden Fixture Loads and Conforms to Roadmap C11-B01 Contract
// =============================================================================
#[test]
fn test_golden_reassessment_feedback_matrix_fixture_loads() {
    let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("contracts/fixtures/reassessment_feedback_matrix.json");

    assert!(
        fixture_path.exists(),
        "Fixture file missing: {}",
        fixture_path.display()
    );

    let content = fs::read_to_string(&fixture_path).expect("Failed to read fixture");
    let json: Value = serde_json::from_str(&content).expect("Invalid JSON in fixture");

    assert_eq!(
        json["schema_version"].as_str().unwrap(),
        "kargus.reassessment.feedback.v1"
    );
    assert_eq!(json["batch_id"].as_str().unwrap(), "C11-B01");
    assert_eq!(json["source_line"].as_u64().unwrap(), 827);

    let scenarios = json["scenarios"].as_array().expect("scenarios array");
    assert_eq!(
        scenarios.len(),
        10,
        "Fixture must contain exactly 10 scenarios"
    );

    let expected_ids = [
        "SCENARIO-FB-AUTHENTICATED-RECEIPT-DELIVERY-01",
        "SCENARIO-FB-COMMIT-VS-POSTCONDITION-VS-OBJECTIVE-02",
        "SCENARIO-FB-PMU-SILENCE-NOT-EQUATED-WITH-BENIGNNESS-03",
        "SCENARIO-FB-ORIGINAL-CONFLICTING-OBSERVATIONS-PRESERVED-04",
        "SCENARIO-FB-RECEIPT-DELIVERY-CANNOT-MINT-AUTHORITY-05",
        "SCENARIO-FB-DROPPED-REORDERED-DUPLICATE-RECEIPTS-06",
        "SCENARIO-FB-MISSED-FEEDBACK-CANNOT-EXTEND-LEASE-07",
        "SCENARIO-FB-STALE-TARGET-RESTART-REASSESSMENT-08",
        "SCENARIO-FB-FAILED-POSTCONDITION-TRIGGERS-CORRECTIVE-REVALUATION-09",
        "SCENARIO-FB-TOPOLOGY-AND-LEASE-CHANGE-REASSESSMENT-10",
    ];

    let actual_ids: Vec<&str> = scenarios
        .iter()
        .map(|s| s["id"].as_str().unwrap())
        .collect();

    for exp_id in expected_ids {
        assert!(
            actual_ids.contains(&exp_id),
            "Missing required scenario: {}",
            exp_id
        );
    }
}

// =============================================================================
// Test 2: Authenticated Receipt Delivery Over Receipt Channel
// (PROVES: Scenario 1 - Cryptographically validated receipt updates target state)
// =============================================================================
#[test]
fn test_fb_01_authenticated_receipt_delivery() {
    let mut processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);

    let receipt = create_sample_receipt(
        "rcpt-fb-01",
        "cgroup:12345",
        TransactionalExecutionState::Verified,
        ExecutionOutcome::AdmittedAndEnforced,
        ConfirmationLevel::Observed,
        "frozen 1",
    );

    let seq = 1;
    let sender = "pep-node-01";
    let auth_tag =
        AuthenticatedReceiptEvent::compute_auth_tag(&receipt.receipt_id, sender, seq, TEST_SECRET);

    let event = AuthenticatedReceiptEvent {
        receipt,
        sender_pep_id: sender.to_string(),
        sequence_number: seq,
        auth_token_hmac: auth_tag,
    };

    let action = processor.ingest_receipt(&event);
    assert!(
        action.is_ok(),
        "Authenticated receipt must be ingested cleanly"
    );
    assert_eq!(
        action.unwrap(),
        ReassessmentAction::StateUpdated {
            target_resource: "cgroup:12345".to_string(),
            new_state: TransactionalExecutionState::Verified,
        }
    );

    // Unauthenticated receipt rejection
    let mut unauth_event = event.clone();
    unauth_event.auth_token_hmac = [0xff; 32];
    let unauth_action = processor.ingest_receipt(&unauth_event);
    assert_eq!(
        unauth_action,
        Err(FeedbackError::UnauthenticatedReceipt),
        "Forged or invalid auth tag must be rejected"
    );
}

// =============================================================================
// Test 3: Tri-Tier Confirmation Cleanly Distinguishes Commit, Postcondition, Objective
// (PROVES: Scenario 2 - Commit != Postcondition != Objective)
// =============================================================================
#[test]
fn test_fb_02_tri_tier_distinction() {
    // Stage 1: Commit succeeded, Postcondition verified, Objective unresolved
    let status_in_progress = TriTierStatus::new(true, true, false);
    assert!(
        status_in_progress.is_verified(),
        "Level 1 commit + Level 2 postcondition == verified"
    );
    assert!(
        !status_in_progress.is_objective_achieved(),
        "Level 3 objective remains open"
    );

    // Stage 2: Commit succeeded, but Postcondition failed (e.g. D-state stall)
    let status_failed_postcondition = TriTierStatus::new(true, false, false);
    assert!(
        !status_failed_postcondition.is_verified(),
        "Effect cannot be verified if postcondition verification failed"
    );

    // Stage 3: All three confirmed
    let status_complete = TriTierStatus::new(true, true, true);
    assert!(status_complete.is_verified());
    assert!(status_complete.is_objective_achieved());
}

// =============================================================================
// Test 4: Do Not Equate PMU Silence with Benignness
// (PROVES: Scenario 3 - Zero CPU/PMU activity does not clear threat posture)
// =============================================================================
#[test]
fn test_fb_03_pmu_silence_not_equated_with_benignness() {
    let pmu = PmuActivityAssessment::new(0, 0, "TASK_UNINTERRUPTIBLE");

    assert!(
        pmu.is_silent(),
        "Zero instructions and cycles constitutes PMU silence"
    );

    // Invariant: "Do not equate PMU silence with benignness"
    assert!(
        !pmu.equate_with_benignness(),
        "PMU silence must NEVER be equated with benignness"
    );
}

// =============================================================================
// Test 5: Original Conflicting Observations Preserved in Ledger
// (PROVES: Scenario 4 - Contradictory observations are retained, never dropped)
// =============================================================================
#[test]
fn test_fb_04_conflicting_observations_preserved() {
    let mut processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);

    let target = "cgroup:12345";
    let oracle_a = "frozen 1";
    let oracle_b = "egress packet observed 198.51.100.1:443";
    let timestamp_ns = 1_700_000_000_000_000_000;

    processor.record_conflicting_observation(target, oracle_a, oracle_b, timestamp_ns);

    let conflicts = processor.conflicting_observations();
    assert_eq!(
        conflicts.len(),
        1,
        "Conflicting observation must be preserved"
    );
    assert_eq!(conflicts[0].target_resource, target);
    assert_eq!(conflicts[0].oracle_a_observation, oracle_a);
    assert_eq!(conflicts[0].oracle_b_observation, oracle_b);
    assert_eq!(conflicts[0].detected_at_unix_ns, timestamp_ns);
}

// =============================================================================
// Test 6: Receipt Delivery Cannot Mint New Authority
// (PROVES: Scenario 5 - Informative receipts carry zero execution capability)
// =============================================================================
#[test]
fn test_fb_05_receipt_delivery_cannot_mint_authority() {
    let processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);

    let receipt = create_sample_receipt(
        "rcpt-fb-05",
        "cgroup:12345",
        TransactionalExecutionState::Verified,
        ExecutionOutcome::AdmittedAndEnforced,
        ConfirmationLevel::Observed,
        "frozen 1",
    );

    let res = processor.refuse_mint_authority_from_receipt(&receipt);
    assert_eq!(
        res,
        Err(FeedbackError::AuthorityMintRefused),
        "Receipts must strictly refuse to mint or expand execution authority"
    );
}

// =============================================================================
// Test 7: Stream Fault Tolerance: Dropped, Reordered, Duplicate Receipts
// (PROVES: Scenario 6 - Sequence gaps and duplicates handled gracefully)
// =============================================================================
#[test]
fn test_fb_06_dropped_reordered_duplicate_receipts() {
    let mut processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);
    let sender = "pep-node-stream";

    let sequences = [1, 3, 2, 2, 4];
    let mut results = Vec::new();

    for &seq in &sequences {
        let receipt = create_sample_receipt(
            &format!("rcpt-stream-{}", seq),
            "cgroup:12345",
            TransactionalExecutionState::Verified,
            ExecutionOutcome::AdmittedAndEnforced,
            ConfirmationLevel::Observed,
            "frozen 1",
        );

        let auth_tag = AuthenticatedReceiptEvent::compute_auth_tag(
            &receipt.receipt_id,
            sender,
            seq,
            TEST_SECRET,
        );

        let event = AuthenticatedReceiptEvent {
            receipt,
            sender_pep_id: sender.to_string(),
            sequence_number: seq,
            auth_token_hmac: auth_tag,
        };

        results.push(processor.ingest_receipt(&event));
    }

    // Sequence 1: Ok
    assert!(results[0].is_ok());
    // Sequence 3 (out of order): Ok
    assert!(results[1].is_ok());
    // Sequence 2 (delayed): Ok
    assert!(results[2].is_ok());
    // Sequence 2 (duplicate): Err(DuplicateReceipt)
    assert_eq!(
        results[3],
        Err(FeedbackError::DuplicateReceipt {
            sender: sender.to_string(),
            sequence: 2,
        })
    );
    // Sequence 4: Ok
    assert!(results[4].is_ok());
}

// =============================================================================
// Test 8: Missed Feedback Cannot Extend Effect Leases
// (PROVES: Scenario 7 - Leases expire on monotonic time regardless of receipt delays)
// =============================================================================
#[test]
fn test_fb_07_missed_feedback_cannot_extend_lease() {
    let processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);

    let lease_expiry_ns = 1_700_000_010_000_000_000;
    let lease = ContainmentLeaseRecord {
        lease_id: "lease-tx-07".to_string(),
        cgroup_id: 12345,
        cgroup_path: "/sys/fs/cgroup/workload".to_string(),
        target_pid: 42,
        admitted_action: 1,
        authorized_undo_action: 2,
        created_at_unix_ns: 1_700_000_000_000_000_000,
        lease_valid_until_unix_ns: lease_expiry_ns,
        pep_pid: 100,
        pep_incarnation_epoch: 1,
        state: LeaseState::Active,
        failure_reason: None,
    };

    // Before expiry: active
    assert!(
        !processor.evaluate_lease_expiry(&lease, lease_expiry_ns - 1_000_000),
        "Lease is active prior to expiration timestamp"
    );

    // After expiry: expired on monotonic clock, even when ZERO receipts arrived
    assert!(
        processor.evaluate_lease_expiry(&lease, lease_expiry_ns + 1_000_000),
        "Missed feedback cannot extend effect leases: lease must expire on schedule"
    );
}

// =============================================================================
// Test 9: Stale Target Restart / PID Recycling Triggers Scoped Re-evaluation
// (PROVES: Scenario 8 - Target restart revokes stale containment authority)
// =============================================================================
#[test]
fn test_fb_08_stale_target_restart_reassessment() {
    let original_anchor = ProcessAnchor {
        host_boot_uuid: TEST_BOOT_UUID.to_string(),
        cgroup_uuid: "12345".to_string(),
        pidfd_birth_nsec: 1_000_000,
        host_pid: 42,
        mnt_ns_id: 4026531840,
    };

    // Case A: Matching process birth nsec -> OK
    assert!(
        ReassessmentFeedbackProcessor::evaluate_target_restart(&original_anchor, 1_000_000).is_ok(),
        "Matching process anchor is valid"
    );

    // Case B: Recycled PID (same host PID 42, but different birth nsec 2_500_000)
    let res = ReassessmentFeedbackProcessor::evaluate_target_restart(&original_anchor, 2_500_000);
    assert_eq!(
        res,
        Err(FeedbackError::ProcessAnchorMismatch {
            original: 1_000_000,
            current: 2_500_000,
        }),
        "Target restart or PID recycling must trigger anchor mismatch error"
    );
}

// =============================================================================
// Test 10: Failed Postcondition Triggers Corrective Re-evaluation
// (PROVES: Scenario 9 - Partial/diverged postcondition triggers reassessment)
// =============================================================================
#[test]
fn test_fb_09_failed_postcondition_triggers_corrective_reevaluation() {
    let mut processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);

    let receipt = create_sample_receipt(
        "rcpt-fb-09",
        "cgroup:12345",
        TransactionalExecutionState::Partial,
        ExecutionOutcome::RejectedLocalInvariantVeto,
        ConfirmationLevel::Committed,
        "D-state stall: wait queue timeout on cgroup.events",
    );

    let seq = 1;
    let sender = "pep-node-postcond";
    let auth_tag =
        AuthenticatedReceiptEvent::compute_auth_tag(&receipt.receipt_id, sender, seq, TEST_SECRET);

    let event = AuthenticatedReceiptEvent {
        receipt,
        sender_pep_id: sender.to_string(),
        sequence_number: seq,
        auth_token_hmac: auth_tag,
    };

    let action = processor.ingest_receipt(&event);
    assert!(action.is_ok());
    assert_eq!(
        action.unwrap(),
        ReassessmentAction::ScopedReevaluationRequired {
            target_resource: "cgroup:12345".to_string(),
            trigger: ReassessmentTriggerReason::PostconditionFailure {
                reason: "D-state stall: wait queue timeout on cgroup.events".to_string(),
            },
        },
        "Failed postcondition must trigger scoped re-evaluation"
    );
}

// =============================================================================
// Test 11: Host Topology Epoch Change Triggers Scoped Reassessment
// (PROVES: Scenario 10 - Topology drift initiates reconciliation)
// =============================================================================
#[test]
fn test_fb_10_topology_and_lease_change_reassessment() {
    let processor = ReassessmentFeedbackProcessor::new(TEST_SECRET);

    let target = "cgroup:12345";
    // Epoch unchanged
    assert_eq!(processor.evaluate_topology_change(target, 1, 1), None);

    // Epoch advanced from 1 to 2
    let action = processor.evaluate_topology_change(target, 1, 2);
    assert_eq!(
        action,
        Some(ReassessmentAction::ScopedReevaluationRequired {
            target_resource: target.to_string(),
            trigger: ReassessmentTriggerReason::TopologyEpochChange {
                old_epoch: 1,
                new_epoch: 2,
            },
        }),
        "Topology epoch advance must trigger scoped reassessment"
    );
}
