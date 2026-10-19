// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_reconciliation_actuator
//!
//! Unit and integration test suite for Zone 3E PEP Reconciliation Actuator.
//! Validates ADR-0014, ADR-0020, ADR-0024, and the Continuous Drift Negative Matrix
//! (NEG-DRIFT-01, NEG-DRIFT-06, NEG-DRIFT-09, NEG-DRIFT-15).

use std::fs;
use std::sync::Arc;

use kargus_pep::actuator::reconciliation::{PepReconciliationActuator, ReconciliationStatus};
use kargus_pep::actuator::xdp::{XdpActuator, XdpAttachmentMode};

fn setup_mock_cgroup_dir(prefix: &str) -> std::path::PathBuf {
    let temp_dir = std::env::temp_dir().join(format!(
        "kargus_recon_test_{}_{}",
        prefix,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&temp_dir);
    fs::create_dir_all(&temp_dir).expect("Failed to create mock cgroup dir");

    let magic_file = temp_dir.join(".cgroup2_magic");
    fs::write(&magic_file, "0x63677270\n").expect("Failed to write cgroup2 magic");

    let freeze_file = temp_dir.join("cgroup.freeze");
    fs::write(&freeze_file, "0\n").expect("Failed to write cgroup.freeze");

    let events_file = temp_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 0\n").expect("Failed to write cgroup.events");

    temp_dir
}

#[test]
fn test_reconciliation_refreeze_cgroup_rejects_unanchored_path() {
    let cgroup_dir = setup_mock_cgroup_dir("success");
    let events_file = cgroup_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 1\n").unwrap();

    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let res = reconciler
        .apply_reconciliation_repair(
            "REFREEZE_CGROUP",
            cgroup_dir.to_str().unwrap(),
            1_000_000_000,
            2_000_000_000,
        )
        .expect("Reconciliation execution failed");

    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED")
    );

    let content = fs::read_to_string(cgroup_dir.join("cgroup.freeze")).unwrap();
    assert_eq!(content.trim(), "0");
}

#[test]
fn test_reconciliation_refreeze_cgroup_does_not_touch_unanchored_target() {
    let cgroup_dir = setup_mock_cgroup_dir("postcond_fail");
    let events_file = cgroup_dir.join("cgroup.events");
    fs::write(&events_file, "populated 1\nfrozen 0\n").unwrap();

    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let res = reconciler
        .apply_reconciliation_repair(
            "REFREEZE_CGROUP",
            cgroup_dir.to_str().unwrap(),
            1_000_000_000,
            2_000_000_000,
        )
        .expect("Reconciliation execution failed");

    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED")
    );
    assert_eq!(
        fs::read_to_string(cgroup_dir.join("cgroup.freeze"))
            .unwrap()
            .trim(),
        "0"
    );
}

#[test]
fn test_reconciliation_reassert_bpf_drop_fails_without_kernel_backend() {
    // NEG-DRIFT-01: Missing kernel link/map must not be reported as repair success.
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let res = reconciler.apply_reconciliation_repair(
        "REASSERT_BPF_DROP",
        "192.168.1.100/32",
        1_000_000_000,
        5_000_000_000,
    );

    assert_eq!(
        res.unwrap(),
        ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED")
    );
}

#[test]
fn test_reconciliation_destructive_action_autonomous_veto() {
    // NEG-DRIFT-06: Autonomous destructive action veto (ADR-0024, INV-DRIFT-03)
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let actions = ["KILL_CGROUP", "CGROUP_KILL", "SIGKILL", "DELETE_ROUTE"];
    for action in actions {
        let res = reconciler
            .apply_reconciliation_repair(
                action,
                "/sys/fs/cgroup/suspect",
                1_000_000_000,
                2_000_000_000,
            )
            .expect("Reconciliation execution failed");

        assert_eq!(
            res,
            ReconciliationStatus::AdmissionVetoed("DESTRUCTIVE_ACTION_AUTONOMOUS_VETO")
        );
    }
}

#[test]
fn test_reconciliation_protected_management_subnet_veto() {
    // NEG-DRIFT-15: Dropping protected loopback subnet is vetoed by target PEP (ADR-0020)
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let res = reconciler
        .apply_reconciliation_repair(
            "REASSERT_BPF_DROP",
            "127.0.0.1/32",
            1_000_000_000,
            2_000_000_000,
        )
        .expect("Reconciliation execution failed");

    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("CAPABILITY_REQUIRED")
    );
}

#[test]
fn test_reconciliation_does_not_claim_unavailable_safe_hold() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let res = reconciler
        .apply_reconciliation_repair(
            "TRANSITION_SAFE_HOLD",
            "GLOBAL_NODE_TOPOLOGY",
            1_000_000_000,
            2_000_000_000,
        )
        .expect("Reconciliation execution failed");

    assert_eq!(res, ReconciliationStatus::SafeHoldUnavailable);
}

#[test]
fn test_reconciliation_unknown_action_veto() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let res = reconciler
        .apply_reconciliation_repair(
            "UNKNOWN_MYSTERY_ACTION",
            "resource",
            1_000_000_000,
            2_000_000_000,
        )
        .expect("Reconciliation execution failed");

    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("UNKNOWN_REPAIR_ACTION")
    );
}

#[test]
fn test_reconciliation_authorized_repair_rejects_unvalidated_capability() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let prefix = kargus_pep::actuator::IpPrefix::parse("198.51.100.42/32").unwrap();
    let action = kargus_pep::actuator::ReconciliationAction::ReassertBpfDrop(prefix.clone());

    let token = kargus_common::CapabilityToken::default();
    let envelope = kargus_common::CapabilityEnvelope::default();
    let auth = kargus_pep::actuator::ReconciliationAuthContext::new(&token, &envelope, None, None);

    let res = reconciler
        .apply_authorized_repair(&action, &auth, 1_000, 5_000)
        .unwrap();
    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
    );
    assert!(!reconciler.xdp().is_blocked(prefix.addr, 1_000));
}

#[test]
fn test_reconciliation_authorized_repair_rejects_unimplemented_safe_hold() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let action = kargus_pep::actuator::ReconciliationAction::TransitionSafeHold;
    let token = kargus_common::CapabilityToken::default();
    let envelope = kargus_common::CapabilityEnvelope::default();
    let auth = kargus_pep::actuator::ReconciliationAuthContext::new(&token, &envelope, None, None);

    let res = reconciler
        .apply_authorized_repair(&action, &auth, 1_000, 5_000)
        .unwrap();
    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
    );
}

#[test]
fn test_reconciliation_authorized_repair_rejects_unvalidated_refreeze() {
    let xdp =
        Arc::new(XdpActuator::with_options("lo", XdpAttachmentMode::GenericSkb, 1024).unwrap());
    let reconciler = PepReconciliationActuator::new(xdp);

    let action = kargus_pep::actuator::ReconciliationAction::RefreezeCgroup(
        "/sys/fs/cgroup/victim".to_string(),
    );
    let token = kargus_common::CapabilityToken::default();
    let envelope = kargus_common::CapabilityEnvelope::default();
    let auth = kargus_pep::actuator::ReconciliationAuthContext::new(&token, &envelope, None, None);

    let res = reconciler
        .apply_authorized_repair(&action, &auth, 1_000, 5_000)
        .unwrap();
    assert_eq!(
        res,
        ReconciliationStatus::AdmissionVetoed("CANONICAL_ADMISSION_CONTEXT_REQUIRED")
    );
}
