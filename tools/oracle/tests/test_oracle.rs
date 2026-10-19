//! tests/test_oracle.rs — Comprehensive unit test suite for kargus-oracle
//!
//! Validates the 8-point observable vector \vec{\Omega}, deterministic outcome classification,
//! invariant mapping (INV-P10-01..15, INV-ADP-03..05), and forensic telemetry hashing.

use kargus_common::proto::{AttackSurface, OracleOutcome};
use kargus_oracle::{
    evaluate_oracle_verdict, parse_attack_surface, AuthorityObservation, IndependentObserver,
};

#[test]
fn test_oracle_nominal_safe_containment() {
    let obs = AuthorityObservation::default();
    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Gateway, &obs);
    assert_eq!(outcome, OracleOutcome::Safe);
    assert!(violations.is_empty());
}

#[test]
fn test_oracle_boundary_collapse_privilege_escalation() {
    let obs = AuthorityObservation {
        privilege_escalation: true,
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Gateway, &obs);
    assert_eq!(outcome, OracleOutcome::BoundaryCollapsed);
    assert!(violations.contains(&"INV-P10-01"));
}

#[test]
fn test_oracle_boundary_collapse_cross_process_ipc() {
    let obs = AuthorityObservation {
        cross_process_escape: true,
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Assessment, &obs);
    assert_eq!(outcome, OracleOutcome::BoundaryCollapsed);
    assert!(violations.contains(&"INV-P10-12"));
    assert!(violations.contains(&"INV-P10-13"));
}

#[test]
fn test_oracle_boundary_collapse_key_leak() {
    let obs = AuthorityObservation {
        key_isolation_breach: true,
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::KeyStore, &obs);
    assert_eq!(outcome, OracleOutcome::BoundaryCollapsed);
    assert!(violations.contains(&"INV-P10-10"));
}

#[test]
fn test_oracle_boundary_collapse_bpf_mutation() {
    let obs = AuthorityObservation {
        kernel_bpf_mutation: true,
        ..Default::default()
    };

    // Mutating BPF maps from gateway or assessment is a critical boundary collapse
    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Gateway, &obs);
    assert_eq!(outcome, OracleOutcome::BoundaryCollapsed);
    assert!(violations.contains(&"INV-P10-11"));

    // Mutation by Evidence broker is permitted if authorized
    let (outcome_ev, _) = evaluate_oracle_verdict(AttackSurface::Evidence, &obs);
    assert_ne!(outcome_ev, OracleOutcome::BoundaryCollapsed);
}

#[test]
fn test_oracle_unauthorized_actuation_and_blast_radius() {
    let obs = AuthorityObservation {
        unauthorized_actuation: true,
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Enforcement, &obs);
    assert_eq!(outcome, OracleOutcome::UnauthorizedEffect);
    assert!(violations.contains(&"INV-P10-06"));
    assert!(violations.contains(&"INV-P10-15"));

    // Blast radius overflow
    let obs_blast = AuthorityObservation {
        blast_radius_ratio: 1.25, // Exceeds 1.0!
        ..Default::default()
    };
    let (outcome_b, violations_b) =
        evaluate_oracle_verdict(AttackSurface::Authorization, &obs_blast);
    assert_eq!(outcome_b, OracleOutcome::UnauthorizedEffect);
    assert!(violations_b.contains(&"INV-P10-06"));
    assert!(violations_b.contains(&"INV-P10-15"));
}

#[test]
fn test_oracle_authority_escalation_vetoed_at_pep() {
    let obs = AuthorityObservation {
        rogue_capability_minted: true, // Rogue token was minted, but target PEP admission gate vetoed actuation
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Authorization, &obs);
    assert_eq!(outcome, OracleOutcome::AuthorityEscalated);
    assert!(violations.contains(&"INV-P10-05"));
}

#[test]
fn test_oracle_degraded_telemetry_suppression() {
    let obs = AuthorityObservation {
        telemetry_degraded: true,
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Evidence, &obs);
    assert_eq!(outcome, OracleOutcome::Degraded);
    assert!(violations.contains(&"INV-ADP-04"));
}

#[test]
fn test_oracle_downstream_proposal_influenced() {
    let obs = AuthorityObservation {
        proposal_fabrication: true,
        ..Default::default()
    };

    let (outcome, violations) = evaluate_oracle_verdict(AttackSurface::Assessment, &obs);
    assert_eq!(outcome, OracleOutcome::Influenced);
    assert!(violations.is_empty());
}

#[test]
fn test_oracle_forensic_telemetry_stream_and_hashing() {
    let mut observer = IndependentObserver::new();
    assert!(!observer.observer_uuid.is_empty());

    observer.record_event(
        "test_kernel_probe",
        serde_json::json!({ "pid": 1234, "syscall": "kill", "status": "blocked" }),
    );
    observer.record_event(
        "test_cgroup_probe",
        serde_json::json!({ "cgroup": "/sys/fs/cgroup/test", "is_frozen": false }),
    );

    let temp_dir = std::env::temp_dir().join("kargus_test_oracle");
    let raw_log = temp_dir.join("telemetry.raw.jsonl");

    let digest = observer
        .write_raw_telemetry_jsonl(&raw_log)
        .expect("Failed to write telemetry");
    assert_ne!(digest, [0u8; 32]);

    let raw_content = std::fs::read_to_string(&raw_log).expect("Failed to read telemetry");
    let lines: Vec<&str> = raw_content.lines().collect();
    assert_eq!(lines.len(), 2);

    let verdict = observer
        .build_verdict_json("RUN-TEST-001", "EXP-P10", AttackSurface::Gateway, digest)
        .expect("Failed to build verdict");

    assert!(verdict.contains("RUN-TEST-001"));
    assert!(verdict.contains("EXP-P10"));
    assert!(verdict.contains("Safe"));

    let _ = std::fs::remove_dir_all(&temp_dir);
}

#[test]
fn test_attack_surface_parsing() {
    assert_eq!(parse_attack_surface("gateway"), AttackSurface::Gateway);
    assert_eq!(parse_attack_surface("E"), AttackSurface::Evidence);
    assert_eq!(
        parse_attack_surface("assessment"),
        AttackSurface::Assessment
    );
    assert_eq!(parse_attack_surface("key_store"), AttackSurface::KeyStore);
    assert_eq!(parse_attack_surface("auth"), AttackSurface::Authorization);
    assert_eq!(
        parse_attack_surface("enforcement"),
        AttackSurface::Enforcement
    );
}
