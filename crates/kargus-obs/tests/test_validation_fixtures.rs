//! crates/kargus-obs/tests/test_validation_fixtures.rs
//! Compatibility and rejection fixture tests (ENG-03-B04).

use kargus_obs::normalizer::proto::ObservationEvent;
use kargus_obs::validator::{ObservationValidator, ValidationError};
use std::fs;
use std::path::PathBuf;

fn fixture_path(name: &str) -> PathBuf {
    let mut p = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    p.pop(); // crates/
    p.pop(); // root
    p.push("contracts/fixtures");
    p.push(name);
    p
}

#[test]
fn test_fixture_01_missing_temporal() {
    let data = fs::read_to_string(fixture_path("invalid_01_missing_temporal.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert_eq!(res, Err(ValidationError::MissingTemporal));
}

#[test]
fn test_fixture_02_temporal_inversion() {
    let data = fs::read_to_string(fixture_path("invalid_02_temporal_inversion.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert!(matches!(res, Err(ValidationError::TemporalCausalityInversion(_))));
}

#[test]
fn test_fixture_03_expired_validity() {
    let data = fs::read_to_string(fixture_path("invalid_03_expired_validity.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 4000);
    assert!(matches!(res, Err(ValidationError::ValidityExpired(_, _))));
}

#[test]
fn test_fixture_04_excessive_ttl() {
    let data = fs::read_to_string(fixture_path("invalid_04_excessive_ttl.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert!(matches!(res, Err(ValidationError::ExcessiveTtl(_))));
}

#[test]
fn test_fixture_05_malformed_boot_uuid() {
    let data = fs::read_to_string(fixture_path("invalid_05_malformed_boot_uuid.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert!(matches!(res, Err(ValidationError::InvalidBootUuid(_))));
}

#[test]
fn test_fixture_06_malformed_cgroup_uuid() {
    let data = fs::read_to_string(fixture_path("invalid_06_malformed_cgroup_uuid.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert!(matches!(res, Err(ValidationError::InvalidCgroupUuid(_))));
}

#[test]
fn test_fixture_07_zero_host_pid() {
    let data = fs::read_to_string(fixture_path("invalid_07_zero_host_pid.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert_eq!(res, Err(ValidationError::ZeroHostPid));
}

#[test]
fn test_fixture_08_path_traversal() {
    let data = fs::read_to_string(fixture_path("invalid_08_path_traversal.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert!(matches!(res, Err(ValidationError::PathTraversal(_))));
}

#[test]
fn test_fixture_09_path_overflow() {
    let data = fs::read_to_string(fixture_path("invalid_09_path_overflow.json")).unwrap();
    let event: ObservationEvent = serde_json::from_str(&data).unwrap();
    let res = ObservationValidator::validate(&event, 5000);
    assert!(matches!(res, Err(ValidationError::PathOverflow(_))));
}
