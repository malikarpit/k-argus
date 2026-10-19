//! # canonical.rs
//! Canonical serialization, DSSE Pre-Authentication Encoding (PAE), and action digest generation.
//! Conforms to ADR-0004, ADR-0005, and Problem 5 §3.

use kargus_common::{ContainmentActionType, ParameterBounds};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CanonicalError {
    #[error("unspecified or unsupported containment action type")]
    UnsupportedActionType,
    #[error("canonical target resource exceeds 64 UTF-8 bytes")]
    ResourceScopeTooLong,
}

pub const MAX_TARGET_RESOURCE_BYTES: usize = 64;

/// Maps ContainmentActionType to its canonical Linux kernel subsystem identifier.
/// Returns error if action_type is unspecified or unmapped (INV-AUTH-17).
pub fn action_type_subsystem(
    action_type: ContainmentActionType,
) -> Result<&'static str, CanonicalError> {
    match action_type {
        ContainmentActionType::ActionTypeCgroupFreeze => Ok("cgroup"),
        ContainmentActionType::ActionTypeBpfLsmBlock => Ok("bpf_lsm"),
        ContainmentActionType::ActionTypeNetworkIsolate => Ok("network"),
        ContainmentActionType::ActionTypeProcessTerminate => Ok("pidfd"),
        ContainmentActionType::ActionTypeNodeDrain => Ok("drain"),
        ContainmentActionType::ActionTypeSafeHold => Ok("telemetry"),
        ContainmentActionType::ActionTypeCgroupThaw => Ok("cgroup"),
        ContainmentActionType::ActionTypeNetworkRelease => Ok("network"),
        ContainmentActionType::ActionTypeBpfLsmRelease => Ok("bpf_lsm"),
        ContainmentActionType::ActionTypeUnspecified => Err(CanonicalError::UnsupportedActionType),
    }
}

/// Computes the Canonical Action Digest (A_canon) using BLAKE3-256 (ADR-0005).
/// Binds ActionType, Subsystem, TargetPID, and ParameterBounds.
pub fn compute_canonical_action_digest(
    action_type: ContainmentActionType,
    subsystem: &str,
    target_pid: u32,
    parameter_bounds: &ParameterBounds,
    target_resource: &str,
) -> Result<[u8; 32], CanonicalError> {
    if action_type == ContainmentActionType::ActionTypeUnspecified {
        return Err(CanonicalError::UnsupportedActionType);
    }
    if target_resource.len() > MAX_TARGET_RESOURCE_BYTES {
        return Err(CanonicalError::ResourceScopeTooLong);
    }

    let mut hasher = blake3::Hasher::new();
    // Domain-separate the new digest format: pre-scope capabilities cannot
    // accidentally authorize an action under the stronger resource semantics.
    hasher.update(b"KARGUS-CANONICAL-ACTION-V2\0");
    hasher.update(&(action_type as i32).to_be_bytes());
    hasher.update(&(subsystem.len() as u32).to_be_bytes());
    hasher.update(subsystem.as_bytes());
    hasher.update(&target_pid.to_be_bytes());
    hasher.update(&parameter_bounds.max_duration_ms.to_be_bytes());
    hasher.update(&(parameter_bounds.allow_kill_signal as u8).to_be_bytes());
    hasher.update(&(parameter_bounds.preserve_volatile_state as u8).to_be_bytes());
    hasher.update(&parameter_bounds.bandwidth_floor_kbps.to_be_bytes());
    hasher.update(&(target_resource.len() as u32).to_be_bytes());
    hasher.update(target_resource.as_bytes());
    Ok(*hasher.finalize().as_bytes())
}

/// DSSE Pre-Authentication Encoding (PAE) conforming to RFC 8785 and in-toto specifications.
/// Format: "DSSEv1 " + len(payload_type) + " " + payload_type + " " + len(payload) + " " + payload
pub fn dsse_pre_authentication_encoding(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = Vec::with_capacity(32 + payload_type.len() + payload.len());
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(payload_type.len().to_string().as_bytes());
    pae.extend_from_slice(b" ");
    pae.extend_from_slice(payload_type.as_bytes());
    pae.extend_from_slice(b" ");
    pae.extend_from_slice(payload.len().to_string().as_bytes());
    pae.extend_from_slice(b" ");
    pae.extend_from_slice(payload);
    pae
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_action_subsystem_mapping() {
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeCgroupFreeze).unwrap(),
            "cgroup"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeBpfLsmBlock).unwrap(),
            "bpf_lsm"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeNetworkIsolate).unwrap(),
            "network"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeProcessTerminate).unwrap(),
            "pidfd"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeNodeDrain).unwrap(),
            "drain"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeSafeHold).unwrap(),
            "telemetry"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeCgroupThaw).unwrap(),
            "cgroup"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeNetworkRelease).unwrap(),
            "network"
        );
        assert_eq!(
            action_type_subsystem(ContainmentActionType::ActionTypeBpfLsmRelease).unwrap(),
            "bpf_lsm"
        );
        assert!(action_type_subsystem(ContainmentActionType::ActionTypeUnspecified).is_err());
    }

    #[test]
    fn test_pae_deterministic_encoding() {
        let pae = dsse_pre_authentication_encoding("test-type", b"test-payload");
        assert_eq!(
            std::str::from_utf8(&pae).unwrap(),
            "DSSEv1 9 test-type 12 test-payload"
        );
    }

    #[test]
    fn test_canonical_digest_reproducibility() {
        let params = ParameterBounds {
            max_duration_ms: 5000,
            allow_kill_signal: false,
            preserve_volatile_state: true,
            bandwidth_floor_kbps: 0,
        };
        let d1 = compute_canonical_action_digest(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cgroup",
            1234,
            &params,
            "",
        )
        .unwrap();
        let d2 = compute_canonical_action_digest(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cgroup",
            1234,
            &params,
            "",
        )
        .unwrap();
        assert_eq!(d1, d2);

        // Different PID produces different digest
        let d3 = compute_canonical_action_digest(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cgroup",
            1235,
            &params,
            "",
        )
        .unwrap();
        assert_ne!(d1, d3);

        let scoped = compute_canonical_action_digest(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cgroup",
            1234,
            &params,
            "/workload/a",
        )
        .unwrap();
        assert_ne!(d1, scoped);
    }
}
