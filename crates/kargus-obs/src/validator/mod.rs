//! crates/kargus-obs/src/validator/mod.rs
//! Phase ENG-03: Semantic Ingress Validator & Bounds Enforcement (ENG-03-B03).
//! Validates normalized ObservationEvent (O1) records before cryptographic wrapping or IPC streaming.
//! Enforces INV-E01, INV-E02, INV-E03, and INV-E07.

use crate::normalizer::proto::*;
use prost::Message;
use thiserror::Error;

/// Typed, machine-parseable error taxonomy for observation validation failures.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("ERR_MISSING_TEMPORAL: Observation event missing 5-point temporal coordinate")]
    MissingTemporal,

    #[error("ERR_TEMPORAL_CAUSALITY_INVERSION: Temporal causality violated: {0}")]
    TemporalCausalityInversion(String),

    #[error("ERR_VALIDITY_EXPIRED: Event validity expired: tp ({0}) >= tv ({1})")]
    ValidityExpired(u64, u64),

    #[error("ERR_EXCESSIVE_TTL: Validity window exceeds 10s ceiling: {0} ns")]
    ExcessiveTtl(u64),

    #[error("ERR_MISSING_PAYLOAD: Observation event contains no execution or connect payload")]
    MissingPayload,

    #[error("ERR_SYSCALL_PAYLOAD_MISMATCH: syscall {0} does not match payload type {1}")]
    SyscallPayloadMismatch(i32, i32),

    #[error("ERR_INVALID_BOOT_UUID: host_boot_uuid does not conform to RFC 4122: {0}")]
    InvalidBootUuid(String),

    #[error("ERR_INVALID_CGROUP_ID: cgroup_id must be a non-zero decimal cgroup-v2 inode ID: {0}")]
    InvalidCgroupId(String),

    #[error("ERR_ZERO_HOST_PID: host_pid must be positive (got 0)")]
    ZeroHostPid,

    #[error("ERR_ZERO_PIDFD_BIRTH: pidfd_birth_nsec must be positive (got 0)")]
    ZeroPidfdBirth,

    #[error("ERR_INVALID_MNT_NS: mnt_ns_id out of dynamic inode range: {0}")]
    InvalidMntNs(u64),

    #[error("ERR_EMPTY_PATH: Executable binary_path is empty")]
    EmptyBinaryPath,

    #[error("ERR_PATH_OVERFLOW: Executable binary_path exceeds 512-byte limit: {0} bytes")]
    PathOverflow(usize),

    #[error("ERR_PATH_TRAVERSAL: Executable binary_path contains illegal dot-dot traversal or null byte: {0}")]
    PathTraversal(String),

    #[error("ERR_FRAME_EXCEEDS_CEILING: Frame size exceeds INV-E07 64KB ceiling: {0} bytes")]
    FrameExceedsCeiling(usize),

    #[error("ERR_INVALID_REMOTE_IP: Malformed remote IP address: {0}")]
    InvalidRemoteIp(String),

    #[error("ERR_TIMESTAMP_SANITY_EXCEEDED: Timestamp exceeds 10^19 ns sanity ceiling: {0}")]
    TimestampSanityExceeded(u64),
}

/// Ingress Semantic Validator.
pub struct ObservationValidator;

impl ObservationValidator {
    pub const MAX_PATH_LEN: usize = 512;
    pub const MAX_FRAME_SIZE: usize = 65536; // 64 KB (INV-E07)
    pub const MAX_TTL_NS: u64 = 10_000_000_000; // 10 seconds
    pub const MAX_SANE_MONOTONIC_TIMESTAMP_NS: u64 = 10_000_000_000_000_000_000; // 10^19 ns (~317 years ceiling, SEC-FLOW-DATA-01)
    pub const MIN_DYNAMIC_MNT_NS: u64 = 4_026_531_840; // Linux procfs dynamic ns range (0xF0000000)

    /// Validates an incoming observation event against causality, schema, and frame invariants.
    pub fn validate(event: &ObservationEvent, now_ns: u64) -> Result<(), ValidationError> {
        // Enforce frame size ceiling (INV-E07 / GUARD-02)
        let frame_len = event.encoded_len();
        if frame_len > Self::MAX_FRAME_SIZE {
            return Err(ValidationError::FrameExceedsCeiling(frame_len));
        }

        let temporal = event
            .temporal
            .as_ref()
            .ok_or(ValidationError::MissingTemporal)?;

        // Enforce all 5 temporal points are non-zero (INV-E03)
        if temporal.event_time_ns == 0
            || temporal.observe_time_ns == 0
            || temporal.receive_time_ns == 0
            || temporal.process_time_ns == 0
            || temporal.validity_time_ns == 0
        {
            return Err(ValidationError::MissingTemporal);
        }

        // Enforce timestamp sanity bounds (10^19 ns limit, matching Zone 2)
        if temporal.event_time_ns >= Self::MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(ValidationError::TimestampSanityExceeded(
                temporal.event_time_ns,
            ));
        }
        if temporal.observe_time_ns >= Self::MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(ValidationError::TimestampSanityExceeded(
                temporal.observe_time_ns,
            ));
        }
        if temporal.receive_time_ns >= Self::MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(ValidationError::TimestampSanityExceeded(
                temporal.receive_time_ns,
            ));
        }
        if temporal.process_time_ns >= Self::MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(ValidationError::TimestampSanityExceeded(
                temporal.process_time_ns,
            ));
        }
        if temporal.validity_time_ns >= Self::MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(ValidationError::TimestampSanityExceeded(
                temporal.validity_time_ns,
            ));
        }

        // 1. Enforce 5-point temporal coordinate causality (INV-E03): te <= to <= tr <= tp < tv
        if temporal.event_time_ns > temporal.observe_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(format!(
                "te ({}) > to ({})",
                temporal.event_time_ns, temporal.observe_time_ns
            )));
        }
        if temporal.observe_time_ns > temporal.receive_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(format!(
                "to ({}) > tr ({})",
                temporal.observe_time_ns, temporal.receive_time_ns
            )));
        }
        if temporal.receive_time_ns > temporal.process_time_ns {
            return Err(ValidationError::TemporalCausalityInversion(format!(
                "tr ({}) > tp ({})",
                temporal.receive_time_ns, temporal.process_time_ns
            )));
        }
        if temporal.process_time_ns >= temporal.validity_time_ns {
            return Err(ValidationError::ValidityExpired(
                temporal.process_time_ns,
                temporal.validity_time_ns,
            ));
        }
        if now_ns >= temporal.validity_time_ns {
            return Err(ValidationError::ValidityExpired(
                now_ns,
                temporal.validity_time_ns,
            ));
        }
        let ttl_ns = temporal
            .validity_time_ns
            .saturating_sub(temporal.receive_time_ns);
        if ttl_ns > Self::MAX_TTL_NS {
            return Err(ValidationError::ExcessiveTtl(ttl_ns));
        }

        // 2. Validate payload presence and process anchor
        let payload = event
            .payload
            .as_ref()
            .ok_or(ValidationError::MissingPayload)?;
        let expected_syscall = match payload {
            ObservationPayload::Exec(_) => SyscallType::BprmExec,
            ObservationPayload::Connect(_) => SyscallType::SocketConnect,
            ObservationPayload::File(_) => SyscallType::FileOpen,
            ObservationPayload::Lifecycle(_) => SyscallType::ProcessLifecycle,
            ObservationPayload::Mmap(_) => SyscallType::Mmap,
        } as i32;
        if event.syscall_type != expected_syscall {
            return Err(ValidationError::SyscallPayloadMismatch(
                event.syscall_type,
                expected_syscall,
            ));
        }
        match payload {
            ObservationPayload::Exec(exec) => {
                let anchor = exec
                    .anchor
                    .as_ref()
                    .ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
                Self::validate_path(&exec.binary_path)?;
            }
            ObservationPayload::Connect(conn) => {
                let anchor = conn
                    .anchor
                    .as_ref()
                    .ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
                if !conn.remote_ip.is_empty() && conn.remote_ip.parse::<std::net::IpAddr>().is_err()
                {
                    return Err(ValidationError::InvalidRemoteIp(conn.remote_ip.clone()));
                }
            }
            ObservationPayload::File(file) => {
                let anchor = file
                    .anchor
                    .as_ref()
                    .ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
                if !file.file_path.is_empty() {
                    Self::validate_path(&file.file_path)?;
                }
            }
            ObservationPayload::Lifecycle(lifecycle) => {
                let anchor = lifecycle
                    .anchor
                    .as_ref()
                    .ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
                if let Some(child_anchor) = &lifecycle.child_anchor {
                    if child_anchor.host_pid > 0 && !child_anchor.host_boot_uuid.is_empty() {
                        Self::validate_anchor(child_anchor)?;
                    }
                }
            }
            ObservationPayload::Mmap(mmap) => {
                let anchor = mmap
                    .anchor
                    .as_ref()
                    .ok_or(ValidationError::MissingPayload)?;
                Self::validate_anchor(anchor)?;
                if !mmap.backing_path.is_empty() && !mmap.backing_path.starts_with('[') {
                    Self::validate_path(&mmap.backing_path)?;
                }
            }
        }

        Ok(())
    }

    /// Validates canonical 5-tuple process anchor completeness and format (ADR-0017).
    pub fn validate_anchor(anchor: &ProcessAnchor) -> Result<(), ValidationError> {
        if !Self::is_valid_rfc4122_uuid(&anchor.host_boot_uuid)
            || anchor.host_boot_uuid == "00000000-0000-0000-0000-000000000000"
        {
            return Err(ValidationError::InvalidBootUuid(
                anchor.host_boot_uuid.clone(),
            ));
        }
        match kargus_common::parse_cgroup_id(&anchor.cgroup_uuid) {
            Some(0) | None => {
                return Err(ValidationError::InvalidCgroupId(anchor.cgroup_uuid.clone()));
            }
            Some(_) => {}
        }
        if anchor.host_pid == 0 {
            return Err(ValidationError::ZeroHostPid);
        }
        if anchor.pidfd_birth_nsec == 0 {
            return Err(ValidationError::ZeroPidfdBirth);
        }
        if anchor.pidfd_birth_nsec >= Self::MAX_SANE_MONOTONIC_TIMESTAMP_NS {
            return Err(ValidationError::TimestampSanityExceeded(
                anchor.pidfd_birth_nsec,
            ));
        }
        if anchor.mnt_ns_id < Self::MIN_DYNAMIC_MNT_NS {
            return Err(ValidationError::InvalidMntNs(anchor.mnt_ns_id));
        }
        Ok(())
    }

    /// Sanitizes executable path against overflows, traversal sequences, and embedded null bytes.
    pub fn validate_path(path: &str) -> Result<(), ValidationError> {
        if path.is_empty() {
            return Err(ValidationError::EmptyBinaryPath);
        }
        if path.len() > Self::MAX_PATH_LEN {
            return Err(ValidationError::PathOverflow(path.len()));
        }
        if !path.starts_with('/') || path.contains("..") || path.contains('\0') {
            return Err(ValidationError::PathTraversal(path.to_string()));
        }
        Ok(())
    }

    /// Verifies that a string conforms to lowercase 36-character RFC 4122 format (8-4-4-4-12).
    /// Ensures hyphens appear exclusively at positions 8, 13, 18, 23 and hex digits at all others.
    pub fn is_valid_rfc4122_uuid(s: &str) -> bool {
        if s.len() != 36 {
            return false;
        }
        let bytes = s.as_bytes();
        for (i, &b) in bytes.iter().enumerate() {
            if i == 8 || i == 13 || i == 18 || i == 23 {
                if b != b'-' {
                    return false;
                }
            } else if !b.is_ascii_hexdigit() {
                return false;
            }
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_valid_event() -> ObservationEvent {
        ObservationEvent {
            event_id: "test-valid-01".to_string(),
            temporal: Some(TemporalCoordinate {
                event_time_ns: 1000,
                observe_time_ns: 2000,
                receive_time_ns: 3000,
                process_time_ns: 4000,
                validity_time_ns: 3000 + 5_000_000_000, // 5s TTL
                clock_dispersion_ns: 0,
            }),
            syscall_type: SyscallType::BprmExec as i32,
            kernel_sequence: 1,
            payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
                anchor: Some(ProcessAnchor {
                    host_boot_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
                    cgroup_uuid: "24576".to_string(),
                    pidfd_birth_nsec: 10_000,
                    host_pid: 1234,
                    mnt_ns_id: 4026531840,
                }),
                binary_path: "/usr/bin/python3".to_string(),
                argv: vec![],
                uid: 1000,
                gid: 1000,
                sha256_binary: vec![],
                exec_flags: 0,
                traversal_uncertainty: false,
                parent_pid: 0,
                parent_anchor: None,
            })),
        }
    }

    #[test]
    fn test_validator_accepts_valid_event() {
        let event = make_valid_event();
        let now_ns = 5000;
        assert!(ObservationValidator::validate(&event, now_ns).is_ok());
    }

    #[test]
    fn test_validator_rejects_syscall_payload_mismatch() {
        for syscall in [0, 2, 3, 4, 5, 6, -1] {
            let mut event = make_valid_event();
            event.syscall_type = syscall;
            assert_eq!(
                ObservationValidator::validate(&event, 5000),
                Err(ValidationError::SyscallPayloadMismatch(syscall, 1)),
                "exec payload accepted syscall {syscall}",
            );
        }
    }

    #[test]
    fn test_validator_rejects_missing_temporal() {
        let mut event = make_valid_event();
        event.temporal = None;
        let res = ObservationValidator::validate(&event, 5000);
        assert_eq!(res, Err(ValidationError::MissingTemporal));
    }

    #[test]
    fn test_validator_rejects_temporal_inversion() {
        let mut event = make_valid_event();
        if let Some(ref mut t) = event.temporal {
            t.observe_time_ns = 500; // to < te (1000)
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(
            res,
            Err(ValidationError::TemporalCausalityInversion(_))
        ));
    }

    #[test]
    fn test_validator_rejects_expired_validity() {
        let event = make_valid_event();
        let now_ns = 3000 + 6_000_000_000; // Past validity_time_ns
        let res = ObservationValidator::validate(&event, now_ns);
        assert!(matches!(res, Err(ValidationError::ValidityExpired(_, _))));
    }

    #[test]
    fn test_validator_rejects_excessive_ttl() {
        let mut event = make_valid_event();
        if let Some(ref mut t) = event.temporal {
            t.validity_time_ns = t.receive_time_ns + 15_000_000_000; // 15s > 10s ceiling
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::ExcessiveTtl(_))));
    }

    #[test]
    fn test_validator_rejects_malformed_boot_uuid() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            if let Some(ref mut anchor) = exec.anchor {
                anchor.host_boot_uuid = "invalid-not-a-uuid".to_string();
            }
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::InvalidBootUuid(_))));
    }

    #[test]
    fn test_validator_rejects_uuid_with_stray_dashes() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            if let Some(ref mut anchor) = exec.anchor {
                anchor.host_boot_uuid = "------------------------------------".to_string();
            }
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::InvalidBootUuid(_))));
    }

    #[test]
    fn test_validator_rejects_zero_host_pid() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            if let Some(ref mut anchor) = exec.anchor {
                anchor.host_pid = 0;
            }
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert_eq!(res, Err(ValidationError::ZeroHostPid));
    }

    #[test]
    fn test_validator_rejects_zero_pidfd_birth() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            if let Some(ref mut anchor) = exec.anchor {
                anchor.pidfd_birth_nsec = 0;
            }
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert_eq!(res, Err(ValidationError::ZeroPidfdBirth));
    }

    #[test]
    fn test_validator_rejects_path_traversal() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            exec.binary_path = "/usr/bin/../../etc/shadow".to_string();
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::PathTraversal(_))));
    }

    #[test]
    fn test_validator_rejects_path_with_null_byte() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            exec.binary_path = "/usr/bin/python3\0/malicious".to_string();
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::PathTraversal(_))));
    }

    #[test]
    fn test_validator_rejects_path_overflow() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            exec.binary_path = "a".repeat(513);
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::PathOverflow(513))));
    }

    #[test]
    fn test_validator_rejects_frame_exceeds_ceiling() {
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            exec.argv = vec!["A".repeat(66_000)];
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(matches!(res, Err(ValidationError::FrameExceedsCeiling(_))));
    }

    #[test]
    fn test_validator_rejects_timestamp_sanity_at_ceiling() {
        let ceiling = ObservationValidator::MAX_SANE_MONOTONIC_TIMESTAMP_NS;

        // Test each of the 5 coordinates at exact ceiling
        for coord_idx in 0..5 {
            let mut event = make_valid_event();
            let temporal = event.temporal.as_mut().unwrap();
            match coord_idx {
                0 => temporal.event_time_ns = ceiling,
                1 => temporal.observe_time_ns = ceiling,
                2 => temporal.receive_time_ns = ceiling,
                3 => temporal.process_time_ns = ceiling,
                4 => temporal.validity_time_ns = ceiling,
                _ => unreachable!(),
            }
            let res = ObservationValidator::validate(&event, 5000);
            assert!(
                matches!(res, Err(ValidationError::TimestampSanityExceeded(t)) if t == ceiling),
                "Coordinate {} at ceiling was not rejected with TimestampSanityExceeded",
                coord_idx
            );
        }
    }

    #[test]
    fn test_validator_rejects_anchor_birth_sanity_at_ceiling() {
        let ceiling = ObservationValidator::MAX_SANE_MONOTONIC_TIMESTAMP_NS;
        let mut event = make_valid_event();
        if let Some(ObservationPayload::Exec(ref mut exec)) = event.payload {
            if let Some(ref mut anchor) = exec.anchor {
                anchor.pidfd_birth_nsec = ceiling;
            }
        }
        let res = ObservationValidator::validate(&event, 5000);
        assert!(
            matches!(res, Err(ValidationError::TimestampSanityExceeded(t)) if t == ceiling),
            "Anchor pidfd_birth_nsec at ceiling was not rejected with TimestampSanityExceeded"
        );
    }
}
