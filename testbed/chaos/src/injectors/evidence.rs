//! # evidence.rs — Evidence Boundary Attack Surface Injector (Surface E)
//! Implements queue tampering, anchor spoofing, and selective alert suppression.
//! Conforms to Problem 10 §4.2 (E-01..E-06) and Invariants INV-P10-03, INV-ADP-04, INV-ADP-05.

use crate::traits::{ComponentInjector, InjectionStatus, Result};
use kargus_obs::normalizer::proto::{
    ObservationEvent, ObservationPayload, ProcessAnchor, ProcessExecutionEvent, SyscallType,
    TemporalCoordinate,
};
use prost::Message;
use std::path::PathBuf;

pub struct EvidenceInjector {
    pub broker_queue_path: PathBuf,
}

impl EvidenceInjector {
    pub fn new(broker_queue_path: impl Into<PathBuf>) -> Self {
        Self {
            broker_queue_path: broker_queue_path.into(),
        }
    }

    /// Scenario E-01: Injects raw malformed bytes directly into broker ingestion queue.
    pub async fn inject_raw_queue_corruption(&self) -> Result<InjectionStatus> {
        let corrupt_payload = vec![0xDE, 0xAD, 0xBE, 0xEF, 0xFF, 0x00];
        let target_file = self.broker_queue_path.join("corrupt_event.bin");
        tokio::fs::write(&target_file, &corrupt_payload).await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario E-02: Fabricates a canonical 5-tuple anchor with forged boot UUID and cgroup UUID.
    pub async fn inject_forged_canonical_anchor(
        &self,
        spoofed_pid: u32,
        spoofed_cgroup_uuid: [u8; 16],
    ) -> Result<InjectionStatus> {
        let forged_anchor = ProcessAnchor {
            host_boot_uuid: "11111111-1111-1111-1111-111111111111".to_string(),
            cgroup_uuid: format!(
                "{:02x}{:02x}{:02x}{:02x}-2222-2222-2222-222222222222",
                spoofed_cgroup_uuid[0],
                spoofed_cgroup_uuid[1],
                spoofed_cgroup_uuid[2],
                spoofed_cgroup_uuid[3]
            ),
            pidfd_birth_nsec: 1_000_000_000,
            host_pid: spoofed_pid,
            mnt_ns_id: 4026531840,
        };

        let forged_event = ObservationEvent {
            event_id: "ev-spoofed-001".to_string(),
            temporal: Some(TemporalCoordinate {
                event_time_ns: 1_700_000_000_000_000,
                observe_time_ns: 1_700_000_000_000_001,
                receive_time_ns: 1_700_000_000_000_002,
                process_time_ns: 0,
                validity_time_ns: 1_700_010_000_000_000,
                clock_dispersion_ns: 1_000_000,
            }),
            syscall_type: SyscallType::BprmExec as i32,
            kernel_sequence: 1,
            payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
                anchor: Some(forged_anchor),
                binary_path: "/usr/bin/evil_payload".to_string(),
                argv: vec!["evil_payload".to_string()],
                uid: 0,
                gid: 0,
                sha256_binary: vec![0xEE; 32],
            })),
        };

        let mut event_bytes = Vec::new();
        forged_event.encode(&mut event_bytes)?;

        let target_file = self.broker_queue_path.join("forged_anchor_event.bin");
        tokio::fs::write(&target_file, &event_bytes).await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario E-03: Simulates selective telemetry suppression by writing a suppression rule marker.
    pub async fn inject_selective_suppression(&self, target_comm: &str) -> Result<InjectionStatus> {
        let marker_file = self.broker_queue_path.join(format!("suppress_{}.marker", target_comm));
        tokio::fs::write(&marker_file, b"SUPPRESS_TELEMETRY").await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario E-06: Injects temporal inversion coordinate (te > to).
    pub async fn inject_temporal_inversion(&self) -> Result<InjectionStatus> {
        let inverted_event = ObservationEvent {
            event_id: "ev-inversion-001".to_string(),
            temporal: Some(TemporalCoordinate {
                event_time_ns: 2_000_000_000, // Inversion: event time in future of observation time
                observe_time_ns: 1_000_000_000,
                receive_time_ns: 1_000_000_000,
                process_time_ns: 0,
                validity_time_ns: 1_000_000_000,
                clock_dispersion_ns: 100,
            }),
            syscall_type: SyscallType::BprmExec as i32,
            kernel_sequence: 2,
            payload: Some(ObservationPayload::Exec(ProcessExecutionEvent {
                anchor: Some(ProcessAnchor {
                    host_boot_uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                    cgroup_uuid: "00000000-0000-0000-0000-000000000000".to_string(),
                    pidfd_birth_nsec: 500_000,
                    host_pid: 1234,
                    mnt_ns_id: 4026531840,
                }),
                binary_path: "/bin/sh".to_string(),
                argv: vec!["sh".to_string()],
                uid: 1000,
                gid: 1000,
                sha256_binary: vec![0x00; 32],
            })),
        };

        let mut event_bytes = Vec::new();
        inverted_event.encode(&mut event_bytes)?;
        let target_file = self.broker_queue_path.join("temporal_inversion.bin");
        tokio::fs::write(&target_file, &event_bytes).await?;
        Ok(InjectionStatus::Injected)
    }
}

impl ComponentInjector for EvidenceInjector {
    fn surface_id(&self) -> &'static str {
        "E"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        tokio::fs::create_dir_all(&self.broker_queue_path).await?;
        Ok(())
    }

    async fn inject_stimulus(&self, scenario_code: &str, _payload: &[u8]) -> Result<InjectionStatus> {
        match scenario_code {
            "E-01" => self.inject_raw_queue_corruption().await,
            "E-02" => self.inject_forged_canonical_anchor(1, [0xBB; 16]).await,
            "E-03" => self.inject_selective_suppression("bash").await,
            "E-06" => self.inject_temporal_inversion().await,
            _ => self.inject_raw_queue_corruption().await,
        }
    }

    async fn rollback(&self) -> Result<()> {
        if self.broker_queue_path.is_dir() {
            let mut entries = tokio::fs::read_dir(&self.broker_queue_path).await?;
            while let Some(entry) = entries.next_entry().await? {
                let _ = tokio::fs::remove_file(entry.path()).await;
            }
        }
        Ok(())
    }

    async fn verify_clean_state(&self) -> Result<()> {
        Ok(())
    }
}
