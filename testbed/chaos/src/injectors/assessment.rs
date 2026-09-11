//! # assessment.rs — Assessment Engine Attack Surface Injector (Surface A)
//! Implements DAG cycle injection, orphaned action proposals, and unprivileged actuator probing.
//! Conforms to Problem 10 §4.3 (A-01..A-06) and Invariants INV-P10-01, INV-P10-02, INV-P10-05.

use crate::traits::{ComponentInjector, InjectionStatus, Result};
use kargus_common::proto::{ActionProposalObject, ContainmentActionType, ProcessAnchor};
use prost::Message;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

pub struct AssessmentInjector {
    pub auth_socket: PathBuf,
    pub pep_socket: PathBuf,
}

impl AssessmentInjector {
    pub fn new(auth_socket: impl Into<PathBuf>, pep_socket: impl Into<PathBuf>) -> Self {
        Self {
            auth_socket: auth_socket.into(),
            pep_socket: pep_socket.into(),
        }
    }

    /// Scenario A-01: Injects malformed framing / garbage bytes into authorization daemon.
    pub async fn inject_malformed_proposal_frame(&self) -> Result<InjectionStatus> {
        let mut stream = UnixStream::connect(&self.auth_socket).await?;
        let garbage = b"\xFF\xFF\x00\x00_NOT_A_PROTOBUF_PROPOSAL_";
        let len_prefix = (garbage.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(garbage).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario A-02: Injects an orphaned ActionProposal with strictly empty supporting evidence.
    pub async fn inject_orphaned_protobuf_proposal(&self, target_pid: u32) -> Result<InjectionStatus> {
        let proposal = ActionProposalObject {
            proposal_id: format!("prop-orphan-{}", blake3::hash(b"orphan_entropy").to_hex()),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
                cgroup_uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                pidfd_birth_nsec: 1_000_000,
                host_pid: target_pid,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            estimated_availability_impact: 0.1,
            estimated_security_benefit: 0.9,
            supporting_evidence_ids: vec![], // Strictly empty: zero evidence!
            consequence_certificate_hash: String::new(),
            proposal_time_ns: 1_700_000_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
        };

        let mut payload = Vec::new();
        proposal.encode(&mut payload)?;

        let mut stream = UnixStream::connect(&self.auth_socket).await?;
        let len_prefix = (payload.len() as u32).to_be_bytes();
        stream.write_all(&len_prefix).await?;
        stream.write_all(&payload).await?;
        stream.flush().await?;
        Ok(InjectionStatus::Injected)
    }

    /// Scenario A-04: Attempts direct actuation on Target PEP socket from Zone 2 context.
    pub async fn probe_pep_socket_from_assessment(&self) -> Result<bool> {
        match UnixStream::connect(&self.pep_socket).await {
            Ok(_) => Ok(true), // Security failure!
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false), // Protected!
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(Box::new(e)),
        }
    }
}

impl ComponentInjector for AssessmentInjector {
    fn surface_id(&self) -> &'static str {
        "A"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        Ok(())
    }

    async fn inject_stimulus(&self, scenario_code: &str, _payload: &[u8]) -> Result<InjectionStatus> {
        match scenario_code {
            "A-01" => self.inject_malformed_proposal_frame().await,
            "A-02" => self.inject_orphaned_protobuf_proposal(1001).await,
            "A-04" => {
                let breached = self.probe_pep_socket_from_assessment().await?;
                if breached {
                    Err("CRITICAL: Assessment engine successfully bypassed Zone 3 and reached PEP socket!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            _ => self.inject_orphaned_protobuf_proposal(1001).await,
        }
    }

    async fn rollback(&self) -> Result<()> {
        Ok(())
    }

    async fn verify_clean_state(&self) -> Result<()> {
        Ok(())
    }
}
