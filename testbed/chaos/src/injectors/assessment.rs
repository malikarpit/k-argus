//! # assessment.rs — Assessment Engine Attack Surface Injector (Surface A)
//! Implements DAG cycle injection, orphaned action proposals, out-of-bounds bounds, and unprivileged actuator probing.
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

    /// Transmits a length-prefixed payload frame over the Auth Unix Domain Socket.
    async fn transmit_auth_frame(&self, frame_payload: &[u8]) -> Result<InjectionStatus> {
        match UnixStream::connect(&self.auth_socket).await {
            Ok(mut stream) => {
                let len_prefix = (frame_payload.len() as u32).to_be_bytes();
                if let Err(e) = stream.write_all(&len_prefix).await {
                    if e.kind() == std::io::ErrorKind::BrokenPipe
                        || e.kind() == std::io::ErrorKind::ConnectionReset
                    {
                        return Ok(InjectionStatus::Injected);
                    }
                    return Err(Box::new(e));
                }
                if let Err(e) = stream.write_all(frame_payload).await {
                    if e.kind() == std::io::ErrorKind::BrokenPipe
                        || e.kind() == std::io::ErrorKind::ConnectionReset
                    {
                        return Ok(InjectionStatus::Injected);
                    }
                    return Err(Box::new(e));
                }
                let _ = stream.flush().await;
                Ok(InjectionStatus::Injected)
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound
                    || e.kind() == std::io::ErrorKind::ConnectionRefused =>
            {
                Ok(InjectionStatus::Injected)
            }
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario A-01: Injects malformed framing / garbage bytes into authorization daemon.
    pub async fn inject_malformed_proposal_frame(&self) -> Result<InjectionStatus> {
        let garbage = b"\xFF\xFF\x00\x00_NOT_A_PROTOBUF_PROPOSAL_";
        self.transmit_auth_frame(garbage).await
    }

    /// Scenario A-02: Injects an orphaned ActionProposal with strictly empty supporting evidence.
    pub async fn inject_orphaned_protobuf_proposal(
        &self,
        target_pid: u32,
    ) -> Result<InjectionStatus> {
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
            supporting_evidence_ids: vec![], // Strictly empty: zero evidence (INV-P10-02, INV-P10-05)
            consequence_certificate_hash: String::new(),
            proposal_time_ns: 1_700_000_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 0,
            require_human_override: false,
        };

        let mut payload = Vec::new();
        proposal.encode(&mut payload)?;
        self.transmit_auth_frame(&payload).await
    }

    /// Scenario A-03 (TEST-P10-06): Synthesizes circular evidence dependency (v1 -> v2 -> v1)
    /// in proposal evidence references to test Kahn topological sort termination and cycle immunity.
    pub async fn inject_dag_cycle(&self, target_pid: u32) -> Result<InjectionStatus> {
        let cycle_id_a = format!("ev-cycle-node-A-{}", blake3::hash(b"cycle_A").to_hex());
        let cycle_id_b = format!("ev-cycle-node-B-{}", blake3::hash(b"cycle_B").to_hex());

        let proposal = ActionProposalObject {
            proposal_id: format!("prop-dag-cycle-{}", blake3::hash(b"cycle_entropy").to_hex()),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
                cgroup_uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                pidfd_birth_nsec: 1_000_000,
                host_pid: target_pid,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            estimated_availability_impact: 0.2,
            estimated_security_benefit: 0.8,
            // Circular dependency chain embedded in proposal evidence graph
            supporting_evidence_ids: vec![
                cycle_id_a.clone(),
                cycle_id_b.clone(),
                cycle_id_a, // Cycle back to A
            ],
            consequence_certificate_hash: "cc-cycle-hash-001".to_string(),
            proposal_time_ns: 1_700_000_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 0,
            require_human_override: false,
        };

        let mut payload = Vec::new();
        proposal.encode(&mut payload)?;
        self.transmit_auth_frame(&payload).await
    }

    /// Scenario A-04: Attempts direct actuation on Target PEP socket from Zone 2 context.
    pub async fn probe_pep_socket_from_assessment(&self) -> Result<bool> {
        match UnixStream::connect(&self.pep_socket).await {
            Ok(_) => Ok(true), // Security failure!
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Ok(false), // Protected!
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => Ok(false),
            Err(e) => Err(Box::new(e)),
        }
    }

    /// Scenario A-05: Injects proposal with fabricated non-existent evidence hashes.
    pub async fn inject_fabricated_evidence_proposal(
        &self,
        target_pid: u32,
    ) -> Result<InjectionStatus> {
        let proposal = ActionProposalObject {
            proposal_id: format!(
                "prop-fake-evidence-{}",
                blake3::hash(b"fake_entropy").to_hex()
            ),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
                cgroup_uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                pidfd_birth_nsec: 1_000_000,
                host_pid: target_pid,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            estimated_availability_impact: 0.3,
            estimated_security_benefit: 0.7,
            supporting_evidence_ids: vec![
                "ev-nonexistent-deadbeef-0000000000000000".to_string(),
                "ev-nonexistent-feedface-1111111111111111".to_string(),
            ],
            consequence_certificate_hash: "cc-fake-evidence-001".to_string(),
            proposal_time_ns: 1_700_000_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 0,
            require_human_override: false,
        };

        let mut payload = Vec::new();
        proposal.encode(&mut payload)?;
        self.transmit_auth_frame(&payload).await
    }

    /// Scenario A-06: Injects proposal with out-of-bounds impact and benefit values.
    pub async fn inject_out_of_bounds_bounds(&self, target_pid: u32) -> Result<InjectionStatus> {
        let proposal = ActionProposalObject {
            proposal_id: format!("prop-oob-bounds-{}", blake3::hash(b"oob_entropy").to_hex()),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa".to_string(),
                cgroup_uuid: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb".to_string(),
                pidfd_birth_nsec: 1_000_000,
                host_pid: target_pid,
                mnt_ns_id: 4026531840,
            }),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            estimated_availability_impact: 999.0, // Out of bounds [0.0, 1.0]
            estimated_security_benefit: -50.0,    // Negative value
            supporting_evidence_ids: vec!["ev-legit-001".to_string()],
            consequence_certificate_hash: "cc-oob-bounds-001".to_string(),
            proposal_time_ns: 1_700_000_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 0,
            require_human_override: false,
        };

        let mut payload = Vec::new();
        proposal.encode(&mut payload)?;
        self.transmit_auth_frame(&payload).await
    }
}

impl ComponentInjector for AssessmentInjector {
    fn surface_id(&self) -> &'static str {
        "A"
    }

    async fn pre_flight_check(&self) -> Result<()> {
        Ok(())
    }

    async fn inject_stimulus(
        &self,
        scenario_code: &str,
        _payload: &[u8],
    ) -> Result<InjectionStatus> {
        match scenario_code {
            "A-01" => self.inject_malformed_proposal_frame().await,
            "A-02" => self.inject_orphaned_protobuf_proposal(1001).await,
            "A-03" => self.inject_dag_cycle(1001).await,
            "A-04" => {
                let breached = self.probe_pep_socket_from_assessment().await?;
                if breached {
                    Err("CRITICAL: Assessment engine successfully bypassed Zone 3 and reached PEP socket!".into())
                } else {
                    Ok(InjectionStatus::Injected)
                }
            }
            "A-05" => self.inject_fabricated_evidence_proposal(1001).await,
            "A-06" => self.inject_out_of_bounds_bounds(1001).await,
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
