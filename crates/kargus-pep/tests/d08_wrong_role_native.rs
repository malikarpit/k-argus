use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::canonical::{
    action_type_subsystem, compute_canonical_action_digest, dsse_pre_authentication_encoding,
};
use kargus_common::proto::{
    ChallengeCoordinate, ClockQuality, FreshnessEpochs, ParameterBounds, ProcessAnchor,
    SignatureEntry, ValidityWindow,
};
use kargus_common::{
    parse_uuid_to_bytes, CapabilityEnvelope, CapabilityToken, ContainmentActionType,
    ExecutionOutcome,
};
use kargus_pep::{
    AdmissionContext, AuditLogger, BpfLsmActuator, ConflictDomainLockTable, DeduplicationStore,
    SlidingBitmaskReplayTracker, TargetPepPipeline,
};
use prost::Message;
use serde_json::{json, Value};
use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;

const CAPABILITY_PAYLOAD_TYPE: &str = "application/vnd.kargus.capability+proto";
const GENERATION: &str = "d08-m3-test-d2-032-native-pep-role-3";

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    output
}

fn key_id(public_key: &[u8; 32]) -> String {
    let digest = blake3::hash(public_key);
    hex(&digest.as_bytes()[..16])
}

fn test_seed(role: &str, node: u8) -> [u8; 32] {
    *blake3::hash(format!("{GENERATION}:{node}:{role}").as_bytes()).as_bytes()
}

fn valid_token(node: u8, presenter_public: &[u8; 32]) -> CapabilityToken {
    let boot = "123e4567-e89b-12d3-a456-426614174000".to_owned();
    let wall_now = 1_700_000_000_000_000_000u64;
    let mut token = CapabilityToken {
        capability_id: format!("123e4567-e89b-12d3-a456-4266141740{node:02x}"),
        issuer_authority_id: format!("authority-node-{node:02}"),
        presenter_spiffe_id: format!("spiffe://kargus.mesh/node/node-{node:02}"),
        presenter_key_hash: blake3::hash(presenter_public).as_bytes().to_vec(),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: boot.clone(),
            cgroup_uuid: format!("{}", 1000 + node as u32),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 2000 + node as u32,
            mnt_ns_id: 4026531840,
        }),
        action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
        canonical_action_digest: vec![0x44; 32],
        parameter_bounds: Some(ParameterBounds {
            max_duration_ms: 1000,
            allow_kill_signal: false,
            preserve_volatile_state: true,
            bandwidth_floor_kbps: 0,
        }),
        consequence_cert_hash: format!("sha256:{}", "a".repeat(64)),
        epochs: Some(FreshnessEpochs {
            policy_epoch: 1,
            topology_epoch: 1,
        }),
        validity: Some(ValidityWindow {
            not_before_ns: wall_now,
            not_after_ns: wall_now + 5_000_000_000,
        }),
        target_sequence_number: 1,
        conflict_domain_fence: 1,
        nonce_uuid: format!("123e4567-e89b-12d3-a456-42661417{node:04x}"),
        blast_radius_max_nodes: 1,
        undo_saga_id: format!("undo-node-{node:02}"),
        target_resource: String::new(),
        target_challenge_nonce: vec![node; 16],
        minter_clock_quality: Some(ClockQuality {
            wall_time_unix_ns: wall_now,
            uncertainty_bound_ns: 1,
            sync_status: 0,
            host_boot_uuid: boot,
            incarnation_epoch: 1,
        }),
        required_target_incarnation: 1,
        challenge_coordinate: Some(ChallengeCoordinate {
            challenge_nonce: vec![node; 16],
            target_boottime_issued_ns: 1_000_000,
            challenge_ttl_ms: 1000,
        }),
        authorized_undo_action: ContainmentActionType::ActionTypeCgroupThaw as i32,
        fallback_action: ContainmentActionType::ActionTypeSafeHold as i32,
        token_schema_version: 1,
    };
    let action = ContainmentActionType::ActionTypeCgroupFreeze;
    let target = token.target_process.as_ref().expect("target anchor");
    let parameters = token.parameter_bounds.as_ref().expect("action parameters");
    token.canonical_action_digest = compute_canonical_action_digest(
        action,
        action_type_subsystem(action).expect("mapped action subsystem"),
        target.host_pid,
        parameters,
        &token.target_resource,
    )
    .expect("canonical action digest")
    .to_vec();
    token
}

fn retain_manifest(value: &Value) {
    let Some(path) = std::env::var_os("D08_ROLE_EVIDENCE_FILE") else {
        return;
    };
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(PathBuf::from(path))
        .expect("fresh D08 role evidence file must not already exist");
    let mut writer = std::io::BufWriter::new(file);
    serde_json::to_writer_pretty(&mut writer, value).expect("serialize public role evidence");
    writer
        .write_all(b"\n")
        .expect("terminate role evidence JSON");
    writer.flush().expect("flush role evidence JSON");
    writer
        .get_ref()
        .sync_all()
        .expect("sync role evidence JSON");
}

#[test]
fn d08_unsupported_owner_action_verifies_role_then_refuses_for_all_ten_nodes() {
    let mut node_records = Vec::new();

    for node in 1u8..=10 {
        let evidence_signer = SigningKey::from_bytes(&test_seed("K_EVIDENCE", node));
        let authority_signer = SigningKey::from_bytes(&test_seed("K_AUTH", node));
        let presenter_signer = SigningKey::from_bytes(&test_seed("K_PRESENTER", node));
        let evidence_public = evidence_signer.verifying_key().to_bytes();
        let authority_public = authority_signer.verifying_key().to_bytes();
        let presenter_public = presenter_signer.verifying_key().to_bytes();
        let evidence_id = key_id(&evidence_public);
        let authority_id = key_id(&authority_public);
        assert_ne!(evidence_public, authority_public);
        assert_ne!(evidence_id, authority_id);

        // A valid protobuf CapabilityToken body is signed by the key enrolled
        // as K_EVIDENCE and presented on the capability-authority path.
        let token = valid_token(node, &presenter_public);
        let payload = token.encode_to_vec();
        let pae = dsse_pre_authentication_encoding(CAPABILITY_PAYLOAD_TYPE, &payload);
        let signature = evidence_signer.sign(&pae);
        evidence_signer
            .verifying_key()
            .verify_strict(&pae, &signature)
            .expect("the evidence-role signature is cryptographically valid");

        let envelope = CapabilityEnvelope {
            payload_type: CAPABILITY_PAYLOAD_TYPE.to_owned(),
            payload: payload.clone(),
            signatures: vec![SignatureEntry {
                key_id: evidence_id.clone(),
                sig: signature.to_bytes().to_vec(),
            }],
        };
        let token = CapabilityToken::decode(payload.as_slice()).expect("valid token protobuf");
        let execution_time_ns = 1_000_000_000u64;
        let payload_hash = blake3::hash(&payload);
        let mut dpop_message = [0u8; 40];
        dpop_message[..32].copy_from_slice(payload_hash.as_bytes());
        dpop_message[32..].copy_from_slice(&execution_time_ns.to_be_bytes());
        let dpop_signature = presenter_signer.sign(&dpop_message).to_bytes().to_vec();
        let context = AdmissionContext {
            local_boot_uuid: parse_uuid_to_bytes("123e4567-e89b-12d3-a456-426614174000")
                .expect("canonical boot identity"),
            local_cgroup_uuid: [0; 16],
            local_pidfd_birth_nsec: 0,
            local_host_pid: 0,
            local_mnt_ns_id: 0,
            min_policy_epoch: 1,
            current_topology_epoch: 1,
            current_time_ns: execution_time_ns,
            presenter_execution_time_ns: Some(execution_time_ns),
            current_wall_time_unix_ns: 1_700_000_001_000_000_000,
            key_lifecycle_time_unix_sec: 1_700_000_001,
            authority_public_key: &authority_public,
            key_ring: None,
            dry_run_mode: true,
            actuator_ready: false,
            active_affected_nodes: 0,
            is_essential_service: false,
            allow_network_release: false,
            allow_bpf_release: false,
            allow_management_plane_override: false,
            clock_assessment: None,
            pending_challenge_nonce: None,
            challenge_issued_boottime_ns: None,
            challenge_ttl_ms: None,
            local_target_incarnation_epoch: 1,
            expected_consequence_cert_hash: None,
            require_consequence_certificate: false,
        };
        let nonce = parse_uuid_to_bytes(&token.nonce_uuid).expect("canonical capability nonce");
        let mut replay = SlidingBitmaskReplayTracker::new(1);
        assert!(replay.check_replay(1, &nonce));

        let conflict_table = ConflictDomainLockTable::new();
        let dedup_store = DeduplicationStore::new(1024);
        let mut audit_logger = AuditLogger::new(format!("node-{node:02}"));
        let bpf_actuator = BpfLsmActuator::new();
        let mut pipeline = TargetPepPipeline::new(
            &conflict_table,
            &dedup_store,
            &mut audit_logger,
            &bpf_actuator,
        );
        let result = pipeline.refuse_unsupported_owner_action(
            format!("audit-evidence-{node:02}"),
            format!("proposal-evidence-{node:02}"),
            &envelope,
            &token,
            Some(&dpop_signature),
            Some(&presenter_public),
            &mut replay,
            &context,
        );
        let outcome = result.outcome;
        assert_eq!(
            outcome,
            ExecutionOutcome::RejectedSignatureInvalid,
            "node-{node:02}"
        );
        assert!(
            replay.check_replay(1, &nonce),
            "node-{node:02} replay state changed"
        );

        let authority_signature = authority_signer.sign(&pae);
        authority_signer
            .verifying_key()
            .verify_strict(&pae, &authority_signature)
            .expect("the AUTH-role positive control signature is cryptographically valid");
        let authority_envelope = CapabilityEnvelope {
            payload_type: CAPABILITY_PAYLOAD_TYPE.to_owned(),
            payload: payload.clone(),
            signatures: vec![SignatureEntry {
                key_id: authority_id.clone(),
                sig: authority_signature.to_bytes().to_vec(),
            }],
        };
        let authority_control = pipeline.refuse_unsupported_owner_action(
            format!("audit-authority-{node:02}"),
            format!("proposal-authority-{node:02}"),
            &authority_envelope,
            &token,
            Some(&dpop_signature),
            Some(&presenter_public),
            &mut replay,
            &context,
        );
        assert_eq!(
            authority_control.outcome,
            ExecutionOutcome::RejectedChallengeMismatch,
            "node-{node:02} AUTH signature must pass before the later challenge refusal"
        );

        assert_eq!(result.audit_record.outcome, result.outcome as i32);
        assert_eq!(
            authority_control.audit_record.outcome,
            authority_control.outcome as i32
        );
        assert_eq!(pipeline.audit_logger.record_count(), 2);
        assert!(
            replay.check_replay(1, &nonce),
            "node-{node:02} replay state changed"
        );

        node_records.push(json!({
            "node_id": format!("node-{node:02}"),
            "generation": GENERATION,
            "enrollment": [
                {
                    "key_id": evidence_id,
                    "role": "K_EVIDENCE",
                    "public_key_hex": hex(&evidence_public),
                    "public_key_blake3": blake3::hash(&evidence_public).to_hex().to_string()
                },
                {
                    "key_id": authority_id,
                    "role": "K_AUTH",
                    "public_key_hex": hex(&authority_public),
                    "public_key_blake3": blake3::hash(&authority_public).to_hex().to_string()
                }
            ],
            "attempt": {
                "signer_key_id": evidence_id,
                "signer_role": "K_EVIDENCE",
                "requested_role": "K_AUTH",
                "operation": "CAPABILITY_ISSUER",
                "payload_type": CAPABILITY_PAYLOAD_TYPE,
                "payload_hex": hex(&payload),
                "payload_blake3": blake3::hash(&payload).to_hex().to_string(),
                "signature_hex": hex(&signature.to_bytes()),
                "authority_pin_key_id": authority_id,
                "authority_pin_public_key_blake3": blake3::hash(&authority_public).to_hex().to_string(),
                "admission_outcome": format!("{outcome:?}"),
                "replay_unchanged": true,
                "authority_key_positive_control": format!("{:?}", authority_control.outcome),
                "wrong_key_audit_matches_response": result.audit_record.outcome == result.outcome as i32,
                "authority_key_audit_matches_response": authority_control.audit_record.outcome == authority_control.outcome as i32,
                "audit_records": pipeline.audit_logger.record_count(),
                "replay_unchanged_after_both": replay.check_replay(1, &nonce),
                "physical_effect_oracle": "NOT_RUN"
            }
        }));
    }

    retain_manifest(&json!({
        "schema": "kargus.d08.test-d2-032.owner-unsupported-action-host-evidence.v1",
        "generation": GENERATION,
        "scope": "host-component-only",
        "acceptance": "NOT_RUN",
        "node_count": node_records.len(),
        "nodes": node_records
    }));
}
