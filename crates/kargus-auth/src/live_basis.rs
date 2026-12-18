//! Strict, bounded loader for the independently provisioned D17 live authority basis.
//!
//! Bundle schema (`kargus.auth.live-basis.v1`): exact fields are `schema`,
//! `broker_public_key_hex`, `evidence_hex` (array of 1..=16 original EvidenceObject
//! protobufs), `approved_proposal_hex` (pre-challenge ActionProposalObject protobuf),
//! `target_workload_name`, `target_is_critical`, `target_max_action` (integer protobuf
//! enum; reversible M3 actions 1/2/3/7/8/9 are accepted), `target_incarnation`, `certificate`
//! (the ConsequenceCertificateRecord fields in snake_case; `assurance_class` is the
//! Rust enum name), `evidence_acquired_boottime_ns`, and `evidence_acquired_unix_ns`.
//! All byte strings are lowercase hexadecimal. No caller-supplied evidence claims are
//! accepted: anomaly/threat semantics remain false unless another independent authority
//! explicitly establishes them.

use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{Signature, VerifyingKey};
use kargus_common::{
    ActionProposalObject, ContainmentActionType, EvidenceObject, ProcessAnchor, TemporalCoordinate,
};
use prost::Message;
use serde::Deserialize;

use crate::{
    compute_consequence_certificate_hash, has_unknown_consequence_marker,
    ConsequenceCertificateRecord, EnrolledEvidenceRecord, EnrolledTargetRecord,
    EpistemicAssuranceClass, InMemoryCertificateStore, InMemoryEvidenceTrustStore,
    InMemoryTargetRegistry,
};

const MAX_BUNDLE_BYTES: u64 = 1024 * 1024;
const MAX_EVIDENCE: usize = 16;
const MAX_CLOCK_SKEW_NS: u64 = 100_000_000;
const MAX_BASIS_AGE_NS: u64 = 60_000_000_000;
const OBSERVATION_PAYLOAD_TYPE: &str = "application/vnd.kargus.observation.v1+proto";

#[derive(Debug, Clone)]
pub struct LiveBasis {
    pub approved_proposal: ActionProposalObject,
    pub evidence_store: InMemoryEvidenceTrustStore,
    pub target_registry: InMemoryTargetRegistry,
    pub certificate_store: InMemoryCertificateStore,
    /// Earliest signed observation `t_v`; authority must recheck before each use.
    pub valid_until_boottime_ns: u64,
    /// The independently approved controlled-model freeze lease.
    pub lease_duration_ms: u64,
    loaded_boot_uuid: String,
}

impl LiveBasis {
    /// Require the runtime proposal to be the exact approved pre-challenge object.
    pub fn verify_proposal(&self, proposal: &ActionProposalObject) -> io::Result<()> {
        let boot_uuid = fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .map_err(|e| io::Error::new(e.kind(), format!("read current boot identity: {e}")))?
            .trim()
            .to_owned();
        if boot_uuid != self.loaded_boot_uuid {
            return Err(invalid("basis boot identity changed after loading"));
        }
        self.verify_proposal_at(proposal, boottime_ns()?)
    }

    /// Injectable-clock check used by deterministic tests and repeated pre-mint gates.
    pub fn verify_proposal_at(
        &self,
        proposal: &ActionProposalObject,
        now_boot_ns: u64,
    ) -> io::Result<()> {
        if proposal != &self.approved_proposal || !proposal.target_challenge_nonce.is_empty() {
            return Err(invalid(
                "proposal differs from approved pre-challenge basis",
            ));
        }
        let lease_ns = self.lease_duration_ms.saturating_mul(1_000_000);
        if now_boot_ns.saturating_add(lease_ns) >= self.valid_until_boottime_ns {
            return Err(invalid("signed evidence basis has expired"));
        }
        Ok(())
    }
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    broker_public_key_hex: String,
    evidence_hex: Vec<String>,
    approved_proposal_hex: String,
    target_workload_name: String,
    target_is_critical: bool,
    target_max_action: i32,
    target_incarnation: u64,
    lease_duration_ms: u64,
    certificate: CertificateInput,
    evidence_acquired_boottime_ns: u64,
    evidence_acquired_unix_ns: u64,
}

#[derive(Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct CertificateInput {
    certificate_id: String,
    certificate_hash: String,
    assurance_class: AssuranceInput,
    is_proved: bool,
    is_executable: bool,
    safe_set_empty: bool,
    require_human_override: bool,
    nominal_availability_loss: f64,
    worst_case_outage_prob: f64,
    valid_from_ns: u64,
    valid_until_ns: u64,
    supporting_evidence_digest: String,
}

#[derive(Deserialize, serde::Serialize)]
enum AssuranceInput {
    StructuralBound,
    IntervalOverapproximation,
    BoundedEnumeration,
    CalibratedProbability,
    SampledEstimate,
    ComputeUnknown,
}

impl From<AssuranceInput> for EpistemicAssuranceClass {
    fn from(value: AssuranceInput) -> Self {
        match value {
            AssuranceInput::StructuralBound => Self::StructuralBound,
            AssuranceInput::IntervalOverapproximation => Self::IntervalOverapproximation,
            AssuranceInput::BoundedEnumeration => Self::BoundedEnumeration,
            AssuranceInput::CalibratedProbability => Self::CalibratedProbability,
            AssuranceInput::SampledEstimate => Self::SampledEstimate,
            AssuranceInput::ComputeUnknown => Self::ComputeUnknown,
        }
    }
}

/// Load with current local boot identity and trusted BOOTTIME / wall clocks.
pub fn load(path: &Path) -> io::Result<LiveBasis> {
    let bytes = read_protected_file(path)?;
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map_err(|e| io::Error::new(e.kind(), format!("read current boot identity: {e}")))?
        .trim()
        .to_owned();
    if boot_id.is_empty() {
        return Err(invalid("current boot identity is empty"));
    }
    load_bytes_at(&bytes, &boot_id, boottime_ns()?, unix_ns()?)
}

/// Canonicalize a captured assessor proposal in an independently prepared
/// bundle. The operator supplies all policy facts and both clock coordinates.
pub fn prepare_bundle(bytes: &[u8]) -> io::Result<Vec<u8>> {
    let boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    prepare_bundle_at(bytes, boot_id.trim(), boottime_ns()?, unix_ns()?)
}

fn prepare_bundle_at(
    bytes: &[u8],
    boot_id: &str,
    now_boot: u64,
    now_wall: u64,
) -> io::Result<Vec<u8>> {
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(invalid("basis exceeds 1 MiB"));
    }
    let mut bundle: Bundle = serde_json::from_slice(bytes).map_err(io::Error::other)?;
    let proposal =
        ActionProposalObject::decode(decode_lower_hex(&bundle.approved_proposal_hex)?.as_slice())
            .map_err(|_| invalid("invalid captured proposal protobuf"))?;
    let hash = compute_consequence_certificate_hash(&proposal);
    if proposal.consequence_certificate_hash != hash
        || (!bundle.certificate.certificate_hash.is_empty()
            && bundle.certificate.certificate_hash != hash)
    {
        return Err(invalid("captured or supplied certificate hash differs"));
    }
    let mut frames = bundle
        .evidence_hex
        .iter()
        .map(|frame| decode_lower_hex(frame))
        .collect::<io::Result<Vec<_>>>()?;
    frames.sort();
    let digest = evidence_digest(&frames);
    if !bundle.certificate.supporting_evidence_digest.is_empty()
        && bundle.certificate.supporting_evidence_digest != digest
    {
        return Err(invalid("supplied evidence digest differs"));
    }
    bundle.certificate.certificate_hash = hash;
    bundle.certificate.supporting_evidence_digest = digest;
    bundle.approved_proposal_hex = kargus_common::bytes_to_hex(&proposal.encode_to_vec());
    let canonical = serde_json::to_vec(&bundle).map_err(io::Error::other)?;
    load_bytes_at(&canonical, boot_id, now_boot, now_wall)?;
    Ok(canonical)
}

/// Pure parsing/verification entry point for deterministic tests and offline review.
pub fn load_bytes_at(
    bytes: &[u8],
    current_boot_uuid: &str,
    boot_now_ns: u64,
    unix_now_ns: u64,
) -> io::Result<LiveBasis> {
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(invalid("basis exceeds 1 MiB"));
    }
    let b: Bundle =
        serde_json::from_slice(bytes).map_err(|e| invalid(&format!("invalid basis JSON: {e}")))?;
    if b.schema != "kargus.auth.live-basis.v1"
        || b.evidence_hex.is_empty()
        || b.evidence_hex.len() > MAX_EVIDENCE
    {
        return Err(invalid("unsupported schema or evidence count"));
    }
    if current_boot_uuid.is_empty()
        || b.evidence_acquired_boottime_ns > boot_now_ns
        || b.evidence_acquired_unix_ns > unix_now_ns
    {
        return Err(invalid("invalid paired receiver clock sample"));
    }
    let boot_age = boot_now_ns - b.evidence_acquired_boottime_ns;
    let wall_age = unix_now_ns - b.evidence_acquired_unix_ns;
    if boot_age > MAX_BASIS_AGE_NS
        || wall_age > MAX_BASIS_AGE_NS
        || boot_age.abs_diff(wall_age) > MAX_CLOCK_SKEW_NS
    {
        return Err(invalid("receiver clock pair is stale or inconsistent"));
    }
    let public_bytes = decode_lower_hex(&b.broker_public_key_hex)?;
    let public_bytes: [u8; 32] = public_bytes
        .try_into()
        .map_err(|_| invalid("broker key must be 32 bytes"))?;
    let key = VerifyingKey::from_bytes(&public_bytes)
        .map_err(|_| invalid("invalid broker Ed25519 key"))?;
    let signer_id = blake3::hash(&public_bytes).as_bytes()[..16]
        .iter()
        .map(|v| format!("{v:02x}"))
        .collect::<String>();

    let proposal_bytes = decode_lower_hex(&b.approved_proposal_hex)?;
    let proposal = ActionProposalObject::decode(proposal_bytes.as_slice())
        .map_err(|_| invalid("invalid approved proposal protobuf"))?;
    if proposal.encode_to_vec() != proposal_bytes
        || !proposal.target_challenge_nonce.is_empty()
        || has_unknown_consequence_marker(&proposal)
    {
        return Err(invalid(
            "proposal is noncanonical, challenged, or consequence UNKNOWN",
        ));
    }
    let proposal_action = kargus_common::parse_action_type(proposal.action_type)
        .map_err(|_| invalid("proposal action type is unsupported"))?;
    if !is_supported_m3_basis_action(proposal_action)
        || proposal.target_process.is_none()
        || proposal.supporting_evidence_ids.is_empty()
    {
        return Err(invalid(
            "proposal is outside supported reversible containment basis",
        ));
    }
    if !proposal.target_resource.is_empty()
        && !matches!(
            proposal_action,
            ContainmentActionType::ActionTypeNetworkIsolate
                | ContainmentActionType::ActionTypeNetworkRelease
        )
    {
        return Err(invalid(
            "non-network proposal must not specify target_resource",
        ));
    }
    kargus_common::validate_resource_scope(proposal_action, &proposal.target_resource)
        .map_err(|_| invalid("proposal target_resource scope is invalid"))?;
    let freeze_metadata: Vec<_> = proposal
        .analytical_model_version
        .split(';')
        .filter(|part| part.starts_with("freeze-ms="))
        .collect();
    let lease_metadata: Vec<_> = proposal
        .analytical_model_version
        .split(';')
        .filter(|part| part.starts_with("lease-ms="))
        .collect();
    if !(1..=500).contains(&b.lease_duration_ms) {
        return Err(invalid(
            "proposal lease duration does not match bounded basis lease",
        ));
    }
    let expected_freeze = format!("freeze-ms={}", b.lease_duration_ms);
    let expected_lease = format!("lease-ms={}", b.lease_duration_ms);
    let metadata_matches = match proposal_action {
        ContainmentActionType::ActionTypeCgroupFreeze => {
            freeze_metadata.as_slice() == [expected_freeze.as_str()] && lease_metadata.is_empty()
        }
        _ => {
            (freeze_metadata.as_slice() == [expected_freeze.as_str()] && lease_metadata.is_empty())
                || (lease_metadata.as_slice() == [expected_lease.as_str()]
                    && freeze_metadata.is_empty())
        }
    };
    if !metadata_matches {
        return Err(invalid(
            "proposal freeze lease metadata does not match bounded basis lease",
        ));
    }
    let max_action = kargus_common::parse_action_type(b.target_max_action)
        .map_err(|_| invalid("invalid target enrollment"))?;
    if !is_supported_m3_basis_action(max_action)
        || (proposal_action as u32) > (max_action as u32)
        || b.target_workload_name.trim().is_empty()
        || b.target_incarnation == 0
    {
        return Err(invalid("invalid target enrollment"));
    }
    let target = proposal.target_process.as_ref().expect("checked above");
    if target.host_boot_uuid != current_boot_uuid
        || target.host_pid == 0
        || target.cgroup_uuid.is_empty()
    {
        return Err(invalid("proposal target is not bound to current boot"));
    }
    if proposal.required_target_incarnation != b.target_incarnation {
        return Err(invalid("proposal and target enrollment incarnation differ"));
    }

    let mut evidence_store = InMemoryEvidenceTrustStore::new();
    evidence_store.enroll_signer(signer_id.clone());
    let mut valid_until_boottime_ns = u64::MAX;
    let mut seen_ids = std::collections::HashSet::new();
    let mut signed_frames = Vec::with_capacity(b.evidence_hex.len());
    let approved_ids: std::collections::HashSet<_> =
        proposal.supporting_evidence_ids.iter().cloned().collect();
    if approved_ids.len() != proposal.supporting_evidence_ids.len()
        || approved_ids.len() != b.evidence_hex.len()
    {
        return Err(invalid(
            "proposal evidence references are duplicated or incomplete",
        ));
    }
    for envelope_hex in &b.evidence_hex {
        let raw = decode_lower_hex(envelope_hex)?;
        let envelope = EvidenceObject::decode(raw.as_slice())
            .map_err(|_| invalid("invalid EvidenceObject protobuf"))?;
        if envelope.encode_to_vec() != raw
            || envelope.payload_type != OBSERVATION_PAYLOAD_TYPE
            || envelope.signatures.len() != 1
        {
            return Err(invalid(
                "evidence envelope is noncanonical or has invalid signature set",
            ));
        }
        let sig = &envelope.signatures[0];
        let signature = Signature::from_slice(&sig.sig)
            .map_err(|_| invalid("invalid evidence signature encoding"))?;
        if sig.key_id != signer_id {
            return Err(invalid("evidence signer ID mismatch"));
        }
        key.verify_strict(
            &crate::dsse_pre_authentication_encoding(&envelope.payload_type, &envelope.payload),
            &signature,
        )
        .map_err(|_| invalid("evidence DSSE signature verification failed"))?;
        let event = ObservationEvent::decode(envelope.payload.as_slice())
            .map_err(|_| invalid("invalid signed observation protobuf"))?;
        if event.encode_to_vec() != envelope.payload
            || event.event_id.is_empty()
            || !seen_ids.insert(event.event_id.clone())
        {
            return Err(invalid(
                "observation is noncanonical or event ID duplicated",
            ));
        }
        let (anchor, modality) = event_target(&event)?;
        if anchor != target {
            return Err(invalid(
                "signed observation full process anchor differs from approved target",
            ));
        }
        let temporal = event
            .temporal
            .as_ref()
            .ok_or_else(|| invalid("observation lacks temporal coordinate"))?;
        if !(temporal.event_time_ns <= temporal.observe_time_ns
            && temporal.observe_time_ns <= temporal.receive_time_ns
            && temporal.receive_time_ns <= temporal.process_time_ns
            && temporal.process_time_ns <= boot_now_ns
            && boot_now_ns < temporal.validity_time_ns)
        {
            return Err(invalid(
                "observation temporal coordinate is unordered or expired",
            ));
        }
        if boot_now_ns - temporal.event_time_ns > MAX_BASIS_AGE_NS
            || temporal.validity_time_ns - temporal.event_time_ns > MAX_BASIS_AGE_NS
        {
            return Err(invalid("observation exceeds 60 second live window"));
        }
        valid_until_boottime_ns = valid_until_boottime_ns.min(temporal.validity_time_ns);
        let record = EnrolledEvidenceRecord {
            evidence_id: event.event_id.clone(),
            signer_key_id: signer_id.clone(),
            observation_time_ns: unix_now_ns.saturating_sub(boot_now_ns - temporal.event_time_ns),
            failure_domain: "local-broker".to_owned(),
            modality,
            observed_target_cgroup: Some(anchor.cgroup_uuid.clone()),
            observed_target_pid: Some(anchor.host_pid),
            is_anomalous: false,
            claims_active_threat: false,
        };
        evidence_store.insert_evidence(record);
        signed_frames.push(raw);
    }
    if seen_ids != approved_ids {
        return Err(invalid(
            "proposal evidence IDs do not match verified signed events",
        ));
    }
    if proposal.consequence_certificate_hash != compute_consequence_certificate_hash(&proposal) {
        return Err(invalid(
            "proposal consequence certificate hash is not canonical",
        ));
    }
    signed_frames.sort();
    let digest = evidence_digest(&signed_frames);
    let c = b.certificate;
    let assurance: EpistemicAssuranceClass = c.assurance_class.into();
    let max_availability_impact = crate::PolicyRuleSet::default().max_availability_impact;
    if c.certificate_hash != proposal.consequence_certificate_hash
        || c.certificate_id.is_empty()
        || c.supporting_evidence_digest != digest
        || !c.is_proved
        || !c.is_executable
        || c.safe_set_empty
        || !assurance.is_proved_guarantee()
        || !c.nominal_availability_loss.is_finite()
        || !(0.0..=1.0).contains(&c.nominal_availability_loss)
        || !c.worst_case_outage_prob.is_finite()
        || !(0.0..=1.0).contains(&c.worst_case_outage_prob)
        || c.nominal_availability_loss != proposal.estimated_availability_impact
        || c.worst_case_outage_prob > max_availability_impact
        || c.valid_from_ns > unix_now_ns
        || unix_now_ns >= c.valid_until_ns
        || c.valid_until_ns - unix_now_ns > MAX_BASIS_AGE_NS
    {
        return Err(invalid(
            "certificate is unproved, nonexecutable, expired, unbounded, or mismatched",
        ));
    }
    if proposal.require_human_override != c.require_human_override {
        return Err(invalid(
            "proposal and certificate override requirements differ",
        ));
    }
    let certificate = ConsequenceCertificateRecord {
        certificate_id: c.certificate_id,
        certificate_hash: c.certificate_hash,
        assurance_class: assurance,
        is_proved: c.is_proved,
        is_executable: c.is_executable,
        safe_set_empty: c.safe_set_empty,
        require_human_override: c.require_human_override,
        nominal_availability_loss: c.nominal_availability_loss,
        worst_case_outage_prob: c.worst_case_outage_prob,
        valid_from_ns: c.valid_from_ns,
        valid_until_ns: c.valid_until_ns,
        supporting_evidence_digest: c.supporting_evidence_digest,
    };
    let mut target_registry = InMemoryTargetRegistry::new();
    target_registry.enroll_target(EnrolledTargetRecord {
        host_boot_uuid: target.host_boot_uuid.clone(),
        cgroup_uuid: target.cgroup_uuid.clone(),
        workload_name: b.target_workload_name,
        is_critical_service: b.target_is_critical,
        max_permitted_action: max_action,
        active_incarnation: b.target_incarnation,
    });
    let mut certificate_store = InMemoryCertificateStore::new();
    certificate_store.insert_certificate(certificate);
    Ok(LiveBasis {
        approved_proposal: proposal,
        evidence_store,
        target_registry,
        certificate_store,
        valid_until_boottime_ns,
        lease_duration_ms: b.lease_duration_ms,
        loaded_boot_uuid: current_boot_uuid.to_owned(),
    })
}

fn event_target(event: &ObservationEvent) -> io::Result<(&ProcessAnchor, String)> {
    use observation_event::Payload;
    let (anchor, modality, expected_syscall) = match event
        .payload
        .as_ref()
        .ok_or_else(|| invalid("observation lacks typed payload"))?
    {
        Payload::Exec(v) => (v.anchor.as_ref(), "process_exec", SyscallType::BprmExec),
        Payload::Connect(v) => (
            v.anchor.as_ref(),
            "socket_connect",
            SyscallType::SocketConnect,
        ),
        Payload::File(v) => (v.anchor.as_ref(), "file_open", SyscallType::FileOpen),
        Payload::Lifecycle(v) => (
            v.anchor.as_ref(),
            "process_lifecycle",
            SyscallType::ProcessLifecycle,
        ),
        Payload::Mmap(v) => (v.anchor.as_ref(), "mmap", SyscallType::Mmap),
    };
    if anchor.is_none() {
        return Err(invalid("observation payload lacks process anchor"));
    }
    if event.syscall_type != expected_syscall as i32 {
        return Err(invalid("observation syscall type does not match payload"));
    }
    Ok((anchor.expect("checked above"), modality.to_owned()))
}

// observation.proto is canonical, but not currently generated by kargus-common.
// These local prost types keep this loader bound to the wire contract without changing
// the workspace's shared protobuf build surface.
#[derive(Clone, PartialEq, prost::Message)]
struct ObservationEvent {
    #[prost(string, tag = "1")]
    event_id: String,
    #[prost(message, optional, tag = "2")]
    temporal: Option<TemporalCoordinate>,
    #[prost(enumeration = "SyscallType", tag = "3")]
    syscall_type: i32,
    #[prost(uint64, tag = "4")]
    kernel_sequence: u64,
    #[prost(oneof = "observation_event::Payload", tags = "5, 6, 7, 8, 9")]
    payload: Option<observation_event::Payload>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Payload {
    #[prost(message, tag = "5")]
    Exec(ProcessExecutionEvent),
    #[prost(message, tag = "6")]
    Connect(SocketConnectEvent),
    #[prost(message, tag = "7")]
    File(FileOpenEvent),
    #[prost(message, tag = "8")]
    Lifecycle(ProcessLifecycleEvent),
    #[prost(message, tag = "9")]
    Mmap(MmapMemoryEvent),
}
mod observation_event {
    pub(super) use super::Payload;
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
enum SyscallType {
    Unspecified = 0,
    BprmExec = 1,
    SocketConnect = 2,
    FileOpen = 3,
    ProcessLifecycle = 4,
    Mmap = 5,
}
#[derive(Clone, PartialEq, prost::Message)]
struct ProcessExecutionEvent {
    #[prost(message, optional, tag = "1")]
    anchor: Option<ProcessAnchor>,
    #[prost(string, tag = "2")]
    binary_path: String,
    #[prost(string, repeated, tag = "3")]
    argv: Vec<String>,
    #[prost(uint32, tag = "4")]
    uid: u32,
    #[prost(uint32, tag = "5")]
    gid: u32,
    #[prost(bytes = "vec", tag = "6")]
    sha256_binary: Vec<u8>,
    #[prost(uint32, tag = "7")]
    exec_flags: u32,
    #[prost(bool, tag = "8")]
    traversal_uncertainty: bool,
    #[prost(uint32, tag = "9")]
    parent_pid: u32,
    #[prost(message, optional, tag = "10")]
    parent_anchor: Option<ProcessAnchor>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct SocketConnectEvent {
    #[prost(message, optional, tag = "1")]
    anchor: Option<ProcessAnchor>,
    #[prost(uint32, tag = "2")]
    family: u32,
    #[prost(string, tag = "3")]
    remote_ip: String,
    #[prost(uint32, tag = "4")]
    remote_port: u32,
    #[prost(uint32, tag = "5")]
    protocol: u32,
    #[prost(uint32, tag = "6")]
    connect_flags: u32,
    #[prost(string, tag = "7")]
    unix_path: String,
}
#[derive(Clone, PartialEq, prost::Message)]
struct FileOpenEvent {
    #[prost(message, optional, tag = "1")]
    anchor: Option<ProcessAnchor>,
    #[prost(string, tag = "2")]
    file_path: String,
    #[prost(uint32, tag = "3")]
    open_flags: u32,
    #[prost(uint32, tag = "4")]
    mode: u32,
    #[prost(uint64, tag = "5")]
    inode: u64,
    #[prost(uint64, tag = "6")]
    device_id: u64,
    #[prost(uint32, tag = "7")]
    file_flags: u32,
}
#[derive(Clone, PartialEq, prost::Message)]
struct ProcessLifecycleEvent {
    #[prost(message, optional, tag = "1")]
    anchor: Option<ProcessAnchor>,
    #[prost(uint32, tag = "2")]
    lifecycle_subtype: u32,
    #[prost(uint32, tag = "3")]
    child_pid: u32,
    #[prost(uint32, tag = "4")]
    exit_code: u32,
    #[prost(uint32, tag = "5")]
    new_uid: u32,
    #[prost(uint32, tag = "6")]
    new_gid: u32,
    #[prost(message, optional, tag = "7")]
    child_anchor: Option<ProcessAnchor>,
}
#[derive(Clone, PartialEq, prost::Message)]
struct MmapMemoryEvent {
    #[prost(message, optional, tag = "1")]
    anchor: Option<ProcessAnchor>,
    #[prost(string, tag = "2")]
    backing_path: String,
    #[prost(uint32, tag = "3")]
    prot: u32,
    #[prost(uint32, tag = "4")]
    flags: u32,
    #[prost(uint32, tag = "5")]
    mmap_flags: u32,
    #[prost(uint64, tag = "6")]
    addr: u64,
    #[prost(uint64, tag = "7")]
    len: u64,
}

/// Domain-separated digest over sorted original signed EvidenceObject protobuf bytes.
pub fn evidence_digest(sorted_frames: &[Vec<u8>]) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("K-ARGUS D17 Live Basis Evidence v1");
    for frame in sorted_frames {
        hasher.update(&(frame.len() as u64).to_be_bytes());
        hasher.update(frame);
    }
    format!("blake3:{}", hasher.finalize().to_hex())
}

fn decode_lower_hex(value: &str) -> io::Result<Vec<u8>> {
    if !value.len().is_multiple_of(2)
        || value
            .bytes()
            .any(|c| !c.is_ascii_digit() && !(b'a'..=b'f').contains(&c))
    {
        return Err(invalid("hex must be even-length lowercase"));
    }
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).map_err(|_| invalid("invalid hex")))
        .collect()
}

fn read_protected_file(path: &Path) -> io::Result<Vec<u8>> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    if !path.is_absolute() {
        return Err(invalid("basis path must be absolute"));
    }
    if path.components().any(|c| {
        matches!(
            c,
            std::path::Component::CurDir | std::path::Component::ParentDir
        )
    }) {
        return Err(invalid("basis path must not contain dot components"));
    }
    let uid = unsafe { libc::geteuid() };
    let mut cursor = Some(path);
    while let Some(p) = cursor {
        let md = fs::symlink_metadata(p)?;
        if md.file_type().is_symlink() {
            return Err(invalid("symlink in basis path"));
        }
        if p != path
            && (!md.is_dir() || (md.uid() != 0 && md.uid() != uid) || md.mode() & 0o022 != 0)
        {
            return Err(invalid("basis ancestor directory is not protected"));
        }
        cursor = p.parent();
    }
    let before = fs::symlink_metadata(path)?;
    if !before.is_file()
        || (before.uid() != 0 && before.uid() != uid)
        || before.mode() & 0o022 != 0
        || before.len() > MAX_BUNDLE_BYTES
    {
        return Err(invalid(
            "basis must be owner/root-owned regular file <=1 MiB without group/world write",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    let opened = file.metadata()?;
    if opened.dev() != before.dev()
        || opened.ino() != before.ino()
        || !opened.is_file()
        || (opened.uid() != 0 && opened.uid() != uid)
        || opened.mode() & 0o022 != 0
        || opened.len() > MAX_BUNDLE_BYTES
    {
        return Err(invalid("basis changed while opening"));
    }
    let mut bytes = Vec::with_capacity(opened.len() as usize);
    file.take(MAX_BUNDLE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(invalid("basis exceeds 1 MiB"));
    }
    Ok(bytes)
}

fn boottime_ns() -> io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
            return Err(io::Error::last_os_error());
        }
        return Ok((ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64));
    }
    #[cfg(not(target_os = "linux"))]
    Err(invalid("live basis requires Linux BOOTTIME"))
}

fn unix_ns() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_nanos().min(u64::MAX as u128) as u64)
        .map_err(|_| invalid("wall clock predates Unix epoch"))
}

fn is_supported_m3_basis_action(action: ContainmentActionType) -> bool {
    matches!(
        action,
        ContainmentActionType::ActionTypeCgroupFreeze
            | ContainmentActionType::ActionTypeCgroupThaw
            | ContainmentActionType::ActionTypeBpfLsmBlock
            | ContainmentActionType::ActionTypeBpfLsmRelease
            | ContainmentActionType::ActionTypeNetworkIsolate
            | ContainmentActionType::ActionTypeNetworkRelease
    )
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use observation_event::Payload;

    const NOW: u64 = 90_000_000_000;
    const WALL: u64 = 1_800_000_000_000_000_000;

    fn hx(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn fixture() -> (serde_json::Value, SigningKey) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey = signing.verifying_key().to_bytes();
        let signer = blake3::hash(&pubkey).as_bytes()[..16]
            .iter()
            .map(|v| format!("{v:02x}"))
            .collect::<String>();
        let anchor = ProcessAnchor {
            host_boot_uuid: "boot-test".into(),
            cgroup_uuid: "cgroup-1".into(),
            pidfd_birth_nsec: 5,
            host_pid: 100,
            mnt_ns_id: 9,
        };
        let event = ObservationEvent {
            event_id: "event-1".into(),
            temporal: Some(TemporalCoordinate {
                event_time_ns: NOW - 2_000_000_000,
                observe_time_ns: NOW - 1_900_000_000,
                receive_time_ns: NOW - 1_800_000_000,
                process_time_ns: NOW - 1_700_000_000,
                validity_time_ns: NOW + 2_000_000_000,
                clock_dispersion_ns: 100,
            }),
            syscall_type: SyscallType::BprmExec as i32,
            kernel_sequence: 1,
            payload: Some(Payload::Exec(ProcessExecutionEvent {
                anchor: Some(anchor.clone()),
                binary_path: "/bin/demo".into(),
                argv: vec![],
                uid: 1000,
                gid: 1000,
                sha256_binary: vec![],
                exec_flags: 0,
                traversal_uncertainty: false,
                parent_pid: 1,
                parent_anchor: None,
            })),
        };
        let payload = event.encode_to_vec();
        let signature = signing.sign(&crate::dsse_pre_authentication_encoding(
            OBSERVATION_PAYLOAD_TYPE,
            &payload,
        ));
        let envelope = EvidenceObject {
            payload_type: OBSERVATION_PAYLOAD_TYPE.into(),
            payload,
            signatures: vec![kargus_common::SignatureEntry {
                key_id: signer,
                sig: signature.to_bytes().to_vec(),
            }],
        };
        let envelope = envelope.encode_to_vec();
        let mut proposal = ActionProposalObject {
            proposal_id: "proposal-1".into(),
            target_process: Some(anchor),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            estimated_availability_impact: 0.1,
            estimated_security_benefit: 0.8,
            supporting_evidence_ids: vec!["event-1".into()],
            consequence_certificate_hash: String::new(),
            proposal_time_ns: NOW - 2_000_000_000,
            analytical_model_version: "T1-v2.1.0;freeze-ms=100".into(),
            target_resource: String::new(),
            target_challenge_nonce: vec![],
            required_target_incarnation: 1,
            require_human_override: false,
        };
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        let cert_hash = proposal.consequence_certificate_hash.clone();
        let digest = evidence_digest(std::slice::from_ref(&envelope));
        let json = serde_json::json!({
            "schema":"kargus.auth.live-basis.v1", "broker_public_key_hex":hx(&pubkey), "evidence_hex":[hx(&envelope)],
            "approved_proposal_hex":hx(&proposal.encode_to_vec()), "target_workload_name":"demo", "target_is_critical":false,
            "target_max_action":1, "target_incarnation":1, "lease_duration_ms":100,
            "certificate": {"certificate_id":"cert-1", "certificate_hash":cert_hash, "assurance_class":"StructuralBound",
                "is_proved":true, "is_executable":true, "safe_set_empty":false, "require_human_override":false,
                "nominal_availability_loss":0.1, "worst_case_outage_prob":0.1, "valid_from_ns":WALL-1_000_000_000,
                "valid_until_ns":WALL+30_000_000_000, "supporting_evidence_digest":digest},
            "evidence_acquired_boottime_ns":NOW-100_000_000, "evidence_acquired_unix_ns":WALL-100_000_000
        });
        (json, signing)
    }

    fn load_json(v: &serde_json::Value) -> io::Result<LiveBasis> {
        load_bytes_at(&serde_json::to_vec(v).unwrap(), "boot-test", NOW, WALL)
    }

    #[test]
    fn encoder_preserves_assessor_semantics_and_requires_matching_hash() {
        let (mut value, _) = fixture();
        let basis = load_json(&value).unwrap();
        let mut wire = basis.approved_proposal.encode_to_vec();
        // The C++ serializer includes explicit defaults. Proto3 canonicalization omits them.
        wire.extend_from_slice(&[0x52, 0x00]);
        value["approved_proposal_hex"] = hx(&wire).into();
        value["certificate"]["certificate_hash"] = "".into();
        value["certificate"]["supporting_evidence_digest"] = "".into();
        let input = serde_json::to_vec(&value).unwrap();
        let output = prepare_bundle_at(&input, "boot-test", NOW, WALL).unwrap();
        let prepared = load_bytes_at(&output, "boot-test", NOW, WALL).unwrap();
        assert_eq!(prepared.approved_proposal, basis.approved_proposal);
        value["certificate"]["certificate_hash"] = "forged".into();
        assert!(
            prepare_bundle_at(&serde_json::to_vec(&value).unwrap(), "boot-test", NOW, WALL)
                .is_err()
        );
    }

    #[test]
    fn accepts_signed_live_basis_and_only_exact_prechallenge_proposal() {
        let (v, _) = fixture();
        let basis = load_json(&v).unwrap();
        basis
            .verify_proposal_at(&basis.approved_proposal, NOW)
            .unwrap();
        let last_safe = basis.valid_until_boottime_ns - basis.lease_duration_ms * 1_000_000 - 1;
        assert!(basis
            .verify_proposal_at(&basis.approved_proposal, last_safe)
            .is_ok());
        assert!(basis
            .verify_proposal_at(&basis.approved_proposal, last_safe + 1)
            .is_err());
        let mut changed = basis.approved_proposal.clone();
        changed.estimated_security_benefit = 0.9;
        assert!(basis.verify_proposal_at(&changed, NOW).is_err());
    }

    #[test]
    fn rejects_tampering_forgery_expiry_unknown_and_target_mismatch() {
        let (base, signing) = fixture();
        let mut tampered = base.clone();
        let mut envelope = decode_lower_hex(tampered["evidence_hex"][0].as_str().unwrap()).unwrap();
        envelope[5] ^= 1;
        tampered["evidence_hex"][0] = hx(&envelope).into();
        assert!(load_json(&tampered).is_err());

        let mut forged = base.clone();
        let env = EvidenceObject::decode(
            decode_lower_hex(forged["evidence_hex"][0].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let bad = SigningKey::from_bytes(&[8u8; 32]).sign(
            &crate::dsse_pre_authentication_encoding(&env.payload_type, &env.payload),
        );
        let forged_env = EvidenceObject {
            signatures: vec![kargus_common::SignatureEntry {
                key_id: env.signatures[0].key_id.clone(),
                sig: bad.to_bytes().to_vec(),
            }],
            ..env
        };
        forged["evidence_hex"][0] = hx(&forged_env.encode_to_vec()).into();
        assert!(load_json(&forged).is_err());

        let (mut stale, _) = fixture();
        stale["evidence_acquired_boottime_ns"] = (NOW - MAX_BASIS_AGE_NS - 1).into();
        stale["evidence_acquired_unix_ns"] = (WALL - MAX_BASIS_AGE_NS - 1).into();
        assert!(load_json(&stale).is_err());

        let (mut unknown, _) = fixture();
        let p = ActionProposalObject::decode(
            decode_lower_hex(unknown["approved_proposal_hex"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let mut p = p;
        p.analytical_model_version.push_str(";consequence=UNKNOWN");
        unknown["approved_proposal_hex"] = hx(&p.encode_to_vec()).into();
        assert!(load_json(&unknown).is_err());

        let (mut mismatched, _) = fixture();
        let mut env = EvidenceObject::decode(
            decode_lower_hex(mismatched["evidence_hex"][0].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        let mut event = ObservationEvent::decode(env.payload.as_slice()).unwrap();
        if let Some(Payload::Exec(exec)) = &mut event.payload {
            exec.anchor.as_mut().unwrap().cgroup_uuid = "other".into();
        }
        env.payload = event.encode_to_vec();
        env.signatures = vec![kargus_common::SignatureEntry {
            key_id: env.signatures[0].key_id.clone(),
            sig: signing
                .sign(&crate::dsse_pre_authentication_encoding(
                    &env.payload_type,
                    &env.payload,
                ))
                .to_bytes()
                .to_vec(),
        }];
        mismatched["evidence_hex"][0] = hx(&env.encode_to_vec()).into();
        assert!(load_json(&mismatched).is_err());
    }

    #[test]
    fn rejects_duplicate_references_and_changed_certificate_digest() {
        let (mut duplicate, _) = fixture();
        let mut proposal = ActionProposalObject::decode(
            decode_lower_hex(duplicate["approved_proposal_hex"].as_str().unwrap())
                .unwrap()
                .as_slice(),
        )
        .unwrap();
        proposal.supporting_evidence_ids.push("event-1".into());
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        duplicate["approved_proposal_hex"] = hx(&proposal.encode_to_vec()).into();
        assert!(load_json(&duplicate).is_err());

        let (mut changed_cert, _) = fixture();
        changed_cert["certificate"]["supporting_evidence_digest"] = "blake3:00".into();
        assert!(load_json(&changed_cert).is_err());
    }

    #[test]
    fn rejects_unbounded_lease_and_mismatched_model_metadata() {
        let (mut too_long, _) = fixture();
        too_long["lease_duration_ms"] = 501.into();
        assert!(load_json(&too_long).is_err());

        let (mut mismatch, _) = fixture();
        mismatch["lease_duration_ms"] = 200.into();
        assert!(load_json(&mismatch).is_err());
    }

    #[test]
    fn supports_all_m3_reversible_actions_and_enforces_ceilings_and_scope() {
        use crate::policy::TargetEnrollmentRegistry;
        fn make_action_bundle(
            action: ContainmentActionType,
            max_action: ContainmentActionType,
            target_resource: &str,
            model_version: &str,
        ) -> serde_json::Value {
            let (mut base, _) = fixture();
            let mut proposal = ActionProposalObject::decode(
                decode_lower_hex(base["approved_proposal_hex"].as_str().unwrap())
                    .unwrap()
                    .as_slice(),
            )
            .unwrap();
            proposal.action_type = action as i32;
            proposal.target_resource = target_resource.to_owned();
            proposal.analytical_model_version = model_version.to_owned();
            proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
            base["approved_proposal_hex"] = hx(&proposal.encode_to_vec()).into();
            base["target_max_action"] = (max_action as i32).into();
            base["certificate"]["certificate_hash"] =
                proposal.consequence_certificate_hash.clone().into();
            base
        }

        let supported = [
            (
                ContainmentActionType::ActionTypeCgroupFreeze,
                ContainmentActionType::ActionTypeCgroupFreeze,
                "",
                "T1-v2.1.0;freeze-ms=100",
            ),
            (
                ContainmentActionType::ActionTypeCgroupThaw,
                ContainmentActionType::ActionTypeCgroupThaw,
                "",
                "T1-v2.1.0;lease-ms=100",
            ),
            (
                ContainmentActionType::ActionTypeBpfLsmBlock,
                ContainmentActionType::ActionTypeBpfLsmBlock,
                "",
                "T1-v2.1.0;lease-ms=100",
            ),
            (
                ContainmentActionType::ActionTypeBpfLsmRelease,
                ContainmentActionType::ActionTypeBpfLsmRelease,
                "",
                "T1-v2.1.0;freeze-ms=100",
            ),
            (
                ContainmentActionType::ActionTypeNetworkIsolate,
                ContainmentActionType::ActionTypeNetworkIsolate,
                "",
                "T1-v2.1.0;lease-ms=100",
            ),
            (
                ContainmentActionType::ActionTypeNetworkRelease,
                ContainmentActionType::ActionTypeNetworkRelease,
                "",
                "T1-v2.1.0;lease-ms=100",
            ),
        ];
        for (action, max_action, resource, model) in supported {
            let mut bundle = make_action_bundle(action, max_action, resource, model);
            let basis = load_json(&bundle).expect("supported M3 action must load");
            assert_eq!(basis.approved_proposal.action_type, action as i32);
            let enrolled = basis
                .target_registry
                .lookup_target("boot-test", "cgroup-1")
                .expect("target enrolled");
            assert_eq!(enrolled.max_permitted_action, max_action);

            // prepare_bundle_at must also preserve and accept each M3 action.
            bundle["certificate"]["certificate_hash"] = "".into();
            bundle["certificate"]["supporting_evidence_digest"] = "".into();
            let prepared = prepare_bundle_at(
                &serde_json::to_vec(&bundle).unwrap(),
                "boot-test",
                NOW,
                WALL,
            )
            .expect("prepare_bundle_at must succeed for M3 action");
            assert!(load_bytes_at(&prepared, "boot-test", NOW, WALL).is_ok());
        }

        // Proposal exceeding target_max_action must fail closed.
        let exceeds = make_action_bundle(
            ContainmentActionType::ActionTypeBpfLsmBlock,
            ContainmentActionType::ActionTypeCgroupFreeze,
            "",
            "T1-v2.1.0;lease-ms=100",
        );
        assert!(load_json(&exceeds).is_err());

        // Destructive / non-M3 actions must still fail closed.
        for forbidden in [
            ContainmentActionType::ActionTypeProcessTerminate,
            ContainmentActionType::ActionTypeNodeDrain,
            ContainmentActionType::ActionTypeSafeHold,
        ] {
            let bad = make_action_bundle(forbidden, forbidden, "", "T1-v2.1.0;lease-ms=100");
            assert!(load_json(&bad).is_err());
        }

        // Wildcard network release or non-empty target_resource for BPF must fail closed.
        let wildcard = make_action_bundle(
            ContainmentActionType::ActionTypeNetworkRelease,
            ContainmentActionType::ActionTypeNetworkRelease,
            "0.0.0.0/0",
            "T1-v2.1.0;lease-ms=100",
        );
        assert!(load_json(&wildcard).is_err());
        let bad_bpf_scope = make_action_bundle(
            ContainmentActionType::ActionTypeBpfLsmBlock,
            ContainmentActionType::ActionTypeBpfLsmBlock,
            "198.51.100.0/24",
            "T1-v2.1.0;lease-ms=100",
        );
        assert!(load_json(&bad_bpf_scope).is_err());
    }
}
