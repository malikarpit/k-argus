//! # policy.rs
//! Declarative Policy Evaluator for Zone 3A Policy Authority.
//! Evaluates incoming ActionProposalObject (O4) against security rules and consequence certificates (INV-AUTH-03, INV-AUTH-09).

use kargus_common::{
    parse_cgroup_id, parse_uuid_to_bytes, ActionProposalObject, ContainmentActionType,
};
use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyEvaluationError {
    #[error(
        "proposal consequence model is explicitly UNKNOWN; authority cannot certify or mint it"
    )]
    IncompleteConsequenceModel,
    #[error("proposal missing required consequence certificate hash (INV-AUTH-09)")]
    MissingConsequenceCertificate,
    #[error("consequence certificate hash is malformed, synthetic, or invalid format (R-02)")]
    InvalidConsequenceCertificateFormat,
    #[error("consequence certificate digest does not match proposal target and consequence fields (R-02)")]
    ConsequenceCertificateMismatch,
    #[error(
        "proposal requires explicit human override or hits critical service (INV-ACT-10, R-02)"
    )]
    HumanApprovalRequired,
    #[error("proposal missing required target process anchor (INV-AUTH-06)")]
    MissingTargetProcess,
    #[error("proposal target has an invalid host boot UUID or numeric cgroup-v2 ID")]
    InvalidTargetAnchor,
    #[error("proposal action type is unspecified")]
    UnspecifiedActionType,
    #[error("destructive action requires human approval quorum (INV-AUTH-17)")]
    DestructiveActionForbidden,
    #[error("availability impact {0} exceeds policy threshold {1}")]
    ExcessiveAvailabilityImpact(String, String),
    #[error("security benefit {0} below required threshold {1}")]
    InsufficientSecurityBenefit(String, String),
    #[error("proposal timestamp is zero or invalid")]
    InvalidTimestamp,
    #[error(
        "resource scope is unsupported, non-canonical, or overlaps protected management space"
    )]
    InvalidResourceScope,
    #[error("autonomous network rule release is disabled by local policy")]
    NetworkReleaseDisabled,
    #[error("autonomous BPF denial release is disabled by local policy")]
    BpfReleaseDisabled,
    #[error("proposal impact or benefit score is NaN, infinite, or out of [0.0, 1.0] bounds")]
    InvalidScoreBounds,

    // C09-B01 Independent Proposal Basis Validation variants:
    #[error("proposal cites supporting evidence {0} that is not enrolled in authority store (INV-AUTH-22)")]
    UnenrolledEvidence(String),
    #[error("evidence signer {0} is not enrolled in authority trust store (INV-AUTH-23)")]
    UnenrolledSigner(String),
    #[error("evidence signer {0} is revoked in authority trust store (INV-AUTH-22)")]
    RevokedSignerKey(String),
    #[error("supporting evidence {0} is stale (age exceeds max allowed lease) (INV-AUTH-08)")]
    StaleEvidence(String),
    #[error("supporting evidence contains mutually contradictory observations: {0}")]
    ContradictoryEvidence(String),
    #[error("supporting evidence failure diversity {0} below required minimum {1}")]
    InsufficientEvidenceDiversity(usize, usize),
    #[error("consequence certificate {0} is not enrolled or verified in authority store")]
    UnenrolledCertificate(String),
    #[error("consequence certificate validity lease has expired")]
    CertificateExpired,
    #[error(
        "consequence certificate indicates infeasible empty safe set; action is non-executable"
    )]
    InfeasibleSafeSet,
    #[error(
        "epistemic assurance class {0:?} is unproved; cannot authorize autonomous containment"
    )]
    UnsupportedConsequenceClass(EpistemicAssuranceClass),
    #[error("target process {0} is not enrolled in local authority registry")]
    TargetNotEnrolled(String),
    #[error("target process {0} is a critical service; autonomous containment vetoed by local policy (INV-ACT-10)")]
    CriticalTargetVeto(String),
    #[error("target incarnation {0} is stale compared to active incarnation {1}")]
    StaleTargetIncarnation(u64, u64),
    #[error("proposed action exceeds target maximum permitted action ceiling")]
    ActionExceedsTargetCeiling,
    #[error("proposal supporting evidence count {0} exceeds maximum lookup budget {1} (anti-DoS)")]
    ExcessiveEvidenceCount(usize, usize),
    #[error("proposal contains empty supporting evidence basis; autonomous containment requires verified evidence")]
    EmptyEvidenceBasis,
    #[error("independent proposal basis validation requires trust store '{0}' to be populated (INV-AUTH-22)")]
    MissingTrustStore(String),
}

/// Returns whether the proposal explicitly declares that its consequence
/// model is unavailable. This marker is part of the versioned proposal model
/// string so older valid model versions remain compatible.
pub fn has_unknown_consequence_marker(proposal: &ActionProposalObject) -> bool {
    proposal
        .analytical_model_version
        .split(';')
        .any(|marker| marker == "consequence=UNKNOWN")
}

/// Epistemic assurance class of consequence evaluation (C08-B03, C08-B04, C09-B01).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum EpistemicAssuranceClass {
    StructuralBound = 0,
    IntervalOverapproximation = 1,
    BoundedEnumeration = 2,
    CalibratedProbability = 3,
    SampledEstimate = 4,
    ComputeUnknown = 5,
}

impl EpistemicAssuranceClass {
    /// True if and only if the assurance class represents a formally proved mathematical bound (C08-B03/B04).
    #[inline]
    pub fn is_proved_guarantee(&self) -> bool {
        matches!(
            self,
            EpistemicAssuranceClass::StructuralBound
                | EpistemicAssuranceClass::IntervalOverapproximation
                | EpistemicAssuranceClass::BoundedEnumeration
        )
    }
}

/// Enrolled evidence record verified and indexed by Authority (Zone 3A).
/// Prevents unauthenticated, unverified or fabricated claims from acting as proposal basis (INV-AUTH-22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledEvidenceRecord {
    pub evidence_id: String,
    pub signer_key_id: String,
    pub observation_time_ns: u64,
    pub failure_domain: String,
    pub modality: String,
    pub observed_target_cgroup: Option<String>,
    pub observed_target_pid: Option<u32>,
    pub is_anomalous: bool,
    pub claims_active_threat: bool,
}

/// Authority's view of verified evidence.
pub trait EvidenceTrustStore: Send + Sync + std::fmt::Debug {
    fn lookup_evidence(&self, evidence_id: &str) -> Option<EnrolledEvidenceRecord>;
    fn is_signer_enrolled(&self, signer_key_id: &str) -> bool;
    fn is_signer_revoked(&self, signer_key_id: &str) -> bool;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryEvidenceTrustStore {
    evidence: HashMap<String, EnrolledEvidenceRecord>,
    enrolled_signers: HashSet<String>,
    revoked_signers: HashSet<String>,
}

impl InMemoryEvidenceTrustStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_evidence(&mut self, record: EnrolledEvidenceRecord) {
        self.evidence.insert(record.evidence_id.clone(), record);
    }

    pub fn enroll_signer(&mut self, signer_key_id: impl Into<String>) {
        let key = signer_key_id.into();
        self.revoked_signers.remove(&key);
        self.enrolled_signers.insert(key);
    }

    pub fn revoke_signer(&mut self, signer_key_id: impl Into<String>) {
        let key = signer_key_id.into();
        self.enrolled_signers.remove(&key);
        self.revoked_signers.insert(key);
    }
}

impl EvidenceTrustStore for InMemoryEvidenceTrustStore {
    fn lookup_evidence(&self, evidence_id: &str) -> Option<EnrolledEvidenceRecord> {
        self.evidence.get(evidence_id).cloned()
    }

    fn is_signer_enrolled(&self, signer_key_id: &str) -> bool {
        self.enrolled_signers.contains(signer_key_id)
    }

    fn is_signer_revoked(&self, signer_key_id: &str) -> bool {
        self.revoked_signers.contains(signer_key_id)
    }
}

/// Target workload enrolled in local authority jurisdiction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrolledTargetRecord {
    pub host_boot_uuid: String,
    pub cgroup_uuid: String,
    pub workload_name: String,
    pub is_critical_service: bool,
    pub max_permitted_action: ContainmentActionType,
    pub active_incarnation: u64,
}

pub trait TargetEnrollmentRegistry: Send + Sync + std::fmt::Debug {
    fn lookup_target(
        &self,
        host_boot_uuid: &str,
        cgroup_uuid: &str,
    ) -> Option<EnrolledTargetRecord>;
    fn is_critical_target(&self, host_boot_uuid: &str, cgroup_uuid: &str, host_pid: u32) -> bool;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryTargetRegistry {
    targets: HashMap<(String, String), EnrolledTargetRecord>,
    critical_pids: HashSet<u32>,
    critical_cgroups: HashSet<String>,
}

impl InMemoryTargetRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn enroll_target(&mut self, target: EnrolledTargetRecord) {
        let key = (target.host_boot_uuid.clone(), target.cgroup_uuid.clone());
        if target.is_critical_service {
            self.critical_cgroups.insert(target.cgroup_uuid.clone());
        }
        self.targets.insert(key, target);
    }

    pub fn mark_critical_pid(&mut self, pid: u32) {
        self.critical_pids.insert(pid);
    }

    pub fn mark_critical_cgroup(&mut self, cgroup_uuid: impl Into<String>) {
        self.critical_cgroups.insert(cgroup_uuid.into());
    }
}

impl TargetEnrollmentRegistry for InMemoryTargetRegistry {
    fn lookup_target(
        &self,
        host_boot_uuid: &str,
        cgroup_uuid: &str,
    ) -> Option<EnrolledTargetRecord> {
        self.targets
            .get(&(host_boot_uuid.to_string(), cgroup_uuid.to_string()))
            .cloned()
    }

    fn is_critical_target(&self, host_boot_uuid: &str, cgroup_uuid: &str, host_pid: u32) -> bool {
        if host_pid == 1 || self.critical_pids.contains(&host_pid) {
            return true;
        }
        if self.critical_cgroups.contains(cgroup_uuid) {
            return true;
        }
        if let Some(target) = self.lookup_target(host_boot_uuid, cgroup_uuid) {
            return target.is_critical_service;
        }
        false
    }
}

/// Consequence Certificate record tracked by Authority.
#[derive(Debug, Clone, PartialEq)]
pub struct ConsequenceCertificateRecord {
    pub certificate_id: String,
    pub certificate_hash: String,
    pub assurance_class: EpistemicAssuranceClass,
    pub is_proved: bool,
    pub is_executable: bool,
    pub safe_set_empty: bool,
    pub require_human_override: bool,
    pub nominal_availability_loss: f64,
    pub worst_case_outage_prob: f64,
    pub valid_from_ns: u64,
    pub valid_until_ns: u64,
    pub supporting_evidence_digest: String,
}

pub trait CertificateStore: Send + Sync + std::fmt::Debug {
    fn lookup_certificate(&self, cert_hash: &str) -> Option<ConsequenceCertificateRecord>;
}

#[derive(Debug, Clone, Default)]
pub struct InMemoryCertificateStore {
    certs: HashMap<String, ConsequenceCertificateRecord>,
}

impl InMemoryCertificateStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert_certificate(&mut self, cert: ConsequenceCertificateRecord) {
        self.certs.insert(cert.certificate_hash.clone(), cert);
    }
}

impl CertificateStore for InMemoryCertificateStore {
    fn lookup_certificate(&self, cert_hash: &str) -> Option<ConsequenceCertificateRecord> {
        self.certs.get(cert_hash).cloned()
    }
}

/// A request-local view of an independently enrolled certificate after the
/// authority has validated its original proposal and obtained a fresh target nonce.
#[derive(Debug)]
struct ChallengeBoundCertificateStore {
    original: Arc<dyn CertificateStore>,
    original_hash: String,
    challenged_hash: String,
}

impl CertificateStore for ChallengeBoundCertificateStore {
    fn lookup_certificate(&self, hash: &str) -> Option<ConsequenceCertificateRecord> {
        if hash != self.challenged_hash {
            return self.original.lookup_certificate(hash);
        }
        let mut record = self.original.lookup_certificate(&self.original_hash)?;
        record.certificate_hash = self.challenged_hash.clone();
        Some(record)
    }
}

#[derive(Debug, Clone)]
pub struct PolicyRuleSet {
    pub max_availability_impact: f64,
    pub min_security_benefit: f64,
    pub allow_autonomous_freeze: bool,
    pub allow_autonomous_thaw: bool,
    pub allow_autonomous_network_release: bool,
    pub allow_autonomous_bpf_release: bool,
    pub allow_autonomous_lsm_block: bool,
    pub allow_management_plane_override: bool,
    pub min_policy_epoch: u64,
    pub current_topology_epoch: u64,
    pub enforce_strict_certificate_binding: bool,
    pub enforce_independent_basis_validation: bool,
    pub max_supporting_evidence_count: usize,
    pub min_effective_failure_domains: usize,
    pub max_evidence_age_ns: u64,
    pub require_proved_guarantee_for_autonomous: bool,
    pub default_evidence_trust_domain: String,
}

impl Default for PolicyRuleSet {
    fn default() -> Self {
        Self {
            max_availability_impact: 0.20, // Max 20% SLA loss permitted autonomously
            min_security_benefit: 0.70,    // Min 70% threat reduction required
            allow_autonomous_freeze: true,
            allow_autonomous_thaw: true,
            // Recovery remains capability-gated and exact-scope; disabling it
            // by default would strand declarative state after a signed repair.
            allow_autonomous_network_release: true,
            allow_autonomous_bpf_release: true,
            allow_autonomous_lsm_block: true,
            allow_management_plane_override: false,
            min_policy_epoch: 1,
            current_topology_epoch: 1,
            enforce_strict_certificate_binding: false,
            enforce_independent_basis_validation: false,
            max_supporting_evidence_count: 16,
            min_effective_failure_domains: 1,
            max_evidence_age_ns: 60_000_000_000, // 60 seconds
            require_proved_guarantee_for_autonomous: true,
            default_evidence_trust_domain: "spiffe://kargus.local".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct PolicyEngine {
    rules: PolicyRuleSet,
    evidence_store: Option<Arc<dyn EvidenceTrustStore>>,
    target_registry: Option<Arc<dyn TargetEnrollmentRegistry>>,
    certificate_store: Option<Arc<dyn CertificateStore>>,
}

impl PolicyEngine {
    /// Validate the complete pre-challenge basis before binding one fresh target
    /// nonce. The derived certificate view is local to this exact challenged hash.
    pub fn bind_target_challenge(
        &self,
        proposal: &ActionProposalObject,
        nonce: &[u8],
        current_wall_time_unix_ns: u64,
    ) -> Result<(Self, ActionProposalObject), PolicyEvaluationError> {
        if !proposal.target_challenge_nonce.is_empty()
            || nonce.len() != 16
            || nonce.iter().all(|v| *v == 0)
        {
            return Err(PolicyEvaluationError::ConsequenceCertificateMismatch);
        }
        self.evaluate_at(proposal, current_wall_time_unix_ns)?;
        let mut challenged = proposal.clone();
        challenged.target_challenge_nonce = nonce.to_vec();
        challenged.consequence_certificate_hash = compute_consequence_certificate_hash(&challenged);
        let mut derived = self.clone();
        if let Some(store) = &self.certificate_store {
            derived.certificate_store = Some(Arc::new(ChallengeBoundCertificateStore {
                original: Arc::clone(store),
                original_hash: proposal.consequence_certificate_hash.clone(),
                challenged_hash: challenged.consequence_certificate_hash.clone(),
            }));
        }
        derived.evaluate_at(&challenged, current_wall_time_unix_ns)?;
        Ok((derived, challenged))
    }

    pub fn new(rules: PolicyRuleSet) -> Self {
        Self {
            rules,
            evidence_store: None,
            target_registry: None,
            certificate_store: None,
        }
    }

    pub fn with_stores(
        mut self,
        evidence_store: Option<Arc<dyn EvidenceTrustStore>>,
        target_registry: Option<Arc<dyn TargetEnrollmentRegistry>>,
        certificate_store: Option<Arc<dyn CertificateStore>>,
    ) -> Self {
        self.evidence_store = evidence_store;
        self.target_registry = target_registry;
        self.certificate_store = certificate_store;
        self.rules.enforce_independent_basis_validation = true;
        self
    }

    pub fn with_evidence_store(mut self, store: Arc<dyn EvidenceTrustStore>) -> Self {
        self.evidence_store = Some(store);
        self
    }

    pub fn with_target_registry(mut self, registry: Arc<dyn TargetEnrollmentRegistry>) -> Self {
        self.target_registry = Some(registry);
        self
    }

    pub fn with_certificate_store(mut self, store: Arc<dyn CertificateStore>) -> Self {
        self.certificate_store = Some(store);
        self
    }

    pub fn set_evidence_store(&mut self, store: Arc<dyn EvidenceTrustStore>) {
        self.evidence_store = Some(store);
    }

    pub fn set_target_registry(&mut self, registry: Arc<dyn TargetEnrollmentRegistry>) {
        self.target_registry = Some(registry);
    }

    pub fn set_certificate_store(&mut self, store: Arc<dyn CertificateStore>) {
        self.certificate_store = Some(store);
    }

    /// Evaluates an ActionProposalObject (O4) and determines if a capability token can be minted.
    pub fn evaluate(&self, proposal: &ActionProposalObject) -> Result<(), PolicyEvaluationError> {
        self.evaluate_at(proposal, 0)
    }

    /// Evaluates an ActionProposalObject (O4) with wall-clock time context for freshness checks.
    pub fn evaluate_at(
        &self,
        proposal: &ActionProposalObject,
        current_wall_time_unix_ns: u64,
    ) -> Result<(), PolicyEvaluationError> {
        // This is an authority boundary, not an operator-overridable policy
        // preference. A digest over default-valued fields cannot supply a
        // consequence model that the assessor explicitly says is UNKNOWN.
        if has_unknown_consequence_marker(proposal) {
            return Err(PolicyEvaluationError::IncompleteConsequenceModel);
        }
        if proposal.proposal_time_ns == 0 {
            return Err(PolicyEvaluationError::InvalidTimestamp);
        }

        // 1. Mandatory Consequence Certificate check (INV-AUTH-09, R-02)
        let cert_hash = proposal.consequence_certificate_hash.trim();
        if cert_hash.is_empty() {
            return Err(PolicyEvaluationError::MissingConsequenceCertificate);
        }

        // Validate format: must be valid 64-hex-char digest or prefixed (blake3: / sha256:)
        let hex_slice = if let Some(stripped) = cert_hash.strip_prefix("blake3:") {
            stripped
        } else if let Some(stripped) = cert_hash.strip_prefix("sha256:") {
            stripped
        } else {
            cert_hash
        };
        if hex_slice.len() != 64 || !hex_slice.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(PolicyEvaluationError::InvalidConsequenceCertificateFormat);
        }

        // Reject synthetic or trivial placeholders (R-02)
        if cert_hash == format!("blake3:{}", proposal.proposal_id)
            || cert_hash == proposal.proposal_id
            || cert_hash.contains("dummy")
            || cert_hash.contains("test")
        {
            return Err(PolicyEvaluationError::InvalidConsequenceCertificateFormat);
        }

        // Verify cryptographic binding to proposal parameters if prefixed or strict (R-02)
        if cert_hash.starts_with("blake3:") || self.rules.enforce_strict_certificate_binding {
            let expected_cert = compute_consequence_certificate_hash(proposal);
            if cert_hash != expected_cert {
                return Err(PolicyEvaluationError::ConsequenceCertificateMismatch);
            }
        }

        // Enforce human approval requirement (INV-ACT-10, R-02).
        // Fails closed unless explicit management-plane / operator approval override is active.
        if proposal.require_human_override && !self.rules.allow_management_plane_override {
            return Err(PolicyEvaluationError::HumanApprovalRequired);
        }

        // Validate score bounds (VULN-12, ADR-0005)
        if proposal.estimated_availability_impact.is_nan()
            || proposal.estimated_availability_impact.is_infinite()
            || proposal.estimated_availability_impact < 0.0
            || proposal.estimated_availability_impact > 1.0
            || proposal.estimated_security_benefit.is_nan()
            || proposal.estimated_security_benefit.is_infinite()
            || proposal.estimated_security_benefit < 0.0
            || proposal.estimated_security_benefit > 1.0
        {
            return Err(PolicyEvaluationError::InvalidScoreBounds);
        }

        // 2. Mandatory Target Process Anchor check (INV-AUTH-06)
        let target = proposal
            .target_process
            .as_ref()
            .ok_or(PolicyEvaluationError::MissingTargetProcess)?;
        // The kernel emits a cgroup-v2 inode ID, not a caller-selected path or
        // UUID. Refuse malformed identities before a signed capability exists.
        if parse_uuid_to_bytes(&target.host_boot_uuid).is_none()
            || parse_cgroup_id(&target.cgroup_uuid).is_none()
            || target.pidfd_birth_nsec == 0
            || target.pidfd_birth_nsec >= 10_000_000_000_000_000_000
            || target.host_pid == 0
            || target.mnt_ns_id == 0
        {
            return Err(PolicyEvaluationError::InvalidTargetAnchor);
        }

        let action = proposal.action_type();
        if action == ContainmentActionType::ActionTypeUnspecified {
            return Err(PolicyEvaluationError::UnspecifiedActionType);
        }

        let network_scope_action = matches!(
            action,
            ContainmentActionType::ActionTypeNetworkIsolate
                | ContainmentActionType::ActionTypeNetworkRelease
        );
        if proposal.target_resource.is_empty() {
            // Empty scope retains the established cgroup-scoped NETWORK_ISOLATE / NETWORK_RELEASE path.
        } else if network_scope_action {
            let may_include_management_scope = self.rules.allow_management_plane_override;
            if !is_safe_canonical_ipv4_prefix(
                &proposal.target_resource,
                may_include_management_scope,
            ) {
                return Err(PolicyEvaluationError::InvalidResourceScope);
            }
        } else {
            return Err(PolicyEvaluationError::InvalidResourceScope);
        }

        // 2. Destructive actions check (INV-AUTH-17)
        if action == ContainmentActionType::ActionTypeProcessTerminate
            || action == ContainmentActionType::ActionTypeNodeDrain
        {
            return Err(PolicyEvaluationError::DestructiveActionForbidden);
        }

        // 3. Autonomy policy check
        if action == ContainmentActionType::ActionTypeCgroupFreeze
            && !self.rules.allow_autonomous_freeze
        {
            return Err(PolicyEvaluationError::DestructiveActionForbidden);
        }
        if action == ContainmentActionType::ActionTypeCgroupThaw
            && !self.rules.allow_autonomous_thaw
        {
            return Err(PolicyEvaluationError::DestructiveActionForbidden);
        }
        if action == ContainmentActionType::ActionTypeNetworkRelease
            && !self.rules.allow_autonomous_network_release
        {
            return Err(PolicyEvaluationError::NetworkReleaseDisabled);
        }
        if action == ContainmentActionType::ActionTypeBpfLsmRelease
            && !self.rules.allow_autonomous_bpf_release
        {
            return Err(PolicyEvaluationError::BpfReleaseDisabled);
        }
        if action == ContainmentActionType::ActionTypeBpfLsmBlock
            && !self.rules.allow_autonomous_lsm_block
        {
            return Err(PolicyEvaluationError::DestructiveActionForbidden);
        }

        // 4. Availability impact threshold
        if proposal.estimated_availability_impact > self.rules.max_availability_impact {
            return Err(PolicyEvaluationError::ExcessiveAvailabilityImpact(
                format!("{:.2}", proposal.estimated_availability_impact),
                format!("{:.2}", self.rules.max_availability_impact),
            ));
        }

        // 5. Security benefit threshold
        if proposal.estimated_security_benefit < self.rules.min_security_benefit {
            return Err(PolicyEvaluationError::InsufficientSecurityBenefit(
                format!("{:.2}", proposal.estimated_security_benefit),
                format!("{:.2}", self.rules.min_security_benefit),
            ));
        }

        // 6. Independent Proposal Basis Validation (C09-B01 / ADR-0020 / Problem 5)
        if self.rules.enforce_independent_basis_validation
            || self.evidence_store.is_some()
            || self.target_registry.is_some()
            || self.certificate_store.is_some()
        {
            self.validate_proposal_basis(proposal, current_wall_time_unix_ns)?;
        }

        Ok(())
    }

    /// Independently validates the evidence, target enrollment, and certificate basis of a proposal.
    /// Core Doctrine: Proposer-supplied probability, support, and criticality are NEVER trusted on their face.
    pub fn validate_proposal_basis(
        &self,
        proposal: &ActionProposalObject,
        current_wall_time_unix_ns: u64,
    ) -> Result<(), PolicyEvaluationError> {
        let ev_count = proposal.supporting_evidence_ids.len();
        if ev_count > self.rules.max_supporting_evidence_count {
            return Err(PolicyEvaluationError::ExcessiveEvidenceCount(
                ev_count,
                self.rules.max_supporting_evidence_count,
            ));
        }
        if ev_count == 0 {
            return Err(PolicyEvaluationError::EmptyEvidenceBasis);
        }

        // 1. Evidence Trust Store validation
        if let Some(store) = &self.evidence_store {
            let mut resolved_evidence = Vec::with_capacity(ev_count);
            let mut failure_domains = HashSet::new();

            for ev_id in &proposal.supporting_evidence_ids {
                let record = store
                    .lookup_evidence(ev_id)
                    .ok_or_else(|| PolicyEvaluationError::UnenrolledEvidence(ev_id.clone()))?;

                if store.is_signer_revoked(&record.signer_key_id) {
                    return Err(PolicyEvaluationError::RevokedSignerKey(
                        record.signer_key_id.clone(),
                    ));
                }
                if !store.is_signer_enrolled(&record.signer_key_id) {
                    return Err(PolicyEvaluationError::UnenrolledSigner(
                        record.signer_key_id.clone(),
                    ));
                }

                if current_wall_time_unix_ns > 0
                    && record
                        .observation_time_ns
                        .checked_add(self.rules.max_evidence_age_ns)
                        .is_none_or(|expiry| current_wall_time_unix_ns > expiry)
                {
                    return Err(PolicyEvaluationError::StaleEvidence(ev_id.clone()));
                }

                failure_domains.insert(record.failure_domain.clone());
                resolved_evidence.push(record);
            }

            // Contradiction detection across resolved evidence
            for i in 0..resolved_evidence.len() {
                for j in (i + 1)..resolved_evidence.len() {
                    let e1 = &resolved_evidence[i];
                    let e2 = &resolved_evidence[j];

                    if let (Some(cg1), Some(cg2)) =
                        (&e1.observed_target_cgroup, &e2.observed_target_cgroup)
                    {
                        if cg1 != cg2 {
                            return Err(PolicyEvaluationError::ContradictoryEvidence(format!(
                                "evidence {} and {} assert different target cgroups: {} vs {}",
                                e1.evidence_id, e2.evidence_id, cg1, cg2
                            )));
                        }
                    }

                    if let (Some(pid1), Some(pid2)) =
                        (&e1.observed_target_pid, &e2.observed_target_pid)
                    {
                        if pid1 != pid2 {
                            return Err(PolicyEvaluationError::ContradictoryEvidence(format!(
                                "evidence {} and {} assert different target PIDs: {} vs {}",
                                e1.evidence_id, e2.evidence_id, pid1, pid2
                            )));
                        }
                    }

                    if e1.modality == e2.modality
                        && e1.observed_target_cgroup == e2.observed_target_cgroup
                        && (e1.is_anomalous != e2.is_anomalous
                            || e1.claims_active_threat != e2.claims_active_threat)
                    {
                        return Err(PolicyEvaluationError::ContradictoryEvidence(format!(
                            "evidence {} and {} assert contradictory anomaly/threat status for modality {}",
                            e1.evidence_id, e2.evidence_id, e1.modality
                        )));
                    }
                }
            }

            let num_domains = failure_domains.len();
            if num_domains < self.rules.min_effective_failure_domains {
                return Err(PolicyEvaluationError::InsufficientEvidenceDiversity(
                    num_domains,
                    self.rules.min_effective_failure_domains,
                ));
            }
        } else if self.rules.enforce_independent_basis_validation {
            return Err(PolicyEvaluationError::MissingTrustStore(
                "evidence_store".to_string(),
            ));
        }

        // 2. Target Enrollment & Local Criticality Veto
        if let Some(target_reg) = &self.target_registry {
            let target_proc = proposal
                .target_process
                .as_ref()
                .ok_or(PolicyEvaluationError::MissingTargetProcess)?;

            let enrolled = target_reg
                .lookup_target(&target_proc.host_boot_uuid, &target_proc.cgroup_uuid)
                .ok_or_else(|| {
                    PolicyEvaluationError::TargetNotEnrolled(format!(
                        "{}/{}",
                        target_proc.host_boot_uuid, target_proc.cgroup_uuid
                    ))
                })?;

            if proposal.required_target_incarnation > 0
                && proposal.required_target_incarnation < enrolled.active_incarnation
            {
                return Err(PolicyEvaluationError::StaleTargetIncarnation(
                    proposal.required_target_incarnation,
                    enrolled.active_incarnation,
                ));
            }

            // INDEPENDENT CRITICAL TARGET VETO: NEVER TRUST PROPOSER-SUPPLIED CRITICALITY
            let is_critical = target_reg.is_critical_target(
                &target_proc.host_boot_uuid,
                &target_proc.cgroup_uuid,
                target_proc.host_pid,
            );
            if is_critical {
                return Err(PolicyEvaluationError::CriticalTargetVeto(format!(
                    "host_pid={} cgroup={}",
                    target_proc.host_pid, target_proc.cgroup_uuid
                )));
            }

            if proposal.action_type() as u32 > enrolled.max_permitted_action as u32 {
                return Err(PolicyEvaluationError::ActionExceedsTargetCeiling);
            }
        } else if self.rules.enforce_independent_basis_validation {
            return Err(PolicyEvaluationError::MissingTrustStore(
                "target_registry".to_string(),
            ));
        }

        // 3. Consequence Certificate Store validation
        if let Some(cert_store) = &self.certificate_store {
            let cert = cert_store
                .lookup_certificate(&proposal.consequence_certificate_hash)
                .ok_or_else(|| {
                    PolicyEvaluationError::UnenrolledCertificate(
                        proposal.consequence_certificate_hash.clone(),
                    )
                })?;

            if current_wall_time_unix_ns > 0
                && (current_wall_time_unix_ns < cert.valid_from_ns
                    || current_wall_time_unix_ns > cert.valid_until_ns)
            {
                return Err(PolicyEvaluationError::CertificateExpired);
            }

            if cert.safe_set_empty || !cert.is_executable {
                return Err(PolicyEvaluationError::InfeasibleSafeSet);
            }

            if !cert.nominal_availability_loss.is_finite()
                || !cert.worst_case_outage_prob.is_finite()
                || !(0.0..=1.0).contains(&cert.nominal_availability_loss)
                || !(0.0..=1.0).contains(&cert.worst_case_outage_prob)
            {
                return Err(PolicyEvaluationError::InvalidScoreBounds);
            }
            if cert.nominal_availability_loss != proposal.estimated_availability_impact {
                return Err(PolicyEvaluationError::ConsequenceCertificateMismatch);
            }
            if cert.worst_case_outage_prob > self.rules.max_availability_impact {
                return Err(PolicyEvaluationError::ExcessiveAvailabilityImpact(
                    cert.worst_case_outage_prob.to_string(),
                    self.rules.max_availability_impact.to_string(),
                ));
            }

            let is_autonomous_containment = matches!(
                proposal.action_type(),
                ContainmentActionType::ActionTypeCgroupFreeze
                    | ContainmentActionType::ActionTypeBpfLsmBlock
                    | ContainmentActionType::ActionTypeNetworkIsolate
            );

            if is_autonomous_containment
                && self.rules.require_proved_guarantee_for_autonomous
                && (!cert.is_proved || !cert.assurance_class.is_proved_guarantee())
            {
                return Err(PolicyEvaluationError::UnsupportedConsequenceClass(
                    cert.assurance_class,
                ));
            }

            if cert.require_human_override && !self.rules.allow_management_plane_override {
                return Err(PolicyEvaluationError::HumanApprovalRequired);
            }
        } else if self.rules.enforce_independent_basis_validation {
            return Err(PolicyEvaluationError::MissingTrustStore(
                "certificate_store".to_string(),
            ));
        }

        Ok(())
    }

    pub fn rules(&self) -> &PolicyRuleSet {
        &self.rules
    }
}

fn is_safe_canonical_ipv4_prefix(value: &str, may_include_management_scope: bool) -> bool {
    if value.len() > 64 {
        return false;
    }
    let Some((address, length)) = value.split_once('/') else {
        return false;
    };
    if length.contains('/') || address.trim() != address || length.trim() != length {
        return false;
    }
    let Ok(address) = address.parse::<Ipv4Addr>() else {
        return false;
    };
    let Ok(prefix_len) = length.parse::<u32>() else {
        return false;
    };
    if prefix_len > 32 || format!("{address}/{prefix_len}") != value {
        return false;
    }

    let mask = if prefix_len == 0 {
        0
    } else {
        !((1u32 << (32 - prefix_len)) - 1)
    };
    let address_bits = u32::from(address);
    if address_bits & mask != address_bits {
        return false;
    }

    let requested = (address_bits, prefix_len);
    let protected = [
        (u32::from(Ipv4Addr::new(127, 0, 0, 0)), 8),
        (u32::from(Ipv4Addr::new(10, 0, 0, 0)), 8),
        (u32::from(Ipv4Addr::new(172, 16, 0, 0)), 12),
        (u32::from(Ipv4Addr::new(192, 168, 0, 0)), 16),
        (u32::from(Ipv4Addr::new(169, 254, 0, 0)), 16),
        (u32::from(Ipv4Addr::new(224, 0, 0, 0)), 4),
    ];
    may_include_management_scope
        || protected.iter().all(|(protected_address, protected_len)| {
            let overlap_len = requested.1.min(*protected_len);
            let overlap_mask = if overlap_len == 0 {
                0
            } else {
                !((1u32 << (32 - overlap_len)) - 1)
            };
            let requested_network = requested.0 & overlap_mask;
            let protected_network = *protected_address & overlap_mask;
            requested_network != protected_network
        })
}

/// Computes the canonical BLAKE3 consequence certificate hash from an ActionProposalObject (R-02, INV-AUTH-03, ADR-0005).
/// Conforms exactly to the C++ analytical engine's consequence certificate serializer.
pub fn compute_consequence_certificate_hash(proposal: &ActionProposalObject) -> String {
    let mut hasher = blake3::Hasher::new_derive_key("K-ARGUS SCM Consequence Certificate v1");

    let prop_id = proposal.proposal_id.as_bytes();
    hasher.update(&(prop_id.len() as u32).to_be_bytes());
    if !prop_id.is_empty() {
        hasher.update(prop_id);
    }

    if let Some(ref target) = proposal.target_process {
        let boot = target.host_boot_uuid.as_bytes();
        hasher.update(&(boot.len() as u32).to_be_bytes());
        if !boot.is_empty() {
            hasher.update(boot);
        }

        let cg = target.cgroup_uuid.as_bytes();
        hasher.update(&(cg.len() as u32).to_be_bytes());
        if !cg.is_empty() {
            hasher.update(cg);
        }

        hasher.update(&target.pidfd_birth_nsec.to_be_bytes());
        hasher.update(&target.host_pid.to_be_bytes());
        hasher.update(&target.mnt_ns_id.to_be_bytes());
    } else {
        hasher.update(&0u32.to_be_bytes());
        hasher.update(&0u32.to_be_bytes());
        hasher.update(&0u64.to_be_bytes());
        hasher.update(&0u32.to_be_bytes());
        hasher.update(&0u64.to_be_bytes());
    }

    hasher.update(&(proposal.action_type as u32).to_be_bytes());
    // Canonicalize IEEE 754 negative zero to positive zero before bit conversion.
    // -0.0 has sign bit 1 (0x8000000000000000) while +0.0 has 0x0, but they
    // compare equal under IEEE 754. Without canonicalization, the C++ assessor
    // (Zone 2) and Rust authority (Zone 3) could produce diverging certificate
    // hashes for the same logical value. (SEC-ZONE3-FLOAT-001)
    let avail = if proposal.estimated_availability_impact == 0.0 {
        0.0f64
    } else {
        proposal.estimated_availability_impact
    };
    let sec_ben = if proposal.estimated_security_benefit == 0.0 {
        0.0f64
    } else {
        proposal.estimated_security_benefit
    };
    hasher.update(&avail.to_bits().to_be_bytes());
    hasher.update(&sec_ben.to_bits().to_be_bytes());

    hasher.update(&(proposal.supporting_evidence_ids.len() as u32).to_be_bytes());
    for ev in &proposal.supporting_evidence_ids {
        let ev_b = ev.as_bytes();
        hasher.update(&(ev_b.len() as u32).to_be_bytes());
        if !ev_b.is_empty() {
            hasher.update(ev_b);
        }
    }

    let model = proposal.analytical_model_version.as_bytes();
    hasher.update(&(model.len() as u32).to_be_bytes());
    if !model.is_empty() {
        hasher.update(model);
    }

    // Cryptographically bind target resource scope (R-02)
    let target_res = proposal.target_resource.as_bytes();
    hasher.update(&(target_res.len() as u32).to_be_bytes());
    if !target_res.is_empty() {
        hasher.update(target_res);
    }

    // Cryptographically bind target challenge nonce (R-02)
    let challenge = &proposal.target_challenge_nonce;
    hasher.update(&(challenge.len() as u32).to_be_bytes());
    if !challenge.is_empty() {
        hasher.update(challenge);
    }

    let incarnation = if proposal.required_target_incarnation > 0 {
        proposal.required_target_incarnation
    } else {
        1
    };
    hasher.update(&incarnation.to_be_bytes());
    hasher.update(&[if proposal.require_human_override {
        1u8
    } else {
        0u8
    }]);

    let digest = hasher.finalize();
    format!("blake3:{}", digest.to_hex())
}

#[cfg(test)]
mod tests {
    use super::*;
    use kargus_common::ProcessAnchor;

    fn sample_proposal(
        action: ContainmentActionType,
        cert: &str,
        impact: f64,
        benefit: f64,
    ) -> ActionProposalObject {
        let mut p = ActionProposalObject {
            proposal_id: "test-proposal-uuid".to_string(),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
                cgroup_uuid: "24576".to_string(),
                pidfd_birth_nsec: 1000,
                host_pid: 1234,
                mnt_ns_id: 4026531840,
            }),
            action_type: action as i32,
            estimated_availability_impact: impact,
            estimated_security_benefit: benefit,
            supporting_evidence_ids: vec!["ev-1".to_string()],
            consequence_certificate_hash: cert.to_string(),
            proposal_time_ns: 1_700_000_000_000,
            analytical_model_version: "T1-v2.1.0".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: Vec::new(),
            required_target_incarnation: 1,
            require_human_override: false,
        };
        if cert == "cert-hash" || cert == "cert-hash-123" || cert == "valid-blake3" {
            p.consequence_certificate_hash = compute_consequence_certificate_hash(&p);
        } else if cert.is_empty() {
            p.consequence_certificate_hash = String::new();
        } else if !cert.starts_with("blake3:") && cert.len() != 64 {
            // For tests providing a literal 64-hex hash like sha256 mock
            p.consequence_certificate_hash = compute_consequence_certificate_hash(&p);
        }
        p
    }

    #[test]
    fn test_valid_proposal_evaluation() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash-123",
            0.05,
            0.95,
        );
        assert!(engine.evaluate(&p).is_ok());
    }

    #[test]
    fn test_missing_consequence_cert_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "",
            0.05,
            0.95,
        );
        assert_eq!(
            engine.evaluate(&p).unwrap_err(),
            PolicyEvaluationError::MissingConsequenceCertificate
        );
    }

    #[test]
    fn test_destructive_kill_rejected_autonomously() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(
            ContainmentActionType::ActionTypeProcessTerminate,
            "cert-hash",
            0.05,
            0.95,
        );
        assert_eq!(
            engine.evaluate(&p).unwrap_err(),
            PolicyEvaluationError::DestructiveActionForbidden
        );
    }

    #[test]
    fn test_excessive_impact_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            0.35,
            0.95,
        );
        assert!(matches!(
            engine.evaluate(&p).unwrap_err(),
            PolicyEvaluationError::ExcessiveAvailabilityImpact(_, _)
        ));
    }

    #[test]
    fn test_network_resource_scope_is_exact_and_management_safe() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let mut proposal = sample_proposal(
            ContainmentActionType::ActionTypeNetworkIsolate,
            "cert-hash",
            0.05,
            0.95,
        );
        proposal.target_resource = "192.0.2.0/24".to_string();
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert!(engine.evaluate(&proposal).is_ok());

        proposal.target_resource = "192.0.2.7/24".to_string();
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert_eq!(
            engine.evaluate(&proposal),
            Err(PolicyEvaluationError::InvalidResourceScope)
        );

        proposal.target_resource = "127.0.0.0/8".to_string();
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert_eq!(
            engine.evaluate(&proposal),
            Err(PolicyEvaluationError::InvalidResourceScope)
        );

        proposal.action_type = ContainmentActionType::ActionTypeNetworkRelease as i32;
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        let release_engine = PolicyEngine::new(PolicyRuleSet {
            allow_autonomous_network_release: true,
            allow_management_plane_override: false,
            ..PolicyRuleSet::default()
        });
        // Management subnets can NEVER be altered via autonomous tokens without override (VULN-14)
        assert_eq!(
            release_engine.evaluate(&proposal),
            Err(PolicyEvaluationError::InvalidResourceScope)
        );

        // Permitted only with explicit management plane override
        let override_engine = PolicyEngine::new(PolicyRuleSet {
            allow_autonomous_network_release: true,
            allow_management_plane_override: true,
            ..PolicyRuleSet::default()
        });
        assert!(override_engine.evaluate(&proposal).is_ok());

        // Release of non-management subnet is permitted without override
        proposal.target_resource = "192.0.2.0/24".to_string();
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert!(release_engine.evaluate(&proposal).is_ok());

        // Empty resource scope retains cgroup-scoped NETWORK_ISOLATE / NETWORK_RELEASE
        proposal.action_type = ContainmentActionType::ActionTypeNetworkIsolate as i32;
        proposal.target_resource = String::new();
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert!(release_engine.evaluate(&proposal).is_ok());

        proposal.action_type = ContainmentActionType::ActionTypeNetworkRelease as i32;
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert!(release_engine.evaluate(&proposal).is_ok());
    }

    #[test]
    fn test_resource_scope_rejected_for_unscoped_action_type() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let mut proposal = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            0.05,
            0.95,
        );
        proposal.target_resource = "192.0.2.0/24".to_string();
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert_eq!(
            engine.evaluate(&proposal),
            Err(PolicyEvaluationError::InvalidResourceScope)
        );
    }

    #[test]
    fn test_score_bounds_validation() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        // Test NaN availability
        let p_nan_avail = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            f64::NAN,
            0.95,
        );
        assert_eq!(
            engine.evaluate(&p_nan_avail),
            Err(PolicyEvaluationError::InvalidScoreBounds)
        );

        // Test NaN benefit
        let p_nan_benefit = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            0.05,
            f64::NAN,
        );
        assert_eq!(
            engine.evaluate(&p_nan_benefit),
            Err(PolicyEvaluationError::InvalidScoreBounds)
        );

        // Test Negative availability
        let p_neg = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            -0.1,
            0.95,
        );
        assert_eq!(
            engine.evaluate(&p_neg),
            Err(PolicyEvaluationError::InvalidScoreBounds)
        );

        // Test Greater than 1.0 benefit
        let p_gt = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            0.05,
            1.5,
        );
        assert_eq!(
            engine.evaluate(&p_gt),
            Err(PolicyEvaluationError::InvalidScoreBounds)
        );
    }

    /// SEC-ZONE3-FLOAT-001: IEEE 754 negative zero (-0.0) must produce the same
    /// consequence certificate hash as positive zero (+0.0). Without
    /// canonicalization, `-0.0.to_bits()` = 0x8000000000000000 while
    /// `0.0.to_bits()` = 0x0, causing cross-zone hash divergence.
    #[test]
    fn test_negative_zero_canonicalization_in_certificate_hash() {
        let mut p_pos = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            0.0,
            0.95,
        );
        // Force positive zero explicitly
        p_pos.estimated_availability_impact = 0.0f64;

        let mut p_neg = p_pos.clone();
        // Force IEEE 754 negative zero: -1.0 * 0.0 = -0.0
        p_neg.estimated_availability_impact = -0.0f64;
        assert!(p_neg.estimated_availability_impact.is_sign_negative());
        assert_eq!(p_neg.estimated_availability_impact, 0.0f64);

        let hash_pos = compute_consequence_certificate_hash(&p_pos);
        let hash_neg = compute_consequence_certificate_hash(&p_neg);
        assert_eq!(
            hash_pos, hash_neg,
            "SEC-ZONE3-FLOAT-001: -0.0 and +0.0 must produce identical certificate hashes"
        );

        // Also verify security_benefit canonicalization
        let mut p_sec_neg = p_pos.clone();
        p_sec_neg.estimated_security_benefit = -0.0f64;
        assert!(p_sec_neg.estimated_security_benefit.is_sign_negative());
        let hash_sec = compute_consequence_certificate_hash(&p_sec_neg);
        // Both fields at +0.0 vs one at -0.0 must still match when the other is canonical
        let mut p_both_pos = p_pos.clone();
        p_both_pos.estimated_security_benefit = 0.0f64;
        let hash_both = compute_consequence_certificate_hash(&p_both_pos);
        assert_eq!(
            hash_sec, hash_both,
            "SEC-ZONE3-FLOAT-001: security_benefit -0.0 and +0.0 must produce identical hashes"
        );
    }

    #[test]
    fn test_consequence_cert_placeholder_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let mut p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "cert-hash",
            0.05,
            0.95,
        );
        // Fabricated synthetic placeholder as identified in R-02
        p.consequence_certificate_hash = format!("blake3:{}", p.proposal_id);
        assert_eq!(
            engine.evaluate(&p),
            Err(PolicyEvaluationError::InvalidConsequenceCertificateFormat)
        );
    }

    #[test]
    fn test_consequence_cert_mismatch_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let mut p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "valid-blake3",
            0.05,
            0.95,
        );
        // Tamper with availability score after certificate generation
        p.estimated_availability_impact = 0.12;
        assert_eq!(
            engine.evaluate(&p),
            Err(PolicyEvaluationError::ConsequenceCertificateMismatch)
        );
    }

    #[test]
    fn test_human_override_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let mut p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "valid-blake3",
            0.05,
            0.95,
        );
        p.require_human_override = true;
        // Recompute certificate including require_human_override = true
        p.consequence_certificate_hash = compute_consequence_certificate_hash(&p);
        assert_eq!(
            engine.evaluate(&p),
            Err(PolicyEvaluationError::HumanApprovalRequired)
        );

        // Management-plane / operator override permits high-impact proposal to evaluate
        let override_rules = PolicyRuleSet {
            allow_management_plane_override: true,
            ..Default::default()
        };
        let override_engine = PolicyEngine::new(override_rules);
        assert!(override_engine.evaluate(&p).is_ok());
    }

    #[test]
    fn test_unknown_consequence_model_rejected_even_with_matching_hash_and_override() {
        let rules = PolicyRuleSet {
            allow_management_plane_override: true,
            min_security_benefit: 0.0,
            ..Default::default()
        };
        let engine = PolicyEngine::new(rules);
        let mut proposal = sample_proposal(
            ContainmentActionType::ActionTypeSafeHold,
            "placeholder",
            0.0,
            0.0,
        );
        proposal.analytical_model_version =
            "observed-projection-v1;consequence=UNKNOWN".to_string();
        proposal.require_human_override = true;
        // Even a self-consistent, attacker-supplied digest over proto3 default
        // scores cannot manufacture the missing consequence model.
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert_eq!(
            engine.evaluate(&proposal),
            Err(PolicyEvaluationError::IncompleteConsequenceModel)
        );
    }

    #[test]
    fn test_consequence_cert_binding_verified() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "valid-blake3",
            0.05,
            0.95,
        );
        assert!(p.consequence_certificate_hash.starts_with("blake3:"));
        assert!(engine.evaluate(&p).is_ok());
    }

    // --- C09-B01 Independent Proposal Basis Validation Test Suite ---

    fn bind_valid_consequence_cert(
        proposal: &mut ActionProposalObject,
        cert_store: &mut InMemoryCertificateStore,
        assurance: EpistemicAssuranceClass,
        is_proved: bool,
        is_executable: bool,
        safe_set_empty: bool,
    ) {
        let cert_hash = compute_consequence_certificate_hash(proposal);
        proposal.consequence_certificate_hash = cert_hash.clone();
        cert_store.insert_certificate(ConsequenceCertificateRecord {
            certificate_id: format!("cert-{}", proposal.proposal_id),
            certificate_hash: cert_hash,
            assurance_class: assurance,
            is_proved,
            is_executable,
            safe_set_empty,
            require_human_override: proposal.require_human_override,
            nominal_availability_loss: proposal.estimated_availability_impact,
            worst_case_outage_prob: 0.10,
            valid_from_ns: 1_699_999_999_000,
            valid_until_ns: 1_700_000_100_000,
            supporting_evidence_digest: "blake3:feedcafe".to_string(),
        });
    }

    fn setup_test_basis_fixtures() -> (
        InMemoryEvidenceTrustStore,
        InMemoryTargetRegistry,
        InMemoryCertificateStore,
        ActionProposalObject,
    ) {
        let mut evidence_store = InMemoryEvidenceTrustStore::new();
        evidence_store.enroll_signer("key-zone1-broker-01");
        evidence_store.insert_evidence(EnrolledEvidenceRecord {
            evidence_id: "ev-exec-001".to_string(),
            signer_key_id: "key-zone1-broker-01".to_string(),
            observation_time_ns: 1_700_000_000_000,
            failure_domain: "sensor-host-01-ebpf".to_string(),
            modality: "PROCESS_EXEC".to_string(),
            observed_target_cgroup: Some("24576".to_string()),
            observed_target_pid: Some(1234),
            is_anomalous: true,
            claims_active_threat: true,
        });
        evidence_store.insert_evidence(EnrolledEvidenceRecord {
            evidence_id: "ev-net-002".to_string(),
            signer_key_id: "key-zone1-broker-01".to_string(),
            observation_time_ns: 1_700_000_000_100,
            failure_domain: "sensor-host-01-tc".to_string(),
            modality: "SOCKET_CONNECT".to_string(),
            observed_target_cgroup: Some("24576".to_string()),
            observed_target_pid: Some(1234),
            is_anomalous: true,
            claims_active_threat: true,
        });

        let mut target_registry = InMemoryTargetRegistry::new();
        target_registry.enroll_target(EnrolledTargetRecord {
            host_boot_uuid: "11111111-2222-3333-4444-555555555555".to_string(),
            cgroup_uuid: "24576".to_string(),
            workload_name: "web-worker".to_string(),
            is_critical_service: false,
            max_permitted_action: ContainmentActionType::ActionTypeCgroupFreeze,
            active_incarnation: 1,
        });

        let mut cert_store = InMemoryCertificateStore::new();

        let mut proposal = sample_proposal(
            ContainmentActionType::ActionTypeCgroupFreeze,
            "valid-blake3",
            0.05,
            0.95,
        );
        proposal.supporting_evidence_ids =
            vec!["ev-exec-001".to_string(), "ev-net-002".to_string()];

        bind_valid_consequence_cert(
            &mut proposal,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );

        (evidence_store, target_registry, cert_store, proposal)
    }

    #[test]
    fn test_basis_valid_admission_01() {
        let (ev_store, target_reg, cert_store, proposal) = setup_test_basis_fixtures();
        let rules = PolicyRuleSet {
            min_effective_failure_domains: 2,
            ..Default::default()
        };
        let engine = PolicyEngine::new(rules).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert!(res.is_ok(), "Expected valid admission, got {:?}", res);
    }

    #[test]
    fn fresh_challenge_retains_the_independently_enrolled_certificate() {
        let (evidence, targets, certificates, proposal) = setup_test_basis_fixtures();
        let original_hash = proposal.consequence_certificate_hash.clone();
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(evidence)),
            Some(Arc::new(targets)),
            Some(Arc::new(certificates)),
        );
        let now = 1_700_000_000_150;
        let (derived, challenged) = engine
            .bind_target_challenge(&proposal, &[7; 16], now)
            .unwrap();
        assert_ne!(challenged.consequence_certificate_hash, original_hash);
        assert_eq!(challenged.target_challenge_nonce, vec![7; 16]);
        assert!(derived.evaluate_at(&challenged, now).is_ok());
        // The original authority store does not gain a mutable certificate enrollment.
        assert!(matches!(
            engine.evaluate_at(&challenged, now),
            Err(PolicyEvaluationError::UnenrolledCertificate(_))
        ));
        let mut altered = challenged.clone();
        altered.estimated_availability_impact = 0.10;
        altered.consequence_certificate_hash = compute_consequence_certificate_hash(&altered);
        assert!(matches!(
            derived.evaluate_at(&altered, now),
            Err(PolicyEvaluationError::UnenrolledCertificate(_))
        ));
        assert!(engine
            .bind_target_challenge(&proposal, &[0; 16], now)
            .is_err());
        assert!(derived
            .bind_target_challenge(&challenged, &[8; 16], now)
            .is_err());
    }

    #[test]
    fn fresh_challenge_cannot_repair_an_invalid_original_basis() {
        let (evidence, targets, certificates, mut proposal) = setup_test_basis_fixtures();
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(evidence)),
            Some(Arc::new(targets)),
            Some(Arc::new(certificates)),
        );
        proposal
            .analytical_model_version
            .push_str(";consequence=UNKNOWN");
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        assert!(matches!(
            engine.bind_target_challenge(&proposal, &[7; 16], 1_700_000_000_150),
            Err(PolicyEvaluationError::IncompleteConsequenceModel)
        ));
    }

    #[test]
    fn independent_certificate_numeric_bounds_cannot_be_replaced_by_proposal_scores() {
        for bound in [f64::NAN, f64::INFINITY, -0.1, 1.1, 0.21] {
            let (evidence, targets, mut certificates, proposal) = setup_test_basis_fixtures();
            let mut record = certificates
                .lookup_certificate(&proposal.consequence_certificate_hash)
                .unwrap();
            record.worst_case_outage_prob = bound;
            certificates.insert_certificate(record);
            let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
                Some(Arc::new(evidence)),
                Some(Arc::new(targets)),
                Some(Arc::new(certificates)),
            );
            assert!(engine.evaluate_at(&proposal, 1_700_000_000_150).is_err());
        }
        let (evidence, targets, mut certificates, proposal) = setup_test_basis_fixtures();
        let mut record = certificates
            .lookup_certificate(&proposal.consequence_certificate_hash)
            .unwrap();
        record.nominal_availability_loss = 0.01;
        certificates.insert_certificate(record);
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(evidence)),
            Some(Arc::new(targets)),
            Some(Arc::new(certificates)),
        );
        assert_eq!(
            engine.evaluate_at(&proposal, 1_700_000_000_150),
            Err(PolicyEvaluationError::ConsequenceCertificateMismatch)
        );
    }

    #[test]
    fn test_basis_unrepresentable_evidence_expiry_is_rejected() {
        let age = PolicyRuleSet::default().max_evidence_age_ns;
        for observation_time_ns in [u64::MAX, u64::MAX - 1, u64::MAX - age + 1] {
            // Wider arithmetic is an independent oracle for an expiry that
            // cannot be represented by the receiving boundary's wire type.
            assert!(u128::from(observation_time_ns) + u128::from(age) > u128::from(u64::MAX));
            let (mut store, targets, certificates, proposal) = setup_test_basis_fixtures();
            let mut record = store.lookup_evidence("ev-exec-001").unwrap();
            record.observation_time_ns = observation_time_ns;
            store.insert_evidence(record);
            let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
                Some(Arc::new(store)),
                Some(Arc::new(targets)),
                Some(Arc::new(certificates)),
            );
            assert_eq!(
                engine.evaluate_at(&proposal, 1_700_000_000_050),
                Err(PolicyEvaluationError::StaleEvidence(
                    "ev-exec-001".to_string()
                )),
                "unrepresentable expiry must reject without a panic"
            );
        }
    }

    #[test]
    fn test_basis_representable_evidence_expiry_boundary_is_inclusive() {
        let now = 1_700_000_000_050;
        let age = PolicyRuleSet::default().max_evidence_age_ns;
        let (mut store, targets, certificates, proposal) = setup_test_basis_fixtures();
        for evidence_id in &proposal.supporting_evidence_ids {
            let mut record = store.lookup_evidence(evidence_id).unwrap();
            record.observation_time_ns = now - age;
            assert_eq!(
                u128::from(record.observation_time_ns) + u128::from(age),
                u128::from(now)
            );
            store.insert_evidence(record);
        }
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(store)),
            Some(Arc::new(targets)),
            Some(Arc::new(certificates)),
        );
        assert!(engine.evaluate_at(&proposal, now).is_ok());
        assert_eq!(
            engine.evaluate_at(&proposal, now + 1),
            Err(PolicyEvaluationError::StaleEvidence(
                "ev-exec-001".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_unenrolled_evidence_rejected_02() {
        let (ev_store, target_reg, mut cert_store, mut proposal) = setup_test_basis_fixtures();
        proposal
            .supporting_evidence_ids
            .push("ev-fabricated-bogus-999".to_string());
        bind_valid_consequence_cert(
            &mut proposal,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::UnenrolledEvidence(
                "ev-fabricated-bogus-999".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_revoked_signer_rejected_03() {
        let (mut ev_store, target_reg, cert_store, proposal) = setup_test_basis_fixtures();
        ev_store.revoke_signer("key-zone1-broker-01");
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::RevokedSignerKey(
                "key-zone1-broker-01".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_unenrolled_signer_rejected_04() {
        let (mut ev_store, target_reg, mut cert_store, proposal) = setup_test_basis_fixtures();
        ev_store.insert_evidence(EnrolledEvidenceRecord {
            evidence_id: "ev-untrusted-001".to_string(),
            signer_key_id: "key-foreign-attacker-99".to_string(),
            observation_time_ns: 1_700_000_000_000,
            failure_domain: "sensor-foreign".to_string(),
            modality: "PROCESS_EXEC".to_string(),
            observed_target_cgroup: Some("24576".to_string()),
            observed_target_pid: Some(1234),
            is_anomalous: true,
            claims_active_threat: true,
        });
        let mut p = proposal;
        p.supporting_evidence_ids = vec!["ev-untrusted-001".to_string()];
        bind_valid_consequence_cert(
            &mut p,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&p, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::UnenrolledSigner(
                "key-foreign-attacker-99".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_stale_evidence_rejected_05() {
        let (ev_store, target_reg, mut cert_store, mut proposal) = setup_test_basis_fixtures();
        // Current time is 120s after evidence observation; default max_age is 60s
        let current_time_ns = 1_700_000_000_000 + 120_000_000_000;
        let cert_hash = compute_consequence_certificate_hash(&proposal);
        proposal.consequence_certificate_hash = cert_hash.clone();
        cert_store.insert_certificate(ConsequenceCertificateRecord {
            certificate_id: format!("cert-{}", proposal.proposal_id),
            certificate_hash: cert_hash,
            assurance_class: EpistemicAssuranceClass::IntervalOverapproximation,
            is_proved: true,
            is_executable: true,
            safe_set_empty: false,
            require_human_override: false,
            nominal_availability_loss: 0.05,
            worst_case_outage_prob: 0.10,
            valid_from_ns: 1_699_999_999_000,
            valid_until_ns: current_time_ns + 10_000_000_000, // Valid certificate window
            supporting_evidence_digest: "blake3:feedcafe".to_string(),
        });

        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, current_time_ns);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::StaleEvidence(
                "ev-exec-001".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_contradictory_evidence_rejected_06() {
        let (mut ev_store, target_reg, mut cert_store, proposal) = setup_test_basis_fixtures();
        // Insert contradictory evidence item for same target and modality
        ev_store.insert_evidence(EnrolledEvidenceRecord {
            evidence_id: "ev-exec-contradictory".to_string(),
            signer_key_id: "key-zone1-broker-01".to_string(),
            observation_time_ns: 1_700_000_000_010,
            failure_domain: "sensor-host-01-ebpf".to_string(),
            modality: "PROCESS_EXEC".to_string(),
            observed_target_cgroup: Some("24576".to_string()),
            observed_target_pid: Some(1234),
            is_anomalous: false, // Contradicts ev-exec-001 which asserts true!
            claims_active_threat: false,
        });
        let mut p = proposal;
        p.supporting_evidence_ids
            .push("ev-exec-contradictory".to_string());
        bind_valid_consequence_cert(
            &mut p,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&p, 1_700_000_000_050);
        match res {
            Err(PolicyEvaluationError::ContradictoryEvidence(_)) => {}
            other => panic!("Expected ContradictoryEvidence, got {:?}", other),
        }
    }

    #[test]
    fn test_basis_insufficient_diversity_rejected_07() {
        let (mut ev_store, target_reg, mut cert_store, proposal) = setup_test_basis_fixtures();
        // Set both evidence items to the exact same failure domain
        ev_store.insert_evidence(EnrolledEvidenceRecord {
            evidence_id: "ev-single-domain-2".to_string(),
            signer_key_id: "key-zone1-broker-01".to_string(),
            observation_time_ns: 1_700_000_000_020,
            failure_domain: "sensor-host-01-ebpf".to_string(), // Duplicate domain!
            modality: "FILE_OPEN".to_string(),
            observed_target_cgroup: Some("24576".to_string()),
            observed_target_pid: Some(1234),
            is_anomalous: true,
            claims_active_threat: true,
        });
        let mut p = proposal;
        p.supporting_evidence_ids =
            vec!["ev-exec-001".to_string(), "ev-single-domain-2".to_string()];
        bind_valid_consequence_cert(
            &mut p,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );

        let rules = PolicyRuleSet {
            min_effective_failure_domains: 2, // Requires at least 2 distinct domains
            ..Default::default()
        };
        let engine = PolicyEngine::new(rules).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&p, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::InsufficientEvidenceDiversity(1, 2))
        );
    }

    #[test]
    fn test_basis_unenrolled_target_rejected_08() {
        let (ev_store, target_reg, mut cert_store, mut proposal) = setup_test_basis_fixtures();
        // Modify target anchor to unmanaged workload
        if let Some(target) = proposal.target_process.as_mut() {
            target.cgroup_uuid = "99999".to_string();
        }
        bind_valid_consequence_cert(
            &mut proposal,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );
        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::TargetNotEnrolled(
                "11111111-2222-3333-4444-555555555555/99999".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_critical_target_veto_09() {
        let (ev_store, mut target_reg, cert_store, proposal) = setup_test_basis_fixtures();
        // Mark the target cgroup as critical in Authority's registry
        target_reg.mark_critical_cgroup("24576");
        // Proposer sets require_human_override = false, but Authority must independently veto!
        assert!(!proposal.require_human_override);

        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::CriticalTargetVeto(
                "host_pid=1234 cgroup=24576".to_string()
            ))
        );
    }

    #[test]
    fn test_basis_unproved_consequence_rejected_10() {
        let (ev_store, target_reg, mut cert_store, mut proposal) = setup_test_basis_fixtures();
        // Update certificate to SampledEstimate with is_proved = false
        bind_valid_consequence_cert(
            &mut proposal,
            &mut cert_store,
            EpistemicAssuranceClass::SampledEstimate,
            false,
            true,
            false,
        );

        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::UnsupportedConsequenceClass(
                EpistemicAssuranceClass::SampledEstimate
            ))
        );
    }

    #[test]
    fn test_basis_excessive_evidence_dos_rejected_11() {
        let (ev_store, target_reg, mut cert_store, mut proposal) = setup_test_basis_fixtures();
        // Provide 25 evidence IDs exceeding cap of 16
        proposal.supporting_evidence_ids = (0..25).map(|i| format!("ev-{:03}", i)).collect();
        bind_valid_consequence_cert(
            &mut proposal,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            true,
            false,
        );

        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(
            res,
            Err(PolicyEvaluationError::ExcessiveEvidenceCount(25, 16))
        );
    }

    #[test]
    fn test_basis_empty_safe_set_rejected_12() {
        let (ev_store, target_reg, mut cert_store, mut proposal) = setup_test_basis_fixtures();
        // Consequence certificate indicates empty safe set
        bind_valid_consequence_cert(
            &mut proposal,
            &mut cert_store,
            EpistemicAssuranceClass::IntervalOverapproximation,
            true,
            false,
            true,
        );

        let engine = PolicyEngine::new(PolicyRuleSet::default()).with_stores(
            Some(Arc::new(ev_store)),
            Some(Arc::new(target_reg)),
            Some(Arc::new(cert_store)),
        );

        let res = engine.evaluate_at(&proposal, 1_700_000_000_050);
        assert_eq!(res, Err(PolicyEvaluationError::InfeasibleSafeSet));
    }

    #[test]
    fn test_basis_missing_trust_store_fail_closed() {
        let (ev_store, target_reg, cert_store, proposal) = setup_test_basis_fixtures();
        let rules = PolicyRuleSet {
            enforce_independent_basis_validation: true,
            ..Default::default()
        };

        // Missing evidence store
        let engine_no_ev = PolicyEngine::new(rules.clone())
            .with_target_registry(Arc::new(target_reg.clone()))
            .with_certificate_store(Arc::new(cert_store.clone()));
        assert_eq!(
            engine_no_ev.evaluate_at(&proposal, 1_700_000_000_050),
            Err(PolicyEvaluationError::MissingTrustStore(
                "evidence_store".to_string()
            ))
        );

        // Missing target registry
        let engine_no_target = PolicyEngine::new(rules.clone())
            .with_evidence_store(Arc::new(ev_store.clone()))
            .with_certificate_store(Arc::new(cert_store));
        assert_eq!(
            engine_no_target.evaluate_at(&proposal, 1_700_000_000_050),
            Err(PolicyEvaluationError::MissingTrustStore(
                "target_registry".to_string()
            ))
        );

        // Missing certificate store
        let engine_no_cert = PolicyEngine::new(rules)
            .with_evidence_store(Arc::new(ev_store))
            .with_target_registry(Arc::new(target_reg));
        assert_eq!(
            engine_no_cert.evaluate_at(&proposal, 1_700_000_000_050),
            Err(PolicyEvaluationError::MissingTrustStore(
                "certificate_store".to_string()
            ))
        );
    }
}
