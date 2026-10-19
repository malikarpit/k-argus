//! # policy.rs
//! Declarative Policy Evaluator for Zone 3A Policy Authority.
//! Evaluates incoming ActionProposalObject (O4) against security rules and consequence certificates (INV-AUTH-03, INV-AUTH-09).

use kargus_common::{
    parse_cgroup_id, parse_uuid_to_bytes, ActionProposalObject, ContainmentActionType,
};
use std::net::Ipv4Addr;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyEvaluationError {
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
        }
    }
}

pub struct PolicyEngine {
    rules: PolicyRuleSet,
}

impl PolicyEngine {
    pub fn new(rules: PolicyRuleSet) -> Self {
        Self { rules }
    }

    /// Evaluates an ActionProposalObject (O4) and determines if a capability token can be minted.
    pub fn evaluate(&self, proposal: &ActionProposalObject) -> Result<(), PolicyEvaluationError> {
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

        // Enforce human approval requirement (INV-ACT-10, R-02)
        if proposal.require_human_override {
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
        if action == ContainmentActionType::ActionTypeNetworkRelease
            && proposal.target_resource.is_empty()
        {
            return Err(PolicyEvaluationError::InvalidResourceScope);
        }
        if proposal.target_resource.is_empty() {
            // Empty scope retains the established cgroup-scoped NETWORK_ISOLATE path.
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
    hasher.update(
        &proposal
            .estimated_availability_impact
            .to_bits()
            .to_be_bytes(),
    );
    hasher.update(&proposal.estimated_security_benefit.to_bits().to_be_bytes());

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
}
