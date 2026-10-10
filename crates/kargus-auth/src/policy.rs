//! # policy.rs
//! Declarative Policy Evaluator for Zone 3A Policy Authority.
//! Evaluates incoming ActionProposalObject (O4) against security rules and consequence certificates (INV-AUTH-03, INV-AUTH-09).

use kargus_common::{parse_cgroup_id, parse_uuid_to_bytes, ActionProposalObject, ContainmentActionType};
use std::net::Ipv4Addr;
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyEvaluationError {
    #[error("proposal missing required consequence certificate hash (INV-AUTH-09)")]
    MissingConsequenceCertificate,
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
    #[error("resource scope is unsupported, non-canonical, or overlaps protected management space")]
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

        // 1. Mandatory Consequence Certificate check (INV-AUTH-09)
        if proposal.consequence_certificate_hash.trim().is_empty() {
            return Err(PolicyEvaluationError::MissingConsequenceCertificate);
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
        let target = proposal.target_process.as_ref().ok_or(PolicyEvaluationError::MissingTargetProcess)?;
        // The kernel emits a cgroup-v2 inode ID, not a caller-selected path or
        // UUID. Refuse malformed identities before a signed capability exists.
        if parse_uuid_to_bytes(&target.host_boot_uuid).is_none()
            || parse_cgroup_id(&target.cgroup_uuid).is_none()
            || target.pidfd_birth_nsec == 0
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
        if action == ContainmentActionType::ActionTypeCgroupFreeze && !self.rules.allow_autonomous_freeze {
            return Err(PolicyEvaluationError::DestructiveActionForbidden);
        }
        if action == ContainmentActionType::ActionTypeCgroupThaw && !self.rules.allow_autonomous_thaw {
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
        if action == ContainmentActionType::ActionTypeBpfLsmBlock && !self.rules.allow_autonomous_lsm_block {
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
    may_include_management_scope || protected.iter().all(|(protected_address, protected_len)| {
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

#[cfg(test)]
mod tests {
    use super::*;
    use kargus_common::ProcessAnchor;

    fn sample_proposal(action: ContainmentActionType, cert: &str, impact: f64, benefit: f64) -> ActionProposalObject {
        ActionProposalObject {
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
            required_target_incarnation: 0,
        }
    }

    #[test]
    fn test_valid_proposal_evaluation() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "cert-hash-123", 0.05, 0.95);
        assert!(engine.evaluate(&p).is_ok());
    }

    #[test]
    fn test_missing_consequence_cert_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "", 0.05, 0.95);
        assert_eq!(
            engine.evaluate(&p).unwrap_err(),
            PolicyEvaluationError::MissingConsequenceCertificate
        );
    }

    #[test]
    fn test_destructive_kill_rejected_autonomously() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(ContainmentActionType::ActionTypeProcessTerminate, "cert-hash", 0.05, 0.95);
        assert_eq!(
            engine.evaluate(&p).unwrap_err(),
            PolicyEvaluationError::DestructiveActionForbidden
        );
    }

    #[test]
    fn test_excessive_impact_rejected() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        let p = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "cert-hash", 0.35, 0.95);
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
        assert!(engine.evaluate(&proposal).is_ok());

        proposal.target_resource = "192.0.2.7/24".to_string();
        assert_eq!(engine.evaluate(&proposal), Err(PolicyEvaluationError::InvalidResourceScope));

        proposal.target_resource = "127.0.0.0/8".to_string();
        assert_eq!(engine.evaluate(&proposal), Err(PolicyEvaluationError::InvalidResourceScope));

        proposal.action_type = ContainmentActionType::ActionTypeNetworkRelease as i32;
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
        assert_eq!(engine.evaluate(&proposal), Err(PolicyEvaluationError::InvalidResourceScope));
    }

    #[test]
    fn test_score_bounds_validation() {
        let engine = PolicyEngine::new(PolicyRuleSet::default());
        // Test NaN availability
        let mut p_nan_avail = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "cert-hash", f64::NAN, 0.95);
        assert_eq!(engine.evaluate(&p_nan_avail), Err(PolicyEvaluationError::InvalidScoreBounds));

        // Test NaN benefit
        let mut p_nan_benefit = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "cert-hash", 0.05, f64::NAN);
        assert_eq!(engine.evaluate(&p_nan_benefit), Err(PolicyEvaluationError::InvalidScoreBounds));

        // Test Negative availability
        let mut p_neg = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "cert-hash", -0.1, 0.95);
        assert_eq!(engine.evaluate(&p_neg), Err(PolicyEvaluationError::InvalidScoreBounds));

        // Test Greater than 1.0 benefit
        let mut p_gt = sample_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "cert-hash", 0.05, 1.5);
        assert_eq!(engine.evaluate(&p_gt), Err(PolicyEvaluationError::InvalidScoreBounds));
    }
}
