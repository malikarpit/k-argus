//! # policy.rs
//! Declarative Policy Evaluator for Zone 3A Policy Authority.
//! Evaluates incoming ActionProposalObject (O4) against security rules and consequence certificates (INV-AUTH-03, INV-AUTH-09).

use kargus_common::{parse_cgroup_id, parse_uuid_to_bytes, ActionProposalObject, ContainmentActionType};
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
}

#[derive(Debug, Clone)]
pub struct PolicyRuleSet {
    pub max_availability_impact: f64,
    pub min_security_benefit: f64,
    pub allow_autonomous_freeze: bool,
    pub allow_autonomous_lsm_block: bool,
    pub min_policy_epoch: u64,
    pub current_topology_epoch: u64,
}

impl Default for PolicyRuleSet {
    fn default() -> Self {
        Self {
            max_availability_impact: 0.20, // Max 20% SLA loss permitted autonomously
            min_security_benefit: 0.70,    // Min 70% threat reduction required
            allow_autonomous_freeze: true,
            allow_autonomous_lsm_block: true,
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

#[cfg(test)]
mod tests {
    use super::*;
    use kargus_common::ProcessAnchor;

    fn sample_proposal(action: ContainmentActionType, cert: &str, impact: f64, benefit: f64) -> ActionProposalObject {
        ActionProposalObject {
            proposal_id: "test-proposal-uuid".to_string(),
            target_process: Some(ProcessAnchor {
                host_boot_uuid: "boot-uuid".to_string(),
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
}
