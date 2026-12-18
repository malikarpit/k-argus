// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # action_scope.rs
//! Frozen Capability & Recovery Scope Specifications, Action Conversions, and Anti-Wildcard Guards.
//! Conforms to Phase C09-B02, ADR-0004, ADR-0020, ADR-0024, and Gate C09.

use crate::enforcement::ContainmentTier;
use crate::proto::ContainmentActionType;

/// Canonical capability token schema version (C09-B02).
/// Tokens bearing unsupported versions reject, never reinterpret.
pub const CAPABILITY_TOKEN_SCHEMA_VERSION: u32 = 1;

/// Errors arising during action conversion, recovery validation, and tier mapping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActionConversionError {
    UnspecifiedAction,
    UnknownOpcode(i32),
    TierLabelSubstitutionDisallowed(String),
    DirectEnumCastDisallowed,
    IrreversibleAction(ContainmentActionType),
    UnapprovedCompensatingAction {
        forward: ContainmentActionType,
        attempted_undo: ContainmentActionType,
    },
    UnapprovedFallbackAction(ContainmentActionType),
}

impl std::fmt::Display for ActionConversionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnspecifiedAction => {
                write!(
                    f,
                    "unspecified containment action type (opcode 0) cannot be executed"
                )
            }
            Self::UnknownOpcode(op) => {
                write!(f, "unknown containment action opcode: {op}")
            }
            Self::TierLabelSubstitutionDisallowed(label) => {
                write!(
                    f,
                    "tier-label substitution disallowed: cannot substitute abstract tier '{label}' for exact action opcode"
                )
            }
            Self::DirectEnumCastDisallowed => {
                write!(
                    f,
                    "direct enum cast disallowed without canonical conversion validation"
                )
            }
            Self::IrreversibleAction(act) => {
                write!(
                    f,
                    "action {act:?} is irreversible and cannot be autonomously minted or undone"
                )
            }
            Self::UnapprovedCompensatingAction {
                forward,
                attempted_undo,
            } => {
                write!(
                    f,
                    "unapproved compensating action: action {forward:?} cannot be undone by unapproved action {attempted_undo:?}"
                )
            }
            Self::UnapprovedFallbackAction(act) => {
                write!(
                    f,
                    "unapproved fallback action: fallback must be SAFE_HOLD, got {act:?}"
                )
            }
        }
    }
}

impl std::error::Error for ActionConversionError {}

/// Errors arising from invalid or unconstrained resource scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeValidationError {
    UnconstrainedWildcardRelease(String),
    WildcardResourceDisallowed(String),
    MissingRequiredResourceScope(ContainmentActionType),
    InvalidResourceFormat(String, String),
    RootCgroupThawDisallowed(String),
}

impl std::fmt::Display for ScopeValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnconstrainedWildcardRelease(res) => {
                write!(
                    f,
                    "unconstrained wildcard release disallowed: prefix length cannot be 0 ({res})"
                )
            }
            Self::WildcardResourceDisallowed(res) => {
                write!(f, "wildcard target resource disallowed: '{res}'")
            }
            Self::MissingRequiredResourceScope(act) => {
                write!(f, "resource scope missing for release action {act:?}")
            }
            Self::InvalidResourceFormat(res, reason) => {
                write!(f, "resource scope '{res}' invalid format: {reason}")
            }
            Self::RootCgroupThawDisallowed(res) => {
                write!(f, "root cgroup target disallowed for thaw: '{res}'")
            }
        }
    }
}

impl std::error::Error for ScopeValidationError {}

/// Maps each containment action to its strictly authorized, symmetric recovery (undo) action (ADR-0024).
/// Irreversible actions and unspecified opcodes return an explicit error.
pub fn paired_recovery_action(
    action: ContainmentActionType,
) -> Result<ContainmentActionType, ActionConversionError> {
    match action {
        ContainmentActionType::ActionTypeCgroupFreeze => {
            Ok(ContainmentActionType::ActionTypeCgroupThaw)
        }
        ContainmentActionType::ActionTypeBpfLsmBlock => {
            Ok(ContainmentActionType::ActionTypeBpfLsmRelease)
        }
        ContainmentActionType::ActionTypeNetworkIsolate => {
            Ok(ContainmentActionType::ActionTypeNetworkRelease)
        }
        ContainmentActionType::ActionTypeSafeHold => Ok(ContainmentActionType::ActionTypeSafeHold),
        ContainmentActionType::ActionTypeCgroupThaw => {
            Ok(ContainmentActionType::ActionTypeCgroupFreeze)
        }
        ContainmentActionType::ActionTypeNetworkRelease => {
            Ok(ContainmentActionType::ActionTypeNetworkIsolate)
        }
        ContainmentActionType::ActionTypeBpfLsmRelease => {
            Ok(ContainmentActionType::ActionTypeBpfLsmBlock)
        }
        ContainmentActionType::ActionTypeProcessTerminate
        | ContainmentActionType::ActionTypeNodeDrain => {
            Err(ActionConversionError::IrreversibleAction(action))
        }
        ContainmentActionType::ActionTypeUnspecified => {
            Err(ActionConversionError::UnspecifiedAction)
        }
    }
}

/// Validates that an undo action is the exact authorized recovery operation for a given forward action.
/// Disallows unapproved broad compensating actions.
pub fn validate_action_recovery_pair(
    forward: ContainmentActionType,
    undo: ContainmentActionType,
) -> Result<(), ActionConversionError> {
    let expected_undo = paired_recovery_action(forward)?;
    if undo != expected_undo {
        return Err(ActionConversionError::UnapprovedCompensatingAction {
            forward,
            attempted_undo: undo,
        });
    }
    Ok(())
}

/// Validates that an authorized fallback action is safe (strictly SAFE_HOLD).
pub fn validate_fallback_action(
    fallback: ContainmentActionType,
) -> Result<(), ActionConversionError> {
    if fallback != ContainmentActionType::ActionTypeSafeHold {
        return Err(ActionConversionError::UnapprovedFallbackAction(fallback));
    }
    Ok(())
}

/// Validates resource scope to disallow unconstrained wildcard release, root cgroup thaw, or malformed prefixes.
pub fn validate_resource_scope(
    action: ContainmentActionType,
    target_resource: &str,
) -> Result<(), ScopeValidationError> {
    match action {
        ContainmentActionType::ActionTypeNetworkRelease => {
            if !target_resource.is_empty() {
                if target_resource.trim().is_empty() {
                    return Err(ScopeValidationError::MissingRequiredResourceScope(action));
                }
                if target_resource == "*"
                    || target_resource.eq_ignore_ascii_case("all")
                    || target_resource.eq_ignore_ascii_case("any")
                {
                    return Err(ScopeValidationError::WildcardResourceDisallowed(
                        target_resource.to_string(),
                    ));
                }
                let parts: Vec<&str> = target_resource.split('/').collect();
                if parts.len() != 2 {
                    return Err(ScopeValidationError::InvalidResourceFormat(
                        target_resource.to_string(),
                        "expected CIDR notation <ip>/<prefix>".to_string(),
                    ));
                }
                let prefixlen: u8 = parts[1].parse().map_err(|e| {
                    ScopeValidationError::InvalidResourceFormat(
                        target_resource.to_string(),
                        format!("{e}"),
                    )
                })?;
                if prefixlen == 0 {
                    return Err(ScopeValidationError::UnconstrainedWildcardRelease(
                        target_resource.to_string(),
                    ));
                }
                if parts[0].parse::<std::net::Ipv4Addr>().is_err()
                    && parts[0].parse::<std::net::Ipv6Addr>().is_err()
                {
                    return Err(ScopeValidationError::InvalidResourceFormat(
                        target_resource.to_string(),
                        "invalid IP address".to_string(),
                    ));
                }
            }
        }
        ContainmentActionType::ActionTypeNetworkIsolate => {
            if !target_resource.is_empty() {
                if target_resource == "*" || target_resource.eq_ignore_ascii_case("all") {
                    return Err(ScopeValidationError::WildcardResourceDisallowed(
                        target_resource.to_string(),
                    ));
                }
                let parts: Vec<&str> = target_resource.split('/').collect();
                if parts.len() == 2 {
                    let prefixlen: u8 = parts[1].parse().map_err(|e| {
                        ScopeValidationError::InvalidResourceFormat(
                            target_resource.to_string(),
                            format!("{e}"),
                        )
                    })?;
                    if prefixlen == 0 {
                        return Err(ScopeValidationError::UnconstrainedWildcardRelease(
                            target_resource.to_string(),
                        ));
                    }
                }
            }
        }
        ContainmentActionType::ActionTypeCgroupThaw
        | ContainmentActionType::ActionTypeCgroupFreeze => {
            if target_resource == "/"
                || target_resource == "*"
                || target_resource.eq_ignore_ascii_case("root")
            {
                return Err(ScopeValidationError::RootCgroupThawDisallowed(
                    target_resource.to_string(),
                ));
            }
        }
        ContainmentActionType::ActionTypeBpfLsmRelease
        | ContainmentActionType::ActionTypeBpfLsmBlock => {
            if target_resource == "*" || target_resource.eq_ignore_ascii_case("all") {
                return Err(ScopeValidationError::WildcardResourceDisallowed(
                    target_resource.to_string(),
                ));
            }
        }
        _ => {}
    }
    Ok(())
}

/// Safely parses raw integer into typed `ContainmentActionType`, rejecting unspecified opcode 0 and unknown opcodes.
pub fn parse_action_type(raw: i32) -> Result<ContainmentActionType, ActionConversionError> {
    match raw {
        0 => Err(ActionConversionError::UnspecifiedAction),
        1 => Ok(ContainmentActionType::ActionTypeCgroupFreeze),
        2 => Ok(ContainmentActionType::ActionTypeBpfLsmBlock),
        3 => Ok(ContainmentActionType::ActionTypeNetworkIsolate),
        4 => Ok(ContainmentActionType::ActionTypeProcessTerminate),
        5 => Ok(ContainmentActionType::ActionTypeNodeDrain),
        6 => Ok(ContainmentActionType::ActionTypeSafeHold),
        7 => Ok(ContainmentActionType::ActionTypeCgroupThaw),
        8 => Ok(ContainmentActionType::ActionTypeNetworkRelease),
        9 => Ok(ContainmentActionType::ActionTypeBpfLsmRelease),
        _ => Err(ActionConversionError::UnknownOpcode(raw)),
    }
}

/// Parses action name strings while explicitly detecting and prohibiting tier-label substitution.
pub fn parse_action_string(s: &str) -> Result<ContainmentActionType, ActionConversionError> {
    let upper = s.trim().to_uppercase();
    // Tier-label substitution prevention
    if matches!(
        upper.as_str(),
        "E0" | "E1"
            | "E2"
            | "E3"
            | "E4"
            | "E5"
            | "TIER_0"
            | "TIER_1"
            | "TIER_2"
            | "TIER_3"
            | "TIER_4"
            | "TIER_5"
            | "TIER0"
            | "TIER1"
            | "TIER2"
            | "TIER3"
            | "TIER4"
            | "TIER5"
    ) {
        return Err(ActionConversionError::TierLabelSubstitutionDisallowed(
            s.to_string(),
        ));
    }
    match upper.as_str() {
        "ACTION_TYPE_CGROUP_FREEZE" | "CGROUP_FREEZE" => {
            Ok(ContainmentActionType::ActionTypeCgroupFreeze)
        }
        "ACTION_TYPE_BPF_LSM_BLOCK" | "BPF_LSM_BLOCK" => {
            Ok(ContainmentActionType::ActionTypeBpfLsmBlock)
        }
        "ACTION_TYPE_NETWORK_ISOLATE" | "NETWORK_ISOLATE" => {
            Ok(ContainmentActionType::ActionTypeNetworkIsolate)
        }
        "ACTION_TYPE_PROCESS_TERMINATE" | "PROCESS_TERMINATE" => {
            Ok(ContainmentActionType::ActionTypeProcessTerminate)
        }
        "ACTION_TYPE_NODE_DRAIN" | "NODE_DRAIN" => Ok(ContainmentActionType::ActionTypeNodeDrain),
        "ACTION_TYPE_SAFE_HOLD" | "SAFE_HOLD" => Ok(ContainmentActionType::ActionTypeSafeHold),
        "ACTION_TYPE_CGROUP_THAW" | "CGROUP_THAW" => {
            Ok(ContainmentActionType::ActionTypeCgroupThaw)
        }
        "ACTION_TYPE_NETWORK_RELEASE" | "NETWORK_RELEASE" => {
            Ok(ContainmentActionType::ActionTypeNetworkRelease)
        }
        "ACTION_TYPE_BPF_LSM_RELEASE" | "BPF_LSM_RELEASE" => {
            Ok(ContainmentActionType::ActionTypeBpfLsmRelease)
        }
        "ACTION_TYPE_UNSPECIFIED" | "UNSPECIFIED" => Err(ActionConversionError::UnspecifiedAction),
        _ => Err(ActionConversionError::UnknownOpcode(-1)),
    }
}

/// Explicit mapping from ContainmentActionType to ContainmentTier.
/// Prevents implicit enum casts or tier-label substitution.
pub fn action_to_containment_tier(
    action: ContainmentActionType,
) -> Result<ContainmentTier, ActionConversionError> {
    match action {
        ContainmentActionType::ActionTypeSafeHold => Ok(ContainmentTier::E0Observe),
        ContainmentActionType::ActionTypeCgroupFreeze
        | ContainmentActionType::ActionTypeCgroupThaw => Ok(ContainmentTier::E1ReversibleFreeze),
        ContainmentActionType::ActionTypeBpfLsmBlock
        | ContainmentActionType::ActionTypeBpfLsmRelease
        | ContainmentActionType::ActionTypeNetworkIsolate
        | ContainmentActionType::ActionTypeNetworkRelease => Ok(ContainmentTier::E2ManagedWorkload),
        ContainmentActionType::ActionTypeProcessTerminate => Ok(ContainmentTier::E3TargetedKill),
        ContainmentActionType::ActionTypeNodeDrain => Ok(ContainmentTier::E5HostPartition),
        ContainmentActionType::ActionTypeUnspecified => {
            Err(ActionConversionError::UnspecifiedAction)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_paired_recovery_actions() {
        assert_eq!(
            paired_recovery_action(ContainmentActionType::ActionTypeCgroupFreeze).unwrap(),
            ContainmentActionType::ActionTypeCgroupThaw
        );
        assert_eq!(
            paired_recovery_action(ContainmentActionType::ActionTypeBpfLsmBlock).unwrap(),
            ContainmentActionType::ActionTypeBpfLsmRelease
        );
        assert_eq!(
            paired_recovery_action(ContainmentActionType::ActionTypeNetworkIsolate).unwrap(),
            ContainmentActionType::ActionTypeNetworkRelease
        );
        assert_eq!(
            paired_recovery_action(ContainmentActionType::ActionTypeSafeHold).unwrap(),
            ContainmentActionType::ActionTypeSafeHold
        );

        // Irreversible actions reject
        assert!(paired_recovery_action(ContainmentActionType::ActionTypeProcessTerminate).is_err());
        assert!(paired_recovery_action(ContainmentActionType::ActionTypeNodeDrain).is_err());
        assert!(paired_recovery_action(ContainmentActionType::ActionTypeUnspecified).is_err());
    }

    #[test]
    fn test_validate_action_recovery_pair() {
        assert!(validate_action_recovery_pair(
            ContainmentActionType::ActionTypeCgroupFreeze,
            ContainmentActionType::ActionTypeCgroupThaw
        )
        .is_ok());

        // Mismatched / unapproved compensating action fails
        let err = validate_action_recovery_pair(
            ContainmentActionType::ActionTypeCgroupFreeze,
            ContainmentActionType::ActionTypeNetworkRelease,
        )
        .unwrap_err();
        assert!(matches!(
            err,
            ActionConversionError::UnapprovedCompensatingAction { .. }
        ));
    }

    #[test]
    fn test_tier_label_substitution_rejected() {
        for label in &["E0", "E1", "E2", "E3", "tier_1", "TIER2"] {
            let res = parse_action_string(label);
            assert!(
                matches!(
                    res,
                    Err(ActionConversionError::TierLabelSubstitutionDisallowed(_))
                ),
                "label {} should be rejected as tier-label substitution",
                label
            );
        }

        // Canonical action names must pass
        assert_eq!(
            parse_action_string("CGROUP_FREEZE").unwrap(),
            ContainmentActionType::ActionTypeCgroupFreeze
        );
        assert_eq!(
            parse_action_string("ACTION_TYPE_NETWORK_RELEASE").unwrap(),
            ContainmentActionType::ActionTypeNetworkRelease
        );
    }

    #[test]
    fn test_unconstrained_wildcard_release_rejected() {
        // Network release with /0 must reject
        let err =
            validate_resource_scope(ContainmentActionType::ActionTypeNetworkRelease, "0.0.0.0/0")
                .unwrap_err();
        assert!(matches!(
            err,
            ScopeValidationError::UnconstrainedWildcardRelease(_)
        ));

        // Network release with wildcard '*' must reject
        let err = validate_resource_scope(ContainmentActionType::ActionTypeNetworkRelease, "*")
            .unwrap_err();
        assert!(matches!(
            err,
            ScopeValidationError::WildcardResourceDisallowed(_)
        ));

        // Valid CIDR passes
        assert!(validate_resource_scope(
            ContainmentActionType::ActionTypeNetworkRelease,
            "198.51.100.42/32"
        )
        .is_ok());

        // Empty scope retains the cgroup-scoped KARGUS_DENY_SOCKET release path,
        // while whitespace-only scope must still be rejected.
        assert!(
            validate_resource_scope(ContainmentActionType::ActionTypeNetworkRelease, "").is_ok()
        );
        assert!(
            validate_resource_scope(ContainmentActionType::ActionTypeNetworkRelease, "   ")
                .is_err()
        );

        // Root cgroup thaw must reject
        assert!(validate_resource_scope(ContainmentActionType::ActionTypeCgroupThaw, "/").is_err());
    }

    #[test]
    fn test_opcode_validation() {
        assert!(parse_action_type(0).is_err());
        assert_eq!(
            parse_action_type(1).unwrap(),
            ContainmentActionType::ActionTypeCgroupFreeze
        );
        assert_eq!(
            parse_action_type(7).unwrap(),
            ContainmentActionType::ActionTypeCgroupThaw
        );
        assert!(parse_action_type(10).is_err());
        assert!(parse_action_type(-1).is_err());
    }
}
