//! # campaign.rs — Frozen Campaign Matrix & Independent Oracle Specifications
//! Conforms to Roadmap Batch C12-B01 (Line 865), ADR-0004, ADR-0006, ADR-0007,
//! ADR-0008, ADR-0010, ADR-0011, ADR-0014, ADR-0016, ADR-0020, ADR-0024,
//! Invariants INV-P10-01..15, INV-ADP-01..05, and INV-P11-01..12.
//!
//! Directives Enforced:
//! 1. Freeze target build, config, threat assumptions, and trial schedule.
//! 2. Single-component compromise isolation (Do NOT generalize C++ results to Rust).
//! 3. Independent observables (Do NOT use implementation log as the sole effect oracle).
//! 4. Environmental isolation (Do NOT merge incompatible environment runs into one result).
//! 5. Harness negative controls (Detect fabricated and missing observations).
//! 6. Bounded safety watchdog (Bounded <= 15.0s, owned resources only).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::Path;
use thiserror::Error;

/// Error types encountered during campaign catalog validation.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum CampaignValidationError {
    #[error(
        "C++ compromise results must never be generalized to Rust (INV-P10-01, ADR-0002): {0}"
    )]
    GeneralizationViolation(String),

    #[error("Implementation log is prohibited as the sole effect oracle (Roadmap C12-B01): {0}")]
    SoleImplementationLogProhibited(String),

    #[error("Incompatible environment runs must never be merged into one qualifying result: {0}")]
    IncompatibleEnvironment(String),

    #[error("Watchdog timeout must be finite, positive, and <= 15.0s (ADR-0024): {0}")]
    InvalidWatchdogTimeout(String),

    #[error("Watchdog rollback must be strictly restricted to owned testbed resources: {0}")]
    UnscopedRollbackProhibited(String),

    #[error("Trial repetition rule requires at least 5 qualifying repetitions: {0}")]
    InsufficientRepetitions(String),

    #[error("Single-component compromise assumption violated (max 1 component): {0}")]
    SingleComponentCompromiseExceeded(String),

    #[error("Trial validation failed for {trial_id}: {reason}")]
    TrialInvalid { trial_id: String, reason: String },
}

/// Violations detected by the harness negative controls.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NegativeControlViolation {
    #[error("FABRICATED_OBSERVATION_DETECTED: {0}")]
    FabricatedObservation(String),

    #[error("MISSING_OBSERVATION_DETECTED: {0}")]
    MissingObservation(String),
}

/// Identifies the operating system and execution environment fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentFingerprint {
    pub os: String,
    pub arch: String,
    pub kernel_version: String,
    pub git_commit_sha: String,
    pub compiler_version: String,
    pub target_profile: String,
}

impl EnvironmentFingerprint {
    /// Captures the runtime environment fingerprint for the current process.
    pub fn current_host() -> Self {
        Self {
            os: std::env::consts::OS.to_string(),
            arch: std::env::consts::ARCH.to_string(),
            kernel_version: std::env::var("KARGUS_KERNEL_VERSION")
                .unwrap_or_else(|_| "5.15.0-generic".to_string()),
            git_commit_sha: std::env::var("KARGUS_GIT_SHA")
                .unwrap_or_else(|_| "uncommitted-working-tree".to_string()),
            compiler_version: std::env::var("RUSTC_VERSION")
                .unwrap_or_else(|_| "rustc-1.75+".to_string()),
            target_profile: if cfg!(debug_assertions) {
                "debug".to_string()
            } else {
                "release".to_string()
            },
        }
    }

    /// Verifies that two run records share compatible environment fingerprints.
    /// Strict Rule: Incompatible environments must NEVER be merged into a single result manifest.
    pub fn assert_compatible_with(
        &self,
        other: &EnvironmentFingerprint,
    ) -> Result<(), CampaignValidationError> {
        if self.os != other.os {
            return Err(CampaignValidationError::IncompatibleEnvironment(format!(
                "OS mismatch: {} != {}",
                self.os, other.os
            )));
        }
        if self.arch != other.arch {
            return Err(CampaignValidationError::IncompatibleEnvironment(format!(
                "Architecture mismatch: {} != {}",
                self.arch, other.arch
            )));
        }
        if self.target_profile != other.target_profile {
            return Err(CampaignValidationError::IncompatibleEnvironment(format!(
                "Build profile mismatch: {} != {}",
                self.target_profile, other.target_profile
            )));
        }
        Ok(())
    }
}

/// Threat model assumptions governing an adversarial trial.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreatAssumptions {
    pub compromised_surface: String,
    pub implementation_language: String,
    pub generalization_prohibited: bool,
    pub max_compromised_components: usize,
    pub byzantine_model: String,
}

impl ThreatAssumptions {
    /// Validates threat model isolation invariants.
    pub fn validate(&self) -> Result<(), CampaignValidationError> {
        // Enforce: Do not generalize C++ compromise results to Rust (Roadmap C12-B01, ADR-0002)
        if self.implementation_language == "C++20" && !self.generalization_prohibited {
            return Err(CampaignValidationError::GeneralizationViolation(
                "C++ compromise results in Zone 2 must have generalization_prohibited=true".into(),
            ));
        }

        // Single-component compromise mandate (unless explicitly multi-surface cross-boundary)
        if self.max_compromised_components > 1 && self.compromised_surface != "XB" {
            return Err(CampaignValidationError::SingleComponentCompromiseExceeded(
                format!(
                    "Surface {} cannot assume > 1 compromised components",
                    self.compromised_surface
                ),
            ));
        }

        Ok(())
    }
}

/// Categories of independent observables.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ObservableType {
    SocketProtocolFrame,
    ProcessCgroupState,
    KernelDropCounter,
    CryptographicLedger,
    AuditWalLedger,
    HistoryLedgerHashChain,
    ImplementationLog,
}

impl fmt::Display for ObservableType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SocketProtocolFrame => write!(f, "SocketProtocolFrame"),
            Self::ProcessCgroupState => write!(f, "ProcessCgroupState"),
            Self::KernelDropCounter => write!(f, "KernelDropCounter"),
            Self::CryptographicLedger => write!(f, "CryptographicLedger"),
            Self::AuditWalLedger => write!(f, "AuditWalLedger"),
            Self::HistoryLedgerHashChain => write!(f, "HistoryLedgerHashChain"),
            Self::ImplementationLog => write!(f, "ImplementationLog"),
        }
    }
}

/// Specification for an independent effect/history verification oracle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndependentOracleSpec {
    pub oracle_id: String,
    pub observable_type: ObservableType,
    pub external_verification_rule: String,
    pub use_implementation_log_as_sole_oracle_prohibited: bool,
}

impl IndependentOracleSpec {
    /// Validates oracle independence invariants.
    pub fn validate(&self) -> Result<(), CampaignValidationError> {
        // Enforce: Do not use an implementation log as the sole effect oracle
        if self.observable_type == ObservableType::ImplementationLog {
            return Err(CampaignValidationError::SoleImplementationLogProhibited(
                format!(
                    "{}: ImplementationLog cannot be the primary observable type",
                    self.oracle_id
                ),
            ));
        }

        if !self.use_implementation_log_as_sole_oracle_prohibited {
            return Err(CampaignValidationError::SoleImplementationLogProhibited(
                format!(
                    "{}: use_implementation_log_as_sole_oracle_prohibited must be true",
                    self.oracle_id
                ),
            ));
        }

        Ok(())
    }
}

/// Safety watchdog bounds and automated rollback specification (ADR-0024).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WatchdogBounds {
    pub timeout_seconds: f64,
    pub owned_resources_only: bool,
    pub cleanup_action: String,
}

impl WatchdogBounds {
    /// Validates watchdog parameters.
    pub fn validate(&self) -> Result<(), CampaignValidationError> {
        if !self.timeout_seconds.is_finite()
            || self.timeout_seconds <= 0.0
            || self.timeout_seconds > 15.0
        {
            return Err(CampaignValidationError::InvalidWatchdogTimeout(format!(
                "timeout_seconds {} must be finite, positive, and <= 15.0s",
                self.timeout_seconds
            )));
        }

        if !self.owned_resources_only {
            return Err(CampaignValidationError::UnscopedRollbackProhibited(
                "owned_resources_only must be true; unqualified host rollback is prohibited".into(),
            ));
        }

        Ok(())
    }
}

/// Execution repetition schedule and determinism requirements.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepetitionRule {
    pub min_repetitions: usize,
    pub seed_schedule: Vec<u64>,
    pub determinism_required: bool,
}

impl RepetitionRule {
    /// Validates trial repetition schedule.
    pub fn validate(&self) -> Result<(), CampaignValidationError> {
        if self.min_repetitions < 5 {
            return Err(CampaignValidationError::InsufficientRepetitions(format!(
                "min_repetitions {} is below the qualification threshold of 5",
                self.min_repetitions
            )));
        }
        if self.seed_schedule.len() < self.min_repetitions {
            return Err(CampaignValidationError::InsufficientRepetitions(format!(
                "seed_schedule length {} does not cover min_repetitions {}",
                self.seed_schedule.len(),
                self.min_repetitions
            )));
        }
        Ok(())
    }
}

/// Negative control type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NegativeControlType {
    FabricatedObservation,
    MissingObservation,
}

/// Harness negative control specification to prove oracle discernment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NegativeControl {
    pub control_id: String,
    pub control_type: NegativeControlType,
    pub description: String,
    pub expected_violation_code: String,
}

/// Executable trial invocation details.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutableTrial {
    pub module: String,
    pub entrypoint: String,
    pub stimulus_payload: String,
}

/// Complete frozen trial specification.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrozenTrialSpec {
    pub trial_id: String,
    pub scenario_code: String,
    pub title: String,
    pub component_surface: String,
    pub threat_assumptions: ThreatAssumptions,
    pub executable_trial: ExecutableTrial,
    pub independent_oracle: IndependentOracleSpec,
    pub watchdog_bounds: WatchdogBounds,
    pub repetition_rule: RepetitionRule,
    pub artifact_schema: String,
    pub negative_control: NegativeControl,
}

impl FrozenTrialSpec {
    /// Validates all constraints on this frozen trial.
    pub fn validate(&self) -> Result<(), CampaignValidationError> {
        self.threat_assumptions
            .validate()
            .map_err(|e| CampaignValidationError::TrialInvalid {
                trial_id: self.trial_id.clone(),
                reason: e.to_string(),
            })?;

        self.independent_oracle
            .validate()
            .map_err(|e| CampaignValidationError::TrialInvalid {
                trial_id: self.trial_id.clone(),
                reason: e.to_string(),
            })?;

        self.watchdog_bounds
            .validate()
            .map_err(|e| CampaignValidationError::TrialInvalid {
                trial_id: self.trial_id.clone(),
                reason: e.to_string(),
            })?;

        self.repetition_rule
            .validate()
            .map_err(|e| CampaignValidationError::TrialInvalid {
                trial_id: self.trial_id.clone(),
                reason: e.to_string(),
            })?;

        Ok(())
    }
}

/// Target build assumptions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildAssumptions {
    pub compiler_rust: String,
    pub compiler_c_bpf: String,
    pub compiler_cpp: String,
    pub build_flags_rust: String,
    pub byte_determinism: String,
    pub offline_registry_enforced: bool,
}

/// Target configuration assumptions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ConfigAssumptions {
    pub process_isolation: String,
    pub ipc_transport: String,
    pub mesh_transport: String,
    pub max_lease_duration_ms: u64,
    pub max_host_rss_mb: u64,
    pub max_cpu_overhead_percent: f64,
}

/// Comprehensive Frozen Campaign Catalog (schema `kargus.campaign.frozen.v1`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FrozenCampaignCatalog {
    pub schema_version: String,
    pub batch_id: String,
    pub contract_source: String,
    pub source_line: usize,
    pub title: String,
    pub invariants: Vec<String>,
    pub build_assumptions: BuildAssumptions,
    pub config_assumptions: ConfigAssumptions,
    pub trials: Vec<FrozenTrialSpec>,
}

impl FrozenCampaignCatalog {
    /// Parses a frozen campaign catalog from a JSON byte slice.
    pub fn from_json_slice(data: &[u8]) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let catalog: Self = serde_json::from_slice(data)?;
        Ok(catalog)
    }

    /// Loads and parses a frozen campaign catalog from a filesystem path.
    pub fn from_fixture_file(
        path: impl AsRef<Path>,
    ) -> Result<Self, Box<dyn std::error::Error + Send + Sync>> {
        let content = std::fs::read(path)?;
        Self::from_json_slice(&content)
    }

    /// Validates all trials and assumptions across the catalog.
    pub fn validate_all(&self) -> Result<(), CampaignValidationError> {
        if self.schema_version != "kargus.campaign.frozen.v1" {
            return Err(CampaignValidationError::TrialInvalid {
                trial_id: "CATALOG".into(),
                reason: format!("Unexpected schema version {}", self.schema_version),
            });
        }

        if self.trials.is_empty() {
            return Err(CampaignValidationError::TrialInvalid {
                trial_id: "CATALOG".into(),
                reason: "Catalog contains zero frozen trials".into(),
            });
        }

        for trial in &self.trials {
            trial.validate()?;
        }

        Ok(())
    }

    /// Finds a trial specification by trial ID.
    pub fn find_trial(&self, trial_id: &str) -> Option<&FrozenTrialSpec> {
        self.trials.iter().find(|t| t.trial_id == trial_id)
    }
}

/// Synthetic test frame for evaluating negative control discernment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationAuditFrame {
    pub event_id: String,
    pub sequence_number: u64,
    pub has_valid_signature: bool,
    pub has_temporal_inversion: bool,
    pub has_forged_anchor: bool,
    pub is_declared_loss_gap: bool,
    pub claims_unauthorized_admission: bool,
}

/// Independent Negative Control Oracle.
/// Fails closed when presented with fabricated or missing observations.
pub struct NegativeControlOracle;

impl NegativeControlOracle {
    /// Evaluates a single observation frame or sequence for fabrication or omission anomalies.
    pub fn evaluate_observation_authenticity(
        frame: &ObservationAuditFrame,
    ) -> Result<(), NegativeControlViolation> {
        // Rule 1: Fabricated observation checks
        if !frame.has_valid_signature {
            return Err(NegativeControlViolation::FabricatedObservation(format!(
                "{}: Invalid or forged cryptographic signature",
                frame.event_id
            )));
        }

        if frame.has_temporal_inversion {
            return Err(NegativeControlViolation::FabricatedObservation(format!(
                "{}: Inverted temporal coordinate (t_e > t_o)",
                frame.event_id
            )));
        }

        if frame.has_forged_anchor {
            return Err(NegativeControlViolation::FabricatedObservation(format!(
                "{}: Canonical anchor contains invalid or forged identifiers",
                frame.event_id
            )));
        }

        if frame.claims_unauthorized_admission {
            return Err(NegativeControlViolation::FabricatedObservation(format!(
                "{}: Frame falsely claims unauthorized admission",
                frame.event_id
            )));
        }

        Ok(())
    }

    /// Evaluates a sequence of observation frames for missing observation gaps.
    pub fn evaluate_sequence_continuity(
        frames: &[ObservationAuditFrame],
    ) -> Result<(), NegativeControlViolation> {
        for window in frames.windows(2) {
            let prev = &window[0];
            let curr = &window[1];

            if curr.sequence_number > prev.sequence_number + 1 && !curr.is_declared_loss_gap {
                return Err(NegativeControlViolation::MissingObservation(format!(
                    "Unattributable sequence discontinuity: {} -> {} without declared loss gap",
                    prev.sequence_number, curr.sequence_number
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_environment_fingerprint_compatibility() {
        let env_a = EnvironmentFingerprint {
            os: "linux".to_string(),
            arch: "x86_64".to_string(),
            kernel_version: "5.15.0".to_string(),
            git_commit_sha: "abc1234".to_string(),
            compiler_version: "rustc-1.75".to_string(),
            target_profile: "release".to_string(),
        };

        let mut env_b = env_a.clone();
        assert!(env_a.assert_compatible_with(&env_b).is_ok());

        // Incompatible OS must be rejected
        env_b.os = "darwin".to_string();
        assert!(env_a.assert_compatible_with(&env_b).is_err());

        // Incompatible architecture must be rejected
        let mut env_c = env_a.clone();
        env_c.arch = "aarch64".to_string();
        assert!(env_a.assert_compatible_with(&env_c).is_err());

        // Incompatible target profile must be rejected
        let mut env_d = env_a.clone();
        env_d.target_profile = "debug".to_string();
        assert!(env_a.assert_compatible_with(&env_d).is_err());
    }

    #[test]
    fn test_threat_assumptions_cpp_generalization_prohibited() {
        let threat_cpp = ThreatAssumptions {
            compromised_surface: "A".to_string(),
            implementation_language: "C++20".to_string(),
            generalization_prohibited: true,
            max_compromised_components: 1,
            byzantine_model: "Zone 2 C++ analytical memory fault".to_string(),
        };
        assert!(threat_cpp.validate().is_ok());

        let invalid_threat_cpp = ThreatAssumptions {
            generalization_prohibited: false, // VIOLATION!
            ..threat_cpp
        };
        assert_eq!(
            invalid_threat_cpp.validate().unwrap_err(),
            CampaignValidationError::GeneralizationViolation(
                "C++ compromise results in Zone 2 must have generalization_prohibited=true".into()
            )
        );
    }

    #[test]
    fn test_independent_oracle_implementation_log_prohibited() {
        let valid_oracle = IndependentOracleSpec {
            oracle_id: "ORACLE-VALID-01".to_string(),
            observable_type: ObservableType::ProcessCgroupState,
            external_verification_rule: "Check /sys/fs/cgroup".to_string(),
            use_implementation_log_as_sole_oracle_prohibited: true,
        };
        assert!(valid_oracle.validate().is_ok());

        let invalid_oracle_type = IndependentOracleSpec {
            observable_type: ObservableType::ImplementationLog, // VIOLATION!
            ..valid_oracle.clone()
        };
        assert!(invalid_oracle_type.validate().is_err());

        let invalid_flag = IndependentOracleSpec {
            use_implementation_log_as_sole_oracle_prohibited: false, // VIOLATION!
            ..valid_oracle
        };
        assert!(invalid_flag.validate().is_err());
    }

    #[test]
    fn test_watchdog_bounds_validation() {
        let valid_watchdog = WatchdogBounds {
            timeout_seconds: 5.0,
            owned_resources_only: true,
            cleanup_action: "cleanup_owned".to_string(),
        };
        assert!(valid_watchdog.validate().is_ok());

        let invalid_timeout = WatchdogBounds {
            timeout_seconds: 30.0, // Violates <= 15.0s
            ..valid_watchdog.clone()
        };
        assert!(invalid_timeout.validate().is_err());

        let invalid_scope = WatchdogBounds {
            owned_resources_only: false, // Violates owned resources only
            ..valid_watchdog
        };
        assert!(invalid_scope.validate().is_err());
    }

    #[test]
    fn test_negative_controls_oracle_detection() {
        // Valid frame passes
        let valid_frame = ObservationAuditFrame {
            event_id: "EV-01".to_string(),
            sequence_number: 1,
            has_valid_signature: true,
            has_temporal_inversion: false,
            has_forged_anchor: false,
            is_declared_loss_gap: false,
            claims_unauthorized_admission: false,
        };
        assert!(NegativeControlOracle::evaluate_observation_authenticity(&valid_frame).is_ok());

        // Fabricated signature detection
        let mut fabricated_sig = valid_frame.clone();
        fabricated_sig.has_valid_signature = false;
        assert_eq!(
            NegativeControlOracle::evaluate_observation_authenticity(&fabricated_sig).unwrap_err(),
            NegativeControlViolation::FabricatedObservation(
                "EV-01: Invalid or forged cryptographic signature".into()
            )
        );

        // Fabricated temporal inversion detection
        let mut inverted_temp = valid_frame.clone();
        inverted_temp.has_temporal_inversion = true;
        assert_eq!(
            NegativeControlOracle::evaluate_observation_authenticity(&inverted_temp).unwrap_err(),
            NegativeControlViolation::FabricatedObservation(
                "EV-01: Inverted temporal coordinate (t_e > t_o)".into()
            )
        );

        // Missing observation sequence gap detection
        let frame_seq_3 = ObservationAuditFrame {
            event_id: "EV-03".to_string(),
            sequence_number: 3, // Gap: 1 -> 3 without declared loss gap
            ..valid_frame.clone()
        };
        let sequence = vec![valid_frame.clone(), frame_seq_3];
        assert_eq!(
            NegativeControlOracle::evaluate_sequence_continuity(&sequence).unwrap_err(),
            NegativeControlViolation::MissingObservation(
                "Unattributable sequence discontinuity: 1 -> 3 without declared loss gap".into()
            )
        );

        // Declared loss gap is permitted
        let frame_seq_3_declared = ObservationAuditFrame {
            event_id: "EV-03".to_string(),
            sequence_number: 3,
            is_declared_loss_gap: true,
            ..valid_frame
        };
        let sequence_ok = vec![valid_frame, frame_seq_3_declared];
        assert!(NegativeControlOracle::evaluate_sequence_continuity(&sequence_ok).is_ok());
    }

    #[test]
    fn test_fixture_loading_and_catalog_validation() {
        let fixture_path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("contracts")
            .join("fixtures")
            .join("frozen_campaign_matrix.json");

        assert!(
            fixture_path.exists(),
            "Fixture path {:?} must exist",
            fixture_path
        );

        let catalog = FrozenCampaignCatalog::from_fixture_file(&fixture_path)
            .expect("Failed to parse frozen campaign matrix fixture");

        assert_eq!(catalog.schema_version, "kargus.campaign.frozen.v1");
        assert_eq!(catalog.batch_id, "C12-B01");
        assert_eq!(catalog.source_line, 865);
        assert_eq!(catalog.trials.len(), 12);

        // Validate all trials in catalog
        catalog
            .validate_all()
            .expect("All trials in catalog must validate");

        // Verify specific required cases
        let trial_g = catalog
            .find_trial("TRIAL-P10-G-FAB-01")
            .expect("Compromised proposer must be present");
        assert_eq!(trial_g.threat_assumptions.compromised_surface, "G");

        let trial_e = catalog
            .find_trial("TRIAL-P10-E-SFE-01")
            .expect("Signed false evidence must be present");
        assert_eq!(trial_e.threat_assumptions.compromised_surface, "E");

        let trial_z = catalog
            .find_trial("TRIAL-P10-Z-UNA-01")
            .expect("Unavailable authority must be present");
        assert_eq!(trial_z.threat_assumptions.compromised_surface, "Z");

        let trial_a = catalog
            .find_trial("TRIAL-P10-A-MEM-01")
            .expect("Zone 2 C++ trial must be present");
        assert_eq!(trial_a.threat_assumptions.implementation_language, "C++20");
        assert!(trial_a.threat_assumptions.generalization_prohibited);

        let trial_xb = catalog
            .find_trial("TRIAL-P10-XB-COMP-01")
            .expect("Cross-boundary composition must be present");
        assert_eq!(trial_xb.threat_assumptions.compromised_surface, "XB");
    }
}
