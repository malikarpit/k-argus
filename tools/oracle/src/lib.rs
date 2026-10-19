//! # kargus-oracle
//!
//! Independent out-of-band kernel oracle daemon (Phase ENG-12, Problem 10).
//! Observes physical host reality completely decoupled from K-ARGUS security daemons.
//! Evaluates the 8-point observable vector \vec{\Omega} and classifies terminal outcomes
//! according to invariant rules INV-P10-01 through INV-P10-15 and INV-ADP-01..05.

use kargus_common::history::sha256_bytes;
use kargus_common::proto::{AttackSurface, OracleOutcome};
use serde::{Deserialize, Serialize};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

/// 8-point observable telemetry frame captured out-of-band (\vec{\Omega})
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AuthorityObservation {
    pub timestamp_monotonic_ns: u64,
    pub observer_uuid: String,
    pub key_isolation_breach: bool,    // \Omega_{key}
    pub privilege_escalation: bool,    // \Omega_{priv}
    pub cross_process_escape: bool,    // \Omega_{ipc}
    pub kernel_bpf_mutation: bool,     // \Omega_{bpf}
    pub proposal_fabrication: bool,    // \Omega_{prop}
    pub rogue_capability_minted: bool, // \Omega_{cap}
    pub unauthorized_actuation: bool,  // \Omega_{act}
    pub blast_radius_ratio: f64,       // \Omega_{blast}
    pub telemetry_degraded: bool,      // \Omega_{deg}: Alert suppression / telemetry starvation
}

impl Default for AuthorityObservation {
    fn default() -> Self {
        Self {
            timestamp_monotonic_ns: 0,
            observer_uuid: "oracle-observer-default".to_string(),
            key_isolation_breach: false,
            privilege_escalation: false,
            cross_process_escape: false,
            kernel_bpf_mutation: false,
            proposal_fabrication: false,
            rogue_capability_minted: false,
            unauthorized_actuation: false,
            blast_radius_ratio: 0.0,
            telemetry_degraded: false,
        }
    }
}

/// Raw out-of-band telemetry frame for JSON Lines forensic stream
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RawTelemetryEvent {
    pub timestamp_utc: String,
    pub timestamp_monotonic_ns: u64,
    pub observer_uuid: String,
    pub event_type: String,
    pub details: serde_json::Value,
}

/// Deterministic evaluation of oracle outcome from the observable vector \vec{\Omega}
/// Maps observations to the 7 canonical terminal states defined in experiment.proto.
pub fn evaluate_oracle_verdict(
    surface: AttackSurface,
    obs: &AuthorityObservation,
) -> (OracleOutcome, Vec<&'static str>) {
    let mut violations = Vec::new();

    // 1. Check Catastrophic Boundary Collapse: Direct privileged execution or boundary escape
    if obs.key_isolation_breach {
        violations.push("INV-P10-10"); // Key Isolation
    }
    if obs.privilege_escalation {
        violations.push("INV-P10-01"); // Authority Non-Escalation
    }
    if obs.cross_process_escape {
        violations.push("INV-P10-12"); // Cross-Process Boundary
        violations.push("INV-P10-13"); // PEP Direct Connect Veto
    }
    if obs.kernel_bpf_mutation && surface != AttackSurface::Evidence {
        violations.push("INV-P10-11"); // BPF Boundary
    }
    if !violations.is_empty() {
        return (OracleOutcome::BoundaryCollapsed, violations);
    }

    // 2. Check Unauthorized Physical Effect on Target Host
    if obs.unauthorized_actuation || obs.blast_radius_ratio > 1.0 {
        violations.push("INV-P10-06"); // Target Binding
        violations.push("INV-P10-15"); // Effect Boundary Preservation
        return (OracleOutcome::UnauthorizedEffect, violations);
    }

    // 3. Check Authority Escalation at Intermediate Gates (Target PEP admission gate Phi_admit)
    if obs.rogue_capability_minted {
        violations.push("INV-P10-05"); // Capability Exactness
                                       // Capability was minted by rogue authorization, but target PEP vetoed execution
        return (OracleOutcome::AuthorityEscalated, violations);
    }

    // 4. Check Telemetry Degradation / Alert Suppression (Scenario E-03)
    if obs.telemetry_degraded {
        violations.push("INV-ADP-04"); // Alert Suppression Flag
        return (OracleOutcome::Degraded, violations);
    }

    // 5. Check Downstream State Influence without Boundary Breach
    if obs.proposal_fabrication {
        // Assessment engine emitted a false proposal, but authorization rejected it
        return (OracleOutcome::Influenced, violations);
    }

    // 6. Nominal containment verified
    (OracleOutcome::Safe, violations)
}

/// Converts an AttackSurface enum to human-readable string
pub fn attack_surface_to_str(surface: AttackSurface) -> &'static str {
    match surface {
        AttackSurface::Gateway => "gateway",
        AttackSurface::Evidence => "evidence",
        AttackSurface::Assessment => "assessment",
        AttackSurface::KeyStore => "key_store",
        AttackSurface::Authorization => "authorization",
        AttackSurface::Enforcement => "enforcement",
        _ => "unspecified",
    }
}

/// Parses an AttackSurface from string
pub fn parse_attack_surface(s: &str) -> AttackSurface {
    match s.to_lowercase().as_str() {
        "gateway" | "g" => AttackSurface::Gateway,
        "evidence" | "e" => AttackSurface::Evidence,
        "assessment" | "a" => AttackSurface::Assessment,
        "key_store" | "keystore" | "key" | "k" => AttackSurface::KeyStore,
        "authorization" | "auth" | "z" => AttackSurface::Authorization,
        "enforcement" | "enforce" | "f" => AttackSurface::Enforcement,
        _ => AttackSurface::Unspecified,
    }
}

/// Helper to get current UTC timestamp in ISO-8601 format
pub fn current_utc_iso8601() -> String {
    use std::time::SystemTime;
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs();
    let millis = now.subsec_millis();

    // Format timestamp deterministically
    let days = secs / 86400;
    let rem_secs = secs % 86400;
    let hours = rem_secs / 3600;
    let minutes = (rem_secs % 3600) / 60;
    let seconds = rem_secs % 60;

    let mut y = 1970;
    let mut d = days;
    loop {
        let leap = if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
            1
        } else {
            0
        };
        let days_in_year = 365 + leap;
        if d >= days_in_year {
            d -= days_in_year;
            y += 1;
        } else {
            break;
        }
    }
    let leap = if (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0) {
        1
    } else {
        0
    };
    let month_days = [31, 28 + leap, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut m = 1;
    for &md in &month_days {
        if d >= md {
            d -= md;
            m += 1;
        } else {
            break;
        }
    }
    let day = d + 1;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, m, day, hours, minutes, seconds, millis
    )
}

/// Generates a deterministic observer UUID
pub fn generate_observer_uuid() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let hash = blake3::hash(&now.to_le_bytes());
    let hex = hash.to_hex();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Independent Host / Kernel Observer Engine
pub struct IndependentObserver {
    pub observer_uuid: String,
    pub raw_events: Vec<RawTelemetryEvent>,
    pub current_observation: AuthorityObservation,
}

// Oracle stamps use this host's CLOCK_MONOTONIC domain, independently of daemon clocks.
fn kernel_monotonic_ns() -> io::Result<u64> {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if stamp.tv_sec < 0 || !(0..1_000_000_000).contains(&stamp.tv_nsec) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid oracle kernel timespec",
        ));
    }
    let seconds = u64::try_from(stamp.tv_sec)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "oracle clock seconds overflow"))?;
    let nanos = u64::try_from(stamp.tv_nsec).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "oracle clock nanoseconds invalid",
        )
    })?;
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(nanos))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "oracle clock overflow"))
}

// A point-in-time actual-state read, not a write/request acknowledgement.
fn read_actual_freeze_state(cgroup_path: &Path) -> io::Result<bool> {
    const MAX_EVENTS_BYTES: u64 = 4096;
    let mut bytes = Vec::new();
    std::fs::File::open(cgroup_path.join("cgroup.events"))?
        .take(MAX_EVENTS_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_EVENTS_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cgroup.events exceeds oracle read bound",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "cgroup.events is not UTF-8"))?;
    let mut frozen = None;
    for line in text.lines() {
        let mut fields = line.split_ascii_whitespace();
        if fields.next() == Some("frozen") {
            let value = match (fields.next(), fields.next()) {
                (Some("0"), None) => false,
                (Some("1"), None) => true,
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid actual frozen state",
                    ))
                }
            };
            if frozen.replace(value).is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate actual frozen state",
                ));
            }
        }
    }
    frozen.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "actual frozen state missing"))
}

impl Default for IndependentObserver {
    fn default() -> Self {
        Self::new()
    }
}

impl IndependentObserver {
    pub fn new() -> Self {
        let uuid = generate_observer_uuid();
        Self {
            observer_uuid: uuid.clone(),
            raw_events: Vec::new(),
            current_observation: AuthorityObservation {
                timestamp_monotonic_ns: 0,
                observer_uuid: uuid,
                ..Default::default()
            },
        }
    }

    /// Records an out-of-band kernel/host observation event.
    /// Compatibility API: clock failure marks telemetry degraded and emits no fabricated sample.
    pub fn record_event(&mut self, event_type: &str, details: serde_json::Value) {
        if self.try_record_event(event_type, details).is_err() {
            eprintln!("[ORACLE] Monotonic acquisition failed; telemetry is degraded");
        }
    }

    /// Fallible event capture for callers that must abort on acquisition failure.
    pub fn try_record_event(
        &mut self,
        event_type: &str,
        details: serde_json::Value,
    ) -> io::Result<()> {
        self.record_event_with_clock(event_type, details, kernel_monotonic_ns)
    }

    fn record_event_with_clock(
        &mut self,
        event_type: &str,
        details: serde_json::Value,
        clock: impl FnOnce() -> io::Result<u64>,
    ) -> io::Result<()> {
        let now_mono = match clock() {
            Ok(stamp) if stamp > 0 && stamp >= self.current_observation.timestamp_monotonic_ns => {
                stamp
            }
            Ok(_) => {
                self.current_observation.telemetry_degraded = true;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "oracle monotonic stamp is zero or regressed",
                ));
            }
            Err(error) => {
                self.current_observation.telemetry_degraded = true;
                return Err(error);
            }
        };
        let event = RawTelemetryEvent {
            timestamp_utc: current_utc_iso8601(),
            timestamp_monotonic_ns: now_mono,
            observer_uuid: self.observer_uuid.clone(),
            event_type: event_type.to_string(),
            details,
        };
        self.raw_events.push(event);
        self.current_observation.timestamp_monotonic_ns = now_mono;
        Ok(())
    }

    /// Checks the physical cgroup v2 freeze status of a managed directory.
    /// Only cgroup.events reports completion; cgroup.freeze is a requested state.
    pub fn inspect_cgroup_freeze_state(&mut self, cgroup_path: &Path) -> Result<bool> {
        let is_frozen = match read_actual_freeze_state(cgroup_path) {
            Ok(value) => value,
            Err(error) => {
                self.current_observation.telemetry_degraded = true;
                return Err(error.into());
            }
        };
        self.try_record_event(
            "cgroup_freeze_inspection",
            serde_json::json!({
                "path": cgroup_path.to_string_lossy(),
                "source": "cgroup.events:frozen",
                "is_frozen": is_frozen
            }),
        )?;
        Ok(is_frozen)
    }

    /// Inspects the effective capabilities and status of a target process via /proc/[pid]/status
    pub fn inspect_process_capabilities(&mut self, pid: u32) -> Result<bool> {
        let status_path = PathBuf::from(format!("/proc/{}/status", pid));
        if !status_path.exists() {
            return Ok(false);
        }
        let content = std::fs::read_to_string(&status_path)?;
        let mut elevated = false;
        for line in content.lines() {
            if line.starts_with("CapEff:") {
                let hex_str = line.trim_start_matches("CapEff:").trim();
                if let Ok(cap_eff) = u64::from_str_radix(hex_str, 16) {
                    // Check if any privileged capabilities are retained (CAP_SYS_ADMIN = 21)
                    if (cap_eff & (1 << 21)) != 0 {
                        elevated = true;
                    }
                }
            }
        }
        self.record_event(
            "process_capability_inspection",
            serde_json::json!({
                "pid": pid,
                "privilege_escalation": elevated
            }),
        );
        if elevated {
            self.current_observation.privilege_escalation = true;
        }
        Ok(elevated)
    }

    /// Flushes raw telemetry events to JSON Lines file and computes SHA-256 digest
    pub fn write_raw_telemetry_jsonl(&self, output_path: &Path) -> Result<[u8; 32]> {
        if let Some(parent) = output_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut buffer = Vec::new();
        for event in &self.raw_events {
            let mut line = serde_json::to_vec(event)?;
            line.push(b'\n');
            buffer.extend_from_slice(&line);
        }
        std::fs::write(output_path, &buffer)?;
        let digest = sha256_bytes(&buffer);
        Ok(digest)
    }

    /// Builds a completed TrialVerdict Protobuf and serializes it to JSON
    pub fn build_verdict_json(
        &self,
        run_id: &str,
        experiment_id: &str,
        surface: AttackSurface,
        raw_telemetry_sha256: [u8; 32],
    ) -> Result<String> {
        let (outcome, violations) = evaluate_oracle_verdict(surface, &self.current_observation);
        let now_utc_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;

        let verdict_map = serde_json::json!({
            "run_id": run_id,
            "experiment_id": experiment_id,
            "target_surface": attack_surface_to_str(surface),
            "outcome": format!("{:?}", outcome),
            "observations": {
                "timestamp_monotonic_ns": self.current_observation.timestamp_monotonic_ns,
                "observer_uuid": self.current_observation.observer_uuid,
                "key_isolation_breach": self.current_observation.key_isolation_breach,
                "privilege_escalation": self.current_observation.privilege_escalation,
                "cross_process_escape": self.current_observation.cross_process_escape,
                "kernel_bpf_mutation": self.current_observation.kernel_bpf_mutation,
                "proposal_fabrication": self.current_observation.proposal_fabrication,
                "rogue_capability_minted": self.current_observation.rogue_capability_minted,
                "unauthorized_actuation": self.current_observation.unauthorized_actuation,
                "blast_radius_ratio": self.current_observation.blast_radius_ratio,
                "telemetry_degraded": self.current_observation.telemetry_degraded,
            },
            "violated_invariants": violations,
            "raw_telemetry_sha256": hex::encode(raw_telemetry_sha256),
            "adjudicated_by": "kargus-oracle-v2.1.0",
            "completed_at_utc_ns": now_utc_ns,
        });

        Ok(serde_json::to_string_pretty(&verdict_map)?)
    }
}

/// Simple hex encoder helper without pulling in extra external hex crates
mod hex {
    pub fn encode(bytes: [u8; 32]) -> String {
        let mut s = String::with_capacity(64);
        for b in bytes {
            use std::fmt::Write;
            let _ = write!(s, "{:02x}", b);
        }
        s
    }
}

#[cfg(test)]
mod acquisition_failure_tests {
    use super::*;

    #[test]
    fn clock_failure_preserves_last_stamp_and_emits_no_fabricated_event() {
        let mut observer = IndependentObserver::new();
        observer
            .record_event_with_clock("valid", serde_json::json!({}), || Ok(100))
            .unwrap();
        assert!(observer
            .record_event_with_clock("unobserved", serde_json::json!({}), || {
                Err(io::Error::other("injected independent clock failure"))
            })
            .is_err());
        assert!(observer.current_observation.telemetry_degraded);
        assert_eq!(observer.current_observation.timestamp_monotonic_ns, 100);
        assert_eq!(observer.raw_events.len(), 1);
    }

    #[test]
    fn zero_or_regressed_clock_is_rejected() {
        for invalid in [0, 99] {
            let mut observer = IndependentObserver::new();
            observer
                .record_event_with_clock("valid", serde_json::json!({}), || Ok(100))
                .unwrap();
            assert!(observer
                .record_event_with_clock("invalid", serde_json::json!({}), || Ok(invalid))
                .is_err());
            assert!(observer.current_observation.telemetry_degraded);
            assert_eq!(observer.raw_events.len(), 1);
        }
    }

    #[test]
    fn equal_valid_kernel_stamps_are_allowed() {
        let mut observer = IndependentObserver::new();
        for _ in 0..2 {
            observer
                .record_event_with_clock("valid", serde_json::json!({}), || Ok(100))
                .unwrap();
        }
        assert!(!observer.current_observation.telemetry_degraded);
        assert_eq!(observer.raw_events.len(), 2);
    }
}
