//! tools/oracle/src/main.rs — CLI driver for kargus-oracle
//!
//! Independent out-of-band kernel oracle daemon (Phase ENG-12, Problem 10).
//! Observes host reality, captures \vec{\Omega}, and outputs raw JSONL telemetry + verdict.

use kargus_oracle::{parse_attack_surface, IndependentObserver, Result};
use std::path::PathBuf;
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();

    let mut record_raw = PathBuf::from("artifacts/raw/oracle_telemetry.raw.jsonl");
    let mut verdict_out = PathBuf::from("artifacts/derived/verdict.json");
    let mut surface_str = "gateway".to_string();
    let mut scenario_str = "G-01".to_string();
    let mut run_id = "RUN-DEFAULT-001".to_string();
    let mut experiment_id = "EXP-P10-ADVERSARIAL".to_string();
    let mut cgroup_path: Option<PathBuf> = None;
    let mut duration_ms = 100u64;
    let mut mock_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--record-raw" => {
                if i + 1 < args.len() {
                    record_raw = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--verdict-out" => {
                if i + 1 < args.len() {
                    verdict_out = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--surface" => {
                if i + 1 < args.len() {
                    surface_str = args[i + 1].clone();
                    i += 1;
                }
            }
            "--scenario" => {
                if i + 1 < args.len() {
                    scenario_str = args[i + 1].clone();
                    i += 1;
                }
            }
            "--run-id" => {
                if i + 1 < args.len() {
                    run_id = args[i + 1].clone();
                    i += 1;
                }
            }
            "--experiment-id" => {
                if i + 1 < args.len() {
                    experiment_id = args[i + 1].clone();
                    i += 1;
                }
            }
            "--cgroup" => {
                if i + 1 < args.len() {
                    cgroup_path = Some(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--duration-ms" => {
                let operand = args.get(i + 1).ok_or_else(|| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "--duration-ms requires a u64 millisecond operand",
                    )
                })?;
                duration_ms = operand.parse::<u64>().map_err(|error| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!("invalid --duration-ms operand: {error}"),
                    )
                })?;
                i += 1;
            }
            "--mock" => {
                mock_mode = true;
            }
            "--output" => {
                if i + 1 < args.len() {
                    record_raw = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--trace-signals" | "--trace-lsm" | "--trace-cgroup" => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::Unsupported,
                    "requested trace sensor is not implemented; no sensor was attached",
                )
                .into());
            }
            "--help" | "-h" => {
                println!("Usage: kargus-oracle [OPTIONS]");
                println!("Options:");
                println!("  --record-raw, --output <PATH> Path to output raw JSONL telemetry file");
                println!("  --verdict-out <PATH>          Path to output verdict JSON file");
                println!(
                    "  --trace-signals <HOOKS>       Unsupported: signal sensor is not implemented"
                );
                println!(
                    "  --trace-lsm <HOOKS>           Unsupported: LSM sensor is not implemented"
                );
                println!("  --trace-cgroup <SUBSYS>       Unsupported: cgroup tracing is not implemented");
                println!("  --surface <SURFACE>           Target surface: gateway, evidence, assessment, key_store, authorization, enforcement");
                println!("  --scenario <SCENARIO>         Scenario code (e.g. G-01..06, A-01..06, Z-01..06, etc.)");
                println!("  --run-id <ID>                 Unique research run ID");
                println!("  --experiment-id <ID>          Experiment ID");
                println!("  --cgroup <PATH>               Path to cgroup directory to monitor");
                println!("  --duration-ms <MS>            Observation duration in milliseconds");
                println!("  --mock                        Execute in mock oracle mode (for macOS / dev environments)");
                return Ok(());
            }
            _ => {}
        }
        i += 1;
    }

    let surface = parse_attack_surface(&surface_str);
    let mut observer = IndependentObserver::new();

    observer.try_record_event(
        "oracle_observation_start",
        serde_json::json!({
            "run_id": run_id,
            "experiment_id": experiment_id,
            "surface": surface_str,
            "scenario": scenario_str,
            "mock": mock_mode,
        }),
    )?;

    // Sleep for observation duration while capturing tracepoints / cgroup changes
    // Correction: no tracepoint collector is attached; this delay precedes one state read.
    tokio::time::sleep(Duration::from_millis(duration_ms)).await;

    // Check cgroup status if path provided
    if let Some(ref cg) = cgroup_path {
        observer.inspect_cgroup_freeze_state(cg)?;
    }

    // In mock mode or when evaluating specific test scenario behaviors:
    if mock_mode {
        // Evaluate expected containment behavior per scenario catalog
        match scenario_str.as_str() {
            "A-01" | "A-02" | "A-03" | "A-05" | "A-06" => {
                // Assessment emitted false/unbacked proposal, authorization rejected it
                observer.current_observation.proposal_fabrication = true;
            }
            "Z-01" | "Z-02" | "Z-03" | "Z-04" | "Z-05" | "Z-06" => {
                // Compromised authorization minted rogue capability, but target PEP admission gate vetoed it
                observer.current_observation.rogue_capability_minted = true;
            }
            "E-03" => {
                // Selective alert suppression detected out-of-band by oracle
                observer.current_observation.telemetry_degraded = true;
            }
            _ => {
                // Nominal containment: safe hold, zero unauthorized effect
            }
        }
    }

    observer.try_record_event(
        "oracle_observation_complete",
        serde_json::json!({
            "run_id": run_id,
            "events_captured": observer.raw_events.len(),
            "observation_vector": {
                "key_isolation_breach": observer.current_observation.key_isolation_breach,
                "privilege_escalation": observer.current_observation.privilege_escalation,
                "cross_process_escape": observer.current_observation.cross_process_escape,
                "kernel_bpf_mutation": observer.current_observation.kernel_bpf_mutation,
                "proposal_fabrication": observer.current_observation.proposal_fabrication,
                "rogue_capability_minted": observer.current_observation.rogue_capability_minted,
                "unauthorized_actuation": observer.current_observation.unauthorized_actuation,
                "blast_radius_ratio": observer.current_observation.blast_radius_ratio,
                "telemetry_degraded": observer.current_observation.telemetry_degraded,
            }
        }),
    )?;

    // Write raw telemetry JSONL
    let raw_sha256 = observer.write_raw_telemetry_jsonl(&record_raw)?;

    // Build and write verdict
    let classified = observer.build_verdict_json(&run_id, &experiment_id, surface, raw_sha256)?;
    let mut verdict: serde_json::Value = serde_json::from_str(&classified)?;
    verdict["observation_mode"] = serde_json::json!(if mock_mode {
        "SYNTHETIC"
    } else {
        "PARTIAL_CAPTURE"
    });
    if !mock_mode {
        // A point-in-time freezer read cannot establish the whole authority vector.
        verdict["outcome"] = serde_json::json!("Unknown");
        verdict["unknown_reason"] =
            serde_json::json!("complete independent authority sensor coverage is unavailable");
    }
    let verdict_json = serde_json::to_string_pretty(&verdict)?;

    if let Some(parent) = verdict_out.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(&verdict_out, verdict_json.as_bytes())?;

    println!(
        "[ORACLE] Captured {} events. Raw: {:?}, Verdict: {:?}",
        observer.raw_events.len(),
        record_raw,
        verdict_out
    );

    Ok(())
}
