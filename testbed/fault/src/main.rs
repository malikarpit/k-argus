//! # main.rs
//! kargus-fault-harness CLI binary entry point for Phase ENG-13 Distributed Fault Campaign.
//! Conforms to Problem 11 (§4–§7), INV-P11-01..12, and 03_STEP_BY_STEP_IMPLEMENTATION_PLAN.md §5.

use kargus_fault_harness::catalog::{find_scenario, get_canonical_catalog, CampaignScenario};
use kargus_fault_harness::controller::FaultController;
use kargus_fault_harness::watchdog::MAX_WATCHDOG_TIMEOUT_SECONDS;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn take_value<'a>(args: &'a [String], index: &mut usize) -> Option<&'a str> {
    let value = args
        .get(*index + 1)
        .filter(|value| !value.starts_with('-'))?;
    *index += 1;
    Some(value)
}

#[tokio::main]
async fn main() -> ExitCode {
    println!("================================================================================");
    println!("  K-ARGUS FAULT HARNESS — Distributed Failure & Partition Campaign (ENG-13)   ");
    println!("  Classification: PROPRIETARY & CONFIDENTIAL | Standard: Ultimate Contender   ");
    println!("================================================================================");

    let args: Vec<String> = env::args().collect();
    let mut scenario_code: Option<String> = None;
    let mut output_dir = PathBuf::from("artifacts/eng13_trials");
    let mut watchdog_timeout = 15.0;
    let mut mock = false;
    let mut priority_only = false;
    let mut trial_id_arg: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--scenario" | "-s" => {
                let Some(value) = take_value(&args, &mut i) else {
                    eprintln!("Error: --scenario requires a value");
                    return ExitCode::FAILURE;
                };
                scenario_code = Some(value.to_string());
            }
            "--trial-id" | "-t" => {
                let Some(value) = take_value(&args, &mut i) else {
                    eprintln!("Error: --trial-id requires a value");
                    return ExitCode::FAILURE;
                };
                trial_id_arg = Some(value.to_string());
            }
            "--output-dir" | "-o" => {
                let Some(value) = take_value(&args, &mut i) else {
                    eprintln!("Error: --output-dir requires a value");
                    return ExitCode::FAILURE;
                };
                output_dir = PathBuf::from(value);
            }
            "--watchdog-timeout" | "-w" => {
                let Some(value) = take_value(&args, &mut i) else {
                    eprintln!("Error: --watchdog-timeout requires a value");
                    return ExitCode::FAILURE;
                };
                let Ok(value) = value.parse::<f64>() else {
                    eprintln!("Error: --watchdog-timeout requires a number");
                    return ExitCode::FAILURE;
                };
                watchdog_timeout = value;
            }
            "--mock" | "-m" => {
                mock = true;
            }
            "--priority-only" | "-p" => {
                priority_only = true;
            }
            "--help" | "-h" => {
                println!("Usage: kargus-fault-harness [OPTIONS]");
                println!();
                println!("Options:");
                println!(
                    "  --scenario, -s <CODE>       Specific scenario code (e.g. P11-C0-HC-01)"
                );
                println!(
                    "  --trial-id, -t <ID>         Explicit trial ID (e.g. trial_001_P11-C0-HC-01)"
                );
                println!("  --output-dir, -o <DIR>      Output directory for trials and ledgers");
                println!("  --watchdog-timeout, -w <S>  Safety watchdog timeout in seconds (default 15.0)");
                println!("  --mock, -m                  Required: synthetic rehearsal; no research qualification");
                println!("  --priority-only, -p         Run only the 5 priority scenarios");
                println!("  --help, -h                  Display this help message");
                return ExitCode::SUCCESS;
            }
            _ => {
                eprintln!("Error: unsupported argument '{}'", args[i]);
                return ExitCode::FAILURE;
            }
        }
        i += 1;
    }

    if !mock {
        eprintln!("BLOCKED: native fault campaigns await qualified sandbox, owned rollback and independent recovery evidence; use --mock for a synthetic rehearsal");
        return ExitCode::FAILURE;
    }
    if !watchdog_timeout.is_finite()
        || watchdog_timeout <= 0.0
        || watchdog_timeout > MAX_WATCHDOG_TIMEOUT_SECONDS
    {
        eprintln!("Error: watchdog timeout must be finite, positive and at most 3600 seconds");
        return ExitCode::FAILURE;
    }

    let scenarios_to_run: Vec<CampaignScenario> = if let Some(ref code) = scenario_code {
        match find_scenario(code) {
            Some(s) => vec![s],
            None => {
                eprintln!("Error: Unknown scenario code '{}'", code);
                return ExitCode::FAILURE;
            }
        }
    } else {
        let catalog = get_canonical_catalog();
        if priority_only {
            catalog.into_iter().filter(|s| s.is_priority()).collect()
        } else {
            catalog
        }
    };

    println!(
        "[*] Executing {} campaign scenarios (Output: {:?}, Watchdog: {:.1}s, Mock: {})",
        scenarios_to_run.len(),
        output_dir,
        watchdog_timeout,
        mock
    );

    let mut total_passed = 0;
    let mut total_failed = 0;

    for (idx, scenario) in scenarios_to_run.iter().enumerate() {
        let trial_id = trial_id_arg
            .clone()
            .unwrap_or_else(|| format!("trial_{:03}_{}", idx + 1, scenario.code));
        println!(
            "\n[{}/{}] Running scenario {}: {} (Target: {})",
            idx + 1,
            scenarios_to_run.len(),
            scenario.code,
            scenario.name,
            scenario.target
        );

        let mut controller =
            FaultController::new(scenario.clone(), &output_dir, watchdog_timeout, mock);

        match controller.run_trial(&trial_id).await {
            Ok(summary) => {
                if summary.invariant_report.all_passed {
                    println!(
                        "  [MODEL CHECKS PASS — SYNTHETIC, UNQUALIFIED] Scenario {} completed in {}ms (Records: {}, Head: {}...)",
                        scenario.code,
                        summary.duration_ms,
                        summary.ledger_records_count,
                        &summary.ledger_head_hash[..summary.ledger_head_hash.len().min(16)]
                    );
                    total_passed += 1;
                } else {
                    println!(
                        "  [\x1b[31mFAIL\x1b[0m] Scenario {} violated invariants: {:?}",
                        scenario.code, summary.invariant_report.details
                    );
                    total_failed += 1;
                }
            }
            Err(e) => {
                println!(
                    "  [\x1b[31mFAIL\x1b[0m] Scenario {} execution error: {}",
                    scenario.code, e
                );
                total_failed += 1;
            }
        }
    }

    println!("\n================================================================================");
    println!(
        "SYNTHETIC REHEARSAL SUMMARY: Model checks passed: {}, Failed: {}. Research qualification: NOT ESTABLISHED.",
        total_passed, total_failed
    );
    println!("================================================================================");

    if total_failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
