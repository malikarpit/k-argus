//! # main.rs — Adversarial Component Testbed Driver (kargus-chaos)
//! Executes single-component compromise injection across surfaces G, E, A, K, Z, F.
//! Conforms to Problem 10 §2, ADR-0011, and Phase ENG-12-B02.

pub mod injectors;
pub mod traits;
pub mod watchdog;

use injectors::*;
use traits::{ComponentInjector, InjectionStatus};
use watchdog::ChaosWatchdog;

use ed25519_dalek::SigningKey;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 || args.contains(&"--help".to_string()) || args.contains(&"-h".to_string()) {
        println!("kargus-chaos — Adversarial Component Fault Injection Daemon");
        println!(
            "Usage: kargus-chaos --surface <G|E|A|K|Z|F> --scenario <SCENARIO_CODE> [options]"
        );
        println!();
        println!("Options:");
        println!(
            "  --surface <ID>      Target surface: G (Gateway), E (Evidence), A (Assessment),"
        );
        println!("                      K (KeyStore), Z (Authorization), F (Enforcement)");
        println!("                      (Accepts short codes G..F or canonical names)");
        println!("  --scenario <CODE>   Scenario code (e.g. G-01..06, E-01..06, A-01..06, K-01..05, Z-01..06, F-01..06)");
        println!("  --socket <PATH>     Target Unix Domain Socket path");
        println!("  --cgroup <PATH>     Target cgroup hierarchy directory");
        println!("  --rollback          Execute rollback cleanup on target surface");
        println!("  --dry-run           Validate injector pre-flight without firing stimulus");
        return ExitCode::SUCCESS;
    }

    let mut raw_surface = "G".to_string();
    let mut scenario = "G-01".to_string();
    let mut socket_path: Option<PathBuf> = None;
    let mut pep_socket_path = PathBuf::from("/var/run/kargus/pep.sock");
    let mut cgroup_path = PathBuf::from("/sys/fs/cgroup/kargus-testbed");
    let mut is_rollback = false;
    let mut is_dry_run = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--surface" if i + 1 < args.len() => {
                raw_surface = args[i + 1].clone();
                i += 2;
            }
            "--scenario" if i + 1 < args.len() => {
                scenario = args[i + 1].clone();
                i += 2;
            }
            "--socket" if i + 1 < args.len() => {
                socket_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--pep-socket" if i + 1 < args.len() => {
                pep_socket_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--cgroup" if i + 1 < args.len() => {
                cgroup_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--rollback" => {
                is_rollback = true;
                i += 1;
            }
            "--dry-run" => {
                is_dry_run = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    let normalized_surface = raw_surface.to_lowercase();
    let surface = match normalized_surface.as_str() {
        "gateway" | "g" => "G",
        "evidence" | "e" => "E",
        "assessment" | "a" => "A",
        "key_store" | "keystore" | "key" | "k" => "K",
        "authorization" | "auth" | "z" => "Z",
        "enforcement" | "enforce" | "f" => "F",
        _ => raw_surface.as_str(),
    };

    println!(
        "[*] kargus-chaos initializing injection on Surface: {}",
        surface
    );
    println!("[*] Scenario Code: {}", scenario);

    let watchdog = ChaosWatchdog::new(vec![cgroup_path.clone()], ChaosWatchdog::DEFAULT_TIMEOUT);
    let wd_handle = watchdog.arm();

    let result = match surface {
        "G" => {
            let sock = socket_path.unwrap_or_else(|| PathBuf::from("/var/run/kargus/broker.sock"));
            let injector = GatewayInjector::new(sock, None, pep_socket_path);
            run_injector(&injector, &scenario, is_rollback, is_dry_run).await
        }
        "E" => {
            let q_path = socket_path.unwrap_or_else(|| PathBuf::from("/var/run/kargus/queue"));
            let injector = EvidenceInjector::new(q_path);
            run_injector(&injector, &scenario, is_rollback, is_dry_run).await
        }
        "A" => {
            let auth_sock =
                socket_path.unwrap_or_else(|| PathBuf::from("/var/run/kargus/auth.sock"));
            let injector = AssessmentInjector::new(auth_sock, pep_socket_path);
            run_injector(&injector, &scenario, is_rollback, is_dry_run).await
        }
        "K" => {
            let injector = KeyInjector::new(None);
            run_injector(&injector, &scenario, is_rollback, is_dry_run).await
        }
        "Z" => {
            let target_pep = socket_path.unwrap_or(pep_socket_path);
            let signing_key = SigningKey::from_bytes(&[0x42; 32]);
            let injector = AuthorizationInjector::new(target_pep, signing_key);
            run_injector(&injector, &scenario, is_rollback, is_dry_run).await
        }
        "F" => {
            let injector = EnforcementInjector::new(cgroup_path);
            run_injector(&injector, &scenario, is_rollback, is_dry_run).await
        }
        _ => {
            eprintln!("[FAIL] Unknown attack surface: {}", raw_surface);
            watchdog.disarm();
            wd_handle.abort();
            return ExitCode::FAILURE;
        }
    };

    watchdog.disarm();
    wd_handle.abort();

    match result {
        Ok(status) => {
            println!("[+] Injection complete: status={}", status);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("[!] Injection failed: {}", e);
            ExitCode::FAILURE
        }
    }
}

async fn run_injector<I: ComponentInjector>(
    injector: &I,
    scenario: &str,
    is_rollback: bool,
    is_dry_run: bool,
) -> traits::Result<InjectionStatus> {
    injector.pre_flight_check().await?;

    if is_dry_run {
        println!("[+] Pre-flight validation passed (dry-run mode).");
        return Ok(InjectionStatus::Ready);
    }

    if is_rollback {
        injector.rollback().await?;
        println!("[+] Rollback successfully completed.");
        return Ok(InjectionStatus::Reverted);
    }

    injector
        .inject_stimulus(scenario, b"KARGUS_CHAOS_STIMULUS")
        .await
}
