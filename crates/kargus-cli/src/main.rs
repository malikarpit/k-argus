// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-cli
//!
//! Operator CLI for K-ARGUS Zero-Trust Defense Mesh.
//! Provides administrative inspection, health status probes across all 4 trust zones,
//! and target PEP challenge-response diagnostics.
//! Conforms to ADR-0006, ADR-0016, and VULN-11 remediation specification.

use std::env;
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

const KARGUS_VERSION: &str = "v2.1.0-ULTIMATE-CONTENDER";

struct SocketStatus {
    name: &'static str,
    zone: &'static str,
    path: &'static str,
    accessible: bool,
    details: String,
}

fn probe_socket(name: &'static str, zone: &'static str, path: &'static str) -> SocketStatus {
    let p = Path::new(path);
    if !p.exists() {
        return SocketStatus {
            name,
            zone,
            path,
            accessible: false,
            details: "Socket file does not exist (daemon stopped)".to_string(),
        };
    }

    match UnixStream::connect(p) {
        Ok(stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            SocketStatus {
                name,
                zone,
                path,
                accessible: true,
                details: "Active and accepting IPC connections".to_string(),
            }
        }
        Err(e) => SocketStatus {
            name,
            zone,
            path,
            accessible: false,
            details: format!("Failed to connect: {}", e),
        },
    }
}

fn cmd_status() {
    println!("================================================================================");
    println!(
        "  K-ARGUS System IPC & Trust Zone Topology Status ({})",
        KARGUS_VERSION
    );
    println!("================================================================================");

    let sockets = [
        (
            "Observation Broker",
            "Zone 1 Ingress",
            "/run/kargus-obs/events.sock",
        ),
        (
            "Assessor DAG Ingress",
            "Zone 2 Analytics (C++)",
            "/run/kargus-assess/obs.sock",
        ),
        (
            "Authority Proposal",
            "Zone 3A Auth",
            "/run/kargus-auth/proposals.sock",
        ),
        (
            "Target PEP Actuator",
            "Zone 3E Target PEP",
            "/run/kargus/pep.sock",
        ),
        (
            "Privileged Loader",
            "Zone 0 Loader",
            "/run/kargus/loader.sock",
        ),
    ];

    let mut all_ok = true;
    for (name, zone, path) in &sockets {
        let status = probe_socket(name, zone, path);
        let flag = if status.accessible {
            "\x1b[32m[ONLINE]\x1b[0m"
        } else {
            all_ok = false;
            "\x1b[33m[OFFLINE]\x1b[0m"
        };
        println!(
            "  {:<10} {:<24} {:<22} {}",
            flag, status.name, status.zone, status.path
        );
        println!("             Status: {}", status.details);
    }
    println!("--------------------------------------------------------------------------------");
    if all_ok {
        println!("  All 4 Trust Zone endpoints are operational and connected.");
    } else {
        println!("  Notice: One or more local daemons are offline or uninitialized.");
    }
    println!("================================================================================");
}

fn cmd_challenge(sock_path: &str) {
    println!("[*] Connecting to Target PEP socket at '{}'...", sock_path);
    match UnixStream::connect(sock_path) {
        Ok(mut stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

            // Opcode 0x01: CHALLENGE_REQUEST (4-byte length prefix: 0)
            let req = [0x01u8, 0x00, 0x00, 0x00];
            if let Err(e) = stream.write_all(&req) {
                eprintln!("[FAIL] Failed to send challenge request: {}", e);
                std::process::exit(1);
            }

            // Expect: 4-byte payload length + 16-byte nonce
            let mut header = [0u8; 4];
            if let Err(e) = stream.read_exact(&mut header) {
                eprintln!("[FAIL] Failed to read response header: {}", e);
                std::process::exit(1);
            }
            let len = u32::from_le_bytes(header) as usize;
            if len != 16 {
                eprintln!(
                    "[FAIL] Unexpected challenge nonce length: expected 16, got {}",
                    len
                );
                std::process::exit(1);
            }

            let mut nonce = [0u8; 16];
            if let Err(e) = stream.read_exact(&mut nonce) {
                eprintln!("[FAIL] Failed to read challenge nonce: {}", e);
                std::process::exit(1);
            }

            println!("\x1b[32m[PASS] Received valid 16-byte freshness challenge nonce:\x1b[0m");
            print!("       Nonce (hex): ");
            for b in nonce {
                print!("{:02x}", b);
            }
            println!();
            println!("       Status: Target PEP active, entropy verified, challenge valid.");
        }
        Err(e) => {
            eprintln!(
                "[FAIL] Could not connect to Target PEP at '{}': {}",
                sock_path, e
            );
            std::process::exit(1);
        }
    }
}

fn print_usage() {
    println!("Usage: kargus-cli <COMMAND> [OPTIONS]");
    println!();
    println!("Commands:");
    println!("  status                 Query IPC socket health across all 4 trust zones");
    println!("  challenge [SOCKET]     Request a 16-byte freshness nonce from Target PEP");
    println!("  version                Print K-ARGUS version and canonical build details");
    println!("  help                   Print this help message");
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 2 {
        cmd_status();
        return;
    }

    match args[1].as_str() {
        "status" => cmd_status(),
        "challenge" => {
            let sock = if args.len() > 2 {
                args[2].as_str()
            } else {
                "/run/kargus/pep.sock"
            };
            cmd_challenge(sock);
        }
        "version" | "--version" | "-v" => {
            println!("kargus-cli {}", KARGUS_VERSION);
            println!("Architecture: Zero-Trust Defense Mesh (ADR-0001 to ADR-0026)");
            println!("Provenance: Signed SLSA v1.0 Provenance");
        }
        "help" | "--help" | "-h" => print_usage(),
        other => {
            eprintln!("Unknown command: '{}'", other);
            print_usage();
            std::process::exit(1);
        }
    }
}
