// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-assess (Rust Bridge & Launcher)
//!
//! Zone 2: Analytical & Independence Assessment Engine.
//!
//! Architectural Note (ADR-0002 & ADR-0014):
//! In accordance with Architecture Decision Record ADR-0002, the canonical Zone 2
//! analytical core (Causal DAG, Pearl counterfactual SCM simulation, Kahn's topological sort,
//! and N_eff independence fusion) is engineered in C++20 located at `services/kargus-assess/`
//! for microsecond graph traversal, zero-allocation memory arenas, and tight OpenSSL integration.
//!
//! This binary provides the Rust workspace operator entrypoint, status monitoring for the
//! Zone 2 UDS ingress socket (`/run/kargus-assess/obs.sock`), and canonical launcher delegation.

use std::env;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;

const ZONE2_SOCKET_PATH: &str = "/run/kargus-assess/obs.sock";

fn check_zone2_socket() -> bool {
    let p = Path::new(ZONE2_SOCKET_PATH);
    if !p.exists() {
        return false;
    }
    UnixStream::connect(p).is_ok()
}

fn print_info() {
    println!("================================================================================");
    println!("  K-ARGUS Zone 2 Analytical Engine (C++20 Core Bridge)");
    println!("================================================================================");
    println!("  Architecture Reference: ADR-0002, ADR-0014, ADR-0018, ADR-0022");
    println!("  Canonical Implementation: services/kargus-assess/ (C++20 Causal DAG)");
    println!("  IPC Ingress Socket: {}", ZONE2_SOCKET_PATH);
    println!("--------------------------------------------------------------------------------");
    if check_zone2_socket() {
        println!(
            "  \x1b[32m[ONLINE]\x1b[0m Canonical Zone 2 C++ daemon is ACTIVE and accepting events."
        );
    } else {
        println!(
            "  \x1b[33m[OFFLINE]\x1b[0m Canonical Zone 2 daemon is not running on {}.",
            ZONE2_SOCKET_PATH
        );
        println!(
            "           Start daemon: kargus-assess --daemon (or systemctl start kargus-assess)"
        );
    }
    println!("================================================================================");
}

fn exec_canonical_cpp_daemon(args: &[String]) {
    // Look for canonical C++ binary in standard locations
    let candidates = [
        "/usr/bin/kargus-assess",
        "/usr/local/bin/kargus-assess",
        "services/kargus-assess/build/kargus-assess",
        "build/assess/kargus-assess",
    ];

    for candidate in &candidates {
        if Path::new(candidate).exists() {
            println!(
                "[*] Delegating execution to canonical C++ Zone 2 daemon at '{}'...",
                candidate
            );
            let mut cmd = Command::new(candidate);
            cmd.args(args);
            match cmd.status() {
                Ok(status) => {
                    std::process::exit(status.code().unwrap_or(0));
                }
                Err(e) => {
                    eprintln!("[FAIL] Failed to execute '{}': {}", candidate, e);
                    std::process::exit(1);
                }
            }
        }
    }

    eprintln!("[FAIL] Canonical C++ daemon 'kargus-assess' not found in search paths:");
    for candidate in &candidates {
        eprintln!("       - {}", candidate);
    }
    eprintln!("       Please build services/kargus-assess via CMake before running daemon.");
    std::process::exit(1);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() > 1 {
        match args[1].as_str() {
            "--status" | "status" => {
                print_info();
                return;
            }
            "--version" | "-v" => {
                println!("kargus-assess (Rust Bridge) v2.1.0-ULTIMATE-CONTENDER");
                println!("Canonical Zone 2 Engine: C++20 services/kargus-assess (ADR-0002)");
                return;
            }
            "--help" | "-h" => {
                println!("Usage: kargus-assess [OPTIONS]");
                println!();
                println!("Options:");
                println!("  --status       Check Zone 2 ingress socket health");
                println!("  --daemon       Delegate to canonical C++ Zone 2 daemon (services/kargus-assess)");
                println!("  --version      Print version and architecture mapping");
                println!("  --help         Print this help message");
                return;
            }
            "--daemon" | "-d" => {
                exec_canonical_cpp_daemon(&args[1..]);
                return;
            }
            _ => {
                exec_canonical_cpp_daemon(&args[1..]);
                return;
            }
        }
    }

    print_info();
}
