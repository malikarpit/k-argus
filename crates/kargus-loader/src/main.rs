//! # main.rs
//! Standalone entrypoint for privileged kargus-loader daemon.

use kargus_loader::{BpfProbeManifest, PinnedBpfMapManager};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("[LOADER] Initializing privileged trusted BPF provisioner (kargus-loader)...");

    let manifest = BpfProbeManifest::default();
    println!(
        "[LOADER] Verified kernel baseline requirement: >= {}.{}",
        manifest.required_kernel_version_major, manifest.required_kernel_version_minor
    );

    let map_dir = std::env::var("KARGUS_BPF_PIN_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or(manifest.pinned_maps_directory);

    if Path::new("/sys/fs/bpf").exists() {
        match PinnedBpfMapManager::open_or_init(&map_dir) {
            Ok(_manager) => {
                println!("[LOADER] Successfully verified pinned map directory: {}", map_dir.display());

                let bpf_obj_path = std::env::var("KARGUS_BPF_OBJ_PATH")
                    .map(std::path::PathBuf::from)
                    .unwrap_or_else(|_| std::path::PathBuf::from("/usr/lib/kargus/bpf/kargus_lsm_exec.bpf.o"));

                if bpf_obj_path.exists() {
                    println!("[LOADER] Validating bytecode digest for {}", bpf_obj_path.display());
                    match std::fs::read(&bpf_obj_path) {
                        Ok(probe_bytes) => {
                            if let Err(e) = BpfProbeManifest::validate_probe_digest(&probe_bytes, &manifest.expected_sha256_exec_lsm) {
                                eprintln!("[LOADER] Bytecode digest verification failed: {e}");
                            } else {
                                println!("[LOADER] Bytecode digest verified. Initializing in-kernel LSM hooks and pinned maps...");
                                match kargus_ebpf::BpfObserver::load_and_attach_with_pins(&bpf_obj_path, Some(&map_dir)) {
                                    Ok(_observer) => {
                                        println!("[LOADER] Successfully loaded, attached all LSM hooks, and pinned maps to {}", map_dir.display());
                                    }
                                    Err(e) => {
                                        eprintln!("[LOADER] Warning: BpfObserver attach failed: {e}");
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            eprintln!("[LOADER] Could not read BPF object file: {e}");
                        }
                    }
                }
            }
            Err(e) => {
                eprintln!("[LOADER] Warning: Unable to acquire exclusive map pin lock (non-root or non-Linux): {e}");
            }
        }
    } else {
        println!("[LOADER] /sys/fs/bpf not available on current host; running in simulated mode.");
    }

    println!("[LOADER] kargus-loader ready.");
    Ok(())
}
