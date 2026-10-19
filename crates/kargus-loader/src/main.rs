//! # main.rs
//! Standalone entrypoint for privileged kargus-loader daemon.

use kargus_loader::{BpfProbeManifest, PinnedBpfMapManager};
use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("[LOADER] Initializing privileged trusted BPF provisioner (kargus-loader)...");

    let manifest = BpfProbeManifest::from_env_or_default();
    BpfProbeManifest::verify_kernel_version(
        manifest.required_kernel_version_major,
        manifest.required_kernel_version_minor,
    )?;
    println!(
        "[LOADER] Verified kernel baseline requirement: >= {}.{}",
        manifest.required_kernel_version_major, manifest.required_kernel_version_minor
    );

    let map_dir = std::env::var("KARGUS_BPF_PIN_DIR")
        .map(std::path::PathBuf::from)
        .unwrap_or(manifest.pinned_maps_directory);

    if Path::new("/sys/fs/bpf").exists() {
        let _manager = PinnedBpfMapManager::open_or_init(&map_dir).map_err(|e| {
            format!(
                "Failed to acquire exclusive map pin lock on {}: {e}",
                map_dir.display()
            )
        })?;
        println!(
            "[LOADER] Successfully verified pinned map directory: {}",
            map_dir.display()
        );

        let bpf_obj_path = std::env::var("KARGUS_BPF_OBJ_PATH")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|_| {
                std::path::PathBuf::from("/usr/lib/kargus/bpf/kargus_lsm_exec.bpf.o")
            });

        if !bpf_obj_path.exists() {
            return Err(format!(
                "BPF object not found at {}: probe file required on Linux host",
                bpf_obj_path.display()
            )
            .into());
        }

        println!(
            "[LOADER] Validating bytecode digest for {}",
            bpf_obj_path.display()
        );
        let probe_bytes = std::fs::read(&bpf_obj_path).map_err(|e| {
            format!(
                "Could not read BPF object file {}: {e}",
                bpf_obj_path.display()
            )
        })?;

        BpfProbeManifest::validate_probe_digest(&probe_bytes, &manifest.expected_lsm_exec_sha256)
            .map_err(|e| {
            format!(
                "Bytecode digest verification failed for {}: {e}",
                bpf_obj_path.display()
            )
        })?;

        println!("[LOADER] Bytecode digest verified. Initializing in-kernel LSM hooks and pinned maps...");
        let _observer =
            kargus_ebpf::BpfObserver::load_and_attach_with_pins(&bpf_obj_path, Some(&map_dir))
                .map_err(|e| format!("BpfObserver load_and_attach_with_pins failed: {e}"))?;

        println!(
            "[LOADER] Successfully loaded, attached all LSM hooks, and pinned maps to {}",
            map_dir.display()
        );
    } else {
        println!("[LOADER] /sys/fs/bpf not available on current host; running in simulated mode.");
    }

    println!("[LOADER] kargus-loader ready.");
    Ok(())
}
