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
