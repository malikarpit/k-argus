//! # watchdog.rs — Safety & Rollback Watchdog for kargus-chaos
//! Implements a 5-second automatic rollback safety timer with recursive cgroup unfreezing
//! to prevent testbed lockups and ensure fail-safe cleanup.
//! Conforms to Problem 10 §6.1, ADR-0016, and ADR-0024.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::sleep;

pub struct ChaosWatchdog {
    timeout: Duration,
    cgroup_paths: Vec<PathBuf>,
    disarmed: Arc<AtomicBool>,
}

impl ChaosWatchdog {
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn new(cgroup_paths: Vec<PathBuf>, timeout: Duration) -> Self {
        Self {
            timeout,
            cgroup_paths,
            disarmed: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Recursively unfreezes all cgroup.freeze files under the target directory path.
    pub fn unfreeze_recursive(root: &Path) {
        if !root.exists() {
            return;
        }

        let freeze_file = root.join("cgroup.freeze");
        if freeze_file.is_file() {
            if let Ok(mut f) = OpenOptions::new().write(true).open(&freeze_file) {
                let _ = f.write_all(b"0\n");
            }
        }

        if let Ok(entries) = std::fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    Self::unfreeze_recursive(&path);
                }
            }
        }
    }

    /// Spawns the background watchdog timer.
    /// If disarm() is not invoked within the timeout, all managed cgroup hierarchies are recursively unfrozen.
    pub fn arm(&self) -> tokio::task::JoinHandle<()> {
        let timeout = self.timeout;
        let cgroups = self.cgroup_paths.clone();
        let disarmed = Arc::clone(&self.disarmed);

        tokio::spawn(async move {
            sleep(timeout).await;
            if !disarmed.load(Ordering::SeqCst) {
                eprintln!("[!] WATCHDOG FIRED: 5-second safety timer expired; executing emergency recursive rollback...");
                for cg in cgroups {
                    Self::unfreeze_recursive(&cg);
                }

                // If on Linux and /dev/watchdog exists, pulse ping or trigger soft reset if configured
                #[cfg(target_os = "linux")]
                {
                    let dev_wd = Path::new("/dev/watchdog");
                    if dev_wd.exists() {
                        if let Ok(mut f) = OpenOptions::new().write(true).open(dev_wd) {
                            let _ = f.write_all(b"V"); // Clean close magic if supported
                        }
                    }
                }
            }
        })
    }

    /// Disarms the watchdog upon successful and clean completion of an adversarial trial.
    pub fn disarm(&self) {
        self.disarmed.store(true, Ordering::SeqCst);
    }
}
