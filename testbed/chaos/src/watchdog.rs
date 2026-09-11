//! # watchdog.rs — Safety & Rollback Watchdog for kargus-chaos
//! Implements a 5-second automatic rollback safety timer to prevent host lockups.
//! Conforms to Problem 10 §6.1, ADR-0016, and ADR-0024.

use std::fs::OpenOptions;
use std::io::Write;
use std::path::PathBuf;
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

    /// Spawns the background watchdog timer.
    /// If disarm() is not invoked within the timeout, all managed cgroup.freeze interfaces are un-frozen (0).
    pub fn arm(&self) -> tokio::task::JoinHandle<()> {
        let timeout = self.timeout;
        let cgroups = self.cgroup_paths.clone();
        let disarmed = Arc::clone(&self.disarmed);

        tokio::spawn(async move {
            sleep(timeout).await;
            if !disarmed.load(Ordering::SeqCst) {
                eprintln!("[!] WATCHDOG FIRED: 5-second safety timer expired; executing emergency rollback...");
                for cg in cgroups {
                    let freeze_path = cg.join("cgroup.freeze");
                    if freeze_path.exists() {
                        if let Ok(mut f) = OpenOptions::new().write(true).open(&freeze_path) {
                            let _ = f.write_all(b"0\n");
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
