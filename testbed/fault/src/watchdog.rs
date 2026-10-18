//! # watchdog.rs
//! Automated Safety Watchdog & Rollback Circuit Breakers for Fault Campaigns.
//! Conforms to Problem 11 (§8), ADR-0024, and Phase ENG-13 Batch B02.

use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;

pub const DEFAULT_WATCHDOG_TIMEOUT_SECONDS: f64 = 15.0;

#[derive(Debug)]
pub struct SafetyWatchdog {
    timeout: Duration,
    armed: Arc<AtomicBool>,
    heartbeat_received: Arc<AtomicBool>,
    task_handle: Option<JoinHandle<()>>,
}

impl SafetyWatchdog {
    pub fn new(timeout_seconds: f64) -> Self {
        Self {
            timeout: Duration::from_secs_f64(timeout_seconds),
            armed: Arc::new(AtomicBool::new(false)),
            heartbeat_received: Arc::new(AtomicBool::new(false)),
            task_handle: None,
        }
    }

    pub fn arm(&mut self) {
        self.armed.store(true, Ordering::SeqCst);
        self.heartbeat_received.store(false, Ordering::SeqCst);

        let timeout = self.timeout;
        let armed_flag = self.armed.clone();
        let hb_flag = self.heartbeat_received.clone();

        let handle = tokio::spawn(async move {
            tokio::time::sleep(timeout).await;

            if armed_flag.load(Ordering::SeqCst) && !hb_flag.load(Ordering::SeqCst) {
                eprintln!("\n🚨 [WATCHDOG TRIPPED] Fault campaign trial exceeded {:?} timeout! Triggering emergency rollback circuit breaker...", timeout);
                Self::execute_emergency_rollback();
            }
        });

        self.task_handle = Some(handle);
    }

    pub fn ping(&self) {
        self.heartbeat_received.store(true, Ordering::SeqCst);
    }

    pub fn disarm(&mut self) {
        self.armed.store(false, Ordering::SeqCst);
        if let Some(h) = self.task_handle.take() {
            h.abort();
        }
    }

    pub fn execute_emergency_rollback() {
        if cfg!(target_os = "linux") {
            // 1. Flush iptables rules
            let _ = Command::new("iptables").args(["-F", "FORWARD"]).output();

            // 2. Clear tc qdiscs on bridge & interfaces
            for iface in &[
                "br-kargus",
                "veth-n1",
                "veth-n2",
                "veth-n1-br",
                "veth-n2-br",
            ] {
                let _ = Command::new("tc")
                    .args(["qdisc", "del", "dev", iface, "root"])
                    .output();
            }

            // 3. Forcefully unfreeze target cgroups
            Self::unfreeze_cgroups_recursively(Path::new("/sys/fs/cgroup"));
        }
    }

    fn unfreeze_cgroups_recursively(dir: &Path) {
        if !dir.is_dir() {
            return;
        }

        let freeze_file = dir.join("cgroup.freeze");
        if freeze_file.exists() {
            let _ = fs::write(freeze_file, "0");
        }

        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    Self::unfreeze_cgroups_recursively(&path);
                }
            }
        }
    }
}

impl Drop for SafetyWatchdog {
    fn drop(&mut self) {
        self.disarm();
    }
}
