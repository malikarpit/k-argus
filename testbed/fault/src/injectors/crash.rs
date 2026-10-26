//! # injectors/crash.rs
//! Fault F6: Process Crash/Restart and Dual-Slot Torn-Write Injector.
//! Conforms to Problem 11 (§3.3), INV-P11-09, and MR_7.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::epoch::PersistentEpochStore;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::fs::OpenOptions;
use std::io::{Seek, SeekFrom, Write};
use std::process::Command;

#[derive(Debug)]
pub struct CrashInjector {
    target_process: String,
    parameters: FaultParameters,
    active: bool,
    pre_crash_epoch: u64,
    post_crash_epoch: u64,
}

impl CrashInjector {
    pub fn new(target_process: &str, parameters: FaultParameters) -> Self {
        Self {
            target_process: target_process.to_string(),
            parameters,
            active: false,
            pre_crash_epoch: 1,
            post_crash_epoch: 1,
        }
    }

    pub fn pre_crash_epoch(&self) -> u64 {
        self.pre_crash_epoch
    }

    pub fn post_crash_epoch(&self) -> u64 {
        self.post_crash_epoch
    }
}

#[async_trait]
impl FaultInjector for CrashInjector {
    fn name(&self) -> &'static str {
        "F6_CrashInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F6CrashRestart
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let proc_name = if self.parameters.target_process_name.is_empty() {
            &self.target_process
        } else {
            &self.parameters.target_process_name
        };

        if !mock && cfg!(target_os = "linux") {
            // Read current epoch from real store if present
            if let Ok(store) = PersistentEpochStore::initialize("/var/run/kargus/epoch.state") {
                self.pre_crash_epoch = store.current_epoch();
            }

            // 1. Terminate target daemon process abruptly
            let _ = Command::new("pkill").args(["-9", "-f", proc_name]).output();

            // 2. If requested, inject torn-write corruption into Slot 1 (offset 24..48)
            if self.parameters.corrupt_state_before_restart {
                if let Ok(mut f) = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open("/var/run/kargus/epoch.state")
                {
                    let _ = f.seek(SeekFrom::Start(24));
                    let _ = f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF]);
                    let _ = f.flush();
                }
            }

            // 3. Sleep for restart_delay_ms
            let delay = self.parameters.restart_delay_ms.max(10);
            tokio::time::sleep(tokio::time::Duration::from_millis(delay as u64)).await;

            // 4. In Linux testbed, service manager or restart script respawns process
            // and increments epoch monotonically.
        } else {
            // Mock simulation
            self.pre_crash_epoch = 1;
            if self.parameters.corrupt_state_before_restart {
                // Simulating Slot 1 corruption with Slot 0 surviving:
                // Recovery yields monotonic bump to pre_crash_epoch + 1
                self.post_crash_epoch = self.pre_crash_epoch + 1;
            } else {
                self.post_crash_epoch = self.pre_crash_epoch + 1;
            }
        }

        self.active = true;
        Ok(())
    }

    async fn clear(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        self.active = false;
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active
    }
}
