//! # injectors/resource.rs
//! Fault F7: Resource Exhaustion Injector (cgroups v2 memory.max, cpu.max).
//! Conforms to Problem 11 (§3.3), INV-P11-01, and ADR-0010.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters};
use std::fs;
use std::path::Path;

#[derive(Debug)]
pub struct ResourceInjector {
    cgroup_target: String,
    parameters: FaultParameters,
    active: bool,
}

impl ResourceInjector {
    pub fn new(cgroup_target: &str, parameters: FaultParameters) -> Self {
        Self {
            cgroup_target: cgroup_target.to_string(),
            parameters,
            active: false,
        }
    }
}

#[async_trait]
impl FaultInjector for ResourceInjector {
    fn name(&self) -> &'static str {
        "F7_ResourceInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F7ResourceExhaustion
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        if self.cgroup_target.contains("..") || self.cgroup_target.starts_with('/') {
            return Err(FaultError::InvalidParameters(
                "Path traversal in cgroup target forbidden".to_string(),
            ));
        }

        let cgroup_dir = format!("/sys/fs/cgroup/{}", self.cgroup_target);

        if !mock && cfg!(target_os = "linux") && Path::new(&cgroup_dir).exists() {
            if self.parameters.memory_max_bytes > 0 {
                let mem_path = format!("{}/memory.max", cgroup_dir);
                let _ = fs::write(mem_path, self.parameters.memory_max_bytes.to_string());
            }

            if self.parameters.cpu_quota_pct > 0 {
                let cpu_path = format!("{}/cpu.max", cgroup_dir);
                // 0.5% CPU quota = 5000us per 100000us period
                let quota = (self.parameters.cpu_quota_pct as u64) * 100;
                let _ = fs::write(cpu_path, format!("{} 100000", quota));
            }
        }

        self.active = true;
        Ok(())
    }

    async fn clear(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if !self.active {
            return Ok(());
        }

        if self.cgroup_target.contains("..") || self.cgroup_target.starts_with('/') {
            return Err(FaultError::InvalidParameters(
                "Path traversal in cgroup target forbidden".to_string(),
            ));
        }

        let cgroup_dir = format!("/sys/fs/cgroup/{}", self.cgroup_target);

        if !mock && cfg!(target_os = "linux") && Path::new(&cgroup_dir).exists() {
            let _ = fs::write(format!("{}/memory.max", cgroup_dir), "max");
            let _ = fs::write(format!("{}/cpu.max", cgroup_dir), "max 100000");
        }

        self.active = false;
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active
    }
}
