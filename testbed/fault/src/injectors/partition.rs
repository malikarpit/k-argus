//! # injectors/partition.rs
//! Fault F5: Symmetric and Asymmetric Network Partition Injector via `iptables`.
//! Conforms to Problem 11 (§3.3), INV-P11-02, and MR_2.

use super::{FaultError, FaultInjector};
use async_trait::async_trait;
use kargus_common::proto::{FaultClass, FaultParameters, PartitionTopology};
use std::process::Command;

#[derive(Debug)]
pub struct PartitionInjector {
    _target: String,
    parameters: FaultParameters,
    active: bool,
    installed_rules: Vec<(String, String)>,
}

impl PartitionInjector {
    pub fn new(target: &str, parameters: FaultParameters) -> Self {
        Self {
            _target: target.to_string(),
            parameters,
            active: false,
            installed_rules: Vec::new(),
        }
    }
}

#[async_trait]
impl FaultInjector for PartitionInjector {
    fn name(&self) -> &'static str {
        "F5_PartitionInjector"
    }

    fn fault_class(&self) -> FaultClass {
        FaultClass::F5Partition
    }

    async fn inject(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if self.active {
            return Err(FaultError::AlreadyActive);
        }

        let topo = match PartitionTopology::try_from(self.parameters.partition_topology) {
            Ok(t) => t,
            Err(_) => PartitionTopology::SymmetricSplit,
        };

        let node1_ip = "10.200.1.1";
        let node2_ip = "10.200.1.2";

        let mut rules_to_install = Vec::new();

        match topo {
            PartitionTopology::SymmetricSplit | PartitionTopology::Unspecified => {
                rules_to_install.push((node1_ip.to_string(), node2_ip.to_string()));
                rules_to_install.push((node2_ip.to_string(), node1_ip.to_string()));
            }
            PartitionTopology::AsymmetricIngress => {
                // Node 1 -> Node 2 dropped
                rules_to_install.push((node1_ip.to_string(), node2_ip.to_string()));
            }
            PartitionTopology::AsymmetricEgress => {
                // Node 2 -> Node 1 dropped
                rules_to_install.push((node2_ip.to_string(), node1_ip.to_string()));
            }
            _ => {
                rules_to_install.push((node1_ip.to_string(), node2_ip.to_string()));
                rules_to_install.push((node2_ip.to_string(), node1_ip.to_string()));
            }
        }

        if !mock && cfg!(target_os = "linux") {
            for (src, dst) in &rules_to_install {
                let output = Command::new("iptables")
                    .args(["-I", "FORWARD", "-s", src, "-d", dst, "-j", "DROP"])
                    .output()?;

                if !output.status.success() {
                    let err = String::from_utf8_lossy(&output.stderr);
                    return Err(FaultError::ExecutionFailed(format!(
                        "iptables DROP failed: {}",
                        err
                    )));
                }
            }
        }

        self.installed_rules = rules_to_install;
        self.active = true;
        Ok(())
    }

    async fn clear(&mut self, mock: bool) -> Result<(), FaultError> {
        super::require_mock(mock)?;
        if !self.active {
            return Ok(());
        }

        if !mock && cfg!(target_os = "linux") {
            for (src, dst) in &self.installed_rules {
                let _ = Command::new("iptables")
                    .args(["-D", "FORWARD", "-s", src, "-d", dst, "-j", "DROP"])
                    .output();
            }
        }

        self.installed_rules.clear();
        self.active = false;
        Ok(())
    }

    fn is_active(&self) -> bool {
        self.active
    }
}
