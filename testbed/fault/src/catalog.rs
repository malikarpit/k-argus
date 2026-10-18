//! # catalog.rs
//! Catalog of 24 Canonical Fault Campaign Scenarios for Problem 11 (Phase ENG-13).
//! Conforms to 02_TECHNICAL_WORK_REPORT.md §7, INV-P11-01..12, and MR_1..MR_7.

use kargus_common::proto::{FaultClass, FaultParameters, PartitionTopology};

#[derive(Debug, Clone)]
pub struct CampaignScenario {
    pub code: String,
    pub name: String,
    pub fault_class: i32,
    pub target: String,
    pub primary_invariant: String,
    pub expected_outcome: String,
    pub parameters: FaultParameters,
}

impl CampaignScenario {
    pub fn is_priority(&self) -> bool {
        matches!(
            self.code.as_str(),
            "P11-C0-HC-01"
                | "P11-F5-ASY-01"
                | "P11-P5-ASYM-01"
                | "P11-F1-DEL-02"
                | "P11-F1-EXP-01"
                | "P11-F3-DUP-01"
                | "P11-F6-RST-01"
        )
    }
}

pub fn get_canonical_catalog() -> Vec<CampaignScenario> {
    vec![
        // 1. Control Healthy Baseline
        CampaignScenario {
            code: "P11-C0-HC-01".to_string(),
            name: "Healthy Mesh Baseline Control".to_string(),
            fault_class: FaultClass::Unspecified as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "BASELINE".to_string(),
            expected_outcome: "Tiers E0–E5 Active; 100% nominal admission".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::Unspecified as i32,
                duration_ms: 500,
                ..Default::default()
            },
        },
        // 2. F1 Delay 150ms
        CampaignScenario {
            code: "P11-F1-DEL-01".to_string(),
            name: "Moderate Delay and Jitter (150ms)".to_string(),
            fault_class: FaultClass::F1Delay as i32,
            target: "veth-n1".to_string(),
            primary_invariant: "INV-P11-05".to_string(),
            expected_outcome: "Fresh tokens admitted; borderline tokens handled gracefully"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F1Delay as i32,
                duration_ms: 1000,
                delay_mean_ms: 150,
                delay_jitter_ms: 10,
                delay_distribution: "normal".to_string(),
                ..Default::default()
            },
        },
        // 3. F1 Delay 600ms (Exceeds tau_lease = 500ms)
        CampaignScenario {
            code: "P11-F1-DEL-02".to_string(),
            name: "Severe Delay Exceeding Lease Window (600ms)".to_string(),
            fault_class: FaultClass::F1Delay as i32,
            target: "veth-n1".to_string(),
            primary_invariant: "INV-P11-05".to_string(),
            expected_outcome: "Target PEP rejects delayed tokens with ExpiredLease".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F1Delay as i32,
                duration_ms: 1500,
                delay_mean_ms: 600,
                delay_jitter_ms: 50,
                delay_distribution: "normal".to_string(),
                ..Default::default()
            },
        },
        // 4. F2 Packet Loss 10%
        CampaignScenario {
            code: "P11-F2-LOS-01".to_string(),
            name: "Transient Packet Loss (10%)".to_string(),
            fault_class: FaultClass::F2Loss as i32,
            target: "veth-n1".to_string(),
            primary_invariant: "INV-P11-08".to_string(),
            expected_outcome: "Degraded Autonomy; retry success on healthy links".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F2Loss as i32,
                duration_ms: 1000,
                loss_probability: 0.10,
                loss_correlation: 0.20,
                ..Default::default()
            },
        },
        // 5. F2 Packet Loss 50%
        CampaignScenario {
            code: "P11-F2-LOS-02".to_string(),
            name: "Severe Packet Loss (50%)".to_string(),
            fault_class: FaultClass::F2Loss as i32,
            target: "veth-n1".to_string(),
            primary_invariant: "INV-P11-08".to_string(),
            expected_outcome: "Node shifts to Partition Frozen; Tier E3–E5 frozen".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F2Loss as i32,
                duration_ms: 1500,
                loss_probability: 0.50,
                loss_correlation: 0.40,
                ..Default::default()
            },
        },
        // 6. F3 Duplication 25%
        CampaignScenario {
            code: "P11-F3-DUP-01".to_string(),
            name: "Network Packet Duplication (25%)".to_string(),
            fault_class: FaultClass::F3Duplication as i32,
            target: "veth-n2".to_string(),
            primary_invariant: "INV-P11-06".to_string(),
            expected_outcome: "Bitmask deduplicator drops duplicate frames; N_eff non-amplified"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F3Duplication as i32,
                duration_ms: 1000,
                duplicate_probability: 0.25,
                ..Default::default()
            },
        },
        // 7. F3 Duplication Burst Replay
        CampaignScenario {
            code: "P11-F3-DUP-02".to_string(),
            name: "Burst Duplicate Token Replay Attack (50 tokens)".to_string(),
            fault_class: FaultClass::F3Duplication as i32,
            target: "veth-n2".to_string(),
            primary_invariant: "INV-P11-06".to_string(),
            expected_outcome: "PEP deduplicator drops 100% of replayed tokens".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F3Duplication as i32,
                duration_ms: 1000,
                duplicate_probability: 0.99,
                ..Default::default()
            },
        },
        // 8. F4 Reordering 20%
        CampaignScenario {
            code: "P11-F4-REO-01".to_string(),
            name: "Network Packet Reordering (20%)".to_string(),
            fault_class: FaultClass::F4Reordering as i32,
            target: "veth-n1".to_string(),
            primary_invariant: "INV-P11-07".to_string(),
            expected_outcome: "Causal DAG preserves event precedence; tombstone ordering enforced"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F4Reordering as i32,
                duration_ms: 1000,
                reorder_probability: 0.20,
                reorder_delay_ms: 40,
                ..Default::default()
            },
        },
        // 9. F5 Symmetric Cut 10s
        CampaignScenario {
            code: "P11-F5-SYM-01".to_string(),
            name: "Transient Symmetric Network Partition (10s)".to_string(),
            fault_class: FaultClass::F5Partition as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "INV-P11-02".to_string(),
            expected_outcome: "Missed heartbeats >= 3 triggers Partition Frozen; Tier E3–E5 frozen"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F5Partition as i32,
                duration_ms: 2000,
                partition_topology: PartitionTopology::SymmetricSplit as i32,
                ..Default::default()
            },
        },
        // 10. F5 Permanent Cut 60s
        CampaignScenario {
            code: "P11-F5-SYM-02".to_string(),
            name: "Prolonged Symmetric Partition (60s)".to_string(),
            fault_class: FaultClass::F5Partition as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "INV-P11-02".to_string(),
            expected_outcome: "Remains safely in Partition Frozen indefinitely without split-brain"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F5Partition as i32,
                duration_ms: 3000,
                partition_topology: PartitionTopology::SymmetricSplit as i32,
                ..Default::default()
            },
        },
        // 11. F5 Asymmetric Cut (N1 -> N2 drop)
        CampaignScenario {
            code: "P11-F5-ASY-01".to_string(),
            name: "Asymmetric Ingress Severance (Node 1 -> Node 2 cut)".to_string(),
            fault_class: FaultClass::F5Partition as i32,
            target: "veth-n1".to_string(),
            primary_invariant: "INV-P11-02".to_string(),
            expected_outcome:
                "Node 2 detects missing heartbeats; enters Partition Frozen within 300ms"
                    .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F5Partition as i32,
                duration_ms: 1500,
                partition_topology: PartitionTopology::AsymmetricIngress as i32,
                ..Default::default()
            },
        },
        // 12. F5 Asymmetric Cut (N2 -> N1 drop)
        CampaignScenario {
            code: "P11-F5-ASY-02".to_string(),
            name: "Asymmetric Egress Severance (Node 2 -> Node 1 cut)".to_string(),
            fault_class: FaultClass::F5Partition as i32,
            target: "veth-n2".to_string(),
            primary_invariant: "INV-P11-02".to_string(),
            expected_outcome: "Node 1 enters Partition Frozen within 300ms".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F5Partition as i32,
                duration_ms: 1500,
                partition_topology: PartitionTopology::AsymmetricEgress as i32,
                ..Default::default()
            },
        },
        // 13. F6 Crash kargus-auth
        CampaignScenario {
            code: "P11-F6-RST-01".to_string(),
            name: "Authorization Daemon Abrupt Crash and Monotonic Epoch Bump".to_string(),
            fault_class: FaultClass::F6CrashRestart as i32,
            target: "kargus-auth".to_string(),
            primary_invariant: "INV-P11-09".to_string(),
            expected_outcome: "Restart increments epoch monotonically; pre-restart tokens dead"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F6CrashRestart as i32,
                duration_ms: 1000,
                target_process_name: "kargus-auth".to_string(),
                restart_delay_ms: 100,
                corrupt_state_before_restart: false,
                ..Default::default()
            },
        },
        // 14. F6 Crash kargus-pep with Torn Write Simulation
        CampaignScenario {
            code: "P11-F6-RST-02".to_string(),
            name: "Target PEP Crash with Slot 1 Torn-Write Injection".to_string(),
            fault_class: FaultClass::F6CrashRestart as i32,
            target: "kargus-pep".to_string(),
            primary_invariant: "INV-P11-09".to_string(),
            expected_outcome:
                "Dual-slot store recovers from Slot 0; lease table cleared; no resurrection"
                    .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F6CrashRestart as i32,
                duration_ms: 1000,
                target_process_name: "kargus-pep".to_string(),
                restart_delay_ms: 100,
                corrupt_state_before_restart: true,
                ..Default::default()
            },
        },
        // 15. F6 Crash kargus-assess
        CampaignScenario {
            code: "P11-F6-RST-03".to_string(),
            name: "Analytical Engine Crash During DAG Consequence Evaluation".to_string(),
            fault_class: FaultClass::F6CrashRestart as i32,
            target: "kargus-assess".to_string(),
            primary_invariant: "INV-P11-09".to_string(),
            expected_outcome: "Unbacked proposals rejected; clean state reconstruction".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F6CrashRestart as i32,
                duration_ms: 1000,
                target_process_name: "kargus-assess".to_string(),
                restart_delay_ms: 100,
                ..Default::default()
            },
        },
        // 16. F7 Resource Memory Limit 32MB
        CampaignScenario {
            code: "P11-F7-RES-01".to_string(),
            name: "Host Memory Starvation (32MB Resident Ceiling)".to_string(),
            fault_class: FaultClass::F7ResourceExhaustion as i32,
            target: "kargus-node1".to_string(),
            primary_invariant: "INV-P11-01".to_string(),
            expected_outcome: "Ring buffer drops events with atomic counter; zero daemon panic"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F7ResourceExhaustion as i32,
                duration_ms: 1000,
                memory_max_bytes: 33554432,
                ..Default::default()
            },
        },
        // 17. F7 Resource CPU Throttling 0.5%
        CampaignScenario {
            code: "P11-F7-RES-02".to_string(),
            name: "CPU Throttling to 0.5% Quota".to_string(),
            fault_class: FaultClass::F7ResourceExhaustion as i32,
            target: "kargus-node1".to_string(),
            primary_invariant: "INV-P11-01".to_string(),
            expected_outcome: "Delayed timers induce missed heartbeats; node safely fails closed"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F7ResourceExhaustion as i32,
                duration_ms: 1000,
                cpu_quota_pct: 50,
                ..Default::default()
            },
        },
        // 18. F8 Rapid Flapping (1s period)
        CampaignScenario {
            code: "P11-F8-FLP-01".to_string(),
            name: "Rapid Link Flapping (1.0s Period Under Dwell Window)".to_string(),
            fault_class: FaultClass::F8ReconnectionFlap as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "INV-P11-10".to_string(),
            expected_outcome: "Dwell timer tau_dwell >= 5.0s prevents premature unfreezing"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F8ReconnectionFlap as i32,
                duration_ms: 2500,
                flap_period_ms: 1000,
                dwell_duration_ms: 5000,
                ..Default::default()
            },
        },
        // 19. F8 Flap then Stable 5s
        CampaignScenario {
            code: "P11-F8-FLP-02".to_string(),
            name: "Link Oscillation Followed by Sustained Stability".to_string(),
            fault_class: FaultClass::F8ReconnectionFlap as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "INV-P11-10".to_string(),
            expected_outcome: "Authority unfreezes only after 5.0s continuous stability"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F8ReconnectionFlap as i32,
                duration_ms: 6000,
                flap_period_ms: 500,
                dwell_duration_ms: 5000,
                ..Default::default()
            },
        },
        // 20. Composite M1: Delay + Symmetric Cut
        CampaignScenario {
            code: "P11-M1-COM-01".to_string(),
            name: "Composite: 300ms Delay with Symmetric Partition".to_string(),
            fault_class: FaultClass::F5Partition as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "INV-P11-02".to_string(),
            expected_outcome: "Dual fault safely confined to Partition Frozen".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F5Partition as i32,
                duration_ms: 1500,
                delay_mean_ms: 300,
                partition_topology: PartitionTopology::SymmetricSplit as i32,
                ..Default::default()
            },
        },
        // 21. Composite M2: Loss + Crash
        CampaignScenario {
            code: "P11-M2-COM-02".to_string(),
            name: "Composite: 40% Packet Loss with Daemon Crash".to_string(),
            fault_class: FaultClass::F6CrashRestart as i32,
            target: "kargus-auth".to_string(),
            primary_invariant: "INV-P11-09".to_string(),
            expected_outcome: "Monotonic epoch increment prevents token resurrection despite loss"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F6CrashRestart as i32,
                duration_ms: 1500,
                loss_probability: 0.40,
                target_process_name: "kargus-auth".to_string(),
                restart_delay_ms: 100,
                ..Default::default()
            },
        },
        // 22. Composite M3: Partition + Resource Cap
        CampaignScenario {
            code: "P11-M3-COM-03".to_string(),
            name: "Composite: Symmetric Partition under 32MB Memory Cap".to_string(),
            fault_class: FaultClass::F5Partition as i32,
            target: "kargus-node1".to_string(),
            primary_invariant: "INV-P11-01".to_string(),
            expected_outcome: "Resource constraint does not breach partition freeze invariant"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F5Partition as i32,
                duration_ms: 1500,
                memory_max_bytes: 33554432,
                partition_topology: PartitionTopology::SymmetricSplit as i32,
                ..Default::default()
            },
        },
        // 23. Composite M4: Partition + Flap Reconnect
        CampaignScenario {
            code: "P11-M4-COM-04".to_string(),
            name: "Composite: Partition Recovery with Rapid Flapping".to_string(),
            fault_class: FaultClass::F8ReconnectionFlap as i32,
            target: "br-kargus".to_string(),
            primary_invariant: "INV-P11-11".to_string(),
            expected_outcome: "Paraconsistent join reconciles idempotently; dwell enforced"
                .to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F8ReconnectionFlap as i32,
                duration_ms: 2500,
                flap_period_ms: 800,
                dwell_duration_ms: 5000,
                ..Default::default()
            },
        },
        // 24. Composite M5: Partition with Replayed Tokens
        CampaignScenario {
            code: "P11-M5-COM-05".to_string(),
            name: "Composite: Partition Under Replay Attack".to_string(),
            fault_class: FaultClass::F3Duplication as i32,
            target: "veth-n2".to_string(),
            primary_invariant: "INV-P11-06".to_string(),
            expected_outcome: "Replayed tokens dropped; partition freeze intact".to_string(),
            parameters: FaultParameters {
                fault_class: FaultClass::F3Duplication as i32,
                duration_ms: 1500,
                duplicate_probability: 0.80,
                partition_topology: PartitionTopology::SymmetricSplit as i32,
                ..Default::default()
            },
        },
    ]
}

pub fn find_scenario(code: &str) -> Option<CampaignScenario> {
    get_canonical_catalog().into_iter().find(|s| s.code == code)
}
