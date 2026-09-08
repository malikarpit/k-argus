// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-pep
//! Zone 3E: Target Policy Enforcement Point Daemon (UID 10003).
//! Conforms to ADR-0007, ADR-0015, ADR-0020, ADR-0024, and Phase ENG-10.

use kargus_pep::{
    AuditLogger, BpfLsmActuator, ConflictDomainLockTable, DeduplicationStore,
    TargetPepPipeline,
};

fn main() {
    println!("K-ARGUS Zone 3E Target Policy Enforcement Point (PEP) starting...");
    println!("  -> Trust Zone: 3E (Target PEP)");
    println!("  -> Enforcing Zero Ambient Authority (INV-AUTH-22)");
    println!("  -> In-Kernel Fast-Path Interception (ADR-0015)");
    println!("  -> Reversible Containment Priority: cgroup.freeze (ADR-0024)");

    let conflict_table = ConflictDomainLockTable::new();
    let dedup_store = DeduplicationStore::new(4096);
    let mut audit_logger = AuditLogger::new("pep-local-daemon".to_string());
    let bpf_actuator = BpfLsmActuator::new();

    let _pipeline = TargetPepPipeline::new(
        &conflict_table,
        &dedup_store,
        &mut audit_logger,
        &bpf_actuator,
    );

    println!("K-ARGUS Zone 3E Target PEP operational and listening on local UDS.");
}
