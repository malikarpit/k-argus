//! crates/kargus-obs/tests/test_pmu_telemetry.rs
//! Phase 2 Integration Tests: Bare-Metal Hardware PMU Observability & Mathematical Bounds.
//! Conforms to ARCH-PHASE2-SPEC-001, ARCH-HW-002, and ADR-0004.

use kargus_obs::pmu::*;

#[test]
fn test_pmu_nominal_workload_classification() {
    let prev = PmuCounterSnapshot {
        instructions: 10_000_000,
        cycles: 5_000_000,
        branch_instructions: 1_000_000,
        branch_misses: 20_000,
        llc_read_accesses: 200_000,
        llc_read_misses: 8_000,
        dtlb_misses: 500,
        itlb_misses: 100,
        timestamp_ns: 1_000_000_000,
    };

    let curr = PmuCounterSnapshot {
        instructions: 12_000_000,
        cycles: 6_000_000,
        branch_instructions: 1_200_000,
        branch_misses: 24_000,
        llc_read_accesses: 250_000,
        llc_read_misses: 10_000,
        dtlb_misses: 600,
        itlb_misses: 120,
        timestamp_ns: 1_001_000_000,
    };

    let delta = curr.delta(&prev);
    let features = MicroarchitecturalFeatureVector::from_delta(&delta);

    assert!((features.ipc - 2.0).abs() < 1e-4);
    assert!((features.cpi - 0.5).abs() < 1e-4);
    assert!((features.branch_miss_ratio - 0.02).abs() < 1e-4);
    assert!((features.instructions_per_branch - 10.0).abs() < 1e-4);
    assert!((features.llc_miss_rate - 0.04).abs() < 1e-4);

    assert_eq!(features.classify(), PmuAnomalyClassification::Nominal);
}

#[test]
fn test_pmu_rop_jop_gadget_chain_detection() {
    // ROP gadget attack: 3 instructions per branch (pop, pop, ret), 40% branch mispredictions
    let delta = PmuCounterSnapshot {
        instructions: 30_000,
        cycles: 60_000,
        branch_instructions: 10_000,
        branch_misses: 4_000,
        llc_read_accesses: 1_000,
        llc_read_misses: 50,
        dtlb_misses: 10,
        itlb_misses: 5,
        timestamp_ns: 100_000,
    };

    let features = MicroarchitecturalFeatureVector::from_delta(&delta);
    assert_eq!(features.instructions_per_branch, 3.0);
    assert_eq!(features.branch_miss_ratio, 0.40);
    assert_eq!(
        features.classify(),
        PmuAnomalyClassification::RopJopGadgetChain
    );
}

#[test]
fn test_pmu_flush_reload_side_channel_detection() {
    // Flush+Reload attack: high LLC miss rate (92%) due to clflush on cryptographic cache lines
    let delta = PmuCounterSnapshot {
        instructions: 500_000,
        cycles: 400_000,
        branch_instructions: 50_000,
        branch_misses: 500,
        llc_read_accesses: 100_000,
        llc_read_misses: 92_000,
        dtlb_misses: 100,
        itlb_misses: 20,
        timestamp_ns: 1_000_000,
    };

    let features = MicroarchitecturalFeatureVector::from_delta(&delta);
    assert!((features.llc_miss_rate - 0.92).abs() < 1e-4);
    assert_eq!(
        features.classify(),
        PmuAnomalyClassification::FlushReloadSideChannel
    );
}

#[test]
fn test_pmu_pipeline_stall_dos_detection() {
    // CPU spinlock / DoS collapse: IPC < 0.20
    let delta = PmuCounterSnapshot {
        instructions: 5_000,
        cycles: 100_000,
        branch_instructions: 1_000,
        branch_misses: 20,
        llc_read_accesses: 500,
        llc_read_misses: 10,
        dtlb_misses: 5,
        itlb_misses: 2,
        timestamp_ns: 500_000,
    };

    let features = MicroarchitecturalFeatureVector::from_delta(&delta);
    assert_eq!(features.ipc, 0.05);
    assert_eq!(
        features.classify(),
        PmuAnomalyClassification::PipelineStallDos
    );
}

#[test]
fn test_pmu_cusum_sequential_hypothesis_testing() {
    // CUSUM detector with baseline 2%, shift delta 10%, threshold 3.0
    let mut cusum = CusumDetector::new(0.02, 0.10, 3.0);

    // Sequence of slightly elevated branch miss samples (e.g. 15% mispredictions)
    let mut triggered = false;
    for _ in 0..50 {
        if cusum.update(0.15) {
            triggered = true;
            break;
        }
    }
    assert!(triggered, "CUSUM should trigger on sustained drift");
    assert!(cusum.score() >= 3.0);

    cusum.reset();
    assert_eq!(cusum.score(), 0.0);
}

#[test]
fn test_pmu_subsystem_evaluation_and_authority_boundary() {
    let _mock = MockPmuSensor::new();
    let manager = PmuSensorManager::new_mock();
    let mut subsystem = PmuSubsystem::new(manager);

    // Initial evaluation establishes baseline
    let (_feat0, class0) = subsystem.evaluate(1_000_000).unwrap();
    assert_eq!(class0, PmuAnomalyClassification::Nominal);

    // Invariant: Non-compensatory safety invariant & authority separation
    // PMU events alone must NEVER possess autonomous containment authority.
    assert_eq!(
        subsystem.is_autonomous_containment_permitted(),
        false,
        "SECURITY INVARIANT VIOLATION: PMU signals must never directly authorize kernel drops"
    );
}
