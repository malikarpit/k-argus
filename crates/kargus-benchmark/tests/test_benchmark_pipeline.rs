//! # test_benchmark_pipeline.rs
//! Integration tests for kargus-benchmark engine.
//! Validates catalog integrity, Gil Tene coordinated omission, and trial recording.

use kargus_benchmark::catalog::{find_scenario, get_canonical_catalog};
use kargus_benchmark::cgroup::CgroupCollector;
use kargus_benchmark::hdr_histogram::HdrHistogram;
use kargus_benchmark::pmu::PmuCollector;
use kargus_common::proto::BaselineTier;

#[test]
fn test_catalog_20_scenarios() {
    let catalog = get_canonical_catalog();
    assert_eq!(
        catalog.len(),
        20,
        "Canonical catalog must contain exactly 20 scenarios"
    );

    // Verify scenario codes P12-C01 through P12-C20
    for i in 1..=20 {
        let code = format!("P12-C{:02}", i);
        let sc = find_scenario(&code);
        assert!(sc.is_some(), "Scenario {} must be present in catalog", code);
        let sc = sc.unwrap();
        assert_eq!(sc.code, code);
        assert!(sc.sla_e2e_max_ms > 0.0);
    }
}

#[test]
fn test_baseline_ladder_b0_to_b4() {
    let b0 = find_scenario("P12-C01").expect("P12-C01 exists");
    assert_eq!(b0.baseline_tier, BaselineTier::B0 as i32);

    let b1 = find_scenario("P12-C02").expect("P12-C02 exists");
    assert_eq!(b1.baseline_tier, BaselineTier::B1 as i32);

    let b2 = find_scenario("P12-C03").expect("P12-C03 exists");
    assert_eq!(b2.baseline_tier, BaselineTier::B2 as i32);

    let b3 = find_scenario("P12-C04").expect("P12-C04 exists");
    assert_eq!(b3.baseline_tier, BaselineTier::B3 as i32);

    let b4 = find_scenario("P12-C05").expect("P12-C05 exists");
    assert_eq!(b4.baseline_tier, BaselineTier::B4 as i32);
}

#[test]
fn test_pmu_collector_mock() {
    let pmu = PmuCollector::new(1234, true);
    std::thread::sleep(std::time::Duration::from_millis(2));
    let delta = pmu.delta_from_baseline();
    assert!(delta.cpu_cycles > 0);
    assert!(delta.instructions_retired > 0);
    assert!(delta.instructions_retired >= delta.cpu_cycles);
}

#[test]
fn test_cgroup_collector_mock() {
    let mut cgroup = CgroupCollector::new("kargus.slice", true);
    let snap = cgroup.capture_snapshot(1234, 10, 20, 0);
    assert!(snap.memory_rss_bytes <= CgroupCollector::RESIDENT_MEMORY_CEILING_BYTES);
    assert!(snap.cpu_utilization_pct <= 0.5);
    assert_eq!(snap.active_dag_nodes, 10);
    assert_eq!(snap.active_dag_edges, 20);
}

#[test]
fn test_coordinated_omission_hdr() {
    let mut hist = HdrHistogram::new();
    let expected_interval_ns = 1_000_000; // 1 ms

    // Scenario: An event suffered a 5ms freeze (took 5,000,000 ns).
    // Under uncorrected benchmarks, only 1 sample at 5ms is recorded.
    // Under Gil Tene Coordinated Omission correction, missing intervals are recorded!
    hist.record_value_with_expected_interval(5_000_000, expected_interval_ns);

    let summary = hist.summarize();
    assert!(
        summary.sample_count >= 5,
        "Coordinated omission correction must generate interpolated samples (got {})",
        summary.sample_count
    );
    assert!(summary.max_latency_ns >= 5_000_000);
}
