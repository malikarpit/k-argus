//! Deterministic watchdog deadlines; no firewall, process or cgroup effects.
use kargus_fault_harness::watchdog::{SafetyWatchdog, WatchdogStatus};
use std::time::Duration;

#[tokio::test(start_paused = true)]
async fn a_heartbeat_extends_the_deadline_but_does_not_disable_expiration() {
    let mut watchdog = SafetyWatchdog::new(1.0);
    watchdog.try_arm().unwrap();
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(500)).await;
    watchdog.ping();
    tokio::time::advance(Duration::from_millis(750)).await;
    tokio::task::yield_now().await;
    assert_eq!(watchdog.status(), WatchdogStatus::Armed);
    tokio::time::advance(Duration::from_millis(251)).await;
    tokio::task::yield_now().await;
    assert_eq!(
        watchdog.status(),
        WatchdogStatus::TimedOutRollbackUnavailable
    );
    watchdog.ping();
    assert!(watchdog.finish().is_err());
    assert_eq!(
        watchdog.status(),
        WatchdogStatus::TimedOutRollbackUnavailable
    );
}

#[tokio::test(start_paused = true)]
async fn rearm_cancels_the_old_generation_and_disarm_cancels_the_new_one() {
    let mut watchdog = SafetyWatchdog::new(1.0);
    watchdog.try_arm().unwrap();
    tokio::time::advance(Duration::from_millis(800)).await;
    watchdog.try_arm().unwrap();
    tokio::time::advance(Duration::from_millis(300)).await;
    tokio::task::yield_now().await;
    assert_eq!(watchdog.status(), WatchdogStatus::Armed);
    watchdog.finish().unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;
    tokio::task::yield_now().await;
    assert_eq!(watchdog.status(), WatchdogStatus::Disarmed);
}

#[tokio::test(start_paused = true)]
async fn overdue_ping_cannot_resurrect_the_watchdog_before_its_task_runs() {
    let mut watchdog = SafetyWatchdog::new(1.0);
    watchdog.try_arm().unwrap();
    tokio::time::advance(Duration::from_secs(2)).await;
    watchdog.ping();
    assert_eq!(
        watchdog.status(),
        WatchdogStatus::TimedOutRollbackUnavailable
    );
    assert!(watchdog.ensure_healthy().is_err());
}

#[test]
fn invalid_timeouts_and_absent_runtime_fail_without_arming() {
    for seconds in [0.0, -1.0, 1e-300, f64::NAN, f64::INFINITY, 3601.0] {
        let mut watchdog = SafetyWatchdog::new(seconds);
        assert!(watchdog.try_arm().is_err());
        assert_eq!(watchdog.status(), WatchdogStatus::InvalidTimeout);
    }
    let mut watchdog = SafetyWatchdog::new(1.0);
    assert!(watchdog.try_arm().is_err());
    assert_eq!(watchdog.status(), WatchdogStatus::Faulted);
}

#[test]
fn unscoped_rollback_is_explicitly_unavailable() {
    assert!(SafetyWatchdog::try_emergency_rollback().is_err());
}

#[test]
fn runtime_without_a_timer_cannot_publish_armed_state() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let _entered = runtime.enter();
    let mut watchdog = SafetyWatchdog::new(1.0);
    assert!(watchdog.try_arm().is_err());
    assert_eq!(watchdog.status(), WatchdogStatus::Faulted);
}
