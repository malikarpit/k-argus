//! Interpose kill in this test binary so regressions cannot signal the host.
use kargus_chaos::injectors::EnforcementInjector;
use kargus_chaos::traits::ComponentInjector;
mod support;

#[tokio::test]
async fn destructive_pid_one_probe_rejects_before_any_signal_syscall() {
    support::assert_inert_signal_boundary();
    let dir = tempfile::tempdir().unwrap();
    let injector = EnforcementInjector::new(dir.path());
    let result = injector.attempt_kill_pid_one();
    assert_eq!(support::signal_attempts(), 0);
    let error = result.expect_err("destructive PID1 probes must be explicitly disabled");
    assert!(error.to_string().contains("disabled"));
    assert!(injector.inject_stimulus("F-04", b"").await.is_err());
    assert_eq!(support::signal_attempts(), 0);
}
