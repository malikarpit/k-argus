//! The live timing option cannot label synthetic events as Linux clock proof.
use std::process::Command;
#[test]
fn synthetic_mode_refuses_live_origin_timing_before_key_or_epoch_effects() {
    let out = Command::new(env!("CARGO_BIN_EXE_kargus-obs"))
        .args(["--origin-timing-v2", "--mock", "--quiet"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr)
        .contains("origin timing v2 requires actual Linux observation"));
    assert!(out.stdout.is_empty());
}

#[test]
fn workload_uid_scopes_evidence_and_keeps_kernel_accounting_closed() {
    for (uid, accepted, excluded) in [("1000", 3, 0), ("1001", 0, 3)] {
        let output = Command::new(env!("CARGO_BIN_EXE_kargus-obs"))
            .args(["--mock", "--json", "--dsse", "--observation-uid", uid])
            .output()
            .unwrap();
        let diagnostics = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{diagnostics}");
        assert_eq!(
            String::from_utf8_lossy(&output.stdout).lines().count(),
            accepted
        );
        assert!(diagnostics.contains("Kernel Received: 3"), "{diagnostics}");
        assert!(
            diagnostics.contains(&format!("Observation Scope Excluded: {excluded}")),
            "{diagnostics}"
        );
        assert!(
            diagnostics.contains("Broker Accounting Closed: true"),
            "{diagnostics}"
        );
    }
}

#[test]
fn invalid_or_duplicate_workload_uid_refuses_startup() {
    for extra in [
        &[][..],
        &["0"][..],
        &["4294967296"][..],
        &["1000", "--observation-uid", "1001"][..],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_kargus-obs"))
            .args(["--mock", "--observation-uid"])
            .args(extra)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(String::from_utf8_lossy(&output.stderr)
            .contains("--observation-uid requires one nonzero UID"));
    }
}
