//! Verify the executable refuses an implicit downstream trust identity before
//! attempting TLS/key or persistent-state initialization.
use std::process::Command;

#[test]
fn assessor_destination_requires_explicit_uid() {
    let output = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"))
        .args(["--egress-socket", "/tmp/kargus-unused-assessor.sock"])
        .output()
        .expect("run mesh CLI");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("--assessor-uid is required with --egress-socket"));
}

#[test]
fn explicit_assessor_uid_reaches_peer_enrollment_validation() {
    let output = Command::new(env!("CARGO_BIN_EXE_kargus-mesh"))
        .env_remove("KARGUS_ASSESS_SOCKET")
        .args([
            "--egress-socket",
            "/tmp/kargus-unused-assessor.sock",
            "--assessor-uid",
            "12345",
        ])
        .output()
        .expect("run mesh CLI");
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("At least one explicitly enrolled --allowed-peer is required"));
}
