//! crates/kargus-loader/tests/test_loader_composition.rs
//! C02-B02 BPF Loader Composition and Attestation Tests (Phase C02).
//! Verifies loader manifest validation, map pinning invariants, and SCM_RIGHTS FD delegation.

use kargus_loader::{recv_fd, send_fd, BpfProbeManifest, PinnedBpfMapManager};
use std::fs;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;

fn create_temp_test_dir(suffix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "kargus_loader_test_{}_{}_{}",
        std::process::id(),
        suffix,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

#[test]
fn test_kernel_version_requirement_validation() {
    // Requires >= 5.15 (ADR-0010)
    assert!(BpfProbeManifest::check_kernel_version_str("5.15.0-generic", 5, 15).is_ok());
    assert!(BpfProbeManifest::check_kernel_version_str("6.8.0-147-generic", 5, 15).is_ok());
    assert!(BpfProbeManifest::check_kernel_version_str("6.1.0", 5, 15).is_ok());

    // Older kernels must fail closed
    assert!(BpfProbeManifest::check_kernel_version_str("4.19.0", 5, 15).is_err());
    assert!(BpfProbeManifest::check_kernel_version_str("5.14.99", 5, 15).is_err());
    assert!(BpfProbeManifest::check_kernel_version_str("3.10.0", 5, 15).is_err());

    // verify_kernel_version checks the running kernel
    assert!(BpfProbeManifest::verify_kernel_version(5, 15).is_ok());
}

#[test]
fn test_probe_bytecode_digest_validation() {
    let dummy_bytecode = b"\x7fELF\x02\x01\x01\x00_DUMMY_KARGUS_EBPF_PROBE_BYTECODE_";
    let valid_sha256 = {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        h.update(dummy_bytecode);
        h.finalize().into()
    };

    // Valid digest passes
    assert!(BpfProbeManifest::validate_probe_digest(dummy_bytecode, &valid_sha256).is_ok());

    // Tampered bytecode fails
    let tampered_bytecode = b"\x7fELF\x02\x01\x01\x00_TAMPERED_BYTECODE_INJECTED_";
    assert!(BpfProbeManifest::validate_probe_digest(tampered_bytecode, &valid_sha256).is_err());

    // Tampered expected hash fails
    let mut corrupt_sha256 = valid_sha256;
    corrupt_sha256[0] ^= 0xFF;
    assert!(BpfProbeManifest::validate_probe_digest(dummy_bytecode, &corrupt_sha256).is_err());
}

#[test]
fn test_pinned_map_manager_exclusive_locking() {
    let tmp = create_temp_test_dir("pins");
    let pin_dir = tmp.join("kargus_bpf_pins");

    // First manager acquires exclusive lock
    let manager1 = PinnedBpfMapManager::open_or_init(&pin_dir)
        .expect("First manager acquires exclusive advisory lock");
    assert!(
        !pin_dir.join("pinned_maps.lock").exists(),
        "bpffs cannot hold ordinary lock files"
    );
    assert_eq!(
        manager1.map_path("kargus_events"),
        pin_dir.join("kargus_events")
    );

    // Second concurrent manager must be rejected with WouldBlock (single-writer invariant)
    let manager2_res = PinnedBpfMapManager::open_or_init(&pin_dir);
    assert!(
        manager2_res.is_err(),
        "Second concurrent manager must be rejected while first holds lock"
    );

    // Drop first manager -> releasing lock
    drop(manager1);

    // Now second manager can acquire lock cleanly
    let manager3 = PinnedBpfMapManager::open_or_init(&pin_dir)
        .expect("Lock re-acquired after prior manager dropped");
    drop(manager3);
    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn test_scm_rights_fd_delegation_over_unix_socket() {
    use std::fs::File;
    use std::io::{Read, Write};
    use std::os::unix::io::AsRawFd;

    let tmp = create_temp_test_dir("scm");
    let test_file_path = tmp.join("delegated_fd.txt");
    {
        let mut f = File::create(&test_file_path).expect("create test file");
        f.write_all(b"K-ARGUS-BPF-MAP-DELEGATION-DATA")
            .expect("write test file");
    }

    let opened_file = File::open(&test_file_path).expect("open test file");
    let raw_fd = opened_file.as_raw_fd();

    let (sock_sender, sock_receiver) = UnixStream::pair().expect("create socket pair");

    // Send FD from privileged sender
    send_fd(sock_sender.as_raw_fd(), raw_fd).expect("send_fd succeeds over SCM_RIGHTS");

    // Receive FD in unprivileged receiver
    let received_fd = recv_fd(sock_receiver.as_raw_fd()).expect("recv_fd succeeds over SCM_RIGHTS");

    // Verify received FD can read original file content without having opened it directly
    let mut received_file = File::from(received_fd);
    let mut buf = Vec::new();
    received_file
        .read_to_end(&mut buf)
        .expect("read from received FD");
    assert_eq!(buf, b"K-ARGUS-BPF-MAP-DELEGATION-DATA");
    let _ = fs::remove_dir_all(&tmp);
}
