//! Private, per-test certificate custody; no shared key directory or cache.

use std::os::unix::fs::PermissionsExt;

pub fn generate_test_certs() -> tempfile::TempDir {
    generate_test_certs_with_nodes(0)
}

pub fn generate_test_certs_with_nodes(node_count: usize) -> tempfile::TempDir {
    let owned = tempfile::Builder::new()
        .prefix("kargus-mesh-certs-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .expect("create private certificate parent");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tools/gen_test_spiffe_certs.py");
    let mut cmd = std::process::Command::new("python3");
    cmd.arg(script)
        .arg("--output-dir")
        .arg(owned.path().join("certs"));
    if node_count > 0 {
        cmd.arg("--node-count").arg(node_count.to_string());
    }
    let output = cmd.output().expect("run local certificate generator");
    assert!(
        output.status.success(),
        "test certificate generation failed"
    );
    owned
}

#[test]
fn certificate_parent_and_keys_are_private_and_cleanup_is_owned() {
    use std::os::unix::fs::PermissionsExt;

    let owned = generate_test_certs();
    let path = owned.path().to_path_buf();
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o700
    );
    let bundle = path.join("certs");
    assert_eq!(
        std::fs::metadata(&bundle).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for name in ["mesh-ca.key", "node-a.key", "node-a.raw.key", "node-b.key"] {
        assert_eq!(
            std::fs::metadata(bundle.join(name))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
    owned
        .close()
        .expect("remove only this test's certificate custody");
    assert!(!path.exists());
}
