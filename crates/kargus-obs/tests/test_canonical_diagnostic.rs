//! Same signed protobuf bytes on the wire and in the explicit diagnostic mirror.
#![cfg(unix)]
use kargus_obs::evidence::EvidenceObject;
use prost::Message;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::time::Duration;
#[test]
fn canonical_diagnostic_mirrors_the_actual_transmitted_envelope() {
    let root = std::path::PathBuf::from("/tmp").join(format!("k-mir-{}", std::process::id()));
    std::fs::create_dir(&root).unwrap();
    let socket = root.join("ingress");
    let listener = UnixListener::bind(&socket).unwrap();
    let receiver = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut frames = Vec::new();
        for _ in 0..3 {
            let mut size = [0; 4];
            peer.read_exact(&mut size).unwrap();
            let n = u32::from_be_bytes(size) as usize;
            assert!((1..=65536).contains(&n));
            let mut body = vec![0; n];
            peer.read_exact(&mut body).unwrap();
            frames.push(EvidenceObject::decode(body.as_slice()).unwrap());
            peer.write_all(&[0; 4]).unwrap();
        }
        frames
    });
    let output = Command::new(env!("CARGO_BIN_EXE_kargus-obs"))
        .args(["--mock", "--canonical-json", "--socket-out"])
        .arg(&socket)
        .args(["--socket-peer-uid", &unsafe { libc::geteuid() }.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .unwrap();
    let frames = receiver.join().unwrap();
    std::fs::remove_dir_all(root).unwrap();
    assert!(output.status.success());
    let mirrors: Vec<EvidenceObject> = std::str::from_utf8(&output.stdout)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(mirrors, frames);
    assert_eq!(mirrors.len(), 3);
    assert!(mirrors.iter().all(|e| e.payload_type
        == "application/vnd.kargus.observation.v1+proto"
        && e.signatures.len() == 1));
}
