//! REC-SINGLE-NODE-OBS-01 / REQ-EVID-003: actual daemon stop under a stalled peer.
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

fn stalled_receipt_stop(partial_receipt: bool, version: u8, stall_negotiation: bool) {
    let work = std::env::temp_dir().join(format!(
        "kargus-stop-{}-{}-{}-{}",
        std::process::id(),
        if partial_receipt { "partial" } else { "absent" },
        version,
        stall_negotiation
    ));
    std::fs::create_dir(&work).unwrap();
    let socket = work.join("receiver.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let (tx, rx) = mpsc::channel();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = Arc::clone(&stop);
    let server = std::thread::spawn(move || {
        let mut readers = Vec::new();
        while !server_stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut peer, _)) => {
                    let ready = tx.clone();
                    let done = Arc::clone(&server_stop);
                    readers.push(std::thread::spawn(move || {
                        peer.set_read_timeout(Some(Duration::from_millis(25)))
                            .unwrap();
                        let mut buffer = Vec::new();
                        let mut negotiated = version == 1;
                        let mut bytes = [0; 4096];
                        while !done.load(Ordering::Relaxed) {
                            match peer.read(&mut bytes) {
                                Ok(0) => break,
                                Ok(n) => buffer.extend_from_slice(&bytes[..n]),
                                Err(e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue
                                }
                                Err(_) => break,
                            }
                            if !negotiated {
                                if buffer.len() < 8 {
                                    continue;
                                }
                                assert_eq!(&buffer[..8], b"KARG\0\x02\0\x20");
                                if stall_negotiation {
                                    let _ = peer.write_all(&buffer[..2]);
                                    let _ = ready.send(());
                                } else {
                                    peer.write_all(&buffer[..8]).unwrap();
                                }
                                buffer.drain(..8);
                                negotiated = true;
                            }
                            while buffer.len() >= 4 {
                                let n =
                                    u32::from_be_bytes(buffer[..4].try_into().unwrap()) as usize;
                                assert!(n > 0 && n <= 65536);
                                if buffer.len() < n + 4 {
                                    break;
                                }
                                buffer.drain(..n + 4);
                                if partial_receipt {
                                    let _ = peer.write_all(&[0, 0]);
                                }
                                let _ = ready.send(());
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(2))
                }
                Err(e) => panic!("accept: {e}"),
            }
        }
        for reader in readers {
            reader.join().unwrap();
        }
    });
    let mut child = Command::new(env!("CARGO_BIN_EXE_kargus-obs"))
        .args([
            "--mock",
            "--local-ipc-version",
            &version.to_string(),
            "--socket-out",
        ])
        .arg(&socket)
        .args(["--socket-peer-uid", &unsafe { libc::geteuid() }.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    rx.recv_timeout(Duration::from_secs(3)).unwrap();
    let start = Instant::now();
    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if start.elapsed() >= Duration::from_secs(2) {
            child.kill().unwrap();
            child.wait().unwrap();
            break None;
        }
        // Repeated stop requests must not extend the original drain deadline.
        if version == 2 {
            unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    stop.store(true, Ordering::Relaxed);
    server.join().unwrap();
    std::fs::remove_dir_all(work).unwrap();
    assert!(
        status.is_some(),
        "actual broker exceeded 2-second stop deadline"
    );
}

#[test]
fn actual_broker_stops_with_withheld_receipt() {
    stalled_receipt_stop(false, 1, false);
}

#[test]
fn actual_broker_stops_with_partial_receipt() {
    stalled_receipt_stop(true, 1, false);
}

#[test]
fn actual_broker_exits_when_diagnostic_stdout_is_already_full() {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::net::UnixStream;
    let (mut output, _nonreading_peer) = UnixStream::pair().unwrap();
    output.set_nonblocking(true).unwrap();
    let bytes = [0u8; 4096];
    loop {
        match output.write(&bytes) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
            Err(e) => panic!("fill diagnostic pipe: {e}"),
        }
    }
    output.set_nonblocking(false).unwrap();
    assert!(output.as_raw_fd() >= 0);
    let fd: OwnedFd = output.into();
    let started = Instant::now();
    let mut child = Command::new(env!("CARGO_BIN_EXE_kargus-obs"))
        .args(["--mock", "--json", "--dsse"])
        .stdout(Stdio::from(fd))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut status = None;
    while started.elapsed() < Duration::from_secs(2) {
        status = child.try_wait().unwrap();
        if status.is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    if status.is_none() {
        child.kill().unwrap();
    }
    let final_status = child.wait().unwrap();
    assert!(
        status.is_some() && final_status.success(),
        "full diagnostic stdout prevented bounded normal shutdown"
    );
}

#[test]
fn actual_v2_broker_stops_with_withheld_receipt_and_repeated_signals() {
    stalled_receipt_stop(false, 2, false);
}

#[test]
fn actual_v2_broker_stops_with_partial_receipt_and_repeated_signals() {
    stalled_receipt_stop(true, 2, false);
}

#[test]
fn actual_v2_broker_stops_during_partial_negotiation() {
    stalled_receipt_stop(false, 2, true);
}
