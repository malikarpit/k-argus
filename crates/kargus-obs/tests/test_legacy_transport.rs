//! Real UDS receipt behavior for the legacy four-byte local protocol.
use kargus_obs::egress::{send_legacy, DrainDeadline, LegacyDelivery};
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn listener_path(label: &str) -> (PathBuf, UnixListener) {
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let work = PathBuf::from(format!(
        "/tmp/k-legacy-{label}-{}-{unique}",
        std::process::id()
    ));
    std::fs::create_dir(&work).unwrap();
    let path = work.join("receiver.sock");
    let listener = UnixListener::bind(&path).unwrap();
    listener.set_nonblocking(true).unwrap();
    (path, listener)
}

fn accept_until(listener: &UnixListener) -> std::os::unix::net::UnixStream {
    let end = Instant::now() + Duration::from_secs(3);
    loop {
        match listener.accept() {
            Ok((stream, _)) => return stream,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                assert!(Instant::now() < end, "sender did not connect");
                thread::sleep(Duration::from_millis(2));
            }
            Err(error) => panic!("accept failed: {error}"),
        }
    }
}

#[test]
fn complete_negative_receipt_is_definitive_and_not_retried() {
    let (path, listener) = listener_path("nack");
    let server_path = path.clone();
    let server = thread::spawn(move || {
        let mut peer = accept_until(&listener);
        let mut frame = [0; 5];
        peer.read_exact(&mut frame).unwrap();
        assert_eq!(frame, [0, 0, 0, 1, 0xaa]);
        peer.write_all(&[0, 0, 0, 1]).unwrap();
        drop(peer);

        // Observe any forbidden reconnect/retransmission after a definitive NACK.
        let retry_deadline = Instant::now() + Duration::from_millis(250);
        let mut transmissions = 1;
        while Instant::now() < retry_deadline {
            match listener.accept() {
                Ok((mut retry, _)) => {
                    let mut retried_frame = [0; 5];
                    retry.read_exact(&mut retried_frame).unwrap();
                    assert_eq!(retried_frame, frame);
                    transmissions += 1;
                    retry.write_all(&[0, 0, 0, 1]).unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("retry accept failed: {error}"),
            }
        }
        let _ = std::fs::remove_file(&server_path);
        if let Some(work) = server_path.parent() {
            let _ = std::fs::remove_dir(work);
        }
        transmissions
    });

    let outcome = send_legacy(
        &mut None,
        &path,
        unsafe { libc::geteuid() },
        &[0, 0, 0, 1, 0xaa],
        &DrainDeadline::new(),
    );
    assert_eq!(outcome, LegacyDelivery::Rejected);
    assert_eq!(
        server.join().unwrap(),
        1,
        "complete NACK must not be retried"
    );
}

#[test]
fn nack_after_an_earlier_written_attempt_remains_unknown() {
    let (path, listener) = listener_path("uncertain");
    let server_path = path.clone();
    let server = thread::spawn(move || {
        let mut first = accept_until(&listener);
        let mut frame = [0; 5];
        first.read_exact(&mut frame).unwrap();
        assert_eq!(frame, [0, 0, 0, 1, 0xaa]);
        drop(first); // the receiver may have committed before losing the receipt

        let mut retry = accept_until(&listener);
        let mut retried_frame = [0; 5];
        retry.read_exact(&mut retried_frame).unwrap();
        assert_eq!(retried_frame, frame);
        retry.write_all(&[0, 0, 0, 1]).unwrap();
        drop(retry);
        let _ = std::fs::remove_file(&server_path);
        if let Some(work) = server_path.parent() {
            let _ = std::fs::remove_dir(work);
        }
        frame
    });

    let outcome = send_legacy(
        &mut None,
        &path,
        unsafe { libc::geteuid() },
        &[0, 0, 0, 1, 0xaa],
        &DrainDeadline::new(),
    );
    assert_eq!(outcome, LegacyDelivery::Unknown);
    assert_eq!(server.join().unwrap(), [0, 0, 0, 1, 0xaa]);
}

#[test]
fn definitive_nack_keeps_persistent_connection_for_next_frame() {
    let (path, listener) = listener_path("persistent");
    let server_path = path.clone();
    let server = thread::spawn(move || {
        let mut peer = accept_until(&listener);
        peer.set_nonblocking(false).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let mut first = [0; 5];
        peer.read_exact(&mut first).unwrap();
        assert_eq!(first, [0, 0, 0, 1, 0xaa]);
        peer.write_all(&[0, 0, 0, 1]).unwrap();

        let mut second = [0; 5];
        peer.read_exact(&mut second).unwrap();
        assert_eq!(second, [0, 0, 0, 1, 0xbb]);
        peer.write_all(&[0; 4]).unwrap();
        drop(peer);
        let _ = std::fs::remove_file(&server_path);
        if let Some(work) = server_path.parent() {
            let _ = std::fs::remove_dir(work);
        }
        (first, second)
    });

    let mut current = None;
    let stop = DrainDeadline::new();
    assert_eq!(
        send_legacy(
            &mut current,
            &path,
            unsafe { libc::geteuid() },
            &[0, 0, 0, 1, 0xaa],
            &stop
        ),
        LegacyDelivery::Rejected
    );
    assert!(
        current.is_some(),
        "definitive NACK leaves the live stream reusable"
    );
    assert_eq!(
        send_legacy(
            &mut current,
            &path,
            unsafe { libc::geteuid() },
            &[0, 0, 0, 1, 0xbb],
            &stop
        ),
        LegacyDelivery::TransportAcknowledged
    );
    let (first, second) = server.join().unwrap();
    assert_eq!(first, [0, 0, 0, 1, 0xaa]);
    assert_eq!(second, [0, 0, 0, 1, 0xbb]);
}
