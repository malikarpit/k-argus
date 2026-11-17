//! Real nonblocking transport with an independently controlled receipt peer.
use kargus_obs::egress::{
    send_local_v2, send_local_v2_batch, DrainDeadline, V2Delivery, LOCAL_V2_BATCH_SIZE,
};
use kargus_obs::local_v2::{Binding, Reason};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
#[test]
fn actual_transport_requires_matching_receipts_and_preserves_typed_rejections() {
    for (outcome, reason, wrong, expected) in [
        (1, 0, false, V2Delivery::Admitted),
        (4, 0, false, V2Delivery::AlreadyCommitted),
        (2, 2, false, V2Delivery::Rejected(Reason::Expired)),
        (3, 7, false, V2Delivery::Unknown),
        (1, 0, true, V2Delivery::Unknown),
    ] {
        let binding = Binding {
            epoch: 9,
            sequence: 77,
            signer: [3; 32],
            payload: [4; 32],
        };
        let (stream, mut peer) = UnixStream::pair().unwrap();
        stream.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let mut hello = [0; 8];
            peer.read_exact(&mut hello).unwrap();
            assert_eq!(&hello, b"KARG\0\x02\0\x01");
            for b in hello {
                peer.write_all(&[b]).unwrap();
            }
            let mut frame = [0; 5];
            peer.read_exact(&mut frame).unwrap();
            assert_eq!(frame, [0, 0, 0, 1, 0xaa]);
            let mut receipt = [0u8; 88];
            receipt[..4].copy_from_slice(b"KAR2");
            receipt[4] = outcome;
            receipt[5] = reason;
            receipt[8..16].copy_from_slice(&9u64.to_be_bytes());
            receipt[16..24].copy_from_slice(&77u64.to_be_bytes());
            receipt[24..56].fill(3);
            receipt[56..88].fill(if wrong { 5 } else { 4 });
            for chunk in receipt.chunks(3) {
                peer.write_all(chunk).unwrap();
            }
        });
        let got = send_local_v2(
            &mut Some(stream),
            &mut false,
            Path::new("/no-reconnect-for-test"),
            unsafe { libc::geteuid() },
            &[0, 0, 0, 1, 0xaa],
            binding,
            &DrainDeadline::new(),
        );
        server.join().unwrap();
        assert_eq!(got, expected);
    }
}

#[test]
fn batch_pipelines_multiple_frames_before_receipts_and_matches_out_of_order_bindings() {
    let bindings = [
        Binding {
            epoch: 12,
            sequence: 101,
            signer: [3; 32],
            payload: [4; 32],
        },
        Binding {
            epoch: 12,
            sequence: 102,
            signer: [3; 32],
            payload: [5; 32],
        },
    ];
    let frame = [0, 0, 0, 1, 0xaa];
    let deadline = Instant::now() + Duration::from_secs(2);
    let frames = [
        (&frame[..], bindings[0], deadline),
        (&frame[..], bindings[1], deadline),
    ];
    let (stream, mut peer) = UnixStream::pair().unwrap();
    stream.set_nonblocking(true).unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
    let server = std::thread::spawn(move || {
        let mut hello = [0; 8];
        peer.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"KARG\0\x02\0\x20");
        peer.write_all(&hello).unwrap();

        // No receipt is written until both complete frames arrived.
        let mut first = [0; 5];
        let mut second = [0; 5];
        peer.read_exact(&mut first).unwrap();
        peer.read_exact(&mut second).unwrap();
        assert_eq!(first, frame);
        assert_eq!(second, frame);

        for binding in bindings.into_iter().rev() {
            let mut receipt = [0u8; 88];
            receipt[..4].copy_from_slice(b"KAR2");
            receipt[4] = 1;
            receipt[8..16].copy_from_slice(&binding.epoch.to_be_bytes());
            receipt[16..24].copy_from_slice(&binding.sequence.to_be_bytes());
            receipt[24..56].copy_from_slice(&binding.signer);
            receipt[56..88].copy_from_slice(&binding.payload);
            peer.write_all(&receipt).unwrap();
        }
    });
    let mut current = Some(stream);
    let mut negotiated = false;
    let mut outcomes = [V2Delivery::Abandoned; LOCAL_V2_BATCH_SIZE];
    let count = send_local_v2_batch(
        &mut current,
        &mut negotiated,
        Path::new("/unused-test-path"),
        unsafe { libc::geteuid() },
        &frames,
        &mut outcomes,
        &DrainDeadline::new(),
    );
    server.join().unwrap();
    assert_eq!(count, 2);
    assert_eq!(
        &outcomes[..2],
        &[V2Delivery::Admitted, V2Delivery::Admitted]
    );
}

#[test]
fn local_pool_caps_immutable_batch_leases_at_thirty_two() {
    use kargus_obs::frame_pool::{FramePool, LOCAL_FRAME_SLOTS};
    let pool = FramePool::new(LOCAL_FRAME_SLOTS);
    let mut leases = Vec::new();
    for _ in 0..32 {
        let builder = pool.try_acquire().expect("all fixed slots are available");
        leases.push(builder.freeze(5).ok().unwrap());
    }
    assert_eq!(LOCAL_FRAME_SLOTS, LOCAL_V2_BATCH_SIZE);
    assert!(
        pool.try_acquire().is_none(),
        "the 33rd lease exceeds capacity"
    );
    drop(leases);
    assert!(
        pool.try_acquire().is_some(),
        "released lease returns its slot"
    );
}

#[test]
fn reconnect_retries_only_unresolved_frames_in_order_with_identical_bytes() {
    use std::os::unix::net::UnixListener;
    use std::thread;

    fn make_receipt(binding: Binding, outcome: u8) -> [u8; 88] {
        let mut receipt = [0u8; 88];
        receipt[..4].copy_from_slice(b"KAR2");
        receipt[4] = outcome;
        receipt[8..16].copy_from_slice(&binding.epoch.to_be_bytes());
        receipt[16..24].copy_from_slice(&binding.sequence.to_be_bytes());
        receipt[24..56].copy_from_slice(&binding.signer);
        receipt[56..88].copy_from_slice(&binding.payload);
        receipt
    }

    fn accept_until(listener: &UnixListener) -> UnixStream {
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    return stream;
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < end, "broker did not reconnect");
                    thread::sleep(Duration::from_millis(2));
                }
                Err(error) => panic!("accept reconnect: {error}"),
            }
        }
    }

    fn read_v2_frames(peer: &mut UnixStream, count: usize) -> Vec<[u8; 5]> {
        let mut frames = Vec::with_capacity(count);
        for _ in 0..count {
            let mut frame = [0; 5];
            peer.read_exact(&mut frame).unwrap();
            frames.push(frame);
        }
        frames
    }

    let work = std::path::PathBuf::from("/tmp").join(format!("k-v2-{}", std::process::id()));
    std::fs::create_dir(&work).unwrap();
    let socket_path = work.join("receiver.sock");
    let listener = UnixListener::bind(&socket_path).unwrap();
    listener.set_nonblocking(true).unwrap();
    let bindings = [
        Binding {
            epoch: 31,
            sequence: 201,
            signer: [7; 32],
            payload: [1; 32],
        },
        Binding {
            epoch: 31,
            sequence: 202,
            signer: [7; 32],
            payload: [2; 32],
        },
        Binding {
            epoch: 31,
            sequence: 203,
            signer: [7; 32],
            payload: [3; 32],
        },
    ];
    let frames = [[0, 0, 0, 1, 0xa1], [0, 0, 0, 1, 0xb2], [0, 0, 0, 1, 0xc3]];
    let deadline = Instant::now() + Duration::from_secs(2);
    let inputs = [
        (&frames[0][..], bindings[0], deadline),
        (&frames[1][..], bindings[1], deadline),
        (&frames[2][..], bindings[2], deadline),
    ];
    let server = thread::spawn(move || {
        let mut first = accept_until(&listener);
        first
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut hello = [0; 8];
        first.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"KARG\0\x02\0\x20");
        first.write_all(&hello).unwrap();
        assert_eq!(read_v2_frames(&mut first, 3), frames);
        first.write_all(&make_receipt(bindings[0], 1)).unwrap();
        let partial = make_receipt(bindings[1], 4);
        first.write_all(&partial[..44]).unwrap();
        drop(first);

        let mut retry = accept_until(&listener);
        retry
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        retry.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"KARG\0\x02\0\x20");
        retry.write_all(&hello).unwrap();
        assert_eq!(read_v2_frames(&mut retry, 2), [frames[1], frames[2]]);
        retry.write_all(&make_receipt(bindings[1], 4)).unwrap();
        retry.write_all(&make_receipt(bindings[2], 1)).unwrap();
    });

    let mut current = None;
    let mut negotiated = false;
    let mut outcomes = [V2Delivery::Abandoned; LOCAL_V2_BATCH_SIZE];
    let count = send_local_v2_batch(
        &mut current,
        &mut negotiated,
        &socket_path,
        unsafe { libc::geteuid() },
        &inputs,
        &mut outcomes,
        &DrainDeadline::new(),
    );
    server.join().unwrap();
    std::fs::remove_dir_all(work).unwrap();
    assert_eq!(count, 3);
    assert_eq!(
        &outcomes[..3],
        &[
            V2Delivery::Admitted,
            V2Delivery::AlreadyCommitted,
            V2Delivery::Admitted,
        ]
    );
}
