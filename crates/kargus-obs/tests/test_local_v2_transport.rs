//! Real nonblocking transport with an independently controlled receipt peer.
use kargus_obs::egress::{send_local_v2, DrainDeadline, V2Delivery};
use kargus_obs::local_v2::{Binding, Reason};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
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
