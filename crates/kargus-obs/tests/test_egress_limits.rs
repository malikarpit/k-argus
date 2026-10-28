//! Actual transport and in-flight byte bounds, independent of daemon logs.
use kargus_obs::egress::{send_legacy, DrainDeadline, LegacyDelivery};
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};
#[test]
fn a_nonreading_peer_cannot_hold_a_frame_past_the_drain_deadline() {
    let (sender, _peer) = UnixStream::pair().unwrap();
    let size = 1024i32;
    assert_eq!(
        unsafe {
            libc::setsockopt(
                sender.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                &size as *const _ as *const libc::c_void,
                std::mem::size_of_val(&size) as libc::socklen_t,
            )
        },
        0
    );
    sender.set_nonblocking(true).unwrap();
    let stop = DrainDeadline::new();
    stop.request();
    let started = Instant::now();
    let outcome = send_legacy(
        &mut Some(sender),
        Path::new("/no-reconnect-after-deadline"),
        unsafe { libc::geteuid() },
        &vec![0x1; 65540],
        &stop,
    );
    assert_eq!(outcome, LegacyDelivery::Unknown);
    assert!(started.elapsed() < Duration::from_secs(2));
}
