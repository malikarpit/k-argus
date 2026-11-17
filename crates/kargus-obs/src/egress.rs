//! Interruptible local transport (ADR-0006, REQ-EVID-003).
//! Legacy ACKs confirm transport only; v2 receipts bind typed admission outcomes.
//! Neither grants execution authority.

use crate::evidence::verify_socket_peer_uid;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// One absolute one-second drain deadline, also safe to request in the signal
/// handler: clock_gettime and lock-free atomic operations do not allocate.
pub struct DrainDeadline(AtomicU64);

impl Default for DrainDeadline {
    fn default() -> Self {
        Self::new()
    }
}

impl DrainDeadline {
    pub const fn new() -> Self {
        Self(AtomicU64::new(0))
    }

    pub fn request(&self) {
        let deadline = monotonic_ns().map_or(1, |now| now.saturating_add(1_000_000_000));
        let _ = self
            .0
            .compare_exchange(0, deadline, Ordering::SeqCst, Ordering::SeqCst);
    }

    pub fn expired(&self) -> bool {
        let deadline = self.0.load(Ordering::SeqCst);
        deadline != 0 && monotonic_ns().is_none_or(|now| now >= deadline)
    }
}

fn monotonic_ns() -> Option<u64> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0 {
        return None;
    }
    Some(
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64),
    )
}

fn wait(stream: &UnixStream, events: i16, end: Instant, stop: &DrainDeadline) -> io::Result<()> {
    loop {
        if stop.expired() || Instant::now() >= end {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "egress deadline"));
        }
        let mut fd = libc::pollfd {
            fd: stream.as_raw_fd(),
            events,
            revents: 0,
        };
        let millis = end
            .saturating_duration_since(Instant::now())
            .as_millis()
            .min(10) as i32;
        let result = unsafe { libc::poll(&mut fd, 1, millis.max(1)) };
        if result > 0 {
            return Ok(());
        }
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    }
}

/// Nonblocking connect, including a full Unix listen backlog. Credentials are
/// checked on this exact descriptor before any payload is sent.
pub fn connect_authenticated(
    path: &Path,
    uid: u32,
    end: Instant,
    stop: &DrainDeadline,
) -> io::Result<UnixStream> {
    let bytes = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() >= address.sun_path.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Unix socket path",
        ));
    }
    let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let stream = unsafe { UnixStream::from_raw_fd(raw) };
    stream.set_nonblocking(true)?;
    if unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (dst, src) in address.sun_path.iter_mut().zip(bytes) {
        *dst = *src as libc::c_char;
    }
    let len = std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1;
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        address.sun_len = len as u8;
    }
    if unsafe {
        libc::connect(
            raw,
            &address as *const _ as *const libc::sockaddr,
            len as libc::socklen_t,
        )
    } != 0
    {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(error);
        }
        wait(&stream, libc::POLLOUT, end, stop)?;
        if let Some(error) = stream.take_error()? {
            return Err(error);
        }
    }
    verify_socket_peer_uid(&stream, uid)?;
    Ok(stream)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyDelivery {
    TransportAcknowledged,
    Rejected,
    Abandoned,
    Unknown,
}

/// Retry only identical bytes. Any written bytes without a complete valid
/// receipt make the final outcome UNKNOWN, even if a subsequent connect fails.
pub fn send_legacy(
    current: &mut Option<UnixStream>,
    path: &Path,
    uid: u32,
    frame: &[u8],
    stop: &DrainDeadline,
) -> LegacyDelivery {
    // Peer-zero wire framing: reject empty or 0-byte payload frames (< 5 bytes)
    if frame.len() < 5 {
        return LegacyDelivery::Abandoned;
    }
    let end = Instant::now() + Duration::from_secs(2);
    let mut wrote = false;
    for _ in 0..2 {
        if stop.expired() || Instant::now() >= end {
            break;
        }
        if current.is_none() {
            *current = connect_authenticated(path, uid, end, stop).ok();
        }
        if let Some(stream) = current.as_mut() {
            let wrote_before_attempt = wrote;
            let mut offset = 0;
            while offset < frame.len() && !stop.expired() && Instant::now() < end {
                match stream.write(&frame[offset..]) {
                    Ok(0) => break,
                    Ok(n) => {
                        offset += n;
                        wrote = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if wait(stream, libc::POLLOUT, end, stop).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if offset == frame.len() {
                let mut ack = [0; 4];
                let mut received = 0;
                while received < ack.len() && !stop.expired() && Instant::now() < end {
                    match stream.read(&mut ack[received..]) {
                        Ok(0) => break,
                        Ok(n) => received += n,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                            if wait(stream, libc::POLLIN, end, stop).is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if received == 4 && ack == [0; 4] {
                    return LegacyDelivery::TransportAcknowledged;
                }
                if received == 4 && ack == [0, 0, 0, 1] {
                    return if wrote_before_attempt {
                        LegacyDelivery::Unknown
                    } else {
                        LegacyDelivery::Rejected
                    };
                }
            }
        }
        *current = None;
    }
    if wrote {
        LegacyDelivery::Unknown
    } else {
        LegacyDelivery::Abandoned
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V2Delivery {
    Admitted,
    AlreadyCommitted,
    Rejected(crate::local_v2::Reason),
    Unknown,
    Abandoned,
}

pub const LOCAL_V2_BATCH_SIZE: usize = 32;

#[derive(Clone, Copy)]
struct LocalV2Target<'a> {
    path: &'a Path,
    uid: u32,
}

fn write_until(
    stream: &mut UnixStream,
    bytes: &[u8],
    end: Instant,
    stop: &DrainDeadline,
    wrote: &mut bool,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        if stop.expired() || Instant::now() >= end {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "egress deadline"));
        }
        match stream.write(&bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "peer stopped reading",
                ))
            }
            Ok(n) => {
                offset += n;
                *wrote = true;
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(stream, libc::POLLOUT, end, stop)?
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn read_until(
    stream: &mut UnixStream,
    bytes: &mut [u8],
    end: Instant,
    stop: &DrainDeadline,
) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        if stop.expired() || Instant::now() >= end {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "egress deadline"));
        }
        match stream.read(&mut bytes[offset..]) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "partial receipt",
                ))
            }
            Ok(n) => offset += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                wait(stream, libc::POLLIN, end, stop)?
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Explicit v2 transport. No version fallback, re-signing or replacement identity.
/// Frames remain owned by the caller for the whole call, including reconnects.
/// Every attempt pipelines all pending frames before reading its first receipt.
pub fn send_local_v2_batch(
    current: &mut Option<UnixStream>,
    negotiated: &mut bool,
    path: &Path,
    uid: u32,
    frames: &[(&[u8], crate::local_v2::Binding, Instant)],
    outcomes: &mut [V2Delivery; LOCAL_V2_BATCH_SIZE],
    stop: &DrainDeadline,
) -> usize {
    send_local_v2_window(
        current,
        negotiated,
        LocalV2Target { path, uid },
        frames,
        outcomes,
        LOCAL_V2_BATCH_SIZE as u16,
        stop,
    )
}

fn send_local_v2_window(
    current: &mut Option<UnixStream>,
    negotiated: &mut bool,
    target: LocalV2Target<'_>,
    frames: &[(&[u8], crate::local_v2::Binding, Instant)],
    outcomes: &mut [V2Delivery; LOCAL_V2_BATCH_SIZE],
    window: u16,
    stop: &DrainDeadline,
) -> usize {
    use crate::local_v2::{preface, Outcome, Receipt, RECEIPT_BYTES};

    if frames.is_empty() {
        return 0;
    }
    if frames.len() > LOCAL_V2_BATCH_SIZE || frames.len() > window as usize {
        outcomes[..frames.len().min(LOCAL_V2_BATCH_SIZE)].fill(V2Delivery::Abandoned);
        return frames.len().min(LOCAL_V2_BATCH_SIZE);
    }

    outcomes[..frames.len()].fill(V2Delivery::Unknown);
    let mut pending = [0usize; LOCAL_V2_BATCH_SIZE];
    let mut pending_count = 0;
    for (index, frame) in frames.iter().enumerate() {
        if frame.0.len() < 5 {
            outcomes[index] = V2Delivery::Abandoned;
        } else {
            pending[pending_count] = index;
            pending_count += 1;
        }
    }
    if pending_count == 0 {
        return frames.len();
    }
    pending[..pending_count].sort_by_key(|index| frames[*index].1.sequence);
    let end = frames
        .iter()
        .map(|frame| frame.2)
        .min()
        .unwrap_or_else(|| Instant::now() + Duration::from_secs(2));
    let mut frame_written = [false; LOCAL_V2_BATCH_SIZE];

    for _ in 0..2 {
        if pending_count == 0 || stop.expired() || Instant::now() >= end {
            break;
        }
        if current.is_none() {
            *current = connect_authenticated(target.path, target.uid, end, stop).ok();
            *negotiated = false;
        }

        let attempt = (|| -> io::Result<()> {
            let stream = current.as_mut().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "local v2 peer unavailable")
            })?;
            let attempt_count = pending_count;
            let send_order = pending;
            if !*negotiated {
                let hello = preface(window).expect("fixed supported v2 batch window");
                let mut hello_written = false;
                write_until(stream, &hello, end, stop, &mut hello_written)?;
                let mut response = [0; 8];
                read_until(stream, &mut response, end, stop)?;
                if response != hello {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "v2 negotiation mismatch",
                    ));
                }
                *negotiated = true;
            }

            // Service readable receipts while writing. This prevents a slow or
            // rejecting receiver from deadlocking on full-duplex socket buffers.
            let mut write_position = 0usize;
            let mut write_offset = 0usize;
            let mut receipt = [0; RECEIPT_BYTES];
            let mut receipt_len = 0usize;
            let mut received = 0usize;
            while write_position < attempt_count || received < attempt_count {
                if stop.expired() || Instant::now() >= end {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "egress deadline"));
                }
                let mut fds = [
                    libc::pollfd {
                        fd: stream.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: stream.as_raw_fd(),
                        events: if write_position < attempt_count {
                            libc::POLLOUT
                        } else {
                            0
                        },
                        revents: 0,
                    },
                ];
                let ready = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as _, 10) };
                if ready < 0 {
                    let error = io::Error::last_os_error();
                    if error.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(error);
                }
                if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                    loop {
                        match stream.read(&mut receipt[receipt_len..]) {
                            Ok(0) => {
                                return Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "partial receipt",
                                ))
                            }
                            Ok(n) => {
                                receipt_len += n;
                                if receipt_len < RECEIPT_BYTES {
                                    continue;
                                }
                                let decoded = Receipt::decode(&receipt).ok_or_else(|| {
                                    io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "malformed v2 receipt",
                                    )
                                })?;
                                let position = pending[..pending_count]
                                    .iter()
                                    .position(|index| frames[*index].1 == decoded.binding)
                                    .ok_or_else(|| {
                                        io::Error::new(
                                            io::ErrorKind::InvalidData,
                                            "receipt identity mismatch",
                                        )
                                    })?;
                                let index = pending[position];
                                outcomes[index] = match decoded.outcome {
                                    Outcome::Admitted => V2Delivery::Admitted,
                                    Outcome::AlreadyCommitted => V2Delivery::AlreadyCommitted,
                                    Outcome::Rejected => V2Delivery::Rejected(decoded.reason),
                                    Outcome::Unknown => V2Delivery::Unknown,
                                };
                                pending.copy_within(position + 1..pending_count, position);
                                pending_count -= 1;
                                received += 1;
                                receipt_len = 0;
                                if received == attempt_count {
                                    break;
                                }
                            }
                            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                            Err(error) => return Err(error),
                        }
                    }
                }
                if write_position < attempt_count && fds[1].revents & libc::POLLOUT != 0 {
                    let index = send_order[write_position];
                    match stream.write(&frames[index].0[write_offset..]) {
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "peer stopped reading",
                            ))
                        }
                        Ok(n) => {
                            write_offset += n;
                            frame_written[index] = true;
                            if write_offset == frames[index].0.len() {
                                write_position += 1;
                                write_offset = 0;
                            }
                        }
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                        Err(error) => return Err(error),
                    }
                }
            }
            Ok(())
        })();

        if attempt.is_ok() {
            break;
        }
        *current = None;
        *negotiated = false;
    }

    for index in pending.iter().take(pending_count) {
        outcomes[*index] = if frame_written[*index] {
            V2Delivery::Unknown
        } else {
            V2Delivery::Abandoned
        };
    }
    frames.len()
}

/// Single-frame compatibility wrapper for callers that have not yet batched.
pub fn send_local_v2(
    current: &mut Option<UnixStream>,
    negotiated: &mut bool,
    path: &Path,
    uid: u32,
    frame: &[u8],
    binding: crate::local_v2::Binding,
    stop: &DrainDeadline,
) -> V2Delivery {
    let mut outcomes = [V2Delivery::Abandoned; LOCAL_V2_BATCH_SIZE];
    send_local_v2_window(
        current,
        negotiated,
        LocalV2Target { path, uid },
        &[(frame, binding, Instant::now() + Duration::from_secs(2))],
        &mut outcomes,
        1,
        stop,
    );
    outcomes[0]
}
