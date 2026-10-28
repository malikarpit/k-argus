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
/// This first receiving integration negotiates one in-flight frame; batching is
/// a separate throughput obligation and this function cannot qualify that gate.
pub fn send_local_v2(
    current: &mut Option<UnixStream>,
    negotiated: &mut bool,
    path: &Path,
    uid: u32,
    frame: &[u8],
    binding: crate::local_v2::Binding,
    stop: &DrainDeadline,
) -> V2Delivery {
    use crate::local_v2::{preface, Outcome, Receipt, RECEIPT_BYTES};
    let end = Instant::now() + Duration::from_secs(2);
    let mut frame_written = false;
    for _ in 0..2 {
        if stop.expired() || Instant::now() >= end {
            break;
        }
        if current.is_none() {
            *current = connect_authenticated(path, uid, end, stop).ok();
            *negotiated = false;
        }
        let attempt = (|| -> io::Result<V2Delivery> {
            let stream = current.as_mut().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "local v2 peer unavailable")
            })?;
            if !*negotiated {
                let hello = preface(1).expect("fixed supported v2 window");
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
            write_until(stream, frame, end, stop, &mut frame_written)?;
            let mut raw = [0; RECEIPT_BYTES];
            read_until(stream, &mut raw, end, stop)?;
            let receipt = Receipt::decode(&raw).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "malformed v2 receipt")
            })?;
            if receipt.binding != binding {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "receipt identity mismatch",
                ));
            }
            Ok(match receipt.outcome {
                Outcome::Admitted => V2Delivery::Admitted,
                Outcome::AlreadyCommitted => V2Delivery::AlreadyCommitted,
                Outcome::Rejected => V2Delivery::Rejected(receipt.reason),
                Outcome::Unknown => V2Delivery::Unknown,
            })
        })();
        if let Ok(outcome) = attempt {
            return outcome;
        }
        *current = None;
        *negotiated = false;
    }
    if frame_written {
        V2Delivery::Unknown
    } else {
        V2Delivery::Abandoned
    }
}
