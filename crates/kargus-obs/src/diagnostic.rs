//! Bounded best-effort diagnostic output, separate from evidence delivery.
use crate::egress::DrainDeadline;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const BYTE_LIMIT: usize = 1024 * 1024;

struct Item {
    bytes: Box<[u8]>,
    pending: Arc<AtomicUsize>,
}
impl Drop for Item {
    fn drop(&mut self) {
        self.pending.fetch_sub(self.bytes.len(), Ordering::Relaxed);
    }
}

pub struct DiagnosticOutput {
    sender: Option<SyncSender<Item>>,
    thread: Option<JoinHandle<()>>,
    pending: Arc<AtomicUsize>,
    dropped: Arc<AtomicU64>,
}

impl DiagnosticOutput {
    pub fn start(stop: &'static DrainDeadline) -> io::Result<Self> {
        let fd = unsafe { libc::dup(libc::STDOUT_FILENO) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
        if flags < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
            || unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        {
            return Err(io::Error::last_os_error());
        }
        let (sender, receiver) = sync_channel::<Item>(256);
        let dropped = Arc::new(AtomicU64::new(0));
        let worker_dropped = Arc::clone(&dropped);
        let thread = std::thread::Builder::new()
            .name("kargus-obs-diagnostic".into())
            .spawn(move || {
                while let Ok(item) = receiver.recv() {
                    let end = Instant::now() + Duration::from_millis(100);
                    let mut written = 0;
                    while written < item.bytes.len() && !stop.expired() && Instant::now() < end {
                        let size = unsafe {
                            libc::write(
                                fd.as_raw_fd(),
                                item.bytes[written..].as_ptr().cast(),
                                item.bytes.len() - written,
                            )
                        };
                        if size > 0 {
                            written += size as usize;
                            continue;
                        }
                        if size == 0 {
                            break;
                        }
                        let error = io::Error::last_os_error();
                        if error.kind() == io::ErrorKind::Interrupted {
                            continue;
                        }
                        if error.kind() != io::ErrorKind::WouldBlock {
                            break;
                        }
                        let mut poll = libc::pollfd {
                            fd: fd.as_raw_fd(),
                            events: libc::POLLOUT,
                            revents: 0,
                        };
                        let status = unsafe { libc::poll(&mut poll, 1, 5) };
                        if status < 0
                            && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted
                        {
                            break;
                        }
                    }
                    if written != item.bytes.len() {
                        worker_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                }
            })?;
        Ok(Self {
            sender: Some(sender),
            thread: Some(thread),
            pending: Arc::new(AtomicUsize::new(0)),
            dropped,
        })
    }

    pub fn try_emit(&self, mut line: String) {
        line.push('\n');
        let size = line.len();
        if self
            .pending
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                n.checked_add(size).filter(|total| *total <= BYTE_LIMIT)
            })
            .is_err()
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let item = Item {
            bytes: line.into_bytes().into_boxed_slice(),
            pending: Arc::clone(&self.pending),
        };
        if self
            .sender
            .as_ref()
            .is_none_or(|sender| sender.try_send(item).is_err())
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn finish(mut self) -> u64 {
        self.sender.take();
        if self
            .thread
            .take()
            .is_some_and(|thread| thread.join().is_err())
        {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        self.dropped.load(Ordering::Relaxed)
    }
}
