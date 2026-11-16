//! # kargus-ebpf
//! Kernel eBPF probe bindings, zero-copy ring buffer reader, and drop monitor.
//! Conforms to ADR-0003, ADR-0006, and ADR-0015.

use kargus_common::{KargusEventRecord, RecordParseError};
#[cfg(target_os = "linux")]
use std::ffi::CString;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum BpfObserverError {
    #[error("Failed to initialize or attach BPF probe: {0}")]
    InitFailed(String),

    #[error("Ring buffer polling failure: {0}")]
    PollFailed(String),

    /// Only a wait interrupted by a signal; consume/callback failures remain errors.
    #[error("Ring buffer wait interrupted by a signal")]
    PollInterrupted,

    #[error("Malformed record received from ring buffer: {0}")]
    InvalidRecord(#[from] RecordParseError),

    #[error("I/O Error: {0}")]
    Io(#[from] std::io::Error),
}

// C ABI extern declarations
#[cfg(target_os = "linux")]
extern "C" {
    fn kargus_bpf_init_exec_only_no_pins(
        obj_path: *const std::os::raw::c_char,
    ) -> *mut std::ffi::c_void;
    fn kargus_bpf_init(obj_path: *const std::os::raw::c_char) -> *mut std::ffi::c_void;
    fn kargus_bpf_init_with_pins(
        obj_path: *const std::os::raw::c_char,
        pin_dir: *const std::os::raw::c_char,
    ) -> *mut std::ffi::c_void;
    fn kargus_bpf_set_callback(
        ctx: *mut std::ffi::c_void,
        cb: extern "C" fn(
            *mut std::ffi::c_void,
            *const std::ffi::c_void,
            usize,
        ) -> std::os::raw::c_int,
        cb_ctx: *mut std::ffi::c_void,
    );
    fn kargus_bpf_poll(
        ctx: *mut std::ffi::c_void,
        timeout_ms: std::os::raw::c_int,
    ) -> std::os::raw::c_int;
    fn kargus_bpf_consume(ctx: *mut std::ffi::c_void) -> std::os::raw::c_int;
    fn kargus_bpf_quiesce(ctx: *mut std::ffi::c_void) -> std::os::raw::c_int;
    fn kargus_bpf_get_drops_checked(
        ctx: *mut std::ffi::c_void,
        out: *mut u64,
    ) -> std::os::raw::c_int;
    fn kargus_bpf_get_denied_map_fd(ctx: *mut std::ffi::c_void) -> std::os::raw::c_int;
    fn kargus_bpf_close(ctx: *mut std::ffi::c_void);
}

/// Trampoline context passed to libbpf C callbacks
#[cfg(target_os = "linux")]
struct TrampolineContext<'a, F> {
    callback: &'a mut F,
    processed_count: usize,
}

#[cfg(target_os = "linux")]
extern "C" fn ringbuf_sample_trampoline<F>(
    ctx: *mut std::ffi::c_void,
    data: *const std::ffi::c_void,
    size: usize,
) -> std::os::raw::c_int
where
    F: FnMut(&KargusEventRecord) -> Result<(), ()>,
{
    // Panic safety: Unwinding across an extern "C" boundary is undefined behavior
    let unwind_res = std::panic::catch_unwind(|| {
        if ctx.is_null() || data.is_null() {
            return -1;
        }

        let tramp_ctx = unsafe { &mut *(ctx as *mut TrampolineContext<'_, F>) };
        let slice = unsafe { std::slice::from_raw_parts(data as *const u8, size) };

        match KargusEventRecord::from_bytes(slice) {
            Ok(record) => {
                if (tramp_ctx.callback)(record).is_ok() {
                    tramp_ctx.processed_count += 1;
                    0
                } else {
                    -1
                }
            }
            Err(err) => {
                // Log and discard malformed ring buffer record without panicking
                eprintln!("[WARN kargus-ebpf] Discarded invalid record: {:?}", err);
                0
            }
        }
    });

    unwind_res.unwrap_or(-1)
}

/// Zero-copy kernel eBPF ring buffer observer
pub struct BpfObserver {
    #[cfg(target_os = "linux")]
    raw_ctx: *mut std::ffi::c_void,
    mock_events: Vec<KargusEventRecord>,
    mock_drops: u64,
}

unsafe impl Send for BpfObserver {}

impl BpfObserver {
    /// Detaches the links owned by this observer while keeping its ring buffer open for draining.
    pub fn quiesce(&mut self) -> Result<(), BpfObserverError> {
        #[cfg(target_os = "linux")]
        {
            let result = unsafe { kargus_bpf_quiesce(self.raw_ctx) };
            if result == 0 {
                Ok(())
            } else {
                Err(BpfObserverError::InitFailed(format!(
                    "BPF observer quiesce failed: {}",
                    result
                )))
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(BpfObserverError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "BPF observer quiesce requires Linux",
            )))
        }
    }

    /// Loads only the exact exec LSM program without pinning or reusing pinned maps.
    ///
    /// This opt-in diagnostic profile requires Linux privileges and observes the
    /// guest-wide exec hook. The observer owns its single link until dropped and
    /// does not expose a denial-map descriptor. Other platforms return an explicit
    /// unsupported I/O error rather than constructing a mock observer. Native SDK,
    /// verifier, runtime and ingestion-error qualification remain separate gates.
    pub fn load_exec_only_no_pins<P: AsRef<Path>>(
        bpf_obj_path: P,
    ) -> Result<Self, BpfObserverError> {
        #[cfg(target_os = "linux")]
        {
            let path = bpf_obj_path
                .as_ref()
                .to_str()
                .ok_or_else(|| BpfObserverError::InitFailed("Invalid path UTF-8".to_string()))?;
            let c_path =
                CString::new(path).map_err(|e| BpfObserverError::InitFailed(e.to_string()))?;
            let raw = unsafe { kargus_bpf_init_exec_only_no_pins(c_path.as_ptr()) };
            if raw.is_null() {
                return Err(BpfObserverError::InitFailed(
                    "Exec-only no-pin BPF initialization failed".to_string(),
                ));
            }
            Ok(Self {
                raw_ctx: raw,
                mock_events: Vec::new(),
                mock_drops: 0,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = bpf_obj_path;
            Err(BpfObserverError::Io(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "Exec-only no-pin BPF initialization requires Linux",
            )))
        }
    }

    /// Loads the compiled BPF object and attaches the LSM execution hook.
    pub fn load_and_attach<P: AsRef<Path>>(bpf_obj_path: P) -> Result<Self, BpfObserverError> {
        #[cfg(target_os = "linux")]
        {
            let path_str = bpf_obj_path
                .as_ref()
                .to_str()
                .ok_or_else(|| BpfObserverError::InitFailed("Invalid path UTF-8".to_string()))?;
            let c_path =
                CString::new(path_str).map_err(|e| BpfObserverError::InitFailed(e.to_string()))?;

            let raw = unsafe { kargus_bpf_init(c_path.as_ptr()) };

            if raw.is_null() {
                return Err(BpfObserverError::InitFailed(format!(
                    "kargus_bpf_init failed for {}",
                    path_str
                )));
            }

            Ok(Self {
                raw_ctx: raw,
                mock_events: Vec::new(),
                mock_drops: 0,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = bpf_obj_path;
            Ok(Self {
                mock_events: Vec::new(),
                mock_drops: 0,
            })
        }
    }

    /// Loads the compiled BPF object, attaches all three LSM hooks, and pins maps into bpffs.
    pub fn load_and_attach_with_pins<P: AsRef<Path>, Q: AsRef<Path>>(
        bpf_obj_path: P,
        pin_dir: Option<Q>,
    ) -> Result<Self, BpfObserverError> {
        #[cfg(target_os = "linux")]
        {
            let path_str = bpf_obj_path
                .as_ref()
                .to_str()
                .ok_or_else(|| BpfObserverError::InitFailed("Invalid path UTF-8".to_string()))?;
            let c_path =
                CString::new(path_str).map_err(|e| BpfObserverError::InitFailed(e.to_string()))?;

            let c_pin_dir = match pin_dir {
                Some(ref p) => {
                    let s = p.as_ref().to_str().ok_or_else(|| {
                        BpfObserverError::InitFailed("Invalid pin dir UTF-8".to_string())
                    })?;
                    Some(CString::new(s).map_err(|e| BpfObserverError::InitFailed(e.to_string()))?)
                }
                None => None,
            };

            let pin_ptr = c_pin_dir
                .as_ref()
                .map(|c| c.as_ptr())
                .unwrap_or(std::ptr::null());
            let raw = unsafe { kargus_bpf_init_with_pins(c_path.as_ptr(), pin_ptr) };

            if raw.is_null() {
                return Err(BpfObserverError::InitFailed(format!(
                    "kargus_bpf_init_with_pins failed for {}",
                    path_str
                )));
            }

            Ok(Self {
                raw_ctx: raw,
                mock_events: Vec::new(),
                mock_drops: 0,
            })
        }

        #[cfg(not(target_os = "linux"))]
        {
            let _ = (bpf_obj_path, pin_dir);
            Ok(Self {
                mock_events: Vec::new(),
                mock_drops: 0,
            })
        }
    }

    /// Returns the file descriptor of the pinned denied cgroups hash map if available.
    pub fn get_denied_map_fd(&self) -> Option<i32> {
        #[cfg(target_os = "linux")]
        {
            if !self.raw_ctx.is_null() {
                let fd = unsafe { kargus_bpf_get_denied_map_fd(self.raw_ctx) };
                if fd >= 0 {
                    return Some(fd);
                }
            }
        }
        None
    }

    /// Creates a mock observer for unit and integration testing without attaching to the kernel.
    pub fn new_mock() -> Self {
        #[cfg(target_os = "linux")]
        {
            Self {
                raw_ctx: std::ptr::null_mut(),
                mock_events: Vec::new(),
                mock_drops: 0,
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self {
                mock_events: Vec::new(),
                mock_drops: 0,
            }
        }
    }

    /// Polls or drains events using hybrid consumption.
    /// In Linux mode (with active BPF): Drains with `kargus_bpf_consume` first; if empty, falls back to `kargus_bpf_poll`.
    /// In mock mode: Drains queued mock records.
    pub fn poll_events<F>(
        &mut self,
        timeout_ms: i32,
        mut callback: F,
    ) -> Result<usize, BpfObserverError>
    where
        F: FnMut(&KargusEventRecord) -> Result<(), ()>,
    {
        #[cfg(target_os = "linux")]
        {
            if !self.raw_ctx.is_null() {
                let mut tramp_ctx = TrampolineContext {
                    callback: &mut callback,
                    processed_count: 0,
                };

                unsafe {
                    kargus_bpf_set_callback(
                        self.raw_ctx,
                        ringbuf_sample_trampoline::<F>,
                        &mut tramp_ctx as *mut _ as *mut std::ffi::c_void,
                    );
                }

                // Hybrid drain step 1: Busy drain user-mapped pages (0 syscalls)
                let consumed = unsafe { kargus_bpf_consume(self.raw_ctx) };
                if consumed != 0 {
                    unsafe {
                        kargus_bpf_set_callback(
                            self.raw_ctx,
                            ringbuf_sample_trampoline::<F>,
                            std::ptr::null_mut(),
                        );
                    }
                    if consumed < 0 {
                        return Err(BpfObserverError::PollFailed(format!(
                            "libbpf consume error: {}",
                            consumed
                        )));
                    }
                    return Ok(tramp_ctx.processed_count);
                }

                // Hybrid drain step 2: Sleep on epoll wait queue with bounded timeout
                let poll_res = unsafe { kargus_bpf_poll(self.raw_ctx, timeout_ms) };
                unsafe {
                    kargus_bpf_set_callback(
                        self.raw_ctx,
                        ringbuf_sample_trampoline::<F>,
                        std::ptr::null_mut(),
                    );
                }

                if poll_res < 0 {
                    if poll_res.checked_neg().is_some_and(|errno| {
                        std::io::Error::from_raw_os_error(errno).kind()
                            == std::io::ErrorKind::Interrupted
                    }) {
                        return Err(BpfObserverError::PollInterrupted);
                    }
                    return Err(BpfObserverError::PollFailed(format!(
                        "libbpf poll error: {}",
                        poll_res
                    )));
                }

                return Ok(tramp_ctx.processed_count);
            }
        }

        let _ = timeout_ms;
        let mut count = 0;
        for event in self.mock_events.drain(..) {
            if callback(&event).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Drains available events directly from user-mapped ring buffer pages via `ring_buffer__consume`.
    /// Executes ZERO syscalls and NEVER blocks or sleeps on kernel wait queues.
    pub fn consume_events<F>(&mut self, mut callback: F) -> Result<usize, BpfObserverError>
    where
        F: FnMut(&KargusEventRecord) -> Result<(), ()>,
    {
        #[cfg(target_os = "linux")]
        {
            if !self.raw_ctx.is_null() {
                let mut tramp_ctx = TrampolineContext {
                    callback: &mut callback,
                    processed_count: 0,
                };

                let consumed = unsafe {
                    kargus_bpf_set_callback(
                        self.raw_ctx,
                        ringbuf_sample_trampoline::<F>,
                        &mut tramp_ctx as *mut _ as *mut std::ffi::c_void,
                    );
                    let consumed = kargus_bpf_consume(self.raw_ctx);
                    kargus_bpf_set_callback(
                        self.raw_ctx,
                        ringbuf_sample_trampoline::<F>,
                        std::ptr::null_mut(),
                    );
                    consumed
                };

                if consumed < 0 {
                    return Err(BpfObserverError::PollFailed(format!(
                        "libbpf consume error: {}",
                        consumed
                    )));
                }

                return Ok(tramp_ctx.processed_count);
            }
        }

        let mut count = 0;
        for event in self.mock_events.drain(..) {
            if callback(&event).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// Queries the cumulative dropped-event counter (`INV-E06`).
    pub fn query_drop_count(&self) -> Result<u64, BpfObserverError> {
        #[cfg(target_os = "linux")]
        {
            if !self.raw_ctx.is_null() {
                let mut drops = 0;
                let status = unsafe { kargus_bpf_get_drops_checked(self.raw_ctx, &mut drops) };
                if status != 0 {
                    return Err(BpfObserverError::Io(std::io::Error::other(format!(
                        "Drop counter unavailable (shim status {})",
                        status
                    ))));
                }
                return Ok(drops);
            }
        }

        Ok(self.mock_drops)
    }

    pub fn inject_mock_event(&mut self, record: KargusEventRecord) {
        self.mock_events.push(record);
    }

    pub fn set_mock_drops(&mut self, drops: u64) {
        self.mock_drops = drops;
    }
}

impl Drop for BpfObserver {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            if !self.raw_ctx.is_null() {
                // Release this observer's pinned links before its descriptors.
                // Early broker error returns must not leave a live producer.
                let result = unsafe { kargus_bpf_quiesce(self.raw_ctx) };
                if result < 0 {
                    eprintln!(
                        "component=kargus-ebpf error_code=PARTIAL_OR_UNKNOWN_EFFECT operation=drop_quiesce errno={}",
                        -result
                    );
                }
                unsafe { kargus_bpf_close(self.raw_ctx) };
                self.raw_ctx = std::ptr::null_mut();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kargus_common::{CanonicalProcessAnchor, KARGUS_EVENT_EXEC, KARGUS_EVENT_MAGIC};

    #[test]
    fn test_observer_mock_lifecycle() {
        let mut observer = BpfObserver::new_mock();
        assert_eq!(observer.query_drop_count().unwrap(), 0);

        let record = KargusEventRecord {
            magic: KARGUS_EVENT_MAGIC,
            event_type: KARGUS_EVENT_EXEC,
            timestamp_ns: 1_000_000,
            sequence: 1,
            ppid: 100,
            uid: 1000,
            gid: 1000,
            anchor: CanonicalProcessAnchor {
                host_boot_uuid: [1u8; 16],
                cgroup_uuid: [2u8; 16],
                pidfd_birth_nsec: 500,
                host_pid: 1234,
                reserved0: 0,
                mnt_ns_id: 4026531840,
            },
            ..Default::default()
        };

        observer.inject_mock_event(record);
        let mut captured = Vec::new();
        let count = observer
            .poll_events(10, |ev| {
                captured.push(*ev);
                Ok(())
            })
            .expect("poll succeeds");

        assert_eq!(count, 1);
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].sequence, 1);
        assert_eq!(captured[0].anchor.host_pid, 1234);
    }

    #[test]
    fn test_observer_mock_drop_accounting() {
        let mut observer = BpfObserver::new_mock();
        observer.set_mock_drops(42);
        assert_eq!(observer.query_drop_count().unwrap(), 42);
    }

    #[test]
    fn test_observer_mock_consume_drains_once() {
        let mut observer = BpfObserver::new_mock();
        observer.inject_mock_event(KargusEventRecord::default());
        let mut delivered = 0;
        assert_eq!(
            observer
                .consume_events(|_| {
                    delivered += 1;
                    Ok(())
                })
                .unwrap(),
            1
        );
        assert_eq!(delivered, 1);
        assert_eq!(
            observer
                .consume_events(|_| panic!("queue drained"))
                .unwrap(),
            0
        );
        assert_eq!(observer.query_drop_count().unwrap(), 0);
    }
}
