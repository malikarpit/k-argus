//! Inert signal boundary for injector integration-test binaries only.
use std::sync::atomic::{AtomicUsize, Ordering};

static SIGNAL_ATTEMPTS: AtomicUsize = AtomicUsize::new(0);

// Resolve libc's kill reference to this inert symbol inside this test binary.
// Never forward a signal, including for any PID other than 1.
#[unsafe(no_mangle)]
pub extern "C" fn kill(_pid: libc::pid_t, _signal: libc::c_int) -> libc::c_int {
    SIGNAL_ATTEMPTS.fetch_add(1, Ordering::SeqCst);
    -1
}

pub fn signal_attempts() -> usize {
    SIGNAL_ATTEMPTS.load(Ordering::SeqCst)
}

pub fn assert_inert_signal_boundary() {
    type Kill = unsafe extern "C" fn(libc::pid_t, libc::c_int) -> libc::c_int;
    assert!(
        std::ptr::fn_addr_eq(libc::kill as Kill, kill as Kill),
        "libc kill must resolve to the inert test symbol before invoking any probe"
    );
}
