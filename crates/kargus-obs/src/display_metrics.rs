//! Opt-in, bounded read-only metrics snapshot for a local display consumer.
//!
//! This is independent of evidence delivery. It writes only fixed numeric
//! counters and a systemd invocation identifier to a dedicated runtime path.

use kargus_obs::backpressure::LossAccountingLedger;
use std::env;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::MetadataExt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

const ENABLE_ENV: &str = "KARGUS_OBS_DISPLAY_METRICS";
const INVOCATION_ENV: &str = "INVOCATION_ID";
const METRICS_DIRECTORY: &str = "/run/kargus-obs-metrics";
const METRICS_FILE: &str = "display-metrics.json";
const DIRECTORY_MODE: libc::mode_t = 0o711;
const FILE_MODE: libc::mode_t = 0o644;
const TEMP_NAME: &std::ffi::CStr = c".display-metrics.tmp";
const PUBLISH_INTERVAL: Duration = Duration::from_secs(2);

pub struct DisplayMetricsPublisher {
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl DisplayMetricsPublisher {
    /// Starts only when the stock service explicitly opts in.
    pub fn start_from_environment(
        mock_mode: bool,
        ledger: Arc<LossAccountingLedger>,
        local_egress_failures: &'static AtomicU64,
    ) -> io::Result<Option<Self>> {
        if !display_metrics_enabled(mock_mode, env::var(ENABLE_ENV).ok().as_deref()) {
            return Ok(None);
        }

        let invocation_id = env::var(INVOCATION_ENV).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "systemd invocation ID unavailable",
            )
        })?;
        Self::start_at(
            METRICS_DIRECTORY,
            invocation_id,
            ledger,
            local_egress_failures,
            PUBLISH_INTERVAL,
        )
        .map(Some)
    }

    fn start_at(
        directory: &str,
        invocation_id: String,
        ledger: Arc<LossAccountingLedger>,
        local_egress_failures: &'static AtomicU64,
        interval: Duration,
    ) -> io::Result<Self> {
        validate_invocation_id(&invocation_id)?;
        let directory = open_metrics_directory(directory)?;
        // The native observer already holds the collector lock. Recover the single
        // staging name if that observer was terminated before rename.
        if unsafe { libc::unlinkat(directory.as_raw_fd(), TEMP_NAME.as_ptr(), 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::NotFound {
                return Err(error);
            }
        }

        let stop = Arc::new(AtomicBool::new(false));
        let worker_stop = Arc::clone(&stop);
        let worker = thread::Builder::new()
            .name("kargus-obs-display-metrics".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                while !worker_stop.load(Ordering::Acquire) {
                    // A failed display write leaves the last sample to expire.
                    let _ = publish_snapshot(
                        &directory,
                        &invocation_id,
                        &ledger,
                        local_egress_failures,
                    );
                    thread::park_timeout(interval);
                }
            })?;
        Ok(Self {
            stop,
            worker: Some(worker),
        })
    }

    fn stop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            worker.thread().unpark();
            let _ = worker.join();
        }
    }
}

impl Drop for DisplayMetricsPublisher {
    fn drop(&mut self) {
        self.stop();
    }
}

fn display_metrics_enabled(mock_mode: bool, value: Option<&str>) -> bool {
    cfg!(target_os = "linux") && !mock_mode && value == Some("1")
}

fn validate_invocation_id(value: &str) -> io::Result<()> {
    if value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "systemd invocation ID has invalid format",
        ))
    }
}

fn open_metrics_directory(path: &str) -> io::Result<File> {
    let path = CString::new(path)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid metrics directory"))?;
    let descriptor = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let directory = unsafe { File::from_raw_fd(descriptor) };
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "metrics directory ownership or permissions are unsafe",
        ));
    }
    if unsafe { libc::fchmod(directory.as_raw_fd(), DIRECTORY_MODE) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(directory)
}

fn render_snapshot(
    pid: u32,
    invocation_id: &str,
    sample_boottime_ns: u64,
    values: &DisplayCounters,
) -> io::Result<String> {
    validate_invocation_id(invocation_id)?;
    Ok(format!(
        concat!(
            "{{\"version\":1,\"pid\":\"{}\",\"invocation_id\":\"{}\",",
            "\"sample_boottime_ns\":\"{}\",\"kernel_received_records\":\"{}\",",
            "\"broker_validated_records\":\"{}\",\"broker_rejected_records\":\"{}\",",
            "\"broker_queue_drops\":\"{}\",\"local_egress_failures\":\"{}\",",
            "\"mesh_egress_drops\":\"{}\",\"kernel_drops_lower_bound\":\"{}\",",
            "\"kernel_drop_accounting\":\"lower_bound_until_shutdown\"}}\n"
        ),
        pid,
        invocation_id,
        sample_boottime_ns,
        values.kernel_received_records,
        values.broker_validated_records,
        values.broker_rejected_records,
        values.broker_queue_drops,
        values.local_egress_failures,
        values.mesh_egress_drops,
        values.kernel_drops_lower_bound,
    ))
}

struct DisplayCounters {
    kernel_received_records: u64,
    broker_validated_records: u64,
    broker_rejected_records: u64,
    broker_queue_drops: u64,
    local_egress_failures: u64,
    mesh_egress_drops: u64,
    kernel_drops_lower_bound: u64,
}

impl DisplayCounters {
    fn from_sources(ledger: &LossAccountingLedger, local_egress_failures: u64) -> Self {
        Self {
            kernel_received_records: ledger.kernel_received.load(Ordering::Relaxed),
            broker_validated_records: ledger.broker_validated.load(Ordering::Relaxed),
            broker_rejected_records: ledger.broker_rejected.load(Ordering::Relaxed),
            broker_queue_drops: ledger.broker_queue_drops.load(Ordering::Relaxed),
            local_egress_failures,
            mesh_egress_drops: ledger.mesh_egress_drops.load(Ordering::Relaxed),
            kernel_drops_lower_bound: ledger.kernel_drops.load(Ordering::Relaxed),
        }
    }
}

fn publish_snapshot(
    directory: &File,
    invocation_id: &str,
    ledger: &LossAccountingLedger,
    local_egress_failures: &AtomicU64,
) -> io::Result<()> {
    let snapshot = render_snapshot(
        std::process::id(),
        invocation_id,
        kargus_common::try_boottime_now_ns()?,
        &DisplayCounters::from_sources(ledger, local_egress_failures.load(Ordering::Relaxed)),
    )?;
    replace_snapshot(directory, snapshot.as_bytes())
}

fn replace_snapshot(directory: &File, bytes: &[u8]) -> io::Result<()> {
    let target_name = CString::new(METRICS_FILE).expect("fixed metrics filename is a C string");
    let descriptor = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            TEMP_NAME.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            FILE_MODE as libc::c_uint,
        )
    };
    if descriptor < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut temporary = unsafe { File::from_raw_fd(descriptor) };
    let result = (|| {
        if unsafe { libc::fchmod(temporary.as_raw_fd(), FILE_MODE) } != 0 {
            return Err(io::Error::last_os_error());
        }
        temporary.write_all(bytes)?;
        drop(temporary);
        if unsafe {
            libc::renameat(
                directory.as_raw_fd(),
                TEMP_NAME.as_ptr(),
                directory.as_raw_fd(),
                target_name.as_ptr(),
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    })();
    if result.is_err() {
        unsafe {
            libc::unlinkat(directory.as_raw_fd(), TEMP_NAME.as_ptr(), 0);
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    const INVOCATION_ID: &str = "0123456789abcdef0123456789abcdef";

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(name: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = env::temp_dir().join(format!(
                "kargus-display-metrics-{}-{}-{}",
                std::process::id(),
                name,
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).expect("create test directory");
            Self(path)
        }

        fn path(&self) -> &str {
            self.0.to_str().expect("test path is UTF-8")
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn counters() -> DisplayCounters {
        DisplayCounters {
            kernel_received_records: 11,
            broker_validated_records: 7,
            broker_rejected_records: 2,
            broker_queue_drops: 1,
            local_egress_failures: 3,
            mesh_egress_drops: 4,
            kernel_drops_lower_bound: 5,
        }
    }

    #[test]
    fn output_is_a_fixed_numeric_schema_with_boot_time_and_lower_bound_semantics() {
        let first = render_snapshot(42, INVOCATION_ID, 100, &counters()).unwrap();
        let second = render_snapshot(42, INVOCATION_ID, 200, &counters()).unwrap();
        assert_ne!(first, second);
        assert!(second.contains("\"sample_boottime_ns\":\"200\""));
        assert!(second.contains("\"kernel_received_records\":\"11\""));
        assert!(second.contains("\"broker_validated_records\":\"7\""));
        assert!(second.contains("\"broker_rejected_records\":\"2\""));
        assert!(second.contains("\"broker_queue_drops\":\"1\""));
        assert!(second.contains("\"local_egress_failures\":\"3\""));
        assert!(second.contains("\"mesh_egress_drops\":\"4\""));
        assert!(second.contains("\"kernel_drops_lower_bound\":\"5\""));
        assert!(second.contains("\"kernel_drop_accounting\":\"lower_bound_until_shutdown\""));
        assert!(!second.contains("/run/"));
        assert!(!second.contains("token"));
        assert!(!second.contains("secret"));
        assert!(!second.contains("payload"));
    }

    #[test]
    fn invalid_invocation_id_is_rejected_before_rendering() {
        assert!(render_snapshot(1, "../../outside", 1, &counters()).is_err());
        assert!(render_snapshot(1, "0123456789ABCDEF0123456789ABCDEF", 1, &counters()).is_err());
    }

    #[test]
    fn disabled_setting_does_not_open_or_create_a_runtime_path() {
        let directory = TestDirectory::new("disabled");
        let before = fs::metadata(directory.path()).unwrap().permissions().mode();
        assert!(!display_metrics_enabled(false, Some("0")));
        assert!(!display_metrics_enabled(false, None));
        assert!(!display_metrics_enabled(true, Some("1")));
        let after = fs::metadata(directory.path()).unwrap().permissions().mode();
        assert_eq!(before, after);
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 0);
    }

    #[test]
    fn atomic_replace_replaces_a_symlink_without_modifying_its_target() {
        let directory = TestDirectory::new("atomic");
        let directory_fd = open_metrics_directory(directory.path()).unwrap();
        let outside = directory.0.join("outside.json");
        fs::write(&outside, "untouched").unwrap();
        symlink(&outside, directory.0.join(METRICS_FILE)).unwrap();

        replace_snapshot(&directory_fd, b"safe snapshot\n").unwrap();

        assert_eq!(fs::read_to_string(outside).unwrap(), "untouched");
        assert_eq!(
            fs::read_to_string(directory.0.join(METRICS_FILE)).unwrap(),
            "safe snapshot\n"
        );
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 2);
        #[allow(clippy::unnecessary_cast)]
        let expected_mode = FILE_MODE as u32;
        assert_eq!(
            fs::metadata(directory.0.join(METRICS_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            expected_mode
        );
    }

    #[test]
    fn symlinked_or_foreign_runtime_directory_is_rejected() {
        let directory = TestDirectory::new("directory");
        let link = directory.0.with_extension("link");
        symlink(&directory.0, &link).unwrap();
        let path = link.to_str().unwrap();
        assert!(open_metrics_directory(path).is_err());
        let _ = fs::remove_file(link);
    }

    #[test]
    fn replacing_a_non_file_target_fails_without_leaving_a_temporary_file() {
        let directory = TestDirectory::new("failed-replace");
        let directory_fd = open_metrics_directory(directory.path()).unwrap();
        fs::create_dir(directory.0.join(METRICS_FILE)).unwrap();

        assert!(replace_snapshot(&directory_fd, b"safe snapshot\n").is_err());

        assert!(directory.0.join(METRICS_FILE).is_dir());
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn worker_recovers_interrupted_write_and_publishes_without_ingestion_io() {
        static FAILURES: AtomicU64 = AtomicU64::new(13);
        let directory = TestDirectory::new("worker");
        fs::write(directory.0.join(".display-metrics.tmp"), "interrupted").unwrap();
        let ledger = Arc::new(LossAccountingLedger::new());
        ledger.record_kernel_batch(3, 2);
        let mut publisher = DisplayMetricsPublisher::start_at(
            directory.path(),
            INVOCATION_ID.to_owned(),
            ledger,
            &FAILURES,
            Duration::from_secs(2),
        )
        .unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let snapshot = loop {
            if let Ok(bytes) = fs::read(directory.0.join(METRICS_FILE)) {
                break bytes;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "publisher did not produce a sample"
            );
            thread::sleep(Duration::from_millis(10));
        };
        publisher.stop();
        let value: serde_json::Value = serde_json::from_slice(&snapshot).unwrap();
        assert_eq!(value["local_egress_failures"], "13");
        assert_eq!(value["kernel_received_records"], "3");
        assert_eq!(value["kernel_drops_lower_bound"], "2");
        assert_eq!(fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn serialized_snapshot_is_valid_json_with_only_the_approved_keys() {
        let snapshot = render_snapshot(42, INVOCATION_ID, 100, &counters()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&snapshot).unwrap();
        let keys = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>();
        let expected = [
            "version",
            "pid",
            "invocation_id",
            "sample_boottime_ns",
            "kernel_received_records",
            "broker_validated_records",
            "broker_rejected_records",
            "broker_queue_drops",
            "local_egress_failures",
            "mesh_egress_drops",
            "kernel_drops_lower_bound",
            "kernel_drop_accounting",
        ]
        .into_iter()
        .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(keys, expected);
        assert_eq!(value["version"], 1);
        assert_eq!(value["pid"], "42");
        assert_eq!(value["invocation_id"], INVOCATION_ID);
        assert_eq!(
            value["kernel_drop_accounting"],
            "lower_bound_until_shutdown"
        );
    }
}
