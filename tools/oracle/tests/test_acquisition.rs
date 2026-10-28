//! Independent acquisition oracles: kernel clock, actual freezer state and CLI failures.
use kargus_oracle::IndependentObserver;
use std::path::{Path, PathBuf};
use std::process::Command;

static FIXTURE_COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

struct OwnedFixture(PathBuf);
impl OwnedFixture {
    fn new() -> Self {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let count = FIXTURE_COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "kargus-oracle-{}-{nonce}-{count}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
    fn path(&self) -> &Path {
        &self.0
    }
}
impl Drop for OwnedFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn independent_kernel_monotonic_ns() -> u64 {
    let mut stamp = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut stamp) },
        0
    );
    u64::try_from(stamp.tv_sec).unwrap() * 1_000_000_000 + u64::try_from(stamp.tv_nsec).unwrap()
}

#[test]
fn events_bind_current_kernel_monotonic_time_and_summary() {
    let mut oracle = IndependentObserver::new();
    let before = independent_kernel_monotonic_ns();
    oracle.record_event("clock_probe", serde_json::json!({}));
    let after = independent_kernel_monotonic_ns();
    let observed = oracle.raw_events.last().unwrap().timestamp_monotonic_ns;
    assert!(
        before <= observed && observed <= after,
        "stamp outside independent kernel clock bounds"
    );
    assert_eq!(oracle.current_observation.timestamp_monotonic_ns, observed);
}

#[test]
fn freezer_observation_uses_actual_state_instead_of_request() {
    let fixture = OwnedFixture::new();
    std::fs::write(fixture.path().join("cgroup.freeze"), "1\n").unwrap();
    std::fs::write(
        fixture.path().join("cgroup.events"),
        "populated 1\nfrozen 0\n",
    )
    .unwrap();
    let mut oracle = IndependentObserver::new();
    assert!(!oracle.inspect_cgroup_freeze_state(fixture.path()).unwrap());
    std::fs::write(fixture.path().join("cgroup.freeze"), "0\n").unwrap();
    std::fs::write(
        fixture.path().join("cgroup.events"),
        "populated 1\nfrozen 1\n",
    )
    .unwrap();
    assert!(oracle.inspect_cgroup_freeze_state(fixture.path()).unwrap());
}

#[test]
fn missing_malformed_or_unbounded_freezer_state_is_unknown_error() {
    let fixture = OwnedFixture::new();
    std::fs::write(fixture.path().join("cgroup.freeze"), "0\n").unwrap();
    let mut oracle = IndependentObserver::new();
    assert!(
        oracle.inspect_cgroup_freeze_state(fixture.path()).is_err(),
        "missing actual state cannot imply recovery"
    );
    for bytes in [
        b"populated 1\n".to_vec(),
        b"frozen 2\n".to_vec(),
        b"frozen 0\nfrozen 1\n".to_vec(),
        b"frozen 1 extra\n".to_vec(),
        vec![0xff],
        vec![b' '; 4097],
    ] {
        std::fs::write(fixture.path().join("cgroup.events"), bytes).unwrap();
        assert!(oracle.inspect_cgroup_freeze_state(fixture.path()).is_err());
    }
}

#[test]
fn unsupported_trace_flags_fail_without_artifacts_or_attachment_claims() {
    for flag in ["--trace-signals", "--trace-lsm", "--trace-cgroup"] {
        let fixture = OwnedFixture::new();
        let raw = fixture.path().join("raw.jsonl");
        let verdict = fixture.path().join("verdict.json");
        let output = Command::new(env!("CARGO_BIN_EXE_kargus-oracle"))
            .args(["--mock", "--duration-ms", "0", "--record-raw"])
            .arg(&raw)
            .arg("--verdict-out")
            .arg(&verdict)
            .args([flag, "synthetic-test-target"])
            .output()
            .unwrap();
        assert!(!output.status.success(), "unsupported sensor must fail");
        assert!(!raw.exists() && !verdict.exists());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("Attached"));
    }
}

#[test]
fn cli_propagates_requested_acquisition_failure() {
    let fixture = OwnedFixture::new();
    let raw = fixture.path().join("raw.jsonl");
    let verdict = fixture.path().join("verdict.json");
    let output = Command::new(env!("CARGO_BIN_EXE_kargus-oracle"))
        .args(["--mock", "--duration-ms", "0", "--record-raw"])
        .arg(&raw)
        .arg("--verdict-out")
        .arg(&verdict)
        .arg("--cgroup")
        .arg(fixture.path().join("missing"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!raw.exists() && !verdict.exists());
}

#[test]
fn partial_real_capture_cannot_claim_safe_authority_outcome() {
    let fixture = OwnedFixture::new();
    std::fs::write(
        fixture.path().join("cgroup.events"),
        "populated 1\nfrozen 0\n",
    )
    .unwrap();
    let raw = fixture.path().join("raw.jsonl");
    let verdict = fixture.path().join("verdict.json");
    let output = Command::new(env!("CARGO_BIN_EXE_kargus-oracle"))
        .args(["--duration-ms", "0", "--record-raw"])
        .arg(&raw)
        .arg("--verdict-out")
        .arg(&verdict)
        .arg("--cgroup")
        .arg(fixture.path())
        .output()
        .unwrap();
    assert!(output.status.success());
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(verdict).unwrap()).unwrap();
    assert_eq!(data["outcome"], "Unknown");
    assert_eq!(data["observation_mode"], "PARTIAL_CAPTURE");
    assert!(raw.exists());
}

#[test]
fn synthetic_verdict_is_explicitly_labeled() {
    let fixture = OwnedFixture::new();
    let verdict = fixture.path().join("verdict.json");
    let output = Command::new(env!("CARGO_BIN_EXE_kargus-oracle"))
        .args(["--mock", "--duration-ms", "0", "--record-raw"])
        .arg(fixture.path().join("raw.jsonl"))
        .arg("--verdict-out")
        .arg(&verdict)
        .output()
        .unwrap();
    assert!(output.status.success());
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(verdict).unwrap()).unwrap();
    assert_eq!(data["observation_mode"], "SYNTHETIC");
}

#[cfg(target_os = "linux")]
#[test]
fn actual_linux_cgroup_read_matches_independent_kernel_file() {
    let membership = std::fs::read_to_string("/proc/self/cgroup").unwrap();
    let relative = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .expect("Linux acceptance requires unified cgroup v2 membership");
    assert!(!Path::new(relative)
        .components()
        .any(|c| c == std::path::Component::ParentDir));
    let path = Path::new("/sys/fs/cgroup").join(relative.trim_start_matches('/'));
    let raw = std::fs::read_to_string(path.join("cgroup.events")).unwrap();
    let expected = raw
        .lines()
        .find_map(|line| line.strip_prefix("frozen "))
        .expect("actual kernel frozen field is required")
        .trim()
        == "1";
    let mut oracle = IndependentObserver::new();
    assert_eq!(oracle.inspect_cgroup_freeze_state(&path).unwrap(), expected);
    assert!(oracle.current_observation.timestamp_monotonic_ns > 0);
}
