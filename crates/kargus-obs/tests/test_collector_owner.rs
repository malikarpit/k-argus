//! REQ-OPS-001 / D03-M2: a native collector owns its kernel for its process lifetime.
use kargus_obs::collector_owner::CollectorOwner;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

// fork temporarily inherits every open descriptor before exec applies CLOEXEC.
// Keep the independent crash helper from forking during another lock test.
static PROCESS_LOCK_TESTS: Mutex<()> = Mutex::new(());

fn directory(label: &str) -> PathBuf {
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "kargus-collector-{label}-{}-{stamp}",
        std::process::id()
    ));
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    root
}

#[test]
fn duplicate_collector_refuses_until_owner_drops() {
    let _serial = PROCESS_LOCK_TESTS.lock().unwrap();
    let root = directory("duplicate");
    let path = root.join("collector.lock");
    let first = CollectorOwner::acquire(&path).unwrap();
    assert_eq!(
        CollectorOwner::acquire(&path).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(first);
    let successor = CollectorOwner::acquire(&path).unwrap();
    drop(successor);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unsafe_directory_or_lock_is_refused() {
    let _serial = PROCESS_LOCK_TESTS.lock().unwrap();
    let root = directory("unsafe");
    let path = root.join("collector.lock");
    fs::set_permissions(&root, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(CollectorOwner::acquire(&path).is_err());
    assert!(!path.exists());
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let target = root.join("sentinel");
    fs::write(&target, b"preserve").unwrap();
    symlink(&target, &path).unwrap();
    assert!(CollectorOwner::acquire(&path).is_err());
    assert_eq!(fs::read(&target).unwrap(), b"preserve");
    fs::remove_file(&path).unwrap();
    fs::write(&path, b"preserve existing owner metadata").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).unwrap();
    assert!(CollectorOwner::acquire(&path).is_err());
    assert_eq!(
        fs::read(&path).unwrap(),
        b"preserve existing owner metadata"
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn kernel_releases_ownership_after_owner_is_killed() {
    let _serial = PROCESS_LOCK_TESTS.lock().unwrap();
    let root = directory("crash");
    let path = root.join("collector.lock");
    let initial = CollectorOwner::acquire(&path).unwrap();
    drop(initial);
    // An independent process holds the same OS lock until killed; it runs no
    // collector code or hooks. This distinguishes kernel ownership from memory.
    let script = "import fcntl,sys,time; f=open(sys.argv[1],'r+'); fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB); print('HELD',flush=True); time.sleep(5)";
    let mut child = Command::new("/usr/bin/python3")
        .args(["-c", script])
        .arg(&path)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    assert_eq!(line.trim(), "HELD");
    let blocked = CollectorOwner::acquire(&path).unwrap_err().kind();
    child.kill().unwrap();
    child.wait().unwrap();
    assert_eq!(blocked, std::io::ErrorKind::WouldBlock);
    drop(CollectorOwner::acquire(&path).unwrap());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn unfinished_native_owner_requires_reconciliation() {
    let _serial = PROCESS_LOCK_TESTS.lock().unwrap();
    let root = directory("unfinished");
    let path = root.join("collector.lock");
    let mut owner = CollectorOwner::acquire(&path).unwrap();
    owner
        .begin_native("11111111-1111-4111-8111-111111111111", 42)
        .unwrap();
    let active = fs::read(&path).unwrap();
    let receipt: serde_json::Value = serde_json::from_slice(&active).unwrap();
    assert_eq!(receipt["phase"], "ACTIVE");
    assert_eq!(receipt["pid"], std::process::id());
    assert_eq!(receipt["start_ticks"], 42);
    drop(owner);
    assert!(CollectorOwner::acquire(&path).is_err());
    assert_eq!(fs::read(&path).unwrap(), active);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn confirmed_cleanup_allows_a_new_native_owner() {
    let _serial = PROCESS_LOCK_TESTS.lock().unwrap();
    let root = directory("clean");
    let path = root.join("collector.lock");
    let mut owner = CollectorOwner::acquire(&path).unwrap();
    assert!(owner.finish_clean().is_err());
    owner
        .begin_native("11111111-1111-4111-8111-111111111111", 42)
        .unwrap();
    owner.finish_clean().unwrap();
    let clean: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(clean["phase"], "CLEAN");
    drop(owner);
    let next = CollectorOwner::acquire(&path).unwrap();
    drop(next);
    fs::remove_dir_all(root).unwrap();
}
