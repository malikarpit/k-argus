//! C06-B03-O22-LOCK-01: one host process-lock/release scenario, synthetic dots only.
//! No receiver signature verification, transport, crash or power-loss qualification.
use kargus_mesh::equivocation::{mesh_content_digest, mesh_replay_digest, EquivocationError};
use kargus_mesh::types::{EvidenceObject, MeshEvidenceMessage, MeshHeader, SignatureEntry};
use kargus_mesh::AntiEquivocationTracker;
use serde_json::{json, Value};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::rc::Rc;
use std::time::{Duration, Instant};
use tempfile::TempDir;

const PEER: &str = "spiffe://kargus.mesh/node/ownership-fixture";
const KEYS: [&str; 5] = [
    "KARGUS_O22_ROLE",
    "KARGUS_O22_STORE",
    "KARGUS_O22_TOKEN",
    "KARGUS_O22_DEV",
    "KARGUS_O22_INO",
];
const FILTER: &str = "persistent_store_single_writer_and_release";
const CAPTURE: usize = 16 * 1024;

fn emit(value: Value) {
    let mut out = io::stdout().lock();
    writeln!(out, "O22 {}", value).unwrap();
    out.flush().unwrap();
}

fn frame(dot: u64) -> MeshEvidenceMessage {
    let payload = match dot {
        1 => b"ownership-fixed-one".as_slice(),
        2 => b"ownership-fixed-two".as_slice(),
        _ => panic!("only two fixture dots"),
    };
    MeshEvidenceMessage {
        header: Some(MeshHeader {
            message_id: "01234567-89ab-4cde-8fab-0123456789ab".into(),
            sender_spiffe_id: PEER.into(),
            recipient_spiffe_id: "spiffe://kargus.mesh/node/local".into(),
            sequence_dot: dot,
            sender_incarnation: 7,
            send_timestamp_ns: 120,
        }),
        evidence: Some(EvidenceObject {
            payload_type: "application/vnd.kargus.ownership-fixture".into(),
            payload: payload.to_vec(),
            signatures: vec![SignatureEntry {
                key_id: PEER.into(),
                sig: vec![0x42; 64],
            }],
        }),
        payload_digest: blake3::hash(payload).as_bytes().to_vec(),
        trace_id: "synthetic-owner-only".into(),
    }
}

fn observe(tracker: &AntiEquivocationTracker, dot: u64, replay: bool) {
    let msg = frame(dot);
    let e = msg.evidence.as_ref().unwrap();
    let content = mesh_content_digest(&e.payload_type, &e.payload);
    let digest = mesh_replay_digest(&content);
    let result = tracker.observe_authenticated(PEER, dot, content, digest, &msg, 130);
    if replay {
        assert!(matches!(result, Err(EquivocationError::ReplayDetected(d)) if d == digest));
    } else {
        result.unwrap();
    }
}

// Independent bytes/list/inode/mode oracle. Bounds precede reads; no symlinks,
// arbitrary recursion or allocation based on unchecked file sizes.
fn snapshot(store: &Path, label: &str) -> BTreeMap<String, Value> {
    let mut result = BTreeMap::new();
    let mut files = 0;
    let mut pending = vec![store.to_path_buf()];
    while let Some(path) = pending.pop() {
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(!meta.file_type().is_symlink());
        assert_eq!(meta.mode() & 0o077, 0);
        let name = path
            .strip_prefix(store)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let bytes = if meta.is_dir() {
            assert!(name.is_empty() || name == "proof-vault");
            let mut entries = Vec::new();
            for entry in fs::read_dir(&path).unwrap() {
                entries.push(entry.unwrap().path());
                assert!(entries.len() <= 8);
            }
            pending.extend(entries);
            Vec::new()
        } else {
            assert!(meta.is_file());
            assert_eq!(meta.nlink(), 1);
            assert!(meta.len() <= 8192);
            files += 1;
            assert!(files <= 8);
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(&path)
                .unwrap();
            let opened = file.metadata().unwrap();
            assert_eq!(
                (opened.dev(), opened.ino(), opened.len()),
                (meta.dev(), meta.ino(), meta.len())
            );
            let mut bytes = vec![0; meta.len() as usize];
            file.read_exact(&mut bytes).unwrap();
            assert_eq!(file.read(&mut [0u8; 1]).unwrap(), 0);
            assert_eq!(file.metadata().unwrap().len(), meta.len());
            bytes
        };
        result.insert(name, json!({"dev":meta.dev(),"ino":meta.ino(),"mode":meta.mode(),"nlink":meta.nlink(),"directory":meta.is_dir(),"bytes":bytes}));
    }
    assert!(
        result.contains_key("mesh-replay.lock")
            && result.contains_key("mesh-replay.wal")
            && result.contains_key("proof-vault")
    );
    emit(json!({"kind":"snapshot","label":label,"store":store,"files":files,"entries":result}));
    result
}

struct Fixture {
    dir: Option<TempDir>,
    safe: Rc<Cell<bool>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(dir) = self.dir.take() {
            let path = dir.path().to_path_buf();
            if self.safe.get() {
                let result = dir.close();
                emit(
                    json!({"kind":"cleanup","root":path,"removed":result.is_ok() && !path.exists()}),
                );
                if !std::thread::panicking() {
                    result.unwrap();
                }
            } else {
                let kept = dir.keep();
                emit(json!({"kind":"BLOCKED","unreaped_fixture_preserved":kept}));
            }
        }
    }
}

struct OwnedChild {
    child: Child,
    reaped: bool,
    safe: Rc<Cell<bool>>,
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.child.kill();
            let until = Instant::now() + Duration::from_secs(1);
            while Instant::now() < until {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    self.reaped = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            if !self.reaped {
                self.safe.set(false);
            }
            emit(
                json!({"kind":"abnormal_child_cleanup","pid":self.child.id(),"reaped":self.reaped}),
            );
        }
    }
}

fn nonblocking(fd: i32) {
    // Only this owned child's pipe descriptor; do not alter any global FD policy.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    assert!(flags >= 0);
    assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
    );
}
fn drain(reader: &mut impl Read, bytes: &mut Vec<u8>, total: &mut usize) -> bool {
    // One bounded chunk per stream per turn keeps watchdog checks fair.
    let mut buf = [0; 1024];
    let allowance = (CAPTURE - *total + 1).min(buf.len());
    match reader.read(&mut buf[..allowance]) {
        Ok(0) => true,
        Ok(n) => {
            assert!(*total + n <= CAPTURE, "owned child capture overflow");
            bytes.extend_from_slice(&buf[..n]);
            *total += n;
            false
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            false
        }
        Err(e) => panic!("owned child capture: {e}"),
    }
}

fn child_run(root: &Path, store: &Path, role: &str, safe: Rc<Cell<bool>>) {
    let exe = std::env::current_exe().unwrap();
    assert!(exe.is_absolute());
    assert!(exe
        .file_name()
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("test_persistent_store_ownership-"));
    let token = root.file_name().unwrap().to_str().unwrap();
    let meta = fs::metadata(store).unwrap();
    let args = ["--exact", FILTER, "--nocapture", "--test-threads=1"];
    let mut cmd = Command::new(&exe);
    cmd.args(args)
        .current_dir(root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for key in KEYS {
        cmd.env_remove(key);
    }
    cmd.env("KARGUS_O22_ROLE", role)
        .env("KARGUS_O22_STORE", store)
        .env("KARGUS_O22_TOKEN", token)
        .env("KARGUS_O22_DEV", meta.dev().to_string())
        .env("KARGUS_O22_INO", meta.ino().to_string());
    let start = Instant::now();
    let mut owned = OwnedChild {
        child: cmd.spawn().unwrap(),
        reaped: false,
        safe,
    };
    let mut stdout = owned.child.stdout.take().unwrap();
    let mut stderr = owned.child.stderr.take().unwrap();
    nonblocking(stdout.as_raw_fd());
    nonblocking(stderr.as_raw_fd());
    let (mut out, mut err, mut total) = (Vec::new(), Vec::new(), 0);
    let (mut out_end, mut err_end) = (false, false);
    let mut status = None;
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(3),
            "owned child watchdog"
        );
        if !out_end {
            out_end = drain(&mut stdout, &mut out, &mut total);
        }
        if !err_end {
            err_end = drain(&mut stderr, &mut err, &mut total);
        }
        if status.is_none() {
            status = owned.child.try_wait().unwrap();
            if status.is_some() {
                owned.reaped = true;
            }
        }
        if status.is_some() && out_end && err_end {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    let status = status.unwrap();
    emit(
        json!({"kind":"child_history","role":role,"pid":owned.child.id(),"exe":exe,"argv":args,"store":store,"token":token,"dev":meta.dev(),"ino":meta.ino(),"exit_code":status.code(),"reaped":owned.reaped,"elapsed_ms":start.elapsed().as_millis(),"stdout":out,"stderr":err}),
    );
    assert!(status.success());
    assert!(err.is_empty());
    let text = std::str::from_utf8(&out).unwrap();
    let markers: Vec<Value> = text
        .lines()
        .filter_map(|l| l.split_once("O22 ").map(|(_, value)| value))
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(markers.len(), 2);
    assert_eq!(
        markers[0],
        json!({"kind":"child_ready","role":role,"store":store,"token":token,"dev":meta.dev(),"ino":meta.ino()})
    );
    assert_eq!(
        markers[1],
        json!({"kind":"child_result","role":role,"store":store,"token":token,"attempted":true,"result":if role=="denied" {"WouldBlock"} else {"opened_replays_rejected"}})
    );
}

fn child_role(role: &str) {
    assert!(matches!(role, "denied" | "released"));
    let root = std::env::current_dir().unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
    let token = std::env::var("KARGUS_O22_TOKEN").unwrap();
    assert_eq!(Some(token.as_str()), root.file_name().unwrap().to_str());
    assert!(token.starts_with("o22-owner-"));
    let store = PathBuf::from(std::env::var_os("KARGUS_O22_STORE").unwrap());
    assert!(store.is_absolute());
    assert_eq!(store, root.join("retained"));
    assert_eq!(fs::canonicalize(&store).unwrap(), store);
    let meta = fs::symlink_metadata(&store).unwrap();
    assert!(meta.is_dir());
    assert_eq!(meta.mode() & 0o777, 0o700);
    assert_eq!(
        meta.dev().to_string(),
        std::env::var("KARGUS_O22_DEV").unwrap()
    );
    assert_eq!(
        meta.ino().to_string(),
        std::env::var("KARGUS_O22_INO").unwrap()
    );
    emit(
        json!({"kind":"child_ready","role":role,"store":store,"token":token,"dev":meta.dev(),"ino":meta.ino()}),
    );
    let result = AntiEquivocationTracker::open_persistent(&store);
    if role == "denied" {
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
    } else {
        let tracker = result.unwrap();
        assert!(tracker.durable_backend_ready());
        observe(&tracker, 1, true);
        observe(&tracker, 2, true);
        drop(tracker);
    }
    emit(
        json!({"kind":"child_result","role":role,"store":store,"token":token,"attempted":true,"result":if role=="denied" {"WouldBlock"} else {"opened_replays_rejected"}}),
    );
}

#[test]
fn persistent_store_single_writer_and_release() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--exact", FILTER, "--nocapture", "--test-threads=1"] {
        child_role(&std::env::var("KARGUS_O22_ROLE").expect("explicit child role required"));
        return;
    }
    // Parent never dispatches from inherited role variables; each Command clears
    // all protocol keys, then supplies this one finite invocation explicitly.
    let mut builder = tempfile::Builder::new();
    builder
        .prefix("o22-owner-")
        .permissions(fs::Permissions::from_mode(0o700));
    let dir = match std::env::var_os("KARGUS_O22_ROOT") {
        Some(root) => builder.tempdir_in(root),
        None => builder.tempdir(),
    }
    .unwrap();
    let root = fs::canonicalize(dir.path()).unwrap();
    assert_eq!(fs::metadata(&root).unwrap().mode() & 0o777, 0o700);
    let safe = Rc::new(Cell::new(true));
    let fixture = Fixture {
        dir: Some(dir),
        safe: safe.clone(),
    };
    let store = root.join("retained");
    DirBuilder::new().mode(0o700).create(&store).unwrap();
    emit(json!({"kind":"fixture","root":root,"store":store,"inherited_role_ignored":true}));
    let owner = AntiEquivocationTracker::open_persistent(&store).unwrap();
    assert!(owner.durable_backend_ready());
    observe(&owner, 1, false);
    let first = snapshot(&store, "owner_dot1_before_contender");
    child_run(&root, &store, "denied", safe.clone());
    assert_eq!(first, snapshot(&store, "owner_dot1_after_contender"));
    observe(&owner, 2, false);
    let committed = snapshot(&store, "owner_dot2");
    assert_ne!(first, committed);
    assert_eq!(
        committed
            .values()
            .filter(|v| !v["directory"].as_bool().unwrap())
            .count(),
        4
    );
    drop(owner);
    child_run(&root, &store, "released", safe);
    assert_eq!(committed, snapshot(&store, "after_released_child"));
    let reopened = AntiEquivocationTracker::open_persistent(&store).unwrap();
    observe(&reopened, 1, true);
    observe(&reopened, 2, true);
    drop(reopened);
    assert_eq!(committed, snapshot(&store, "after_parent_reopen"));
    let fresh = root.join("fresh");
    DirBuilder::new().mode(0o700).create(&fresh).unwrap();
    let positive = AntiEquivocationTracker::open_persistent(&fresh).unwrap();
    assert!(positive.durable_backend_ready());
    drop(positive);
    snapshot(&fresh, "fresh_store_positive");
    emit(
        json!({"kind":"scenario_pass","unique_product_scenarios":1,"children":2,"committed_dots":2,"fresh_store_open":true}),
    );
    drop(fixture);
}
