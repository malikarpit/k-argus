//! Bounded display observations, independent of mesh delivery and custody.

use serde::Serialize;
use std::collections::VecDeque;
use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

const CAPACITY: usize = 16;
const WINDOW_NS: u64 = 30_000_000_000;
const DIRECTORY: &str = "/run/kargus-mesh-display";

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptStage {
    PeerAck,
    MeshCustody,
    AssessorReceipt,
}

struct Receipt {
    stage: ReceiptStage,
    digest: blake3::Hash,
    observed_ns: u64,
}

pub struct DisplayReceipts(Mutex<VecDeque<Receipt>>);

impl DisplayReceipts {
    pub fn start_from_environment() -> io::Result<Option<Arc<Self>>> {
        if !cfg!(target_os = "linux")
            || std::env::var("KARGUS_MESH_DISPLAY_RECEIPTS").as_deref() != Ok("1")
        {
            return Ok(None);
        }
        let invocation = std::env::var("INVOCATION_ID").unwrap_or_default();
        if invocation.len() != 32
            || !invocation
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid display receipt invocation",
            ));
        }
        let directory = Path::new(DIRECTORY);
        let handle = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(directory)?;
        let metadata = handle.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unsafe display receipt directory",
            ));
        }
        // This dedicated directory contains only the sanitized receipt snapshot.
        handle.set_permissions(Permissions::from_mode(0o711))?;

        let receipts = Arc::new(Self(Mutex::new(VecDeque::with_capacity(CAPACITY))));
        let reader = Arc::downgrade(&receipts);
        thread::Builder::new()
            .name("kargus-mesh-display".into())
            .stack_size(128 * 1024)
            .spawn(move || {
                while let Some(receipts) = reader.upgrade() {
                    if let Ok(now) = kargus_common::try_boottime_now_ns() {
                        // A display write failure leaves the previous snapshot to expire.
                        let _ = receipts.publish(&handle, &invocation, now);
                    }
                    drop(receipts);
                    thread::park_timeout(Duration::from_secs(2));
                }
            })?;
        Ok(Some(receipts))
    }

    pub fn observe(&self, stage: ReceiptStage, exact_frame: &[u8]) {
        if let Ok(now) = kargus_common::try_boottime_now_ns() {
            self.record(stage, blake3::hash(exact_frame), now);
        }
    }

    fn record(&self, stage: ReceiptStage, digest: blake3::Hash, observed_ns: u64) {
        // Display pressure never stalls a receipt or changes its disposition.
        let Ok(mut rows) = self.0.try_lock() else {
            return;
        };
        rows.retain(|row| row.stage != stage || row.digest != digest);
        if rows.len() == CAPACITY {
            rows.pop_front();
        }
        rows.push_back(Receipt {
            stage,
            digest,
            observed_ns,
        });
    }

    fn publish(&self, directory: &File, invocation: &str, now: u64) -> io::Result<()> {
        #[derive(Serialize)]
        struct Row {
            stage: ReceiptStage,
            frame_blake3: String,
            observed_boottime_ns: String,
        }

        let rows: Vec<_> = self
            .0
            .lock()
            .map_err(|_| io::Error::other("display receipts unavailable"))?
            .iter()
            .rev()
            .filter(|row| {
                now.checked_sub(row.observed_ns)
                    .is_some_and(|age| age < WINDOW_NS)
            })
            .map(|row| Row {
                stage: row.stage,
                frame_blake3: row.digest.to_hex().to_string(),
                observed_boottime_ns: row.observed_ns.to_string(),
            })
            .collect();
        let snapshot = serde_json::json!({
            "version": 1,
            "pid": std::process::id().to_string(),
            "invocation_id": invocation,
            "sample_boottime_ns": now.to_string(),
            "rows": rows,
        });
        let dir = std::os::fd::AsRawFd::as_raw_fd(directory);
        let target = Path::new("/proc/self/fd").join(dir.to_string());
        let mut temporary = tempfile::NamedTempFile::new_in(&target)?;
        serde_json::to_writer(temporary.as_file_mut(), &snapshot)?;
        temporary.as_file_mut().flush()?;
        temporary
            .as_file()
            .set_permissions(Permissions::from_mode(0o644))?;
        temporary.persist(target.join("display-receipts.json"))?;
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn snapshot_is_bounded_deduplicated_and_contains_only_recent_public_rows() {
        let receipts = DisplayReceipts(Mutex::new(VecDeque::with_capacity(CAPACITY)));
        let temp = tempfile::tempdir().unwrap();
        let dir = File::open(temp.path()).unwrap();
        let digest = blake3::hash(b"test observation");
        receipts.record(ReceiptStage::MeshCustody, digest, 1);
        receipts.record(ReceiptStage::PeerAck, digest, WINDOW_NS);
        receipts.record(ReceiptStage::PeerAck, digest, WINDOW_NS + 1);
        receipts.record(ReceiptStage::AssessorReceipt, digest, WINDOW_NS + 1);
        receipts
            .publish(&dir, &"a".repeat(32), WINDOW_NS + 2)
            .unwrap();
        let path = temp.path().join("display-receipts.json");
        let sample: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        let rows = sample["rows"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0]["stage"], "assessor_receipt");
        assert_eq!(rows[1]["stage"], "peer_ack");
        assert_eq!(rows[0]["frame_blake3"], digest.to_hex().as_str());
        assert_eq!(rows[0].as_object().unwrap().len(), 3);
        assert_eq!(path.metadata().unwrap().mode() & 0o777, 0o644);
        for index in 0..32 {
            receipts.record(
                ReceiptStage::MeshCustody,
                blake3::hash(&[index]),
                WINDOW_NS + 3,
            );
        }
        assert_eq!(receipts.0.lock().unwrap().len(), CAPACITY);
    }
}
