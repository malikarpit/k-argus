use crate::codec::MAX_FRAME_SIZE;
use crate::types::proto::{EquivocationProofRecord, MeshEvidenceMessage};
use prost::Message;
use std::collections::{hash_map::Entry, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

fn to_hex_32(bytes: &[u8; 32]) -> String {
    let mut s = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut s, "{:02x}", b);
    }
    s
}

pub const DEFAULT_EQUIVOCATION_WINDOW: u64 = 2_048;
pub const MAX_EQUIVOCATION_WINDOW: u64 = 2_048;
pub const MAX_FORWARD_JUMP: u64 = 1_000;
pub const MAX_RECENT_MESSAGES: usize = 4;
pub const MAX_TRACKED_PEERS: usize = 64;
const MAX_PEER_ID_BYTES: usize = 512;
const WAL_MAGIC: &[u8; 8] = b"KGMESH01";
const WAL_RECORD_MAGIC: &[u8; 8] = b"KGMRCD01";
const SNAPSHOT_MAGIC: &[u8; 8] = b"KGMSNP01";
const WAL_HEADER_LEN: usize = 64;
const SNAPSHOT_HEADER_LEN: usize = 64;
const SNAPSHOT_ENTRY_LEN: usize = 568;
const WAL_RECORD_LEN: usize = 608;
const MAX_DURABLE_DOTS: usize = MAX_TRACKED_PEERS * (MAX_EQUIVOCATION_WINDOW as usize + 1);
const SNAPSHOT_MAX_BYTES: u64 =
    SNAPSHOT_HEADER_LEN as u64 + MAX_DURABLE_DOTS as u64 * SNAPSHOT_ENTRY_LEN as u64;
const WAL_MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
struct PeerEquivocationState {
    sender_incarnation: u64,
    high_watermark: u64,
    insert_count: u64,
    digests: HashMap<u64, [u8; 32]>,
    replay_digests: HashMap<[u8; 32], u64>,
    recent_messages: VecDeque<(u64, MeshEvidenceMessage)>,
}

impl Default for PeerEquivocationState {
    fn default() -> Self {
        Self {
            sender_incarnation: 0,
            high_watermark: 0,
            insert_count: 0,
            digests: HashMap::new(),
            replay_digests: HashMap::new(),
            recent_messages: VecDeque::with_capacity(MAX_RECENT_MESSAGES),
        }
    }
}

struct CheckedDot<'a> {
    peer_id: &'a str,
    slot: u64,
    content_digest: [u8; 32],
    replay_digest: Option<[u8; 32]>,
    message: &'a MeshEvidenceMessage,
    detected_timestamp_ns: u64,
}

/// Already authenticated/semantically validated admission. This gate supplies
/// replay ordering only; constructing this value does not authenticate a frame.
pub struct AuthenticatedAdmission<'a> {
    pub peer_id: &'a str,
    pub slot: u64,
    pub content_digest: [u8; 32],
    pub replay_digest: [u8; 32],
    pub message: &'a MeshEvidenceMessage,
    pub detected_timestamp_ns: u64,
}

/// A durable owner may remember authenticated evidence beyond the transport
/// window. Such a replay must not publish a new dot or masquerade as an I/O
/// failure. This is an internal extension; the public I/O callback stays intact.
pub(crate) enum WorkCommitOutcome {
    Committed,
    RetainedReplay,
}

#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "Preserve the public inline proof variant and avoid a new rejection-path allocation"
)]
pub enum EquivocationError {
    InvalidSequence,
    ReplayDetected([u8; 32]),
    StaleSequence {
        slot: u64,
        oldest_accepted: u64,
    },
    EquivocationDetected(EquivocationProofRecord),
    EquivocationEvidenceUnavailable {
        producer_spiffe_id: String,
        sequence_dot: u64,
        first_content_digest: [u8; 32],
        second_content_digest: [u8; 32],
    },
    ForwardJumpExceeded {
        slot: u64,
        high_watermark: u64,
        max_jump: u64,
    },
    PeerCapacityExceeded {
        max_peers: usize,
    },
    PeerIdentityTooLong {
        max_bytes: usize,
    },
    PersistenceUnavailable,
}

#[derive(Debug)]
pub struct AntiEquivocationTracker {
    peers: RwLock<HashMap<String, PeerEquivocationState>>,
    window_size: u64,
    max_forward_jump: u64,
    store: Option<Mutex<PersistentEquivocationStore>>,
}

impl Default for AntiEquivocationTracker {
    fn default() -> Self {
        Self::new(DEFAULT_EQUIVOCATION_WINDOW)
    }
}

impl AntiEquivocationTracker {
    pub fn new(window_size: u64) -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            window_size: window_size.min(MAX_EQUIVOCATION_WINDOW),
            max_forward_jump: MAX_FORWARD_JUMP,
            store: None,
        }
    }

    pub fn with_jump_limit(window_size: u64, max_forward_jump: u64) -> Self {
        Self {
            peers: RwLock::new(HashMap::new()),
            window_size: window_size.min(MAX_EQUIVOCATION_WINDOW),
            max_forward_jump: max_forward_jump.min(MAX_FORWARD_JUMP),
            store: None,
        }
    }

    /// Opens a crash-consistent replay/equivocation store for the production
    /// receiver. The directory must already be owned by this service and mode
    /// 0700; malformed or ambiguous state is rejected, never reset.
    pub fn open_persistent(directory: impl AsRef<Path>) -> io::Result<Self> {
        let window_size = DEFAULT_EQUIVOCATION_WINDOW.min(MAX_EQUIVOCATION_WINDOW);
        let max_forward_jump = MAX_FORWARD_JUMP;
        let (peers, store) =
            PersistentEquivocationStore::open(directory.as_ref(), window_size, max_forward_jump)?;
        Ok(Self {
            peers: RwLock::new(peers),
            window_size,
            max_forward_jump,
            store: Some(Mutex::new(store)),
        })
    }

    pub fn durable_backend_ready(&self) -> bool {
        self.store
            .as_ref()
            .and_then(|store| store.lock().ok())
            .map(|store| !store.poisoned)
            .unwrap_or(false)
    }

    /// Observes a sequence dot emitted by a peer.
    /// Returns:
    /// - Ok(()): slot successfully recorded.
    /// - Err(EquivocationError::EquivocationDetected(record)): two divergent digests for the same slot.
    /// - Err(EquivocationError::ForwardJumpExceeded { ... }): sequence jump exceeds forward boundary (anti-state-wipe).
    #[expect(
        clippy::result_large_err,
        reason = "Preserve the public inline proof error API; no unmeasured boxing change"
    )]
    pub fn observe(
        &self,
        peer_id: &str,
        slot: u64,
        content_digest: [u8; 32],
        message: &MeshEvidenceMessage,
        detected_timestamp_ns: u64,
    ) -> Result<(), EquivocationError> {
        self.observe_inner(
            CheckedDot {
                peer_id,
                slot,
                content_digest,
                message,
                detected_timestamp_ns,
                replay_digest: None,
            },
            || Ok(WorkCommitOutcome::Committed),
        )
    }

    /// Atomically checks and commits the authenticated replay identity and
    /// equivocation dot. A rejected frame must not poison either bounded state
    /// structure, and expired dots must not become admissible after pruning.
    #[expect(
        clippy::result_large_err,
        reason = "Preserve the public inline proof error API; no unmeasured boxing change"
    )]
    pub fn observe_authenticated(
        &self,
        peer_id: &str,
        slot: u64,
        content_digest: [u8; 32],
        replay_digest: [u8; 32],
        message: &MeshEvidenceMessage,
        detected_timestamp_ns: u64,
    ) -> Result<(), EquivocationError> {
        self.observe_inner(
            CheckedDot {
                peer_id,
                slot,
                content_digest,
                message,
                detected_timestamp_ns,
                replay_digest: Some(replay_digest),
            },
            || Ok(WorkCommitOutcome::Committed),
        )
    }

    /// Holds exclusive replay ownership across check, durable work commitment
    /// and replay materialization. The callback must durably bind exact work
    /// and identity, must not reenter this tracker, and must preserve uncertain
    /// writes for recovery. This gate never clears accepted replay history.
    #[expect(
        clippy::result_large_err,
        reason = "Preserve existing inline proof API"
    )]
    pub fn observe_authenticated_with_commit(
        &self,
        admission: AuthenticatedAdmission<'_>,
        commit_work: impl FnOnce() -> io::Result<()>,
    ) -> Result<(), EquivocationError> {
        self.observe_authenticated_with_retained_commit(admission, || {
            commit_work().map(|()| WorkCommitOutcome::Committed)
        })
    }

    #[expect(
        clippy::result_large_err,
        reason = "Preserve existing inline proof API"
    )]
    pub(crate) fn observe_authenticated_with_retained_commit(
        &self,
        admission: AuthenticatedAdmission<'_>,
        commit_work: impl FnOnce() -> io::Result<WorkCommitOutcome>,
    ) -> Result<(), EquivocationError> {
        self.observe_inner(
            CheckedDot {
                peer_id: admission.peer_id,
                slot: admission.slot,
                content_digest: admission.content_digest,
                replay_digest: Some(admission.replay_digest),
                message: admission.message,
                detected_timestamp_ns: admission.detected_timestamp_ns,
            },
            commit_work,
        )
    }

    /// Cold startup only, before opening the listener. A reauthenticated record
    /// in the admission/work journal is an ownership certificate, not a new
    /// network retry. Rebuild missing materialized replay state without erasing
    /// legacy history or accepting a conflicting known dot.
    #[expect(
        clippy::result_large_err,
        reason = "Preserve the existing inline error API"
    )]
    pub(crate) fn reconcile_owned(
        &self,
        admission: AuthenticatedAdmission<'_>,
    ) -> Result<(), EquivocationError> {
        if !self.durable_backend_ready() {
            return Err(EquivocationError::PersistenceUnavailable);
        }
        {
            let peers = self.peers.read().unwrap();
            if let Some(state) = peers.get(admission.peer_id) {
                if state.digests.get(&admission.slot) == Some(&admission.content_digest)
                    && state.replay_digests.get(&admission.replay_digest) == Some(&admission.slot)
                {
                    return Ok(());
                }
                // Older certified admissions remain rejected by the unchanged
                // high watermark; do not reinsert them into the live window.
                if admission.slot < state.high_watermark.saturating_sub(self.window_size) {
                    return Ok(());
                }
            }
        }
        self.observe_authenticated_with_commit(admission, || Ok(()))
    }

    /// Rolls back an uncommitted or refused observation sequence dot across in-memory state
    /// and persistent WAL. Used when downstream storage refusal (e.g. outbox spool write failure)
    /// prevents retention of admitted evidence, allowing subsequent peer retry to succeed.
    /// The behavior described above belonged to an unsafe repair candidate.
    /// Compatibility entrypoint now refuses: committed history is immutable.
    /// Delivery recovery must retain exact work before acceptance instead.
    pub fn rollback(&self, _peer_id: &str, _slot: u64) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "committed replay history cannot be rolled back after delivery failure",
        ))
    }

    #[expect(
        clippy::result_large_err,
        reason = "Keep the same inline error used by the public observation API"
    )]
    fn observe_inner(
        &self,
        dot: CheckedDot<'_>,
        commit_work: impl FnOnce() -> io::Result<WorkCommitOutcome>,
    ) -> Result<(), EquivocationError> {
        let CheckedDot {
            peer_id,
            slot,
            content_digest,
            message,
            detected_timestamp_ns,
            replay_digest,
        } = dot;
        if slot == 0 {
            return Err(EquivocationError::InvalidSequence);
        }
        if self.store.is_some() && peer_id.len() > MAX_PEER_ID_BYTES {
            return Err(EquivocationError::PeerIdentityTooLong {
                max_bytes: MAX_PEER_ID_BYTES,
            });
        }
        let mut map = self.peers.write().unwrap();
        let mut durable_store = match self.store.as_ref() {
            Some(store) => {
                let store = match store.lock() {
                    Ok(store) => store,
                    Err(poisoned) => {
                        let mut store = poisoned.into_inner();
                        store.poisoned = true;
                        return Err(EquivocationError::PersistenceUnavailable);
                    }
                };
                if store.poisoned {
                    return Err(EquivocationError::PersistenceUnavailable);
                }
                Some(store)
            }
            None => None,
        };
        let new_peer = !map.contains_key(peer_id);
        if new_peer && map.len() >= MAX_TRACKED_PEERS {
            return Err(EquivocationError::PeerCapacityExceeded {
                max_peers: MAX_TRACKED_PEERS,
            });
        }
        let is_new_dot = {
            let state = map.entry(peer_id.to_string()).or_default();
            let msg_incarnation = message
                .header
                .as_ref()
                .map(|h| h.sender_incarnation)
                .unwrap_or(0);
            if msg_incarnation > 0 {
                if state.sender_incarnation == 0 {
                    state.sender_incarnation = msg_incarnation;
                } else if msg_incarnation > state.sender_incarnation {
                    // Peer restarted with higher incarnation: advance incarnation and reset slot sequence
                    state.sender_incarnation = msg_incarnation;
                    state.high_watermark = 0;
                    state.digests.clear();
                    state.recent_messages.clear();
                } else if msg_incarnation < state.sender_incarnation {
                    return Err(EquivocationError::InvalidSequence);
                }
            }
            self.check_without_commit(
                state,
                CheckedDot {
                    peer_id,
                    slot,
                    content_digest,
                    replay_digest,
                    message,
                    detected_timestamp_ns,
                },
                durable_store.as_deref(),
            )?
        };
        if is_new_dot {
            match commit_work() {
                Ok(WorkCommitOutcome::Committed) => {}
                refused => {
                    if new_peer {
                        map.remove(peer_id);
                    }
                    return Err(match refused {
                        Ok(WorkCommitOutcome::RetainedReplay) => replay_digest
                            .map(EquivocationError::ReplayDetected)
                            .unwrap_or(EquivocationError::PersistenceUnavailable),
                        _ => EquivocationError::PersistenceUnavailable,
                    });
                }
            }
            if let Some(store) = durable_store.as_mut() {
                if store
                    .append(peer_id, slot, content_digest, &map, message)
                    .is_err()
                {
                    store.poisoned = true;
                    return Err(EquivocationError::PersistenceUnavailable);
                }
            }
        }
        let state = map.get_mut(peer_id).expect("peer state was inserted above");
        Self::commit_accepted(
            state,
            slot,
            content_digest,
            replay_digest,
            message,
            self.window_size,
        );
        Ok(())
    }

    #[expect(
        clippy::result_large_err,
        reason = "Keep the same inline error used by the public observation API"
    )]
    fn check_without_commit(
        &self,
        state: &PeerEquivocationState,
        dot: CheckedDot<'_>,
        durable_store: Option<&PersistentEquivocationStore>,
    ) -> Result<bool, EquivocationError> {
        let CheckedDot {
            peer_id,
            slot,
            content_digest,
            replay_digest,
            message,
            detected_timestamp_ns,
        } = dot;
        if let Some(hash) = replay_digest {
            if state.replay_digests.contains_key(&hash) {
                return Err(EquivocationError::ReplayDetected(hash));
            }
        }

        if state.high_watermark > 0 {
            let oldest_accepted = state.high_watermark.saturating_sub(self.window_size);
            if slot < oldest_accepted {
                return Err(EquivocationError::StaleSequence {
                    slot,
                    oldest_accepted,
                });
            }
            if slot > state.high_watermark.saturating_add(self.max_forward_jump) {
                return Err(EquivocationError::ForwardJumpExceeded {
                    slot,
                    high_watermark: state.high_watermark,
                    max_jump: self.max_forward_jump,
                });
            }
        }

        // Detect dot conflicts before committing either replay or equivocation
        // state. The exclusive peer lock makes this validation/commit atomic.
        if let Some(&existing_digest) = state.digests.get(&slot) {
            if existing_digest != content_digest {
                let existing_msg = state
                    .recent_messages
                    .iter()
                    .find(|(s, _)| *s == slot)
                    .map(|(_, m)| m.clone())
                    .or_else(|| {
                        // observe_inner already owns this store's mutex. Reuse
                        // its guard while keeping validation/WAL/memory atomic.
                        durable_store
                            .and_then(|store| store.vault.as_ref())
                            .and_then(|vault| {
                                vault
                                    .load_frame(peer_id, slot, &existing_digest)
                                    .ok()
                                    .flatten()
                            })
                    });
                let Some(existing_msg) = existing_msg else {
                    // Never fabricate a prior signed envelope by copying the
                    // conflicting frame and swapping its digest. Preserve the
                    // known digest conflict, but report that portable proof
                    // material has aged out of the bounded message cache.
                    return Err(EquivocationError::EquivocationEvidenceUnavailable {
                        producer_spiffe_id: peer_id.to_string(),
                        sequence_dot: slot,
                        first_content_digest: existing_digest,
                        second_content_digest: content_digest,
                    });
                };
                let (message_1, message_2) = if existing_digest < content_digest {
                    (existing_msg, message.clone())
                } else {
                    (message.clone(), existing_msg)
                };
                return Err(EquivocationError::EquivocationDetected(
                    EquivocationProofRecord {
                        producer_spiffe_id: peer_id.to_string(),
                        sequence_dot: slot,
                        message_1: Some(message_1),
                        message_2: Some(message_2),
                        detected_timestamp_ns,
                    },
                ));
            }
        }

        Ok(!state.digests.contains_key(&slot))
    }

    fn commit_accepted(
        state: &mut PeerEquivocationState,
        slot: u64,
        content_digest: [u8; 32],
        replay_digest: Option<[u8; 32]>,
        message: &MeshEvidenceMessage,
        window_size: u64,
    ) {
        let msg_incarnation = message
            .header
            .as_ref()
            .map(|h| h.sender_incarnation)
            .unwrap_or(0);
        if msg_incarnation > 0 && state.sender_incarnation == 0 {
            state.sender_incarnation = msg_incarnation;
        }
        if let Entry::Vacant(entry) = state.digests.entry(slot) {
            entry.insert(content_digest);
            if state.recent_messages.len() >= MAX_RECENT_MESSAGES {
                state.recent_messages.pop_front();
            }
            state.recent_messages.push_back((slot, message.clone()));
            state.high_watermark = state.high_watermark.max(slot);
            state.insert_count = state.insert_count.saturating_add(1);
        }
        if let Some(hash) = replay_digest {
            state.replay_digests.insert(hash, slot);
        }

        // Retain only the active dot window. This both caps memory and ensures
        // a dot pruned from the digest map cannot later be accepted as new.
        let cutoff = state.high_watermark.saturating_sub(window_size);
        state
            .digests
            .retain(|&existing_slot, _| existing_slot >= cutoff);
        state
            .replay_digests
            .retain(|_, original_slot| *original_slot >= cutoff);
        state
            .recent_messages
            .retain(|(existing_slot, _)| *existing_slot >= cutoff);
    }
}

/// Stable signed-content identity. The wire `payload_digest` remains
/// BLAKE3(payload); this separate digest also binds the DSSE payload type so
/// different signed content types cannot collapse to one replay/equivocation
/// identity when their payload bytes happen to match.
pub fn mesh_content_digest(payload_type: &str, payload: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KARGUS-MESH-CONTENT-v1\0");
    hasher.update(&(payload_type.len() as u64).to_be_bytes());
    hasher.update(payload_type.as_bytes());
    hasher.update(&(payload.len() as u64).to_be_bytes());
    hasher.update(payload);
    *hasher.finalize().as_bytes()
}

/// Stable replay identity used by both the live receiver and durable recovery.
pub fn mesh_replay_digest(content_digest: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"KARGUS-MESH-REPLAY-v3\0");
    hasher.update(content_digest);
    *hasher.finalize().as_bytes()
}

/// Durable proof vault retaining full physical signed message frames across restarts.
/// Bounded to at most K = 4 frames per peer (16 MiB resident ceiling).
/// Correction (SEC-MESH-002): K = 4 bounds the in-memory recent-message cache,
/// not this vault's disk retention. Each stored frame is bounded by the wire
/// ceiling; whole-vault retention and storage quotas require separate qualification.
#[derive(Debug)]
pub struct DurableEquivocationProofStore {
    vault_dir: PathBuf,
}

impl DurableEquivocationProofStore {
    pub fn open(parent_dir: &Path) -> io::Result<Self> {
        let vault_dir = parent_dir.join("proof-vault");
        if !vault_dir.exists() {
            fs::create_dir_all(&vault_dir)?;
            let mut perms = fs::metadata(&vault_dir)?.permissions();
            perms.set_mode(0o700);
            fs::set_permissions(&vault_dir, perms)?;
        }
        Ok(Self { vault_dir })
    }

    pub fn store_frame(
        &self,
        peer_id: &str,
        slot: u64,
        content_digest: &[u8; 32],
        message: &MeshEvidenceMessage,
    ) -> io::Result<()> {
        validate_proof_frame(peer_id, slot, content_digest, message)?;
        let peer_hash = blake3::hash(peer_id.as_bytes());
        let digest_hex = to_hex_32(content_digest);
        let filename = format!("{}_{}_{}.bin", peer_hash, slot, digest_hex);
        let tmp_filename = format!("{}.tmp", filename);
        let target_path = self.vault_dir.join(&filename);
        let tmp_path = self.vault_dir.join(&tmp_filename);

        let mut payload = Vec::with_capacity(message.encoded_len());
        message
            .encode(&mut payload)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;

        let mut file = open_private_file(&tmp_path, true, true)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        fs::rename(&tmp_path, &target_path)?;
        sync_directory(&self.vault_dir)?;
        Ok(())
    }

    pub fn load_frame(
        &self,
        peer_id: &str,
        slot: u64,
        content_digest: &[u8; 32],
    ) -> io::Result<Option<MeshEvidenceMessage>> {
        validate_proof_key(peer_id, slot)?;
        let peer_hash = blake3::hash(peer_id.as_bytes());
        let digest_hex = to_hex_32(content_digest);
        let filename = format!("{}_{}_{}.bin", peer_hash, slot, digest_hex);
        let target_path = self.vault_dir.join(&filename);
        let path_metadata = match fs::symlink_metadata(&target_path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        // Reject special files before opening; revalidate the opened descriptor
        // because the pathname may change between metadata and open. NOFOLLOW
        // protects only the final component, not ancestors of the service root.
        if !path_metadata.is_file() {
            return Err(invalid_store("mesh proof frame must be a regular file"));
        }
        let mut file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&target_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error),
        };
        validate_private_file(&file)?;
        let metadata = file.metadata()?;
        if metadata.dev() != path_metadata.dev() || metadata.ino() != path_metadata.ino() {
            return Err(invalid_store("mesh proof pathname changed during open"));
        }
        let length = metadata.len();
        if length == 0 || length > MAX_FRAME_SIZE as u64 {
            return Err(invalid_store("mesh proof frame exceeds its size bounds"));
        }
        let mut bytes = vec![0; length as usize];
        file.read_exact(&mut bytes)?;
        // Never grow the allocation if a file grows after fstat. A shrink fails
        // read_exact; extra bytes or a changed final size fail closed as well.
        if file.read(&mut [0u8; 1])? != 0 || file.metadata()?.len() != length {
            return Err(invalid_store("mesh proof frame changed size during read"));
        }
        let msg = MeshEvidenceMessage::decode(bytes.as_slice())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        validate_proof_frame(peer_id, slot, content_digest, &msg)?;
        Ok(Some(msg))
    }

    pub fn prune_old_frames(&self, peer_id: &str, cutoff_slot: u64) -> io::Result<()> {
        let peer_prefix = format!("{}_", blake3::hash(peer_id.as_bytes()));
        if let Ok(entries) = fs::read_dir(&self.vault_dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(&peer_prefix) && name.ends_with(".bin") {
                    let parts: Vec<&str> = name.split('_').collect();
                    if parts.len() >= 3 {
                        if let Ok(slot) = parts[1].parse::<u64>() {
                            if slot < cutoff_slot {
                                let _ = fs::remove_file(entry.path());
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn validate_proof_key(peer_id: &str, slot: u64) -> io::Result<()> {
    if peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_BYTES || slot == 0 {
        return Err(invalid_store("invalid mesh proof peer or sequence"));
    }
    Ok(())
}

// Structural storage bindings only. This vault has no enrolled verification
// keys: the receiver owns signature authentication and historical-key policy.
fn validate_proof_frame(
    peer_id: &str,
    slot: u64,
    content_digest: &[u8; 32],
    message: &MeshEvidenceMessage,
) -> io::Result<()> {
    validate_proof_key(peer_id, slot)?;
    if message.encoded_len() > MAX_FRAME_SIZE {
        return Err(invalid_store("mesh proof frame exceeds the wire ceiling"));
    }
    let header = message
        .header
        .as_ref()
        .ok_or_else(|| invalid_store("mesh proof frame has no header"))?;
    if header.sender_spiffe_id != peer_id || header.sequence_dot != slot {
        return Err(invalid_store(
            "mesh proof frame does not match requested peer/dot",
        ));
    }
    let evidence = message
        .evidence
        .as_ref()
        .ok_or_else(|| invalid_store("mesh proof frame has no evidence"))?;
    if message.payload_digest.as_slice() != blake3::hash(&evidence.payload).as_bytes()
        || &mesh_content_digest(&evidence.payload_type, &evidence.payload) != content_digest
    {
        return Err(invalid_store("mesh proof frame content binding mismatch"));
    }
    // key_id may be the peer identity or an enrolled-key alias; resolving it is
    // the authenticating receiver's responsibility, not a filename property.
    if !matches!(evidence.signatures.as_slice(), [signature]
        if !signature.key_id.is_empty() && signature.sig.len() == 64)
    {
        return Err(invalid_store(
            "mesh proof frame has invalid signature structure",
        ));
    }
    Ok(())
}

/// Private single-writer journal for authenticated peer sequence/digest state.
/// The WAL is synced before memory state is committed; snapshots are published
/// atomically and retain only the active bounded replay window, not full frames.
#[derive(Debug)]
struct PersistentEquivocationStore {
    directory: PathBuf,
    _directory_fd: File,
    lock_file: File,
    wal_file: File,
    vault: Option<DurableEquivocationProofStore>,
    generation: u64,
    poisoned: bool,
}

impl PersistentEquivocationStore {
    fn open(
        directory: &Path,
        window_size: u64,
        max_forward_jump: u64,
    ) -> io::Result<(HashMap<String, PeerEquivocationState>, Self)> {
        let directory = directory.to_path_buf();
        let mut directory_options = OpenOptions::new();
        directory_options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let directory_fd = directory_options.open(&directory)?;
        validate_private_directory(&directory_fd)?;

        let lock_file = open_private_file(&directory.join("mesh-replay.lock"), true, false)?;
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another mesh process already owns the durable replay store",
            ));
        }

        let vault = DurableEquivocationProofStore::open(&directory).ok();
        let (mut peers, snapshot_generation) = load_snapshot(&directory, window_size)?;
        let mut wal_file = open_private_file(&directory.join("mesh-replay.wal"), true, false)?;
        let mut wal_len = wal_file.metadata()?.len();
        if wal_len == 0 {
            drop(wal_file);
            replace_wal(&directory, snapshot_generation)?;
            wal_file = open_private_file(&directory.join("mesh-replay.wal"), true, false)?;
            wal_len = wal_file.metadata()?.len();
        }
        if wal_file.metadata()?.len() > WAL_MAX_BYTES {
            return Err(invalid_store(
                "mesh replay WAL exceeds its configured maximum size",
            ));
        }
        wal_file.seek(SeekFrom::Start(0))?;
        let mut wal_header = [0u8; WAL_HEADER_LEN];
        wal_file.read_exact(&mut wal_header)?;
        let wal_generation = parse_wal_header(&wal_header)?;
        if wal_generation > snapshot_generation {
            return Err(invalid_store(
                "mesh replay WAL generation is newer than its snapshot",
            ));
        }
        if wal_generation < snapshot_generation {
            replace_wal(&directory, snapshot_generation)?;
            wal_file = open_private_file(&directory.join("mesh-replay.wal"), true, false)?;
            wal_file.seek(SeekFrom::End(0))?;
        } else {
            let complete_records = (wal_len - WAL_HEADER_LEN as u64) / WAL_RECORD_LEN as u64;
            for _ in 0..complete_records {
                let mut record = [0u8; WAL_RECORD_LEN];
                wal_file.read_exact(&mut record)?;
                let (peer_id, slot, digest) = parse_wal_record(&record)?;
                restore_wal_dot(
                    &mut peers,
                    peer_id,
                    slot,
                    digest,
                    window_size,
                    max_forward_jump,
                )?;
            }
            let complete_end = WAL_HEADER_LEN as u64 + complete_records * WAL_RECORD_LEN as u64;
            if complete_end != wal_len {
                // An incomplete final append cannot have returned successful
                // admission. Only this torn suffix is safe to discard.
                wal_file.set_len(complete_end)?;
                wal_file.sync_all()?;
            }
            if wal_file.metadata()?.len() != complete_end {
                return Err(invalid_store(
                    "mesh replay WAL changed while being recovered",
                ));
            }
            wal_file.seek(SeekFrom::End(0))?;
        }

        Ok((
            peers,
            Self {
                directory,
                _directory_fd: directory_fd,
                lock_file,
                wal_file,
                vault,
                generation: snapshot_generation,
                poisoned: false,
            },
        ))
    }

    fn append(
        &mut self,
        peer_id: &str,
        slot: u64,
        digest: [u8; 32],
        peers: &HashMap<String, PeerEquivocationState>,
        message: &MeshEvidenceMessage,
    ) -> io::Result<()> {
        if self.poisoned || peer_id.len() > MAX_PEER_ID_BYTES {
            return Err(invalid_store(
                "mesh replay store is poisoned or peer identity exceeds its bound",
            ));
        }
        let next_len = self
            .wal_file
            .metadata()?
            .len()
            .checked_add(WAL_RECORD_LEN as u64)
            .ok_or_else(|| invalid_store("mesh replay WAL length overflow"))?;
        if next_len > WAL_MAX_BYTES {
            self.compact(peers)?;
        }
        let record = make_wal_record(peer_id, slot, &digest)?;
        self.wal_file.write_all(&record)?;
        self.wal_file.sync_data()?;
        if let Some(vault) = &self.vault {
            let _ = vault.store_frame(peer_id, slot, &digest, message);
        }
        Ok(())
    }

    fn compact(&mut self, peers: &HashMap<String, PeerEquivocationState>) -> io::Result<()> {
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid_store("mesh replay snapshot generation exhausted"))?;
        let snapshot_path = self.directory.join("mesh-replay.snapshot.next");
        let mut snapshot = open_private_file(&snapshot_path, true, true)?;
        write_snapshot(&mut snapshot, peers, next_generation)?;
        if snapshot.metadata()?.len() > SNAPSHOT_MAX_BYTES {
            return Err(invalid_store(
                "mesh replay snapshot exceeds its configured maximum",
            ));
        }
        snapshot.sync_all()?;
        fs::rename(&snapshot_path, self.directory.join("mesh-replay.snapshot"))?;
        sync_directory(&self.directory)?;

        replace_wal(&self.directory, next_generation)?;
        self.wal_file = open_private_file(&self.directory.join("mesh-replay.wal"), true, false)?;
        self.wal_file.seek(SeekFrom::End(0))?;
        self.generation = next_generation;

        if let Some(vault) = &self.vault {
            for (peer_id, p_state) in peers {
                let cutoff = p_state
                    .high_watermark
                    .saturating_sub(DEFAULT_EQUIVOCATION_WINDOW);
                let _ = vault.prune_old_frames(peer_id, cutoff);
            }
        }
        Ok(())
    }
}

impl Drop for PersistentEquivocationStore {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn invalid_store(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn validate_private_directory(directory: &File) -> io::Result<()> {
    let metadata = directory.metadata()?;
    if !metadata.is_dir()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mesh replay state directory must be service-owned and mode 0700",
        ));
    }
    Ok(())
}

fn validate_private_file(file: &File) -> io::Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.nlink() != 1
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "mesh replay files must be private, owner-controlled regular files",
        ));
    }
    Ok(())
}

fn open_private_file(path: &Path, create: bool, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    validate_private_file(&file)?;
    if truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

fn sync_directory(directory: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(directory)?.sync_all()
}

fn make_wal_header(generation: u64) -> [u8; WAL_HEADER_LEN] {
    let mut header = [0u8; WAL_HEADER_LEN];
    header[0..8].copy_from_slice(WAL_MAGIC);
    header[8..12].copy_from_slice(&1u32.to_be_bytes());
    header[12..16].copy_from_slice(&(WAL_HEADER_LEN as u32).to_be_bytes());
    header[16..24].copy_from_slice(&generation.to_be_bytes());
    let checksum = blake3::hash(&header[..24]);
    header[24..56].copy_from_slice(checksum.as_bytes());
    header
}

fn write_wal_header(file: &mut File, generation: u64) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&make_wal_header(generation))
}

fn parse_wal_header(bytes: &[u8]) -> io::Result<u64> {
    if bytes.len() != WAL_HEADER_LEN
        || &bytes[0..8] != WAL_MAGIC
        || u32::from_be_bytes(bytes[8..12].try_into().unwrap()) != 1
        || u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize != WAL_HEADER_LEN
        || bytes[56..64].iter().any(|byte| *byte != 0)
        || bytes[24..56] != *blake3::hash(&bytes[..24]).as_bytes()
    {
        return Err(invalid_store(
            "mesh replay WAL header is corrupt or unsupported",
        ));
    }
    Ok(u64::from_be_bytes(bytes[16..24].try_into().unwrap()))
}

fn encode_snapshot_entry(
    peer_id: &str,
    high_watermark: u64,
    slot: u64,
    digest: &[u8; 32],
) -> io::Result<[u8; SNAPSHOT_ENTRY_LEN]> {
    if peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_BYTES {
        return Err(invalid_store(
            "mesh peer identity length is outside its durable bound",
        ));
    }
    let mut entry = [0u8; SNAPSHOT_ENTRY_LEN];
    entry[0..2].copy_from_slice(&(peer_id.len() as u16).to_be_bytes());
    entry[8..8 + peer_id.len()].copy_from_slice(peer_id.as_bytes());
    entry[520..528].copy_from_slice(&high_watermark.to_be_bytes());
    entry[528..536].copy_from_slice(&slot.to_be_bytes());
    entry[536..568].copy_from_slice(digest);
    Ok(entry)
}

fn make_wal_record(
    peer_id: &str,
    slot: u64,
    digest: &[u8; 32],
) -> io::Result<[u8; WAL_RECORD_LEN]> {
    let entry = encode_snapshot_entry(peer_id, slot, slot, digest)?;
    let mut record = [0u8; WAL_RECORD_LEN];
    record[0..8].copy_from_slice(WAL_RECORD_MAGIC);
    record[8..576].copy_from_slice(&entry);
    let checksum = blake3::hash(&record[..576]);
    record[576..608].copy_from_slice(checksum.as_bytes());
    Ok(record)
}

fn parse_entry(entry: &[u8]) -> io::Result<(String, u64, u64, [u8; 32])> {
    if entry.len() != SNAPSHOT_ENTRY_LEN || entry[2..8].iter().any(|byte| *byte != 0) {
        return Err(invalid_store(
            "mesh replay entry has an invalid size or reserved field",
        ));
    }
    let peer_len = u16::from_be_bytes(entry[0..2].try_into().unwrap()) as usize;
    if peer_len == 0
        || peer_len > MAX_PEER_ID_BYTES
        || entry[8 + peer_len..520].iter().any(|byte| *byte != 0)
    {
        return Err(invalid_store("mesh replay peer identity field is invalid"));
    }
    let peer_id = std::str::from_utf8(&entry[8..8 + peer_len])
        .map_err(|_| invalid_store("mesh replay peer identity is not UTF-8"))?
        .to_owned();
    let high_watermark = u64::from_be_bytes(entry[520..528].try_into().unwrap());
    let slot = u64::from_be_bytes(entry[528..536].try_into().unwrap());
    let digest = entry[536..568].try_into().unwrap();
    Ok((peer_id, high_watermark, slot, digest))
}

fn parse_wal_record(record: &[u8]) -> io::Result<(String, u64, [u8; 32])> {
    if record.len() != WAL_RECORD_LEN
        || &record[0..8] != WAL_RECORD_MAGIC
        || record[576..608] != *blake3::hash(&record[..576]).as_bytes()
    {
        return Err(invalid_store(
            "mesh replay WAL record is corrupt or unsupported",
        ));
    }
    let (peer_id, _recorded_high_watermark, slot, digest) = parse_entry(&record[8..576])?;
    if _recorded_high_watermark != slot {
        return Err(invalid_store(
            "mesh replay WAL record contains an invalid watermark",
        ));
    }
    Ok((peer_id, slot, digest))
}

fn write_snapshot(
    file: &mut File,
    peers: &HashMap<String, PeerEquivocationState>,
    generation: u64,
) -> io::Result<()> {
    let entry_count = peers
        .values()
        .try_fold(0usize, |total, state| {
            total.checked_add(state.digests.len())
        })
        .ok_or_else(|| invalid_store("mesh replay snapshot entry count overflow"))?;
    if peers.len() > MAX_TRACKED_PEERS || entry_count > MAX_DURABLE_DOTS {
        return Err(invalid_store(
            "mesh replay snapshot exceeds its configured state bound",
        ));
    }
    let payload_len = entry_count
        .checked_mul(SNAPSHOT_ENTRY_LEN)
        .ok_or_else(|| invalid_store("mesh replay snapshot payload length overflow"))?;
    let mut header = [0u8; SNAPSHOT_HEADER_LEN];
    header[0..8].copy_from_slice(SNAPSHOT_MAGIC);
    header[8..12].copy_from_slice(&1u32.to_be_bytes());
    header[12..16].copy_from_slice(&(entry_count as u32).to_be_bytes());
    header[16..24].copy_from_slice(&generation.to_be_bytes());
    header[24..32].copy_from_slice(&(payload_len as u64).to_be_bytes());
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;

    let mut peer_ids: Vec<&String> = peers.keys().collect();
    peer_ids.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    for peer_id in peer_ids {
        let state = peers.get(peer_id).expect("peer key came from map");
        let mut slots: Vec<u64> = state.digests.keys().copied().collect();
        slots.sort_unstable();
        for slot in slots {
            let digest = state.digests.get(&slot).expect("slot came from map");
            let entry = encode_snapshot_entry(peer_id, state.high_watermark, slot, digest)?;
            hasher.update(&entry);
            file.write_all(&entry)?;
        }
    }
    file.seek(SeekFrom::Start(32))?;
    file.write_all(hasher.finalize().as_bytes())?;
    file.seek(SeekFrom::End(0))?;
    Ok(())
}

fn load_snapshot(
    directory: &Path,
    window_size: u64,
) -> io::Result<(HashMap<String, PeerEquivocationState>, u64)> {
    let path = directory.join("mesh-replay.snapshot");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((HashMap::new(), 0)),
        Err(error) => return Err(error),
    };
    validate_private_file(&file)?;
    let length = file.metadata()?.len();
    if length < SNAPSHOT_HEADER_LEN as u64 || length > SNAPSHOT_MAX_BYTES {
        return Err(invalid_store(
            "mesh replay snapshot length is outside its configured bounds",
        ));
    }
    let mut header = [0u8; SNAPSHOT_HEADER_LEN];
    file.read_exact(&mut header)?;
    let count = u32::from_be_bytes(header[12..16].try_into().unwrap()) as usize;
    let generation = u64::from_be_bytes(header[16..24].try_into().unwrap());
    let payload_len = u64::from_be_bytes(header[24..32].try_into().unwrap());
    let expected_len = count
        .checked_mul(SNAPSHOT_ENTRY_LEN)
        .ok_or_else(|| invalid_store("mesh replay snapshot entry count overflow"))?
        as u64;
    if &header[0..8] != SNAPSHOT_MAGIC
        || u32::from_be_bytes(header[8..12].try_into().unwrap()) != 1
        || count > MAX_DURABLE_DOTS
        || payload_len != expected_len
        || length != SNAPSHOT_HEADER_LEN as u64 + payload_len
    {
        return Err(invalid_store(
            "mesh replay snapshot header or length is invalid",
        ));
    }
    let mut peers = HashMap::new();
    let mut hasher = blake3::Hasher::new();
    let mut entry = [0u8; SNAPSHOT_ENTRY_LEN];
    for _ in 0..count {
        file.read_exact(&mut entry)?;
        hasher.update(&entry);
        let (peer_id, high_watermark, slot, digest) = parse_entry(&entry)?;
        let cutoff = high_watermark.saturating_sub(window_size);
        if high_watermark == 0 || slot < cutoff || slot > high_watermark {
            return Err(invalid_store(
                "mesh replay snapshot dot is outside its active window",
            ));
        }
        let state = peers
            .entry(peer_id.clone())
            .or_insert_with(PeerEquivocationState::default);
        if state.digests.is_empty() {
            state.high_watermark = high_watermark;
        } else if state.high_watermark != high_watermark {
            return Err(invalid_store(
                "mesh replay snapshot has inconsistent peer watermarks",
            ));
        }
        let replay_digest = mesh_replay_digest(&digest);
        if state.digests.insert(slot, digest).is_some()
            || state.replay_digests.insert(replay_digest, slot).is_some()
        {
            return Err(invalid_store(
                "mesh replay snapshot contains duplicate sequence or digest state",
            ));
        }
    }
    if peers.len() > MAX_TRACKED_PEERS || header[32..64] != *hasher.finalize().as_bytes() {
        return Err(invalid_store(
            "mesh replay snapshot peer count or checksum is invalid",
        ));
    }
    for state in peers.values_mut() {
        if !state.digests.contains_key(&state.high_watermark) {
            return Err(invalid_store(
                "mesh replay snapshot omits its high-watermark digest",
            ));
        }
        state.insert_count = state.digests.len() as u64;
    }
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing)? != 0 || file.metadata()?.len() != length {
        return Err(invalid_store(
            "mesh replay snapshot changed while being recovered",
        ));
    }
    Ok((peers, generation))
}

fn restore_wal_dot(
    peers: &mut HashMap<String, PeerEquivocationState>,
    peer_id: String,
    slot: u64,
    digest: [u8; 32],
    window_size: u64,
    max_forward_jump: u64,
) -> io::Result<()> {
    if slot == 0 || peer_id.is_empty() || peer_id.len() > MAX_PEER_ID_BYTES {
        return Err(invalid_store(
            "mesh replay WAL contains an invalid peer or sequence",
        ));
    }
    if !peers.contains_key(&peer_id) && peers.len() >= MAX_TRACKED_PEERS {
        return Err(invalid_store("mesh replay WAL exceeds the peer bound"));
    }
    let state = peers.entry(peer_id).or_default();
    if state.high_watermark > 0
        && (slot < state.high_watermark.saturating_sub(window_size)
            || slot > state.high_watermark.saturating_add(max_forward_jump))
    {
        return Err(invalid_store(
            "mesh replay WAL contains a stale or impossible sequence transition",
        ));
    }
    let replay_digest = mesh_replay_digest(&digest);
    if state.digests.contains_key(&slot) || state.replay_digests.contains_key(&replay_digest) {
        return Err(invalid_store(
            "mesh replay WAL contains a duplicate sequence or payload",
        ));
    }
    state.digests.insert(slot, digest);
    state.replay_digests.insert(replay_digest, slot);
    state.high_watermark = state.high_watermark.max(slot);
    state.insert_count = state.insert_count.saturating_add(1);
    let cutoff = state.high_watermark.saturating_sub(window_size);
    state
        .digests
        .retain(|existing_slot, _| *existing_slot >= cutoff);
    state
        .replay_digests
        .retain(|_, original_slot| *original_slot >= cutoff);
    Ok(())
}

fn replace_wal(directory: &Path, generation: u64) -> io::Result<()> {
    let path = directory.join("mesh-replay.wal.next");
    let mut next = open_private_file(&path, true, true)?;
    write_wal_header(&mut next, generation)?;
    next.sync_all()?;
    fs::rename(&path, directory.join("mesh-replay.wal"))?;
    sync_directory(directory)
}
