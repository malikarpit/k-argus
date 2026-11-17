use crate::codec::MAX_FRAME_SIZE;
use crate::types::proto::{EquivocationProofRecord, MeshEvidenceMessage};
use prost::Message;
use std::collections::{hash_map::Entry, HashMap, HashSet, VecDeque};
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
// The fixed-size WAL framing is unchanged. V2 records use the former redundant
// watermark field for the full sender incarnation; old readers reject the magic.
const WAL_RECORD_MAGIC_V2: &[u8; 8] = b"KGMRCD02";
const SNAPSHOT_MAGIC: &[u8; 8] = b"KGMSNP01";
const SNAPSHOT_MAGIC_V2: &[u8; 8] = b"KGMSNP02";
const WAL_HEADER_LEN: usize = 64;
const SNAPSHOT_HEADER_LEN: usize = 64;
const SNAPSHOT_ENTRY_LEN: usize = 568;
const SNAPSHOT_ENTRY_LEN_V2: usize = 600;
const WAL_RECORD_LEN: usize = 608;
const MAX_DURABLE_DOTS: usize = MAX_TRACKED_PEERS * (MAX_EQUIVOCATION_WINDOW as usize + 1);
const WAL_MAX_BYTES: u64 = 16 * 1024 * 1024;
// A held legacy peer cannot append. Its opaque constraints are bounded by the
// previous snapshot plus one WAL; compaction must not require dropping them.
const MAX_SNAPSHOT_ENTRIES: usize =
    MAX_DURABLE_DOTS + ((WAL_MAX_BYTES as usize - WAL_HEADER_LEN) / WAL_RECORD_LEN);
const SNAPSHOT_MAX_BYTES: u64 =
    SNAPSHOT_HEADER_LEN as u64 + MAX_SNAPSHOT_ENTRIES as u64 * SNAPSHOT_ENTRY_LEN_V2 as u64;
const SNAPSHOT_HELD: u8 = 1;
const SNAPSHOT_KNOWN_EPOCH: u8 = 2;

#[derive(Debug)]
struct PeerEquivocationState {
    sender_incarnation: u64,
    high_watermark: u64,
    insert_count: u64,
    digests: HashMap<u64, [u8; 32]>,
    replay_digests: HashMap<[u8; 32], ReplayFence>,
    recent_messages: VecDeque<(u64, MeshEvidenceMessage)>,
    legacy_hold: bool,
    legacy_history: Vec<LegacyReplayDot>,
}

#[derive(Debug, Clone, Copy)]
struct LegacyReplayDot {
    incarnation: Option<u64>,
    slot: u64,
    content_digest: [u8; 32],
    source: LegacyReplaySource,
}

#[derive(Debug, Clone, Copy)]
enum LegacyReplaySource {
    CanonicalFence(u64),
    LegacySnapshot(u64),
    WalCommit(u64),
}

/// Metadata certified from exact owned frames by ReceiverValidator. This is
/// cold replay-index reconstruction, not a new network admission.
pub(crate) struct OwnedReplayDot {
    pub peer: String,
    pub incarnation: u64,
    pub slot: u64,
    pub content_digest: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct ReplayFence {
    incarnation: u64,
    slot: u64,
    ordinal: u64,
    content_digest: [u8; 32],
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
            legacy_hold: false,
            legacy_history: Vec::new(),
        }
    }
}

impl PeerEquivocationState {
    fn hold_legacy_recovery(&mut self) {
        if self.legacy_hold {
            return;
        }
        self.legacy_hold = true;
        // A canonical v2 snapshot may precede an ambiguous legacy WAL row.
        // Preserve its bounded fences as well as the original legacy rows.
        let mut fences: Vec<_> = self.replay_digests.values().collect();
        fences.sort_unstable_by_key(|fence| fence.ordinal);
        self.legacy_history
            .extend(fences.into_iter().map(|fence| LegacyReplayDot {
                incarnation: Some(fence.incarnation),
                slot: fence.slot,
                content_digest: fence.content_digest,
                source: LegacyReplaySource::CanonicalFence(fence.ordinal),
            }));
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
    FrameTooLarge { size: usize, ceiling: usize },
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
    FrameTooLarge {
        size: usize,
        ceiling: usize,
    },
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

    pub fn held_legacy_peer_count(&self) -> usize {
        self.peers
            .read()
            .unwrap()
            .values()
            .filter(|state| state.legacy_hold)
            .count()
    }

    pub(crate) fn peer_requires_legacy_recovery(&self, peer: &str) -> bool {
        self.peers
            .read()
            .unwrap()
            .get(peer)
            .is_some_and(|state| state.legacy_hold)
    }

    pub(crate) fn reconcile_legacy_history(&self, history: &[OwnedReplayDot]) -> io::Result<()> {
        let mut peers = self.peers.write().unwrap();
        let mut store = self
            .store
            .as_ref()
            .ok_or_else(|| invalid_store("durable replay owner unavailable"))?
            .lock()
            .map_err(|_| invalid_store("durable replay owner poisoned"))?;
        if store.poisoned {
            return Err(invalid_store("durable replay owner poisoned"));
        }
        let mut replacements = HashMap::new();
        for (peer, state) in peers.iter().filter(|(_, state)| state.legacy_hold) {
            if state
                .legacy_history
                .iter()
                .any(|dot| matches!(dot.source, LegacyReplaySource::LegacySnapshot(_)))
            {
                // V1 lost both epoch/order and a checksum-bound generation.
                // Matching content alone cannot prove which owned admission a
                // snapshot row denotes, or its overlap with the retained WAL.
                // Keep it held until an independently bound migration exists.
                continue;
            }
            let rows: Vec<_> = history.iter().filter(|row| &row.peer == peer).collect();
            let certified: HashSet<_> = rows
                .iter()
                .flat_map(|row| {
                    [
                        (Some(row.incarnation), row.slot, row.content_digest),
                        (None, row.slot, row.content_digest),
                    ]
                })
                .collect();
            if state
                .legacy_history
                .iter()
                .any(|dot| !certified.contains(&(dot.incarnation, dot.slot, dot.content_digest)))
            {
                // Partial evidence cannot remove a legacy fence or invent order.
                continue;
            }
            let mut next_owned = 0;
            let mut complete = true;
            for dot in state
                .legacy_history
                .iter()
                .filter(|dot| matches!(dot.source, LegacyReplaySource::WalCommit(_)))
            {
                let Some(offset) = rows[next_owned..].iter().position(|row| {
                    dot.incarnation.is_none_or(|epoch| epoch == row.incarnation)
                        && dot.slot == row.slot
                        && dot.content_digest == row.content_digest
                }) else {
                    complete = false;
                    break;
                };
                // Distinct WAL commits require distinct original owned frames
                // in the same order. Set membership loses multiplicity.
                next_owned += offset + 1;
            }
            if !complete {
                continue;
            }
            let mut rebuilt = HashMap::new();
            let mut consistent = true;
            for row in rows {
                if restore_wal_dot(
                    &mut rebuilt,
                    row.peer.clone(),
                    row.incarnation,
                    row.slot,
                    row.content_digest,
                    self.window_size,
                    self.max_forward_jump,
                )
                .is_err()
                {
                    // The old restart bug could commit regressed epochs. Exact
                    // ownership proves custody, not a valid replay chronology.
                    // Keep that peer held without stopping unrelated recovery.
                    consistent = false;
                    break;
                }
            }
            if !consistent {
                continue;
            }
            if let Some(state) = rebuilt.remove(peer) {
                replacements.insert(peer.clone(), state);
            }
        }
        if replacements.is_empty() {
            return Ok(());
        }
        for (peer, state) in replacements {
            peers.insert(peer, state);
        }
        // Resolved peers become canonical; other peers retain opaque held
        // constraints in the same self-contained, checksum-bound generation.
        if let Err(error) = store.compact(&peers) {
            store.poisoned = true;
            return Err(error);
        }
        Ok(())
    }

    /// Observes a sequence dot emitted by a peer.
    /// Returns:
    /// - Ok(()): slot successfully recorded.
    /// - Err(EquivocationError::EquivocationDetected(record)): two divergent digests for the same slot.
    /// - Err(EquivocationError::ForwardJumpExceeded { ... }): sequence jump exceeds forward boundary (anti-state-wipe).
    ///
    /// A durable tracker also refuses repacking retained content at a different
    /// dot: admitting it would create history that WAL recovery cannot accept.
    /// An identical peer/incarnation/dot remains idempotent for this entrypoint.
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
                if state.legacy_hold {
                    return Err(EquivocationError::PersistenceUnavailable);
                }
                let incarnation = admission
                    .message
                    .header
                    .as_ref()
                    .map(|header| header.sender_incarnation)
                    .unwrap_or(0);
                // A previously owned older-epoch record is historical custody,
                // not an attempt to reopen that epoch for live network input.
                if incarnation < state.sender_incarnation {
                    return Ok(());
                }
                if incarnation == state.sender_incarnation
                    && state.digests.get(&admission.slot) == Some(&admission.content_digest)
                    && state
                        .replay_digests
                        .get(&admission.replay_digest)
                        .is_some_and(|fence| {
                            fence.slot == admission.slot && fence.incarnation == incarnation
                        })
                {
                    return Ok(());
                }
                // Older certified admissions remain rejected by the unchanged
                // high watermark; do not reinsert them into the live window.
                if incarnation == state.sender_incarnation
                    && admission.slot < state.high_watermark.saturating_sub(self.window_size)
                {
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
        let msg_incarnation = message
            .header
            .as_ref()
            .map(|h| h.sender_incarnation)
            .unwrap_or(0);
        let is_new_dot = {
            let state = map.entry(peer_id.to_string()).or_default();
            if state.legacy_hold {
                return Err(EquivocationError::PersistenceUnavailable);
            }
            if msg_incarnation < state.sender_incarnation {
                return Err(EquivocationError::InvalidSequence);
            }
            // A newer incarnation has logically empty slot history, while
            // content replay history still applies. Do not publish its reset
            // until the work owner actually commits the candidate.
            let reset_slots =
                state.high_watermark > 0 && msg_incarnation > state.sender_incarnation;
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
                reset_slots,
            )?
        };
        if is_new_dot {
            if map
                .get(peer_id)
                .is_some_and(|state| state.insert_count == u64::MAX)
            {
                if new_peer {
                    map.remove(peer_id);
                }
                return Err(EquivocationError::PersistenceUnavailable);
            }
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
                        Ok(WorkCommitOutcome::FrameTooLarge { size, ceiling }) => {
                            EquivocationError::FrameTooLarge { size, ceiling }
                        }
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
            let state = map
                .get_mut(peer_id)
                .expect("checked peer remains under exclusive lock");
            if msg_incarnation > 0 {
                if state.high_watermark > 0 && msg_incarnation > state.sender_incarnation {
                    // Peer restarted with higher incarnation: advance incarnation and reset slot sequence
                    // Publish only after the WAL durably binds the new epoch/dot.
                    // Compaction inside append must snapshot the prior state.
                    state.high_watermark = 0;
                    state.digests.clear();
                    state.recent_messages.clear();
                }
                state.sender_incarnation = msg_incarnation;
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
        reset_slots: bool,
    ) -> Result<bool, EquivocationError> {
        let CheckedDot {
            peer_id,
            slot,
            content_digest,
            replay_digest,
            message,
            detected_timestamp_ns,
        } = dot;
        if let Some(hash) =
            replay_digest.or_else(|| durable_store.map(|_| mesh_replay_digest(&content_digest)))
        {
            let identical_unchecked_dot = replay_digest.is_none()
                && !reset_slots
                && state.digests.get(&slot) == Some(&content_digest);
            if state.replay_digests.contains_key(&hash) && !identical_unchecked_dot {
                return Err(EquivocationError::ReplayDetected(hash));
            }
        }

        if !reset_slots && state.high_watermark > 0 {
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
        if let Some(&existing_digest) = state.digests.get(&slot).filter(|_| !reset_slots) {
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

        Ok(reset_slots || !state.digests.contains_key(&slot))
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
            state.insert_count += 1; // Exhaustion was checked before work commitment.
        }
        state
            .replay_digests
            .entry(replay_digest.unwrap_or_else(|| mesh_replay_digest(&content_digest)))
            .or_insert(ReplayFence {
                incarnation: msg_incarnation,
                slot,
                ordinal: state.insert_count,
                content_digest,
            });

        // Retain only the active dot window. This both caps memory and ensures
        // a dot pruned from the digest map cannot later be accepted as new.
        let cutoff = state.high_watermark.saturating_sub(window_size);
        state
            .digests
            .retain(|&existing_slot, _| existing_slot >= cutoff);
        // Slots in different incarnations are incomparable. Bound content
        // replay by committed admissions instead of resetting its horizon.
        let replay_cutoff = state.insert_count.saturating_sub(window_size);
        state
            .replay_digests
            .retain(|_, fence| fence.ordinal >= replay_cutoff);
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
        let (mut peers, snapshot_generation, legacy_snapshot) =
            load_snapshot(&directory, window_size)?;
        let mut wal_file = open_private_file(&directory.join("mesh-replay.wal"), true, false)?;
        let mut wal_len = wal_file.metadata()?.len();
        if wal_len == 0 {
            drop(wal_file);
            replace_wal(
                &directory,
                if legacy_snapshot {
                    0
                } else {
                    snapshot_generation
                },
            )?;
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
        // V1 did not bind its generation to its checksum. Preserve/read every
        // WAL record as an opaque legacy constraint rather than trusting that
        // field to make a generation obsolete. The WAL header is checksummed.
        let generation = if legacy_snapshot {
            wal_generation
        } else {
            snapshot_generation
        };
        if !legacy_snapshot && wal_generation > snapshot_generation {
            return Err(invalid_store(
                "mesh replay WAL generation is newer than its snapshot",
            ));
        }
        if !legacy_snapshot && wal_generation < snapshot_generation {
            replace_wal(&directory, snapshot_generation)?;
            wal_file = open_private_file(&directory.join("mesh-replay.wal"), true, false)?;
            wal_file.seek(SeekFrom::End(0))?;
        } else {
            let complete_records = (wal_len - WAL_HEADER_LEN as u64) / WAL_RECORD_LEN as u64;
            for record_index in 0..complete_records {
                let mut record = [0u8; WAL_RECORD_LEN];
                wal_file.read_exact(&mut record)?;
                let (peer_id, incarnation, slot, digest) = parse_wal_record(&record)?;
                if slot == 0 || (!peers.contains_key(&peer_id) && peers.len() >= MAX_TRACKED_PEERS)
                {
                    return Err(invalid_store(
                        "mesh replay WAL contains invalid legacy peer/sequence bounds",
                    ));
                }
                let legacy = incarnation.is_none();
                let state = peers.entry(peer_id.clone()).or_default();
                if legacy_snapshot || legacy {
                    state.hold_legacy_recovery();
                }
                if legacy || state.legacy_hold {
                    state.legacy_history.push(LegacyReplayDot {
                        // A v1 row never encoded an epoch. A vault filename can
                        // have been reused across epochs; only owned exact
                        // frames may certify the migration constraint's epoch.
                        incarnation: if legacy { None } else { incarnation },
                        slot,
                        content_digest: digest,
                        source: LegacyReplaySource::WalCommit(
                            WAL_HEADER_LEN as u64 + record_index * WAL_RECORD_LEN as u64,
                        ),
                    });
                }
                if state.legacy_hold || incarnation.is_none() {
                    state.legacy_hold = true;
                    continue;
                }
                restore_wal_dot(
                    &mut peers,
                    peer_id,
                    incarnation.expect("known incarnation checked above"),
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

        for state in peers.values_mut() {
            if !state.legacy_hold {
                state.legacy_history.clear();
            }
        }
        Ok((
            peers,
            Self {
                directory,
                _directory_fd: directory_fd,
                lock_file,
                wal_file,
                vault,
                generation,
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
        let incarnation = message
            .header
            .as_ref()
            .map(|header| header.sender_incarnation)
            .unwrap_or(0);
        let record = make_wal_record(peer_id, incarnation, slot, &digest)?;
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
                if p_state.legacy_hold {
                    continue;
                }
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
    incarnation: u64,
    slot: u64,
    digest: &[u8; 32],
) -> io::Result<[u8; WAL_RECORD_LEN]> {
    let entry = encode_snapshot_entry(peer_id, incarnation, slot, digest)?;
    let mut record = [0u8; WAL_RECORD_LEN];
    record[0..8].copy_from_slice(WAL_RECORD_MAGIC_V2);
    record[8..576].copy_from_slice(&entry);
    let checksum = blake3::hash(&record[..576]);
    record[576..608].copy_from_slice(checksum.as_bytes());
    Ok(record)
}

fn parse_entry(entry: &[u8]) -> io::Result<(String, u64, u64, [u8; 32])> {
    if entry.len() != SNAPSHOT_ENTRY_LEN {
        return Err(invalid_store(
            "mesh replay entry has an invalid size or reserved field",
        ));
    }
    let peer_id = decode_snapshot_peer(entry, 0)?;
    let high_watermark = u64::from_be_bytes(entry[520..528].try_into().unwrap());
    let slot = u64::from_be_bytes(entry[528..536].try_into().unwrap());
    let digest = entry[536..568].try_into().unwrap();
    Ok((peer_id, high_watermark, slot, digest))
}

fn decode_snapshot_peer(entry: &[u8], flags: u8) -> io::Result<String> {
    if entry.len() < 520
        || entry[2] != flags
        || (flags == 0 && entry[3] != 0)
        || entry[4..8].iter().any(|byte| *byte != 0)
    {
        return Err(invalid_store(
            "mesh replay peer has invalid framing or reserved bytes",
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
    Ok(peer_id)
}

fn parse_wal_record(record: &[u8]) -> io::Result<(String, Option<u64>, u64, [u8; 32])> {
    if record.len() != WAL_RECORD_LEN
        || (&record[0..8] != WAL_RECORD_MAGIC && &record[0..8] != WAL_RECORD_MAGIC_V2)
        || record[576..608] != *blake3::hash(&record[..576]).as_bytes()
    {
        return Err(invalid_store(
            "mesh replay WAL record is corrupt or unsupported",
        ));
    }
    let (peer_id, recorded_epoch_or_watermark, slot, digest) = parse_entry(&record[8..576])?;
    let v2 = &record[0..8] == WAL_RECORD_MAGIC_V2;
    if !v2 && recorded_epoch_or_watermark != slot {
        return Err(invalid_store(
            "mesh replay WAL record contains an invalid watermark",
        ));
    }
    Ok((
        peer_id,
        v2.then_some(recorded_epoch_or_watermark),
        slot,
        digest,
    ))
}

fn write_snapshot(
    file: &mut File,
    peers: &HashMap<String, PeerEquivocationState>,
    generation: u64,
) -> io::Result<()> {
    let entry_count = peers
        .values()
        .try_fold(0usize, |total, state| {
            total.checked_add(if state.legacy_hold {
                state.legacy_history.len()
            } else {
                state.replay_digests.len()
            })
        })
        .ok_or_else(|| invalid_store("mesh replay snapshot entry count overflow"))?;
    if peers.len() > MAX_TRACKED_PEERS || entry_count > MAX_SNAPSHOT_ENTRIES {
        return Err(invalid_store(
            "mesh replay snapshot exceeds its configured state bound",
        ));
    }
    let payload_len = entry_count
        .checked_mul(SNAPSHOT_ENTRY_LEN_V2)
        .ok_or_else(|| invalid_store("mesh replay snapshot payload length overflow"))?;
    let mut header = [0u8; SNAPSHOT_HEADER_LEN];
    header[0..8].copy_from_slice(SNAPSHOT_MAGIC_V2);
    header[8..12].copy_from_slice(&2u32.to_be_bytes());
    header[12..16].copy_from_slice(&(entry_count as u32).to_be_bytes());
    header[16..24].copy_from_slice(&generation.to_be_bytes());
    header[24..32].copy_from_slice(&(payload_len as u64).to_be_bytes());
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&header)?;

    let mut peer_ids: Vec<&String> = peers.keys().collect();
    peer_ids.sort_unstable();
    let mut hasher = blake3::Hasher::new();
    // Generation controls whether an older WAL is obsolete. Bind the header
    // as well as entries so corruption cannot discard newer accepted dots.
    hasher.update(&header[..32]);
    for peer_id in peer_ids {
        let state = peers.get(peer_id).expect("peer key came from map");
        if state.legacy_hold {
            if state.legacy_history.is_empty() {
                return Err(invalid_store(
                    "held mesh peer has no retained replay constraints",
                ));
            }
            for (index, dot) in state.legacy_history.iter().enumerate() {
                let peer = encode_snapshot_entry(peer_id, 0, 0, &dot.content_digest)?;
                let mut entry = [0; SNAPSHOT_ENTRY_LEN_V2];
                entry[..520].copy_from_slice(&peer[..520]);
                entry[2] = SNAPSHOT_HELD
                    | if dot.incarnation.is_some() {
                        SNAPSHOT_KNOWN_EPOCH
                    } else {
                        0
                    };
                let (kind, position) = match dot.source {
                    LegacyReplaySource::CanonicalFence(ordinal) => (1, ordinal),
                    LegacyReplaySource::LegacySnapshot(index) => (2, index),
                    LegacyReplaySource::WalCommit(offset) => (3, offset),
                };
                entry[3] = kind;
                entry[528..536].copy_from_slice(&position.to_be_bytes());
                entry[544..552].copy_from_slice(&dot.incarnation.unwrap_or(0).to_be_bytes());
                entry[552..560].copy_from_slice(&dot.slot.to_be_bytes());
                // This is only a constraint index, never an admission ordinal.
                entry[560..568].copy_from_slice(&(index as u64 + 1).to_be_bytes());
                entry[568..600].copy_from_slice(&dot.content_digest);
                hasher.update(&entry);
                file.write_all(&entry)?;
            }
            continue;
        }
        let mut fences: Vec<&ReplayFence> = state.replay_digests.values().collect();
        fences.sort_unstable_by_key(|fence| fence.ordinal);
        for fence in fences {
            let peer = encode_snapshot_entry(peer_id, 0, 0, &fence.content_digest)?;
            let mut entry = [0; SNAPSHOT_ENTRY_LEN_V2];
            entry[..520].copy_from_slice(&peer[..520]);
            for (offset, value) in [
                (520, state.sender_incarnation),
                (528, state.high_watermark),
                (536, state.insert_count),
                (544, fence.incarnation),
                (552, fence.slot),
                (560, fence.ordinal),
            ] {
                entry[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
            }
            entry[568..600].copy_from_slice(&fence.content_digest);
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
) -> io::Result<(HashMap<String, PeerEquivocationState>, u64, bool)> {
    let path = directory.join("mesh-replay.snapshot");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((HashMap::new(), 0, false))
        }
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
    let version = u32::from_be_bytes(header[8..12].try_into().unwrap());
    let entry_len = match (&header[..8], version) {
        (magic, 1) if magic == SNAPSHOT_MAGIC => SNAPSHOT_ENTRY_LEN,
        (magic, 2) if magic == SNAPSHOT_MAGIC_V2 => SNAPSHOT_ENTRY_LEN_V2,
        _ => return Err(invalid_store("mesh replay snapshot format is unsupported")),
    };
    let generation = u64::from_be_bytes(header[16..24].try_into().unwrap());
    let payload_len = u64::from_be_bytes(header[24..32].try_into().unwrap());
    let expected_len = count
        .checked_mul(entry_len)
        .ok_or_else(|| invalid_store("mesh replay snapshot entry count overflow"))?
        as u64;
    if count
        > if version == 1 {
            MAX_DURABLE_DOTS
        } else {
            MAX_SNAPSHOT_ENTRIES
        }
        || payload_len != expected_len
        || length != SNAPSHOT_HEADER_LEN as u64 + payload_len
    {
        return Err(invalid_store(
            "mesh replay snapshot header or length is invalid",
        ));
    }
    let mut peers = HashMap::new();
    let mut hasher = blake3::Hasher::new();
    if version == 2 {
        hasher.update(&header[..32]);
    }
    let mut entry_buffer = [0u8; SNAPSHOT_ENTRY_LEN_V2];
    let mut previous: Option<(String, u64)> = None;
    for entry_index in 0..count {
        let entry = &mut entry_buffer[..entry_len];
        file.read_exact(entry)?;
        hasher.update(entry);
        let flags = if version == 2 { entry[2] } else { 0 };
        if flags != 0 && flags != SNAPSHOT_HELD && flags != SNAPSHOT_HELD | SNAPSHOT_KNOWN_EPOCH {
            return Err(invalid_store(
                "mesh replay snapshot has unknown entry flags",
            ));
        }
        let peer_id = decode_snapshot_peer(entry, flags)?;
        if !peers.contains_key(&peer_id) && peers.len() >= MAX_TRACKED_PEERS {
            return Err(invalid_store("mesh replay snapshot exceeds the peer bound"));
        }
        if flags & SNAPSHOT_HELD != 0 {
            let read = |start| u64::from_be_bytes(entry[start..start + 8].try_into().unwrap());
            let index = read(560);
            let source = match (entry[3], read(528)) {
                (1, ordinal) if ordinal > 0 && flags & SNAPSHOT_KNOWN_EPOCH != 0 => {
                    LegacyReplaySource::CanonicalFence(ordinal)
                }
                (2, index) if index > 0 && index <= MAX_DURABLE_DOTS as u64 => {
                    LegacyReplaySource::LegacySnapshot(index)
                }
                (3, offset)
                    if offset >= WAL_HEADER_LEN as u64
                        && offset <= WAL_MAX_BYTES - WAL_RECORD_LEN as u64
                        && (offset - WAL_HEADER_LEN as u64)
                            .is_multiple_of(WAL_RECORD_LEN as u64) =>
                {
                    LegacyReplaySource::WalCommit(offset)
                }
                _ => {
                    return Err(invalid_store(
                        "held mesh replay constraint has invalid source provenance",
                    ))
                }
            };
            if entry[520..528]
                .iter()
                .chain(entry[536..544].iter())
                .any(|byte| *byte != 0)
                || read(552) == 0
                || (flags & SNAPSHOT_KNOWN_EPOCH == 0 && read(544) != 0)
                || previous.as_ref().is_some_and(|(peer, prior)| {
                    peer > &peer_id || (peer == &peer_id && *prior >= index)
                })
            {
                return Err(invalid_store(
                    "held mesh replay constraint has invalid metadata or ordering",
                ));
            }
            let state = peers
                .entry(peer_id.clone())
                .or_insert_with(PeerEquivocationState::default);
            if !state.replay_digests.is_empty() || index != state.legacy_history.len() as u64 + 1 {
                return Err(invalid_store(
                    "held mesh replay constraints mix with canonical state or omit an index",
                ));
            }
            state.legacy_hold = true;
            state.legacy_history.push(LegacyReplayDot {
                incarnation: (flags & SNAPSHOT_KNOWN_EPOCH != 0).then(|| read(544)),
                slot: read(552),
                content_digest: entry[568..600].try_into().unwrap(),
                source,
            });
            previous = Some((peer_id, index));
            continue;
        }
        if version == 2 && peers.get(&peer_id).is_some_and(|state| state.legacy_hold) {
            return Err(invalid_store(
                "canonical mesh replay state mixes with held constraints",
            ));
        }
        let (incarnation, high_watermark, ordinal, fence) = if version == 2 {
            let read = |start| u64::from_be_bytes(entry[start..start + 8].try_into().unwrap());
            let ordinal = read(536);
            let fence = ReplayFence {
                incarnation: read(544),
                slot: read(552),
                ordinal: read(560),
                content_digest: entry[568..600].try_into().unwrap(),
            };
            if fence.slot == 0
                || fence.ordinal == 0
                || fence.ordinal > ordinal
                || ordinal - fence.ordinal > window_size
                || fence.incarnation > read(520)
                || previous.as_ref().is_some_and(|(peer, prior)| {
                    peer > &peer_id || (peer == &peer_id && *prior >= fence.ordinal)
                })
            {
                return Err(invalid_store(
                    "mesh replay snapshot has invalid replay fence ordering or horizon",
                ));
            }
            previous = Some((peer_id.clone(), fence.ordinal));
            (read(520), read(528), ordinal, fence)
        } else {
            let (_, high_watermark, slot, digest) = parse_entry(entry)?;
            // V1 rows were sorted by slot, not by actual admission order. No
            // proof-vault frame establishes that missing chronology. Keep the
            // fences held with an explicit unknown-order marker until the
            // authoritative ownership journal can reconstruct them.
            (
                0,
                high_watermark,
                0,
                ReplayFence {
                    incarnation: 0,
                    slot,
                    ordinal: 0,
                    content_digest: digest,
                },
            )
        };
        let cutoff = high_watermark.saturating_sub(window_size);
        if high_watermark == 0
            || (fence.incarnation == incarnation && fence.slot > high_watermark)
            || (version == 1 && fence.slot < cutoff)
        {
            return Err(invalid_store(
                "mesh replay snapshot dot is outside its active window",
            ));
        }
        let state = peers
            .entry(peer_id.clone())
            .or_insert_with(PeerEquivocationState::default);
        if version == 1 {
            state.legacy_hold = true;
            state.legacy_history.push(LegacyReplayDot {
                incarnation: None,
                slot: fence.slot,
                content_digest: fence.content_digest,
                source: LegacyReplaySource::LegacySnapshot(entry_index as u64 + 1),
            });
        }
        if state.replay_digests.is_empty() {
            state.high_watermark = high_watermark;
            state.sender_incarnation = incarnation;
            state.insert_count = ordinal;
        } else if state.high_watermark != high_watermark
            || state.sender_incarnation != incarnation
            || (version == 2 && state.insert_count != ordinal)
        {
            return Err(invalid_store(
                "mesh replay snapshot has inconsistent peer watermarks",
            ));
        }
        state.insert_count = ordinal;
        if (fence.incarnation == incarnation
            && fence.slot >= cutoff
            && state
                .digests
                .insert(fence.slot, fence.content_digest)
                .is_some())
            || state
                .replay_digests
                .insert(mesh_replay_digest(&fence.content_digest), fence)
                .is_some()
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
        if version == 2 && state.legacy_hold {
            continue;
        }
        if !state.digests.contains_key(&state.high_watermark) {
            return Err(invalid_store(
                "mesh replay snapshot omits its high-watermark digest",
            ));
        }
        if version == 2
            && !state.replay_digests.values().any(|fence| {
                fence.ordinal == state.insert_count && fence.incarnation == state.sender_incarnation
            })
        {
            return Err(invalid_store(
                "mesh replay snapshot omits its last admission fence",
            ));
        }
    }
    let mut trailing = [0u8; 1];
    if file.read(&mut trailing)? != 0 || file.metadata()?.len() != length {
        return Err(invalid_store(
            "mesh replay snapshot changed while being recovered",
        ));
    }
    Ok((peers, generation, version == 1))
}

fn restore_wal_dot(
    peers: &mut HashMap<String, PeerEquivocationState>,
    peer_id: String,
    incarnation: u64,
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
    if incarnation < state.sender_incarnation {
        return Err(invalid_store(
            "mesh replay WAL contains a regressed sender incarnation",
        ));
    }
    if state.high_watermark > 0 && incarnation > state.sender_incarnation {
        state.high_watermark = 0;
        state.digests.clear();
        state.recent_messages.clear();
    }
    state.sender_incarnation = incarnation;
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
    state.high_watermark = state.high_watermark.max(slot);
    state.insert_count = state
        .insert_count
        .checked_add(1)
        .ok_or_else(|| invalid_store("mesh replay admission ordinal exhausted"))?;
    state.replay_digests.insert(
        replay_digest,
        ReplayFence {
            incarnation,
            slot,
            ordinal: state.insert_count,
            content_digest: digest,
        },
    );
    let cutoff = state.high_watermark.saturating_sub(window_size);
    state
        .digests
        .retain(|existing_slot, _| *existing_slot >= cutoff);
    let replay_cutoff = state.insert_count.saturating_sub(window_size);
    state
        .replay_digests
        .retain(|_, fence| fence.ordinal >= replay_cutoff);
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
