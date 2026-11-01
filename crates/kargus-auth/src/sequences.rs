//! Crash-consistent, target-scoped sequence allocation for Zone 3A.
//! Each reservation is synced before the caller can sign or return a token.

use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

// Authority sequence state is only 40 bytes per target before HashMap
// overhead. Keep it bounded, but materially above the PEP's larger per-target
// replay windows so ordinary process churn cannot exhaust issuance after a few
// hundred workloads.
const MAX_TARGETS: usize = 65_536;
const HEADER_LEN: usize = 64;
const RECORD_LEN: usize = 80;
const ENTRY_LEN: usize = 40;
const WAL_MAX_BYTES: u64 = 4 * 1024 * 1024;
const SNAPSHOT_MAX_BYTES: u64 = (HEADER_LEN + 2 * MAX_TARGETS * ENTRY_LEN) as u64;
const WAL_MAGIC: &[u8; 8] = b"KGSQWL01";
const RECORD_MAGIC: &[u8; 8] = b"KGSQRC01";
const TOMBSTONE_RECORD_MAGIC: &[u8; 8] = b"KGSQTM01";
const SNAPSHOT_MAGIC: &[u8; 8] = b"KGSQSN01";
const SNAPSHOT_MAGIC_V2: &[u8; 8] = b"KGSQSN02";

/// Exclusive single-writer sequence state. A corrupt store never resets to 1.
pub struct PersistentTargetSequenceStore {
    directory: PathBuf,
    _directory_fd: File,
    lock_file: File,
    wal_file: File,
    last_sequences: HashMap<[u8; 32], u64>,
    tombstones: HashMap<[u8; 32], u64>,
    generation: u64,
    poisoned: bool,
}

impl std::fmt::Debug for PersistentTargetSequenceStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistentTargetSequenceStore")
            .field("generation", &self.generation)
            .field("tracked_targets", &self.last_sequences.len())
            .field("tombstoned_targets", &self.tombstones.len())
            .field("poisoned", &self.poisoned)
            .finish()
    }
}

impl PersistentTargetSequenceStore {
    /// Opens a pre-provisioned private state directory; never creates parents.
    pub fn open(directory: impl AsRef<Path>) -> io::Result<Self> {
        let directory = directory.as_ref().to_path_buf();
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
        let directory_fd = options.open(&directory)?;
        validate_directory(&directory_fd)?;

        let lock_file = open_private(&directory.join("target-sequences.lock"), true, false)?;
        if unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "another authority process owns the sequence store",
            ));
        }

        let (mut last_sequences, mut tombstones, snapshot_generation) = load_snapshot(&directory)?;
        let mut wal_file = open_private(&directory.join("target-sequences.wal"), true, false)?;
        if wal_file.metadata()?.len() == 0 {
            write_header(&mut wal_file, snapshot_generation)?;
            wal_file.sync_all()?;
            sync_dir(&directory)?;
        }
        let wal_len = wal_file.metadata()?.len();
        if wal_len > WAL_MAX_BYTES {
            return Err(invalid("target sequence WAL exceeds its configured size"));
        }
        wal_file.seek(SeekFrom::Start(0))?;
        let mut bytes = Vec::with_capacity(wal_len as usize);
        (&mut wal_file)
            .take(WAL_MAX_BYTES + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() as u64 > WAL_MAX_BYTES {
            return Err(invalid(
                "target sequence WAL grew beyond its configured maximum while being read",
            ));
        }
        if wal_file.metadata()?.len() != bytes.len() as u64 {
            return Err(invalid("target sequence WAL changed while being recovered"));
        }
        let wal_generation = parse_header(&bytes)?;
        if wal_generation > snapshot_generation {
            return Err(invalid("target sequence WAL is newer than its snapshot"));
        }
        if wal_generation < snapshot_generation {
            // Crash after publishing snapshot but before replacing prior WAL:
            // all earlier committed reservations are already in the snapshot.
            replace_wal(&directory, snapshot_generation)?;
            wal_file = open_private(&directory.join("target-sequences.wal"), true, false)?;
            wal_file.seek(SeekFrom::End(0))?;
        } else {
            let complete_end = HEADER_LEN + ((bytes.len() - HEADER_LEN) / RECORD_LEN) * RECORD_LEN;
            for record in bytes[HEADER_LEN..complete_end].chunks_exact(RECORD_LEN) {
                match parse_wal_entry(record)? {
                    WalEntry::Allocation(key, sequence) => {
                        if tombstones.contains_key(&key) {
                            return Err(invalid(
                                "target sequence WAL contains allocation for tombstoned target",
                            ));
                        }
                        apply_recovered_sequence(&mut last_sequences, key, sequence)?;
                    }
                    WalEntry::Tombstone(key, epoch) => {
                        last_sequences.remove(&key);
                        tombstones.insert(key, epoch);
                    }
                }
            }
            if complete_end != bytes.len() {
                // An unsynced partial tail could not have authorized token issue.
                wal_file.set_len(complete_end as u64)?;
                wal_file.sync_all()?;
            }
            wal_file.seek(SeekFrom::End(0))?;
        }

        Ok(Self {
            directory,
            _directory_fd: directory_fd,
            lock_file,
            wal_file,
            last_sequences,
            tombstones,
            generation: snapshot_generation,
            poisoned: false,
        })
    }

    /// Reserves and durably commits the next sequence for the exact target key.
    /// Strictly rejects retired/tombstoned targets and refuses LRU eviction.
    pub fn allocate(&mut self, target_key: &[u8; 32]) -> io::Result<u64> {
        if self.poisoned {
            return Err(io::Error::other(
                "sequence store poisoned after uncertain persistence",
            ));
        }
        if self.tombstones.contains_key(target_key) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "cannot allocate sequence for retired/tombstoned target",
            ));
        }
        let previous = match self.last_sequences.get(target_key) {
            Some(value) => *value,
            None if self.last_sequences.len() < MAX_TARGETS => 0,
            None => {
                return Err(io::Error::other(
                    "target sequence store reached its bounded capacity",
                ))
            }
        };
        let next = previous
            .checked_add(1)
            .ok_or_else(|| invalid("target sequence exhausted"))?;
        let projected_len = self
            .wal_file
            .metadata()?
            .len()
            .saturating_add(RECORD_LEN as u64);
        if projected_len > WAL_MAX_BYTES {
            if let Err(error) = self.compact() {
                self.poisoned = true;
                return Err(error);
            }
        }
        let record = make_record(target_key, next);
        if let Err(error) = self
            .wal_file
            .write_all(&record)
            .and_then(|_| self.wal_file.sync_data())
        {
            self.poisoned = true;
            return Err(error);
        }
        self.last_sequences.insert(*target_key, next);
        Ok(next)
    }

    /// Records an auditable tombstone for a retired target process.
    /// Once tombstoned, the target cannot be re-allocated, and it becomes
    /// eligible for pruning during compaction without LRU eviction.
    pub fn record_tombstone(
        &mut self,
        target_key: &[u8; 32],
        retirement_epoch: u64,
    ) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other(
                "sequence store poisoned after uncertain persistence",
            ));
        }
        if !self.last_sequences.contains_key(target_key)
            && !self.tombstones.contains_key(target_key)
        {
            return Ok(()); // Unknown target, nothing to retire
        }
        if self.tombstones.len() >= MAX_TARGETS && !self.tombstones.contains_key(target_key) {
            return Err(io::Error::other(
                "target sequence tombstone store reached its bounded capacity",
            ));
        }
        let projected_len = self
            .wal_file
            .metadata()?
            .len()
            .saturating_add(RECORD_LEN as u64);
        if projected_len > WAL_MAX_BYTES {
            if let Err(error) = self.compact() {
                self.poisoned = true;
                return Err(error);
            }
        }
        let record = make_tombstone_record(target_key, retirement_epoch);
        if let Err(error) = self
            .wal_file
            .write_all(&record)
            .and_then(|_| self.wal_file.sync_data())
        {
            self.poisoned = true;
            return Err(error);
        }
        self.tombstones.insert(*target_key, retirement_epoch);
        Ok(())
    }

    /// Convenience alias for `record_tombstone`.
    pub fn retire_target(
        &mut self,
        target_key: &[u8; 32],
        retirement_epoch: u64,
    ) -> io::Result<()> {
        self.record_tombstone(target_key, retirement_epoch)
    }

    pub fn is_tombstoned(&self, target_key: &[u8; 32]) -> bool {
        self.tombstones.contains_key(target_key)
    }

    pub fn tombstone_count(&self) -> usize {
        self.tombstones.len()
    }

    pub fn active_target_count(&self) -> usize {
        self.last_sequences.len()
    }

    /// Compacts WAL into snapshot. Prunes tombstoned targets from active sequences
    /// while durably persisting tombstones in the snapshot to prevent re-allocation.
    pub fn compact(&mut self) -> io::Result<()> {
        let generation = self
            .generation
            .checked_add(1)
            .ok_or_else(|| invalid("sequence snapshot generation exhausted"))?;
        // Prune only tombstoned targets from active sequences during compaction.
        self.last_sequences
            .retain(|key, _| !self.tombstones.contains_key(key));

        // If tombstones exceed MAX_TARGETS, bound them by pruning oldest by retirement epoch
        if self.tombstones.len() > MAX_TARGETS {
            let mut by_epoch: Vec<_> = self.tombstones.iter().map(|(k, e)| (*k, *e)).collect();
            by_epoch.sort_unstable_by_key(|(_, e)| *e); // oldest first
            let keep_start = by_epoch.len() - MAX_TARGETS;
            self.tombstones = by_epoch[keep_start..].iter().cloned().collect();
        }

        let mut active_targets: Vec<_> = self.last_sequences.iter().collect();
        active_targets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));
        let mut tombstone_targets: Vec<_> = self.tombstones.iter().collect();
        tombstone_targets.sort_unstable_by(|(a, _), (b, _)| a.cmp(b));

        if active_targets.len() > MAX_TARGETS || tombstone_targets.len() > MAX_TARGETS {
            return Err(invalid("active or tombstone count exceeds MAX_TARGETS"));
        }

        let mut payload =
            Vec::with_capacity((active_targets.len() + tombstone_targets.len()) * ENTRY_LEN);
        for (&key, sequence) in &active_targets {
            payload.extend_from_slice(&key);
            payload.extend_from_slice(&sequence.to_be_bytes());
        }
        for (&key, epoch) in &tombstone_targets {
            payload.extend_from_slice(&key);
            payload.extend_from_slice(&epoch.to_be_bytes());
        }

        let mut header = [0u8; HEADER_LEN];
        header[0..8].copy_from_slice(SNAPSHOT_MAGIC_V2);
        header[8..16].copy_from_slice(&generation.to_be_bytes());
        header[16..24].copy_from_slice(&(active_targets.len() as u64).to_be_bytes());
        header[24..32].copy_from_slice(&(tombstone_targets.len() as u64).to_be_bytes());
        header[32..64].copy_from_slice(blake3::hash(&payload).as_bytes());

        let snapshot_next = self.directory.join("target-sequences.snapshot.next");
        let mut file = open_private(&snapshot_next, true, true)?;
        file.write_all(&header)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        fs::rename(
            &snapshot_next,
            self.directory.join("target-sequences.snapshot"),
        )?;
        sync_dir(&self.directory)?;
        replace_wal(&self.directory, generation)?;
        self.wal_file = open_private(&self.directory.join("target-sequences.wal"), true, false)?;
        self.wal_file.seek(SeekFrom::End(0))?;
        self.generation = generation;
        Ok(())
    }
}

impl Drop for PersistentTargetSequenceStore {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn validate_directory(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_dir()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "authority state directory must be service-owned and private",
        ));
    }
    Ok(())
}

fn validate_file(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.permissions().mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "authority state file must be private and owner-controlled",
        ));
    }
    Ok(())
}

fn open_private(path: &Path, create: bool, truncate: bool) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    let file = options.open(path)?;
    validate_file(&file)?;
    if truncate {
        file.set_len(0)?;
    }
    Ok(file)
}

fn sync_dir(path: &Path) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW);
    options.open(path)?.sync_all()
}

fn make_header(generation: u64) -> [u8; HEADER_LEN] {
    let mut header = [0u8; HEADER_LEN];
    header[0..8].copy_from_slice(WAL_MAGIC);
    header[8..12].copy_from_slice(&1u32.to_be_bytes());
    header[12..16].copy_from_slice(&(HEADER_LEN as u32).to_be_bytes());
    header[16..24].copy_from_slice(&generation.to_be_bytes());
    let hash = *blake3::hash(&header[..24]).as_bytes();
    header[24..56].copy_from_slice(&hash);
    header
}

fn write_header(file: &mut File, generation: u64) -> io::Result<()> {
    file.set_len(0)?;
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&make_header(generation))
}

fn parse_header(bytes: &[u8]) -> io::Result<u64> {
    if bytes.len() < HEADER_LEN
        || &bytes[0..8] != WAL_MAGIC
        || u32::from_be_bytes(bytes[8..12].try_into().unwrap()) != 1
        || u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize != HEADER_LEN
        || bytes[56..64].iter().any(|b| *b != 0)
        || &bytes[24..56] != blake3::hash(&bytes[..24]).as_bytes()
    {
        return Err(invalid(
            "target sequence WAL header is corrupt or unsupported",
        ));
    }
    Ok(u64::from_be_bytes(bytes[16..24].try_into().unwrap()))
}

enum WalEntry {
    Allocation([u8; 32], u64),
    Tombstone([u8; 32], u64),
}

fn make_record(key: &[u8; 32], sequence: u64) -> [u8; RECORD_LEN] {
    let mut record = [0u8; RECORD_LEN];
    record[0..8].copy_from_slice(RECORD_MAGIC);
    record[8..40].copy_from_slice(key);
    record[40..48].copy_from_slice(&sequence.to_be_bytes());
    let hash = *blake3::hash(&record[..48]).as_bytes();
    record[48..80].copy_from_slice(&hash);
    record
}

fn make_tombstone_record(key: &[u8; 32], retirement_epoch: u64) -> [u8; RECORD_LEN] {
    let mut record = [0u8; RECORD_LEN];
    record[0..8].copy_from_slice(TOMBSTONE_RECORD_MAGIC);
    record[8..40].copy_from_slice(key);
    record[40..48].copy_from_slice(&retirement_epoch.to_be_bytes());
    let hash = *blake3::hash(&record[..48]).as_bytes();
    record[48..80].copy_from_slice(&hash);
    record
}

fn parse_wal_entry(record: &[u8]) -> io::Result<WalEntry> {
    if record.len() != RECORD_LEN {
        return Err(invalid(
            "target sequence WAL record is corrupt or unsupported",
        ));
    }
    let magic = &record[0..8];
    if &record[48..80] != blake3::hash(&record[..48]).as_bytes() {
        return Err(invalid("target sequence WAL record checksum mismatch"));
    }
    let key: [u8; 32] = record[8..40].try_into().unwrap();
    let value = u64::from_be_bytes(record[40..48].try_into().unwrap());
    if magic == RECORD_MAGIC {
        Ok(WalEntry::Allocation(key, value))
    } else if magic == TOMBSTONE_RECORD_MAGIC {
        Ok(WalEntry::Tombstone(key, value))
    } else {
        Err(invalid(
            "target sequence WAL record magic is corrupt or unsupported",
        ))
    }
}

#[allow(dead_code)]
fn parse_record(record: &[u8]) -> io::Result<([u8; 32], u64)> {
    match parse_wal_entry(record)? {
        WalEntry::Allocation(key, seq) => Ok((key, seq)),
        WalEntry::Tombstone(key, epoch) => Ok((key, epoch)),
    }
}

fn apply_recovered_sequence(
    state: &mut HashMap<[u8; 32], u64>,
    key: [u8; 32],
    sequence: u64,
) -> io::Result<()> {
    let previous = match state.get(&key) {
        Some(value) => *value,
        None if state.len() < MAX_TARGETS => 0,
        None => return Err(invalid("sequence WAL exceeds target bound")),
    };
    if sequence
        != previous
            .checked_add(1)
            .ok_or_else(|| invalid("target sequence exhausted"))?
    {
        return Err(invalid(
            "target sequence WAL contains a gap, regression, or duplicate",
        ));
    }
    state.insert(key, sequence);
    Ok(())
}

// Active sequence high-water marks, retired target high-water marks, snapshot generation.
// A type alias preserves the existing tuple representation and persistence contract.
type LoadedSequenceSnapshot = (HashMap<[u8; 32], u64>, HashMap<[u8; 32], u64>, u64);

fn load_snapshot(directory: &Path) -> io::Result<LoadedSequenceSnapshot> {
    let path = directory.join("target-sequences.snapshot");
    let mut file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(&path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok((HashMap::new(), HashMap::new(), 0))
        }
        Err(error) => return Err(error),
    };
    validate_file(&file)?;
    let length = file.metadata()?.len();
    if length < HEADER_LEN as u64 || length > SNAPSHOT_MAX_BYTES {
        return Err(invalid("sequence snapshot is outside size bounds"));
    }
    let mut bytes = Vec::with_capacity(length as usize);
    (&mut file)
        .take(SNAPSHOT_MAX_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 != length || file.metadata()?.len() != length {
        return Err(invalid("sequence snapshot changed while being read"));
    }
    let magic = &bytes[0..8];
    let payload = &bytes[HEADER_LEN..];

    if magic == SNAPSHOT_MAGIC_V2 {
        let generation = u64::from_be_bytes(bytes[8..16].try_into().unwrap());
        let active_count = u64::from_be_bytes(bytes[16..24].try_into().unwrap()) as usize;
        let tombstone_count = u64::from_be_bytes(bytes[24..32].try_into().unwrap()) as usize;
        let total_count = active_count
            .checked_add(tombstone_count)
            .ok_or_else(|| invalid("overflow in snapshot target count"))?;
        let expected_payload_len = total_count
            .checked_mul(ENTRY_LEN)
            .ok_or_else(|| invalid("overflow in snapshot payload calculation"))?;

        if active_count > MAX_TARGETS
            || tombstone_count > MAX_TARGETS
            || payload.len() != expected_payload_len
            || &bytes[32..64] != blake3::hash(payload).as_bytes()
        {
            return Err(invalid("sequence snapshot header or checksum is invalid"));
        }

        let mut active_state = HashMap::with_capacity(active_count);
        let active_payload_len = active_count * ENTRY_LEN;
        for entry in payload[..active_payload_len].chunks_exact(ENTRY_LEN) {
            let key: [u8; 32] = entry[..32].try_into().unwrap();
            let sequence = u64::from_be_bytes(entry[32..40].try_into().unwrap());
            if sequence == 0 || active_state.insert(key, sequence).is_some() {
                return Err(invalid("zero or duplicate sequence snapshot entry"));
            }
        }

        let mut tombstone_state = HashMap::with_capacity(tombstone_count);
        for entry in payload[active_payload_len..].chunks_exact(ENTRY_LEN) {
            let key: [u8; 32] = entry[..32].try_into().unwrap();
            let epoch = u64::from_be_bytes(entry[32..40].try_into().unwrap());
            if active_state.contains_key(&key) || tombstone_state.insert(key, epoch).is_some() {
                return Err(invalid("conflicting or duplicate tombstone snapshot entry"));
            }
        }

        Ok((active_state, tombstone_state, generation))
    } else if magic == SNAPSHOT_MAGIC {
        let version = u32::from_be_bytes(bytes[8..12].try_into().unwrap());
        let count = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
        let generation = u64::from_be_bytes(bytes[16..24].try_into().unwrap());
        let payload_len = u64::from_be_bytes(bytes[24..32].try_into().unwrap());
        if version != 1
            || count > MAX_TARGETS
            || payload_len != payload.len() as u64
            || payload.len() != count * ENTRY_LEN
            || &bytes[32..64] != blake3::hash(payload).as_bytes()
        {
            return Err(invalid(
                "legacy sequence snapshot header or checksum is invalid",
            ));
        }
        let mut active_state = HashMap::with_capacity(count);
        for entry in payload.chunks_exact(ENTRY_LEN) {
            let key: [u8; 32] = entry[..32].try_into().unwrap();
            let sequence = u64::from_be_bytes(entry[32..40].try_into().unwrap());
            if sequence == 0 || active_state.insert(key, sequence).is_some() {
                return Err(invalid("zero or duplicate sequence snapshot entry"));
            }
        }
        Ok((active_state, HashMap::new(), generation))
    } else {
        Err(invalid("unsupported sequence snapshot magic"))
    }
}

fn replace_wal(directory: &Path, generation: u64) -> io::Result<()> {
    let path = directory.join("target-sequences.wal.next");
    let mut next = open_private(&path, true, true)?;
    write_header(&mut next, generation)?;
    next.sync_all()?;
    fs::rename(&path, directory.join("target-sequences.wal"))?;
    sync_dir(directory)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn create_test_store() -> (PersistentTargetSequenceStore, PathBuf) {
        let unique_id = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let test_dir = std::env::temp_dir().join(format!("kargus_seq_test_{}", unique_id));
        fs::create_dir_all(&test_dir).unwrap();
        let mut perms = fs::metadata(&test_dir).unwrap().permissions();
        perms.set_mode(0o700);
        fs::set_permissions(&test_dir, perms).unwrap();

        let store = PersistentTargetSequenceStore::open(&test_dir).unwrap();
        (store, test_dir)
    }

    #[test]
    fn test_record_tombstone_capacity_bound() {
        let (mut store, test_dir) = create_test_store();

        // Populate store up to MAX_TARGETS tombstones
        for i in 0..MAX_TARGETS {
            let mut key = [0u8; 32];
            key[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            store.tombstones.insert(key, i as u64);
        }
        assert_eq!(store.tombstone_count(), MAX_TARGETS);

        // An unknown target is a no-op
        let unknown_key = [0xFF; 32];
        assert!(store.record_tombstone(&unknown_key, 100).is_ok());
        assert_eq!(store.tombstone_count(), MAX_TARGETS);

        // A target present in last_sequences cannot be retired if tombstones are at MAX_TARGETS
        let active_key = [0xAA; 32];
        store.last_sequences.insert(active_key, 1);
        let res = store.record_tombstone(&active_key, 200);
        assert!(res.is_err());
        assert_eq!(
            res.unwrap_err().to_string(),
            "target sequence tombstone store reached its bounded capacity"
        );

        let _ = fs::remove_dir_all(test_dir);
    }

    #[test]
    fn test_compact_prunes_tombstones_exceeding_max_targets() {
        let (mut store, test_dir) = create_test_store();

        // Populate store with MAX_TARGETS + 5 tombstones
        for i in 0..(MAX_TARGETS + 5) {
            let mut key = [0u8; 32];
            key[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            // Epoch is i + 1, so earlier i are older
            store.tombstones.insert(key, (i as u64) + 1);
        }
        assert_eq!(store.tombstone_count(), MAX_TARGETS + 5);

        // Compact should prune down to MAX_TARGETS
        store.compact().unwrap();
        assert_eq!(store.tombstone_count(), MAX_TARGETS);

        // Verify the 5 oldest epochs (1..=5) were pruned
        for i in 0..5 {
            let mut key = [0u8; 32];
            key[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            assert!(!store.is_tombstoned(&key));
        }

        // Drop store so lock is released, then reopen from disk
        drop(store);
        let reopened = PersistentTargetSequenceStore::open(&test_dir).unwrap();
        assert_eq!(reopened.tombstone_count(), MAX_TARGETS);

        let _ = fs::remove_dir_all(test_dir);
    }

    #[test]
    fn test_compact_at_max_targets_boundary() {
        let (mut store, test_dir) = create_test_store();

        // Populate store with exactly MAX_TARGETS tombstones
        for i in 0..MAX_TARGETS {
            let mut key = [0u8; 32];
            key[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            store.tombstones.insert(key, (i as u64) + 1);
        }
        assert_eq!(store.tombstone_count(), MAX_TARGETS);

        store.compact().unwrap();
        assert_eq!(store.tombstone_count(), MAX_TARGETS);

        drop(store);
        let reopened = PersistentTargetSequenceStore::open(&test_dir).unwrap();
        assert_eq!(reopened.tombstone_count(), MAX_TARGETS);

        let _ = fs::remove_dir_all(test_dir);
    }
}
