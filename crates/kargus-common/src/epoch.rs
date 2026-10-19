//! # epoch.rs
//! Persistent Monotonic Epoch State Machine and Dual-Slot Ping-Pong Storage.
//! Conforms to Problem 6 §3.9 (P6.2-01..12), Problem 11 (INV-P11-09), and REQ-FAIL-002.

use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;

/// IEEE 802.3 CRC32 Lookup Table (Precomputed at compile time).
const CRC32_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u32;
        let mut j = 0;
        while j < 8 {
            if (c & 1) != 0 {
                c = 0xEDB8_8320 ^ (c >> 1);
            } else {
                c = c >> 1;
            }
            j += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
};

/// Computes IEEE 802.3 CRC32 checksum in pure Rust without external dependencies.
#[inline]
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &byte in data {
        let idx = ((crc ^ (byte as u32)) & 0xFF) as usize;
        crc = CRC32_TABLE[idx] ^ (crc >> 8);
    }
    !crc
}

/// A 24-byte persistent epoch slot.
/// Two slots (Slot A at offset 0, Slot B at offset 24) are used in a ping-pong
/// scheme to survive torn writes, power cuts, and process crashes (P6.2-06, INV-P11-09).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochSlot {
    pub generation: u64,
    pub epoch: u64,
    pub crc32: u32,
    pub _pad: u32,
}

impl EpochSlot {
    pub const SIZE: usize = 24;

    pub fn new(generation: u64, epoch: u64) -> Self {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&generation.to_le_bytes());
        buf[8..16].copy_from_slice(&epoch.to_le_bytes());
        let crc = crc32_ieee(&buf);
        Self {
            generation,
            epoch,
            crc32: crc,
            _pad: 0,
        }
    }

    pub fn from_bytes(bytes: &[u8; Self::SIZE]) -> Self {
        Self {
            generation: u64::from_le_bytes(bytes[0..8].try_into().unwrap()),
            epoch: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            crc32: u32::from_le_bytes(bytes[16..20].try_into().unwrap()),
            _pad: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
        }
    }

    pub fn to_bytes(&self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        buf[16..20].copy_from_slice(&self.crc32.to_le_bytes());
        buf[20..24].copy_from_slice(&self._pad.to_le_bytes());
        buf
    }

    pub fn verify(&self) -> bool {
        let mut buf = [0u8; 16];
        buf[0..8].copy_from_slice(&self.generation.to_le_bytes());
        buf[8..16].copy_from_slice(&self.epoch.to_le_bytes());
        crc32_ieee(&buf) == self.crc32
    }
}

/// Durable, atomic, lock-protected epoch store using dual-slot ping-pong storage.
#[derive(Debug)]
pub struct PersistentEpochStore {
    file: File,
    current_epoch: u64,
    current_generation: u64,
    active_slot: usize,
}

impl PersistentEpochStore {
    /// Opens or creates the persistent epoch store at `path`, acquires exclusive flock,
    /// selects the highest valid generation slot, advances epoch monotonically,
    /// and flushes to disk.
    pub fn initialize<P: AsRef<Path>>(path: P) -> Result<Self, std::io::Error> {
        let path_ref = path.as_ref();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path_ref)?;

        // The epoch is security state. Never accept a symlink, a shared file,
        // a hard-linked alias, or a file owned by another principal. Parent
        // directories are provisioned by the service manager, not created here.
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.nlink() != 1
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.len() > (EpochSlot::SIZE * 2) as u64
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "epoch store must be a private, owner-controlled regular file of at most 48 bytes",
            ));
        }

        // Acquire exclusive kernel lock to prevent concurrent daemon races (P6.2-06)
        let fd = file.as_raw_fd();
        unsafe {
            if libc::flock(fd, libc::LOCK_EX) != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }

        let mut buf = [0u8; EpochSlot::SIZE * 2];
        let mut bytes_read = 0;
        while bytes_read < buf.len() {
            match file.read(&mut buf[bytes_read..]) {
                Ok(0) => break,
                Ok(n) => bytes_read += n,
                Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }

        let (slot_a, slot_b) = if bytes_read >= EpochSlot::SIZE * 2 {
            let mut a_bytes = [0u8; EpochSlot::SIZE];
            let mut b_bytes = [0u8; EpochSlot::SIZE];
            a_bytes.copy_from_slice(&buf[0..EpochSlot::SIZE]);
            b_bytes.copy_from_slice(&buf[EpochSlot::SIZE..EpochSlot::SIZE * 2]);
            (
                Some(EpochSlot::from_bytes(&a_bytes)),
                Some(EpochSlot::from_bytes(&b_bytes)),
            )
        } else if bytes_read >= EpochSlot::SIZE {
            let mut a_bytes = [0u8; EpochSlot::SIZE];
            a_bytes.copy_from_slice(&buf[0..EpochSlot::SIZE]);
            (Some(EpochSlot::from_bytes(&a_bytes)), None)
        } else {
            (None, None)
        };

        let valid_a = slot_a.filter(|s| s.verify());
        let valid_b = slot_b.filter(|s| s.verify());

        // Select active slot based on highest valid generation, or fail closed
        let (active_slot, active_gen, prev_epoch) = match (valid_a, valid_b) {
            (Some(a), Some(b)) => {
                if a.generation >= b.generation {
                    (0, a.generation, a.epoch)
                } else {
                    (1, b.generation, b.epoch)
                }
            }
            (Some(a), None) => (0, a.generation, a.epoch),
            (None, Some(b)) => (1, b.generation, b.epoch),
            (None, None) => {
                if bytes_read > 0 {
                    // Enforce Theorem 11.2 & INV-P11-09: Fail closed on unrecoverable corruption
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "FATAL: Both epoch ping-pong slots corrupt; refusing to resurrect authority",
                    ));
                }
                // Brand new store initialization: virtual previous state is (slot 1, gen 0, epoch 0)
                // so first write will go to slot 0 with gen 1, epoch 1.
                (1, 0, 0)
            }
        };

        let next_slot = if active_slot == 0 { 1 } else { 0 };
        let next_gen = active_gen
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("Epoch generation counter overflow"))?;
        let next_epoch = prev_epoch
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("Monotonic epoch counter overflow"))?;

        let new_record = EpochSlot::new(next_gen, next_epoch);
        let target_offset = (next_slot * EpochSlot::SIZE) as u64;

        file.seek(SeekFrom::Start(target_offset))?;
        file.write_all(&new_record.to_bytes())?;
        file.sync_data()?;

        Ok(Self {
            file,
            current_epoch: next_epoch,
            current_generation: next_gen,
            active_slot: next_slot,
        })
    }

    /// Manually bumps the monotonic epoch (e.g. upon detecting partition recovery or manual restart).
    pub fn bump_epoch(&mut self) -> Result<u64, std::io::Error> {
        let next_slot = if self.active_slot == 0 { 1 } else { 0 };
        let next_gen = self
            .current_generation
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("Epoch generation counter overflow"))?;
        let next_epoch = self
            .current_epoch
            .checked_add(1)
            .ok_or_else(|| std::io::Error::other("Monotonic epoch counter overflow"))?;

        let new_record = EpochSlot::new(next_gen, next_epoch);
        let target_offset = (next_slot * EpochSlot::SIZE) as u64;

        self.file.seek(SeekFrom::Start(target_offset))?;
        self.file.write_all(&new_record.to_bytes())?;
        self.file.sync_data()?;

        self.current_epoch = next_epoch;
        self.current_generation = next_gen;
        self.active_slot = next_slot;

        Ok(next_epoch)
    }

    #[inline(always)]
    pub fn current_epoch(&self) -> u64 {
        self.current_epoch
    }

    #[inline(always)]
    pub fn current_generation(&self) -> u64 {
        self.current_generation
    }

    #[inline(always)]
    pub fn active_slot(&self) -> usize {
        self.active_slot
    }
}

impl Drop for PersistentEpochStore {
    fn drop(&mut self) {
        let fd = self.file.as_raw_fd();
        unsafe {
            libc::flock(fd, libc::LOCK_UN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_crc32_ieee_known_vector() {
        // Standard IEEE 802.3 test vector
        let data = b"123456789";
        assert_eq!(crc32_ieee(data), 0xCBF43926);
    }

    #[test]
    fn test_epoch_slot_roundtrip_and_verify() {
        let slot = EpochSlot::new(42, 100);
        assert!(slot.verify());

        let bytes = slot.to_bytes();
        let parsed = EpochSlot::from_bytes(&bytes);
        assert_eq!(slot, parsed);
        assert!(parsed.verify());

        // Tamper with generation
        let mut corrupted_bytes = bytes;
        corrupted_bytes[0] ^= 0xFF;
        let corrupted_slot = EpochSlot::from_bytes(&corrupted_bytes);
        assert!(!corrupted_slot.verify());
    }

    #[test]
    fn test_persistent_epoch_store_lifecycle() {
        let tmp_dir = std::env::temp_dir();
        let path = tmp_dir.join(format!(
            "kargus_test_epoch_{}.state",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        // 1. Initial boot: should start at epoch 1, gen 1 in Slot 0
        {
            let store = PersistentEpochStore::initialize(&path).expect("initialize failed");
            assert_eq!(store.current_epoch(), 1);
            assert_eq!(store.current_generation(), 1);
            assert_eq!(store.active_slot(), 0);
        }

        // 2. Restart / re-initialize: should advance to epoch 2, gen 2 in Slot 1 (ping-pong)
        {
            let store = PersistentEpochStore::initialize(&path).expect("restart initialize failed");
            assert_eq!(store.current_epoch(), 2);
            assert_eq!(store.current_generation(), 2);
            assert_eq!(store.active_slot(), 1);
        }

        // 3. Restart again: should advance to epoch 3, gen 3 in Slot 0
        {
            let mut store =
                PersistentEpochStore::initialize(&path).expect("restart 3 initialize failed");
            assert_eq!(store.current_epoch(), 3);
            assert_eq!(store.current_generation(), 3);
            assert_eq!(store.active_slot(), 0);

            // Manual bump while running
            let bumped = store.bump_epoch().expect("bump failed");
            assert_eq!(bumped, 4);
            assert_eq!(store.current_epoch(), 4);
            assert_eq!(store.current_generation(), 4);
            assert_eq!(store.active_slot(), 1);
        }

        // 4. Simulate crash with torn write on Slot 1: corrupt Slot 1
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let buf = [0xFFu8; EpochSlot::SIZE];
            file.seek(SeekFrom::Start(EpochSlot::SIZE as u64)).unwrap();
            file.write_all(&buf).unwrap();
            file.sync_all().unwrap();
        }

        // Recovery: Slot 0 was at gen 3, epoch 3. Corrupt Slot 1 is ignored. Next epoch should be 4, gen 4 in Slot 1.
        {
            let store = PersistentEpochStore::initialize(&path).expect("recovery failed");
            assert_eq!(store.current_epoch(), 4);
            assert_eq!(store.current_generation(), 4);
            assert_eq!(store.active_slot(), 1);
        }

        // 5. Simulate total corruption of both slots: fail-closed per INV-P11-09
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .unwrap();
            let buf = [0xFFu8; EpochSlot::SIZE * 2];
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&buf).unwrap();
            file.sync_all().unwrap();

            let err = PersistentEpochStore::initialize(&path);
            assert!(err.is_err(), "Must fail closed when both slots corrupted");
        }

        let _ = std::fs::remove_file(path);
    }
}
