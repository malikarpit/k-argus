//! # kargus-common
//! Shared FFI types and data structures between kernel (Zone 0) and userspace (Zone 1).
//! Conforms to ADR-0004, ADR-0017, and SPEC-OP-01.

pub const KARGUS_EVENT_MAGIC: u32 = 0x4B415247; // "KARG" in ASCII
pub const KARGUS_EVENT_EXEC: u32 = 1;
pub const KARGUS_EVENT_CONNECT: u32 = 2;
pub const KARGUS_EVENT_FILE: u32 = 3;

pub const KARGUS_EXEC_FLAG_FILELESS: u32 = 1 << 0;
pub const KARGUS_EXEC_FLAG_PATH_TRUNCATED: u32 = 1 << 1;
pub const KARGUS_EXEC_FLAG_INTERPRETER: u32 = 1 << 2;
pub const KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN: u32 = 1 << 3;

pub const KARGUS_MAX_PATH_LEN: usize = 512;

/// Error types for zero-copy deserialization of in-kernel records
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordParseError {
    BufferTooShort,
    MisalignedPointer,
    InvalidMagic(u32),
}

impl std::fmt::Display for RecordParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BufferTooShort => write!(
                f,
                "buffer too short for KargusEventRecord (expected 640 bytes)"
            ),
            Self::MisalignedPointer => write!(f, "misaligned pointer (expected 8-byte alignment)"),
            Self::InvalidMagic(m) => {
                write!(f, "invalid record magic: 0x{:08X} (expected 0x4B415247)", m)
            }
        }
    }
}

impl std::error::Error for RecordParseError {}

/// Canonical 5-tuple process anchor (ADR-0017).
/// Total Size: Exactly 56 bytes, 8-byte aligned.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct CanonicalProcessAnchor {
    pub host_boot_uuid: [u8; 16],
    pub cgroup_uuid: [u8; 16],
    pub pidfd_birth_nsec: u64,
    pub host_pid: u32,
    pub reserved0: u32,
    pub mnt_ns_id: u64,
}

impl Default for CanonicalProcessAnchor {
    fn default() -> Self {
        Self::empty()
    }
}

impl CanonicalProcessAnchor {
    pub const fn empty() -> Self {
        Self {
            host_boot_uuid: [0u8; 16],
            cgroup_uuid: [0u8; 16],
            pidfd_birth_nsec: 0,
            host_pid: 0,
            reserved0: 0,
            mnt_ns_id: 0,
        }
    }
}

/// In-kernel ring buffer event record (640 bytes, natural 8-byte alignment, 64-byte cache line bounds).
/// Matches `struct kargus_event_record` in `kargus_bpf_common.h`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KargusEventRecord {
    pub magic: u32,
    pub event_type: u32,
    pub timestamp_ns: u64,
    pub sequence: u64,
    pub payload_len: u32,
    pub dropped_counter: u32,
    pub ppid: u32,
    pub uid: u32,
    pub gid: u32,
    pub flags: u32,
    pub comm: [u8; 16],
    pub anchor: CanonicalProcessAnchor,
    pub observe_time_ns: u64,
    pub payload: [u8; KARGUS_MAX_PATH_LEN],
}

impl Default for KargusEventRecord {
    fn default() -> Self {
        Self {
            magic: KARGUS_EVENT_MAGIC,
            event_type: KARGUS_EVENT_EXEC,
            timestamp_ns: 0,
            sequence: 0,
            payload_len: 0,
            dropped_counter: 0,
            ppid: 0,
            uid: 0,
            gid: 0,
            flags: 0,
            comm: [0u8; 16],
            anchor: CanonicalProcessAnchor::empty(),
            observe_time_ns: 0,
            payload: [0u8; KARGUS_MAX_PATH_LEN],
        }
    }
}

impl KargusEventRecord {
    /// Safely parses an in-kernel event record from a raw ring buffer byte slice.
    /// Guarantees:
    /// 1. Length >= 640 bytes
    /// 2. Memory alignment is naturally 8-byte aligned (eliminates UB)
    /// 3. Validates KARGUS_EVENT_MAGIC
    pub fn from_bytes(bytes: &[u8]) -> Result<&Self, RecordParseError> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return Err(RecordParseError::BufferTooShort);
        }
        let ptr = bytes.as_ptr();
        if !(ptr as usize).is_multiple_of(std::mem::align_of::<Self>()) {
            return Err(RecordParseError::MisalignedPointer);
        }
        let record = unsafe { &*(ptr as *const Self) };
        if record.magic != KARGUS_EVENT_MAGIC {
            return Err(RecordParseError::InvalidMagic(record.magic));
        }
        Ok(record)
    }

    /// Returns the executable path as a UTF-8 string slice, bounded by payload_len and null termination.
    pub fn path_str(&self) -> Result<&str, std::str::Utf8Error> {
        let max_len = (self.payload_len as usize).min(KARGUS_MAX_PATH_LEN);
        let slice = &self.payload[..max_len];
        let len = slice.iter().position(|&b| b == 0).unwrap_or(max_len);
        std::str::from_utf8(&slice[..len])
    }

    /// Returns the task command name as a UTF-8 string slice.
    pub fn comm_str(&self) -> &str {
        let len = self
            .comm
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.comm.len());
        std::str::from_utf8(&self.comm[..len]).unwrap_or("<invalid-utf8>")
    }
}

// Compile-time static assertions matching C _Static_assert
const _: () = {
    assert!(std::mem::size_of::<CanonicalProcessAnchor>() == 56);
    assert!(std::mem::align_of::<CanonicalProcessAnchor>() == 8);
    assert!(std::mem::size_of::<KargusEventRecord>() == 640);
    assert!(std::mem::align_of::<KargusEventRecord>() == 8);
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_anchor_size_and_alignment() {
        assert_eq!(std::mem::size_of::<CanonicalProcessAnchor>(), 56);
        assert_eq!(std::mem::align_of::<CanonicalProcessAnchor>(), 8);
    }

    #[test]
    fn test_record_size_and_alignment() {
        assert_eq!(std::mem::size_of::<KargusEventRecord>(), 640);
        assert_eq!(std::mem::align_of::<KargusEventRecord>(), 8);
    }

    #[test]
    fn test_path_string_extraction() {
        let mut record = KargusEventRecord::default();
        let path = b"/usr/bin/curl\0";
        record.payload[..path.len()].copy_from_slice(path);
        record.payload_len = path.len() as u32;

        assert_eq!(record.path_str().unwrap(), "/usr/bin/curl");
    }

    #[test]
    fn test_comm_string_extraction() {
        let mut record = KargusEventRecord::default();
        let comm = b"curl\0";
        record.comm[..comm.len()].copy_from_slice(comm);

        assert_eq!(record.comm_str(), "curl");
    }

    #[test]
    fn test_parse_uuid_to_bytes() {
        let valid_uuid = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
        let parsed = parse_uuid_to_bytes(valid_uuid);
        assert!(parsed.is_some());
        let bytes = parsed.unwrap();
        assert_eq!(bytes[0], 0xa1);
        assert_eq!(bytes[1], 0xb2);
        assert_eq!(bytes[15], 0x5d);

        assert!(parse_uuid_to_bytes("invalid-uuid-too-short").is_none());
        assert!(parse_uuid_to_bytes("a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5g").is_none());
    }

    #[test]
    fn test_cgroup_uuid_roundtrip() {
        let orig_uuid = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d";
        let parsed = parse_cgroup_uuid(orig_uuid).expect("Should parse valid cgroup UUID");
        let formatted = format_cgroup_uuid(&parsed);
        assert_eq!(formatted, orig_uuid);
    }
}

// Re-export generated protobuf contracts (ADR-0004, Phase ENG-09)
pub mod proto {
    include!(concat!(env!("OUT_DIR"), "/kargus.v1.rs"));
}
pub use proto::*;

// Phase ENG-10: Typed Containment ISA, Risk Tiers, and Action Contracts
pub mod enforcement;
pub use enforcement::*;

// Phase ENG-11: Distributed Failure Behavior, Epoch State Machine, Deduplication & History Ledger
pub mod epoch;
pub use epoch::{crc32_ieee, EpochSlot, PersistentEpochStore};

pub mod dedup;
pub use dedup::{
    DeduplicationError, PerSenderDeduplicator, SlidingBitmaskDeduplicator, DEDUP_WINDOW_BITS,
    DEDUP_WINDOW_WORDS, MAX_FORWARD_WINDOW, MAX_TRACKED_SENDERS,
};

pub mod history;
pub use history::{bytes_to_hex, sha256_bytes, HistoryLedgerRecorder, HistoryRecord};

/// Helper function to parse 36-character RFC 4122 UUID strings into 16-byte canonical arrays
/// with ZERO heap allocation (INV-AUTH-21, O(1) time and memory, Safeguard 5).
pub fn parse_uuid_to_bytes(uuid_str: &str) -> Option<[u8; 16]> {
    let mut bytes = [0u8; 16];
    let mut nibble_idx = 0;
    for &b in uuid_str.as_bytes() {
        if b == b'-' {
            continue;
        }
        let val = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            _ => return None,
        };
        if nibble_idx >= 32 {
            return None;
        }
        if nibble_idx % 2 == 0 {
            bytes[nibble_idx / 2] = val << 4;
        } else {
            bytes[nibble_idx / 2] |= val;
        }
        nibble_idx += 1;
    }
    if nibble_idx != 32 {
        return None;
    }
    Some(bytes)
}

/// Canonical cgroup identity type (ADR-0017, FIX-005).
/// Linux cgroup-v2 kernel identity. It is the cgroup directory inode ID used
/// by BPF cgroup maps; it is not an RFC 4122 UUID.
pub type CgroupId = u64;

/// Decodes the first eight bytes emitted by the in-kernel record. The kernel
/// and userspace run on the same host ABI, so native-endian preserves the BPF
/// helper's `u64` value exactly.
pub fn cgroup_id_from_raw(raw: &[u8; 16]) -> CgroupId {
    let mut bytes = [0u8; 8];
    bytes.copy_from_slice(&raw[..8]);
    u64::from_ne_bytes(bytes)
}

pub fn parse_cgroup_id(value: &str) -> Option<CgroupId> {
    value.parse::<u64>().ok().filter(|id| *id != 0)
}

/// Derives a stable, domain-separated key for the full ADR-0017 process anchor.
/// Authority-side sequence allocation and target-side replay must use this one
/// implementation so neither side can accidentally omit an identity field.
pub fn process_anchor_replay_key(
    boot_uuid: &[u8; 16],
    cgroup_id: CgroupId,
    pidfd_birth_nsec: u64,
    host_pid: u32,
    mnt_ns_id: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("K-ARGUS ADR-0017 target identity v2");
    hasher.update(boot_uuid);
    hasher.update(&cgroup_id.to_be_bytes());
    hasher.update(&pidfd_birth_nsec.to_be_bytes());
    hasher.update(&host_pid.to_be_bytes());
    hasher.update(&mnt_ns_id.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Compatibility alias retained only for wire-schema migration. New code must
/// use `CgroupId` rather than treating a numeric kernel identity as a UUID.
pub type CgroupUuid = [u8; 16];

/// Formats a 16-byte array into a standard RFC 4122 UUID string.
pub fn format_cgroup_uuid(b: &[u8; 16]) -> String {
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]
    )
}

/// Parses an RFC 4122 UUID string into a 16-byte canonical array (ADR-0017, FIX-005).
pub fn parse_cgroup_uuid(s: &str) -> Option<CgroupUuid> {
    parse_uuid_to_bytes(s)
}

pub mod clock;
pub use clock::{
    init_clock_anchor, monotonic_now_ns, monotonic_to_wall_ns, try_boottime_now_ns,
    try_monotonic_now_ns, try_wall_clock_now_ns, wall_clock_now_ns, wall_clock_offset_ns,
    ClockAssessment, ClockQualityAssessor, ClockSyncState, MockClockQualityAssessor,
    SystemClockQualityAssessor, TargetChallenge,
};

pub mod cgroup_resolver;
pub use cgroup_resolver::{CgroupDescriptorResolver, PinnedCgroupHandle};
