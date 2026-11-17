//! # kargus-common
//! Shared FFI types and data structures between kernel (Zone 0) and userspace (Zone 1).
//! Conforms to ADR-0004, ADR-0017, and SPEC-OP-01.

pub const KARGUS_BPF_ABI_VERSION: u32 = 2;
pub const KARGUS_EVENT_MAGIC: u32 = 0x4B415247; // "KARG" in ASCII
pub const KARGUS_EVENT_EXEC: u32 = 1;
pub const KARGUS_EVENT_CONNECT: u32 = 2;
pub const KARGUS_EVENT_FILE: u32 = 3;
pub const KARGUS_EVENT_LIFECYCLE: u32 = 4;
pub const KARGUS_EVENT_MMAP: u32 = 5;

pub const KARGUS_EXEC_FLAG_FILELESS: u32 = 1 << 0;
pub const KARGUS_EXEC_FLAG_PATH_TRUNCATED: u32 = 1 << 1;
pub const KARGUS_EXEC_FLAG_INTERPRETER: u32 = 1 << 2;
pub const KARGUS_EXEC_FLAG_ANCESTOR_UNCERTAIN: u32 = 1 << 3;
pub const KARGUS_EXEC_FLAG_ATTEMPT: u32 = 1 << 4;
pub const KARGUS_EXEC_FLAG_COMMITTED: u32 = 1 << 5;
pub const KARGUS_EXEC_FLAG_NONTERMINATED: u32 = 1 << 6;
pub const KARGUS_EXEC_FLAG_FAILED: u32 = 1 << 7;

/* Connect Specific Flags (Phase C05, ADR-0004) */
pub const KARGUS_CONNECT_FLAG_TRUNCATED: u32 = 1 << 0;
pub const KARGUS_CONNECT_FLAG_NON_IP: u32 = 1 << 1;
pub const KARGUS_CONNECT_FLAG_UNSPEC: u32 = 1 << 2;
pub const KARGUS_CONNECT_FLAG_ZERO_ENDPOINT: u32 = 1 << 3;

/* File Specific Flags (Phase C05, ADR-0004) */
pub const KARGUS_FILE_FLAG_PATH_TRUNCATED: u32 = 1 << 0;
pub const KARGUS_FILE_FLAG_DELETED: u32 = 1 << 1;
pub const KARGUS_FILE_FLAG_ANONYMOUS: u32 = 1 << 2;
pub const KARGUS_FILE_FLAG_DIRECTORY: u32 = 1 << 3;
pub const KARGUS_FILE_FLAG_WRITE_INTENT: u32 = 1 << 4;

/* Lifecycle Specific Subtypes (Phase C05, ADR-0004) */
pub const KARGUS_LIFECYCLE_FORK: u32 = 1;
pub const KARGUS_LIFECYCLE_EXIT: u32 = 2;
pub const KARGUS_LIFECYCLE_CRED: u32 = 3;

/* Mmap Specific Flags (Phase 2, W^X and in-memory execution defense) */
pub const KARGUS_MMAP_FLAG_WX_VIOLATION: u32 = 1 << 0;
pub const KARGUS_MMAP_FLAG_FILELESS: u32 = 1 << 1;
pub const KARGUS_MMAP_FLAG_PATH_TRUNCATED: u32 = 1 << 2;
pub const KARGUS_MMAP_FLAG_RANGE_UNAVAILABLE: u32 = 1 << 3;

pub const KARGUS_MAX_PATH_LEN: usize = 512;
pub const KARGUS_EVENT_RECORD_SIZE: usize = 640;
pub const KARGUS_PROCESS_ANCHOR_SIZE: usize = 56;

/// Raw in-kernel socket connect payload (512 bytes, natural 8-byte alignment).
/// Corresponds to `struct kargus_connect_payload_raw` in `kargus_bpf_common.h`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KargusConnectPayloadRaw {
    pub family: u16,
    pub dport: u16,
    pub addrlen: u32,
    pub connect_flags: u32,
    pub protocol: u32,
    pub dst_ip: [u8; 16],
    pub unix_path: [u8; 108],
    pub _reserved: [u8; 372],
}

impl Default for KargusConnectPayloadRaw {
    fn default() -> Self {
        Self {
            family: 0,
            dport: 0,
            addrlen: 0,
            connect_flags: 0,
            protocol: 0,
            dst_ip: [0u8; 16],
            unix_path: [0u8; 108],
            _reserved: [0u8; 372],
        }
    }
}

impl KargusConnectPayloadRaw {
    /// Formats the remote IP address as a string based on address family.
    pub fn ip_str(&self) -> String {
        match self.family {
            2 => {
                // AF_INET (IPv4)
                format!(
                    "{}.{}.{}.{}",
                    self.dst_ip[0], self.dst_ip[1], self.dst_ip[2], self.dst_ip[3]
                )
            }
            10 => {
                // AF_INET6 (IPv6)
                use std::fmt::Write;
                let mut s = String::with_capacity(39);
                for i in 0..8 {
                    if i > 0 {
                        s.push(':');
                    }
                    let word = u16::from_be_bytes([self.dst_ip[i * 2], self.dst_ip[i * 2 + 1]]);
                    let _ = write!(s, "{:x}", word);
                }
                s
            }
            1 => {
                // AF_UNIX
                self.unix_path_str().to_string()
            }
            _ => "<non-ip>".to_string(),
        }
    }

    /// Returns true if destination endpoint is all-zeros (0.0.0.0 or :: or port 0).
    /// Enforces non-compensatory blind-spot accounting: zero-endpoints must not be
    /// falsely classified as external destinations.
    pub fn is_zero_endpoint(&self) -> bool {
        (self.connect_flags & KARGUS_CONNECT_FLAG_ZERO_ENDPOINT) != 0
            || (self.dport == 0 && self.dst_ip == [0u8; 16])
    }

    /// Returns null-terminated UNIX domain socket path if AF_UNIX.
    pub fn unix_path_str(&self) -> &str {
        let len = self
            .unix_path
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(self.unix_path.len());
        std::str::from_utf8(&self.unix_path[..len]).unwrap_or("<invalid-utf8>")
    }
}

/// Raw in-kernel file open payload (512 bytes, natural 8-byte alignment).
/// Corresponds to `struct kargus_file_payload_raw` in `kargus_bpf_common.h`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KargusFilePayloadRaw {
    pub open_flags: u32,
    pub mode: u32,
    pub file_flags: u32,
    pub path_len: u32,
    pub inode: u64,
    pub dev: u64,
    pub _reserved: [u8; 16],
    pub path: [u8; 464],
}

impl Default for KargusFilePayloadRaw {
    fn default() -> Self {
        Self {
            open_flags: 0,
            mode: 0,
            file_flags: 0,
            path_len: 0,
            inode: 0,
            dev: 0,
            _reserved: [0u8; 16],
            path: [0u8; 464],
        }
    }
}

impl KargusFilePayloadRaw {
    /// Returns the file path as a UTF-8 string slice.
    pub fn path_str(&self) -> Result<&str, RecordParseError> {
        let max_len = (self.path_len as usize).min(464);
        let slice = &self.path[..max_len];
        let term_pos = slice.iter().position(|&b| b == 0);
        let len = match term_pos {
            Some(p) => p,
            None => {
                if (self.file_flags & KARGUS_FILE_FLAG_PATH_TRUNCATED) != 0 {
                    max_len
                } else {
                    return Err(RecordParseError::NonTerminatedPayload);
                }
            }
        };
        std::str::from_utf8(&slice[..len]).map_err(|_| RecordParseError::InvalidUtf8)
    }

    /// Returns true if this open represents write intent (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC).
    pub fn is_write_intent(&self) -> bool {
        (self.file_flags & KARGUS_FILE_FLAG_WRITE_INTENT) != 0
            || (self.open_flags & 0o3 != 0) // O_WRONLY (1) or O_RDWR (2)
            || (self.open_flags & (0o100 | 0o1000) != 0) // O_CREAT or O_TRUNC
    }

    /// Returns true if the file was marked deleted in dentry.
    pub fn is_deleted(&self) -> bool {
        (self.file_flags & KARGUS_FILE_FLAG_DELETED) != 0
    }

    /// Returns true if the file path was truncated due to buffer limits.
    pub fn is_path_truncated(&self) -> bool {
        (self.file_flags & KARGUS_FILE_FLAG_PATH_TRUNCATED) != 0
    }
}

/// Raw in-kernel task lifecycle payload (512 bytes, natural 8-byte alignment).
/// Corresponds to `struct kargus_lifecycle_payload_raw` in `kargus_bpf_common.h`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KargusLifecyclePayloadRaw {
    pub lifecycle_subtype: u32,
    pub child_pid: u32,
    pub exit_code: u32,
    pub new_uid: u32,
    pub new_gid: u32,
    pub _pad: u32,
    pub child_anchor: CanonicalProcessAnchor,
    pub _reserved: [u8; 432],
}

impl Default for KargusLifecyclePayloadRaw {
    fn default() -> Self {
        Self {
            lifecycle_subtype: 0,
            child_pid: 0,
            exit_code: 0,
            new_uid: 0,
            new_gid: 0,
            _pad: 0,
            child_anchor: CanonicalProcessAnchor::empty(),
            _reserved: [0u8; 432],
        }
    }
}

/// Raw in-kernel mmap payload (512 bytes, natural 8-byte alignment).
/// Corresponds to `struct kargus_mmap_payload_raw` in `kargus_bpf_common.h`.
#[repr(C, align(8))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KargusMmapPayloadRaw {
    pub prot: u32,
    pub flags: u32,
    pub mmap_flags: u32,
    pub path_len: u32,
    pub addr: u64,
    pub len: u64,
    pub pgoff: u64,
    pub _reserved: [u8; 8],
    pub path: [u8; 464],
}

impl Default for KargusMmapPayloadRaw {
    fn default() -> Self {
        Self {
            prot: 0,
            flags: 0,
            mmap_flags: 0,
            path_len: 0,
            addr: 0,
            len: 0,
            pgoff: 0,
            _reserved: [0u8; 8],
            path: [0u8; 464],
        }
    }
}

impl KargusMmapPayloadRaw {
    /// Returns the backing file path as a UTF-8 string slice if null-terminated.
    pub fn path_str(&self) -> Result<&str, RecordParseError> {
        let max_len = (self.path_len as usize).min(self.path.len());
        let slice = &self.path[..max_len];
        let term_pos = slice.iter().position(|&b| b == 0);
        let len = match term_pos {
            Some(p) => p,
            None => {
                if (self.mmap_flags & KARGUS_MMAP_FLAG_PATH_TRUNCATED) != 0 {
                    max_len
                } else {
                    return Err(RecordParseError::NonTerminatedPayload);
                }
            }
        };
        std::str::from_utf8(&slice[..len]).map_err(|_| RecordParseError::InvalidUtf8)
    }
}

/// Error types for zero-copy deserialization of in-kernel records
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordParseError {
    BufferTooShort,
    BufferOversized(usize),
    MisalignedPointer,
    InvalidMagic(u32),
    UnsupportedEventType(u32),
    MismatchedEventType { expected: u32, actual: u32 },
    PayloadLengthExceeded(u32),
    NonTerminatedPayload,
    InvalidUtf8,
}

impl std::fmt::Display for RecordParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BufferTooShort => write!(
                f,
                "buffer too short for KargusEventRecord (expected 640 bytes)"
            ),
            Self::BufferOversized(len) => write!(
                f,
                "buffer oversized for KargusEventRecord: {len} bytes (expected 640 bytes)"
            ),
            Self::MisalignedPointer => write!(f, "misaligned pointer (expected 8-byte alignment)"),
            Self::InvalidMagic(m) => {
                write!(f, "invalid record magic: 0x{:08X} (expected 0x4B415247)", m)
            }
            Self::UnsupportedEventType(t) => write!(f, "unsupported event type: {t}"),
            Self::MismatchedEventType { expected, actual } => {
                write!(
                    f,
                    "mismatched event type: expected {expected}, got {actual}"
                )
            }
            Self::PayloadLengthExceeded(len) => {
                write!(f, "payload_len {len} exceeds limit of 512 bytes")
            }
            Self::NonTerminatedPayload => write!(f, "payload string missing null termination"),
            Self::InvalidUtf8 => write!(f, "payload string is not valid UTF-8"),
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

    /// Extracts the numeric cgroup-v2 inode ID (bytes 0..7) of the cgroup_uuid buffer.
    #[inline(always)]
    pub fn cgroup_id(&self) -> CgroupId {
        cgroup_id_from_raw(&self.cgroup_uuid)
    }

    /// Extracts the 64-bit parent birth timestamp in nanoseconds (CLOCK_BOOTTIME).
    /// BPF stores full 64-bit parent start_boottime in bytes 8..15 of cgroup_uuid,
    /// falling back to reserved0 if cgroup_uuid[8..16] is zero.
    #[inline(always)]
    pub fn parent_birth_nsec(&self) -> u64 {
        let mut bytes = [0u8; 8];
        bytes.copy_from_slice(&self.cgroup_uuid[8..16]);
        let full = u64::from_ne_bytes(bytes);
        if full > 0 {
            full
        } else {
            self.reserved0 as u64
        }
    }

    /// Derives the domain-separated BLAKE3 replay key for this anchor (ADR-0017).
    #[inline(always)]
    pub fn replay_key(&self) -> [u8; 32] {
        process_anchor_replay_key(
            &self.host_boot_uuid,
            self.cgroup_id(),
            self.pidfd_birth_nsec,
            self.host_pid,
            self.mnt_ns_id,
        )
    }

    /// Returns true if all five anchor fields are populated with valid, non-zero kernel identifiers.
    /// In accordance with ADR-0017, an unpopulated or unresolved identity can NEVER authorize an effect.
    #[inline(always)]
    pub fn is_identity_resolved(&self) -> bool {
        self.host_boot_uuid != [0u8; 16]
            && self.host_pid > 0
            && self.pidfd_birth_nsec > 0
            && self.pidfd_birth_nsec < 10_000_000_000_000_000_000
            && self.cgroup_id() > 0
            && self.mnt_ns_id >= 4_026_531_840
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
    /// 4. Validates event_type in supported range [1..=3]
    /// 5. Validates payload_len <= KARGUS_MAX_PATH_LEN (512)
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
        if record.event_type < KARGUS_EVENT_EXEC || record.event_type > KARGUS_EVENT_MMAP {
            return Err(RecordParseError::UnsupportedEventType(record.event_type));
        }
        if record.payload_len as usize > KARGUS_MAX_PATH_LEN {
            return Err(RecordParseError::PayloadLengthExceeded(record.payload_len));
        }
        Ok(record)
    }

    /// Safely parses an in-kernel event record from an exact 640-byte buffer.
    /// Rejects both short (< 640) and oversized (> 640) buffers.
    pub fn from_exact_bytes(bytes: &[u8]) -> Result<&Self, RecordParseError> {
        if bytes.len() < std::mem::size_of::<Self>() {
            return Err(RecordParseError::BufferTooShort);
        }
        if bytes.len() > std::mem::size_of::<Self>() {
            return Err(RecordParseError::BufferOversized(bytes.len()));
        }
        Self::from_bytes(bytes)
    }

    /// Returns the executable path as a UTF-8 string slice, bounded by payload_len and null termination.
    /// Strictly validates null termination and UTF-8 validity.
    pub fn path_str(&self) -> Result<&str, RecordParseError> {
        let max_len = (self.payload_len as usize).min(KARGUS_MAX_PATH_LEN);
        let slice = &self.payload[..max_len];
        let term_pos = slice.iter().position(|&b| b == 0);
        let len = match term_pos {
            Some(p) => p,
            None => {
                if (self.flags & KARGUS_EXEC_FLAG_PATH_TRUNCATED) != 0 {
                    max_len
                } else {
                    return Err(RecordParseError::NonTerminatedPayload);
                }
            }
        };
        std::str::from_utf8(&slice[..len]).map_err(|_| RecordParseError::InvalidUtf8)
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

    /// Returns true if this record represents an exec authorization attempt at bprm_check_security.
    pub fn is_exec_attempt(&self) -> bool {
        self.event_type == KARGUS_EVENT_EXEC && (self.flags & KARGUS_EXEC_FLAG_ATTEMPT) != 0
    }

    /// Returns true if this record has confirmed committed execution.
    pub fn is_exec_committed(&self) -> bool {
        self.event_type == KARGUS_EVENT_EXEC && (self.flags & KARGUS_EXEC_FLAG_COMMITTED) != 0
    }

    /// Returns the typed socket connect payload if this record is a KARGUS_EVENT_CONNECT.
    pub fn connect_payload(&self) -> Result<&KargusConnectPayloadRaw, RecordParseError> {
        if self.event_type != KARGUS_EVENT_CONNECT {
            return Err(RecordParseError::MismatchedEventType {
                expected: KARGUS_EVENT_CONNECT,
                actual: self.event_type,
            });
        }
        let ptr = self.payload.as_ptr() as *const KargusConnectPayloadRaw;
        Ok(unsafe { &*ptr })
    }

    /// Returns the typed file open payload if this record is a KARGUS_EVENT_FILE.
    pub fn file_payload(&self) -> Result<&KargusFilePayloadRaw, RecordParseError> {
        if self.event_type != KARGUS_EVENT_FILE {
            return Err(RecordParseError::MismatchedEventType {
                expected: KARGUS_EVENT_FILE,
                actual: self.event_type,
            });
        }
        let ptr = self.payload.as_ptr() as *const KargusFilePayloadRaw;
        Ok(unsafe { &*ptr })
    }

    /// Returns the typed task lifecycle payload if this record is a KARGUS_EVENT_LIFECYCLE.
    pub fn lifecycle_payload(&self) -> Result<&KargusLifecyclePayloadRaw, RecordParseError> {
        if self.event_type != KARGUS_EVENT_LIFECYCLE {
            return Err(RecordParseError::MismatchedEventType {
                expected: KARGUS_EVENT_LIFECYCLE,
                actual: self.event_type,
            });
        }
        let ptr = self.payload.as_ptr() as *const KargusLifecyclePayloadRaw;
        Ok(unsafe { &*ptr })
    }

    /// Returns the typed memory mapping payload if this record is a KARGUS_EVENT_MMAP.
    pub fn mmap_payload(&self) -> Result<&KargusMmapPayloadRaw, RecordParseError> {
        if self.event_type != KARGUS_EVENT_MMAP {
            return Err(RecordParseError::MismatchedEventType {
                expected: KARGUS_EVENT_MMAP,
                actual: self.event_type,
            });
        }
        let ptr = self.payload.as_ptr() as *const KargusMmapPayloadRaw;
        Ok(unsafe { &*ptr })
    }
}

// Compile-time static assertions matching C _Static_assert and offset tests
const _: () = {
    assert!(std::mem::size_of::<CanonicalProcessAnchor>() == 56);
    assert!(std::mem::align_of::<CanonicalProcessAnchor>() == 8);
    assert!(std::mem::offset_of!(CanonicalProcessAnchor, host_boot_uuid) == 0);
    assert!(std::mem::offset_of!(CanonicalProcessAnchor, cgroup_uuid) == 16);
    assert!(std::mem::offset_of!(CanonicalProcessAnchor, pidfd_birth_nsec) == 32);
    assert!(std::mem::offset_of!(CanonicalProcessAnchor, host_pid) == 40);
    assert!(std::mem::offset_of!(CanonicalProcessAnchor, reserved0) == 44);
    assert!(std::mem::offset_of!(CanonicalProcessAnchor, mnt_ns_id) == 48);

    assert!(std::mem::size_of::<KargusConnectPayloadRaw>() == 512);
    assert!(std::mem::align_of::<KargusConnectPayloadRaw>() == 8);
    assert!(std::mem::size_of::<KargusFilePayloadRaw>() == 512);
    assert!(std::mem::align_of::<KargusFilePayloadRaw>() == 8);
    assert!(std::mem::size_of::<KargusLifecyclePayloadRaw>() == 512);
    assert!(std::mem::align_of::<KargusLifecyclePayloadRaw>() == 8);
    assert!(std::mem::size_of::<KargusMmapPayloadRaw>() == 512);
    assert!(std::mem::align_of::<KargusMmapPayloadRaw>() == 8);

    assert!(std::mem::size_of::<KargusEventRecord>() == 640);
    assert!(std::mem::align_of::<KargusEventRecord>() == 8);
    assert!(std::mem::offset_of!(KargusEventRecord, magic) == 0);
    assert!(std::mem::offset_of!(KargusEventRecord, event_type) == 4);
    assert!(std::mem::offset_of!(KargusEventRecord, timestamp_ns) == 8);
    assert!(std::mem::offset_of!(KargusEventRecord, sequence) == 16);
    assert!(std::mem::offset_of!(KargusEventRecord, payload_len) == 24);
    assert!(std::mem::offset_of!(KargusEventRecord, dropped_counter) == 28);
    assert!(std::mem::offset_of!(KargusEventRecord, ppid) == 32);
    assert!(std::mem::offset_of!(KargusEventRecord, uid) == 36);
    assert!(std::mem::offset_of!(KargusEventRecord, gid) == 40);
    assert!(std::mem::offset_of!(KargusEventRecord, flags) == 44);
    assert!(std::mem::offset_of!(KargusEventRecord, comm) == 48);
    assert!(std::mem::offset_of!(KargusEventRecord, anchor) == 64);
    assert!(std::mem::offset_of!(KargusEventRecord, observe_time_ns) == 120);
    assert!(std::mem::offset_of!(KargusEventRecord, payload) == 128);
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

// Phase C09-B02: Exact Capability and Recovery Scope
pub mod action_scope;
pub use action_scope::*;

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

/// Orders conflicting mutations to one kernel resource across process
/// incarnations. The process-anchor replay key remains specific to each PID.
pub fn conflict_domain_key(boot_uuid: &[u8; 16], cgroup_id: CgroupId, resource: &str) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key("K-ARGUS P5.6-11 conflict domain v1");
    hasher.update(boot_uuid);
    if resource.is_empty() {
        hasher.update(b"cgroup");
        hasher.update(&cgroup_id.to_be_bytes());
    } else {
        hasher.update(b"xdp");
        hasher.update(resource.as_bytes());
    }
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

/// Precision conversion from 64-bit nanosecond boottime birth timestamp to Linux procfs `starttime` clock ticks.
///
/// Formulation:
/// Linux kernel `copy_process()` sets `task->start_boottime = ktime_get_boottime_ns()`.
/// When `/proc/<pid>/stat` renders field 22 (`starttime`), the kernel calls `nsec_to_clock_t(start_boottime)`,
/// which performs integer division by `(NSEC_PER_SEC / USER_HZ)` or `(ns * USER_HZ) / 1_000_000_000`.
///
/// Precision Loss & Consistency Invariant:
/// At 100 Hz (`USER_HZ = 100`), 1 clock tick represents exactly 10,000,000 ns (10 ms).
/// Sub-tick precision is truncated by procfs. Therefore, procfs `starttime` is an independent consistency
/// oracle confirming task incarnation, but cannot replace the authoritative 64-bit nanosecond anchor.
pub fn birth_nsec_to_procfs_ticks(birth_nsec: u64, clk_tck: u64) -> Result<u64, &'static str> {
    if birth_nsec == 0 {
        return Err("Uninitialized birth timestamp: Uninitialized target birth nsec (0)");
    }
    if birth_nsec >= 10_000_000_000_000_000_000 {
        return Err("Birth timestamp exceeds maximum sane ceiling (10^19 ns)");
    }
    if clk_tck == 0 {
        return Err("Invalid zero clock-tick rate (clk_tck = 0)");
    }

    let ticks = if 1_000_000_000u64.is_multiple_of(clk_tck) {
        let tick_ns = 1_000_000_000u64 / clk_tck;
        birth_nsec / tick_ns
    } else {
        ((birth_nsec as u128 * clk_tck as u128) / 1_000_000_000u128) as u64
    };
    Ok(ticks)
}

/// Computes the valid nanosecond birth interval `[start_ns, end_ns]` corresponding to a given procfs clock tick.
///
/// For tick `k` and rate `H` (ticks/sec), true birth time `t` in nanoseconds satisfies:
/// `k * (10^9 / H) <= t < (k + 1) * (10^9 / H)`.
pub fn procfs_ticks_to_birth_nsec_interval(
    ticks: u64,
    clk_tck: u64,
) -> Result<(u64, u64), &'static str> {
    if clk_tck == 0 {
        return Err("Invalid zero clock-tick rate (clk_tck = 0)");
    }

    if 1_000_000_000u64.is_multiple_of(clk_tck) {
        let tick_ns = 1_000_000_000u64 / clk_tck;
        let start_ns = ticks
            .checked_mul(tick_ns)
            .ok_or("Tick start timestamp overflow")?;
        let end_ns = start_ns.saturating_add(tick_ns.saturating_sub(1));
        Ok((start_ns, end_ns))
    } else {
        let start_ns = ((ticks as u128 * 1_000_000_000u128) / clk_tck as u128) as u64;
        let next_start_ns = (((ticks + 1) as u128 * 1_000_000_000u128) / clk_tck as u128) as u64;
        let end_ns = next_start_ns.saturating_sub(1);
        Ok((start_ns, end_ns))
    }
}

/// Verifies that the authoritative in-kernel anchor `pidfd_birth_nsec` matches the independent
/// `/proc/<pid>/stat` field 22 (`starttime`) within exact `USER_HZ` tick bucket boundaries.
pub fn verify_procfs_birth_consistency(
    anchor_birth_nsec: u64,
    starttime_ticks: u64,
    clk_tck: u64,
) -> Result<(), String> {
    let expected_ticks = birth_nsec_to_procfs_ticks(anchor_birth_nsec, clk_tck)
        .map_err(|e| format!("Invalid anchor birth timestamp: {e}"))?;

    if starttime_ticks != expected_ticks {
        let (lower_ns, upper_ns) =
            procfs_ticks_to_birth_nsec_interval(starttime_ticks, clk_tck).unwrap_or((0, 0));
        return Err(format!(
            "PID birth-time bucket mismatch: anchor {anchor_birth_nsec} ns maps to USER_HZ tick {expected_ticks}, but procfs observed tick {starttime_ticks} (valid range [{lower_ns}..={upper_ns}] ns)"
        ));
    }
    Ok(())
}

/// Authenticates the peer connecting over a Unix domain stream socket by inspecting OS peer credentials.
/// Uses `SO_PEERCRED` on Linux, and `getpeereid` on macOS / BSD.
#[cfg(target_os = "linux")]
pub fn verify_socket_peer_credentials(
    raw_fd: std::os::unix::io::RawFd,
    expected_uid: u32,
) -> std::io::Result<()> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            raw_fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut credentials as *mut libc::ucred as *mut libc::c_void,
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if length as usize != std::mem::size_of::<libc::ucred>() || credentials.uid != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!(
                "socket peer UID mismatch: expected {expected_uid}, got {}",
                credentials.uid
            ),
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
pub fn verify_socket_peer_credentials(
    raw_fd: std::os::unix::io::RawFd,
    expected_uid: u32,
) -> std::io::Result<()> {
    let mut euid: libc::uid_t = 0;
    let mut egid: libc::gid_t = 0;
    let result = unsafe { libc::getpeereid(raw_fd, &mut euid, &mut egid) };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if euid != expected_uid {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("socket peer UID mismatch: expected {expected_uid}, got {euid}"),
        ));
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd"
)))]
pub fn verify_socket_peer_credentials(
    _raw_fd: std::os::unix::io::RawFd,
    _expected_uid: u32,
) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "secure socket peer UID verification is unsupported on this platform",
    ))
}
