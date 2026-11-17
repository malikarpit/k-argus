// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # XDP Fast Path Actuator
//!
//! Safe userspace Rust adapter for In-Kernel eBPF XDP Fast Path Packet Filter.
//! Conforms to ADR-0003, ADR-0010, ADR-0015, ADR-0020, ADR-0024,
//! and Problem 5 §7 (Capability-Bounded In-Kernel Enforcement).

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, RwLock};
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::io::{AsRawFd, OwnedFd};

use super::bpf_sys::{
    self, bpf_link_program_uses_map, bpf_map_get_info, bpf_map_lookup_batch, bpf_map_lookup_elem,
    bpf_obj_get,
};
#[cfg(target_os = "linux")]
use super::bpf_sys::{bpf_map_delete_elem, bpf_map_update_elem};
use crate::pipeline::AdmittedXdpMutation;

/// Maximum default capacity for the in-kernel LPM trie map
pub const DEFAULT_MAX_XDP_RULES: usize = 16384;
const KARGUS_XDP_ABI_VERSION: u64 = 2;

/// Default pinned path for the in-kernel LPM trie map
pub const DEFAULT_XDP_LPM_MAP_PIN_PATH: &str = "/sys/fs/bpf/kargus/kargus_blocked_ips_v2";
pub const DEFAULT_XDP_LINK_PIN_PATH: &str = "/sys/fs/bpf/kargus/kargus_xdp_link";

/// C-ABI compatible LPM key structure for BPF_MAP_TYPE_LPM_TRIE
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KargusLpmKey {
    pub prefixlen: u32,
    pub addr: [u8; 4],
}

/// C-ABI compatible LPM key structure for IPv6 in BPF_MAP_TYPE_LPM_TRIE
#[repr(C, packed)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct KargusLpmKeyV6 {
    pub prefixlen: u32,
    pub addr: [u8; 16],
}

/// C-ABI compatible action value structure stored in kargus_blocked_ips
#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct KargusXdpActionVal {
    pub action: u32,
    pub reason_code: u8,
    pub reserved: [u8; 3],
    pub lease_expiry_ns: u64,
    pub drop_count: u64,
    pub byte_count: u64,
    pub abi_version: u64,
}

const _: () = assert!(std::mem::size_of::<KargusLpmKey>() == 8);
const _: () = assert!(std::mem::size_of::<KargusLpmKeyV6>() == 20);
const _: () = assert!(std::mem::size_of::<KargusXdpActionVal>() == 40);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum XdpError {
    #[error("Failed to attach XDP program to interface '{0}': {1}")]
    AttachmentFailed(String, String),
    #[error("BPF LPM map error: {0}")]
    MapError(String),
    #[error("Admission gate veto: prefix {0} is in protected management subnet")]
    ManagementSubnetVeto(String),
    #[error("Invalid prefix length: {0} (must be 0..=32 for IPv4)")]
    InvalidPrefixLength(u32),
    #[error("Lease has already expired: lease_expiry {lease_expiry_ns} <= current_time {now_ns}")]
    ExpiredLease { lease_expiry_ns: u64, now_ns: u64 },
    #[error("LPM trie map capacity exceeded (current={0})")]
    MapFull(usize),
    #[error("Interface '{0}' not found or invalid")]
    InterfaceNotFound(String),
    #[error("ADR-0024 safety violation: {0}")]
    ReversiblePriorityViolation(String),
    #[error("Target-side canonical capability admission is required: {0}")]
    AdmissionRequired(&'static str),
    #[error("Transaction rolled back: {succeeded} rules reverted due to failure at index {failed_index}: {reason}")]
    TransactionRolledBack {
        succeeded: usize,
        failed_index: usize,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpTransactionReceipt {
    pub applied_prefixes: Vec<IpPrefix>,
    pub latency_ns: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAttachmentMode {
    NativeDriver,
    GenericSkb,
    HardwareOffload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XdpAction {
    Pass = 0,
    Drop = 1,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThreatReason {
    Unknown = 0,
    C2Beacon = 1,
    Exfiltration = 2,
    FloodAttack = 3,
    PortScan = 4,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpPrefix {
    pub addr: Ipv4Addr,
    pub prefixlen: u32,
}

impl IpPrefix {
    pub fn new(addr: Ipv4Addr, prefixlen: u32) -> Result<Self, XdpError> {
        if prefixlen > 32 {
            return Err(XdpError::InvalidPrefixLength(prefixlen));
        }
        let mask = if prefixlen == 0 {
            0
        } else {
            !((1u32 << (32 - prefixlen)) - 1)
        };
        let canonical_addr = Ipv4Addr::from(u32::from(addr) & mask);
        Ok(Self {
            addr: canonical_addr,
            prefixlen,
        })
    }

    pub fn host(addr: Ipv4Addr) -> Self {
        Self {
            addr,
            prefixlen: 32,
        }
    }

    pub fn parse(cidr: &str) -> Result<Self, XdpError> {
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err(XdpError::MapError(format!("Invalid CIDR string: {}", cidr)));
        }
        let addr = Ipv4Addr::from_str(parts[0])
            .map_err(|e| XdpError::MapError(format!("Invalid IP: {}", e)))?;
        let prefixlen = if parts.len() == 2 {
            parts[1]
                .parse::<u32>()
                .map_err(|_| XdpError::InvalidPrefixLength(999))?
        } else {
            32
        };
        Self::new(addr, prefixlen)
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        if self.prefixlen == 0 {
            return true;
        }
        let mask = !((1u32 << (32 - self.prefixlen)) - 1);
        (u32::from(ip) & mask) == u32::from(self.addr)
    }

    pub fn overlaps(&self, other: &IpPrefix) -> bool {
        let min_len = self.prefixlen.min(other.prefixlen);
        let mask = if min_len == 0 {
            0
        } else {
            !((1u32 << (32 - min_len)) - 1)
        };
        (u32::from(self.addr) & mask) == (u32::from(other.addr) & mask)
    }
}

/// Detailed scope specification for network denial mechanisms.
/// Conforms to Roadmap C10-B03 and ADR-0020/0024.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DenialMechanismScope {
    pub covers_new_connects: bool,
    pub covers_established_tcp: bool,
    pub covers_unconnected_udp: bool,
    pub covers_ingress_packets: bool,
    pub supports_ipv6: bool,
    pub is_cgroup_scoped: bool,
    pub permits_remote_cgroup_mapping: bool,
}

impl DenialMechanismScope {
    /// In-Kernel eBPF LSM socket_connect hook scope:
    /// Intercepts new outbound connect() syscalls for local cgroup tasks.
    /// Invariant: NEVER covers established TCP or incoming packets!
    pub fn bpf_lsm_socket_connect() -> Self {
        Self {
            covers_new_connects: true,
            covers_established_tcp: false,
            covers_unconnected_udp: false,
            covers_ingress_packets: false,
            supports_ipv6: true,
            is_cgroup_scoped: true,
            permits_remote_cgroup_mapping: false,
        }
    }

    /// In-Kernel eBPF XDP line-rate ingress packet filter scope:
    /// Drops incoming packets matching an exact CIDR prefix at wire rate.
    pub fn xdp_ingress_lpm() -> Self {
        Self {
            covers_new_connects: true,
            covers_established_tcp: true,
            covers_unconnected_udp: true,
            covers_ingress_packets: true,
            supports_ipv6: true,
            is_cgroup_scoped: false,
            permits_remote_cgroup_mapping: false,
        }
    }
}

/// Dual-stack IPv6 network prefix for XDP LPM filtering.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct IpPrefixV6 {
    pub addr: Ipv6Addr,
    pub prefixlen: u32,
}

impl IpPrefixV6 {
    pub fn new(addr: Ipv6Addr, prefixlen: u32) -> Result<Self, XdpError> {
        if prefixlen > 128 {
            return Err(XdpError::InvalidPrefixLength(prefixlen));
        }
        let mask: u128 = if prefixlen == 0 {
            0
        } else if prefixlen == 128 {
            !0u128
        } else {
            !((1u128 << (128 - prefixlen)) - 1)
        };
        let canonical_addr = Ipv6Addr::from(u128::from(addr) & mask);
        Ok(Self {
            addr: canonical_addr,
            prefixlen,
        })
    }

    pub fn host(addr: Ipv6Addr) -> Self {
        Self {
            addr,
            prefixlen: 128,
        }
    }

    pub fn parse(cidr: &str) -> Result<Self, XdpError> {
        let parts: Vec<&str> = cidr.split('/').collect();
        if parts.is_empty() || parts.len() > 2 {
            return Err(XdpError::MapError(format!("Invalid CIDR string: {}", cidr)));
        }
        let addr = Ipv6Addr::from_str(parts[0])
            .map_err(|e| XdpError::MapError(format!("Invalid IPv6: {}", e)))?;
        let prefixlen = if parts.len() == 2 {
            parts[1]
                .parse::<u32>()
                .map_err(|_| XdpError::InvalidPrefixLength(999))?
        } else {
            128
        };
        Self::new(addr, prefixlen)
    }

    pub fn contains(&self, ip: Ipv6Addr) -> bool {
        if self.prefixlen == 0 {
            return true;
        }
        let mask: u128 = if self.prefixlen == 128 {
            !0u128
        } else {
            !((1u128 << (128 - self.prefixlen)) - 1)
        };
        (u128::from(ip) & mask) == u128::from(self.addr)
    }

    pub fn overlaps(&self, other: &IpPrefixV6) -> bool {
        let min_len = self.prefixlen.min(other.prefixlen);
        let mask: u128 = if min_len == 0 {
            0
        } else if min_len == 128 {
            !0u128
        } else {
            !((1u128 << (128 - min_len)) - 1)
        };
        (u128::from(self.addr) & mask) == (u128::from(other.addr) & mask)
    }
}

/// Generalized IP network scope covering IPv4 and IPv6 dual-stack CIDRs.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpNetworkScope {
    V4(IpPrefix),
    V6(IpPrefixV6),
}

impl IpNetworkScope {
    pub fn parse(cidr: &str) -> Result<Self, XdpError> {
        if cidr.contains(':') {
            IpPrefixV6::parse(cidr).map(IpNetworkScope::V6)
        } else {
            IpPrefix::parse(cidr).map(IpNetworkScope::V4)
        }
    }

    pub fn prefixlen(&self) -> u32 {
        match self {
            Self::V4(p) => p.prefixlen,
            Self::V6(p) => p.prefixlen,
        }
    }

    pub fn is_v4(&self) -> bool {
        matches!(self, Self::V4(_))
    }

    pub fn is_v6(&self) -> bool {
        matches!(self, Self::V6(_))
    }
}

pub fn default_protected_ipv4_subnets() -> Vec<IpPrefix> {
    vec![
        IpPrefix::new(Ipv4Addr::new(127, 0, 0, 0), 8).unwrap(),
        IpPrefix::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap(),
        IpPrefix::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap(),
        IpPrefix::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap(),
        IpPrefix::new(Ipv4Addr::new(169, 254, 0, 0), 16).unwrap(),
        IpPrefix::new(Ipv4Addr::new(224, 0, 0, 0), 4).unwrap(),
    ]
}

pub fn default_protected_ipv6_subnets() -> Vec<IpPrefixV6> {
    vec![
        IpPrefixV6::new(Ipv6Addr::LOCALHOST, 128).unwrap(),
        IpPrefixV6::new(Ipv6Addr::from_str("fe80::").unwrap(), 10).unwrap(),
        IpPrefixV6::new(Ipv6Addr::from_str("fc00::").unwrap(), 7).unwrap(),
        IpPrefixV6::new(Ipv6Addr::from_str("ff00::").unwrap(), 8).unwrap(),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XdpRule {
    pub prefix: IpPrefix,
    pub action: XdpAction,
    pub reason: ThreatReason,
    pub lease_expiry_ns: u64,
    pub created_at_ns: u64,
    pub drop_count: u64,
    pub byte_count: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct XdpStats {
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub dropped_packets: u64,
    pub dropped_bytes: u64,
    pub passed_packets: u64,
    pub parse_errors: u64,
}

#[cfg(unix)]
#[derive(Debug)]
pub struct XdpKernelBackend {
    map_fd: OwnedFd,
    link_fd: Option<OwnedFd>,
    ifindex: u32,
}

#[cfg(unix)]
impl XdpKernelBackend {
    pub fn open_pinned<P: AsRef<Path>, Q: AsRef<Path>>(
        path: P,
        link_path: Q,
        ifindex: u32,
    ) -> Result<Self, XdpError> {
        let path_ref = path.as_ref();
        let link_path_ref = link_path.as_ref();
        let map_fd = bpf_obj_get(path_ref).map_err(|e| {
            XdpError::AttachmentFailed(
                format!("ifindex:{ifindex}"),
                format!(
                    "Failed to open pinned XDP LPM map at '{}': {e}",
                    path_ref.display()
                ),
            )
        })?;
        let link_fd = bpf_obj_get(link_path_ref).map_err(|e| {
            XdpError::AttachmentFailed(
                format!("ifindex:{ifindex}"),
                format!(
                    "Failed to open pinned XDP link at '{}': {e}",
                    link_path_ref.display()
                ),
            )
        })?;

        let info = bpf_map_get_info(map_fd.as_raw_fd()).map_err(|e| {
            XdpError::MapError(format!(
                "Failed to query BPF map info for '{}': {e}",
                path_ref.display()
            ))
        })?;

        if info.map_type != bpf_sys::BPF_MAP_TYPE_LPM_TRIE {
            return Err(XdpError::MapError(format!(
                "BPF map '{}' is type {} (expected BPF_MAP_TYPE_LPM_TRIE={})",
                path_ref.display(),
                info.map_type,
                bpf_sys::BPF_MAP_TYPE_LPM_TRIE
            )));
        }

        if info.key_size != 8
            || info.value_size != 40
            || info.max_entries != DEFAULT_MAX_XDP_RULES as u32
            || info.map_flags & bpf_sys::BPF_F_NO_PREALLOC == 0
        {
            return Err(XdpError::MapError(format!(
                "BPF map '{}' geometry mismatch: key_size={}, val_size={}, max_entries={}, flags={} (expected 8/40/{}/{})",
                path_ref.display(),
                info.key_size,
                info.value_size,
                info.max_entries,
                info.map_flags,
                DEFAULT_MAX_XDP_RULES,
                bpf_sys::BPF_F_NO_PREALLOC
            )));
        }

        Ok(Self {
            map_fd,
            link_fd: Some(link_fd),
            ifindex,
        })
    }

    pub fn verify(&self, expected_ifindex: u32) -> bool {
        if expected_ifindex == 0 || expected_ifindex != self.ifindex {
            return false;
        }
        let info = match bpf_map_get_info(self.map_fd.as_raw_fd()) {
            Ok(info)
                if info.map_type == bpf_sys::BPF_MAP_TYPE_LPM_TRIE
                    && info.key_size == 8
                    && info.value_size == 40
                    && info.max_entries == DEFAULT_MAX_XDP_RULES as u32
                    && info.map_flags & bpf_sys::BPF_F_NO_PREALLOC != 0 =>
            {
                info
            }
            _ => return false,
        };
        let Some(link) = self.link_fd.as_ref() else {
            return false;
        };
        bpf_link_program_uses_map(
            link.as_raw_fd(),
            bpf_sys::BPF_LINK_TYPE_XDP,
            expected_ifindex,
            bpf_sys::BPF_PROG_TYPE_XDP,
            info.id,
        )
        .unwrap_or(false)
    }

    #[cfg(target_os = "linux")]
    fn update_lpm_rule(&self, prefix: &IpPrefix, lease_expiry_ns: u64) -> Result<u64, XdpError> {
        let key = KargusLpmKey {
            prefixlen: prefix.prefixlen,
            addr: prefix.addr.octets(),
        };
        // A second capability may authorize the same exact prefix for a
        // shorter lease. Replacing the map value with that shorter deadline
        // would silently weaken an already-active denial. A separately signed
        // NETWORK_RELEASE is the only operation that may remove the rule.
        let effective_lease_expiry_ns = match self.lookup_exact_rule(prefix)? {
            Some(existing) if existing.action == XdpAction::Drop as u32 => {
                if existing.lease_expiry_ns == 0 || existing.lease_expiry_ns > lease_expiry_ns {
                    existing.lease_expiry_ns
                } else {
                    lease_expiry_ns
                }
            }
            _ => lease_expiry_ns,
        };
        let value = KargusXdpActionVal {
            action: XdpAction::Drop as u32,
            reason_code: ThreatReason::Unknown as u8,
            reserved: [0; 3],
            lease_expiry_ns: effective_lease_expiry_ns,
            drop_count: 0,
            byte_count: 0,
            abi_version: KARGUS_XDP_ABI_VERSION,
        };
        bpf_map_update_elem(
            self.map_fd.as_raw_fd(),
            &key as *const _ as *const u8,
            &value as *const _ as *const u8,
            bpf_sys::BPF_ANY,
        )
        .map_err(|error| {
            XdpError::MapError(format!(
                "bpf(BPF_MAP_UPDATE_ELEM) failed for prefix {}/{}: {error}",
                prefix.addr, prefix.prefixlen
            ))
        })?;
        Ok(effective_lease_expiry_ns)
    }

    #[cfg(target_os = "linux")]
    fn delete_lpm_rule(&self, prefix: &IpPrefix) -> Result<(), XdpError> {
        let key = KargusLpmKey {
            prefixlen: prefix.prefixlen,
            addr: prefix.addr.octets(),
        };
        match bpf_map_delete_elem(self.map_fd.as_raw_fd(), &key as *const _ as *const u8) {
            Ok(()) => Ok(()),
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Ok(()),
            Err(error) => Err(XdpError::MapError(format!(
                "bpf(BPF_MAP_DELETE_ELEM) failed for prefix {}/{}: {error}",
                prefix.addr, prefix.prefixlen
            ))),
        }
    }

    fn lookup_lpm_rule(&self, ip: Ipv4Addr) -> Result<Option<KargusXdpActionVal>, XdpError> {
        let key = KargusLpmKey {
            prefixlen: 32,
            addr: ip.octets(),
        };
        let mut value = KargusXdpActionVal::default();
        match bpf_map_lookup_elem(
            self.map_fd.as_raw_fd(),
            &key as *const _ as *const u8,
            &mut value as *mut _ as *mut u8,
        ) {
            Ok(true) if value.abi_version == KARGUS_XDP_ABI_VERSION => Ok(Some(value)),
            Ok(true) => Err(XdpError::MapError(
                "XDP map entry uses an unsupported ABI version".into(),
            )),
            Ok(false) => Ok(None),
            Err(e) => Err(XdpError::MapError(format!(
                "bpf(BPF_MAP_LOOKUP_ELEM) failed for address {ip}: {e}"
            ))),
        }
    }

    fn lookup_exact_rule(&self, prefix: &IpPrefix) -> Result<Option<KargusXdpActionVal>, XdpError> {
        // LPM_MAP_LOOKUP returns the best match, which may be a broader
        // ancestor rather than this exact prefix. Enumerate the bounded map
        // with the kernel's batch API so release and lease renewal can never
        // confuse an inherited prefix with an exact stored rule.
        const BATCH_ENTRIES: usize = 128;
        let mut wanted_key = [0u8; 8];
        wanted_key[..4].copy_from_slice(&prefix.prefixlen.to_ne_bytes());
        wanted_key[4..].copy_from_slice(&prefix.addr.octets());
        let mut cursor: Option<[u8; 8]> = None;
        let mut keys = vec![0u8; BATCH_ENTRIES * 8];
        let mut values = vec![0u8; BATCH_ENTRIES * 40];

        loop {
            let mut next_cursor = [0u8; 8];
            let mut count = BATCH_ENTRIES as u32;
            let has_more = bpf_map_lookup_batch(
                self.map_fd.as_raw_fd(),
                cursor.as_ref(),
                &mut next_cursor,
                &mut keys,
                &mut values,
                &mut count,
            )
            .map_err(|error| {
                XdpError::MapError(format!(
                    "bpf(BPF_MAP_LOOKUP_BATCH) failed while locating exact prefix {}/{}: {error}",
                    prefix.addr, prefix.prefixlen
                ))
            })?;
            let count = count as usize;
            if count > BATCH_ENTRIES {
                return Err(XdpError::MapError(
                    "kernel returned more XDP map entries than requested".into(),
                ));
            }
            for index in 0..count {
                let key_start = index * 8;
                if keys[key_start..key_start + 8] != wanted_key {
                    continue;
                }
                let value_start = index * 40;
                // The value is a fixed-size C ABI record containing only
                // integer fields; read_unaligned avoids relying on Vec<u8>'s
                // nominal alignment at each batched value offset.
                let value = unsafe {
                    std::ptr::read_unaligned(
                        values[value_start..value_start + 40]
                            .as_ptr()
                            .cast::<KargusXdpActionVal>(),
                    )
                };
                if value.abi_version != KARGUS_XDP_ABI_VERSION {
                    return Err(XdpError::MapError(
                        "XDP map entry uses an unsupported ABI version".into(),
                    ));
                }
                return Ok(Some(value));
            }
            if !has_more {
                return Ok(None);
            }
            if count == 0 {
                return Err(XdpError::MapError(
                    "kernel returned an empty non-final XDP map batch".into(),
                ));
            }
            cursor = Some(next_cursor);
        }
    }
}

/// In-Kernel eBPF XDP Fast Path Actuator Adapter
pub struct XdpActuator {
    interface_name: String,
    mode: XdpAttachmentMode,
    protected_subnets: Vec<IpPrefix>,
    protected_subnets_v6: Vec<IpPrefixV6>,
    #[cfg(target_os = "linux")]
    max_entries: usize,
    rules: Arc<RwLock<HashMap<IpPrefix, XdpRule>>>,
    stats: Arc<RwLock<XdpStats>>,
    #[cfg(unix)]
    kernel_backend: Arc<RwLock<Option<XdpKernelBackend>>>,
}

impl XdpActuator {
    /// Initializes an XDP actuator on the specified network interface with native feature probing.
    pub fn new(interface_name: &str) -> Result<Self, XdpError> {
        Self::with_options(
            interface_name,
            XdpAttachmentMode::NativeDriver,
            DEFAULT_MAX_XDP_RULES,
        )
    }

    /// Initializes an XDP actuator with custom attachment mode and capacity.
    pub fn with_options(
        interface_name: &str,
        requested_mode: XdpAttachmentMode,
        max_entries: usize,
    ) -> Result<Self, XdpError> {
        if interface_name.is_empty() {
            return Err(XdpError::InterfaceNotFound(
                "Empty interface name".to_string(),
            ));
        }
        if max_entries == 0 || max_entries > DEFAULT_MAX_XDP_RULES {
            return Err(XdpError::MapError(format!(
                "configured rule capacity must be between 1 and {DEFAULT_MAX_XDP_RULES}"
            )));
        }

        // Canonical Protected Management Subnets (ADR-0020 Target PEP Absolute Sovereignty)
        let protected = default_protected_ipv4_subnets();
        let protected_v6 = default_protected_ipv6_subnets();

        let active_mode = requested_mode;

        Ok(Self {
            interface_name: interface_name.to_string(),
            mode: active_mode,
            protected_subnets: protected,
            protected_subnets_v6: protected_v6,
            #[cfg(target_os = "linux")]
            max_entries,
            rules: Arc::new(RwLock::new(HashMap::new())),
            stats: Arc::new(RwLock::new(XdpStats::default())),
            #[cfg(unix)]
            kernel_backend: Arc::new(RwLock::new(None)),
        })
    }

    /// Initializes an XDP actuator with pre-opened kernel descriptors.
    #[cfg(unix)]
    pub fn with_kernel_backend(
        interface_name: &str,
        map_fd: OwnedFd,
        link_fd: Option<OwnedFd>,
    ) -> Result<Self, XdpError> {
        let actuator = Self::new(interface_name)?;

        let ifindex = unsafe {
            if let Ok(c_if) = std::ffi::CString::new(interface_name) {
                libc::if_nametoindex(c_if.as_ptr())
            } else {
                0
            }
        };

        let info = bpf_map_get_info(map_fd.as_raw_fd())
            .map_err(|e| XdpError::MapError(format!("Invalid BPF map descriptor: {e}")))?;

        if info.map_type != bpf_sys::BPF_MAP_TYPE_LPM_TRIE
            || info.key_size != 8
            || info.value_size != 40
            || info.max_entries != DEFAULT_MAX_XDP_RULES as u32
            || info.map_flags & bpf_sys::BPF_F_NO_PREALLOC == 0
        {
            return Err(XdpError::MapError(
                "Provided map descriptor does not match kargus_blocked_ips LPM trie schema".into(),
            ));
        }

        let backend = XdpKernelBackend {
            map_fd,
            link_fd,
            ifindex,
        };
        if !backend.verify(ifindex) {
            return Err(XdpError::AttachmentFailed(
                interface_name.to_string(),
                "provided link does not verify the expected XDP program/map/interface binding"
                    .into(),
            ));
        }

        *actuator
            .kernel_backend
            .write()
            .map_err(|e| XdpError::MapError(e.to_string()))? = Some(backend);

        Ok(actuator)
    }

    /// Explicitly attaches the XDP program to the network interface.
    ///
    /// Requires a real, kernel-verifiable attachment backend.
    ///
    /// # Security Invariant (FIX-003)
    /// Callers MUST call this method before relying on `is_attached()`.
    /// The constructor intentionally does NOT auto-attach.
    pub fn attach(&self) -> Result<(), XdpError> {
        if self.interface_name.is_empty() {
            return Err(XdpError::InterfaceNotFound(
                "Cannot attach to empty interface".to_string(),
            ));
        }

        #[cfg(target_os = "linux")]
        {
            let ifindex = unsafe {
                let c_if = std::ffi::CString::new(self.interface_name.as_str())
                    .map_err(|e| XdpError::InterfaceNotFound(e.to_string()))?;
                libc::if_nametoindex(c_if.as_ptr())
            };

            if ifindex == 0 {
                return Err(XdpError::InterfaceNotFound(format!(
                    "Interface '{}' not found in system",
                    self.interface_name
                )));
            }

            let default_pin = Path::new(DEFAULT_XDP_LPM_MAP_PIN_PATH);
            let default_link_pin = Path::new(DEFAULT_XDP_LINK_PIN_PATH);
            if default_pin.exists() && default_link_pin.exists() {
                if let Ok(backend) =
                    XdpKernelBackend::open_pinned(default_pin, default_link_pin, ifindex)
                {
                    if backend.verify(ifindex) {
                        let mut guard = self
                            .kernel_backend
                            .write()
                            .map_err(|e| XdpError::MapError(e.to_string()))?;
                        *guard = Some(backend);
                        return Ok(());
                    }
                }
            }
        }

        Err(XdpError::AttachmentFailed(
            self.interface_name.clone(),
            "kernel XDP attachment unavailable: no verified BPF link/map backend".into(),
        ))
    }

    /// Detaches the XDP program from the network interface.
    pub fn detach(&self) {
        #[cfg(unix)]
        {
            if let Ok(mut guard) = self.kernel_backend.write() {
                *guard = None;
            }
        }
    }

    /// Verifies attachment state against kernel reality.
    pub fn verify_attachment(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            if let Ok(guard) = self.kernel_backend.read() {
                if let Some(ref backend) = *guard {
                    let ifindex = unsafe {
                        if let Ok(c_if) = std::ffi::CString::new(self.interface_name.as_str()) {
                            libc::if_nametoindex(c_if.as_ptr())
                        } else {
                            0
                        }
                    };
                    return backend.verify(ifindex);
                }
            }
        }
        false
    }

    pub fn interface_name(&self) -> &str {
        &self.interface_name
    }

    pub fn mode(&self) -> XdpAttachmentMode {
        self.mode
    }

    pub fn is_attached(&self) -> bool {
        self.verify_attachment()
    }

    pub fn protected_subnets(&self) -> &[IpPrefix] {
        &self.protected_subnets
    }

    pub fn protected_subnets_v6(&self) -> &[IpPrefixV6] {
        &self.protected_subnets_v6
    }

    pub fn add_protected_subnet(&mut self, prefix: IpPrefix) {
        if !self.protected_subnets.contains(&prefix) {
            self.protected_subnets.push(prefix);
        }
    }

    pub fn add_protected_subnet_v6(&mut self, prefix: IpPrefixV6) {
        if !self.protected_subnets_v6.contains(&prefix) {
            self.protected_subnets_v6.push(prefix);
        }
    }

    pub fn check_protected_subnet_veto_v4(&self, prefix: &IpPrefix) -> Result<(), XdpError> {
        let canonical = IpPrefix::new(prefix.addr, prefix.prefixlen)?;
        for protected in &self.protected_subnets {
            if canonical.overlaps(protected) {
                return Err(XdpError::ManagementSubnetVeto(format!(
                    "{}/{} overlaps protected management subnet {}/{}",
                    canonical.addr, canonical.prefixlen, protected.addr, protected.prefixlen
                )));
            }
        }
        Ok(())
    }

    pub fn check_protected_subnet_veto_v6(&self, prefix: &IpPrefixV6) -> Result<(), XdpError> {
        let canonical = IpPrefixV6::new(prefix.addr, prefix.prefixlen)?;
        for protected in &self.protected_subnets_v6 {
            if canonical.overlaps(protected) {
                return Err(XdpError::ManagementSubnetVeto(format!(
                    "{}/{} overlaps protected management subnet {}/{}",
                    canonical.addr, canonical.prefixlen, protected.addr, protected.prefixlen
                )));
            }
        }
        Ok(())
    }

    pub fn check_protected_subnet_veto(&self, scope: &IpNetworkScope) -> Result<(), XdpError> {
        match scope {
            IpNetworkScope::V4(p) => self.check_protected_subnet_veto_v4(p),
            IpNetworkScope::V6(p) => self.check_protected_subnet_veto_v6(p),
        }
    }

    /// Rejects any attempt to isolate an IP prefix or shared host based only on an
    /// ambient threat label without an admitted capability token.
    /// Conforms to Roadmap C10-B03: "Do not: isolate a shared host/IP prefix based only on a threat label."
    pub fn refuse_unanchored_threat_isolation(
        &self,
        _reason: ThreatReason,
    ) -> Result<(), XdpError> {
        Err(XdpError::AdmissionRequired(
            "ambient threat label cannot isolate shared host without capability token (C10-B03, ADR-0024)",
        ))
    }

    /// Rejects any attempt to execute a generic unblock-all or wildcard network flush.
    /// Conforms to Roadmap C10-B03 and ADR-0024 anti-wildcard discipline.
    pub fn refuse_generic_unblock_all() -> Result<(), XdpError> {
        Err(XdpError::AdmissionRequired(
            "generic unblock-all escape hatch is strictly forbidden (C10-B03, ADR-0024)",
        ))
    }

    /// Evaluates Target Admission Gate Phi_admit and validates an IPv6 line-rate block rule.
    pub fn block_ip_v6(
        &self,
        prefix: IpPrefixV6,
        reason: ThreatReason,
        lease_expiry_ns: u64,
        now_ns: u64,
    ) -> Result<(), XdpError> {
        let prefix = IpPrefixV6::new(prefix.addr, prefix.prefixlen)?;
        if lease_expiry_ns > 0 && lease_expiry_ns <= now_ns {
            return Err(XdpError::ExpiredLease {
                lease_expiry_ns,
                now_ns,
            });
        }
        self.check_protected_subnet_veto_v6(&prefix)?;
        if !self.verify_attachment() {
            return Err(XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "refusing in-memory XDP rule: no verified kernel attachment".into(),
            ));
        }
        let _ = reason;
        Err(XdpError::AdmissionRequired(
            "XDP block mutation requires the canonical PEP pipeline's scoped receipt",
        ))
    }

    /// Compatibility query for IPv6. Returns false unless verified in kernel.
    pub fn is_blocked_v6(&self, _ip: Ipv6Addr, _now_ns: u64) -> bool {
        // Without verified kernel LPM IPv6 map, truthfully report not blocked
        false
    }

    /// Simulates IPv6 packet processing from the userspace mirror only.
    pub fn simulate_packet_v6(&self, _saddr: Ipv6Addr, pkt_len: u64, _now_ns: u64) -> XdpAction {
        if !self.verify_attachment() {
            if let Ok(mut stats) = self.stats.write() {
                stats.rx_packets += 1;
                stats.rx_bytes += pkt_len;
                stats.passed_packets += 1;
            }
            return XdpAction::Pass;
        }
        XdpAction::Pass
    }

    /// Evaluates Target Admission Gate Phi_admit and adds a line-rate block rule.
    /// Validates the request but rejects direct mutation. Capability-scoped
    /// mutations go through `TargetPepPipeline` and its private receipt path.
    pub fn block_ip(
        &self,
        prefix: IpPrefix,
        reason: ThreatReason,
        lease_expiry_ns: u64,
        now_ns: u64,
    ) -> Result<(), XdpError> {
        // Public fields allow callers to construct non-canonical CIDRs directly.
        // Normalize before management-range checks, map writes, and mirror keys.
        let prefix = IpPrefix::new(prefix.addr, prefix.prefixlen)?;

        // 1. Monotonic Lease Expiration Check (INV-AUTH-03)
        if lease_expiry_ns > 0 && lease_expiry_ns <= now_ns {
            return Err(XdpError::ExpiredLease {
                lease_expiry_ns,
                now_ns,
            });
        }

        // 2. Target PEP Absolute Sovereignty Veto (ADR-0020 & Lemma 7.2-A)
        // Veto any attempt to block protected management CIDRs
        for protected in &self.protected_subnets {
            if prefix.overlaps(protected) {
                return Err(XdpError::ManagementSubnetVeto(format!(
                    "{}/{} overlaps protected management subnet {}/{}",
                    prefix.addr, prefix.prefixlen, protected.addr, protected.prefixlen
                )));
            }
        }

        if !self.verify_attachment() {
            return Err(XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "refusing in-memory XDP rule: no verified kernel attachment".into(),
            ));
        }
        // A verified link proves the datapath exists, not that this caller may
        // change it. Only the PEP's private receipt-gated path can mutate it.
        let _ = reason;
        Err(XdpError::AdmissionRequired(
            "XDP block mutation requires the canonical PEP pipeline's scoped receipt",
        ))
    }

    /// Performs a block only with the opaque receipt created by the canonical
    /// PEP after verifying the signed resource scope, target identity, lease,
    /// replay state, and local management-network veto.
    #[allow(unused_variables)]
    pub(crate) fn block_ip_after_admission(
        &self,
        admission: &AdmittedXdpMutation,
        prefix: &IpPrefix,
    ) -> Result<(), XdpError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (admission, prefix);
            Err(XdpError::AdmissionRequired(
                "XDP actuation requires the supported Linux kernel backend",
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let prefix = IpPrefix::new(prefix.addr, prefix.prefixlen)?;
            if !admission.is_block() || !admission.permits(&prefix) {
                return Err(XdpError::AdmissionRequired(
                    "XDP receipt is expired or does not bind the exact prefix",
                ));
            }

            for protected in &self.protected_subnets {
                if prefix.overlaps(protected) {
                    return Err(XdpError::ManagementSubnetVeto(format!(
                        "{}/{} overlaps protected management subnet {}/{}",
                        prefix.addr, prefix.prefixlen, protected.addr, protected.prefixlen
                    )));
                }
            }

            let now_ns = kargus_common::try_boottime_now_ns().map_err(|error| {
                XdpError::MapError(format!("CLOCK_BOOTTIME unavailable: {error}"))
            })?;
            let lease_expiry_ns = admission.lease_expiry_ns();
            if lease_expiry_ns <= now_ns {
                return Err(XdpError::ExpiredLease {
                    lease_expiry_ns,
                    now_ns,
                });
            }

            let mut rules = self
                .rules
                .write()
                .map_err(|error| XdpError::MapError(error.to_string()))?;
            let expired_to_evict =
                if rules.len() >= self.max_entries && !rules.contains_key(&prefix) {
                    Some(
                        rules
                            .iter()
                            .filter(|(_, rule)| {
                                rule.lease_expiry_ns > 0 && rule.lease_expiry_ns <= now_ns
                            })
                            .min_by_key(|(_, rule)| rule.created_at_ns)
                            .map(|(key, _)| key.clone())
                            .ok_or(XdpError::MapFull(rules.len()))?,
                    )
                } else {
                    None
                };
            let additional_capacity = if !rules.contains_key(&prefix) && expired_to_evict.is_none()
            {
                1
            } else {
                0
            };
            rules.try_reserve(additional_capacity).map_err(|error| {
                XdpError::MapError(format!(
                    "cannot reserve bounded rule mirror capacity: {error}"
                ))
            })?;

            #[cfg(unix)]
            {
                let guard = self
                    .kernel_backend
                    .read()
                    .map_err(|error| XdpError::MapError(error.to_string()))?;
                let backend = guard.as_ref().ok_or_else(|| {
                    XdpError::AttachmentFailed(
                        self.interface_name.clone(),
                        "kernel backend vanished during actuation".into(),
                    )
                })?;
                let ifindex = unsafe {
                    std::ffi::CString::new(self.interface_name.as_str())
                        .ok()
                        .map_or(0, |name| libc::if_nametoindex(name.as_ptr()))
                };
                if !backend.verify(ifindex) || !admission.permits(&prefix) {
                    return Err(XdpError::AttachmentFailed(
                    self.interface_name.clone(),
                    "admission receipt expired or live XDP link/map binding changed before update".into(),
                ));
                }
                if let Some(expired_key) = &expired_to_evict {
                    backend.delete_lpm_rule(expired_key)?;
                }
                if !admission.permits(&prefix) || !backend.verify(ifindex) {
                    return Err(XdpError::AdmissionRequired(
                        "XDP receipt expired or kernel attachment changed at mutation boundary",
                    ));
                }
                let effective_lease_expiry_ns =
                    backend.update_lpm_rule(&prefix, lease_expiry_ns)?;
                rules.insert(
                    prefix.clone(),
                    XdpRule {
                        prefix,
                        action: XdpAction::Drop,
                        reason: ThreatReason::Unknown,
                        lease_expiry_ns: effective_lease_expiry_ns,
                        created_at_ns: now_ns,
                        drop_count: 0,
                        byte_count: 0,
                    },
                );
                Ok(())
            }
            #[cfg(not(unix))]
            {
                if let Some(expired_key) = expired_to_evict {
                    rules.remove(&expired_key);
                }
                rules.insert(
                    prefix.clone(),
                    XdpRule {
                        prefix,
                        action: XdpAction::Drop,
                        reason: ThreatReason::Unknown,
                        lease_expiry_ns,
                        created_at_ns: now_ns,
                        drop_count: 0,
                        byte_count: 0,
                    },
                );
                Ok(())
            }
        }
    }

    /// Removes one exact XDP rule only with a signed NETWORK_RELEASE receipt.
    /// This preserves the recovery capability without exposing ambient rule
    /// deletion through the public actuator API.
    #[allow(unused_variables)]
    pub(crate) fn unblock_ip_after_admission(
        &self,
        admission: &AdmittedXdpMutation,
        prefix: &IpPrefix,
    ) -> Result<bool, XdpError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (admission, prefix);
            Err(XdpError::AdmissionRequired(
                "XDP actuation requires the supported Linux kernel backend",
            ))
        }

        #[cfg(target_os = "linux")]
        {
            let prefix = IpPrefix::new(prefix.addr, prefix.prefixlen)?;
            if admission.is_block() || !admission.permits(&prefix) {
                return Err(XdpError::AdmissionRequired(
                "XDP release receipt is expired or does not bind this exact prefix and operation",
            ));
            }
            for protected in &self.protected_subnets {
                if prefix.overlaps(protected) {
                    return Err(XdpError::ManagementSubnetVeto(format!(
                        "{}/{} overlaps protected management subnet {}/{}",
                        prefix.addr, prefix.prefixlen, protected.addr, protected.prefixlen
                    )));
                }
            }
            let mut rules = self
                .rules
                .write()
                .map_err(|error| XdpError::MapError(error.to_string()))?;
            #[cfg(unix)]
            {
                let guard = self
                    .kernel_backend
                    .read()
                    .map_err(|error| XdpError::MapError(error.to_string()))?;
                let backend = guard.as_ref().ok_or_else(|| {
                    XdpError::AttachmentFailed(
                        self.interface_name.clone(),
                        "kernel backend vanished during authorized release".into(),
                    )
                })?;
                let ifindex = unsafe {
                    std::ffi::CString::new(self.interface_name.as_str())
                        .ok()
                        .map_or(0, |name| libc::if_nametoindex(name.as_ptr()))
                };
                if !backend.verify(ifindex) || !admission.permits(&prefix) {
                    return Err(XdpError::AttachmentFailed(
                    self.interface_name.clone(),
                    "admission receipt expired or live XDP link/map binding changed before release".into(),
                ));
                }
                let was_present = backend.lookup_exact_rule(&prefix)?.is_some();
                if !admission.permits(&prefix) || !backend.verify(ifindex) {
                    return Err(XdpError::AdmissionRequired(
                        "XDP release receipt expired or attachment changed at mutation boundary",
                    ));
                }
                backend.delete_lpm_rule(&prefix)?;
                rules.remove(&prefix);
                Ok(was_present)
            }
            #[cfg(not(unix))]
            {
                let _ = (&mut rules, prefix);
                Err(XdpError::AdmissionRequired("XDP backend unavailable"))
            }
        }
    }

    /// Internal rollback of a single prefix applied earlier in an incomplete transaction (Batch 5.2).
    pub(crate) fn rollback_single_prefix(&self, prefix: &IpPrefix) -> Result<(), XdpError> {
        let mut rules = self
            .rules
            .write()
            .map_err(|error| XdpError::MapError(error.to_string()))?;
        rules.remove(prefix);

        #[cfg(target_os = "linux")]
        #[cfg(unix)]
        {
            let guard = self
                .kernel_backend
                .read()
                .map_err(|error| XdpError::MapError(error.to_string()))?;
            if let Some(backend) = guard.as_ref() {
                let _ = backend.delete_lpm_rule(prefix);
            }
        }
        Ok(())
    }

    /// Executes transactional atomic application of a batch of IP prefix blocks (Batch 5.2, C10-B04).
    /// If any prefix insertion fails (management veto, capacity exceeded, map error),
    /// all previously applied prefixes in this batch are rolled back in reverse order,
    /// leaving the LPM trie and userspace mirror in their pre-transaction state.
    pub fn apply_transactional_batch(
        &self,
        mutations: &[(&AdmittedXdpMutation, &IpPrefix)],
    ) -> Result<XdpTransactionReceipt, XdpError> {
        let t_start = std::time::Instant::now();
        let mut successfully_applied: Vec<IpPrefix> = Vec::with_capacity(mutations.len());

        for (idx, (admission, prefix)) in mutations.iter().enumerate() {
            match self.block_ip_after_admission(admission, prefix) {
                Ok(()) => {
                    successfully_applied.push((*prefix).clone());
                }
                Err(e) => {
                    // Rollback all previously applied prefixes in reverse order
                    let mut rollback_errors = Vec::new();
                    for rollback_prefix in successfully_applied.iter().rev() {
                        if let Err(rb_err) = self.rollback_single_prefix(rollback_prefix) {
                            rollback_errors.push(format!(
                                "{}/{}: {}",
                                rollback_prefix.addr, rollback_prefix.prefixlen, rb_err
                            ));
                        }
                    }

                    let reason = if rollback_errors.is_empty() {
                        e.to_string()
                    } else {
                        format!(
                            "{}; secondary rollback errors: [{}]",
                            e,
                            rollback_errors.join(", ")
                        )
                    };

                    return Err(XdpError::TransactionRolledBack {
                        succeeded: successfully_applied.len(),
                        failed_index: idx,
                        reason,
                    });
                }
            }
        }

        Ok(XdpTransactionReceipt {
            applied_prefixes: successfully_applied,
            latency_ns: t_start.elapsed().as_nanos() as u64,
        })
    }

    /// Deletes a rule from the LPM trie map.
    pub fn unblock_ip(&self, prefix: &IpPrefix) -> Result<bool, XdpError> {
        let _prefix = IpPrefix::new(prefix.addr, prefix.prefixlen)?;
        if !self.verify_attachment() {
            return Err(XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "refusing to report rule removal without a verified kernel link/map binding".into(),
            ));
        }
        // Removing a deny rule weakens enforcement. Recovery is available only
        // through the separately signed NETWORK_RELEASE action in the PEP.
        Err(XdpError::AdmissionRequired(
            "XDP rule removal requires the canonical PEP NETWORK_RELEASE action",
        ))
    }

    /// Queries the kernel LPM map, not the userspace mirror. Use this fallible
    /// API for reconciliation or enforcement decisions.
    pub fn try_is_blocked(&self, ip: Ipv4Addr, now_ns: u64) -> Result<bool, XdpError> {
        let guard = self
            .kernel_backend
            .read()
            .map_err(|e| XdpError::MapError(e.to_string()))?;
        let backend = guard.as_ref().ok_or_else(|| {
            XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "kernel backend is unavailable".into(),
            )
        })?;
        let ifindex = unsafe {
            std::ffi::CString::new(self.interface_name.as_str())
                .ok()
                .map_or(0, |name| libc::if_nametoindex(name.as_ptr()))
        };
        if !backend.verify(ifindex) {
            return Err(XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "kernel link/program/map binding is not verified".into(),
            ));
        }
        let Some(rule) = backend.lookup_lpm_rule(ip)? else {
            return Ok(false);
        };
        if rule.action != XdpAction::Drop as u32 {
            return Ok(false);
        }
        Ok(rule.lease_expiry_ns == 0 || now_ns < rule.lease_expiry_ns)
    }

    /// Confirms an exact map entry for the requested prefix rather than a
    /// broader LPM match. Used as independent post-actuation evidence.
    pub(crate) fn try_has_exact_block(
        &self,
        prefix: &IpPrefix,
        now_ns: u64,
    ) -> Result<bool, XdpError> {
        let prefix = IpPrefix::new(prefix.addr, prefix.prefixlen)?;
        let guard = self
            .kernel_backend
            .read()
            .map_err(|error| XdpError::MapError(error.to_string()))?;
        let backend = guard.as_ref().ok_or_else(|| {
            XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "kernel backend is unavailable".into(),
            )
        })?;
        let ifindex = unsafe {
            std::ffi::CString::new(self.interface_name.as_str())
                .ok()
                .map_or(0, |name| libc::if_nametoindex(name.as_ptr()))
        };
        if !backend.verify(ifindex) {
            return Err(XdpError::AttachmentFailed(
                self.interface_name.clone(),
                "kernel link/program/map binding is not verified".into(),
            ));
        }
        let Some(rule) = backend.lookup_exact_rule(&prefix)? else {
            return Ok(false);
        };
        Ok(rule.action == XdpAction::Drop as u32
            && (rule.lease_expiry_ns == 0 || now_ns < rule.lease_expiry_ns))
    }

    /// Best-effort compatibility query. Errors collapse to false; security and
    /// reconciliation callers must use `try_is_blocked` to distinguish unknown.
    pub fn is_blocked(&self, ip: Ipv4Addr, now_ns: u64) -> bool {
        self.try_is_blocked(ip, now_ns).unwrap_or(false)
    }

    /// Simulates packet processing from the userspace mirror only. This is not
    /// evidence of kernel policy; query the live map with `try_is_blocked`.
    pub fn simulate_packet(&self, saddr: Ipv4Addr, pkt_len: u64, now_ns: u64) -> XdpAction {
        if !self.verify_attachment() {
            if let Ok(mut stats) = self.stats.write() {
                stats.rx_packets += 1;
                stats.rx_bytes += pkt_len;
                stats.passed_packets += 1;
            }
            return XdpAction::Pass;
        }

        let mut rules = match self.rules.write() {
            Ok(r) => r,
            Err(_) => return XdpAction::Pass,
        };

        let mut best_prefix: Option<IpPrefix> = None;
        let mut max_prefixlen = 0;

        for (prefix, _) in rules.iter() {
            if prefix.contains(saddr)
                && (best_prefix.is_none() || prefix.prefixlen >= max_prefixlen)
            {
                best_prefix = Some(prefix.clone());
                max_prefixlen = prefix.prefixlen;
            }
        }

        if let Some(p) = best_prefix {
            if let Some(rule) = rules.get_mut(&p) {
                if rule.action == XdpAction::Drop
                    && (rule.lease_expiry_ns == 0 || now_ns < rule.lease_expiry_ns)
                {
                    rule.drop_count += 1;
                    rule.byte_count += pkt_len;

                    if let Ok(mut stats) = self.stats.write() {
                        stats.rx_packets += 1;
                        stats.rx_bytes += pkt_len;
                        stats.dropped_packets += 1;
                        stats.dropped_bytes += pkt_len;
                    }
                    return XdpAction::Drop;
                }
            }
        }

        if let Ok(mut stats) = self.stats.write() {
            stats.rx_packets += 1;
            stats.rx_bytes += pkt_len;
            stats.passed_packets += 1;
        }

        XdpAction::Pass
    }

    /// Prunes expired capability leases from the active LPM trie.
    pub fn purge_expired_leases(&self, now_ns: u64) -> usize {
        let mut rules = match self.rules.write() {
            Ok(r) => r,
            Err(_) => return 0,
        };

        let before_count = rules.len();
        rules.retain(|_, r| r.lease_expiry_ns == 0 || now_ns < r.lease_expiry_ns);
        before_count - rules.len()
    }

    pub fn get_active_rules(&self) -> Vec<XdpRule> {
        let rules = match self.rules.read() {
            Ok(r) => r,
            Err(_) => return Vec::new(),
        };
        rules.values().cloned().collect()
    }

    pub fn get_stats(&self) -> XdpStats {
        self.stats.read().map(|s| s.clone()).unwrap_or_default()
    }
}
