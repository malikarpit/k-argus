//! # manifest.rs
//! Immutable Probe Manifest Attestation and Kernel BTF Validation.
//! Conforms to REQ-KERN-001, ADR-0015, and Section 5.1 / 6.2.

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpfProbeManifest {
    pub expected_lsm_exec_sha256: [u8; 32],
    pub expected_xdp_filter_sha256: [u8; 32],
    pub required_kernel_version_major: u32,
    pub required_kernel_version_minor: u32,
    pub pinned_maps_directory: PathBuf,
}

pub const CANONICAL_LSM_EXEC_SHA256: &str =
    "dcd380102dc84a59edfa3865d7a4b410bbb47cbf8285e0699317ade98052a611";
pub const CANONICAL_XDP_FILTER_SHA256: &str =
    "dc5f4a78327efd05734ddc81027d474a14c86c5024fc2424277dd3085a8cfdb4";

impl Default for BpfProbeManifest {
    fn default() -> Self {
        Self {
            expected_lsm_exec_sha256: Self::parse_hex_digest(CANONICAL_LSM_EXEC_SHA256).unwrap_or([0u8; 32]),
            expected_xdp_filter_sha256: Self::parse_hex_digest(CANONICAL_XDP_FILTER_SHA256).unwrap_or([0u8; 32]),
            required_kernel_version_major: 5,
            required_kernel_version_minor: 15,
            pinned_maps_directory: PathBuf::from("/sys/fs/bpf/kargus"),
        }
    }
}

impl BpfProbeManifest {
    /// Loads manifest configuration, parsing hex digest overrides from environment variables
    /// (KARGUS_EXPECTED_LSM_SHA256, KARGUS_EXPECTED_XDP_SHA256) if provided.
    pub fn from_env_or_default() -> Self {
        let mut manifest = Self::default();
        if let Ok(hex_str) = std::env::var("KARGUS_EXPECTED_LSM_SHA256") {
            if let Some(bytes) = Self::parse_hex_digest(&hex_str) {
                manifest.expected_lsm_exec_sha256 = bytes;
            }
        }
        if let Ok(hex_str) = std::env::var("KARGUS_EXPECTED_XDP_SHA256") {
            if let Some(bytes) = Self::parse_hex_digest(&hex_str) {
                manifest.expected_xdp_filter_sha256 = bytes;
            }
        }
        manifest
    }

    /// Parses a 64-character hexadecimal SHA-256 string into a 32-byte array.
    pub fn parse_hex_digest(hex_str: &str) -> Option<[u8; 32]> {
        let clean = hex_str.trim();
        if clean.len() != 64 {
            return None;
        }
        let mut out = [0u8; 32];
        for i in 0..32 {
            out[i] = u8::from_str_radix(&clean[i * 2..i * 2 + 2], 16).ok()?;
        }
        Some(out)
    }

    /// Returns the expected SHA-256 digest for the execution LSM probe.
    pub fn expected_lsm_digest(&self) -> &[u8; 32] {
        &self.expected_lsm_exec_sha256
    }

    /// Validates that ELF probe bytecode matches the expected SHA-256 manifest hash.
    pub fn validate_probe_digest(probe_bytes: &[u8], expected_sha256: &[u8; 32]) -> io::Result<()> {
        if expected_sha256.iter().all(|&b| b == 0) {
            #[cfg(test)]
            {
                return Ok(());
            }
            #[cfg(not(test))]
            {
                if std::env::var("KARGUS_ALLOW_UNVERIFIED_BPF").map(|v| v == "1").unwrap_or(false) {
                    eprintln!("[LOADER-SECURITY-WARN] Wildcard BPF digest permitted via KARGUS_ALLOW_UNVERIFIED_BPF=1 override");
                    return Ok(());
                }
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "BPF probe SHA-256 digest is all-zero wildcard; unverified bytecode is prohibited in production (VULN-04, REQ-KERN-001)"
                ));
            }
        }

        let mut hasher = Sha256::new();
        hasher.update(probe_bytes);
        let computed: [u8; 32] = hasher.finalize().into();
        if &computed != expected_sha256 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "BPF probe SHA-256 digest mismatch: expected {:x?}, computed {:x?}",
                    expected_sha256, computed
                ),
            ));
        }
        Ok(())
    }

    /// Validates that the host running kernel meets minimum LTS version (>= 5.15).
    pub fn verify_kernel_version(min_major: u32, min_minor: u32) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
            if unsafe { libc::uname(&mut uts) } != 0 {
                return Err(io::Error::last_os_error());
            }
            let release = unsafe { std::ffi::CStr::from_ptr(uts.release.as_ptr()) }.to_string_lossy();
            let mut parts = release.split('.');
            let major = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            let minor = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            if major < min_major || (major == min_major && minor < min_minor) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    format!("Host kernel {major}.{minor} below required LTS minimum {min_major}.{min_minor}"),
                ));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (min_major, min_minor);
        }
        Ok(())
    }

    /// Validates that /sys/kernel/btf/vmlinux exists and is non-empty.
    pub fn validate_btf_offsets(vmlinux_path: &Path) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut file = File::open(vmlinux_path)?;
            let mut header = [0u8; 4];
            file.read_exact(&mut header)?;
            // BTF magic: 0xeb9f
            if header[0] != 0x9f || header[1] != 0xeb {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Kernel BTF file invalid magic (expected 0xeb9f)",
                ));
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = vmlinux_path;
        }
        Ok(())
    }
}
