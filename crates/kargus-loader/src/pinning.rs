//! # pinning.rs
//! Secure BPF Map Pinning, Directory Confinement & Single-Writer Locking.
//! Conforms to REQ-KERN-001, ADR-0015, and Section 5.1.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};

pub struct PinnedBpfMapManager {
    base_dir: PathBuf,
    lock_file: File,
}

impl PinnedBpfMapManager {
    /// Opens or initializes the pinned BPF map directory (default: /sys/fs/bpf/kargus).
    /// Requires private mode 0700 and acquires single-writer advisory lock.
    pub fn open_or_init(base_dir: impl AsRef<Path>) -> io::Result<Self> {
        let base_dir = base_dir.as_ref().to_path_buf();
        if !base_dir.exists() {
            fs::create_dir_all(&base_dir)?;
            let mut perms = fs::metadata(&base_dir)?.permissions();
            // Default to mode 0770 to allow delegated service users in the kargus group
            // (e.g. _kargus-pep) read/write access to pinned BPF maps, while strictly
            // prohibiting world/other access.
            perms.set_mode(0o770);
            fs::set_permissions(&base_dir, perms)?;
        }

        let meta = fs::symlink_metadata(&base_dir)?;
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "BPF pin path is not a directory",
            ));
        }
        #[cfg(target_os = "linux")]
        {
            let mode = meta.permissions().mode();
            if mode & 0o007 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "BPF pin directory must prohibit world access (mode 0700 or 0770 required)",
                ));
            }
        }

        // bpffs accepts pinned BPF objects, not regular lock files. Lock the
        // directory inode itself, keeping one writer without another pathname.
        let mut options = OpenOptions::new();
        options
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW);
        let lock_file = options.open(&base_dir)?;

        #[cfg(unix)]
        {
            let ret = unsafe { libc::flock(lock_file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if ret != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "Another kargus-loader instance holds exclusive lock on pinned maps",
                ));
            }
        }

        Ok(Self {
            base_dir,
            lock_file,
        })
    }

    pub fn map_path(&self, map_name: &str) -> PathBuf {
        self.base_dir.join(map_name)
    }
}

impl Drop for PinnedBpfMapManager {
    fn drop(&mut self) {
        #[cfg(unix)]
        unsafe {
            let _ = libc::flock(self.lock_file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
