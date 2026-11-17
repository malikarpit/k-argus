//! Bounded D03/M3 attribution seam for an independently verified inventory.
//!
//! This table does not establish ownership, authenticate a handoff, sign an
//! event, or grant authority. Its caller must bind entries to live owned leaf
//! identities and pass the actual kernel boot ID at each lookup. The current
//! kernel ABI leaves the event boot field zero; a nonzero field must agree.
use kargus_common::KargusEventRecord;

pub const MAX_ROUTES: usize = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CgroupRoute {
    pub node: u8,
    pub cgroup_id: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteError {
    InvalidBoot,
    InvalidInventory,
    DuplicateNode,
    DuplicateCgroup,
    BootMismatch,
    UnknownCgroup,
}

/// Immutable, allocation-free lookup after construction. Node identifiers are
/// topology labels, never observer identities or independent evidence sources.
pub struct CgroupRoutes {
    boot: [u8; 16],
    entries: [Option<CgroupRoute>; MAX_ROUTES],
}

impl CgroupRoutes {
    pub fn new(boot: [u8; 16], routes: &[CgroupRoute]) -> Result<Self, RouteError> {
        if boot == [0; 16] {
            return Err(RouteError::InvalidBoot);
        }
        if routes.is_empty() || routes.len() > MAX_ROUTES {
            return Err(RouteError::InvalidInventory);
        }
        let mut entries = [None; MAX_ROUTES];
        for (index, route) in routes.iter().copied().enumerate() {
            if route.node == 0 || route.node as usize > MAX_ROUTES || route.cgroup_id == 0 {
                return Err(RouteError::InvalidInventory);
            }
            if routes[..index].iter().any(|other| other.node == route.node) {
                return Err(RouteError::DuplicateNode);
            }
            if routes[..index]
                .iter()
                .any(|other| other.cgroup_id == route.cgroup_id)
            {
                return Err(RouteError::DuplicateCgroup);
            }
            entries[index] = Some(route);
        }
        Ok(Self { boot, entries })
    }

    pub fn lookup(
        &self,
        record: &KargusEventRecord,
        actual_boot: [u8; 16],
    ) -> Result<u8, RouteError> {
        if actual_boot != self.boot
            || (record.anchor.host_boot_uuid != [0; 16]
                && record.anchor.host_boot_uuid != self.boot)
        {
            return Err(RouteError::BootMismatch);
        }
        let cgroup = record.anchor.cgroup_id();
        self.entries
            .iter()
            .flatten()
            .find(|route| route.cgroup_id == cgroup)
            .map(|route| route.node)
            .ok_or(RouteError::UnknownCgroup)
    }
}

/// Candidate leaf metadata, supplied by an ownership verifier. A pathname and
/// inode alone do not prove that a logical node owns this cgroup.
#[derive(Debug, Clone)]
pub struct CgroupLeaf {
    pub node: u8,
    pub relative_path: String,
    pub cgroup_id: u64,
}

/// Descriptor-pinned candidate inventory. This validates cgroup-v2 objects but
/// intentionally does not attest owner metadata or authorize a handoff.
pub struct PinnedCgroupRoutes {
    routes: CgroupRoutes,
    resolver: kargus_common::CgroupDescriptorResolver,
    leaves: Vec<(CgroupLeaf, kargus_common::PinnedCgroupHandle)>,
}

impl PinnedCgroupRoutes {
    /// Resolve only beneath the real cgroup-v2 root. Callers must independently
    /// validate that each boot/node/path/inode tuple belongs to the owned run.
    pub fn open(boot: [u8; 16], leaves: &[CgroupLeaf]) -> std::io::Result<Self> {
        if leaves.is_empty() || leaves.len() > MAX_ROUTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid inventory size",
            ));
        }
        let routes: Vec<_> = leaves
            .iter()
            .map(|leaf| CgroupRoute {
                node: leaf.node,
                cgroup_id: leaf.cgroup_id,
            })
            .collect();
        let routes = CgroupRoutes::new(boot, &routes).map_err(|error| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{error:?}"))
        })?;
        let resolver = kargus_common::CgroupDescriptorResolver::open_system()?;
        let mut pinned = Vec::with_capacity(leaves.len());
        for leaf in leaves {
            let handle = resolver.resolve_and_verify(&leaf.relative_path, leaf.cgroup_id)?;
            pinned.push((leaf.clone(), handle));
        }
        Ok(Self {
            routes,
            resolver,
            leaves: pinned,
        })
    }

    /// Reopen each registered path and check the original held descriptor. This
    /// is an explicit control-plane check, not a per-event hot-path operation.
    pub fn validate_live(&self, actual_boot: [u8; 16]) -> std::io::Result<()> {
        if actual_boot != self.routes.boot {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "boot mismatch",
            ));
        }
        for (leaf, handle) in &self.leaves {
            if handle.cgroup_id() != leaf.cgroup_id {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "pinned identity mismatch",
                ));
            }
            #[cfg(target_os = "linux")]
            {
                let mut stat: libc::stat = unsafe { std::mem::zeroed() };
                if unsafe { libc::fstat(handle.as_raw_fd(), &mut stat) } != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if stat.st_ino != leaf.cgroup_id || stat.st_nlink == 0 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "detached cgroup",
                    ));
                }
            }
            let fresh = self
                .resolver
                .resolve_and_verify(&leaf.relative_path, leaf.cgroup_id)?;
            if fresh.cgroup_id() != handle.cgroup_id() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "replaced cgroup",
                ));
            }
        }
        Ok(())
    }

    /// Lookup is structural only; caller must first establish current boot,
    /// independently authorized ownership, and a live validation policy.
    pub fn lookup(
        &self,
        record: &KargusEventRecord,
        actual_boot: [u8; 16],
    ) -> Result<u8, RouteError> {
        self.routes.lookup(record, actual_boot)
    }
}
