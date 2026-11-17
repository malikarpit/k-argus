//! Opt-in D03/M3 routing for events from independently owned logical nodes.
//! The root-owned inventory and pinned cgroup descriptors establish routing
//! inputs; logical node labels do not create independent signer identities.

#[cfg(target_os = "linux")]
use crate::cgroup_routing::CgroupLeaf;
use crate::cgroup_routing::{PinnedCgroupRoutes, RouteError};
use kargus_common::KargusEventRecord;
#[cfg(target_os = "linux")]
use serde::Deserialize;
#[cfg(target_os = "linux")]
use std::fs;
use std::io;
#[cfg(any(target_os = "linux", test))]
use std::path::Component;
use std::path::{Path, PathBuf};

#[cfg(target_os = "linux")]
const MAX_MANIFEST_BYTES: u64 = 64 * 1024;

#[cfg(target_os = "linux")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u8,
    host_boot_uuid: String,
    routes: Vec<RouteEntry>,
}

#[cfg(target_os = "linux")]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteEntry {
    node_id: u8,
    relative_cgroup_path: String,
    cgroup_id: u64,
    endpoint_path: PathBuf,
    expected_peer_uid: u32,
}

#[derive(Debug)]
pub struct RouteTarget {
    pub node_id: u8,
    pub endpoint: PathBuf,
    pub expected_peer_uid: u32,
}

pub struct NodeRouter {
    boot: [u8; 16],
    pinned: PinnedCgroupRoutes,
    targets: Vec<RouteTarget>,
}

impl NodeRouter {
    /// Load an explicitly activated inventory. Linux requires a root-owned,
    /// non-group/world-writable file, bound to the running kernel boot UUID.
    pub fn load(path: &Path) -> io::Result<Self> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = path;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "node routing requires Linux",
            ))
        }

        #[cfg(target_os = "linux")]
        {
            use std::io::Read;
            use std::os::unix::fs::MetadataExt;
            use std::os::unix::fs::OpenOptionsExt;
            validate_root_owned_parents(path)?;
            let file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file()
                || metadata.uid() != 0
                || metadata.mode() & 0o022 != 0
                || metadata.len() == 0
                || metadata.len() > MAX_MANIFEST_BYTES
            {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "route inventory must be a bounded root-owned regular file not writable by group or others"));
            }
            let mut bytes = Vec::with_capacity(metadata.len() as usize);
            file.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes)?;
            if bytes.len() as u64 > MAX_MANIFEST_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "route inventory exceeds size bound",
                ));
            }
            validate_root_owned_parents(path)?;
            let manifest: Manifest = serde_json::from_slice(&bytes)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
            if manifest.schema_version != 1
                || manifest.routes.is_empty()
                || manifest.routes.len() > 10
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "unsupported or invalid route inventory",
                ));
            }
            let boot = parse_boot_uuid(&manifest.host_boot_uuid)?;
            if actual_boot_uuid()? != boot {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "route inventory boot UUID differs from running kernel",
                ));
            }
            let mut leaves = Vec::with_capacity(manifest.routes.len());
            let mut targets = Vec::with_capacity(manifest.routes.len());
            for route in manifest.routes {
                validate_relative_cgroup_path(&route.relative_cgroup_path)?;
                if route.node_id == 0
                    || route.node_id > 10
                    || route.cgroup_id == 0
                    || route.expected_peer_uid == 0
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid route identity",
                    ));
                }
                validate_endpoint(&route.endpoint_path)?;
                if targets.iter().any(|target: &RouteTarget| {
                    target.endpoint == route.endpoint_path
                        || target.expected_peer_uid == route.expected_peer_uid
                }) {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "node route endpoints and peer UIDs must be unique",
                    ));
                }
                leaves.push(CgroupLeaf {
                    node: route.node_id,
                    relative_path: route.relative_cgroup_path,
                    cgroup_id: route.cgroup_id,
                });
                targets.push(RouteTarget {
                    node_id: route.node_id,
                    endpoint: route.endpoint_path,
                    expected_peer_uid: route.expected_peer_uid,
                });
            }
            let pinned = PinnedCgroupRoutes::open(boot, &leaves)?;
            pinned.validate_live(boot)?;
            targets.sort_by_key(|target| target.node_id);
            Ok(Self {
                boot,
                pinned,
                targets,
            })
        }
    }

    /// Revalidate pinned paths on the control path before collector activation.
    pub fn validate_live(&self) -> io::Result<()> {
        #[cfg(not(target_os = "linux"))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "node routing requires Linux",
        ));

        #[cfg(target_os = "linux")]
        {
            if actual_boot_uuid()? != self.boot {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "kernel boot UUID changed",
                ));
            }
            self.pinned.validate_live(self.boot)
        }
    }

    pub fn targets(&self) -> &[RouteTarget] {
        &self.targets
    }

    pub fn route(&self, record: &KargusEventRecord) -> Result<&RouteTarget, RouteError> {
        let node_id = self.pinned.lookup(record, self.boot)?;
        self.targets
            .iter()
            .find(|target| target.node_id == node_id)
            .ok_or(RouteError::UnknownCgroup)
    }
}

#[cfg(any(target_os = "linux", test))]
fn validate_relative_cgroup_path(value: &str) -> io::Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cgroup path must be relative and contain only normal components",
        ));
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_endpoint(path: &Path) -> io::Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "endpoint must be an absolute path without parent traversal",
        ));
    }
    let bytes = std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str());
    let max = std::mem::size_of::<libc::sockaddr_un>()
        - std::mem::offset_of!(libc::sockaddr_un, sun_path)
        - 1;
    if bytes.is_empty() || bytes.contains(&0) || bytes.len() > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "endpoint path is not representable by Unix sockets",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn validate_root_owned_parents(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "route inventory path must be absolute without parent traversal",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "route inventory has no parent directory",
        )
    })?;
    let mut current = PathBuf::from("/");
    for component in parent.components().skip(1) {
        current.push(component);
        let metadata = fs::symlink_metadata(&current)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "route inventory parent directories must be root-owned and not writable by group or others",
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn parse_boot_uuid(value: &str) -> io::Result<[u8; 16]> {
    if value.len() != 36
        || value.bytes().enumerate().any(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte != b'-'
            } else {
                !byte.is_ascii_hexdigit() || byte.is_ascii_uppercase()
            }
        })
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "boot UUID must be canonical lowercase hyphenated form",
        ));
    }
    let compact: String = value
        .chars()
        .filter(|character| *character != '-')
        .collect();
    let mut output = [0; 16];
    for (index, pair) in compact.as_bytes().chunks_exact(2).enumerate() {
        output[index] = (hex(pair[0])? << 4) | hex(pair[1])?;
    }
    if output == [0; 16] {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "zero boot UUID is invalid",
        ));
    }
    Ok(output)
}

#[cfg(any(target_os = "linux", test))]
fn hex(value: u8) -> io::Result<u8> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid boot UUID",
        )),
    }
}

#[cfg(target_os = "linux")]
fn actual_boot_uuid() -> io::Result<[u8; 16]> {
    let value = fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    parse_boot_uuid(value.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_only_canonical_lowercase_boot_uuid() {
        assert_eq!(
            parse_boot_uuid("00112233-4455-6677-8899-aabbccddeeff").unwrap(),
            [
                0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
                0xee, 0xff
            ]
        );
        assert!(parse_boot_uuid("00112233445566778899aabbccddeeff").is_err());
        assert!(parse_boot_uuid("00112233-4455-6677-8899-AABBCCDDEEFF").is_err());
    }

    #[test]
    fn refuses_path_traversal_and_ambiguous_paths() {
        assert!(validate_relative_cgroup_path("demo/node-1").is_ok());
        assert!(validate_relative_cgroup_path("../node-1").is_err());
        assert!(validate_relative_cgroup_path("/demo/node-1").is_err());
        assert!(validate_endpoint(Path::new("/run/kargus/node-1.sock")).is_ok());
        assert!(validate_endpoint(Path::new("/run/../tmp/node.sock")).is_err());
    }
}
