// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # kargus-pep
//! Zone 3E: Target Policy Enforcement Point Daemon (UID 10003).
//! Conforms to ADR-0007, ADR-0015, ADR-0020, ADR-0024, Phase ENG-10, and Problem 5.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use kargus_common::{
    parse_cgroup_id, parse_uuid_to_bytes, try_monotonic_now_ns, try_wall_clock_now_ns,
    CapabilityEnvelope, CapabilityToken, ContainmentActionType, ContainmentExecutionRequest,
    ExecutionOutcome, PinnedCgroupHandle,
};
use kargus_pep::{
    AdmissionContext, AuditLogger, BpfLsmActuator, CgroupRecoverySupervisor,
    ConflictDomainLockTable, ContainmentLeaseRecord, DeduplicationStore, DurableContainmentJournal,
    DurablePepReplayStore, LeaseState, PendingChallenges, TargetPepPipeline, XdpActuator,
    DEFAULT_BPF_LSM_LINK_PIN_PATH, DEFAULT_BPF_LSM_MAP_PIN_PATH,
};
use prost::Message;
use serde::Deserialize;

const MAX_IPC_FRAME_BYTES: usize = 1_048_576;

fn print_help() {
    println!("K-ARGUS Zone 3E Target Policy Enforcement Point (PEP) Daemon (UID 10003)");
    println!("Engineering Benchmark: Target-Side Sovereignty & Inline Kernel Enforcement\n");
    println!("USAGE:");
    println!("  kargus-pep [OPTIONS]\n");
    println!("OPTIONS:");
    println!("  -h, --help               Print this help menu and exit");
    println!(
        "  --socket-path <PATH>     Unix domain socket path (default: /run/kargus/kargus-pep.sock)"
    );
    println!(
        "  --cgroup-root <PATH>     Cgroup v2 unified hierarchy root (default: /sys/fs/cgroup)"
    );
    println!("  --state-dir <PATH>       Private replay state directory (default: /var/lib/kargus/kargus-pep)");
    println!("  --xdp-interface <IFACE>  Use a verified, pre-attached XDP datapath for signed CIDR scopes");
    println!("  --bpf-map <PATH>         Pinned BPF LSM denial map (pair with --bpf-link)");
    println!("  --bpf-link <PATH>        Pinned BPF LSM link using the selected denial map");
    println!(
        "  --node-mode              Refuse BPF LSM pins and never open the shared map descriptor"
    );
    println!("  --owner-manifest <PATH>  Run one shared-map owner with per-node signed PEP workers (Linux only)");
    println!("                           schema v1: host_boot_uuid plus unique nodes with peer_uid, relative_cgroup_path, cgroup_id, state_dir, authority_public_key");
    println!(
        "  --owner-socket <PATH>    In --node-mode, proxy bounded requests to the shared owner UDS"
    );
    println!("  --deny-network-release   Locally veto signed exact-prefix NETWORK_RELEASE actions (default: allowed)");
    println!(
        "  --deny-bpf-release       Locally veto signed BPF_LSM_RELEASE actions (default: allowed)"
    );
    println!("  --auth-pubkey <HEX>      32-byte hex-encoded Ed25519 authority public key");
    println!("  --allowed-client-uid <UID>  Required daemon-mode SO_PEERCRED allow-list entry");
    println!("  --allowed-client-user <USER> Daemon-mode client username (resolves dynamically via getpwnam)");
    println!(
        "  --node-id <ID>           Node identifier for audit logging (default: kargus-node-local)"
    );
    println!("  --is-essential-service   Declare local node as critical infrastructure (enables local veto)");
    println!("  --dry-run                Run in non-actuating simulation mode (suppresses live kernel mutations)");
    println!("  --target-incarnation-epoch <N> Target incarnation epoch for monotonic replay fencing (default: 1)");
    println!("  --allow-in-memory-audit  Permit ephemeral in-memory audit ledger (TESTING ONLY)");
    println!(
        "  --daemon                 Run continuous IPC server listening on Unix Domain Socket"
    );
    println!("\nSECURITY INVARIANTS (ADR-0020, ADR-0024, Lemma 7.2-A):");
    println!("  - Target-Side Absolute Sovereignty (Phi_admit): Target PEP independently evaluates all 10 admission gates");
    println!(
        "  - Workload anchors are checked with pidfd/procfs and descriptor-pinned cgroup identity"
    );
    println!("  - Monotonic Fencing: ConflictDomainLockTable defeats concurrent split-brain mutations (P5.7-09)");
    println!(
        "  - Cryptographic Audit Chaining: Every actuation emits a BLAKE3 tamper-evident receipt"
    );
}

fn decode_hex_32(s: &str) -> Option<[u8; 32]> {
    let s = s.trim();
    if s.len() != 64 {
        return None;
    }
    let mut bytes = [0u8; 32];
    for i in 0..32 {
        bytes[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).ok()?;
    }
    Some(bytes)
}

fn read_local_boot_uuid() -> io::Result<[u8; 16]> {
    if let Ok(value) = fs::read_to_string("/proc/sys/kernel/random/boot_id") {
        parse_uuid_to_bytes(value.trim()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "kernel boot_id is missing or not a canonical UUID",
            )
        })
    } else {
        // Fallback for non-Linux / local development environments (e.g. Darwin / BSD)
        Ok([0x11; 16])
    }
}

fn resolve_canonical_cgroup_path(target_pid: u32, fallback_cgroup: &str) -> String {
    if target_pid > 1 {
        let proc_cgroup_path = format!("/proc/{}/cgroup", target_pid);
        if let Ok(content) = std::fs::read_to_string(&proc_cgroup_path) {
            for line in content.lines() {
                if let Some(entry) = line.strip_prefix("0::") {
                    let rel = entry.trim().trim_start_matches('/');
                    if !rel.is_empty() {
                        return rel.to_string();
                    }
                }
            }
        }
    }
    let trimmed = fallback_cgroup.trim();
    if let Some(stripped) = trimmed.strip_prefix("/sys/fs/cgroup/") {
        stripped.trim_start_matches('/').to_string()
    } else {
        trimmed.trim_start_matches('/').to_string()
    }
}

fn resolve_verified_cgroup_handle(
    cgroup_root: &Path,
    path: &str,
    cgroup_id: u64,
) -> io::Result<PinnedCgroupHandle> {
    let rel_path = if let Some(stripped) = path.strip_prefix("/sys/fs/cgroup/") {
        stripped.trim_start_matches('/')
    } else {
        path.trim_start_matches('/')
    };
    #[cfg(target_os = "linux")]
    if cgroup_root == Path::new("/sys/fs/cgroup") {
        if let Ok(resolver) = kargus_common::CgroupDescriptorResolver::open_system() {
            return resolver.resolve_and_verify(rel_path, cgroup_id);
        }
    }
    let full_path = cgroup_root.join(rel_path);
    let file = std::fs::File::open(&full_path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let meta = file.metadata()?;
        if cgroup_id != 0 && meta.ino() != cgroup_id {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!(
                    "cgroup directory inode mismatch: expected {}, observed {}",
                    cgroup_id,
                    meta.ino()
                ),
            ));
        }
    }
    Ok(PinnedCgroupHandle::new(
        std::os::unix::io::OwnedFd::from(file),
        cgroup_id,
    ))
}

/// Per-node mutable pipeline state. A future same-kernel map owner can create
/// one worker per registered node and pass the same cloned actuator to each;
/// each worker retains distinct conflict, deduplication, and audit state.
struct PepPipelineWorker {
    node_id: String,
    state_dir: PathBuf,
    profile: PepAdmissionProfile,
    conflict_table: ConflictDomainLockTable,
    dedup_store: DeduplicationStore,
    audit_logger: AuditLogger,
    bpf_actuator: BpfLsmActuator,
    xdp_actuator: Option<XdpActuator>,
    replay_tracker: DurablePepReplayStore,
    containment_journal: DurableContainmentJournal,
    pending_challenges: PendingChallenges,
}

#[derive(Clone)]
struct PepAdmissionProfile {
    boot_uuid: [u8; 16],
    authority_public_key: [u8; 32],
    dry_run_mode: bool,
    is_essential_service: bool,
    allow_network_release: bool,
    allow_bpf_release: bool,
    allow_management_plane_override: bool,
    target_incarnation_epoch: u64,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerManifest {
    schema_version: u8,
    host_boot_uuid: String,
    nodes: Vec<OwnerManifestNode>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerManifestNode {
    node_id: String,
    peer_uid: u32,
    relative_cgroup_path: String,
    cgroup_id: u64,
    state_dir: PathBuf,
    authority_public_key: String,
}

struct OwnerNode {
    worker: PepPipelineWorker,
    peer_uid: u32,
    binding: Option<OwnerBinding>,
    _pinned_leaf: Option<PinnedCgroupHandle>,
}

#[derive(Clone)]
struct OwnerBinding {
    peer_uid: u32,
    relative_cgroup_path: String,
    cgroup_id: u64,
    boot_uuid: [u8; 16],
}

#[derive(Clone, Copy)]
struct PeerCredentials {
    pid: Option<u32>,
    uid: u32,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_canonical_boot_uuid(value: &str) -> io::Result<[u8; 16]> {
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
            "owner manifest boot UUID must be canonical lowercase UUID",
        ));
    }
    let compact: String = value.chars().filter(|c| *c != '-').collect();
    let mut result = [0; 16];
    for (index, pair) in compact.as_bytes().chunks_exact(2).enumerate() {
        result[index] = (hex_byte(pair[0])? << 4) | hex_byte(pair[1])?;
    }
    if result == [0; 16] {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "zero boot UUID"));
    }
    Ok(result)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn hex_byte(value: u8) -> io::Result<u8> {
    match value {
        b'0'..=b'9' => Ok(value - b'0'),
        b'a'..=b'f' => Ok(value - b'a' + 10),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid hex byte",
        )),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn owner_node_id_valid(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        && value != "."
        && value != ".."
}

fn load_owner_nodes(
    manifest_path: &Path,
    cgroup_root: &Path,
    shared_bpf_actuator: &BpfLsmActuator,
    allow_in_memory_audit: bool,
    profile_options: &PepAdmissionProfile,
) -> io::Result<Vec<OwnerNode>> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            manifest_path,
            cgroup_root,
            shared_bpf_actuator,
            allow_in_memory_audit,
            profile_options,
        );
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "shared map owner mode requires Linux",
        ))
    }

    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        const MAX_OWNER_MANIFEST_BYTES: u64 = 64 * 1024;
        if allow_in_memory_audit {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "shared owner mode requires durable per-node audit state",
            ));
        }
        validate_root_owned_path_parents(manifest_path)?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(manifest_path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o022 != 0
            || metadata.len() == 0
            || metadata.len() > MAX_OWNER_MANIFEST_BYTES
        {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "owner manifest must be a bounded root-owned regular file not writable by group or others"));
        }
        let mut bytes = Vec::with_capacity(metadata.len() as usize);
        file.take(MAX_OWNER_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes)?;
        validate_root_owned_path_parents(manifest_path)?;
        let manifest: OwnerManifest = serde_json::from_slice(&bytes)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?;
        if manifest.schema_version != 1 || manifest.nodes.is_empty() || manifest.nodes.len() > 10 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid owner manifest schema or node count",
            ));
        }
        let boot = parse_canonical_boot_uuid(&manifest.host_boot_uuid)?;
        if read_local_boot_uuid()? != boot {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "owner manifest boot UUID differs from running kernel",
            ));
        }
        let mut prepared = Vec::with_capacity(manifest.nodes.len());
        for entry in manifest.nodes {
            validate_relative_cgroup_path(&entry.relative_cgroup_path)?;
            let authority_public_key =
                decode_hex_32(&entry.authority_public_key).ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        "owner authority key must be 32-byte hex",
                    )
                })?;
            let state_dir_metadata = fs::symlink_metadata(&entry.state_dir)?;
            let canonical_state_dir = fs::canonicalize(&entry.state_dir)?;
            if !owner_node_id_valid(&entry.node_id)
                || entry.peer_uid == 0
                || entry.cgroup_id == 0
                || !entry.state_dir.is_absolute()
                || entry
                    .state_dir
                    .components()
                    .any(|part| matches!(part, std::path::Component::ParentDir))
                || !state_dir_metadata.is_dir()
                || state_dir_metadata.file_type().is_symlink()
                || state_dir_metadata.uid() != unsafe { libc::geteuid() }
                || state_dir_metadata.mode() & 0o077 != 0
                || canonical_state_dir != entry.state_dir
                || prepared.iter().any(
                    |(prior, _, prior_dev, prior_ino, prior_key): &(
                        OwnerManifestNode,
                        PinnedCgroupHandle,
                        u64,
                        u64,
                        [u8; 32],
                    )| {
                        prior.peer_uid == entry.peer_uid
                            || prior.cgroup_id == entry.cgroup_id
                            || prior.node_id == entry.node_id
                            || *prior_key == authority_public_key
                            || prior.state_dir == entry.state_dir
                            || (*prior_dev == state_dir_metadata.dev()
                                && *prior_ino == state_dir_metadata.ino())
                            || path_is_within_leaf(
                                &prior.relative_cgroup_path,
                                &entry.relative_cgroup_path,
                            )
                            || path_is_within_leaf(
                                &entry.relative_cgroup_path,
                                &prior.relative_cgroup_path,
                            )
                    },
                )
            {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "owner nodes require canonical service-private state directories and disjoint unique IDs, UIDs, and cgroup subtrees"));
            }
            let pinned_leaf = resolve_verified_cgroup_handle(
                cgroup_root,
                &entry.relative_cgroup_path,
                entry.cgroup_id,
            )?;
            prepared.push((
                entry,
                pinned_leaf,
                state_dir_metadata.dev(),
                state_dir_metadata.ino(),
                authority_public_key,
            ));
        }
        let mut nodes = Vec::with_capacity(prepared.len());
        for (entry, pinned_leaf, _, _, authority_public_key) in prepared {
            let mut profile = profile_options.clone();
            profile.boot_uuid = boot;
            profile.authority_public_key = authority_public_key;
            let worker = PepPipelineWorker::new(
                entry.node_id,
                &entry.state_dir.join("audit.wal"),
                allow_in_memory_audit,
                shared_bpf_actuator.clone(),
                None,
                profile,
            )?;
            nodes.push(OwnerNode {
                worker,
                peer_uid: entry.peer_uid,
                binding: Some(OwnerBinding {
                    peer_uid: entry.peer_uid,
                    relative_cgroup_path: entry.relative_cgroup_path,
                    cgroup_id: entry.cgroup_id,
                    boot_uuid: boot,
                }),
                _pinned_leaf: Some(pinned_leaf),
            });
        }
        Ok(nodes)
    }
}

#[cfg(target_os = "linux")]
fn validate_root_owned_path_parents(path: &Path) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    if !path.is_absolute()
        || path
            .components()
            .any(|component| matches!(component, std::path::Component::ParentDir))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "owner manifest path must be absolute without parent traversal",
        ));
    }
    let parent = path.parent().ok_or_else(|| {
        io::Error::new(io::ErrorKind::InvalidInput, "owner manifest has no parent")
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
                "owner manifest parent directories must be root-owned and not group/world writable",
            ));
        }
    }
    Ok(())
}

#[cfg(any(target_os = "linux", test))]
fn validate_relative_cgroup_path(value: &str) -> io::Result<()> {
    let path = Path::new(value);
    if value.is_empty()
        || path.is_absolute()
        || path
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "cgroup path must be relative and contain only normal components",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod owner_binding_tests {
    use super::{
        map_owner_action_allowed, owner_node_id_valid, parse_canonical_boot_uuid,
        path_is_within_leaf, validate_relative_cgroup_path,
    };

    #[test]
    fn owner_manifest_identity_and_paths_are_unambiguous() {
        assert!(owner_node_id_valid("node-10"));
        assert!(!owner_node_id_valid("../node-1"));
        assert!(parse_canonical_boot_uuid("00112233-4455-6677-8899-aabbccddeeff").is_ok());
        assert!(parse_canonical_boot_uuid("00112233445566778899aabbccddeeff").is_err());
        assert!(validate_relative_cgroup_path("kargus-d2/run/node-1").is_ok());
        assert!(validate_relative_cgroup_path("kargus-d2/../node-1").is_err());
    }

    #[test]
    fn owner_leaf_matches_itself_and_descendants_only() {
        assert!(path_is_within_leaf(
            "kargus-d2/run/node-1",
            "kargus-d2/run/node-1"
        ));
        assert!(path_is_within_leaf(
            "kargus-d2/run/node-1/workload-a",
            "kargus-d2/run/node-1"
        ));
        assert!(!path_is_within_leaf(
            "kargus-d2/run/node-10",
            "kargus-d2/run/node-1"
        ));
        assert!(!path_is_within_leaf(
            "kargus-d2/run/node-2",
            "kargus-d2/run/node-1"
        ));
    }

    #[test]
    fn shared_map_owner_allows_map_actions_and_rejects_local_cgroup_actions() {
        use super::map_owner_request_allowed;
        use kargus_common::ContainmentActionType as Action;
        assert!(map_owner_action_allowed(Action::ActionTypeBpfLsmBlock));
        assert!(map_owner_action_allowed(Action::ActionTypeBpfLsmRelease));
        assert!(map_owner_action_allowed(Action::ActionTypeNetworkIsolate));
        assert!(map_owner_action_allowed(Action::ActionTypeNetworkRelease));
        assert!(!map_owner_action_allowed(Action::ActionTypeCgroupFreeze));
        assert!(!map_owner_action_allowed(Action::ActionTypeCgroupThaw));

        let empty_net = kargus_common::CapabilityToken {
            action_type: Action::ActionTypeNetworkIsolate as i32,
            ..Default::default()
        };
        assert!(map_owner_request_allowed(&empty_net));
        let empty_net_rel = kargus_common::CapabilityToken {
            action_type: Action::ActionTypeNetworkRelease as i32,
            ..Default::default()
        };
        assert!(map_owner_request_allowed(&empty_net_rel));
        let xdp_cidr_net = kargus_common::CapabilityToken {
            action_type: Action::ActionTypeNetworkIsolate as i32,
            target_resource: "198.51.100.0/24".to_string(),
            ..Default::default()
        };
        assert!(!map_owner_request_allowed(&xdp_cidr_net));
    }
}

#[cfg(test)]
mod owner_proxy_tests {
    use super::{
        peer_credentials, read_bounded_frame, relay_framed_message, verify_owner_server_uid,
        verify_peer_credentials, PeerCredentials, MAX_IPC_FRAME_BYTES,
    };
    use std::io::Write;
    use std::os::unix::net::UnixStream;
    use std::thread;

    #[test]
    fn proxy_relays_single_request_and_owner_response_bytes_unchanged() {
        let (mut proxy_client, mut caller) = UnixStream::pair().unwrap();
        let (mut proxy_owner, mut owner) = UnixStream::pair().unwrap();
        let request = b"signed-envelope-and-pop".to_vec();
        let response = b"owner-outcome-confirmation-latency-audit".to_vec();
        let request_for_owner = request.clone();
        let response_for_owner = response.clone();
        let owner_thread = thread::spawn(move || {
            let (request_len, observed_request) = read_bounded_frame(&mut owner).unwrap();
            assert_eq!(
                u32::from_be_bytes(request_len) as usize,
                request_for_owner.len()
            );
            assert_eq!(observed_request, request_for_owner);
            let response_len = (response_for_owner.len() as u32).to_be_bytes();
            owner.write_all(&response_len).unwrap();
            owner.write_all(&response_for_owner).unwrap();
            owner.flush().unwrap();
        });

        let request_len = (request.len() as u32).to_be_bytes();
        caller.write_all(&request_len).unwrap();
        caller.write_all(&request).unwrap();
        relay_framed_message(&mut proxy_client, &mut proxy_owner).unwrap();
        let (response_len, observed_response) = read_bounded_frame(&mut caller).unwrap();
        assert_eq!(u32::from_be_bytes(response_len) as usize, response.len());
        assert_eq!(observed_response, response);
        owner_thread.join().unwrap();
    }

    #[test]
    fn proxy_forwards_challenge_to_owner_and_returns_owner_nonce() {
        let (mut proxy_client, mut caller) = UnixStream::pair().unwrap();
        let (mut proxy_owner, mut owner) = UnixStream::pair().unwrap();
        let nonce = [0x5au8; 16];
        let owner_thread = thread::spawn(move || {
            let (request_len, request) = read_bounded_frame(&mut owner).unwrap();
            assert_eq!(u32::from_be_bytes(request_len), 1);
            assert_eq!(request, [0x01]);
            owner
                .write_all(&(nonce.len() as u32).to_be_bytes())
                .unwrap();
            owner.write_all(&nonce).unwrap();
            owner.flush().unwrap();
        });
        caller.write_all(&1u32.to_be_bytes()).unwrap();
        caller.write_all(&[0x01]).unwrap();
        relay_framed_message(&mut proxy_client, &mut proxy_owner).unwrap();
        let (response_len, response) = read_bounded_frame(&mut caller).unwrap();
        assert_eq!(u32::from_be_bytes(response_len), 16);
        assert_eq!(response, nonce);
        owner_thread.join().unwrap();
    }

    #[test]
    fn proxy_rejects_partial_and_oversized_frames() {
        let (mut proxy, mut caller) = UnixStream::pair().unwrap();
        let (_owner_proxy, mut owner) = UnixStream::pair().unwrap();
        caller.write_all(&[0, 0]).unwrap();
        caller.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(relay_framed_message(&mut proxy, &mut owner).is_err());

        let (mut proxy, mut caller) = UnixStream::pair().unwrap();
        let (_owner_proxy, mut owner) = UnixStream::pair().unwrap();
        caller
            .write_all(&((MAX_IPC_FRAME_BYTES as u32) + 1).to_be_bytes())
            .unwrap();
        assert_eq!(
            relay_framed_message(&mut proxy, &mut owner)
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::InvalidData
        );
    }

    #[test]
    fn proxy_checks_both_local_client_and_owner_server_uids() {
        let (client, _peer) = UnixStream::pair().unwrap();
        let peer = peer_credentials(&client).unwrap();
        let current_uid = unsafe { libc::geteuid() };
        verify_peer_credentials(&client, current_uid).unwrap();
        assert!(verify_peer_credentials(&client, current_uid.wrapping_add(1)).is_err());
        verify_owner_server_uid(
            PeerCredentials {
                pid: Some(1234),
                uid: 0,
            },
            0,
        )
        .unwrap();
        let unexpected_owner_uid = if peer.uid == 0 { 1 } else { 0 };
        assert!(verify_owner_server_uid(peer, unexpected_owner_uid).is_err());
    }

    #[test]
    fn node_proxy_executes_cgroup_freeze_locally_and_refuses_without_local_auth() {
        use super::{
            handle_node_proxy_client, PepAdmissionProfile, PepPipelineWorker,
            DEFAULT_BPF_LSM_MAP_PIN_PATH,
        };
        use kargus_common::{
            CapabilityEnvelope, CapabilityToken, ContainmentActionType, ExecutionOutcome,
        };
        use kargus_pep::BpfLsmActuator;
        use prost::Message;
        use std::io::Read;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;

        let dir =
            std::env::temp_dir().join(format!("kargus-node-proxy-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();

        let profile = PepAdmissionProfile {
            boot_uuid: [1; 16],
            authority_public_key: [2; 32],
            dry_run_mode: true,
            is_essential_service: false,
            allow_network_release: true,
            allow_bpf_release: true,
            allow_management_plane_override: false,
            target_incarnation_epoch: 1,
        };
        let mut worker = PepPipelineWorker::new(
            "node-local".into(),
            &dir.join("audit.wal"),
            false,
            BpfLsmActuator::new(),
            None,
            profile,
        )
        .unwrap();

        let token = CapabilityToken {
            capability_id: "cap-local-freeze-1".into(),
            issuer_authority_id: "auth-1".into(),
            action_type: ContainmentActionType::ActionTypeCgroupFreeze as i32,
            ..Default::default()
        };
        let envelope = CapabilityEnvelope {
            payload_type: "application/vnd.kargus.capability+proto".into(),
            payload: token.encode_to_vec(),
            signatures: vec![],
        };
        let frame = envelope.encode_to_vec();
        let current_uid = unsafe { libc::geteuid() };
        let nonexistent_owner = Path::new(DEFAULT_BPF_LSM_MAP_PIN_PATH);

        // Without local_auth_configured, CgroupFreeze must fail closed locally without dialing owner.
        let (proxy_stream, mut caller) = UnixStream::pair().unwrap();
        caller
            .write_all(&(frame.len() as u32).to_be_bytes())
            .unwrap();
        caller.write_all(&frame).unwrap();
        let err = handle_node_proxy_client(
            proxy_stream,
            current_uid,
            nonexistent_owner,
            Path::new("/sys/fs/cgroup"),
            Some(&mut worker),
            false,
        )
        .unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);

        // With local_auth_configured, CgroupFreeze is routed to local_worker (not owner_socket!)
        // and emits a PEP outcome frame (RejectedSignatureInvalid for unsigned test envelope).
        let (proxy_stream, mut caller) = UnixStream::pair().unwrap();
        caller
            .write_all(&(frame.len() as u32).to_be_bytes())
            .unwrap();
        caller.write_all(&frame).unwrap();
        handle_node_proxy_client(
            proxy_stream,
            current_uid,
            nonexistent_owner,
            Path::new("/sys/fs/cgroup"),
            Some(&mut worker),
            true,
        )
        .unwrap();
        let mut resp_len_bytes = [0u8; 4];
        caller.read_exact(&mut resp_len_bytes).unwrap();
        let resp_len = u32::from_be_bytes(resp_len_bytes) as usize;
        assert!(resp_len >= 16);
        let mut resp = vec![0u8; resp_len];
        caller.read_exact(&mut resp).unwrap();
        let outcome = i32::from_be_bytes(resp[0..4].try_into().unwrap());
        assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid as i32);

        drop(worker);
        std::fs::remove_dir_all(dir).unwrap();
    }
}

impl PepPipelineWorker {
    fn new(
        node_id: String,
        audit_path: &Path,
        allow_in_memory_audit: bool,
        bpf_actuator: BpfLsmActuator,
        xdp_actuator: Option<XdpActuator>,
        profile: PepAdmissionProfile,
    ) -> io::Result<Self> {
        let state_dir = audit_path.parent().ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "audit path has no parent")
        })?;
        let replay_tracker = DurablePepReplayStore::open(state_dir)?;
        let audit_logger = match AuditLogger::open(node_id.clone(), audit_path) {
            Ok(logger) => logger,
            Err(error) if allow_in_memory_audit => {
                eprintln!("[PEP] Warning: could not initialize durable audit ledger at {}: {}. Falling back to in-memory logger (--allow-in-memory-audit enabled).", audit_path.display(), error);
                AuditLogger::new(node_id.clone())
            }
            Err(error) => {
                return Err(io::Error::new(
                    error.kind(),
                    format!(
                        "FATAL: Failed to initialize durable audit ledger at {}: {}",
                        audit_path.display(),
                        error
                    ),
                ));
            }
        };
        let journal_path = audit_path
            .parent()
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "audit path has no parent"))?
            .join("containment_journal.wal");
        let containment_journal = DurableContainmentJournal::open(journal_path)?;
        Ok(Self::with_components(
            node_id,
            state_dir.to_path_buf(),
            profile,
            audit_logger,
            bpf_actuator,
            xdp_actuator,
            replay_tracker,
            containment_journal,
        ))
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Each worker owns its explicit isolated admission and persistence dependencies"
    )]
    fn with_components(
        node_id: String,
        state_dir: PathBuf,
        profile: PepAdmissionProfile,
        audit_logger: AuditLogger,
        bpf_actuator: BpfLsmActuator,
        xdp_actuator: Option<XdpActuator>,
        replay_tracker: DurablePepReplayStore,
        containment_journal: DurableContainmentJournal,
    ) -> Self {
        Self {
            node_id,
            state_dir,
            profile,
            conflict_table: ConflictDomainLockTable::new(),
            dedup_store: DeduplicationStore::new(4096),
            audit_logger,
            bpf_actuator,
            xdp_actuator,
            replay_tracker,
            containment_journal,
            pending_challenges: PendingChallenges::new(1024),
        }
    }
}

fn admission_context<'a>(
    profile: &'a PepAdmissionProfile,
    bpf_actuator: &BpfLsmActuator,
) -> io::Result<AdmissionContext<'a>> {
    let now_ns = try_monotonic_now_ns()?;
    let now_wall_unix_ns = try_wall_clock_now_ns()?;
    let clock_assessment = Some(
        kargus_common::clock::ClockQualityAssessor::assess_clock(
            &kargus_common::clock::SystemClockQualityAssessor,
        )
        .unwrap_or(kargus_common::clock::ClockAssessment {
            wall_unix_ns: now_wall_unix_ns,
            monotonic_ns: now_ns,
            boottime_ns: kargus_common::try_boottime_now_ns().unwrap_or(now_ns),
            uncertainty_ns: u64::MAX,
            sync_state: kargus_common::clock::ClockSyncState::Unsynchronized,
        }),
    );
    Ok(AdmissionContext {
        local_boot_uuid: profile.boot_uuid,
        local_cgroup_uuid: [0u8; 16],
        local_pidfd_birth_nsec: 0,
        local_host_pid: 0,
        local_mnt_ns_id: 0,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: now_ns,
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: now_wall_unix_ns,
        key_lifecycle_time_unix_sec: now_wall_unix_ns / 1_000_000_000,
        authority_public_key: &profile.authority_public_key,
        key_ring: None,
        dry_run_mode: profile.dry_run_mode,
        actuator_ready: bpf_actuator.verify_attachment()
            || (profile.dry_run_mode
                && std::env::var("KARGUS_ACTUATOR_READY")
                    .map(|value| value == "1")
                    .unwrap_or(false)),
        active_affected_nodes: 0,
        is_essential_service: profile.is_essential_service,
        allow_network_release: profile.allow_network_release,
        allow_bpf_release: profile.allow_bpf_release,
        allow_management_plane_override: profile.allow_management_plane_override,
        clock_assessment,
        pending_challenge_nonce: None,
        challenge_issued_boottime_ns: None,
        challenge_ttl_ms: None,
        local_target_incarnation_epoch: profile.target_incarnation_epoch,
        expected_consequence_cert_hash: None,
        require_consequence_certificate: false,
    })
}

#[cfg(test)]
mod pep_pipeline_worker_tests {
    use super::{PepAdmissionProfile, PepPipelineWorker};
    use kargus_pep::BpfLsmActuator;
    use std::os::unix::fs::PermissionsExt;

    fn worker(node: &str) -> (PepPipelineWorker, std::path::PathBuf) {
        let path =
            std::env::temp_dir().join(format!("kargus-pep-worker-{}-{node}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        let profile = PepAdmissionProfile {
            boot_uuid: [1; 16],
            authority_public_key: [2; 32],
            dry_run_mode: true,
            is_essential_service: false,
            allow_network_release: false,
            allow_bpf_release: false,
            allow_management_plane_override: false,
            target_incarnation_epoch: 1,
        };
        let worker = PepPipelineWorker::new(
            node.into(),
            &path.join("audit.wal"),
            false,
            BpfLsmActuator::new(),
            None,
            profile,
        )
        .unwrap();
        (worker, path)
    }

    #[test]
    fn prepared_workers_isolate_runtime_state_and_open_durable_replay() {
        let (node_a, path_a) = worker("node-a");
        let (node_b, path_b) = worker("node-b");

        assert!(node_a.conflict_table.try_acquire("target", 1).is_ok());
        assert!(node_b.conflict_table.try_acquire("target", 1).is_ok());
        assert!(node_a.conflict_table.try_acquire("target", 2).is_err());
        assert_eq!(node_a.profile.authority_public_key, [2; 32]);
        assert_eq!(node_b.profile.authority_public_key, [2; 32]);
        assert_ne!(node_a.state_dir, node_b.state_dir);
        assert!(node_a.replay_tracker.tracked_targets() == 0);
        assert!(node_b.replay_tracker.tracked_targets() == 0);
        drop((node_a, node_b));
        std::fs::remove_dir_all(path_a).unwrap();
        std::fs::remove_dir_all(path_b).unwrap();
    }
}

fn read_bounded_client_frame(stream: &mut UnixStream) -> io::Result<Option<([u8; 4], Vec<u8>)>> {
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return Ok(None);
    }
    let msg_len = u32::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Capability envelope exceeds maximum allowed size (1 MB)",
        ));
    }
    let mut payload = vec![0u8; msg_len];
    stream.read_exact(&mut payload)?;
    Ok(Some((len_buf, payload)))
}

type DecodedClientRequest = (
    CapabilityEnvelope,
    CapabilityToken,
    Option<[u8; 32]>,
    Option<Vec<u8>>,
    Option<u64>,
);

fn decode_client_request(payload: &[u8]) -> io::Result<DecodedClientRequest> {
    let (envelope, presenter_pubkey, proof_of_possession_sig, presenter_execution_time_ns) =
        if let Ok(req) = ContainmentExecutionRequest::decode(payload) {
            if let Some(env) = req.envelope {
                let pk = if req.presenter_public_key.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&req.presenter_public_key);
                    Some(arr)
                } else {
                    None
                };
                let pop = if req.proof_of_possession_sig.is_empty() {
                    None
                } else {
                    Some(req.proof_of_possession_sig)
                };
                (env, pk, pop, Some(req.execution_time_ns))
            } else {
                let env = CapabilityEnvelope::decode(payload).map_err(|e| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("Protobuf decode error: {}", e),
                    )
                })?;
                (env, None, None, None)
            }
        } else {
            let env = CapabilityEnvelope::decode(payload).map_err(|e| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("Protobuf decode error: {}", e),
                )
            })?;
            (env, None, None, None)
        };

    let token = CapabilityToken::decode(&envelope.payload[..]).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("Capability token decode error: {}", e),
        )
    })?;
    Ok((
        envelope,
        token,
        presenter_pubkey,
        proof_of_possession_sig,
        presenter_execution_time_ns,
    ))
}

fn write_challenge_response(stream: &mut UnixStream, nonce: &[u8; 16]) -> io::Result<()> {
    let resp_len = (16u32).to_be_bytes();
    stream.write_all(&resp_len)?;
    stream.write_all(nonce)?;
    stream.flush()
}

fn issue_local_challenge_to_stream(
    stream: &mut UnixStream,
    worker: &mut PepPipelineWorker,
    peer_uid: u32,
) -> io::Result<()> {
    let challenge = TargetPepPipeline::issue_challenge(2000)?;
    match worker
        .pending_challenges
        .insert_with_client(challenge.nonce, challenge, peer_uid)
    {
        Ok(()) => write_challenge_response(stream, &challenge.nonce),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            let err_code = 0xFFFF_FFFEu32.to_be_bytes();
            let _ = stream.write_all(&err_code);
            let _ = stream.flush();
            Err(e)
        }
        Err(e) => Err(e),
    }
}

fn forward_undo_action_for(token: &CapabilityToken) -> Option<ContainmentActionType> {
    match token.action_type() {
        ContainmentActionType::ActionTypeCgroupFreeze => {
            Some(ContainmentActionType::ActionTypeCgroupThaw)
        }
        ContainmentActionType::ActionTypeBpfLsmBlock => {
            Some(ContainmentActionType::ActionTypeBpfLsmRelease)
        }
        ContainmentActionType::ActionTypeNetworkIsolate if token.target_resource.is_empty() => {
            Some(ContainmentActionType::ActionTypeNetworkRelease)
        }
        _ => None,
    }
}

fn is_journaled_undo_action(token: &CapabilityToken) -> bool {
    matches!(
        token.action_type(),
        ContainmentActionType::ActionTypeCgroupThaw
            | ContainmentActionType::ActionTypeBpfLsmRelease
    ) || (token.action_type() == ContainmentActionType::ActionTypeNetworkRelease
        && token.target_resource.is_empty())
}

#[allow(clippy::too_many_arguments)]
fn execute_decoded_pep_request(
    stream: &mut UnixStream,
    worker: &mut PepPipelineWorker,
    cgroup_root: &Path,
    peer: PeerCredentials,
    owner_binding: Option<&OwnerBinding>,
    decoded: DecodedClientRequest,
) -> io::Result<()> {
    let (envelope, token, presenter_pubkey, proof_of_possession_sig, presenter_execution_time_ns) =
        decoded;

    let unsupported_owner_action = if let Some(binding) = owner_binding {
        verify_owner_target(binding, &token, cgroup_root)?;
        !map_owner_request_allowed(&token)
    } else {
        false
    };

    let now_ns = try_monotonic_now_ns()?;
    let now_wall_unix_ns = try_wall_clock_now_ns()?;
    let key_lifecycle_time_unix_sec = now_wall_unix_ns / 1_000_000_000;

    let audit_id = format!("audit-{:016x}", now_ns);
    let proposal_id = format!("prop-{}", &token.capability_id);

    // Refresh admission context with exact current timestamp per request (Fixes Frozen Timestamp DoS / Replay)
    // Zero-Clock Target Challenge verification binding (VULN-19, INV-AUTH-11)
    let mut pending_challenge = None;
    if !unsupported_owner_action
        && !token.target_challenge_nonce.is_empty()
        && token.target_challenge_nonce.len() == 16
    {
        let mut nonce_arr = [0u8; 16];
        nonce_arr.copy_from_slice(&token.target_challenge_nonce);
        let now_boot = kargus_common::try_boottime_now_ns().unwrap_or(now_ns);
        worker
            .pending_challenges
            .retain(|_, c| c.is_fresh(now_boot));
        pending_challenge = worker.pending_challenges.remove(&nonce_arr);
    }

    let mut request_admission_ctx = admission_context(&worker.profile, &worker.bpf_actuator)?;
    request_admission_ctx.presenter_execution_time_ns = presenter_execution_time_ns;
    request_admission_ctx.pending_challenge_nonce = pending_challenge.as_ref().map(|c| c.nonce);
    request_admission_ctx.challenge_issued_boottime_ns =
        pending_challenge.as_ref().map(|c| c.issued_boottime_ns);
    request_admission_ctx.challenge_ttl_ms = pending_challenge.as_ref().map(|c| c.ttl_ms);
    request_admission_ctx.current_time_ns = now_ns;
    request_admission_ctx.current_wall_time_unix_ns = now_wall_unix_ns;
    request_admission_ctx.key_lifecycle_time_unix_sec = key_lifecycle_time_unix_sec;
    let mut pipeline = TargetPepPipeline::new(
        &worker.conflict_table,
        &worker.dedup_store,
        &mut worker.audit_logger,
        &worker.bpf_actuator,
    );
    if let Some(ref actuator) = worker.xdp_actuator {
        pipeline = pipeline.with_xdp_actuator(actuator);
    }
    if let Some(binding) = owner_binding {
        verify_owner_peer(peer_credentials(stream)?, binding, cgroup_root)?;
        verify_owner_target(binding, &token, cgroup_root)?;
    }
    let mut result = if unsupported_owner_action {
        pipeline.refuse_unsupported_owner_action(
            audit_id,
            proposal_id,
            &envelope,
            &token,
            proof_of_possession_sig.as_deref(),
            presenter_pubkey.as_ref(),
            &mut worker.replay_tracker,
            &request_admission_ctx,
        )
    } else {
        pipeline.execute_containment(
            audit_id,
            proposal_id,
            &envelope,
            &token,
            proof_of_possession_sig.as_deref(),
            presenter_pubkey.as_ref(),
            &mut worker.replay_tracker,
            &request_admission_ctx,
            cgroup_root,
        )
    };
    let _ = peer;

    // Track active containment leases in durable journal for supervised lifecycle & expiry recovery
    // Finding 4 & Finding 5: Durably commit lease to disk BEFORE transmitting success response over UDS.
    // If commit fails, fail closed (do NOT return success).
    if result.outcome == ExecutionOutcome::AdmittedAndEnforced {
        if let Some(undo_action) = forward_undo_action_for(&token) {
            if let Some(target) = token.target_process.as_ref() {
                if let Some(validity) = token.validity.as_ref() {
                    let cgroup_id = parse_cgroup_id(&target.cgroup_uuid).unwrap_or(0);
                    let resolved_path =
                        resolve_canonical_cgroup_path(target.host_pid, &target.cgroup_uuid);
                    let canonical_path = if let Some(binding) = owner_binding {
                        if target.host_pid <= 1 || resolved_path == target.cgroup_uuid {
                            binding.relative_cgroup_path.clone()
                        } else {
                            resolved_path
                        }
                    } else {
                        resolved_path
                    };
                    let commit_res =
                        worker
                            .containment_journal
                            .commit_lease(ContainmentLeaseRecord {
                                lease_id: token.capability_id.clone(),
                                cgroup_id,
                                cgroup_path: canonical_path,
                                target_pid: target.host_pid,
                                admitted_action: token.action_type,
                                authorized_undo_action: undo_action as i32,
                                created_at_unix_ns: request_admission_ctx.current_wall_time_unix_ns,
                                lease_valid_until_unix_ns: validity.not_after_ns,
                                pep_pid: std::process::id(),
                                pep_incarnation_epoch: request_admission_ctx
                                    .local_target_incarnation_epoch,
                                state: LeaseState::Active,
                                failure_reason: None,
                            });
                    if let Err(e) = commit_res {
                        eprintln!(
                            "[PEP] Durable lease commit failed for capability {}: {}. Failing closed.",
                            token.capability_id, e
                        );
                        result.outcome = ExecutionOutcome::RejectedActuatorUnavailable;
                        result.confirmation_level = kargus_common::ConfirmationLevel::Unspecified;
                    }
                }
            }
        } else if is_journaled_undo_action(&token) {
            let cgroup_id = token
                .target_process
                .as_ref()
                .and_then(|t| parse_cgroup_id(&t.cgroup_uuid))
                .unwrap_or(0);
            if let Err(e) = worker.containment_journal.release_active_leases_for_undo(
                cgroup_id,
                token.action_type,
                &token.capability_id,
            ) {
                eprintln!(
                    "[PEP] Failed to update lease state for capability {}: {}",
                    token.capability_id, e
                );
            }
        }
    }

    // Write back outcome
    let outcome_code = (result.outcome as i32).to_be_bytes();
    let conf_code = (result.confirmation_level as i32).to_be_bytes();
    let latency_bytes = result.latency_ns.to_be_bytes();

    let mut resp = Vec::with_capacity(16 + 128);
    resp.extend_from_slice(&outcome_code);
    resp.extend_from_slice(&conf_code);
    resp.extend_from_slice(&latency_bytes);

    let mut audit_bytes = Vec::new();
    if result.audit_record.encode(&mut audit_bytes).is_ok() {
        resp.extend_from_slice(&audit_bytes);
    }

    let resp_len = (resp.len() as u32).to_be_bytes();
    stream.write_all(&resp_len)?;
    stream.write_all(&resp)?;
    stream.flush()?;

    println!(
        "[PEP] Executed containment for capability {}: Outcome={:?}, Latency={}ns",
        token.capability_id, result.outcome, result.latency_ns
    );

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn handle_client(
    mut stream: UnixStream,
    worker: &mut PepPipelineWorker,
    cgroup_root: &Path,
    allowed_uid: u32,
    owner_binding: Option<&OwnerBinding>,
) -> io::Result<()> {
    // A connected local peer must not hold the single-threaded reference
    // monitor indefinitely by sending a partial frame or refusing to read.
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let peer = verify_peer_credentials(&stream, allowed_uid)?;
    let peer_uid = peer.uid;
    if let Some(binding) = owner_binding {
        verify_owner_peer(peer, binding, cgroup_root)?;
    }
    let Some((_len_buf, payload)) = read_bounded_client_frame(&mut stream)? else {
        return Ok(());
    };

    // Handle CHALLENGE_REQUEST opcode (0x01) (VULN-19, INV-AUTH-11)
    if payload.len() == 1 && payload[0] == 0x01 {
        return issue_local_challenge_to_stream(&mut stream, worker, peer_uid);
    }

    let decoded = decode_client_request(&payload)?;
    execute_decoded_pep_request(
        &mut stream,
        worker,
        cgroup_root,
        peer,
        owner_binding,
        decoded,
    )
}

fn peer_credentials(stream: &UnixStream) -> io::Result<PeerCredentials> {
    #[cfg(target_os = "linux")]
    {
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if result != 0 || len as usize != std::mem::size_of::<libc::ucred>() {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCredentials {
            pid: (cred.pid > 1).then_some(cred.pid as u32),
            uid: cred.uid,
        })
    }
    #[cfg(any(target_os = "macos", target_os = "freebsd", target_os = "openbsd"))]
    {
        let mut euid: libc::uid_t = 0;
        let mut egid: libc::gid_t = 0;
        let result = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut euid, &mut egid) };
        if result != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(PeerCredentials {
            pid: None,
            uid: euid,
        })
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    {
        let _ = stream;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "secure peer credential validation is required",
        ))
    }
}

fn verify_peer_credentials(stream: &UnixStream, allowed_uid: u32) -> io::Result<PeerCredentials> {
    let peer = peer_credentials(stream)?;
    if peer.uid != allowed_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "UDS peer UID is not authorized",
        ));
    }
    Ok(peer)
}

fn verify_owner_server_uid(peer: PeerCredentials, expected_uid: u32) -> io::Result<()> {
    if peer.uid != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owner UDS server UID is not authorized",
        ));
    }
    Ok(())
}

fn read_bounded_frame(stream: &mut UnixStream) -> io::Result<([u8; 4], Vec<u8>)> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;
    if len == 0 || len > MAX_IPC_FRAME_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "IPC frame length is outside the allowed bound",
        ));
    }
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    Ok((len_bytes, payload))
}

fn relay_framed_message(client: &mut UnixStream, owner: &mut UnixStream) -> io::Result<()> {
    let (request_len, request_payload) = read_bounded_frame(client)?;
    owner.write_all(&request_len)?;
    owner.write_all(&request_payload)?;
    owner.flush()?;

    let (response_len, response_payload) = read_bounded_frame(owner)?;
    client.write_all(&response_len)?;
    client.write_all(&response_payload)?;
    client.flush()
}

fn validate_owner_socket_endpoint(path: &Path) -> io::Result<()> {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "owner socket proxy mode requires Linux",
        ))
    }

    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        validate_root_owned_path_parents(path)?;
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.file_type().is_socket()
            || metadata.uid() != 0
            || metadata.mode() & 0o002 != 0
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "owner socket must be a root-owned Unix socket in a protected directory",
            ));
        }
        Ok(())
    }
}

fn exchange_frame_with_owner(
    owner_path: &Path,
    expected_owner_uid: u32,
    request_len: &[u8; 4],
    request_payload: &[u8],
) -> io::Result<([u8; 4], Vec<u8>)> {
    validate_owner_socket_endpoint(owner_path)?;
    let mut owner = UnixStream::connect(owner_path)?;
    owner.set_read_timeout(Some(Duration::from_secs(2)))?;
    owner.set_write_timeout(Some(Duration::from_secs(2)))?;
    verify_owner_server_uid(peer_credentials(&owner)?, expected_owner_uid)?;
    owner.write_all(request_len)?;
    owner.write_all(request_payload)?;
    owner.flush()?;
    read_bounded_frame(&mut owner)
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[allow(dead_code)]
fn relay_to_owner(
    client: &mut UnixStream,
    owner_path: &Path,
    expected_owner_uid: u32,
) -> io::Result<()> {
    validate_owner_socket_endpoint(owner_path)?;
    let mut owner = UnixStream::connect(owner_path)?;
    owner.set_read_timeout(Some(Duration::from_secs(2)))?;
    owner.set_write_timeout(Some(Duration::from_secs(2)))?;
    verify_owner_server_uid(peer_credentials(&owner)?, expected_owner_uid)?;
    relay_framed_message(client, &mut owner)
}

fn relay_buffered_request_to_owner(
    client: &mut UnixStream,
    owner_path: &Path,
    expected_owner_uid: u32,
    request_len: &[u8; 4],
    request_payload: &[u8],
) -> io::Result<()> {
    let (response_len, response_payload) =
        exchange_frame_with_owner(owner_path, expected_owner_uid, request_len, request_payload)?;
    client.write_all(&response_len)?;
    client.write_all(&response_payload)?;
    client.flush()
}

fn handle_node_proxy_client(
    mut stream: UnixStream,
    allowed_client_uid: u32,
    owner_socket: &Path,
    cgroup_root: &Path,
    mut local_worker: Option<&mut PepPipelineWorker>,
    local_auth_configured: bool,
) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let peer = verify_peer_credentials(&stream, allowed_client_uid)?;
    let Some((len_buf, payload)) = read_bounded_client_frame(&mut stream)? else {
        return Ok(());
    };

    if payload.len() == 1 && payload[0] == 0x01 {
        match exchange_frame_with_owner(owner_socket, 0, &len_buf, &payload) {
            Ok((resp_len, resp_payload)) => {
                if resp_payload.len() == 16 {
                    if let Some(worker) = local_worker.as_deref_mut() {
                        let mut nonce = [0u8; 16];
                        nonce.copy_from_slice(&resp_payload);
                        if let Ok(now_boot) = kargus_common::try_boottime_now_ns() {
                            let challenge =
                                kargus_common::clock::TargetChallenge::new(nonce, now_boot, 2000);
                            let _ = worker
                                .pending_challenges
                                .insert_with_client(nonce, challenge, peer.uid);
                        }
                    }
                }
                stream.write_all(&resp_len)?;
                stream.write_all(&resp_payload)?;
                return stream.flush();
            }
            Err(owner_err) => {
                if local_auth_configured {
                    if let Some(worker) = local_worker.as_deref_mut() {
                        return issue_local_challenge_to_stream(&mut stream, worker, peer.uid);
                    }
                }
                return Err(owner_err);
            }
        }
    }

    let decoded = decode_client_request(&payload)?;
    let action = decoded.1.action_type();
    if matches!(
        action,
        ContainmentActionType::ActionTypeCgroupFreeze | ContainmentActionType::ActionTypeCgroupThaw
    ) {
        if !local_auth_configured {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local cgroup freeze/thaw requires --auth-pubkey and writable --state-dir",
            ));
        }
        let Some(worker) = local_worker else {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "local cgroup freeze/thaw requires writable --state-dir",
            ));
        };
        return execute_decoded_pep_request(&mut stream, worker, cgroup_root, peer, None, decoded);
    }

    relay_buffered_request_to_owner(&mut stream, owner_socket, 0, &len_buf, &payload)
}

fn run_node_proxy_daemon(
    socket_path: &Path,
    owner_socket: &Path,
    cgroup_root: &Path,
    allowed_client_uid: u32,
    mut local_worker: Option<PepPipelineWorker>,
    local_auth_configured: bool,
) -> io::Result<()> {
    validate_owner_socket_endpoint(owner_socket)?;
    if let Some(worker) = local_worker.as_mut() {
        if let Ok(now_wall) = try_wall_clock_now_ns() {
            let expired = CgroupRecoverySupervisor::recover_all_expired_leases(
                &mut worker.containment_journal,
                now_wall,
                |path, cgroup_id| resolve_verified_cgroup_handle(cgroup_root, path, cgroup_id),
                None,
                None,
                Duration::from_millis(50),
            );
            for (lease_id, outcome) in expired {
                println!(
                    "[PEP-RECOVERY] Node {} recovered expired local lease {} on startup: {:?}",
                    worker.node_id, lease_id, outcome
                );
            }
            let crashed = CgroupRecoverySupervisor::recover_all_crash_leases(
                &mut worker.containment_journal,
                std::process::id(),
                |path, cgroup_id| resolve_verified_cgroup_handle(cgroup_root, path, cgroup_id),
                None,
                None,
                Duration::from_millis(50),
            );
            for (lease_id, outcome) in crashed {
                println!(
                    "[PEP-RECOVERY] Node {} recovered crashed local lease {} on startup: {:?}",
                    worker.node_id, lease_id, outcome
                );
            }
        }
    }
    let parent = socket_path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "socket path has no parent"))?;
    fs::create_dir_all(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink()
        || parent_meta.uid() != unsafe { libc::geteuid() }
        || parent_meta.permissions().mode() & 0o022 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing unsafe node PEP proxy socket directory",
        ));
    }
    if socket_path.exists() {
        let metadata = fs::symlink_metadata(socket_path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "refusing to unlink non-socket node PEP path",
            ));
        }
        fs::remove_file(socket_path)?;
    }

    let listener = UnixListener::bind(socket_path)?;
    fs::set_permissions(socket_path, fs::Permissions::from_mode(0o660))?;
    println!(
        "[IPC] Node PEP proxy listening at {}",
        socket_path.display()
    );
    PEP_RUNNING.store(true, Ordering::SeqCst);
    install_signal_handlers();
    listener.set_nonblocking(true)?;
    let mut last_recovery_check = std::time::Instant::now();
    while PEP_RUNNING.load(Ordering::SeqCst) {
        if let Some(worker) = local_worker.as_mut() {
            if let Ok(now_boot) = kargus_common::try_boottime_now_ns() {
                worker.pending_challenges.prune_stale(now_boot);
            }
            if last_recovery_check.elapsed() >= Duration::from_millis(100) {
                last_recovery_check = std::time::Instant::now();
                if let Ok(now_wall) = try_wall_clock_now_ns() {
                    let results = CgroupRecoverySupervisor::recover_all_expired_leases(
                        &mut worker.containment_journal,
                        now_wall,
                        |path, cgroup_id| {
                            resolve_verified_cgroup_handle(cgroup_root, path, cgroup_id)
                        },
                        None,
                        None,
                        Duration::from_millis(50),
                    );
                    for (lease_id, outcome) in results {
                        println!(
                            "[PEP-RECOVERY] Node {} supervised restoration for expired local lease {}: {:?}",
                            worker.node_id, lease_id, outcome
                        );
                    }
                }
            }
        }
        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                if let Err(error) = handle_node_proxy_client(
                    stream,
                    allowed_client_uid,
                    owner_socket,
                    cgroup_root,
                    local_worker.as_mut(),
                    local_auth_configured,
                ) {
                    let code = if error.kind() == io::ErrorKind::PermissionDenied {
                        "PERMISSION_DENIED"
                    } else {
                        "OWNER_UNAVAILABLE_OR_INVALID_FRAME"
                    };
                    eprintln!("[IPC] Node PEP proxy request refused: {code}");
                }
            }
            Err(ref error) if error.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => eprintln!("[IPC] Node PEP proxy accept error: {}", error.kind()),
        }
    }
    if socket_path.exists() {
        let _ = fs::remove_file(socket_path);
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn live_process_identity(pid: u32) -> io::Result<(String, u32)> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    if pidfd_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as i32) };
    let mut pollfd = libc::pollfd {
        fd: pidfd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    if unsafe { libc::poll(&mut pollfd, 1, 0) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SO_PEERCRED process exited during owner validation",
        ));
    }
    let contents = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
    let observed = contents
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "peer has no unified cgroup entry",
            )
        })?;
    let normalized = observed.trim().trim_start_matches('/');
    validate_relative_cgroup_path(normalized)?;
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let effective_uid = status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|uids| uids.split_whitespace().nth(1))
        .and_then(|uid| uid.parse::<u32>().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "cannot read process effective UID",
            )
        })?;
    if unsafe { libc::poll(&mut pollfd, 1, 0) } != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SO_PEERCRED process exited during owner validation",
        ));
    }
    Ok((normalized.to_owned(), effective_uid))
}

#[cfg(not(target_os = "linux"))]
fn live_process_identity(_pid: u32) -> io::Result<(String, u32)> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "owner peer binding requires Linux",
    ))
}

fn path_is_within_leaf(relative_path: &str, leaf_path: &str) -> bool {
    relative_path == leaf_path
        || relative_path
            .strip_prefix(leaf_path)
            .is_some_and(|suffix| suffix.starts_with('/'))
}

fn map_owner_action_allowed(action: kargus_common::ContainmentActionType) -> bool {
    matches!(
        action,
        kargus_common::ContainmentActionType::ActionTypeBpfLsmBlock
            | kargus_common::ContainmentActionType::ActionTypeBpfLsmRelease
            | kargus_common::ContainmentActionType::ActionTypeNetworkIsolate
            | kargus_common::ContainmentActionType::ActionTypeNetworkRelease
    )
}

fn map_owner_request_allowed(token: &CapabilityToken) -> bool {
    map_owner_action_allowed(token.action_type()) && token.target_resource.is_empty()
}

fn verify_owner_peer(
    peer: PeerCredentials,
    owner: &OwnerBinding,
    cgroup_root: &Path,
) -> io::Result<()> {
    if peer.uid != owner.peer_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "peer UID does not match selected owner node",
        ));
    }
    let pid = peer.pid.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::Unsupported,
            "owner mode requires SO_PEERCRED PID",
        )
    })?;
    let _registered_leaf =
        resolve_verified_cgroup_handle(cgroup_root, &owner.relative_cgroup_path, owner.cgroup_id)?;
    let (peer_cgroup, process_uid) = live_process_identity(pid)?;
    if process_uid != peer.uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SO_PEERCRED UID differs from live process UID",
        ));
    }
    if !path_is_within_leaf(&peer_cgroup, &owner.relative_cgroup_path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "SO_PEERCRED caller is outside its registered node leaf",
        ));
    }
    Ok(())
}

fn verify_owner_target(
    owner: &OwnerBinding,
    token: &CapabilityToken,
    cgroup_root: &Path,
) -> io::Result<()> {
    let target = token.target_process.as_ref().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owner request has no target process",
        )
    })?;
    let boot = parse_uuid_to_bytes(&target.host_boot_uuid).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "owner request target boot is invalid",
        )
    })?;
    if boot != owner.boot_uuid {
        eprintln!("[IPC] Shared owner target refused: FOREIGN_BOOT_SCOPE");
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target boot identity differs from registered owner kernel",
        ));
    }
    if target.host_pid <= 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "owner request target PID is invalid",
        ));
    }
    let (target_path, _) = live_process_identity(target.host_pid)?;
    if !path_is_within_leaf(&target_path, &owner.relative_cgroup_path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target cgroup is outside the caller's registered node leaf",
        ));
    }
    let target_cgroup_id = parse_cgroup_id(&target.cgroup_uuid)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "target cgroup ID is invalid"))?;
    let _target_handle =
        resolve_verified_cgroup_handle(cgroup_root, &target_path, target_cgroup_id)?;
    if owner.cgroup_id == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "registered owner leaf has no cgroup identity",
        ));
    }
    Ok(())
}

fn resolve_user_uid(user_name: &str) -> io::Result<u32> {
    let c_user = std::ffi::CString::new(user_name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "Invalid username"))?;
    unsafe {
        let pwd = libc::getpwnam(c_user.as_ptr());
        if pwd.is_null() {
            Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("User '{}' not found on system", user_name),
            ))
        } else {
            Ok((*pwd).pw_uid)
        }
    }
}

fn select_bpf_lsm_pins(
    node_mode: bool,
    cli_map: Option<PathBuf>,
    cli_link: Option<PathBuf>,
    env_map: Option<String>,
    env_link: Option<String>,
    default_map_exists: bool,
    default_link_exists: bool,
) -> Result<Option<(PathBuf, PathBuf)>, &'static str> {
    let env_is_configured = |value: &String| !value.trim().is_empty();
    let env_map_configured = env_map.as_ref().is_some_and(env_is_configured);
    let env_link_configured = env_link.as_ref().is_some_and(env_is_configured);
    if node_mode
        && (cli_map.is_some() || cli_link.is_some() || env_map_configured || env_link_configured)
    {
        return Err("--node-mode cannot be combined with configured BPF LSM pins");
    }
    if node_mode {
        return Ok(None);
    }

    let selected_map = cli_map.or_else(|| env_map.filter(env_is_configured).map(PathBuf::from));
    let selected_link = cli_link.or_else(|| env_link.filter(env_is_configured).map(PathBuf::from));
    match (selected_map, selected_link) {
        (Some(map), Some(link)) => Ok(Some((map, link))),
        (Some(_), None) | (None, Some(_)) => {
            Err("--bpf-map and --bpf-link must be supplied together")
        }
        (None, None) if default_map_exists && default_link_exists => Ok(Some((
            PathBuf::from(DEFAULT_BPF_LSM_MAP_PIN_PATH),
            PathBuf::from(DEFAULT_BPF_LSM_LINK_PIN_PATH),
        ))),
        (None, None) => Ok(None),
    }
}

#[cfg(test)]
mod startup_selection_tests {
    use super::select_bpf_lsm_pins;
    use std::path::PathBuf;

    #[test]
    fn node_mode_uses_no_map_even_when_defaults_exist() {
        let selected = select_bpf_lsm_pins(true, None, None, None, None, true, true);
        assert_eq!(selected, Ok(None));
    }

    #[test]
    fn node_mode_refuses_cli_or_environment_pins() {
        assert!(select_bpf_lsm_pins(
            true,
            Some(PathBuf::from("/configured/map")),
            None,
            None,
            None,
            true,
            true,
        )
        .is_err());
        assert!(select_bpf_lsm_pins(
            true,
            None,
            None,
            Some("/configured/map".to_string()),
            None,
            false,
            false,
        )
        .is_err());
        assert!(select_bpf_lsm_pins(
            true,
            None,
            None,
            None,
            Some("/configured/link".to_string()),
            false,
            false,
        )
        .is_err());
    }

    #[test]
    fn default_mode_retains_explicit_and_default_pin_selection() {
        assert_eq!(
            select_bpf_lsm_pins(
                false,
                Some(PathBuf::from("/cli/map")),
                Some(PathBuf::from("/cli/link")),
                Some("/env/map".to_string()),
                Some("/env/link".to_string()),
                true,
                true,
            ),
            Ok(Some((
                PathBuf::from("/cli/map"),
                PathBuf::from("/cli/link")
            )))
        );
        assert_eq!(
            select_bpf_lsm_pins(false, None, None, None, None, true, true),
            Ok(Some((
                PathBuf::from(super::DEFAULT_BPF_LSM_MAP_PIN_PATH),
                PathBuf::from(super::DEFAULT_BPF_LSM_LINK_PIN_PATH),
            )))
        );
        assert_eq!(
            select_bpf_lsm_pins(
                false,
                None,
                None,
                Some("  \t".to_string()),
                None,
                false,
                false,
            ),
            Ok(None)
        );
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();

    let mut socket_path = PathBuf::from("/run/kargus/kargus-pep.sock");
    let mut cgroup_root = PathBuf::from("/sys/fs/cgroup");
    let mut state_dir = PathBuf::from("/var/lib/kargus/kargus-pep");
    let mut state_dir_explicit = false;
    let mut xdp_interface: Option<String> = None;
    let mut bpf_map_pin: Option<PathBuf> = None;
    let mut bpf_link_pin: Option<PathBuf> = None;
    let mut auth_pubkey_bytes: Option<[u8; 32]> = None;
    let mut node_id = "kargus-node-local".to_string();
    let mut daemon_mode = false;
    let mut node_mode = false;
    let mut owner_manifest_path: Option<PathBuf> = None;
    let mut owner_proxy_socket: Option<PathBuf> = None;
    let mut allowed_client_uid: Option<u32> = None;
    let mut allowed_client_user: Option<String> = None;
    let mut allow_network_release = false;
    let mut allow_bpf_release = false;
    let mut allow_management_plane_override = false;
    let mut allow_in_memory_audit = false;
    let mut is_essential_service = false;
    let mut target_incarnation_epoch: u64 = 1;
    let mut dry_run_mode = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "-h" | "--help" => {
                print_help();
                return Ok(());
            }
            "--dry-run" | "--simulation" => {
                dry_run_mode = true;
            }
            "--socket-path" => {
                if i + 1 < args.len() {
                    socket_path = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--cgroup-root" => {
                if i + 1 < args.len() {
                    cgroup_root = PathBuf::from(&args[i + 1]);
                    i += 1;
                }
            }
            "--state-dir" => {
                if i + 1 < args.len() {
                    state_dir = PathBuf::from(&args[i + 1]);
                    state_dir_explicit = true;
                    i += 1;
                }
            }
            "--xdp-interface" | "--xdp-iface" => {
                if i + 1 < args.len() {
                    xdp_interface = Some(args[i + 1].clone());
                    i += 1;
                }
            }
            "--bpf-map" => {
                if i + 1 < args.len() {
                    bpf_map_pin = Some(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--bpf-link" => {
                if i + 1 < args.len() {
                    bpf_link_pin = Some(PathBuf::from(&args[i + 1]));
                    i += 1;
                }
            }
            "--auth-pubkey" => {
                if i + 1 < args.len() {
                    auth_pubkey_bytes = decode_hex_32(&args[i + 1]);
                    i += 1;
                }
            }
            "--node-id" => {
                if i + 1 < args.len() {
                    node_id = args[i + 1].clone();
                    i += 1;
                }
            }
            "--daemon" => {
                daemon_mode = true;
            }
            "--node-mode" => {
                node_mode = true;
            }
            "--owner-manifest" if i + 1 < args.len() => {
                owner_manifest_path = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--owner-socket" if i + 1 < args.len() => {
                owner_proxy_socket = Some(PathBuf::from(&args[i + 1]));
                i += 1;
            }
            "--allow-in-memory-audit" => {
                allow_in_memory_audit = true;
            }
            "--allow-network-release" => {
                allow_network_release = true;
            }
            "--allow-bpf-release" => {
                allow_bpf_release = true;
            }
            "--deny-network-release" => {
                allow_network_release = false;
            }
            "--deny-bpf-release" => {
                allow_bpf_release = false;
            }
            "--allow-management-plane-override" => {
                allow_management_plane_override = true;
            }
            "--is-essential-service" | "--essential-service" => {
                is_essential_service = true;
            }
            "--target-incarnation-epoch" if i + 1 < args.len() => {
                if let Ok(ep) = args[i + 1].parse() {
                    target_incarnation_epoch = ep;
                }
                i += 1;
            }
            "--allowed-client-uid" if i + 1 < args.len() => {
                allowed_client_uid = args[i + 1].parse().ok();
                i += 1;
            }
            "--allowed-client-user" if i + 1 < args.len() => {
                allowed_client_user = Some(args[i + 1].clone());
                i += 1;
            }
            unknown => {
                eprintln!("[ERROR] Unknown option: {}", unknown);
                print_help();
                std::process::exit(1);
            }
        }
        i += 1;
    }

    // Fallback to environment variables if not passed via CLI (R-11)
    if !is_essential_service {
        if let Ok(v) = std::env::var("KARGUS_IS_ESSENTIAL_SERVICE") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                is_essential_service = true;
            }
        }
    }
    if !dry_run_mode {
        if let Ok(v) = std::env::var("KARGUS_DRY_RUN") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                dry_run_mode = true;
            }
        }
    }
    if !allow_network_release {
        if let Ok(v) = std::env::var("KARGUS_ALLOW_NETWORK_RELEASE") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                allow_network_release = true;
            }
        }
    }
    if !allow_bpf_release {
        if let Ok(v) = std::env::var("KARGUS_ALLOW_BPF_RELEASE") {
            if v == "1" || v.eq_ignore_ascii_case("true") {
                allow_bpf_release = true;
            }
        }
    }
    if target_incarnation_epoch == 1 {
        if let Ok(v) = std::env::var("KARGUS_TARGET_INCARNATION_EPOCH") {
            if let Ok(ep) = v.parse() {
                target_incarnation_epoch = ep;
            }
        }
    }
    if xdp_interface.is_none() {
        if let Ok(v) = std::env::var("KARGUS_XDP_INTERFACE") {
            if !v.trim().is_empty() {
                xdp_interface = Some(v);
            }
        }
    }
    if node_mode && owner_manifest_path.is_some() {
        return Err("--node-mode cannot be combined with --owner-manifest".into());
    }
    if owner_proxy_socket.is_some() && !node_mode {
        return Err("--owner-socket requires --node-mode".into());
    }
    if owner_proxy_socket.is_some() && owner_manifest_path.is_some() {
        return Err("--owner-socket cannot be combined with --owner-manifest".into());
    }
    if owner_proxy_socket.is_some() && xdp_interface.is_some() {
        return Err("node PEP proxy mode does not attach or expose local XDP effects".into());
    }
    if owner_proxy_socket.is_some() && !daemon_mode {
        return Err("--owner-socket requires --daemon".into());
    }
    if let Some(path) = owner_proxy_socket.as_deref() {
        validate_owner_socket_endpoint(path)?;
    }
    if owner_manifest_path.is_some() && xdp_interface.is_some() {
        return Err("shared map owner mode does not support a process-wide XDP interface".into());
    }
    let bpf_pin_selection = select_bpf_lsm_pins(
        node_mode,
        bpf_map_pin,
        bpf_link_pin,
        std::env::var("KARGUS_BPF_MAP_PIN").ok(),
        std::env::var("KARGUS_BPF_LINK_PIN").ok(),
        !node_mode && Path::new(DEFAULT_BPF_LSM_MAP_PIN_PATH).exists(),
        !node_mode && Path::new(DEFAULT_BPF_LSM_LINK_PIN_PATH).exists(),
    )?;

    println!("======================================================================");
    println!("  K-ARGUS Zone 3E Target Policy Enforcement Point Daemon (v1.0.0)");
    println!("  Node Identity: {}", node_id);
    println!("  Cgroup Hierarchy Root: {}", cgroup_root.display());
    println!("  Governing ADRs: ADR-0007, ADR-0015, ADR-0020, ADR-0024");
    println!("======================================================================");

    if auth_pubkey_bytes.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_PUBKEY") {
            auth_pubkey_bytes = decode_hex_32(&v);
        }
    }
    if allowed_client_user.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_USER") {
            let trimmed = v.trim();
            if !trimmed.is_empty() {
                allowed_client_user = Some(trimmed.to_string());
            }
        }
    }
    if allowed_client_uid.is_none() {
        if let Some(ref username) = allowed_client_user {
            match resolve_user_uid(username) {
                Ok(uid) => {
                    println!(
                        "[PEP] Resolved allowed client user '{}' -> UID {}",
                        username, uid
                    );
                    allowed_client_uid = Some(uid);
                }
                Err(e) => {
                    eprintln!(
                        "[PEP] Dynamic user resolution for '{}' ({}); checking UID fallback",
                        username, e
                    );
                }
            }
        }
    }
    if allowed_client_uid.is_none() {
        if let Ok(v) = std::env::var("KARGUS_AUTH_UID") {
            allowed_client_uid = v.trim().parse().ok();
        }
    }

    let local_auth_configured = auth_pubkey_bytes.is_some();
    let trusted_auth_pubkey = match auth_pubkey_bytes {
        Some(key) => key,
        None if owner_manifest_path.is_some() || owner_proxy_socket.is_some() => [0; 32],
        None => {
            return Err("--auth-pubkey is required; built-in authority keys are forbidden".into())
        }
    };
    if owner_manifest_path.is_none() && (owner_proxy_socket.is_none() || local_auth_configured) {
        let hex_pubkey: String = trusted_auth_pubkey
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        println!("[PEP] Configured Trusted Authority Pubkey: {}", hex_pubkey);
    }

    let bpf_actuator = match bpf_pin_selection {
        Some((map, link)) => BpfLsmActuator::open_pinned(map, link)?,
        None => {
            if !node_mode {
                let map = Path::new(DEFAULT_BPF_LSM_MAP_PIN_PATH);
                let link = Path::new(DEFAULT_BPF_LSM_LINK_PIN_PATH);
                if map.exists() != link.exists() {
                    eprintln!("[PEP] Incomplete default BPF LSM pin pair; BPF actions will report actuator unavailable");
                }
            }
            BpfLsmActuator::new()
        }
    };
    let local_boot_uuid = read_local_boot_uuid()?;
    let base_profile = PepAdmissionProfile {
        boot_uuid: local_boot_uuid,
        authority_public_key: trusted_auth_pubkey,
        dry_run_mode,
        is_essential_service,
        allow_network_release,
        allow_bpf_release,
        allow_management_plane_override,
        target_incarnation_epoch,
    };
    if let Some(owner_socket) = owner_proxy_socket.as_deref() {
        let allowed_client_uid =
            allowed_client_uid.ok_or("--allowed-client-uid is required in node proxy mode")?;
        let local_worker = match PepPipelineWorker::new(
            node_id.clone(),
            &state_dir.join("audit.wal"),
            allow_in_memory_audit,
            bpf_actuator.clone(),
            None,
            base_profile,
        ) {
            Ok(worker) => Some(worker),
            Err(error) => {
                if state_dir_explicit || local_auth_configured {
                    return Err(format!(
                        "node mode local worker state at {} unavailable: {error}",
                        state_dir.display()
                    )
                    .into());
                }
                eprintln!(
                    "[PEP] Node proxy starting without local cgroup state ({}): {error}",
                    state_dir.display()
                );
                None
            }
        };
        run_node_proxy_daemon(
            &socket_path,
            owner_socket,
            &cgroup_root,
            allowed_client_uid,
            local_worker,
            local_auth_configured,
        )?;
        return Ok(());
    }

    let xdp_actuator = if let Some(interface) = xdp_interface {
        let actuator = XdpActuator::new(&interface)?;
        actuator.attach()?;
        println!("[PEP] Verified XDP backend attached to interface: {interface}");
        Some(actuator)
    } else {
        None
    };

    if !daemon_mode {
        if owner_manifest_path.is_some() {
            return Err("--owner-manifest requires --daemon".into());
        }
        let audit_path = state_dir.join("audit.wal");
        let _audit_logger = match AuditLogger::open(node_id.clone(), &audit_path) {
            Ok(logger) => logger,
            Err(error) if allow_in_memory_audit => {
                eprintln!("[PEP] Warning: could not initialize durable audit ledger at {}: {}. Falling back to in-memory logger (--allow-in-memory-audit enabled).", audit_path.display(), error);
                AuditLogger::new(node_id.clone())
            }
            Err(error) => {
                return Err(format!(
                    "FATAL: Failed to open durable audit ledger at {}: {}",
                    audit_path.display(),
                    error
                )
                .into());
            }
        };
        println!("[PEP] Initialization sanity check passed. To start server, use --daemon");
        return Ok(());
    }

    let owner_mode = owner_manifest_path.is_some();
    let mut serving_nodes = if let Some(manifest_path) = owner_manifest_path.as_deref() {
        if !bpf_actuator.verify_attachment() {
            return Err(
                "owner mode requires one verified writable BPF LSM map/link actuator".into(),
            );
        }
        load_owner_nodes(
            manifest_path,
            &cgroup_root,
            &bpf_actuator,
            allow_in_memory_audit,
            &base_profile,
        )?
    } else {
        let client_uid = allowed_client_uid.unwrap_or(0);
        let worker = PepPipelineWorker::new(
            node_id.clone(),
            &state_dir.join("audit.wal"),
            allow_in_memory_audit,
            bpf_actuator.clone(),
            xdp_actuator,
            base_profile,
        )?;
        vec![OwnerNode {
            worker,
            peer_uid: client_uid,
            binding: None,
            _pinned_leaf: None,
        }]
    };
    if serving_nodes.is_empty() {
        return Err("owner manifest has no prepared workers".into());
    }

    println!("[PEP] Initialized local admission and audit state.");
    println!("[PEP] PEP IPC requires presenter proof-of-possession. Kernel mutations remain gated on a verified runtime actuator.");

    println!(
        "[PEP] Durable replay opened at {} with {} target records",
        state_dir.display(),
        serving_nodes[0].worker.replay_tracker.tracked_targets()
    );

    println!(
        "[PEP] Durable containment journal opened at {} with {} active leases",
        serving_nodes[0]
            .worker
            .state_dir
            .join("containment_journal.wal")
            .display(),
        serving_nodes[0]
            .worker
            .containment_journal
            .active_leases()
            .len()
    );

    // Initial crash-recovery and expiry sweep across all enabled M3 backends
    // (`CgroupFreeze`, `BpfLsmBlock`, `NetworkIsolate`), strictly scoped per node.
    for node in &mut serving_nodes {
        let allowed_cgroup_id = node.binding.as_ref().map(|b| b.cgroup_id);
        let bpf_ref = (!node_mode).then_some(&node.worker.bpf_actuator);
        if let Ok(now_wall) = try_wall_clock_now_ns() {
            let results = CgroupRecoverySupervisor::recover_all_expired_leases(
                &mut node.worker.containment_journal,
                now_wall,
                |path, cgroup_id| resolve_verified_cgroup_handle(&cgroup_root, path, cgroup_id),
                bpf_ref,
                allowed_cgroup_id,
                Duration::from_millis(50),
            );
            for (lease_id, outcome) in results {
                println!(
                    "[PEP-RECOVERY] Node {} recovered lease {} on startup: {:?}",
                    node.worker.node_id, lease_id, outcome
                );
            }
            let crash_results = CgroupRecoverySupervisor::recover_all_crash_leases(
                &mut node.worker.containment_journal,
                std::process::id(),
                |path, cgroup_id| resolve_verified_cgroup_handle(&cgroup_root, path, cgroup_id),
                bpf_ref,
                allowed_cgroup_id,
                Duration::from_millis(50),
            );
            for (lease_id, outcome) in crash_results {
                println!(
                    "[PEP-RECOVERY] Node {} recovered crashed lease {} on startup: {:?}",
                    node.worker.node_id, lease_id, outcome
                );
            }
        }
    }

    if !owner_mode && allowed_client_uid.is_none() {
        return Err("--allowed-client-uid is required in daemon mode".into());
    }

    // Prepare Unix Domain Socket
    let parent = socket_path.parent().ok_or("socket path has no parent")?;
    fs::create_dir_all(parent)?;
    let parent_meta = fs::symlink_metadata(parent)?;
    if parent_meta.file_type().is_symlink()
        || parent_meta.uid() != unsafe { libc::geteuid() }
        || parent_meta.permissions().mode() & 0o022 != 0
    {
        return Err("refusing unsafe PEP socket directory".into());
    }
    if socket_path.exists() {
        if !fs::symlink_metadata(&socket_path)?.file_type().is_socket() {
            return Err("refusing to unlink non-socket PEP path".into());
        }
        fs::remove_file(&socket_path)?;
    }

    let listener = UnixListener::bind(&socket_path)?;
    fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o660))?;
    println!(
        "[IPC] Zone 3E {} UDS listener bound on: {}",
        if owner_mode {
            "shared map owner"
        } else {
            "target PEP"
        },
        socket_path.display()
    );

    PEP_RUNNING.store(true, Ordering::SeqCst);
    install_signal_handlers();

    listener.set_nonblocking(true)?;
    let mut last_recovery_check = std::time::Instant::now();

    while PEP_RUNNING.load(Ordering::SeqCst) {
        if let Ok(now_boot) = kargus_common::try_boottime_now_ns() {
            for node in &mut serving_nodes {
                node.worker.pending_challenges.prune_stale(now_boot);
            }
        }

        // Periodic recovery sweep for expired containment leases across all enabled M3 backends
        if last_recovery_check.elapsed() >= Duration::from_millis(100) {
            last_recovery_check = std::time::Instant::now();
            if let Ok(now_wall) = try_wall_clock_now_ns() {
                for node in &mut serving_nodes {
                    let allowed_cgroup_id = node.binding.as_ref().map(|b| b.cgroup_id);
                    let bpf_ref = (!node_mode).then_some(&node.worker.bpf_actuator);
                    let results = CgroupRecoverySupervisor::recover_all_expired_leases(
                        &mut node.worker.containment_journal,
                        now_wall,
                        |path, cgroup_id| {
                            resolve_verified_cgroup_handle(&cgroup_root, path, cgroup_id)
                        },
                        bpf_ref,
                        allowed_cgroup_id,
                        Duration::from_millis(50),
                    );
                    for (lease_id, outcome) in results {
                        println!("[PEP-RECOVERY] Node {} supervised restoration for expired lease {}: {:?}", node.worker.node_id, lease_id, outcome);
                    }
                }
            }
        }

        match listener.accept() {
            Ok((stream, _addr)) => {
                let _ = stream.set_nonblocking(false);
                let uid = match peer_credentials(&stream) {
                    Ok(peer) => peer.uid,
                    Err(error) => {
                        eprintln!("[IPC] Refusing peer without credentials: {error}");
                        continue;
                    }
                };
                let Some(index) = serving_nodes.iter().position(|node| node.peer_uid == uid) else {
                    eprintln!("[IPC] Refusing unregistered peer UID {uid}");
                    continue;
                };
                let allowed_uid = serving_nodes[index].peer_uid;
                let owner_binding = serving_nodes[index].binding.clone();
                if let Err(error) = handle_client(
                    stream,
                    &mut serving_nodes[index].worker,
                    &cgroup_root,
                    allowed_uid,
                    owner_binding.as_ref(),
                ) {
                    if owner_binding.is_some() {
                        eprintln!("[IPC] Shared owner request refused: PERMISSION_DENIED_OR_INVALID_REQUEST");
                    } else {
                        eprintln!("[IPC] Target PEP request failed: {}", error.kind());
                    }
                }
            }
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => {
                eprintln!("[IPC] Accept error: {}", e);
            }
        }
    }

    println!("\n[PEP] Shutting down Zone 3E Target PEP daemon cleanly...");
    if socket_path.exists() {
        let _ = fs::remove_file(&socket_path);
    }
    println!("[PEP] Socket unlinked. Terminated.");
    Ok(())
}

static PEP_RUNNING: AtomicBool = AtomicBool::new(true);

extern "C" fn pep_signal_handler(_sig: libc::c_int) {
    PEP_RUNNING.store(false, Ordering::SeqCst);
}

fn install_signal_handlers() {
    unsafe {
        libc::signal(libc::SIGINT, pep_signal_handler as *const () as usize);
        libc::signal(libc::SIGTERM, pep_signal_handler as *const () as usize);
    }
}
