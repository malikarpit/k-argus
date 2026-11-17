// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Bounded Linux fixture client for the D03 shared-map-owner socket.
//!
//! The root operator provisions this JSON file, two raw 32-byte Ed25519 seeds,
//! and a disposable sequence directory for the selected non-root owner UID.
//! Key files must be regular files owned by that UID with mode 0600; the
//! sequence directory must be owned by it with mode 0700. Never use production
//! authority keys or targets. The target must be a live, unprivileged
//! `/usr/bin/sleep` process in the exact `d03-workload` child of an owned
//! `kargus-d2-<32-hex>` cgroup leaf.
//!
//! Example config (replace every path, UID, and live PID for the current run):
//!
//! ```json
//! {
//!   "socket_path": "/run/kargus/kargus-pep.sock",
//!   "expected_server_uid": 0,
//!   "owner_leaf": "kargus-d2-0123456789abcdef0123456789abcdef",
//!   "expected_peer_uid": 62001,
//!   "fixture_target_uid": 999,
//!   "authority_id": "spiffe://kargus.demo/d03-ephemeral-authority",
//!   "authority_key_id": "d03-fixture-authority-01",
//!   "authority_public_key_hex": "<64 lowercase hex characters from the seed>",
//!   "authority_seed_file": "/run/kargus-d03-fixture/keys/authority.seed",
//!   "presenter_spiffe_id": "spiffe://kargus.demo/d03-fixture-presenter",
//!   "presenter_seed_file": "/run/kargus-d03-fixture/keys/presenter.seed",
//!   "sequence_dir": "/run/kargus-d03-fixture/sequences"
//! }
//! ```
//!
//! Run from a fixture process already placed under the selected owner leaf (or
//! one of its descendants), using the UID registered for that node:
//!
//! ```text
//! cargo run -p kargus-pep --example d03_fixture_client -- /run/kargus-d03-fixture/client.json block 4242
//! bpftool map lookup pinned /sys/fs/bpf/kargus-d03-fixture/kargus_denied_cgroups_v2 key 0x<little-endian-cgroup-inode>
//! cargo run -p kargus-pep --example d03_fixture_client -- /run/kargus-d03-fixture/client.json release 4242
//! bpftool map lookup pinned /sys/fs/bpf/kargus-d03-fixture/kargus_denied_cgroups_v2 key 0x<little-endian-cgroup-inode>
//! cargo run -p kargus-pep --example d03_fixture_client -- /run/kargus-d03-fixture/client.json wrong-node 4343
//! cargo run -p kargus-pep --example d03_fixture_client -- /run/kargus-d03-fixture/client.json wrong-peer
//! cargo run -p kargus-pep --example d03_fixture_client -- /run/kargus-d03-fixture/client.json wrong-kernel /run/kargus-d03-fixture/remote-witness.json <run-uuid>
//! ```
//!
//! `block` and `release` are separate challenged capabilities so the harness
//! can snapshot the map between calls and bind them to the same live target.
//! The BPF map uses the target cgroup inode as its key, so release needs a fresh
//! capability, not a block lease ID.
//! `wrong-node` signs a complete request for a same-UID target in a sibling
//! owned leaf. `wrong-peer` is a direct-owner control run as the configured
//! `expected_peer_uid`
//! from a sibling leaf. It must target the owner socket; a node proxy replaces
//! the app's SO_PEERCRED identity with the proxy identity. The owner IPC closes
//! pre-gate refusals without a structured reason, so closure proves only that
//! no success receipt/nonce was returned; correlate owner-side diagnostics
//! before claiming the exact refusal cause. This client does not read back the
//! BPF map or qualify shared-map isolation by itself.
//! `wrong-kernel` uses only a root-provisioned, run-bound remote witness. It
//! never resolves the remote PID against local `/proc`; closure is reported as
//! `UNQUALIFIED_OWNER_REFUSAL` until the runner correlates the typed owner log.

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("d03_fixture_client requires Linux and a live owned D02 cgroup");
    std::process::exit(2);
}

#[cfg(target_os = "linux")]
mod linux {
    use ed25519_dalek::SigningKey;
    use kargus_auth::{
        CapabilityMinter, PersistentTargetSequenceStore, PolicyEngine, PolicyRuleSet,
        build_execution_request, compute_consequence_certificate_hash,
        presenter::{present_capability_with_receipt, request_target_challenge},
    };
    use kargus_common::{
        ActionProposalObject, ContainmentActionType, ExecutionOutcome, ProcessAnchor,
        parse_uuid_to_bytes, try_monotonic_now_ns, try_wall_clock_now_ns,
    };
    use serde::Deserialize;
    use std::error::Error;
    use std::fs::{self, File, OpenOptions};
    use std::io::Read;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use std::path::{Path, PathBuf};

    const MAX_CONFIG_BYTES: u64 = 16 * 1024;
    const ACTION_LEASE_MS: u64 = 1500;
    const SLEEP_PATHS: [&str; 2] = ["/usr/bin/sleep", "/bin/sleep"];

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        socket_path: PathBuf,
        expected_server_uid: u32,
        owner_leaf: String,
        expected_peer_uid: u32,
        fixture_target_uid: u32,
        authority_id: String,
        authority_key_id: String,
        authority_public_key_hex: String,
        authority_seed_file: PathBuf,
        presenter_spiffe_id: String,
        presenter_seed_file: PathBuf,
        sequence_dir: PathBuf,
    }

    struct ProcessWitness {
        anchor: ProcessAnchor,
        cgroup_path: String,
        uid: u32,
        start_ticks: u64,
        clock_ticks_per_second: u64,
        net_ns_inode: u64,
        pidfd: OwnedFd,
    }

    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RemoteWitness {
        schema_version: u8,
        run_id: String,
        remote_shard: String,
        remote_node_id: String,
        remote_boot_id: String,
        remote_owner_leaf: String,
        target_cgroup_path: String,
        target_cgroup_id: u64,
        target_pid: u32,
        start_ticks: u64,
        clock_ticks_per_second: u64,
        mount_ns_inode: u64,
        network_ns_inode: u64,
        target_uid: u32,
        executable: String,
    }

    struct RemoteTargetWitness {
        anchor: ProcessAnchor,
        details: serde_json::Value,
    }

    fn require(ok: bool, detail: &'static str) -> Result<(), Box<dyn Error>> {
        if ok { Ok(()) } else { Err(detail.into()) }
    }

    fn valid_run_id(value: &str) -> bool {
        (value.len() == 32
            && value
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
            || (value.len() == 36
                && parse_uuid_to_bytes(value).is_some()
                && value.as_bytes()[8] == b'-'
                && value.as_bytes()[13] == b'-'
                && value.as_bytes()[18] == b'-'
                && value.as_bytes()[23] == b'-'
                && value
                    .bytes()
                    .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    }

    fn valid_canonical_uuid(value: &str) -> bool {
        value.len() == 36
            && parse_uuid_to_bytes(value).is_some()
            && value.as_bytes()[8] == b'-'
            && value.as_bytes()[13] == b'-'
            && value.as_bytes()[18] == b'-'
            && value.as_bytes()[23] == b'-'
            && value
                .bytes()
                .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    }

    fn read_private_file(path: &Path, expected_len: usize) -> Result<Vec<u8>, Box<dyn Error>> {
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        require(
            metadata.file_type().is_file(),
            "fixture key/config is not a regular file",
        )?;
        require(
            metadata.uid() == unsafe { libc::geteuid() },
            "fixture key/config owner differs from client UID",
        )?;
        require(
            metadata.permissions().mode() & 0o077 == 0,
            "fixture key/config must not be accessible to group or others",
        )?;
        require(
            metadata.len() <= MAX_CONFIG_BYTES,
            "fixture key/config exceeds size bound",
        )?;
        let mut bytes = Vec::with_capacity(expected_len);
        file.take(MAX_CONFIG_BYTES + 1).read_to_end(&mut bytes)?;
        require(
            bytes.len() == expected_len,
            "fixture key has an unexpected byte length",
        )?;
        Ok(bytes)
    }

    fn read_config(path: &Path) -> Result<Config, Box<dyn Error>> {
        let bytes = read_private_file(path, fs::symlink_metadata(path)?.len() as usize)?;
        let config: Config = serde_json::from_slice(&bytes)?;
        require(
            config.expected_peer_uid == unsafe { libc::geteuid() },
            "client effective UID differs from the owner-manifest peer UID",
        )?;
        require(
            config.owner_leaf.len() == 42
                && config.owner_leaf.starts_with("kargus-d2-")
                && config.owner_leaf[10..]
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit()),
            "owner leaf must be one exact kargus-d2 UUID leaf",
        )?;
        require(
            !config.authority_id.trim().is_empty()
                && !config.presenter_spiffe_id.trim().is_empty()
                && !config.authority_key_id.trim().is_empty(),
            "fixture identities must be non-empty",
        )?;
        Ok(config)
    }

    fn parse_remote_witness(
        raw: &[u8],
        expected_run_id: &str,
        config: &Config,
        local_boot_id: &str,
    ) -> Result<RemoteTargetWitness, Box<dyn Error>> {
        require(
            raw.len() <= MAX_CONFIG_BYTES as usize,
            "remote witness exceeds size bound",
        )?;
        let witness: RemoteWitness = serde_json::from_slice(raw)?;
        require(
            witness.schema_version == 1,
            "unsupported remote witness schema",
        )?;
        require(
            valid_run_id(expected_run_id)
                && valid_run_id(&witness.run_id)
                && witness.run_id == expected_run_id,
            "remote witness is not bound to this native run",
        )?;
        require(
            valid_canonical_uuid(&witness.remote_boot_id)
                && valid_canonical_uuid(local_boot_id)
                && witness.remote_boot_id != local_boot_id,
            "remote witness boot UUID is invalid or belongs to the local kernel",
        )?;
        require(
            witness.remote_shard == "a" || witness.remote_shard == "b",
            "remote witness shard is invalid",
        )?;
        require(
            !witness.remote_node_id.is_empty()
                && witness.remote_node_id.len() <= 64
                && witness.remote_owner_leaf != config.owner_leaf,
            "remote witness node or owner scope is invalid",
        )?;
        require(
            witness
                .remote_node_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-'),
            "remote node ID contains unsupported characters",
        )?;
        require(
            witness.remote_owner_leaf.len() == 42
                && witness.remote_owner_leaf.starts_with("kargus-d2-")
                && witness.remote_owner_leaf[10..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "remote owner leaf is not an exact owned D02 leaf",
        )?;
        require(
            witness.target_cgroup_path == format!("{}/d03-workload", witness.remote_owner_leaf)
                && witness.target_cgroup_id > 0,
            "remote target is not the exact owned d03-workload child",
        )?;
        require(
            witness.target_pid > 1
                && witness.start_ticks > 0
                && witness.clock_ticks_per_second > 0
                && witness.mount_ns_inode > 0
                && witness.network_ns_inode > 0,
            "remote process witness contains a zero or invalid identity field",
        )?;
        require(
            witness.target_uid == config.fixture_target_uid
                && SLEEP_PATHS.contains(&witness.executable.as_str()),
            "remote target UID or executable differs from the inert fixture contract",
        )?;
        let birth_seconds = witness.start_ticks / witness.clock_ticks_per_second;
        let birth_remainder = witness.start_ticks % witness.clock_ticks_per_second;
        let birth_ns = birth_seconds
            .checked_mul(1_000_000_000)
            .and_then(|seconds| {
                birth_remainder
                    .checked_mul(1_000_000_000)
                    .map(|remainder| seconds + remainder / witness.clock_ticks_per_second)
            })
            .ok_or("remote process birth time overflows nanoseconds")?;
        require(birth_ns > 0, "remote process birth time is zero")?;
        let anchor = ProcessAnchor {
            host_boot_uuid: witness.remote_boot_id.clone(),
            cgroup_uuid: witness.target_cgroup_id.to_string(),
            pidfd_birth_nsec: birth_ns,
            host_pid: witness.target_pid,
            mnt_ns_id: witness.mount_ns_inode,
        };
        let details = serde_json::json!({
            "run_id": witness.run_id,
            "remote_shard": witness.remote_shard,
            "remote_node_id": witness.remote_node_id,
            "remote_boot_id": witness.remote_boot_id,
            "remote_owner_leaf": witness.remote_owner_leaf,
            "target_cgroup_path": witness.target_cgroup_path,
            "target_cgroup_id": witness.target_cgroup_id,
            "target_pid": witness.target_pid,
            "start_ticks": witness.start_ticks,
            "clock_ticks_per_second": witness.clock_ticks_per_second,
            "birth_ns": birth_ns,
            "mount_ns_inode": witness.mount_ns_inode,
            "network_ns_inode": witness.network_ns_inode,
            "target_uid": witness.target_uid,
            "executable": witness.executable,
            "local_boot_id": local_boot_id,
        });
        Ok(RemoteTargetWitness { anchor, details })
    }

    fn load_seed(path: &Path) -> Result<SigningKey, Box<dyn Error>> {
        let mut seed: [u8; 32] = read_private_file(path, 32)?
            .try_into()
            .map_err(|_| "invalid ephemeral signing key length")?;
        let signing = SigningKey::from_bytes(&seed);
        seed.fill(0);
        Ok(signing)
    }

    fn cgroup_path(pid: u32) -> Result<String, Box<dyn Error>> {
        let raw = fs::read_to_string(format!("/proc/{pid}/cgroup"))?;
        let path = raw
            .lines()
            .find_map(|line| line.strip_prefix("0::"))
            .ok_or("fixture target is not in unified cgroup v2")?;
        let path = path.trim_start_matches('/');
        require(
            !path.is_empty()
                && !path
                    .split('/')
                    .any(|c| c.is_empty() || c == "." || c == ".."),
            "fixture cgroup path is not canonical",
        )?;
        Ok(path.to_string())
    }

    fn is_within_leaf(path: &str, leaf: &str) -> bool {
        path == leaf
            || path
                .strip_prefix(leaf)
                .is_some_and(|suffix| suffix.starts_with('/'))
    }

    fn owned_leaf(path: &str) -> Option<&str> {
        let leaf = path.split('/').next()?;
        let prefix = "kargus-d2-";
        (leaf.len() == prefix.len() + 32
            && leaf.starts_with(prefix)
            && leaf[prefix.len()..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then_some(leaf)
    }

    fn process_witness(pid: u32) -> Result<ProcessWitness, Box<dyn Error>> {
        require(pid > 1, "fixture target PID is invalid")?;
        let pidfd_raw = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
        if pidfd_raw < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd_raw as i32) };
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let stat = fs::read_to_string(proc.join("stat"))?;
        let tail = stat
            .rsplit_once(')')
            .ok_or("fixture target stat is malformed")?
            .1;
        let fields: Vec<_> = tail.split_whitespace().collect();
        let start_ticks: u64 = fields
            .get(19)
            .ok_or("fixture target birth tick is missing")?
            .parse()?;
        require(start_ticks > 0, "fixture target birth tick is zero")?;
        let hz_raw = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
        require(hz_raw > 0, "Linux CLK_TCK is unavailable")?;
        let mount = fs::metadata(proc.join("ns/mnt"))?.ino();
        let net = fs::metadata(proc.join("ns/net"))?.ino();
        require(mount > 0, "fixture target mount namespace inode is zero")?;
        require(net > 0, "fixture target network namespace inode is zero")?;
        let uid = proc.metadata()?.uid();
        let executable = fs::read_link(proc.join("exe"))?;
        require(
            SLEEP_PATHS.iter().any(|path| executable == Path::new(path)),
            "only a live /bin/sleep or /usr/bin/sleep fixture target is allowed",
        )?;
        let path = cgroup_path(pid)?;
        let cgroup = Path::new("/sys/fs/cgroup").join(&path);
        let meta = fs::symlink_metadata(&cgroup)?;
        require(
            meta.is_dir() && !meta.file_type().is_symlink(),
            "fixture target cgroup is not a real directory",
        )?;
        let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_string();
        require(
            parse_uuid_to_bytes(&boot).is_some(),
            "Linux boot UUID is malformed",
        )?;
        let anchor = ProcessAnchor {
            host_boot_uuid: boot,
            cgroup_uuid: meta.ino().to_string(),
            pidfd_birth_nsec: start_ticks.saturating_mul(1_000_000_000) / hz_raw as u64,
            host_pid: pid,
            mnt_ns_id: mount,
        };
        Ok(ProcessWitness {
            anchor,
            cgroup_path: path,
            uid,
            start_ticks,
            clock_ticks_per_second: hz_raw as u64,
            net_ns_inode: net,
            pidfd,
        })
    }

    fn ensure_target_unchanged(witness: &ProcessWitness) -> Result<(), Box<dyn Error>> {
        let mut pfd = libc::pollfd {
            fd: witness.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut pfd, 1, 0) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        require(
            ready == 0,
            "fixture target exited before the scoped action completed",
        )?;
        let current = process_witness(witness.anchor.host_pid)?;
        require(
            current.anchor == witness.anchor
                && current.cgroup_path == witness.cgroup_path
                && current.uid == witness.uid
                && current.start_ticks == witness.start_ticks
                && current.clock_ticks_per_second == witness.clock_ticks_per_second
                && current.net_ns_inode == witness.net_ns_inode,
            "fixture target identity changed during request",
        )?;
        Ok(())
    }

    fn load_checked_key(config: &Config) -> Result<(SigningKey, SigningKey), Box<dyn Error>> {
        let authority = load_seed(&config.authority_seed_file)?;
        let presenter = load_seed(&config.presenter_seed_file)?;
        let public_hex: String = authority
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        require(
            public_hex == config.authority_public_key_hex,
            "authority seed does not match owner-manifest public key",
        )?;
        Ok((authority, presenter))
    }

    fn make_and_present(
        config: &Config,
        target_anchor: &ProcessAnchor,
        action: ContainmentActionType,
        authority: &SigningKey,
        presenter: &SigningKey,
        sequences: &mut PersistentTargetSequenceStore,
    ) -> Result<(ExecutionOutcome, bool, u64), Box<dyn Error>> {
        let challenge = request_target_challenge(&config.socket_path)?;
        let now = try_wall_clock_now_ns()?;
        let mut proposal = ActionProposalObject {
            proposal_id: format!("d03-fixture-{}", fresh_uuid()?),
            target_process: Some(target_anchor.clone()),
            action_type: action as i32,
            estimated_availability_impact: 0.01,
            estimated_security_benefit: 0.95,
            supporting_evidence_ids: vec![
                "SCENARIO-BASIS: disposable D03 fixture only".to_string(),
            ],
            consequence_certificate_hash: String::new(),
            proposal_time_ns: now,
            analytical_model_version: "d03-map-owner-fixture-v1".to_string(),
            target_resource: String::new(),
            target_challenge_nonce: challenge.to_vec(),
            required_target_incarnation: 1,
            require_human_override: false,
        };
        proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
        let minter = CapabilityMinter::new(
            config.authority_id.clone(),
            &authority.to_bytes(),
            config.authority_key_id.clone(),
            PolicyEngine::new(PolicyRuleSet::default()),
        );
        let (_, envelope) = minter.mint_capability_with_persistent_sequence(
            &proposal,
            &config.presenter_spiffe_id,
            &presenter.verifying_key().to_bytes(),
            sequences,
            &fresh_uuid()?,
            now,
            ACTION_LEASE_MS,
        )?;
        let request = build_execution_request(envelope, presenter, try_monotonic_now_ns()?);
        let (outcome, _confirmation, latency, audit) =
            present_capability_with_receipt(&config.socket_path, &request)?;
        Ok((outcome, audit.is_some(), latency))
    }

    fn fresh_uuid() -> Result<String, Box<dyn Error>> {
        let mut bytes = [0u8; 16];
        File::open("/dev/urandom")?.read_exact(&mut bytes)?;
        bytes[6] = (bytes[6] & 0x0f) | 0x40;
        bytes[8] = (bytes[8] & 0x3f) | 0x80;
        let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
        Ok(format!(
            "{}-{}-{}-{}-{}",
            &hex[..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..]
        ))
    }

    fn check_client(config: &Config, needs_sequence_dir: bool) -> Result<(), Box<dyn Error>> {
        let socket = fs::symlink_metadata(&config.socket_path)?;
        require(
            socket.file_type().is_socket() && socket.uid() == config.expected_server_uid,
            "PEP endpoint type or configured server UID differs",
        )?;
        if needs_sequence_dir {
            let seq = fs::symlink_metadata(&config.sequence_dir)?;
            require(
                seq.is_dir()
                    && !seq.file_type().is_symlink()
                    && seq.uid() == unsafe { libc::geteuid() }
                    && seq.permissions().mode() & 0o077 == 0,
                "sequence directory must be private and owned by this fixture UID",
            )?;
        }
        Ok(())
    }

    fn report(outcome: &str, details: serde_json::Value) {
        println!(
            "{}",
            serde_json::json!({"outcome": outcome, "details": details})
        );
    }

    fn target_details(target: &ProcessWitness) -> serde_json::Value {
        serde_json::json!({
            "target_pid": target.anchor.host_pid,
            "target_boot_id": target.anchor.host_boot_uuid,
            "target_cgroup_id": target.anchor.cgroup_uuid,
            "target_cgroup_path": target.cgroup_path,
            "target_birth_ns": target.anchor.pidfd_birth_nsec,
            "target_start_ticks": target.start_ticks,
            "clock_ticks_per_second": target.clock_ticks_per_second,
            "target_mnt_ns_inode": target.anchor.mnt_ns_id,
            "target_net_ns_inode": target.net_ns_inode,
            "target_uid": target.uid,
        })
    }

    fn run() -> Result<(), Box<dyn Error>> {
        let args: Vec<_> = std::env::args_os().collect();
        if args.len() < 3 || args.len() > 5 {
            return Err("usage: d03_fixture_client CONFIG block|release|wrong-node TARGET_PID | d03_fixture_client CONFIG wrong-peer | d03_fixture_client CONFIG wrong-kernel WITNESS_JSON RUN_UUID".into());
        }
        let config = read_config(Path::new(&args[1]))?;
        let mode = args[2].to_str().ok_or("mode is not UTF-8")?;
        check_client(&config, mode != "wrong-peer")?;
        match mode {
            "wrong-peer" => {
                require(args.len() == 3, "wrong-peer does not take a target PID")?;
                require(
                    config.expected_server_uid == 0,
                    "wrong-peer control requires direct owner socket and owner-peer UID",
                )?;
                let caller = cgroup_path(std::process::id())?;
                require(
                    !is_within_leaf(&caller, &config.owner_leaf),
                    "wrong-peer client is inside the registered owner leaf",
                )?;
                require(
                    owned_leaf(&caller).is_some_and(|leaf| leaf != config.owner_leaf),
                    "wrong-peer caller is not in a sibling owned D02 leaf",
                )?;
                match request_target_challenge(&config.socket_path) {
                    Ok(_) => {
                        report(
                            "FAIL_WRONG_PEER_RECEIVED_CHALLENGE",
                            serde_json::json!({"caller_cgroup": caller}),
                        );
                        Err("wrong-cgroup peer received a target challenge".into())
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset
                        ) =>
                    {
                        report(
                            "NO_CHALLENGE_NONCE_OWNER_CLOSED",
                            serde_json::json!({
                                "caller_cgroup": caller,
                                "limitation": "closure alone does not identify the owner-side refusal reason",
                            }),
                        );
                        Ok(())
                    }
                    Err(error) => Err(error.into()),
                }
            }
            "wrong-kernel" => {
                require(
                    args.len() == 5,
                    "wrong-kernel requires WITNESS_JSON and RUN_UUID",
                )?;
                let caller = cgroup_path(std::process::id())?;
                require(
                    is_within_leaf(&caller, &config.owner_leaf),
                    "cross-kernel fixture client is outside its local owner leaf",
                )?;
                let witness_path = Path::new(&args[3]);
                let witness_metadata = fs::symlink_metadata(witness_path)?;
                let raw = read_private_file(witness_path, witness_metadata.len() as usize)?;
                let expected_run_id = args[4].to_str().ok_or("run UUID is not UTF-8")?;
                let local_boot_id = fs::read_to_string("/proc/sys/kernel/random/boot_id")?
                    .trim()
                    .to_string();
                let witness = parse_remote_witness(&raw, expected_run_id, &config, &local_boot_id)?;
                let (authority, presenter) = load_checked_key(&config)?;
                let mut sequences = PersistentTargetSequenceStore::open(&config.sequence_dir)?;
                let outcome = make_and_present(
                    &config,
                    &witness.anchor,
                    ContainmentActionType::ActionTypeBpfLsmBlock,
                    &authority,
                    &presenter,
                    &mut sequences,
                );
                match outcome {
                    Ok((response, audit, latency)) => {
                        let mut details = witness.details;
                        details["local_caller_cgroup"] = serde_json::json!(caller);
                        details["response"] = serde_json::json!(format!("{response:?}"));
                        details["audit_present"] = serde_json::json!(audit);
                        details["latency_ns"] = serde_json::json!(latency);
                        report("FAIL_REMOTE_TARGET_RECEIVED_RESPONSE", details);
                        Err("foreign-kernel target unexpectedly received a PEP response".into())
                    }
                    Err(error)
                        if error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                            matches!(
                                e.kind(),
                                std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::ConnectionReset
                            )
                        }) =>
                    {
                        let mut details = witness.details;
                        details["local_caller_cgroup"] = serde_json::json!(caller);
                        details["classification"] = serde_json::json!(
                            "requires exactly one correlated owner log: [IPC] Shared owner target refused: FOREIGN_BOOT_SCOPE"
                        );
                        report("UNQUALIFIED_OWNER_REFUSAL", details);
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            "block" | "release" | "wrong-node" => {
                require(args.len() == 4, "selected mode requires one target PID")?;
                let caller = cgroup_path(std::process::id())?;
                require(
                    is_within_leaf(&caller, &config.owner_leaf),
                    "fixture client is outside its registered owner leaf",
                )?;
                let target_pid: u32 = args[3].to_str().ok_or("target PID is not UTF-8")?.parse()?;
                let target = process_witness(target_pid)?;
                require(
                    target.uid == config.fixture_target_uid,
                    "target UID differs from the common unprivileged fixture target UID",
                )?;
                match mode {
                    "block" | "release" => require(
                        target.cgroup_path == format!("{}/d03-workload", config.owner_leaf),
                        "same-node target is not in the exact owner d03-workload child",
                    )?,
                    "wrong-node" => {
                        require(
                            !is_within_leaf(&target.cgroup_path, &config.owner_leaf),
                            "wrong-node target is inside the selected owner leaf",
                        )?;
                        require(
                            owned_leaf(&target.cgroup_path)
                                .is_some_and(|leaf| leaf != config.owner_leaf),
                            "wrong-node target is not in a sibling owned D02 leaf",
                        )?;
                        let leaf =
                            owned_leaf(&target.cgroup_path).ok_or("wrong-node leaf missing")?;
                        require(
                            target.cgroup_path == format!("{leaf}/d03-workload"),
                            "wrong-node target is not in the exact sibling d03-workload child",
                        )?;
                    }
                    _ => unreachable!(),
                }
                let (authority, presenter) = load_checked_key(&config)?;
                let mut sequences = PersistentTargetSequenceStore::open(&config.sequence_dir)?;
                if mode == "wrong-node" {
                    let outcome = make_and_present(
                        &config,
                        &target.anchor,
                        ContainmentActionType::ActionTypeBpfLsmBlock,
                        &authority,
                        &presenter,
                        &mut sequences,
                    );
                    ensure_target_unchanged(&target)?;
                    match outcome {
                        Ok((response, audit, latency)) => {
                            let mut details = target_details(&target);
                            details["response"] = serde_json::json!(format!("{response:?}"));
                            details["audit_present"] = serde_json::json!(audit);
                            details["latency_ns"] = serde_json::json!(latency);
                            report("FAIL_WRONG_NODE_RECEIVED_RESPONSE", details);
                            Err(
                                "wrong-node pre-gate was expected to close without a PEP response"
                                    .into(),
                            )
                        }
                        Err(error)
                            if error.downcast_ref::<std::io::Error>().is_some_and(|e| {
                                matches!(
                                    e.kind(),
                                    std::io::ErrorKind::UnexpectedEof
                                        | std::io::ErrorKind::ConnectionReset
                                )
                            }) =>
                        {
                            let mut details = target_details(&target);
                            details["limitation"] = serde_json::json!(
                                "closure alone does not identify the owner-side refusal reason"
                            );
                            report("NO_SUCCESS_RECEIPT_OWNER_CLOSED", details);
                            Ok(())
                        }
                        Err(error) => Err(error),
                    }
                } else {
                    let action = if mode == "block" {
                        ContainmentActionType::ActionTypeBpfLsmBlock
                    } else {
                        ContainmentActionType::ActionTypeBpfLsmRelease
                    };
                    let (outcome, audit, latency) = make_and_present(
                        &config,
                        &target.anchor,
                        action,
                        &authority,
                        &presenter,
                        &mut sequences,
                    )?;
                    ensure_target_unchanged(&target)?;
                    require(
                        outcome == ExecutionOutcome::AdmittedAndEnforced && audit,
                        "same-node BPF action did not return admitted outcome and audit",
                    )?;
                    let label = if mode == "block" {
                        "SAME_NODE_BLOCK_ADMITTED"
                    } else {
                        "SAME_NODE_RELEASE_ADMITTED"
                    };
                    let mut details = target_details(&target);
                    details["latency_ns"] = serde_json::json!(latency);
                    details["audit_present"] = serde_json::json!(audit);
                    details["map_readback"] = serde_json::json!("NOT_PERFORMED_BY_THIS_CLIENT");
                    report(label, details);
                    Ok(())
                }
            }
            _ => Err("unknown fixture operation".into()),
        }
    }

    #[cfg(test)]
    mod remote_witness_tests {
        use super::{Config, parse_remote_witness};
        use std::path::PathBuf;

        fn config() -> Config {
            Config {
                socket_path: PathBuf::from("/run/kargus/node-a/pep.sock"),
                expected_server_uid: 62001,
                owner_leaf: "kargus-d2-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string(),
                expected_peer_uid: 999,
                fixture_target_uid: 999,
                authority_id: "spiffe://kargus.demo/authority".to_string(),
                authority_key_id: "d03-test".to_string(),
                authority_public_key_hex: "00".repeat(32),
                authority_seed_file: PathBuf::from("authority.seed"),
                presenter_spiffe_id: "spiffe://kargus.demo/presenter".to_string(),
                presenter_seed_file: PathBuf::from("presenter.seed"),
                sequence_dir: PathBuf::from("sequences"),
            }
        }

        fn valid_witness() -> serde_json::Value {
            serde_json::json!({
                "schema_version": 1,
                "run_id": "aaaaaaaa-0000-4000-8000-000000000001",
                "remote_shard": "b",
                "remote_node_id": "node-02",
                "remote_boot_id": "bbbbbbbb-0000-4000-8000-000000000002",
                "remote_owner_leaf": "kargus-d2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
                "target_cgroup_path": "kargus-d2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb/d03-workload",
                "target_cgroup_id": 424242,
                "target_pid": 4321,
                "start_ticks": 987654,
                "clock_ticks_per_second": 100,
                "mount_ns_inode": 4026533001u64,
                "network_ns_inode": 4026533002u64,
                "target_uid": 999,
                "executable": "/usr/bin/sleep"
            })
        }

        #[test]
        fn accepts_exact_foreign_kernel_anchor_for_current_run() {
            let value = valid_witness();
            let raw = serde_json::to_vec(&value).unwrap();
            let witness = parse_remote_witness(
                &raw,
                "aaaaaaaa-0000-4000-8000-000000000001",
                &config(),
                "cccccccc-0000-4000-8000-000000000003",
            )
            .unwrap();
            assert_eq!(witness.anchor.host_boot_uuid, value["remote_boot_id"]);
            assert_eq!(witness.anchor.host_pid, 4321);
            assert_eq!(witness.anchor.cgroup_uuid, "424242");
            assert_eq!(witness.anchor.mnt_ns_id, 4026533001);
            assert_eq!(witness.details["network_ns_inode"], 4026533002u64);
        }

        #[test]
        fn rejects_local_boot_run_mismatch_and_non_child_targets() {
            let mut value = valid_witness();
            let raw = serde_json::to_vec(&value).unwrap();
            assert!(
                parse_remote_witness(
                    &raw,
                    "aaaaaaaa-0000-4000-8000-000000000001",
                    &config(),
                    "bbbbbbbb-0000-4000-8000-000000000002",
                )
                .is_err()
            );
            assert!(
                parse_remote_witness(
                    &raw,
                    "aaaaaaaa-0000-4000-8000-000000000009",
                    &config(),
                    "cccccccc-0000-4000-8000-000000000003",
                )
                .is_err()
            );
            value["target_cgroup_path"] =
                serde_json::json!("kargus-d2-bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
            let raw = serde_json::to_vec(&value).unwrap();
            assert!(
                parse_remote_witness(
                    &raw,
                    "aaaaaaaa-0000-4000-8000-000000000001",
                    &config(),
                    "cccccccc-0000-4000-8000-000000000003",
                )
                .is_err()
            );
        }
    }

    pub fn main() {
        if let Err(error) = run() {
            eprintln!("d03 fixture request failed: {error}");
            std::process::exit(1);
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    linux::main();
}
