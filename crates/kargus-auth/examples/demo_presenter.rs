//! Guest-only scoped proof presenter. Never installed as the production authority.
//! ENG-09-B03/B05, ENG-10-B05: real minting/DPoP, explicit scenario basis.
use ed25519_dalek::SigningKey;
use kargus_auth::{
    build_execution_request, compute_consequence_certificate_hash,
    presenter::{present_capability_with_receipt, request_target_challenge},
    CapabilityMinter, PersistentTargetSequenceStore, PolicyEngine, PolicyRuleSet,
};
use kargus_common::{
    try_monotonic_now_ns, try_wall_clock_now_ns, ActionProposalObject, ContainmentActionType,
    ProcessAnchor,
};
use std::{error::Error, fs, os::unix::fs::MetadataExt, path::Path};

const STATE: &str = "/var/lib/kargus-demo/proof-authority";
const SOCKET: &str = "/run/kargus-demo/proof/pep.sock";
const WORKER: &str = "/kargus.slice/kargus-demo.slice/kargus-demo-worker.service";

fn key(path: &Path) -> Result<SigningKey, Box<dyn Error>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_file()
        || metadata.mode() & 0o077 != 0
        || metadata.uid() != unsafe { libc::geteuid() }
    {
        return Err("proof key must be an owner-only regular file".into());
    }
    let mut seed: [u8; 32] = fs::read(path)?
        .try_into()
        .map_err(|_| "invalid key length")?;
    let result = SigningKey::from_bytes(&seed);
    zeroize::Zeroize::zeroize(&mut seed);
    Ok(result)
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().collect();
    let signing = key(Path::new(STATE).join("authority.key").as_path())?;
    if args.get(1).map(String::as_str) == Some("identity") && args.len() == 2 {
        println!(
            "{}",
            signing
                .verifying_key()
                .to_bytes()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        return Ok(());
    }
    if args.len() != 4 || args[1] != "present" {
        return Err("usage: demo_presenter identity | present PID freeze|thaw".into());
    }
    let pid: u32 = args[2].parse()?;
    let action = match args[3].as_str() {
        "freeze" => ContainmentActionType::ActionTypeCgroupFreeze,
        "thaw" => ContainmentActionType::ActionTypeCgroupThaw,
        _ => return Err("only reversible actions are allowed".into()),
    };
    let proc = format!("/proc/{pid}");
    let group = fs::read_to_string(format!("{proc}/cgroup"))?;
    let group = group
        .lines()
        .find_map(|s| s.strip_prefix("0::"))
        .ok_or("cgroup v2 required")?;
    if group != WORKER {
        return Err("target is outside the exact disposable demo cgroup".into());
    }
    let cgroup = fs::metadata(format!("/sys/fs/cgroup{group}"))?.ino();
    let stat = fs::read_to_string(format!("{proc}/stat"))?;
    let ticks: u64 = stat
        .rsplit_once(") ")
        .ok_or("invalid proc stat")?
        .1
        .split_whitespace()
        .nth(19)
        .ok_or("missing birth")?
        .parse()?;
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) };
    if hz <= 0 {
        return Err("invalid clock frequency".into());
    }
    // The root guest controller samples namespace identity; this unprivileged
    // presenter cannot inspect another UID's namespace. The real PEP still
    // independently checks the complete anchor immediately before actuation.
    let target_path = Path::new("/opt/kargus-demo/proof-target");
    let target_metadata = fs::symlink_metadata(target_path)?;
    if !target_metadata.is_file()
        || target_metadata.uid() != 0
        || target_metadata.mode() & 0o022 != 0
    {
        return Err("target sample must be a root-owned, non-writable regular file".into());
    }
    let target_sample = fs::read_to_string(target_path)?;
    let mut target_fields = target_sample.split_whitespace();
    if target_fields
        .next()
        .ok_or("missing sampled pid")?
        .parse::<u32>()?
        != pid
    {
        return Err("target sample pid mismatch".into());
    }
    let mount_namespace = target_fields
        .next()
        .ok_or("missing sampled namespace")?
        .parse::<u64>()?;
    if target_fields.next().is_some() {
        return Err("invalid target sample".into());
    }
    let anchor = ProcessAnchor {
        host_boot_uuid: fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .to_string(),
        cgroup_uuid: cgroup.to_string(),
        pidfd_birth_nsec: ticks * 1_000_000_000 / hz as u64,
        host_pid: pid,
        mnt_ns_id: mount_namespace,
    };
    let now = try_wall_clock_now_ns()?;
    let challenge = request_target_challenge(Path::new(SOCKET))?;
    let mut proposal = ActionProposalObject {
        proposal_id: format!("demo-proof-{now}"),
        target_process: Some(anchor),
        action_type: action as i32,
        estimated_availability_impact: 0.01,
        estimated_security_benefit: 0.95,
        supporting_evidence_ids: vec![
            "SCENARIO-BASIS: disposable workload, not a live authority decision".to_string(),
        ],
        consequence_certificate_hash: String::new(),
        proposal_time_ns: now,
        analytical_model_version: "demo-scoped-proof-v1".to_string(),
        // Cgroup actions bind exact scope through target_process; the canonical
        // policy reserves target_resource for network prefixes.
        target_resource: String::new(),
        target_challenge_nonce: challenge.to_vec(),
        required_target_incarnation: 1,
        require_human_override: false,
    };
    proposal.consequence_certificate_hash = compute_consequence_certificate_hash(&proposal);
    // The reference library policy below deliberately uses scenario inputs. It is
    // confined to this separate PEP instance and never changes daemon defaults.
    let minter = CapabilityMinter::new(
        "spiffe://kargus.demo/scoped-proof".to_string(),
        &signing.to_bytes(),
        "demo-proof-only".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );
    let presenter = key(Path::new(STATE).join("presenter.key").as_path())?;
    let mut sequences = PersistentTargetSequenceStore::open(Path::new(STATE).join("sequences"))?;
    let mut nonce_bytes = [0u8; 16];
    getrandom::getrandom(&mut nonce_bytes).map_err(|e| format!("nonce generation failed: {e}"))?;
    let nonce_hex = nonce_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let nonce = format!(
        "{}-{}-{}-{}-{}",
        &nonce_hex[..8],
        &nonce_hex[8..12],
        &nonce_hex[12..16],
        &nonce_hex[16..20],
        &nonce_hex[20..]
    );
    let (_, envelope) = minter.mint_capability_with_persistent_sequence(
        &proposal,
        "spiffe://kargus.demo/presenter",
        &presenter.verifying_key().to_bytes(),
        &mut sequences,
        &nonce,
        now,
        4000,
    )?;
    let request = build_execution_request(envelope, &presenter, try_monotonic_now_ns()?);
    let (outcome, confirmation, latency, audit) =
        present_capability_with_receipt(Path::new(SOCKET), &request)?;
    println!("{{\"outcome\":\"{outcome:?}\",\"confirmation\":\"{confirmation:?}\",\"latency_ns\":{latency},\"audit_present\":{},\"basis\":\"SCENARIO\",\"pid\":{pid}}}", audit.is_some());
    if outcome != kargus_common::ExecutionOutcome::AdmittedAndEnforced {
        return Err("target refused the scoped proof; no successful effect may be claimed".into());
    }
    Ok(())
}
