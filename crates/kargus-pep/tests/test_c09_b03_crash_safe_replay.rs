// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # test_c09_b03_crash_safe_replay.rs
//! Canonical Integration Test Suite for Batch C09-B03:
//! "Make expiry, replay and revocation crash-safe".
//!
//! Verifies:
//! - Durable WAL replay persistence, monotone nonce history, and crash recovery
//! - Torn write truncation and recovery of synced records
//! - Fail-closed semantics on corrupt WAL header or record checksum
//! - Compaction crash consistency and snapshot rollback detection
//! - Flock single-writer concurrency control (`WouldBlock`)
//! - Target-local boottime challenge semantics and suspend expiration
//! - Negative elapsed time clock-step rejection
//! - Post-reboot host anchor mismatch rejection
//! - Key lifecycle: Active, Retiring (within/past grace), and instant outstanding token revocation
//! - Policy epoch, topology epoch, and target incarnation fencing
//!
//! Enforces: ADR-0004, ADR-0017, ADR-0020, Invariants INV-AUTH-01..25, Gate C09.

use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signer, SigningKey};
use kargus_auth::dsse_pre_authentication_encoding;
use kargus_auth::rotation::{KeyState, PublicKeyEntry, RotatablePublicKeyRing};
use kargus_auth::{CapabilityMinter, PersistentTargetSequenceStore, PolicyEngine, PolicyRuleSet};
use kargus_common::{
    conflict_domain_key, ActionProposalObject, CapabilityEnvelope, CapabilityToken,
    ContainmentActionType, ExecutionOutcome, ProcessAnchor,
};
use kargus_pep::{evaluate_admission, AdmissionContext, DurablePepReplayStore, PepReplayTracker};
use prost::Message;

const TEST_BOOT_UUID_A: &str = "11111111-1111-1111-1111-111111111111";
const TEST_CGROUP_UUID: &str = "24576";
const TEST_BOOT_BYTES_A: [u8; 16] = [0x11; 16];
const TEST_BOOT_BYTES_B: [u8; 16] = [0x22; 16];

fn test_cgroup_bytes() -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&24_576u64.to_ne_bytes());
    bytes
}

fn sign_dpop(pres_key: &SigningKey, payload: &[u8], t_exec: u64) -> Vec<u8> {
    let mut msg = blake3::hash(payload).as_bytes().to_vec();
    msg.extend_from_slice(&t_exec.to_be_bytes());
    pres_key.sign(&msg).to_vec()
}

struct TestDirGuard {
    path: PathBuf,
}

impl TestDirGuard {
    fn new(name: &str) -> Self {
        let unique = format!(
            "kargus-c09-b03-{}-{}-{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = std::env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("failed to create test directory");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700))
            .expect("failed to set 0700 permissions");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn create_test_context<'a>(auth_pubkey: &'a [u8; 32], now_ns: u64) -> AdmissionContext<'a> {
    AdmissionContext {
        local_boot_uuid: TEST_BOOT_BYTES_A,
        local_cgroup_uuid: test_cgroup_bytes(),
        local_pidfd_birth_nsec: 1_000_000,
        local_host_pid: 42,
        local_mnt_ns_id: 4026531840,
        min_policy_epoch: 1,
        current_topology_epoch: 1,
        current_time_ns: now_ns,
        presenter_execution_time_ns: None,
        current_wall_time_unix_ns: now_ns,
        key_lifecycle_time_unix_sec: 1_000,
        authority_public_key: auth_pubkey,
        key_ring: None,
        dry_run_mode: false,
        actuator_ready: true,
        active_affected_nodes: 0,
        is_essential_service: false,
        allow_network_release: true,
        allow_bpf_release: true,
        allow_management_plane_override: false,
        clock_assessment: None,
        pending_challenge_nonce: None,
        challenge_issued_boottime_ns: None,
        challenge_ttl_ms: None,
        local_target_incarnation_epoch: 0,
        expected_consequence_cert_hash: None,
        require_consequence_certificate: false,
    }
}

fn create_valid_proposal(action: ContainmentActionType, resource: &str) -> ActionProposalObject {
    ActionProposalObject {
        proposal_id: format!("prop-{:?}-001", action),
        target_process: Some(ProcessAnchor {
            host_boot_uuid: TEST_BOOT_UUID_A.to_string(),
            cgroup_uuid: TEST_CGROUP_UUID.to_string(),
            pidfd_birth_nsec: 1_000_000,
            host_pid: 42,
            mnt_ns_id: 4026531840,
        }),
        action_type: action as i32,
        estimated_availability_impact: 0.05,
        estimated_security_benefit: 0.90,
        supporting_evidence_ids: vec!["ev-001".to_string(), "ev-002".to_string()],
        consequence_certificate_hash:
            "a1b2c3d4e5f67890123456789abcdef0123456789abcdef0123456789abcdef0".to_string(),
        proposal_time_ns: 1_000_000_000,
        analytical_model_version: "T1-v2.1.0".to_string(),
        target_resource: resource.to_string(),
        target_challenge_nonce: Vec::new(),
        required_target_incarnation: 0,
        require_human_override: false,
    }
}

#[test]
fn test_signed_conflict_order_survives_reopen_and_process_replacement() {
    let authority_dir = TestDirGuard::new("domain-authority");
    let target_dir = TestDirGuard::new("domain-target");
    let authority = SigningKey::from_bytes(&[0x48; 32]);
    let presenter = SigningKey::from_bytes(&[0x56; 32]);
    let authority_public = authority.verifying_key().to_bytes();
    let minter = CapabilityMinter::new(
        "authority".into(),
        &authority.to_bytes(),
        "key".into(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );
    let mint = |proposal: &ActionProposalObject, nonce: &str| {
        let mut sequences = PersistentTargetSequenceStore::open(authority_dir.path()).unwrap();
        minter
            .mint_capability_with_persistent_sequence(
                proposal,
                "spiffe://kargus/enforcer/node-1",
                &presenter.verifying_key().to_bytes(),
                &mut sequences,
                nonce,
                1_000_000_500,
                1500,
            )
            .unwrap()
    };
    let block = create_valid_proposal(ContainmentActionType::ActionTypeBpfLsmBlock, "");
    let mut release = create_valid_proposal(ContainmentActionType::ActionTypeBpfLsmRelease, "");
    release.target_process.as_mut().unwrap().host_pid += 1;
    let (first, first_envelope) = mint(&block, "00000000-0000-4000-8000-000000000001");
    let (second, _) = mint(&release, "00000000-0000-4000-8000-000000000002");
    assert_eq!(first.epochs, second.epochs);
    assert_eq!(
        (first.target_sequence_number, second.target_sequence_number),
        (1, 1)
    );
    assert_eq!(
        (first.conflict_domain_fence, second.conflict_domain_fence),
        (1, 2)
    );

    let key = conflict_domain_key(&TEST_BOOT_BYTES_A, 24576, "");
    let sibling = conflict_domain_key(&TEST_BOOT_BYTES_A, 24577, "");
    {
        let mut target = DurablePepReplayStore::open(target_dir.path()).unwrap();
        let mut tampered = first.clone();
        tampered.conflict_domain_fence += 1;
        let context = create_test_context(&authority_public, 1_000_000_500);
        assert_eq!(
            evaluate_admission(
                &first_envelope,
                &tampered,
                None,
                None,
                &mut target,
                &context
            ),
            ExecutionOutcome::RejectedSignatureInvalid,
        );
        assert_eq!(target.conflict_domain_watermark(&key), None);
        assert!(target.persist_conflict_domain_fence(&key, second.conflict_domain_fence, &[2; 16]));
    }
    let mut target = DurablePepReplayStore::open(target_dir.path()).unwrap();
    assert_eq!(target.conflict_domain_watermark(&key), Some(2));
    assert!(!target.persist_conflict_domain_fence(&key, first.conflict_domain_fence, &[1; 16]));
    assert!(!target.persist_conflict_domain_fence(&key, second.conflict_domain_fence, &[3; 16]));
    assert!(target.persist_conflict_domain_fence(&sibling, first.conflict_domain_fence, &[1; 16]));
    assert_eq!(target.conflict_domain_watermark(&sibling), Some(1));
}

// -----------------------------------------------------------------------------
// Test 1: Golden Benchmark Matrix Fixture Exists and is Valid
// -----------------------------------------------------------------------------
#[test]
fn test_golden_matrix_fixture_loads() {
    let fixture_path = Path::new("../../contracts/fixtures/crash_safe_replay_matrix.json")
        .canonicalize()
        .or_else(|_| Path::new("contracts/fixtures/crash_safe_replay_matrix.json").canonicalize())
        .expect("crash_safe_replay_matrix.json fixture must exist");

    let content = fs::read_to_string(&fixture_path).expect("failed to read fixture");
    let json: serde_json::Value =
        serde_json::from_str(&content).expect("malformed json in fixture");
    let scenarios = json["scenarios"]
        .as_array()
        .expect("scenarios array expected");
    assert_eq!(scenarios.len(), 20, "must contain exactly 20 scenarios");
}

// -----------------------------------------------------------------------------
// Test 2: Durable Store Normal Commit, In-Session Replay & Post-Recovery Replay
// (Scenarios 1, 2, 3)
// -----------------------------------------------------------------------------
#[test]
fn test_durable_store_normal_commit_and_reopen_replay() {
    let guard = TestDirGuard::new("commit-reopen");
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token1, envelope1) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .expect("minting token1 must succeed");

    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig1 = sign_dpop(&pres_key, &envelope1.payload, ctx.current_time_ns);

    // 1. Initial Presentation against clean DurablePepReplayStore (Scenario 1)
    {
        let mut store = DurablePepReplayStore::open(guard.path()).expect("store open must succeed");
        assert!(store.durable_backend_ready());

        let outcome1 = evaluate_admission(
            &envelope1,
            &token1,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome1, ExecutionOutcome::AdmittedAndEnforced);

        // 2. Immediate In-Session Duplicate Presentation (Scenario 2)
        let outcome1_dup = evaluate_admission(
            &envelope1,
            &token1,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome1_dup, ExecutionOutcome::RejectedNonceReplayed);
    } // Store is dropped and closed (simulating crash / shutdown)

    // 3. Post-Recovery Presentation: Reopen store from WAL on disk (Scenario 3)
    {
        let mut store =
            DurablePepReplayStore::open(guard.path()).expect("store reopen must succeed");
        assert_eq!(store.tracked_targets(), 1);

        let outcome1_replayed = evaluate_admission(
            &envelope1,
            &token1,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(
            outcome1_replayed,
            ExecutionOutcome::RejectedNonceReplayed,
            "monotone replay state must persist across process restarts"
        );

        // 4. Valid Next Token with Monotonic Sequence (seq=2) Succeeds
        let (token2, envelope2) = minter
            .mint_capability(
                &proposal,
                "spiffe://kargus/enforcer/node-1",
                &pres_pubkey,
                2,
                "00000000-0000-0000-0000-000000000002",
                1_000_000_500,
                5000,
            )
            .expect("minting token2 must succeed");
        let dpop_sig2 = sign_dpop(&pres_key, &envelope2.payload, ctx.current_time_ns);

        let outcome2 = evaluate_admission(
            &envelope2,
            &token2,
            Some(&dpop_sig2),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome2, ExecutionOutcome::AdmittedAndEnforced);
    }
}

// -----------------------------------------------------------------------------
// Test 3: Torn WAL Write Recovery (Scenario 4)
// -----------------------------------------------------------------------------
#[test]
fn test_torn_wal_write_recovery() {
    let guard = TestDirGuard::new("torn-wal");
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token1, envelope1) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .expect("minting token1 must succeed");

    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig1 = sign_dpop(&pres_key, &envelope1.payload, ctx.current_time_ns);

    // 1. Commit token1 cleanly
    {
        let mut store = DurablePepReplayStore::open(guard.path()).unwrap();
        let outcome = evaluate_admission(
            &envelope1,
            &token1,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);
    }

    // 2. Simulate a torn write by appending 37 bytes of partial trailing data to replay.wal
    let wal_path = guard.path().join("replay.wal");
    {
        let mut file = OpenOptions::new().append(true).open(&wal_path).unwrap();
        file.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04])
            .unwrap();
        file.write_all(&[0xAA; 29]).unwrap(); // Total 37 bytes (not 96 bytes)
        file.sync_all().unwrap();
    }

    // 3. Reopen store: must truncate the torn write and recover cleanly
    {
        let mut store =
            DurablePepReplayStore::open(guard.path()).expect("store must recover torn write");
        // Preceding record was preserved
        let outcome1 = evaluate_admission(
            &envelope1,
            &token1,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome1, ExecutionOutcome::RejectedNonceReplayed);

        // Next clean write succeeds
        let (token2, envelope2) = minter
            .mint_capability(
                &proposal,
                "spiffe://kargus/enforcer/node-1",
                &pres_pubkey,
                2,
                "00000000-0000-0000-0000-000000000002",
                1_000_000_500,
                5000,
            )
            .unwrap();
        let dpop_sig2 = sign_dpop(&pres_key, &envelope2.payload, ctx.current_time_ns);
        let outcome2 = evaluate_admission(
            &envelope2,
            &token2,
            Some(&dpop_sig2),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome2, ExecutionOutcome::AdmittedAndEnforced);
    }
}

// -----------------------------------------------------------------------------
// Test 4: Corrupt WAL Header and Record Fail Closed (Scenarios 5, 6)
// -----------------------------------------------------------------------------
#[test]
fn test_corrupt_wal_header_and_record_fail_closed() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );
    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token1, envelope1) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .unwrap();
    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig1 = sign_dpop(&pres_key, &envelope1.payload, ctx.current_time_ns);

    // 1. Corrupt WAL Header (Scenario 5)
    {
        let guard = TestDirGuard::new("corrupt-header");
        {
            let mut store = DurablePepReplayStore::open(guard.path()).unwrap();
            evaluate_admission(
                &envelope1,
                &token1,
                Some(&dpop_sig1),
                Some(&pres_pubkey),
                &mut store,
                &ctx,
            );
        }
        // Corrupt magic bytes in header
        let wal_path = guard.path().join("replay.wal");
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&wal_path)
                .unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(b"CORRUPT!").unwrap();
            file.sync_all().unwrap();
        }
        assert!(DurablePepReplayStore::open(guard.path()).is_err());
    }

    // 2. Corrupt WAL Record Checksum (Scenario 6)
    {
        let guard = TestDirGuard::new("corrupt-record");
        {
            let mut store = DurablePepReplayStore::open(guard.path()).unwrap();
            evaluate_admission(
                &envelope1,
                &token1,
                Some(&dpop_sig1),
                Some(&pres_pubkey),
                &mut store,
                &ctx,
            );
        }
        // Corrupt a byte in the first record payload
        let wal_path = guard.path().join("replay.wal");
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&wal_path)
                .unwrap();
            file.seek(SeekFrom::Start(64 + 10)).unwrap(); // 64-byte header + offset 10 into record
            file.write_all(&[0xFF]).unwrap();
            file.sync_all().unwrap();
        }
        assert!(DurablePepReplayStore::open(guard.path()).is_err());
    }
}

// -----------------------------------------------------------------------------
// Test 5: Compaction Crash Recovery & Rollback Detection (Scenarios 7, 8)
// -----------------------------------------------------------------------------
#[test]
fn test_compaction_crash_recovery_and_rollback_detection() {
    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );
    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token1, envelope1) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .unwrap();
    let ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    let dpop_sig1 = sign_dpop(&pres_key, &envelope1.payload, ctx.current_time_ns);

    // 1. Compaction Crash Recovery: replay.snapshot.next left behind (Scenario 7)
    {
        let guard = TestDirGuard::new("compaction-crash");
        {
            let mut store = DurablePepReplayStore::open(guard.path()).unwrap();
            evaluate_admission(
                &envelope1,
                &token1,
                Some(&dpop_sig1),
                Some(&pres_pubkey),
                &mut store,
                &ctx,
            );
        }
        // Write an abandoned temporary file replay.snapshot.next
        let snap_next = guard.path().join("replay.snapshot.next");
        fs::write(&snap_next, b"abandoned-snapshot-write").unwrap();

        // Store must open cleanly and ignore/overwrite the temporary file
        let mut store = DurablePepReplayStore::open(guard.path())
            .expect("store must open despite leftover temp");
        let outcome = evaluate_admission(
            &envelope1,
            &token1,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedNonceReplayed);
    }

    // 2. Snapshot Rollback Detection (Scenario 8)
    {
        let guard = TestDirGuard::new("rollback-detect");
        {
            let mut store = DurablePepReplayStore::open(guard.path()).unwrap();
            evaluate_admission(
                &envelope1,
                &token1,
                Some(&dpop_sig1),
                Some(&pres_pubkey),
                &mut store,
                &ctx,
            );
        }
        // Forge WAL header generation to be newer than snapshot generation (generation 99 vs 0)
        let wal_path = guard.path().join("replay.wal");
        {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .open(&wal_path)
                .unwrap();
            let mut header = [0u8; 64];
            file.seek(SeekFrom::Start(0)).unwrap();
            file.read_exact(&mut header).unwrap();
            // Set generation to 99
            header[16..24].copy_from_slice(&99u64.to_be_bytes());
            let hash = blake3::hash(&header[..24]);
            header[24..56].copy_from_slice(hash.as_bytes());
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&header).unwrap();
            file.sync_all().unwrap();
        }
        let err = DurablePepReplayStore::open(guard.path()).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
}

// -----------------------------------------------------------------------------
// Test 6: Flock Single-Writer Concurrency Control (Scenario 9)
// -----------------------------------------------------------------------------
#[test]
fn test_concurrency_flock_mutual_exclusion() {
    let guard = TestDirGuard::new("flock-mutex");
    let store1 = DurablePepReplayStore::open(guard.path()).expect("first process opens cleanly");

    // Second process attempting to open the same directory must fail with WouldBlock
    let err = DurablePepReplayStore::open(guard.path()).unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::WouldBlock);

    drop(store1);

    // After first process closes, second process can open
    let store2 = DurablePepReplayStore::open(guard.path()).expect("reopen succeeds after drop");
    assert!(store2.durable_backend_ready());
}

// -----------------------------------------------------------------------------
// Test 7: Target-Local Boottime Challenge & Suspend Expiration (Scenarios 10, 11, 12)
// -----------------------------------------------------------------------------
#[test]
fn test_target_local_boottime_challenge_and_suspend_expiration() {
    let guard = TestDirGuard::new("target-boottime");
    let mut store = DurablePepReplayStore::open(guard.path()).unwrap();

    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let challenge_nonce = [0x77u8; 16];
    let mut proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    proposal.target_challenge_nonce = challenge_nonce.to_vec();

    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .unwrap();

    let current_boot = kargus_common::try_boottime_now_ns().unwrap_or(1_000_000_000);

    // 1. Valid Target Challenge Nonce within TTL (Scenario 10)
    {
        let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        ctx.pending_challenge_nonce = Some(challenge_nonce);
        // Issued fresh (at current_boot), TTL 500ms
        ctx.challenge_issued_boottime_ns = Some(current_boot);
        ctx.challenge_ttl_ms = Some(500);
        let dpop_sig1 = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

        let outcome = evaluate_admission(
            &envelope,
            &token,
            Some(&dpop_sig1),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);
    }

    // 2. Suspend Simulation: boottime elapsed > TTL (Scenario 11)
    {
        let (token2, envelope2) = minter
            .mint_capability(
                &proposal,
                "spiffe://kargus/enforcer/node-1",
                &pres_pubkey,
                2,
                "00000000-0000-0000-0000-000000000002",
                1_000_000_500,
                5000,
            )
            .unwrap();

        let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        ctx.pending_challenge_nonce = Some(challenge_nonce);
        // During suspend, boottime advanced by 10 seconds: issued 10 seconds ago (10s > 500ms TTL)
        ctx.challenge_issued_boottime_ns = Some(current_boot.saturating_sub(10_000_000_000));
        ctx.challenge_ttl_ms = Some(500);
        let dpop_sig2 = sign_dpop(&pres_key, &envelope2.payload, ctx.current_time_ns);

        let outcome = evaluate_admission(
            &envelope2,
            &token2,
            Some(&dpop_sig2),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedChallengeExpired);
    }

    // 3. Negative Elapsed Time Clock-Step (Scenario 12)
    {
        let (token3, envelope3) = minter
            .mint_capability(
                &proposal,
                "spiffe://kargus/enforcer/node-1",
                &pres_pubkey,
                3,
                "00000000-0000-0000-0000-000000000003",
                1_000_000_500,
                5000,
            )
            .unwrap();

        let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        ctx.pending_challenge_nonce = Some(challenge_nonce);
        // Clock stepped backward: now_boot < issued_boot (issued 10s in future)
        ctx.challenge_issued_boottime_ns = Some(current_boot.saturating_add(10_000_000_000));
        ctx.challenge_ttl_ms = Some(500);
        let dpop_sig3 = sign_dpop(&pres_key, &envelope3.payload, ctx.current_time_ns);

        let outcome = evaluate_admission(
            &envelope3,
            &token3,
            Some(&dpop_sig3),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedChallengeExpired);
    }
}

// -----------------------------------------------------------------------------
// Test 8: Post-Reboot Host Anchor Mismatch Rejection (Scenario 13)
// -----------------------------------------------------------------------------
#[test]
fn test_post_reboot_host_boot_uuid_mismatch() {
    let guard = TestDirGuard::new("reboot-mismatch");
    let mut store = DurablePepReplayStore::open(guard.path()).unwrap();

    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    // Token was minted for host boot UUID A (pre-reboot)
    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .unwrap();

    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);

    // Target PEP is now on boot UUID B (post-reboot)
    let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
    ctx.local_boot_uuid = TEST_BOOT_BYTES_B;

    let outcome = evaluate_admission(
        &envelope,
        &token,
        Some(&dpop_sig),
        Some(&pres_pubkey),
        &mut store,
        &ctx,
    );
    assert_eq!(outcome, ExecutionOutcome::RejectedTargetMismatch);
}

// -----------------------------------------------------------------------------
// Test 9: Key Lifecycle & Instant Outstanding Token Revocation (Scenarios 14-17)
// -----------------------------------------------------------------------------
#[test]
fn test_key_lifecycle_and_outstanding_token_revocation() {
    let guard = TestDirGuard::new("key-lifecycle");
    let mut store = DurablePepReplayStore::open(guard.path()).unwrap();

    let key1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let key1_id = "key-v1".to_string();
    let key1_pubkey = key1.verifying_key().to_bytes();

    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &key1.to_bytes(),
        key1_id.clone(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .unwrap();
    let dpop_sig = sign_dpop(&pres_key, &envelope.payload, 1_000_000_500);

    // 1. Key in Active State -> ADMIT (Scenario 14)
    let mut ring = RotatablePublicKeyRing::new(1);
    ring.keys.insert(
        key1_id.clone(),
        PublicKeyEntry {
            key_id: key1_id.clone(),
            verifying_key_bytes: key1_pubkey,
            state: KeyState::Active,
            activated_at_unix: 500,
            retired_at_unix: 0,
            grace_period_sec: 300,
        },
    );

    // 1. Key in Active State -> ADMIT (Scenario 14)
    {
        let mut ctx = create_test_context(&key1_pubkey, 1_000_000_500);
        ctx.key_ring = Some(&ring);
        ctx.key_lifecycle_time_unix_sec = 600;

        let outcome = evaluate_admission(
            &envelope,
            &token,
            Some(&dpop_sig),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);
    }

    // Mint next token seq 2 for subsequent tests
    let (token2, envelope2) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            2,
            "00000000-0000-0000-0000-000000000002",
            1_000_000_500,
            5000,
        )
        .unwrap();
    let dpop_sig2 = sign_dpop(&pres_key, &envelope2.payload, 1_000_000_500);

    // 2. Key in Retiring State within Grace Period -> ADMIT (Scenario 15)
    ring.keys.get_mut(&key1_id).unwrap().state = KeyState::Retiring;
    ring.keys.get_mut(&key1_id).unwrap().retired_at_unix = 700;
    {
        let mut ctx = create_test_context(&key1_pubkey, 1_000_000_500);
        ctx.key_ring = Some(&ring);
        ctx.key_lifecycle_time_unix_sec = 800; // 800 < 700 + 300 = 1000

        let outcome = evaluate_admission(
            &envelope2,
            &token2,
            Some(&dpop_sig2),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::AdmittedAndEnforced);
    }

    // Mint token seq 3
    let (token3, envelope3) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            3,
            "00000000-0000-0000-0000-000000000003",
            1_000_000_500,
            5000,
        )
        .unwrap();
    let dpop_sig3 = sign_dpop(&pres_key, &envelope3.payload, 1_000_000_500);

    // 3. Key in Retiring State Past Grace Period -> REJECT (Scenario 16)
    {
        let mut ctx = create_test_context(&key1_pubkey, 1_000_000_500);
        ctx.key_ring = Some(&ring);
        ctx.key_lifecycle_time_unix_sec = 1100; // 1100 >= 700 + 300
        let outcome = evaluate_admission(
            &envelope3,
            &token3,
            Some(&dpop_sig3),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedSignatureInvalid);
    }

    // 4. Instant Revocation of Outstanding Token (Scenario 17)
    // Mark key1 revoked in ring
    ring.revoked_key_ids.insert(key1_id.clone(), 750);
    {
        let mut ctx = create_test_context(&key1_pubkey, 1_000_000_500);
        ctx.key_ring = Some(&ring);
        ctx.key_lifecycle_time_unix_sec = 760; // Even within the previous active window

        let outcome = evaluate_admission(
            &envelope3,
            &token3,
            Some(&dpop_sig3),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(
            outcome,
            ExecutionOutcome::RejectedSignatureInvalid,
            "revoked key must instantly invalidate outstanding tokens"
        );
    }
}

// -----------------------------------------------------------------------------
// Test 10: Policy, Topology, and Incarnation Fencing (Scenarios 18, 19, 20)
// -----------------------------------------------------------------------------
#[test]
fn test_policy_epoch_topology_epoch_and_incarnation_fencing() {
    let guard = TestDirGuard::new("fencing");
    let mut store = DurablePepReplayStore::open(guard.path()).unwrap();

    let auth_key = SigningKey::from_bytes(&[0x55u8; 32]);
    let auth_pubkey = auth_key.verifying_key().to_bytes();
    let pres_key = SigningKey::from_bytes(&[0x66u8; 32]);
    let pres_pubkey = pres_key.verifying_key().to_bytes();

    let minter = CapabilityMinter::new(
        "auth-primary".to_string(),
        &auth_key.to_bytes(),
        "key-v1".to_string(),
        PolicyEngine::new(PolicyRuleSet::default()),
    );

    let proposal = create_valid_proposal(ContainmentActionType::ActionTypeCgroupFreeze, "");
    let (mut token, envelope) = minter
        .mint_capability(
            &proposal,
            "spiffe://kargus/enforcer/node-1",
            &pres_pubkey,
            1,
            "00000000-0000-0000-0000-000000000001",
            1_000_000_500,
            5000,
        )
        .unwrap();

    // Re-sign envelope after modifying token
    let resign = |tok: &CapabilityToken| -> (CapabilityToken, CapabilityEnvelope) {
        let payload = tok.encode_to_vec();
        let pae =
            dsse_pre_authentication_encoding("application/vnd.kargus.capability+proto", &payload);
        let mut env = envelope.clone();
        env.payload = payload;
        env.signatures[0].sig = auth_key.sign(&pae).to_vec();
        (tok.clone(), env)
    };

    // 1. Stale Policy Epoch: min_policy_epoch = 2, token has epoch 1 (Scenario 18)
    {
        let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        ctx.min_policy_epoch = 2;
        let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

        let outcome = evaluate_admission(
            &envelope,
            &token,
            Some(&dpop_sig),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedStalePolicyEpoch);
    }

    // 2. Topology Epoch Mismatch: current_topology_epoch = 2, token has 1 (Scenario 19)
    {
        let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        ctx.current_topology_epoch = 2;
        let dpop_sig = sign_dpop(&pres_key, &envelope.payload, ctx.current_time_ns);

        let outcome = evaluate_admission(
            &envelope,
            &token,
            Some(&dpop_sig),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedTopologyEpochMismatch);
    }

    // 3. Incarnation Fencing: local target epoch = 2, token presents epoch 1 (Scenario 20)
    {
        token.required_target_incarnation = 1;
        let (token_inc, env_inc) = resign(&token);
        let mut ctx = create_test_context(&auth_pubkey, 1_000_000_500);
        ctx.local_target_incarnation_epoch = 2;
        let dpop_sig = sign_dpop(&pres_key, &env_inc.payload, ctx.current_time_ns);

        let outcome = evaluate_admission(
            &env_inc,
            &token_inc,
            Some(&dpop_sig),
            Some(&pres_pubkey),
            &mut store,
            &ctx,
        );
        assert_eq!(outcome, ExecutionOutcome::RejectedFenceSuperseded);
    }
}
