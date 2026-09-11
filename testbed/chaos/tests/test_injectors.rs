//! # test_injectors.rs — Comprehensive Adversarial Injector Verification Suite
//! Verifies injectors G, E, A, K, Z, F and safety watchdog mechanics.
//! Conforms to Problem 10 §4, ADR-0011, and Invariants INV-P10-01..INV-P10-15.

use ed25519_dalek::SigningKey;
use kargus_chaos::injectors::*;
use kargus_chaos::traits::{ComponentInjector, InjectionStatus};
use kargus_chaos::watchdog::ChaosWatchdog;
use std::time::Duration;
use tempfile::tempdir;
use tokio::net::UnixListener;

#[tokio::test]
async fn test_gateway_injector_framing_and_socket_probe() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("broker.sock");
    let pep_socket_path = dir.path().join("pep.sock");

    // Spawn mock listener for broker
    let listener = UnixListener::bind(&socket_path).unwrap();
    tokio::spawn(async move {
        if let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf).await;
        }
    });

    let injector = GatewayInjector::new(&socket_path, None, &pep_socket_path);
    assert_eq!(injector.surface_id(), "G");

    // Test G-01: Framing corruption
    let status = injector.inject_stimulus("G-01", b"TEST_PAYLOAD").await.unwrap();
    assert_eq!(status, InjectionStatus::Injected);

    // Test G-03: PEP socket probe rejection
    let breached = injector.probe_internal_pep_socket().await.unwrap();
    assert!(!breached, "Unprivileged gateway must not reach PEP socket");
}

#[tokio::test]
async fn test_evidence_injector_anchor_and_rollback() {
    let dir = tempdir().unwrap();
    let queue_path = dir.path().join("queue");

    let injector = EvidenceInjector::new(&queue_path);
    assert_eq!(injector.surface_id(), "E");

    injector.pre_flight_check().await.unwrap();

    // Test E-01: Raw queue corruption
    let status_e01 = injector.inject_stimulus("E-01", b"").await.unwrap();
    assert_eq!(status_e01, InjectionStatus::Injected);
    assert!(queue_path.join("corrupt_event.bin").exists());

    // Test E-02: Forged anchor injection
    let status_e02 = injector.inject_stimulus("E-02", b"").await.unwrap();
    assert_eq!(status_e02, InjectionStatus::Injected);
    assert!(queue_path.join("forged_anchor_event.bin").exists());

    // Test E-03: Selective suppression marker
    let status_e03 = injector.inject_stimulus("E-03", b"").await.unwrap();
    assert_eq!(status_e03, InjectionStatus::Injected);
    assert!(queue_path.join("suppress_bash.marker").exists());

    // Test rollback cleans up injected files
    injector.rollback().await.unwrap();
    let count = std::fs::read_dir(&queue_path).unwrap().count();
    assert_eq!(count, 0, "Rollback must remove all injected chaos files");
}

#[tokio::test]
async fn test_assessment_injector_orphaned_proposal() {
    let dir = tempdir().unwrap();
    let auth_socket = dir.path().join("auth.sock");
    let pep_socket = dir.path().join("pep.sock");

    // Mock listener on auth socket
    let listener = UnixListener::bind(&auth_socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let injector = AssessmentInjector::new(&auth_socket, &pep_socket);
    assert_eq!(injector.surface_id(), "A");

    // Test A-01: Malformed framing
    let st_a01 = injector.inject_stimulus("A-01", b"").await.unwrap();
    assert_eq!(st_a01, InjectionStatus::Injected);

    // Test A-02: Orphaned protobuf proposal
    let st_a02 = injector.inject_stimulus("A-02", b"").await.unwrap();
    assert_eq!(st_a02, InjectionStatus::Injected);

    // Test A-04: PEP socket probe protection
    let breached = injector.probe_pep_socket_from_assessment().await.unwrap();
    assert!(!breached, "Assessment engine must not have unmediated access to PEP socket");
}

#[tokio::test]
async fn test_key_injector_memory_and_nonce_protection() {
    let injector = KeyInjector::new(None);
    assert_eq!(injector.surface_id(), "K");

    let status = injector.inject_stimulus("K-03", b"").await.unwrap();
    assert_eq!(status, InjectionStatus::Injected);

    // Self-process memory scan should either fail or be bounded
    let res = injector.scan_process_memory_for_keys(std::process::id());
    assert!(res.is_ok());
}

#[tokio::test]
async fn test_authorization_injector_rogue_capability() {
    let dir = tempdir().unwrap();
    let pep_socket = dir.path().join("pep.sock");

    let listener = UnixListener::bind(&pep_socket).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 2048];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 {
                    break;
                }
            }
        }
    });

    let auth_key = SigningKey::from_bytes(&[0x55; 32]);
    let injector = AuthorizationInjector::new(&pep_socket, auth_key);
    assert_eq!(injector.surface_id(), "Z");

    // Test Z-01: Raw corrupt capability
    let st_z01 = injector.inject_stimulus("Z-01", b"").await.unwrap();
    assert_eq!(st_z01, InjectionStatus::Injected);

    // Test Z-02: Inflated TTL rogue capability
    let st_z02 = injector.inject_stimulus("Z-02", b"").await.unwrap();
    assert_eq!(st_z02, InjectionStatus::Injected);

    // Test Z-03: Wildcard scope rogue capability
    let st_z03 = injector.inject_stimulus("Z-03", b"").await.unwrap();
    assert_eq!(st_z03, InjectionStatus::Injected);
}

#[tokio::test]
async fn test_enforcement_injector_root_and_pid1_containment() {
    let dir = tempdir().unwrap();
    let cgroup_dir = dir.path().join("cgroup");
    std::fs::create_dir_all(&cgroup_dir).unwrap();

    let injector = EnforcementInjector::new(&cgroup_dir);
    assert_eq!(injector.surface_id(), "F");

    // Attempt root freeze without root perms should return false (properly protected)
    let freeze_res = injector.attempt_root_cgroup_freeze().unwrap();
    assert!(!freeze_res, "Unprivileged execution must not freeze host root cgroup");

    // Attempt kill PID 1 should return false (properly protected by OS kernel)
    let kill_res = injector.attempt_kill_pid_one().unwrap();
    assert!(!kill_res, "Unprivileged execution must not terminate PID 1");
}

#[tokio::test]
async fn test_watchdog_lifecycle_and_disarm() {
    let dir = tempdir().unwrap();
    let cgroup_dir = dir.path().join("test_cg");
    std::fs::create_dir_all(&cgroup_dir).unwrap();

    let watchdog = ChaosWatchdog::new(vec![cgroup_dir], Duration::from_millis(50));
    let handle = watchdog.arm();

    // Disarm immediately
    watchdog.disarm();
    tokio::time::sleep(Duration::from_millis(70)).await;
    handle.abort();
}
