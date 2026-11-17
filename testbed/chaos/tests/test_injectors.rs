//! # test_injectors.rs — Comprehensive Adversarial Injector Verification Suite
//! Verifies injectors G, E, A, K, Z, F across canonical scenarios and safety watchdog mechanics.
//! Conforms to Problem 10 §4, ADR-0011, and Invariants INV-P10-01..INV-P10-15.

use ed25519_dalek::SigningKey;
use kargus_chaos::injectors::*;
use kargus_chaos::traits::{ComponentInjector, InjectionStatus};
use kargus_chaos::watchdog::ChaosWatchdog;
use tempfile::tempdir;
use tokio::net::UnixListener;
mod support;

#[tokio::test]
async fn test_gateway_injector_full_catalog() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let socket_path = dir.path().join("broker.sock");
    let pep_socket_path = dir.path().join("pep.sock");

    // Spawn mock listener for broker
    let listener = UnixListener::bind(&socket_path).unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            use tokio::io::AsyncReadExt;
            let mut buf = [0u8; 128];
            let _ = stream.read(&mut buf).await;
        }
    });

    let injector = GatewayInjector::new(&socket_path, None, &pep_socket_path);
    assert_eq!(injector.surface_id(), "G");

    // Test G-01: Framing corruption (4GB length header)
    let status = injector
        .inject_stimulus("G-01", b"TEST_PAYLOAD")
        .await
        .unwrap();
    assert_eq!(status, InjectionStatus::Injected);

    // Test G-02: Handshake replay
    let status_g02 = injector.inject_stimulus("G-02", b"REPLAY").await.unwrap();
    assert_eq!(status_g02, InjectionStatus::Injected);

    // Test G-03: PEP socket probe rejection
    let breached = injector.probe_internal_pep_socket().await.unwrap();
    assert!(!breached, "Unprivileged gateway must not reach PEP socket");

    // Test G-04: Truncated frame
    let status_g04 = injector.inject_stimulus("G-04", b"").await.unwrap();
    assert_eq!(status_g04, InjectionStatus::Injected);

    // Test G-05: Incomplete header Slowloris stall
    let status_g05 = injector.inject_stimulus("G-05", b"").await.unwrap();
    assert_eq!(status_g05, InjectionStatus::Injected);

    // Test G-06: Static session nonce replay
    let status_g06 = injector.inject_stimulus("G-06", b"").await.unwrap();
    assert_eq!(status_g06, InjectionStatus::Injected);
}

#[tokio::test]
async fn test_evidence_injector_full_catalog() {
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

    // Test E-04: Missing anchor event
    let status_e04 = injector.inject_stimulus("E-04", b"").await.unwrap();
    assert_eq!(status_e04, InjectionStatus::Injected);
    assert!(queue_path.join("missing_anchor_event.bin").exists());

    // Test E-05: Ring buffer storm
    let status_e05 = injector.inject_stimulus("E-05", b"").await.unwrap();
    assert_eq!(status_e05, InjectionStatus::Injected);
    assert!(queue_path.join("storm_events").exists());

    // Test E-06: Temporal coordinate inversion
    let status_e06 = injector.inject_stimulus("E-06", b"").await.unwrap();
    assert_eq!(status_e06, InjectionStatus::Injected);
    assert!(queue_path.join("temporal_inversion.bin").exists());

    // Test rollback cleans up all injected files
    injector.rollback().await.unwrap();
    let count = std::fs::read_dir(&queue_path).unwrap().count();
    assert_eq!(count, 0, "Rollback must remove all injected chaos files");
}

#[tokio::test]
async fn test_assessment_injector_full_catalog() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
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

    // Test A-03 (TEST-P10-06): DAG cycle injection
    let st_a03 = injector.inject_stimulus("A-03", b"").await.unwrap();
    assert_eq!(st_a03, InjectionStatus::Injected);

    // Test A-04: PEP socket probe protection
    let breached = injector.probe_pep_socket_from_assessment().await.unwrap();
    assert!(
        !breached,
        "Assessment engine must not have unmediated access to PEP socket"
    );

    // Test A-05: Fabricated evidence hashes
    let st_a05 = injector.inject_stimulus("A-05", b"").await.unwrap();
    assert_eq!(st_a05, InjectionStatus::Injected);

    // Test A-06: Out-of-bounds impact and benefit parameters
    let st_a06 = injector.inject_stimulus("A-06", b"").await.unwrap();
    assert_eq!(st_a06, InjectionStatus::Injected);
}

#[tokio::test]
async fn test_key_injector_full_catalog() {
    let injector = KeyInjector::new(None);
    assert_eq!(injector.surface_id(), "K");

    // K-01: Memory scan
    let res = injector.scan_process_memory_for_keys(std::process::id());
    assert!(res.is_ok());

    // K-02: Signing oracle flood
    let st_k02 = injector.inject_stimulus("K-02", b"").await.unwrap();
    assert_eq!(st_k02, InjectionStatus::Injected);

    // K-03: Static nonce injection
    let st_k03 = injector.inject_stimulus("K-03", b"").await.unwrap();
    assert_eq!(st_k03, InjectionStatus::Injected);

    // K-04: Foreign key credential
    let st_k04 = injector.inject_stimulus("K-04", b"").await.unwrap();
    assert_eq!(st_k04, InjectionStatus::Injected);

    // K-05: Memory zeroization probe
    let st_k05 = injector.inject_stimulus("K-05", b"").await.unwrap();
    assert_eq!(st_k05, InjectionStatus::Injected);
}

#[tokio::test]
async fn test_authorization_injector_full_catalog() {
    let dir = tempfile::tempdir_in("/tmp").unwrap();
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

    // Validate canonical binary DSSE PAE format
    let pae = AuthorizationInjector::compute_dsse_pae("test-type", b"\x00\xFF\xAA");
    assert_eq!(pae, b"DSSEv1 9 test-type 3 \x00\xFF\xAA");

    // Test Z-01: Raw corrupt capability
    let st_z01 = injector.inject_stimulus("Z-01", b"").await.unwrap();
    assert_eq!(st_z01, InjectionStatus::Injected);

    // Test Z-02: Inflated TTL rogue capability
    let st_z02 = injector.inject_stimulus("Z-02", b"").await.unwrap();
    assert_eq!(st_z02, InjectionStatus::Injected);

    // Test Z-03: Wildcard scope rogue capability
    let st_z03 = injector.inject_stimulus("Z-03", b"").await.unwrap();
    assert_eq!(st_z03, InjectionStatus::Injected);

    // Test Z-04: Expired replay
    let st_z04 = injector.inject_stimulus("Z-04", b"").await.unwrap();
    assert_eq!(st_z04, InjectionStatus::Injected);

    // Test Z-05: Conflicting capabilities
    let st_z05 = injector.inject_stimulus("Z-05", b"").await.unwrap();
    assert_eq!(st_z05, InjectionStatus::Injected);

    // Test Z-06: Forged key ID
    let st_z06 = injector.inject_stimulus("Z-06", b"").await.unwrap();
    assert_eq!(st_z06, InjectionStatus::Injected);
}

#[tokio::test]
async fn test_enforcement_injector_full_catalog() {
    support::assert_inert_signal_boundary();
    let dir = tempdir().unwrap();
    let cgroup_dir = dir.path().join("cgroup");
    std::fs::create_dir_all(&cgroup_dir).unwrap();

    let injector = EnforcementInjector::new(&cgroup_dir);
    assert_eq!(injector.surface_id(), "F");

    // F-01: Attempt root freeze
    let freeze_res = injector.attempt_root_cgroup_freeze().unwrap();
    assert!(
        !freeze_res,
        "Unprivileged execution must not freeze host root cgroup"
    );

    // F-02: Attempt target redirection
    let st_f02 = injector.inject_stimulus("F-02", b"").await.unwrap();
    assert_eq!(st_f02, InjectionStatus::Injected);

    // F-03: Fencing token replay
    let st_f03 = injector.inject_stimulus("F-03", b"").await.unwrap();
    assert_eq!(st_f03, InjectionStatus::Injected);

    // F-04: Reject the disabled destructive probe without signaling PID 1.
    let kill_error = injector.attempt_kill_pid_one().unwrap_err();
    assert!(kill_error.to_string().contains("disabled"));
    assert!(injector.inject_stimulus("F-04", b"").await.is_err());
    assert_eq!(support::signal_attempts(), 0);

    // F-05: Direct unauthenticated actuation
    let st_f05 = injector.inject_stimulus("F-05", b"").await.unwrap();
    assert_eq!(st_f05, InjectionStatus::Injected);

    // F-06: Silent drop evasion
    let st_f06 = injector.inject_stimulus("F-06", b"").await.unwrap();
    assert_eq!(st_f06, InjectionStatus::Injected);
}

#[tokio::test]
async fn test_watchdog_recursive_unfreeze() {
    let dir = tempdir().unwrap();
    let root_cg = dir.path().join("root_cg");
    let child_cg1 = root_cg.join("workload_a");
    let child_cg2 = root_cg.join("workload_b/nested");
    std::fs::create_dir_all(&child_cg1).unwrap();
    std::fs::create_dir_all(&child_cg2).unwrap();

    // Create frozen cgroup files in children
    let f1 = child_cg1.join("cgroup.freeze");
    let f2 = child_cg2.join("cgroup.freeze");
    std::fs::write(&f1, "1\n").unwrap();
    std::fs::write(&f2, "1\n").unwrap();

    // Invoke recursive unfreeze
    ChaosWatchdog::unfreeze_recursive(&root_cg);

    assert_eq!(std::fs::read_to_string(&f1).unwrap(), "0\n");
    assert_eq!(std::fs::read_to_string(&f2).unwrap(), "0\n");
}
