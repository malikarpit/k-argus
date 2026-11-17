//! D09/M2 outbound origin freshness seam. This test covers legacy MIME only;
//! it deliberately makes no clock-quality or Linux-native freshness claim.

use ed25519_dalek::VerifyingKey;
use kargus_mesh::outbound_work::{
    LocalObserverIdentity, OutboundFreshness, OutboundPeer, OutboundWorkOwner,
};
use kargus_mesh::types::{EvidenceObject, SignatureEntry};
use prost::Message;
use std::fs;
use std::os::unix::fs::PermissionsExt;

const MESH: &str = "spiffe://kargus.mesh/node/local-a";
const ORIGIN: &str = "spiffe://kargus.mesh/node/observer-a";
const PAYLOAD: &[u8] = br#"{"action_request":"NONE","event_time_ns":100,"grants_local_action_authority":false,"local_corroborated":false,"observe_time_ns":110,"receiver_context":"RemotePeer","source_origin":"Userspace","trust_status":"RemoteObservationOnly","validity_time_ns":500}"#;

fn hex(value: &str) -> Vec<u8> {
    value
        .as_bytes()
        .chunks_exact(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
        .collect()
}

fn key() -> VerifyingKey {
    VerifyingKey::from_bytes(
        &hex("d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737")
            .try_into()
            .unwrap(),
    )
    .unwrap()
}

fn legacy_envelope() -> Vec<u8> {
    EvidenceObject {
        payload_type: "application/vnd.kargus.observation.v1+json".into(),
        payload: PAYLOAD.to_vec(),
        signatures: vec![SignatureEntry {
            key_id: ORIGIN.into(),
            sig: hex("7cad33870057903d4048826a5c3ed25618794d24a8b9b72e351d52892c0a311d444052dd4fcc207210791131360ca9a5c738fc8908868e45d24189a10498fd05"),
        }],
    }
    .encode_to_vec()
}

#[test]
fn legacy_attempt_keeps_historical_deadline_path_without_freshness_journal() {
    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap();
    let owner = OutboundWorkOwner::open_for_delivery(
        root.path(),
        MESH,
        LocalObserverIdentity {
            identity: ORIGIN.into(),
            uid: 501,
            public_key: key(),
        },
        vec![OutboundPeer {
            identity: "spiffe://kargus.mesh/node/receiver-a".into(),
            address: "127.0.0.1:51820".parse().unwrap(),
            public_key: key(),
        }],
        [1; 16],
        4096,
    )
    .unwrap();
    let admitted = owner.admit(501, &legacy_envelope(), 130).unwrap();
    let attempt = owner.pending_attempts(admitted.identity).unwrap().remove(0);

    assert_eq!(
        owner.check_attempt_freshness(&attempt).unwrap(),
        OutboundFreshness::Legacy
    );
    assert!(!root.path().join("origin-freshness").exists());
}

#[cfg(target_os = "linux")]
mod linux_selected_v2 {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use kargus_mesh::clock_sample::SystemClockSampler;
    use kargus_mesh::observation_v2::{self, ObservationEncoding};
    use kargus_mesh::outbound_work::OutboundFreshness;
    use kargus_mesh::types::EvidenceObject;
    use prost::Message;

    fn uuid(bytes: [u8; 16]) -> String {
        let hex = bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        format!(
            "{}-{}-{}-{}-{}",
            &hex[0..8],
            &hex[8..12],
            &hex[12..16],
            &hex[16..20],
            &hex[20..32]
        )
    }

    fn origin_evidence(signing: &SigningKey) -> (Vec<u8>, u64, [u8; 16]) {
        let sampler = SystemClockSampler::new().unwrap();
        let sample = sampler.capture().unwrap();
        let stamp = sample.assessment().boottime_ns;
        let validity = stamp + 60_000_000_000;

        let mut anchor = vec![];
        prost::encoding::string::encode(1, &uuid(sample.boot_id()), &mut anchor);
        prost::encoding::string::encode(2, &"42".to_string(), &mut anchor);
        prost::encoding::uint64::encode(3, &1, &mut anchor);
        prost::encoding::uint32::encode(4, &42, &mut anchor);
        prost::encoding::uint64::encode(5, &9, &mut anchor);

        let mut exec = vec![];
        prost::encoding::bytes::encode(1, &anchor, &mut exec);
        prost::encoding::string::encode(2, &"/usr/bin/sleep".to_string(), &mut exec);

        let mut temporal = vec![];
        prost::encoding::uint64::encode(1, &stamp.saturating_sub(2), &mut temporal);
        prost::encoding::uint64::encode(2, &stamp.saturating_sub(1), &mut temporal);
        prost::encoding::uint64::encode(3, &stamp, &mut temporal);
        prost::encoding::uint64::encode(4, &stamp, &mut temporal);
        prost::encoding::uint64::encode(5, &validity, &mut temporal);
        prost::encoding::uint64::encode(6, &0, &mut temporal);

        let mut observation = vec![];
        prost::encoding::string::encode(1, &"d09-live-fixture".to_string(), &mut observation);
        prost::encoding::bytes::encode(2, &temporal, &mut observation);
        prost::encoding::uint32::encode(3, &1, &mut observation);
        prost::encoding::uint64::encode(4, &1, &mut observation);
        prost::encoding::bytes::encode(5, &exec, &mut observation);

        let binding = sample
            .origin_binding(
                kargus_mesh::freshness::OriginClockDomain::Boottime,
                validity,
            )
            .unwrap();
        let mut payload = Vec::new();
        observation_v2::encode(
            ObservationEncoding::V1Proto,
            &observation,
            &binding,
            &mut payload,
        )
        .unwrap();
        let pae = dsse_pae(observation_v2::PAYLOAD_TYPE, &payload);
        let envelope = EvidenceObject {
            payload_type: observation_v2::PAYLOAD_TYPE.into(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: ORIGIN.into(),
                sig: signing.sign(&pae).to_bytes().to_vec(),
            }],
        }
        .encode_to_vec();
        (envelope, stamp, sample.boot_id())
    }

    fn dsse_pae(mime: &str, payload: &[u8]) -> Vec<u8> {
        fn decimal(mut value: usize, output: &mut Vec<u8>) {
            let mut digits = [0; 20];
            let mut cursor = digits.len();
            loop {
                cursor -= 1;
                digits[cursor] = b'0' + (value % 10) as u8;
                value /= 10;
                if value == 0 {
                    break;
                }
            }
            output.extend_from_slice(&digits[cursor..]);
        }
        let mut output = b"DSSEv1 ".to_vec();
        decimal(mime.len(), &mut output);
        output.push(b' ');
        output.extend_from_slice(mime.as_bytes());
        output.push(b' ');
        decimal(payload.len(), &mut output);
        output.push(b' ');
        output.extend_from_slice(payload);
        output
    }

    fn open_delivery(
        root: &std::path::Path,
        key: &SigningKey,
        boot: [u8; 16],
    ) -> OutboundWorkOwner {
        OutboundWorkOwner::open_for_delivery(
            root,
            MESH,
            LocalObserverIdentity {
                identity: ORIGIN.into(),
                uid: 501,
                public_key: key.verifying_key(),
            },
            vec![OutboundPeer {
                identity: "spiffe://kargus.mesh/node/receiver-a".into(),
                address: "127.0.0.1:51820".parse().unwrap(),
                public_key: key.verifying_key(),
            }],
            boot,
            65_536,
        )
        .unwrap()
    }

    #[test]
    fn selected_v2_lease_is_persisted_before_admit_returns_and_rechecked_before_send() {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let signing = SigningKey::from_bytes(&[0x61; 32]);
        let (raw, receive, boot) = origin_evidence(&signing);
        let owner = open_delivery(root.path(), &signing, boot);

        let admitted = owner.admit(501, &raw, receive).unwrap();
        let freshness_dir = root.path().join("origin-freshness");
        assert!(freshness_dir.join("admission-work.wal").is_file());

        let mut attempt = owner.pending_attempts(admitted.identity).unwrap().remove(0);
        let original_frame = attempt.frame_bytes.clone();
        attempt.frame_bytes[0] ^= 1;
        assert!(owner.check_attempt_freshness(&attempt).is_err());
        attempt.frame_bytes = original_frame;
        let decision = owner.check_attempt_freshness(&attempt).unwrap();
        let OutboundFreshness::Live {
            deadline_boottime_ns,
        } = decision
        else {
            panic!("fresh selected observation did not produce a live deadline: {decision:?}");
        };
        assert!(deadline_boottime_ns > receive);

        drop(owner);
        let reopened = open_delivery(root.path(), &signing, boot);
        let attempt = reopened
            .pending_attempts(admitted.identity)
            .unwrap()
            .remove(0);
        assert!(matches!(
            reopened.check_attempt_freshness(&attempt).unwrap(),
            OutboundFreshness::Live { .. }
        ));
    }

    #[test]
    fn selected_v2_cold_open_refuses_missing_first_lease_without_rewriting_custody() {
        let root = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let signing = SigningKey::from_bytes(&[0x62; 32]);
        let (raw, receive, boot) = origin_evidence(&signing);
        let owner = open_delivery(root.path(), &signing, boot);
        let admitted = owner.admit(501, &raw, receive).unwrap();
        drop(owner);

        let custody = fs::read(root.path().join("admission-work.wal")).unwrap();
        fs::remove_dir_all(root.path().join("origin-freshness")).unwrap();
        assert!(OutboundWorkOwner::open_for_delivery(
            root.path(),
            MESH,
            LocalObserverIdentity {
                identity: ORIGIN.into(),
                uid: 501,
                public_key: signing.verifying_key(),
            },
            vec![OutboundPeer {
                identity: "spiffe://kargus.mesh/node/receiver-a".into(),
                address: "127.0.0.1:51820".parse().unwrap(),
                public_key: signing.verifying_key(),
            }],
            boot,
            65_536,
        )
        .is_err());
        assert_eq!(
            fs::read(root.path().join("admission-work.wal")).unwrap(),
            custody
        );
        assert!(!root.path().join("origin-freshness").exists());
        let _ = admitted;
    }
}
