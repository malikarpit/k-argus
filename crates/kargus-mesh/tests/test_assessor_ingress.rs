// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.
use kargus_mesh::assessor_ingress::{MeshIngress, MeshReceipt, ReceiptOutcome, ReceiptReason};

fn request() -> MeshIngress<'static> {
    MeshIngress {
        work_identity: [0x11; 32],
        receiver_boot_id: [0x22; 16],
        receiver_arrival_monotonic_ns: 300,
        transport_sender_spiffe_id: "spiffe://mesh/node/a",
        original_observer_id: "spiffe://mesh/node/b",
        original_mesh_frame: &[1, 2, 3],
    }
}

#[test]
fn literal_wire_preserves_exact_frame_and_remote_only_context() {
    // Direct protobuf wire vector from mesh_ingress.proto (all nine fields,
    // including explicit false), independent of the production encoder.
    let mut expected = vec![0x08, 2, 0x12, 32];
    expected.extend([0x11; 32]);
    expected.extend([0x1a, 16]);
    expected.extend([0x22; 16]);
    expected.extend([0x20, 0xac, 2, 0x2a, 20]);
    expected.extend(b"spiffe://mesh/node/a");
    expected.extend([0x32, 20]);
    expected.extend(b"spiffe://mesh/node/b");
    expected.extend([0x3a, 3, 1, 2, 3, 0x40, 1, 0x48, 0]);
    let mut encoded = Vec::new();
    request().encode(&mut encoded).unwrap();
    assert_eq!(encoded, expected);
    let parsed = MeshIngress::decode(&expected).unwrap();
    assert_eq!(parsed, request());
    assert_eq!(
        parsed.original_mesh_frame.as_ptr(),
        expected[expected.len() - 7..].as_ptr()
    );
    for end in 0..expected.len() {
        assert!(MeshIngress::decode(&expected[..end]).is_err());
    }
    let mut authority = expected.clone();
    *authority.last_mut().unwrap() = 1;
    assert!(MeshIngress::decode(&authority).is_err());
    let mut local = expected.clone();
    let pos = local.len() - 3;
    local[pos] = 2;
    assert!(MeshIngress::decode(&local).is_err());
    let mut extra = expected.clone();
    extra.extend([0x50, 0]);
    assert!(MeshIngress::decode(&extra).is_err());
    let mut duplicate = expected.clone();
    duplicate.extend([0x48, 0]);
    assert!(MeshIngress::decode(&duplicate).is_err());
    let mut nonminimal = expected.clone();
    nonminimal[1] = 0x82;
    nonminimal.insert(2, 0);
    assert!(MeshIngress::decode(&nonminimal).is_err());
    let mut version = expected.clone();
    version[1] = 3;
    assert!(MeshIngress::decode(&version).is_err());
}

#[test]
fn receipt_cannot_confuse_transport_ack_or_another_request_with_custody() {
    assert!(MeshReceipt::decode(&[0; 4]).is_err());
    assert!(MeshReceipt::decode(&[0; 88]).is_err());
    let receipt = MeshReceipt {
        outcome: ReceiptOutcome::Retained,
        reason: ReceiptReason::None,
        receiver_boot_id: [0x22; 16],
        work_identity: [0x11; 32],
        request_digest: [0x33; 32],
    };
    let wire = receipt.encode();
    assert_eq!(&wire[..8], b"KMR2\x01\x00\x00\x00");
    assert_eq!(&wire[8..24], &[0x22; 16]);
    assert_eq!(&wire[24..56], &[0x11; 32]);
    assert_eq!(&wire[56..], &[0x33; 32]);
    let parsed = MeshReceipt::decode(&wire).unwrap();
    assert!(parsed.confirms_custody(&request(), &[0x33; 32]));
    assert!(!parsed.confirms_custody(&request(), &[0x44; 32]));
    let mut other = request();
    other.receiver_boot_id[0] ^= 1;
    assert!(!parsed.confirms_custody(&other, &[0x33; 32]));
    other = request();
    other.work_identity[0] ^= 1;
    assert!(!parsed.confirms_custody(&other, &[0x33; 32]));
    let mut rejected = receipt;
    rejected.outcome = ReceiptOutcome::Rejected;
    rejected.reason = ReceiptReason::Invalid;
    assert!(!rejected.confirms_custody(&request(), &[0x33; 32]));
    for end in 0..88 {
        assert!(MeshReceipt::decode(&wire[..end]).is_err());
    }
    for (offset, value) in [(1, b'A'), (4, 0), (4, 5), (5, 1), (5, 5), (6, 1), (7, 1)] {
        let mut invalid = wire;
        invalid[offset] = value;
        assert!(MeshReceipt::decode(&invalid).is_err());
    }
    let mut unbound = wire;
    unbound[56..].fill(0);
    assert!(MeshReceipt::decode(&unbound).is_err());
}

#[test]
fn oversize_or_invalid_context_refuses_without_mutating_output() {
    // 109 bytes of protobuf/context overhead at this varint width.
    let maximum_frame = vec![0xab; 65427];
    let mut maximum = request();
    maximum.original_mesh_frame = &maximum_frame;
    let mut exact = Vec::new();
    maximum.encode(&mut exact).unwrap();
    assert_eq!(exact.len(), 65536);
    assert_eq!(
        MeshIngress::decode(&exact).unwrap().original_mesh_frame,
        maximum_frame
    );
    let frame = vec![0xff; 65536];
    let mut oversized = request();
    oversized.original_mesh_frame = &frame;
    let mut output = vec![0xaa, 0xbb];
    assert!(oversized.encode(&mut output).is_err());
    assert_eq!(output, [0xaa, 0xbb]);
    let mut zero = request();
    zero.receiver_arrival_monotonic_ns = 0;
    assert!(zero.encode(&mut output).is_err());
    assert_eq!(output, [0xaa, 0xbb]);
    let mut invalid = request();
    invalid.original_observer_id = "spiffe://mesh/\0b";
    assert!(invalid.encode(&mut output).is_err());
}
