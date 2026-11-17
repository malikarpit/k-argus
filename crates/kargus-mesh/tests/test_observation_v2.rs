// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! Canonical outer-codec oracle. Inner observation validity, clock accuracy,
//! enrollment, durable ownership and daemon delivery remain independent gates.
use ed25519_dalek::{Signer, SigningKey};
use kargus_mesh::codec::MAX_FRAME_SIZE;
use kargus_mesh::freshness::OriginTimingBinding;
use kargus_mesh::observation_v2::{decode, encode, ObservationEncoding, WireError, PAYLOAD_TYPE};
use prost::Message;

pub mod independent_protobuf {
    include!(concat!(env!("OUT_DIR"), "/kargus.v2.rs"));
}

mod allocation_oracle {
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::cell::Cell;
    thread_local! {
        static ENABLED: Cell<bool> = const { Cell::new(false) };
        static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    }
    pub struct CountingSystem;
    fn record() {
        let _ = ENABLED.try_with(|enabled| {
            if enabled.get() {
                ALLOCATIONS.with(|count| count.set(count.get() + 1));
            }
        });
    }
    unsafe impl GlobalAlloc for CountingSystem {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            record();
            unsafe { System.alloc(layout) }
        }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            record();
            unsafe { System.alloc_zeroed(layout) }
        }
        unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
            record();
            unsafe { System.realloc(pointer, layout, size) }
        }
        unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
            unsafe { System.dealloc(pointer, layout) }
        }
    }
    pub fn count(action: impl FnOnce()) -> usize {
        ENABLED.with(|enabled| assert!(!enabled.get()));
        ALLOCATIONS.with(|count| count.set(0));
        ENABLED.with(|enabled| enabled.set(true));
        struct Disable;
        impl Drop for Disable {
            fn drop(&mut self) {
                ENABLED.with(|enabled| enabled.set(false));
            }
        }
        let guard = Disable;
        action();
        drop(guard);
        ALLOCATIONS.with(Cell::get)
    }
}

#[global_allocator]
static ALLOCATOR: allocation_oracle::CountingSystem = allocation_oracle::CountingSystem;

fn timing(domain: u32) -> OriginTimingBinding {
    OriginTimingBinding {
        origin_boot_id: [1; 16],
        origin_clock_domain: domain,
        sample_origin_ns: 7,
        sample_utc_ns: 18,
        clock_uncertainty_ns: 0,
        sample_span_ns: 0,
        valid_until_utc_ns: 20,
        clock_quality: 1,
    }
}

fn context_anchor() -> Vec<u8> {
    context_anchor_with_cgroup("42")
}

fn context_anchor_with_cgroup(cgroup_id: &str) -> Vec<u8> {
    let mut anchor = vec![];
    prost::encoding::string::encode(
        1,
        &"01010101-0101-0101-0101-010101010101".to_string(),
        &mut anchor,
    );
    prost::encoding::string::encode(2, &cgroup_id.to_string(), &mut anchor);
    prost::encoding::uint64::encode(3, &1, &mut anchor);
    prost::encoding::uint32::encode(4, &42, &mut anchor);
    prost::encoding::uint64::encode(5, &9, &mut anchor);
    anchor
}

fn context_proto(kind: u32, sequence: u64) -> Vec<u8> {
    let mut body = vec![];
    prost::encoding::bytes::encode(1, &context_anchor(), &mut body);
    match kind {
        1 | 3 | 5 => prost::encoding::string::encode(2, &"/tmp/fixture".to_string(), &mut body),
        2 => {
            prost::encoding::uint32::encode(2, &2, &mut body);
            prost::encoding::string::encode(3, &"127.0.0.1".to_string(), &mut body);
            prost::encoding::uint32::encode(4, &443, &mut body);
        }
        4 => prost::encoding::uint32::encode(2, &2, &mut body),
        _ => unreachable!(),
    }
    context_event(kind, sequence, &body)
}

fn context_event(kind: u32, sequence: u64, body: &[u8]) -> Vec<u8> {
    let mut event = b"\x0a\x01x\x12\x0a\x08\x01\x10\x02\x18\x03\x20\x04\x28\x09".to_vec();
    prost::encoding::uint32::encode(3, &kind, &mut event);
    prost::encoding::uint64::encode(4, &sequence, &mut event);
    prost::encoding::bytes::encode(kind + 4, &body.to_vec(), &mut event);
    event
}

fn local_context_proto(observation: &[u8], epoch: u64, sequence: u64, entry: u32) -> Vec<u8> {
    let mut out = vec![];
    prost::encoding::bytes::encode(1, &observation.to_vec(), &mut out);
    prost::encoding::uint64::encode(2, &epoch, &mut out);
    prost::encoding::uint64::encode(3, &sequence, &mut out);
    prost::encoding::uint32::encode(4, &1, &mut out);
    prost::encoding::uint32::encode(5, &entry, &mut out);
    out
}

#[test]
fn bound_inner_context_preserves_every_modality_and_local_producer_identity() {
    for kind in 1..=5 {
        let sequence = (1_u64 << 54) + u64::from(kind);
        let observation = context_proto(kind, sequence);
        for encoding in [
            ObservationEncoding::V1Proto,
            ObservationEncoding::LocalV2Proto,
        ] {
            let entry = if kind == 4 { 2 } else { 1 };
            let inner = if encoding == ObservationEncoding::LocalV2Proto {
                local_context_proto(&observation, u64::MAX, sequence, entry)
            } else {
                observation.clone()
            };
            let mut bytes = vec![];
            encode(encoding, &inner, &timing(2), &mut bytes).unwrap();
            let envelope = decode(PAYLOAD_TYPE, &bytes).unwrap();
            let context = envelope.validate_observation().unwrap();
            assert_eq!(context.origin_boot_id, [1; 16]);
            assert_eq!(context.validity_time_ns, 9);
            assert_eq!(context.syscall_type, kind);
            assert_eq!(context.kernel_sequence, sequence);
            if let Some(producer) = context.local_producer {
                assert_eq!(
                    (producer.epoch, producer.sequence, producer.entry_kind),
                    (u64::MAX, sequence, entry)
                );
            } else {
                assert_eq!(encoding, ObservationEncoding::V1Proto);
            }
            assert_eq!(envelope.observation, inner);
        }
    }
}

fn bound_context(
    encoding: ObservationEncoding,
    inner: &[u8],
    clock: &OriginTimingBinding,
) -> Result<kargus_mesh::observation_v2::ObservationContext, WireError> {
    let mut bytes = vec![];
    encode(encoding, inner, clock, &mut bytes)?;
    decode(PAYLOAD_TYPE, &bytes)?.validate_observation()
}

fn context_json(kind: u32) -> Vec<u8> {
    let name = ["Exec", "Connect", "File", "Lifecycle", "Mmap"][(kind - 1) as usize];
    format!(r#"{{"event_id":"x","temporal":{{"event_time_ns":1,"observe_time_ns":2,"receive_time_ns":3,"process_time_ns":4,"validity_time_ns":9,"clock_dispersion_ns":0}},"syscall_type":{kind},"kernel_sequence":18014398509481989,"payload":{{"{name}":{{"anchor":{{"host_boot_uuid":"01010101-0101-0101-0101-010101010101","cgroup_uuid":"42","pidfd_birth_nsec":1,"host_pid":42,"mnt_ns_id":9}}}}}}}}"#).into_bytes()
}

#[test]
fn normalized_json_context_preserves_exact_bytes_for_all_modalities() {
    for kind in 1..=5 {
        let json = context_json(kind);
        let context = bound_context(ObservationEncoding::V1Json, &json, &timing(1)).unwrap();
        assert_eq!(context.syscall_type, kind);
        assert_eq!(context.kernel_sequence, 18_014_398_509_481_989);
        assert_eq!(context.origin_boot_id, [1; 16]);
        assert_eq!(context.local_producer, None);
        assert_eq!(context_json(kind), json);
    }
}

#[test]
fn inner_boot_deadline_sample_and_relative_anchor_bindings_cannot_disagree() {
    let inner = context_proto(1, 1);
    for clock in [
        OriginTimingBinding {
            origin_boot_id: [3; 16],
            ..timing(1)
        },
        OriginTimingBinding {
            valid_until_utc_ns: 21,
            ..timing(1)
        },
        OriginTimingBinding {
            sample_origin_ns: 3,
            valid_until_utc_ns: 24,
            ..timing(1)
        },
    ] {
        assert!(bound_context(ObservationEncoding::V1Proto, &inner, &clock).is_err());
    }
    // Both primary and optional parent/child anchors must name this boot.
    for (kind, relative_field) in [(1, 10), (4, 7)] {
        let mut body = vec![];
        prost::encoding::bytes::encode(1, &context_anchor(), &mut body);
        let mut relative = context_anchor();
        relative[2] = b'3';
        prost::encoding::bytes::encode(relative_field, &relative, &mut body);
        assert!(bound_context(
            ObservationEncoding::V1Proto,
            &context_event(kind, 1, &body),
            &timing(2)
        )
        .is_err());
        let mut body = vec![];
        prost::encoding::bytes::encode(relative_field, &context_anchor(), &mut body);
        prost::encoding::bytes::encode(1, &context_anchor(), &mut body);
        assert!(
            bound_context(
                ObservationEncoding::V1Proto,
                &context_event(kind, 1, &body),
                &timing(2)
            )
            .is_ok(),
            "protobuf order was silently made significant"
        );
    }
    for position in [6, 8, 10, 12, 14] {
        let mut damaged = inner.clone();
        damaged[position] = 0;
        assert!(bound_context(ObservationEncoding::V1Proto, &damaged, &timing(1)).is_err());
        damaged[position] = 10;
        assert!(bound_context(ObservationEncoding::V1Proto, &damaged, &timing(1)).is_err());
    }
}

#[test]
fn local_producer_context_cannot_be_dropped_reinterpreted_or_rebound() {
    let event = context_proto(4, 5);
    let valid = local_context_proto(&event, 7, 5, 2);
    let positive = bound_context(ObservationEncoding::LocalV2Proto, &valid, &timing(2)).unwrap();
    assert_eq!(positive.local_producer.unwrap().clock_domain, 1);
    for invalid in [
        local_context_proto(&event, 0, 5, 2),
        local_context_proto(&event, 7, 0, 2),
        local_context_proto(&event, 7, 6, 2),
        local_context_proto(&event, 7, 5, 1),
        local_context_proto(&event, 7, 5, 3),
        {
            let mut v = valid.clone();
            let n = v.len();
            v[n - 3] = 2;
            v
        },
        {
            let mut v = valid.clone();
            v.extend([0x10, 7]);
            v
        },
    ] {
        assert!(bound_context(ObservationEncoding::LocalV2Proto, &invalid, &timing(2)).is_err());
    }
    assert!(bound_context(ObservationEncoding::LocalV2Proto, &valid, &timing(1)).is_err());
}

#[test]
fn ambiguous_inner_fields_bad_shapes_and_every_incomplete_prefix_refuse() {
    let event = context_proto(1, 1);
    let local = local_context_proto(&event, 7, 1, 1);
    let json = context_json(1);
    for (encoding, raw) in [
        (ObservationEncoding::V1Proto, event.as_slice()),
        (ObservationEncoding::LocalV2Proto, local.as_slice()),
        (ObservationEncoding::V1Json, json.as_slice()),
    ] {
        for end in 0..raw.len() {
            assert!(
                bound_context(encoding, &raw[..end], &timing(2)).is_err(),
                "accepted truncated {encoding:?} prefix {end}"
            );
        }
    }
    for suffix in [
        b"\x20\x01".as_slice(),
        b"\x18\x01",
        b"\x2a\x00",
        b"\x00",
        b"\x80",
        b"\xf8\xff\xff\xff\xff\x01\x00",
    ] {
        let mut bad = event.clone();
        bad.extend(suffix);
        assert!(bound_context(ObservationEncoding::V1Proto, &bad, &timing(2)).is_err());
    }
    let mut body = vec![];
    for _ in 0..2 {
        prost::encoding::bytes::encode(1, &context_anchor(), &mut body);
    }
    assert!(bound_context(
        ObservationEncoding::V1Proto,
        &context_event(1, 1, &body),
        &timing(2)
    )
    .is_err());
    for text in [
        String::from_utf8(json.clone())
            .unwrap()
            .replace("\"host_pid\":42", "\"host_pid\":0"),
        String::from_utf8(json.clone())
            .unwrap()
            .replace("\"syscall_type\":1", "\"syscall_type\":2"),
        String::from_utf8(json.clone()).unwrap().replace(
            "\"validity_time_ns\":9",
            "\"validity_time_ns\":9,\"validity_time_ns\":9",
        ),
        String::from_utf8(json.clone()).unwrap().replace(
            "01010101-0101-0101-0101-010101010101",
            "01010101-0101-0101-0101-01010101010A",
        ),
        String::from_utf8(json.clone())
            .unwrap()
            .replace("\"cgroup_uuid\":\"42\"", "\"cgroup_uuid\":\"0\""),
        String::from_utf8(json.clone()).unwrap().replace(
            "\"cgroup_uuid\":\"42\"",
            "\"cgroup_uuid\":\"18446744073709551616\"",
        ),
        String::from_utf8(json.clone()).unwrap().replace(
            "\"cgroup_uuid\":\"42\"",
            "\"cgroup_uuid\":\"02020202-0202-0202-0202-020202020202\"",
        ),
        "{\"event_time_ns\":1,\"observe_time_ns\":2,\"validity_time_ns\":9}".into(),
    ] {
        assert!(bound_context(ObservationEncoding::V1Json, text.as_bytes(), &timing(2)).is_err());
    }
}

#[test]
fn binding_decoder_borrows_and_preserves_opaque_extensions_without_heap_work() {
    for (encoding, mut inner) in [
        (ObservationEncoding::V1Proto, context_proto(5, 1)),
        (
            ObservationEncoding::LocalV2Proto,
            local_context_proto(&context_proto(5, 1), 7, 1, 1),
        ),
        (ObservationEncoding::V1Json, context_json(5)),
    ] {
        if encoding != ObservationEncoding::V1Json {
            // Uninterpreted non-context extension, including fixed-width wire.
            inner.extend([0x80, 0x01, 0x01, 0x89, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        let mut wrapper = vec![];
        encode(encoding, &inner, &timing(2), &mut wrapper).unwrap();
        let allocations = allocation_oracle::count(|| {
            let envelope = decode(PAYLOAD_TYPE, &wrapper).unwrap();
            let context = envelope.validate_observation().unwrap();
            assert_eq!(context.syscall_type, 5);
            assert_eq!(envelope.observation, inner);
            assert!(envelope.observation.as_ptr() >= wrapper.as_ptr());
            assert!(envelope.observation.as_ptr() < unsafe { wrapper.as_ptr().add(wrapper.len()) });
        });
        assert_eq!(allocations, 0, "binding decoder allocated for {encoding:?}");
    }
}

#[test]
fn origin_binding_requires_a_complete_unambiguous_five_tuple_anchor() {
    let original = context_anchor();
    let mut invalid = vec![];
    invalid.push(original[..original.len() - 2].to_vec());
    for offset in [1, 3, 5] {
        let mut bad = original.clone();
        let n = bad.len();
        bad[n - offset] = 0;
        invalid.push(bad);
    }
    let mut duplicate = original.clone();
    duplicate.extend(&original[..38]);
    invalid.push(duplicate);
    let mut uppercase = original.clone();
    uppercase[2] = b'A';
    invalid.push(uppercase);
    for cgroup_id in [
        "0",
        "18446744073709551616",
        "42x",
        "02020202-0202-0202-0202-020202020202",
    ] {
        invalid.push(context_anchor_with_cgroup(cgroup_id));
    }
    let mut overflow = original[..original.len() - 4].to_vec();
    prost::encoding::uint64::encode(4, &(1_u64 << 32), &mut overflow);
    prost::encoding::uint64::encode(5, &9, &mut overflow);
    invalid.push(overflow);
    for bad in invalid {
        let mut body = vec![];
        prost::encoding::bytes::encode(1, &bad, &mut body);
        assert!(bound_context(
            ObservationEncoding::V1Proto,
            &context_event(1, 1, &body),
            &timing(2)
        )
        .is_err());
    }
    let mut event = context_proto(1, 1);
    event[4] = 12;
    event.splice(15..15, [0x08, 1]);
    assert!(bound_context(ObservationEncoding::V1Proto, &event, &timing(2)).is_err());
    let mut json: serde_json::Value = serde_json::from_slice(&context_json(1)).unwrap();
    let mut parent = json["payload"]["Exec"]["anchor"].clone();
    parent["host_boot_uuid"] = "03030303-0303-0303-0303-030303030303".into();
    json["payload"]["Exec"]["parent_anchor"] = parent;
    assert!(bound_context(
        ObservationEncoding::V1Json,
        &serde_json::to_vec(&json).unwrap(),
        &timing(2)
    )
    .is_err());
}

#[test]
fn incomplete_exec_parent_hint_preserves_only_same_boot_without_claiming_identity() {
    let mut parent = vec![];
    prost::encoding::string::encode(
        1,
        &"01010101-0101-0101-0101-010101010101".to_string(),
        &mut parent,
    );
    prost::encoding::uint32::encode(4, &41, &mut parent);
    let mut body = vec![];
    prost::encoding::bytes::encode(1, &context_anchor(), &mut body);
    prost::encoding::bytes::encode(10, &parent, &mut body);
    let proto = context_event(1, 1, &body);
    assert!(bound_context(ObservationEncoding::V1Proto, &proto, &timing(2)).is_ok());

    let mut wrong_boot_parent = parent.clone();
    wrong_boot_parent[2] = b'3';
    let mut body = vec![];
    prost::encoding::bytes::encode(1, &context_anchor(), &mut body);
    prost::encoding::bytes::encode(10, &wrong_boot_parent, &mut body);
    assert!(bound_context(
        ObservationEncoding::V1Proto,
        &context_event(1, 1, &body),
        &timing(2)
    )
    .is_err());

    let mut json: serde_json::Value = serde_json::from_slice(&context_json(1)).unwrap();
    json["payload"]["Exec"]["parent_anchor"] = serde_json::json!({
        "host_boot_uuid": "01010101-0101-0101-0101-010101010101",
        "host_pid": 41
    });
    assert!(bound_context(
        ObservationEncoding::V1Json,
        &serde_json::to_vec(&json).unwrap(),
        &timing(1)
    )
    .is_ok());
}

fn literal() -> Vec<u8> {
    // Independent byte-level vector: every field, including two explicit zeros.
    [
        b"\x08\x02\x10\x01\x1a\x03obs\x22\x34\x0a\x24".as_slice(),
        b"01010101-0101-0101-0101-010101010101".as_slice(),
        b"\x10\x01\x18\x07\x20\x12\x28\x00\x30\x00\x38\x14\x40\x01".as_slice(),
    ]
    .concat()
}

fn pae(payload: &[u8]) -> Vec<u8> {
    let mut bytes = format!(
        "DSSEv1 {} {} {} ",
        PAYLOAD_TYPE.len(),
        PAYLOAD_TYPE,
        payload.len()
    )
    .into_bytes();
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn literal_vector_encodes_exactly_and_decoding_borrows_original_inner_bytes() {
    let expected = literal();
    let mut encoded = Vec::new();
    encode(
        ObservationEncoding::V1Proto,
        b"obs",
        &timing(1),
        &mut encoded,
    )
    .unwrap();
    assert_eq!(encoded, expected);
    let decoded = decode(PAYLOAD_TYPE, &encoded).unwrap();
    assert_eq!(decoded.encoding, ObservationEncoding::V1Proto);
    assert_eq!(decoded.observation, b"obs");
    assert_eq!(decoded.observation.as_ptr(), encoded[6..].as_ptr());
    assert_eq!(decoded.timing, timing(1));
}

#[test]
fn explicit_zero_presence_missing_duplicates_unknowns_and_nonminimal_forms_are_strict() {
    let valid = literal();
    let mut cases = vec![
        vec![],
        vec![8, 3],
        vec![8, 0],
        vec![8, 2, 16, 0],
        vec![8, 2, 16, 4],
    ];
    let mut duplicate = valid.clone();
    duplicate.extend_from_slice(&[8, 2]);
    cases.push(duplicate);
    let mut unknown = valid.clone();
    unknown.extend_from_slice(&[40, 1]);
    cases.push(unknown);
    let mut reordered = valid[2..4].to_vec();
    reordered.extend_from_slice(&valid[..2]);
    reordered.extend_from_slice(&valid[4..]);
    cases.push(reordered);
    let mut nonminimal = vec![8, 0x82, 0];
    nonminimal.extend_from_slice(&valid[2..]);
    cases.push(nonminimal);
    let mut missing_zero = valid.clone();
    missing_zero[10] -= 2;
    missing_zero.drain(valid.len() - 8..valid.len() - 6);
    cases.push(missing_zero);
    let mut nested_duplicate = valid.clone();
    nested_duplicate[10] += 2;
    nested_duplicate.extend_from_slice(&[40, 0]);
    cases.push(nested_duplicate);
    for (index, bytes) in cases.iter().enumerate() {
        assert!(decode(PAYLOAD_TYPE, bytes).is_err(), "invalid case {index}");
    }
    assert_eq!(
        decode("application/vnd.kargus.observation.v1+proto", &valid).unwrap_err(),
        WireError::UnsupportedPayloadType
    );
    assert_eq!(
        decode("application/vnd.kargus.local-observation.v2+proto", &valid).unwrap_err(),
        WireError::UnsupportedPayloadType
    );
}

#[test]
fn every_truncated_prefix_and_wrong_wire_type_refuses_without_panicking() {
    let valid = literal();
    for end in 0..valid.len() {
        assert!(decode(PAYLOAD_TYPE, &valid[..end]).is_err(), "cut {end}");
    }
    for position in [0, 2, 4, 9, 11] {
        let mut bad = valid.clone();
        bad[position] ^= 1;
        assert!(
            decode(PAYLOAD_TYPE, &bad).is_err(),
            "wire position {position}"
        );
    }
    let overflow = [8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2];
    assert!(decode(PAYLOAD_TYPE, &overflow).is_err());
    assert!(decode(
        PAYLOAD_TYPE,
        &[8, 2, 16, 1, 26, 0xff, 0xff, 0xff, 0xff, 0x7f]
    )
    .is_err());
}

#[test]
fn boot_identity_clock_shape_and_local_v2_domain_cannot_be_reinterpreted() {
    let valid = literal();
    let mut uppercase = valid.clone();
    uppercase[13] = b'A';
    let mut zero_boot = valid.clone();
    zero_boot[13..49].copy_from_slice(b"00000000-0000-0000-0000-000000000000");
    for bad in [uppercase, zero_boot] {
        assert!(decode(PAYLOAD_TYPE, &bad).is_err());
    }
    for field in 0..5 {
        let mut bad = timing(1);
        match field {
            0 => bad.clock_quality = 0,
            1 => bad.origin_clock_domain = 0,
            2 => bad.valid_until_utc_ns = 18,
            3 => bad.sample_span_ns = 8,
            _ => bad.clock_uncertainty_ns = 50_000_001,
        }
        let mut out = vec![0xa5];
        assert!(encode(ObservationEncoding::V1Json, b"{}", &bad, &mut out).is_err());
        assert_eq!(out, [0xa5]);
    }
    let mut out = vec![0xa5];
    assert!(encode(
        ObservationEncoding::LocalV2Proto,
        b"opaque",
        &timing(1),
        &mut out
    )
    .is_err());
    assert_eq!(out, [0xa5]);
    let mut wrong_local = valid.clone();
    wrong_local[3] = 3;
    assert!(decode(PAYLOAD_TYPE, &wrong_local).is_err());
}

#[test]
fn exact_local_v2_context_and_legacy_bytes_survive_outer_encoding() {
    // Opaque local-v2 bytes include producer epoch/sequence/domain/entry kind.
    // Full observation semantics must still be checked by the actual adapter.
    let local = b"\x0a\x06\x0a\x04case\x10\x7b\x18\xc8\x03\x20\x01\x28\x02";
    for (encoding, inner, domain) in [
        (ObservationEncoding::LocalV2Proto, local.as_slice(), 2),
        (ObservationEncoding::V1Proto, b"\x0a\x04case".as_slice(), 2),
        (
            ObservationEncoding::V1Json,
            b"{\"opaque\":true}".as_slice(),
            1,
        ),
    ] {
        let mut out = Vec::new();
        encode(encoding, inner, &timing(domain), &mut out).unwrap();
        let decoded = decode(PAYLOAD_TYPE, &out).unwrap();
        assert_eq!(decoded.observation, inner);
        assert_eq!(decoded.encoding, encoding);
        assert_eq!(decoded.timing.origin_clock_domain, domain);
    }
}

#[test]
fn payload_boundary_is_bounded_and_encoder_errors_preserve_caller_bytes() {
    let overhead = literal().len() - 3 + 2; // large observation length needs 3 varint bytes.
    let mut inner = vec![b'x'; MAX_FRAME_SIZE - overhead];
    let mut out = vec![0xa5];
    encode(ObservationEncoding::V1Proto, &inner, &timing(1), &mut out).unwrap();
    assert_eq!(out.len(), MAX_FRAME_SIZE);
    assert_eq!(decode(PAYLOAD_TYPE, &out).unwrap().observation, inner);
    let before = out.clone();
    inner.push(b'x');
    assert_eq!(
        encode(ObservationEncoding::V1Proto, &inner, &timing(1), &mut out),
        Err(WireError::ResourceLimit)
    );
    assert_eq!(out, before);
    assert_eq!(
        decode(PAYLOAD_TYPE, &vec![0; MAX_FRAME_SIZE + 1]).unwrap_err(),
        WireError::ResourceLimit
    );
    assert!(encode(ObservationEncoding::V1Proto, b"", &timing(1), &mut out).is_err());
    assert_eq!(out, before);
}

#[test]
fn one_origin_signature_covers_both_exact_observation_and_timing_bytes() {
    let raw = literal();
    let signer = SigningKey::from_bytes(&[0x0b; 32]);
    let signature = signer.sign(&pae(&raw));
    signer
        .verifying_key()
        .verify_strict(&pae(&raw), &signature)
        .unwrap();
    let mut changed = raw.clone();
    let offset = changed.len() - 7;
    changed[offset] = 1;
    assert!(decode(PAYLOAD_TYPE, &changed).is_ok());
    assert_eq!(decode(PAYLOAD_TYPE, &changed).unwrap().observation, b"obs");
    assert!(signer
        .verifying_key()
        .verify_strict(&pae(&changed), &signature)
        .is_err());
    let mut changed_body = raw.clone();
    changed_body[6] ^= 1;
    assert!(signer
        .verifying_key()
        .verify_strict(&pae(&changed_body), &signature)
        .is_err());
}

#[test]
fn bounded_single_bit_mutations_are_rejected_or_reencode_identically() {
    let original = literal();
    for index in 0..original.len() {
        for bit in 0..8 {
            let mut raw = original.clone();
            raw[index] ^= 1 << bit;
            if let Ok(decoded) = decode(PAYLOAD_TYPE, &raw) {
                let mut encoded = Vec::new();
                encode(
                    decoded.encoding,
                    decoded.observation,
                    &decoded.timing,
                    &mut encoded,
                )
                .unwrap();
                assert_eq!(raw, encoded, "byte {index}, bit {bit}");
            }
        }
    }
}

#[test]
fn generated_schema_roundtrips_the_literal_zero_fields_and_wide_integer_vectors() {
    let raw = literal();
    let independently_decoded =
        independent_protobuf::ObservationEnvelopeV2::decode(raw.as_slice()).unwrap();
    assert_eq!(independently_decoded.encode_to_vec(), raw);
    for value in [
        127,
        128,
        16_383,
        16_384,
        1u64 << 32,
        1u64 << 63,
        9_500_000_000_000_000_000,
    ] {
        let mut binding = timing(2);
        binding.sample_origin_ns = value;
        binding.sample_utc_ns = 1_000_000_000_000_000_000;
        binding.valid_until_utc_ns = binding.sample_utc_ns + 2;
        let mut encoded = Vec::new();
        encode(
            ObservationEncoding::LocalV2Proto,
            b"opaque exact original bytes",
            &binding,
            &mut encoded,
        )
        .unwrap();
        let generated =
            independent_protobuf::ObservationEnvelopeV2::decode(encoded.as_slice()).unwrap();
        assert_eq!(generated.encode_to_vec(), encoded);
        assert_eq!(decode(PAYLOAD_TYPE, &encoded).unwrap().timing, binding);
    }
}

#[test]
fn borrowed_decode_and_reused_encoder_have_no_heap_allocation() {
    // A live positive control proves the independent allocator observes heap use.
    assert!(
        allocation_oracle::count(|| {
            std::hint::black_box(Box::new(17u64));
        }) > 0
    );
    let raw = literal();
    let large_inner = vec![b'x'; MAX_FRAME_SIZE - (raw.len() - 3 + 2)];
    let mut large_raw = Vec::new();
    encode(
        ObservationEncoding::V1Proto,
        &large_inner,
        &timing(1),
        &mut large_raw,
    )
    .unwrap();
    let mut output = Vec::with_capacity(MAX_FRAME_SIZE);
    for bytes in [raw.as_slice(), large_raw.as_slice()] {
        let allocations = allocation_oracle::count(|| {
            let decoded = decode(PAYLOAD_TYPE, bytes).unwrap();
            encode(
                decoded.encoding,
                decoded.observation,
                &decoded.timing,
                &mut output,
            )
            .unwrap();
        });
        assert_eq!(allocations, 0);
        assert_eq!(output, bytes);
    }
}

#[test]
fn independent_protoc_observation_vectors_match_and_bind_without_reencoding() {
    // Generated by protoc from the repository v1 schema, not this decoder.
    // Commands/textproto/bytes are retained in TEN-20261029-T02-CONTEXT.
    const VECTORS: [&str; 4] = [
        "0a0178120a08011002180320042809180120012a400a300a2430313031303130312d303130312d303130312d303130312d303130313031303130313031120234321801202a2809120c2f746d702f66697874757265",
        "0a0178120a080110021803200428091802200132420a300a2430313031303130312d303130312d303130312d303130312d303130313031303130313031120234321801202a280910021a093132372e302e302e3120bb03",
        "0a0178120a08011002180320042809180320013a400a300a2430313031303130312d303130312d303130312d303130312d303130313031303130313031120234321801202a2809120c2f746d702f66697874757265",
        "0a0178120a080110021803200428091804200142340a300a2430313031303130312d303130312d303130312d303130312d303130313031303130313031120234321801202a28091002",
    ];
    for (index, text) in VECTORS.into_iter().enumerate() {
        let bytes: Vec<u8> = text
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect();
        let kind = index as u32 + 1;
        assert_eq!(context_proto(kind, 1), bytes);
        let context = bound_context(ObservationEncoding::V1Proto, &bytes, &timing(2)).unwrap();
        assert_eq!(
            (
                context.syscall_type,
                context.kernel_sequence,
                context.validity_time_ns
            ),
            (kind, 1, 9)
        );
    }
}
