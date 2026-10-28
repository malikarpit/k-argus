//! Dedicated serial, memory-only serializer/resource oracle for the declared build.
use kargus_obs::evidence::{EvidenceObject, SignatureEntry};
use kargus_obs::normalizer::FramingError;
use prost::Message;
use std::alloc::{alloc, alloc_zeroed, dealloc, realloc, GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::hint::black_box;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stats {
    alloc: usize,
    zeroed: usize,
    realloc: usize,
    dealloc: usize,
    failed: usize,
    max_request: usize,
    oversized_requests: usize,
}

impl Stats {
    const EMPTY: Self = Self {
        alloc: 0,
        zeroed: 0,
        realloc: 0,
        dealloc: 0,
        failed: 0,
        max_request: 0,
        oversized_requests: 0,
    };
}

#[derive(Clone, Copy)]
struct TraceState {
    active: bool,
    stats: Stats,
}

thread_local! {
    // Constant initialization; Copy-only data has no TLS destructor or heap fields.
    static TRACE: Cell<TraceState> = const { Cell::new(TraceState { active: false, stats: Stats::EMPTY }) };
}

#[derive(Clone, Copy)]
enum Event {
    Alloc,
    Zeroed,
    Realloc,
    Dealloc,
}

fn record(event: Event, size: usize, success: bool) {
    // No with/unwrap/RefCell, logging, locks, allocation, user callbacks or panics.
    // try_with tolerates teardown; initialization is const and cannot recurse.
    let _ = TRACE.try_with(|cell| {
        let mut state = cell.get();
        if !state.active {
            return;
        }
        match event {
            Event::Alloc => state.stats.alloc = state.stats.alloc.saturating_add(1),
            Event::Zeroed => state.stats.zeroed = state.stats.zeroed.saturating_add(1),
            Event::Realloc => state.stats.realloc = state.stats.realloc.saturating_add(1),
            Event::Dealloc => {
                state.stats.dealloc = state.stats.dealloc.saturating_add(1);
                cell.set(state);
                return;
            }
        }
        state.stats.failed = state.stats.failed.saturating_add(usize::from(!success));
        state.stats.max_request = state.stats.max_request.max(size);
        if size > 65_536 {
            state.stats.oversized_requests = state.stats.oversized_requests.saturating_add(1);
        }
        cell.set(state);
    });
}

struct Observer;

// SAFETY: Each hook preserves System's pointer/layout/size/result contracts exactly.
// Recording uses only const, destructor-free TLS Cell copies and saturating scalar
// operations. It cannot allocate, lock, log, unwind or change allocation outcomes.
unsafe impl GlobalAlloc for Observer {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Forward the valid caller-provided layout without modification.
        let pointer = unsafe { System.alloc(layout) };
        record(Event::Alloc, layout.size(), !pointer.is_null());
        pointer
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        // SAFETY: Delegate zero initialization and the unchanged layout to System.
        let pointer = unsafe { System.alloc_zeroed(layout) };
        record(Event::Zeroed, layout.size(), !pointer.is_null());
        pointer
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: Preserve caller's live allocation, old layout and new size contract.
        let result = unsafe { System.realloc(pointer, layout, size) };
        record(Event::Realloc, size, !result.is_null());
        result
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: Free precisely the caller's live allocation using its layout.
        unsafe { System.dealloc(pointer, layout) };
        record(Event::Dealloc, 0, true);
    }
}

#[global_allocator]
static ALLOCATOR: Observer = Observer;

struct TraceGuard;
impl Drop for TraceGuard {
    fn drop(&mut self) {
        // Never panic during a caller unwind or TLS teardown.
        let _ = TRACE.try_with(|cell| {
            let mut s = cell.get();
            s.active = false;
            cell.set(s);
        });
    }
}

#[inline(never)]
fn observe<T>(operation: impl FnOnce() -> T) -> (T, Stats) {
    // Initialization/setup and nested-scope assertion are outside allocator hooks.
    TRACE.with(|cell| {
        assert!(!cell.get().active);
        cell.set(TraceState {
            active: true,
            stats: Stats::EMPTY,
        });
    });
    let guard = TraceGuard;
    let result = operation();
    let stats = TRACE.with(|cell| {
        let state = cell.get();
        cell.set(TraceState {
            active: false,
            stats: Stats::EMPTY,
        });
        state.stats
    });
    drop(guard);
    (result, stats)
}

fn assert_controls() {
    let unobserved = black_box(vec![0x3au8; 70_003]);
    black_box(&unobserved);
    drop(unobserved);
    let (answer, noop) = observe(|| black_box(17usize));
    assert_eq!(answer, 17);
    assert_eq!(noop, Stats::EMPTY);
    let (sample, positive) = observe(|| {
        let bytes = black_box(vec![0x5au8; 70_003]);
        let sample = (bytes[0], bytes[70_002]);
        black_box(&bytes);
        drop(bytes);
        sample
    });
    assert_eq!(sample, (0x5a, 0x5a));
    assert!(positive.oversized_requests > 0 && positive.max_request >= 70_003);
    assert_eq!(positive.failed, 0);
    assert!(positive.dealloc > 0);

    let old = Layout::from_size_align(32, 8).unwrap();
    let grown = Layout::from_size_align(96, 8).unwrap();
    let zeros = Layout::from_size_align(64, 8).unwrap();
    // SAFETY: Layouts are nonzero and valid. Check null before dereference; on
    // failed realloc free the still-live old allocation, otherwise only free the
    // replacement with its new layout. Every indexed byte is within its block.
    let (memory_ok, routes) = observe(|| unsafe {
        let p = alloc(old);
        if p.is_null() {
            return false;
        }
        p.write(0x6b);
        let q = realloc(p, old, 96);
        if q.is_null() {
            dealloc(p, old);
            return false;
        }
        let retained = q.read() == 0x6b;
        dealloc(q, grown);
        // Make this allocator-route control observable in Release too. Without
        // the opaque pointer boundary, zero-byte reads and their allocation can
        // be optimized away, falsely failing the observer's positive control.
        let z = black_box(alloc_zeroed(black_box(zeros)));
        if z.is_null() {
            return false;
        }
        let zeroed = z.read() == 0 && z.add(63).read() == 0;
        dealloc(z, zeros);
        retained && zeroed
    });
    assert!(memory_ok);
    assert_eq!(
        (
            routes.alloc,
            routes.zeroed,
            routes.realloc,
            routes.dealloc,
            routes.failed
        ),
        (1, 1, 1, 2, 0)
    );
    let (_, after) = observe(|| black_box(()));
    assert_eq!(after, Stats::EMPTY);
    println!("controls noop={noop:?}; positive={positive:?}; routes={routes:?}; after={after:?}");
}

#[test]
fn oversized_public_serialization_rejects_before_temporary_materialization() {
    assert_controls();
    let evidence = EvidenceObject {
        payload_type: "application/vnd.kargus.observation.v1+proto".to_string(),
        payload: vec![b'Z'; 65_386],
        signatures: vec![SignatureEntry {
            key_id: "0123456789abcdef0123456789abcdef".to_string(),
            sig: vec![0x5a; 64],
        }],
    };
    // Independent wire accounting: type(1+1+43), payload(1+3+65_386),
    // repeated signature(1+1+100); entry=(1+1+32)+(1+1+64).
    assert_eq!(45 + 4 + 65_386 + 102, 65_537);
    assert_eq!(evidence.encoded_len(), 65_537); // corroboration, not size oracle
    let before = evidence.clone();
    let mut output = Vec::with_capacity(137);
    output.extend_from_slice(b"KEEP_OUTPUT_SENTINEL");
    let output_before = output.clone();
    let capacity_before = output.capacity();
    let (result, stats) = observe(|| black_box(&evidence).serialize_framed(black_box(&mut output)));
    assert!(matches!(result, Err(FramingError::FrameTooLarge(65_537))));
    assert_eq!(output, output_before);
    assert_eq!(output.capacity(), capacity_before);
    assert_eq!(evidence, before);
    println!("serializer resource observation: {stats:?}; typed size error and input/output/capacity preservation PASS");
    assert_eq!(stats.failed, 0);
    assert_eq!(
        stats.oversized_requests, 0,
        "oversized temporary encoding materialized in this declared build: {stats:?}"
    );
    valid_retry(&mut output);
}

use kargus_obs::evidence::{EvidenceSigner, FrameDecoder, PaeEncoder};
use sha2::{Digest, Sha256};
use std::io::Cursor;

const KIND: &str = "application/vnd.kargus.observation.v1+proto";
const KEY_HINT: &str = "0123456789abcdef0123456789abcdef";

fn fixed_hex<const N: usize>(text: &str) -> [u8; N] {
    assert_eq!(text.len(), 2 * N);
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
}

fn signed_fixture(large: bool) -> (EvidenceObject, Vec<u8>, Vec<u8>) {
    // Literal byte headers and independently generated signatures, not the size
    // helper/serializer under test. Opaque payloads do not prove typed admission.
    let (payload_len, header, signature, total, hash, pae_start) = if large {
        (65_385, &b"\x12\xe9\xfe\x03"[..], "987379a41ad4903c7c06a994c21631ef08a49d86c935dbc00e239e05184f4b0832666de7c36ea50bd00ee34f41576efead56128c4f0d168ba34ee9b3313cb30a", 65_536, "7e4bc64706ff26e2c49b666557c0700277df62f96b1a8eb419866f88026357f3", &b"DSSEv1 43 application/vnd.kargus.observation.v1+proto 65385 "[..])
    } else {
        (7, &b"\x12\x07"[..], "99e8300a5052ff230436fa90174d0167afdd6bc1a2eb97596a45a3c705f2c06877ac106d49da9a29e53e1e72ce678334b542a72aa3e86ffa60a5dbedfc73bf03", 156, "9ca0a2dd738bb368aed91174b5f92f375210140b42b935a4e5a40288a42f7447", &b"DSSEv1 43 application/vnd.kargus.observation.v1+proto 7 "[..])
    };
    let payload = vec![b'Z'; payload_len];
    let sig = fixed_hex::<64>(signature).to_vec();
    let mut expected_body = b"\x0a\x2b".to_vec();
    expected_body.extend_from_slice(KIND.as_bytes());
    expected_body.extend_from_slice(header);
    expected_body.extend_from_slice(&payload);
    expected_body.extend_from_slice(b"\x1a\x64\x0a\x20");
    expected_body.extend_from_slice(KEY_HINT.as_bytes());
    expected_body.extend_from_slice(b"\x12\x40");
    expected_body.extend_from_slice(&sig);
    // Large: type45 + payload(4+65385) + repeated-entry102 =65536.
    // Entry100 = key(2+32) + signature(2+64); no unknown-field padding.
    assert_eq!(expected_body.len(), total);
    assert_eq!(format!("{:x}", Sha256::digest(&expected_body)), hash);
    let mut pae = pae_start.to_vec();
    pae.extend_from_slice(&payload);
    (
        EvidenceObject {
            payload_type: KIND.to_string(),
            payload,
            signatures: vec![SignatureEntry {
                key_id: KEY_HINT.to_string(),
                sig,
            }],
        },
        expected_body,
        pae,
    )
}

fn check_signed_wire(evidence: &EvidenceObject, wire: &[u8], expected_body: &[u8], pae: &[u8]) {
    assert_eq!(&wire[4..], expected_body);
    let actual = FrameDecoder::default()
        .read_evidence_object(&mut Cursor::new(wire))
        .unwrap();
    assert_eq!(&actual, evidence);
    assert_eq!(
        PaeEncoder::encode_to_vec(&actual.payload_type, &actual.payload),
        pae
    );
    let signer = EvidenceSigner::from_bytes(&[0x12; 32]); // public synthetic seed
    assert_eq!(
        *signer.verifying_key().as_bytes(),
        fixed_hex::<32>("204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c21")
    );
    actual.verify_signature(signer.verifying_key()).unwrap();
    let mut tampered = actual.clone();
    tampered.payload[0] ^= 1;
    assert!(tampered.verify_signature(signer.verifying_key()).is_err());
    tampered = actual;
    tampered.signatures[0].sig[0] ^= 1;
    assert!(tampered.verify_signature(signer.verifying_key()).is_err());
}

fn valid_retry(output: &mut Vec<u8>) {
    let (small, body, pae) = signed_fixture(false);
    small.serialize_framed(output).unwrap();
    assert_eq!(&output[..4], &[0, 0, 0, 0x9c]);
    assert_eq!(output.len(), 160);
    check_signed_wire(&small, output, &body, &pae);
}

#[test]
fn signed_small_and_exact_boundary_bytes_survive_preflight() {
    for large in [false, true] {
        let (evidence, expected_body, pae) = signed_fixture(large);
        let before = evidence.clone();
        let mut output = b"replace old output".to_vec();
        evidence.serialize_framed(&mut output).unwrap();
        let (prefix, length) = if large {
            ([0, 1, 0, 0], 65_540)
        } else {
            ([0, 0, 0, 0x9c], 160)
        };
        assert_eq!(&output[..4], &prefix);
        assert_eq!(output.len(), length);
        check_signed_wire(&evidence, &output, &expected_body, &pae);
        assert_eq!(evidence, before);
    }
}

#[test]
fn existing_empty_serialization_behavior_is_preserved() {
    let evidence = EvidenceObject {
        payload_type: String::new(),
        payload: Vec::new(),
        signatures: Vec::new(),
    };
    let mut output = Vec::with_capacity(137);
    output.extend_from_slice(b"existing output");
    let capacity = output.capacity();
    evidence.serialize_framed(&mut output).unwrap();
    assert_eq!(output, [0, 0, 0, 0]);
    assert_eq!(output.capacity(), capacity);
    // Existing receiver still rejects this empty frame; this is compatibility,
    // not valid evidence or a new zero-length ingress policy.
    assert!(matches!(
        FrameDecoder::default().read_evidence_object(&mut Cursor::new(output)),
        Err(kargus_obs::evidence::DecoderError::EmptyFrame)
    ));
}

fn plain_evidence(
    payload_len: usize,
    kind: String,
    key: String,
    signatures: usize,
) -> EvidenceObject {
    EvidenceObject {
        payload_type: kind,
        payload: vec![b'Z'; payload_len],
        signatures: (0..signatures)
            .map(|_| SignatureEntry {
                key_id: key.clone(),
                sig: vec![0x5a; 64],
            })
            .collect(),
    }
}

fn assert_rejected_resource(evidence: EvidenceObject, literal_body_bytes: usize) {
    assert_controls();
    assert_eq!(evidence.encoded_len(), literal_body_bytes);
    let before = evidence.clone();
    let mut output = Vec::with_capacity(211);
    output.extend_from_slice(b"BOUNDARY_SENTINEL");
    let sentinel = output.clone();
    let capacity = output.capacity();
    let (result, stats) = observe(|| black_box(&evidence).serialize_framed(black_box(&mut output)));
    assert!(
        matches!(result, Err(FramingError::FrameTooLarge(length)) if length == literal_body_bytes)
    );
    assert_eq!(output, sentinel);
    assert_eq!(output.capacity(), capacity);
    assert_eq!(evidence, before);
    println!("rejection body_bytes={literal_body_bytes} stats={stats:?}");
    assert_eq!(stats.failed, 0);
    assert_eq!(stats.oversized_requests, 0);
    valid_retry(&mut output);
    assert_eq!(evidence, before);
}

#[test]
fn payload_at_wire_ceiling_is_not_mistaken_for_envelope_size() {
    // type45 + payload(4+65536) + repeated-entry102 =65687.
    assert_rejected_resource(
        plain_evidence(65_536, KIND.to_string(), KEY_HINT.to_string(), 1),
        65_687,
    );
}

#[test]
fn utf8_metadata_is_counted_as_bytes_before_encoding() {
    let kind = "é".repeat(22);
    assert_eq!(kind.chars().count(), 22);
    assert_eq!(kind.len(), 44);
    // type46 + payload(4+65385) + repeated-entry102 =65537.
    assert_rejected_resource(
        plain_evidence(65_385, kind, KEY_HINT.to_string(), 1),
        65_537,
    );
}

#[test]
fn metadata_length_varint_transition_obeys_total_body_limit() {
    // type127 =>129, type128 =>131; payload(4+65301), signatures102.
    let exact = plain_evidence(65_301, "A".repeat(127), KEY_HINT.to_string(), 1);
    let before = exact.clone();
    let mut output = Vec::new();
    exact.serialize_framed(&mut output).unwrap();
    assert_eq!(&output[..4], &[0, 1, 0, 0]);
    assert_eq!(output.len(), 65_540);
    assert_eq!(&output[4..6], &[0x0a, 0x7f]);
    assert_eq!(exact, before);
    assert_rejected_resource(
        plain_evidence(65_301, "A".repeat(128), KEY_HINT.to_string(), 1),
        65_538,
    );
}

#[test]
fn key_metadata_and_nested_length_varints_obey_body_limit() {
    // key127 entry195, repeated-field198; key128 entry197, field200.
    // type45 + payload(4+65289) + field198 =65536; next key yields65538.
    let exact = plain_evidence(65_289, KIND.to_string(), "K".repeat(127), 1);
    let mut output = Vec::new();
    exact.serialize_framed(&mut output).unwrap();
    assert_eq!(&output[..4], &[0, 1, 0, 0]);
    assert_eq!(output.len(), 65_540);
    assert_rejected_resource(
        plain_evidence(65_289, KIND.to_string(), "K".repeat(128), 1),
        65_538,
    );
}

#[test]
fn repeated_signature_aggregate_uses_byte_ceiling_without_new_count_policy() {
    // type45 + payload9 + 641*102 =65436; 642*102 =>65538.
    let fitting = plain_evidence(7, KIND.to_string(), KEY_HINT.to_string(), 641);
    let before = fitting.clone();
    let mut output = Vec::new();
    fitting.serialize_framed(&mut output).unwrap();
    assert_eq!(&output[..4], &[0, 0, 0xff, 0x9c]);
    assert_eq!(output.len(), 65_440);
    assert_eq!(fitting, before);
    assert_rejected_resource(
        plain_evidence(7, KIND.to_string(), KEY_HINT.to_string(), 642),
        65_538,
    );
}

#[test]
fn payload_length_varint_transitions_preserve_literal_headers() {
    for (size, prefix, header, wire_len) in [
        (127, [0, 0, 1, 0x14], &b"\x12\x7f"[..], 280),
        (128, [0, 0, 1, 0x16], &b"\x12\x80\x01"[..], 282),
        (16_383, [0, 0, 0x40, 0x95], &b"\x12\xff\x7f"[..], 16_537),
        (16_384, [0, 0, 0x40, 0x97], &b"\x12\x80\x80\x01"[..], 16_539),
    ] {
        let evidence = plain_evidence(size, KIND.to_string(), KEY_HINT.to_string(), 1);
        let before = evidence.clone();
        let mut output = Vec::new();
        evidence.serialize_framed(&mut output).unwrap();
        assert_eq!(&output[..4], &prefix);
        assert_eq!(output.len(), wire_len);
        assert_eq!(&output[49..49 + header.len()], header);
        assert_eq!(evidence, before);
    }
}
