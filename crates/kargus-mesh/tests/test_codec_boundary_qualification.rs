//! Memory-only public codec qualification. Empty-frame behavior is characterization
//! only: no accepted peer zero-body policy is asserted by this target.
use bytes::BytesMut;
use kargus_mesh::codec::{CodecError, MeshLengthPrefixedCodec};
use std::io;
use tokio_util::codec::{Decoder, Encoder};

fn eof_error() -> CodecError {
    // Exact pinned tokio-util0.7.20 Decoder default, not a new project error.
    io::Error::other("bytes remaining on stream").into()
}

#[test]
fn one_byte_literal_frame_preserves_exact_remainder() {
    let mut src = BytesMut::from(&b"\x00\x00\x00\x01\xa5TAIL"[..]);
    assert_eq!(
        MeshLengthPrefixedCodec.decode(&mut src).unwrap(),
        Some(vec![0xa5])
    );
    assert_eq!(&src[..], b"TAIL");
}

#[test]
fn exact_65536_body_and_following_frame_are_distinct() {
    let body = vec![0x42u8; 65_536];
    let mut src = BytesMut::from(&b"\x00\x01\x00\x00"[..]);
    src.extend_from_slice(&body);
    src.extend_from_slice(b"\x00\x00\x00\x01\x7e");
    assert_eq!(
        MeshLengthPrefixedCodec.decode(&mut src).unwrap(),
        Some(body)
    );
    assert_eq!(&src[..], b"\x00\x00\x00\x01\x7e");
    assert_eq!(
        MeshLengthPrefixedCodec.decode(&mut src).unwrap(),
        Some(vec![0x7e])
    );
    assert!(src.is_empty());
}

#[test]
fn all_header_and_selected_body_splits_preserve_bytes_until_complete() {
    let wire = b"\x00\x00\x00\x05abcde";
    for split in [0, 1, 2, 3, 4, 5, 6, 8] {
        let mut codec = MeshLengthPrefixedCodec;
        let mut src = BytesMut::from(&wire[..split]);
        assert_eq!(codec.decode(&mut src).unwrap(), None);
        assert_eq!(&src[..], &wire[..split]);
        // No assertion about internal capacity growth on accepted partial input.
        assert_eq!(codec.decode(&mut src).unwrap(), None);
        assert_eq!(&src[..], &wire[..split]);
        src.extend_from_slice(&wire[split..]);
        assert_eq!(codec.decode(&mut src).unwrap(), Some(b"abcde".to_vec()));
        assert!(src.is_empty());
    }
}

#[test]
fn maximum_body_splits_preserve_exact_frame() {
    let mut wire = b"\x00\x01\x00\x00".to_vec();
    wire.extend_from_slice(&vec![0x6cu8; 65_536]);
    for split in [4, 5, 32_772, 65_539] {
        let mut src = BytesMut::from(&wire[..split]);
        assert_eq!(MeshLengthPrefixedCodec.decode(&mut src).unwrap(), None);
        assert_eq!(&src[..], &wire[..split]);
        src.extend_from_slice(&wire[split..]);
        let body = MeshLengthPrefixedCodec.decode(&mut src).unwrap().unwrap();
        assert_eq!(&body[..], &wire[4..]);
        assert!(src.is_empty());
    }
}

#[test]
fn oversized_prefix_errors_preserve_entire_buffer_on_repeated_calls() {
    for (prefix, length) in [([0, 1, 0, 1], 65_537), ([0xff; 4], 4_294_967_295usize)] {
        for suffix in [&b""[..], &b"HOSTILE\x00\x00\x00\x01V"[..]] {
            let mut src = BytesMut::with_capacity(64);
            src.extend_from_slice(&prefix);
            src.extend_from_slice(suffix);
            let bytes = src.to_vec();
            let capacity = src.capacity();
            for _ in 0..2 {
                assert_eq!(
                    MeshLengthPrefixedCodec.decode(&mut src),
                    Err(CodecError::FrameExceedsCeiling(length))
                );
                assert_eq!(&src[..], &bytes);
                assert_eq!(src.capacity(), capacity);
            }
            assert_eq!(
                MeshLengthPrefixedCodec.decode_eof(&mut src),
                Err(CodecError::FrameExceedsCeiling(length))
            );
            assert_eq!(&src[..], &bytes);
            assert_eq!(src.capacity(), capacity);
            println!("oversize prefix={prefix:02x?} length={length} preserves bytes/capacity={capacity}; repeat decode/decode_eof error");
        }
    }
}

#[test]
fn coalesced_valid_then_hostile_preserves_hostile_suffix() {
    let mut src = BytesMut::from(&b"\x00\x00\x00\x01A\x00\x01\x00\x01BAD\x00\x00\x00\x01B"[..]);
    let mut codec = MeshLengthPrefixedCodec;
    assert_eq!(codec.decode(&mut src).unwrap(), Some(vec![b'A']));
    let suffix = b"\x00\x01\x00\x01BAD\x00\x00\x00\x01B";
    assert_eq!(&src[..], suffix);
    assert_eq!(
        codec.decode(&mut src),
        Err(CodecError::FrameExceedsCeiling(65_537))
    );
    assert_eq!(&src[..], suffix);
    // Do not discard a prefix or simulate resynchronization over an unowned tail.
}

#[test]
fn fresh_buffer_after_fatal_error_is_only_local_codec_isolation() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut bad = BytesMut::from(&b"\xff\xff\xff\xffUNOWNED"[..]);
    assert_eq!(
        codec.decode(&mut bad),
        Err(CodecError::FrameExceedsCeiling(4_294_967_295))
    );
    let mut fresh = BytesMut::from(&b"\x00\x00\x00\x01Q"[..]);
    assert_eq!(codec.decode(&mut fresh).unwrap(), Some(vec![b'Q']));
    assert_eq!(&bad[..], b"\xff\xff\xff\xffUNOWNED");
    let mut independent = BytesMut::from(&b"\x00\x00\x00\x01R"[..]);
    assert_eq!(
        MeshLengthPrefixedCodec::new()
            .decode(&mut independent)
            .unwrap(),
        Some(vec![b'R'])
    );
}

#[test]
fn eof_empty_input_is_clean_end() {
    let mut src = BytesMut::new();
    assert_eq!(MeshLengthPrefixedCodec.decode_eof(&mut src).unwrap(), None);
    assert_eq!(MeshLengthPrefixedCodec.decode_eof(&mut src).unwrap(), None);
}

#[test]
fn eof_truncated_headers_and_bodies_use_pinned_default_error() {
    for bytes in [
        &b"\x00"[..],
        &b"\x00\x00"[..],
        &b"\x00\x00\x00"[..],
        &b"\x00\x00\x00\x01"[..],
        &b"\x00\x00\x00\x03A"[..],
        &b"\x00\x00\x00\x03AB"[..],
    ] {
        let mut src = BytesMut::from(bytes);
        for _ in 0..2 {
            assert_eq!(
                MeshLengthPrefixedCodec.decode_eof(&mut src),
                Err(eof_error())
            );
            assert_eq!(&src[..], bytes);
        }
    }
}

#[test]
fn eof_emits_each_complete_frame_then_incomplete_tail_errors() {
    let mut src = BytesMut::from(&b"\x00\x00\x00\x01A\x00\x00\x00\x02BC\x00\x00"[..]);
    let mut codec = MeshLengthPrefixedCodec;
    assert_eq!(codec.decode_eof(&mut src).unwrap(), Some(vec![b'A']));
    assert_eq!(&src[..], b"\x00\x00\x00\x02BC\x00\x00");
    assert_eq!(codec.decode_eof(&mut src).unwrap(), Some(b"BC".to_vec()));
    assert_eq!(&src[..], b"\x00\x00");
    assert_eq!(codec.decode_eof(&mut src), Err(eof_error()));
    assert_eq!(&src[..], b"\x00\x00");
}

#[test]
fn eof_complete_frame_and_two_complete_frames_end_cleanly() {
    for bytes in [
        &b"\x00\x00\x00\x01A"[..],
        &b"\x00\x00\x00\x01A\x00\x00\x00\x01B"[..],
    ] {
        let mut src = BytesMut::from(bytes);
        assert_eq!(
            MeshLengthPrefixedCodec.decode_eof(&mut src).unwrap(),
            Some(vec![b'A'])
        );
        if !src.is_empty() {
            assert_eq!(&src[..], b"\x00\x00\x00\x01B");
            assert_eq!(
                MeshLengthPrefixedCodec.decode_eof(&mut src).unwrap(),
                Some(vec![b'B'])
            );
        }
        assert_eq!(MeshLengthPrefixedCodec.decode_eof(&mut src).unwrap(), None);
        assert!(src.is_empty());
    }
}

#[test]
fn encoder_appends_literal_one_and_exact_limit_frames_to_sentinel() {
    let mut one = BytesMut::from(&b"SENTINEL"[..]);
    MeshLengthPrefixedCodec
        .encode(vec![0xa5], &mut one)
        .unwrap();
    assert_eq!(&one[..], b"SENTINEL\x00\x00\x00\x01\xa5");
    let body = vec![0x42u8; 65_536];
    let mut maximum = BytesMut::from(&b"SENTINEL"[..]);
    MeshLengthPrefixedCodec
        .encode(body.clone(), &mut maximum)
        .unwrap();
    assert_eq!(&maximum[..12], b"SENTINEL\x00\x01\x00\x00");
    assert_eq!(&maximum[12..], &body);
    assert_eq!(maximum.len(), 65_548);
}

#[test]
fn encoder_overlimit_preserves_sentinel_capacity_then_valid_append_works() {
    let mut dst = BytesMut::with_capacity(97);
    dst.extend_from_slice(b"KEEP");
    let capacity = dst.capacity();
    assert_eq!(
        MeshLengthPrefixedCodec.encode(vec![0x5au8; 65_537], &mut dst),
        Err(CodecError::FrameExceedsCeiling(65_537))
    );
    assert_eq!(&dst[..], b"KEEP");
    assert_eq!(dst.capacity(), capacity);
    MeshLengthPrefixedCodec
        .encode(vec![b'V'], &mut dst)
        .unwrap();
    assert_eq!(&dst[..], b"KEEP\x00\x00\x00\x01V");
}

#[test]
fn characterize_zero_frame_without_asserting_peer_policy_approval() {
    let mut src = BytesMut::from(&b"\x00\x00\x00\x00\x00\x00\x00\x01V"[..]);
    let decoded = MeshLengthPrefixedCodec.decode(&mut src);
    println!(
        "CHARACTERIZATION ONLY zero decode={decoded:?}; remainder={:?}; peer policy UNRESOLVED",
        &src[..]
    );
    let mut eof_src = BytesMut::from(&b"\x00\x00\x00\x00"[..]);
    let eof = MeshLengthPrefixedCodec.decode_eof(&mut eof_src);
    println!(
        "CHARACTERIZATION ONLY zero EOF={eof:?}; remainder={:?}",
        &eof_src[..]
    );
    let mut dst = BytesMut::from(&b"KEEP"[..]);
    let result = MeshLengthPrefixedCodec.encode(Vec::new(), &mut dst);
    println!(
        "CHARACTERIZATION ONLY empty encode={result:?}; destination={:?}; NOT APPROVED policy",
        &dst[..]
    );
    // No rejection requirement can be inferred solely from current permissiveness.
}
