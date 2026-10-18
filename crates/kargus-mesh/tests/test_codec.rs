use bytes::{BufMut, BytesMut};
use kargus_mesh::codec::{CodecError, MeshLengthPrefixedCodec, MAX_FRAME_SIZE};
use tokio_util::codec::{Decoder, Encoder};

#[test]
fn test_codec_happy_path_roundtrip() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();

    let sample_payload = b"hello_kargus_mesh_world".to_vec();
    codec
        .encode(sample_payload.clone(), &mut buf)
        .expect("Encode must succeed");

    assert_eq!(buf.len(), 4 + sample_payload.len());
    let decoded = codec
        .decode(&mut buf)
        .expect("Decode must succeed")
        .expect("Item should be available");
    assert_eq!(decoded, sample_payload);
    assert_eq!(buf.len(), 0);
}

#[test]
fn test_codec_partial_frame_streaming() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();

    // 1. Incomplete length prefix (only 2 bytes)
    buf.put_slice(&[0x00, 0x00]);
    assert_eq!(codec.decode(&mut buf).unwrap(), None);

    // 2. Complete length prefix (length = 10), but zero payload bytes
    buf.put_slice(&[0x00, 0x0a]);
    assert_eq!(codec.decode(&mut buf).unwrap(), None);

    // 3. Partial payload (5 of 10 bytes)
    buf.put_slice(b"12345");
    assert_eq!(codec.decode(&mut buf).unwrap(), None);

    // 4. Remaining payload (last 5 bytes)
    buf.put_slice(b"67890");
    let decoded = codec.decode(&mut buf).unwrap().expect("Full frame decoded");
    assert_eq!(decoded, b"1234567890");
}

#[test]
fn test_codec_frame_ceiling_rejection_inv_e07() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();

    // Wire length header claims 65,537 bytes (> 64 KB ceiling)
    buf.put_u32((MAX_FRAME_SIZE + 1) as u32);
    buf.put_slice(&[0xaa; 100]);

    let res = codec.decode(&mut buf);
    assert_eq!(
        res,
        Err(CodecError::FrameExceedsCeiling(MAX_FRAME_SIZE + 1))
    );
}

#[test]
fn test_codec_exact_max_frame_size_accepted() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();

    let large_payload = vec![0x42; MAX_FRAME_SIZE];
    codec
        .encode(large_payload.clone(), &mut buf)
        .expect("Encode 64KB should succeed");

    let decoded = codec
        .decode(&mut buf)
        .unwrap()
        .expect("Decode 64KB should succeed");
    assert_eq!(decoded.len(), MAX_FRAME_SIZE);
}

#[test]
fn test_codec_encode_oversized_frame_rejected() {
    let mut codec = MeshLengthPrefixedCodec;
    let mut buf = BytesMut::new();

    let oversized = vec![0x99; MAX_FRAME_SIZE + 1];
    let res = codec.encode(oversized, &mut buf);
    assert_eq!(
        res,
        Err(CodecError::FrameExceedsCeiling(MAX_FRAME_SIZE + 1))
    );
}
