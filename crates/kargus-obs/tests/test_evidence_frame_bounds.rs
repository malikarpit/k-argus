//! Evidence-family body bounds at the public reader; memory-only fixtures.
use kargus_obs::evidence::{DecoderError, FrameDecoder};
use std::io::{self, Read};

struct PoisonBodyReader {
    prefix: [u8; 4],
    header_bytes: usize,
    body_calls: usize,
    body_requested: usize,
}

impl PoisonBodyReader {
    fn new(prefix: [u8; 4]) -> Self {
        Self {
            prefix,
            header_bytes: 0,
            body_calls: 0,
            body_requested: 0,
        }
    }
}

impl Read for PoisonBodyReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() {
            return Ok(0);
        }
        if self.header_bytes < 4 {
            let count = out.len().min(4 - self.header_bytes);
            out[..count]
                .copy_from_slice(&self.prefix[self.header_bytes..self.header_bytes + count]);
            self.header_bytes += count;
            return Ok(count);
        }
        self.body_calls += 1;
        self.body_requested += out.len();
        Err(io::Error::other("POISON_BODY_READ"))
    }
}

#[test]
fn evidence_family_limit_rejects_before_body_read_under_large_generic_configuration() {
    let mut reader = PoisonBodyReader::new([0x00, 0x01, 0x00, 0x01]);
    let result = FrameDecoder::new(1_048_576).read_evidence_object(&mut reader);
    assert!(
        matches!(result, Err(DecoderError::FrameTooLarge(65_537, 65_536))),
        "result={result:?}; header_bytes={}; body_calls={}; body_requested={}",
        reader.header_bytes,
        reader.body_calls,
        reader.body_requested
    );
    assert_eq!(reader.header_bytes, 4);
    assert_eq!(reader.body_calls, 0);
    assert_eq!(reader.body_requested, 0);
}

use kargus_obs::evidence::{EvidenceObject, EvidenceSigner, PaeEncoder, SignatureEntry};
use prost::Message;
use sha2::{Digest, Sha256};
use std::io::Cursor;

fn assert_no_body(reader: &PoisonBodyReader) {
    assert_eq!(
        (
            reader.header_bytes,
            reader.body_calls,
            reader.body_requested
        ),
        (4, 0, 0)
    );
}

#[test]
fn zero_evidence_body_rejects_without_body_read() {
    let mut reader = PoisonBodyReader::new([0, 0, 0, 0]);
    assert!(matches!(
        FrameDecoder::new(1_048_576).read_evidence_object(&mut reader),
        Err(DecoderError::EmptyFrame)
    ));
    assert_no_body(&reader);
}

#[test]
fn larger_and_maximum_prefixes_reject_at_evidence_family_limit() {
    for (prefix, declared) in [
        ([0x00, 0x10, 0x00, 0x00], 1_048_576),
        ([0x00, 0x10, 0x00, 0x01], 1_048_577),
        ([0xff, 0xff, 0xff, 0xff], 4_294_967_295usize),
    ] {
        let mut reader = PoisonBodyReader::new(prefix);
        match FrameDecoder::new(1_048_576).read_evidence_object(&mut reader) {
            Err(DecoderError::FrameTooLarge(length, ceiling)) => {
                assert_eq!((length, ceiling), (declared, 65_536))
            }
            other => panic!("wrong prefix rejection: {other:?}"),
        }
        assert_no_body(&reader);
    }
}

#[test]
fn stricter_configured_evidence_limit_is_retained() {
    let mut reader = PoisonBodyReader::new([0x00, 0x00, 0x04, 0x01]);
    assert!(matches!(
        FrameDecoder::new(1_024).read_evidence_object(&mut reader),
        Err(DecoderError::FrameTooLarge(1_025, 1_024))
    ));
    assert_no_body(&reader);
}

#[test]
fn zero_configured_maximum_is_not_relaxed() {
    let mut reader = PoisonBodyReader::new([0, 0, 0, 1]);
    assert!(matches!(
        FrameDecoder::new(0).read_evidence_object(&mut reader),
        Err(DecoderError::FrameTooLarge(1, 0))
    ));
    assert_no_body(&reader);
}

#[test]
fn truncated_prefixes_preserve_io_unexpected_eof() {
    for prefix in [
        &b""[..],
        &b"\x00"[..],
        &b"\x00\x01"[..],
        &b"\x00\x01\x00"[..],
    ] {
        let result = FrameDecoder::default().read_evidence_object(&mut Cursor::new(prefix));
        assert!(
            matches!(result, Err(DecoderError::Io(ref e)) if e.kind() == io::ErrorKind::UnexpectedEof)
        );
    }
}

#[test]
fn truncated_bodies_preserve_body_unexpected_eof() {
    for wire in [
        &b"\x00\x00\x00\x03"[..],
        &b"\x00\x00\x00\x03\x00"[..],
        &b"\x00\x00\x00\x03\x00\x01"[..],
    ] {
        assert!(matches!(
            FrameDecoder::default().read_evidence_object(&mut Cursor::new(wire)),
            Err(DecoderError::UnexpectedEof)
        ));
    }
}

#[test]
fn malformed_protobuf_returns_decode_errors_without_panic() {
    for wire in [
        &b"\x00\x00\x00\x01\x0f"[..],             // invalid wire type
        &b"\x00\x00\x00\x02\x0a\x80"[..],         // incomplete field-length varint
        &b"\x00\x00\x00\x03\x0a\x01\xff"[..],     // invalid UTF-8 payload_type
        &b"\x00\x00\x00\x04\x12\x05\x00\x00"[..], // declared field exceeds body
    ] {
        let result = std::panic::catch_unwind(|| {
            FrameDecoder::default().read_evidence_object(&mut Cursor::new(wire))
        });
        assert!(matches!(
            result.expect("malformed input must return an error"),
            Err(DecoderError::ProtobufDecode(_))
        ));
    }
}

#[test]
fn allowed_body_io_error_propagates_unchanged() {
    let mut reader = PoisonBodyReader::new([0, 0, 0, 1]);
    match FrameDecoder::default().read_evidence_object(&mut reader) {
        Err(DecoderError::Io(e)) => {
            assert_eq!(e.kind(), io::ErrorKind::Other);
            assert_eq!(e.to_string(), "POISON_BODY_READ");
        }
        other => panic!("wrong I/O error: {other:?}"),
    }
    assert_eq!(
        (
            reader.header_bytes,
            reader.body_calls,
            reader.body_requested
        ),
        (4, 1, 1)
    );
}

// Independent fixture signatures and wire hashes: task-local Python cryptography/
// OpenSSL oracle over literal PAE and field bytes. No fixture files are read here.
const PAYLOAD_TYPE: &str = "application/vnd.kargus.observation.v1+proto";
const KEY_HINT: &str = "0123456789abcdef0123456789abcdef";

fn literal_bytes<const N: usize>(hex: &str) -> [u8; N] {
    assert_eq!(hex.len(), N * 2);
    std::array::from_fn(|i| u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).unwrap())
}

fn signed_fixture(large: bool) -> (Vec<u8>, EvidenceObject, Vec<u8>) {
    let (payload_len, payload_header, signature, body_len, expected_hash, pae_prefix) = if large {
        (65_385, &b"\x12\xe9\xfe\x03"[..], "987379a41ad4903c7c06a994c21631ef08a49d86c935dbc00e239e05184f4b0832666de7c36ea50bd00ee34f41576efead56128c4f0d168ba34ee9b3313cb30a", 65_536, "7e4bc64706ff26e2c49b666557c0700277df62f96b1a8eb419866f88026357f3", &b"DSSEv1 43 application/vnd.kargus.observation.v1+proto 65385 "[..])
    } else {
        (7, &b"\x12\x07"[..], "99e8300a5052ff230436fa90174d0167afdd6bc1a2eb97596a45a3c705f2c06877ac106d49da9a29e53e1e72ce678334b542a72aa3e86ffa60a5dbedfc73bf03", 156, "9ca0a2dd738bb368aed91174b5f92f375210140b42b935a4e5a40288a42f7447", &b"DSSEv1 43 application/vnd.kargus.observation.v1+proto 7 "[..])
    };
    let payload = vec![b'Z'; payload_len];
    let sig = literal_bytes::<64>(signature).to_vec();
    // Large-body accounting: (1+1+43) + (1+3+65_385) + (1+1+100) = 65_536.
    // Entry accounting: (1+1+32) + (1+1+64) = 100. No unknown-field padding.
    let mut body = b"\x0a\x2b".to_vec();
    body.extend_from_slice(PAYLOAD_TYPE.as_bytes());
    body.extend_from_slice(payload_header);
    body.extend_from_slice(&payload);
    body.extend_from_slice(b"\x1a\x64\x0a\x20");
    body.extend_from_slice(KEY_HINT.as_bytes());
    body.extend_from_slice(b"\x12\x40");
    body.extend_from_slice(&sig);
    assert_eq!(body.len(), body_len);
    assert_eq!(format!("{:x}", Sha256::digest(&body)), expected_hash);
    let expected = EvidenceObject {
        payload_type: PAYLOAD_TYPE.to_string(),
        payload,
        signatures: vec![SignatureEntry {
            key_id: KEY_HINT.to_string(),
            sig,
        }],
    };
    assert_eq!(expected.encoded_len(), body_len); // corroboration, not the length oracle
    assert_eq!(expected.encode_to_vec(), body);
    let mut pae = pae_prefix.to_vec();
    pae.extend_from_slice(&expected.payload);
    (body, expected, pae)
}

fn assert_signed_bytes(actual: &EvidenceObject, expected: &EvidenceObject, pae: &[u8]) {
    assert_eq!(actual, expected);
    assert_eq!(
        PaeEncoder::encode_to_vec(&actual.payload_type, &actual.payload),
        pae
    );
    // Public synthetic seed, never a production key. The fixture key ID is a hint.
    let signer = EvidenceSigner::from_bytes(&[0x12; 32]);
    assert_eq!(
        *signer.verifying_key().as_bytes(),
        literal_bytes::<32>("204040e364c10f2bec9c1fe500a1cd4c247c89d650a01ed7e82caba867877c21")
    );
    actual.verify_signature(signer.verifying_key()).unwrap();
}

#[test]
fn signed_body_at_exact_family_boundary_survives_default_and_larger_configuration() {
    let (body, expected, pae) = signed_fixture(true);
    let mut wire = vec![0x00, 0x01, 0x00, 0x00];
    wire.extend_from_slice(&body);
    assert_eq!(wire.len(), 65_540);
    for decoder in [FrameDecoder::default(), FrameDecoder::new(1_048_576)] {
        let mut reader = Cursor::new(&wire);
        let actual = decoder.read_evidence_object(&mut reader).unwrap();
        assert_eq!(reader.position(), 65_540);
        assert_signed_bytes(&actual, &expected, &pae);
        let signer = EvidenceSigner::from_bytes(&[0x12; 32]);
        let mut tampered = actual.clone();
        tampered.payload[0] ^= 1;
        assert!(tampered.verify_signature(signer.verifying_key()).is_err());
        tampered = actual;
        tampered.signatures[0].sig[0] ^= 1;
        assert!(tampered.verify_signature(signer.verifying_key()).is_err());
    }
}

#[test]
fn smaller_signed_body_survives_stricter_configuration() {
    let (body, expected, pae) = signed_fixture(false);
    let mut wire = vec![0x00, 0x00, 0x00, 0x9c];
    wire.extend_from_slice(&body);
    for decoder in [FrameDecoder::new(156), FrameDecoder::new(1_024)] {
        let actual = decoder
            .read_evidence_object(&mut Cursor::new(&wire))
            .unwrap();
        assert_signed_bytes(&actual, &expected, &pae);
    }
    let mut reader = PoisonBodyReader::new([0, 0, 0, 0x9c]);
    assert!(matches!(
        FrameDecoder::new(155).read_evidence_object(&mut reader),
        Err(DecoderError::FrameTooLarge(156, 155))
    ));
    assert_no_body(&reader);
}

struct ShortInterruptedReader {
    inner: Cursor<Vec<u8>>,
    interrupt_at: u64,
    interrupted: bool,
}

impl Read for ShortInterruptedReader {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if !self.interrupted && self.inner.position() == self.interrupt_at {
            self.interrupted = true;
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let count = out.len().min(1);
        self.inner.read(&mut out[..count])
    }
}

#[test]
fn short_reads_and_interrupted_header_or_body_preserve_signed_bytes() {
    let (body, expected, pae) = signed_fixture(false);
    for interrupt_at in [0, 4] {
        let mut wire = vec![0, 0, 0, 0x9c];
        wire.extend_from_slice(&body);
        let mut reader = ShortInterruptedReader {
            inner: Cursor::new(wire),
            interrupt_at,
            interrupted: false,
        };
        let actual = FrameDecoder::default()
            .read_evidence_object(&mut reader)
            .unwrap();
        assert!(reader.interrupted);
        assert_eq!(reader.inner.position(), 160);
        assert_signed_bytes(&actual, &expected, &pae);
    }
}

#[test]
fn coalesced_frames_are_consumed_one_at_a_time() {
    let (body, expected, pae) = signed_fixture(false);
    let mut wire = vec![0, 0, 0, 0x9c];
    wire.extend_from_slice(&body);
    wire.extend_from_slice(&[0, 0, 0, 0x9c]);
    wire.extend_from_slice(&body);
    let mut reader = Cursor::new(wire);
    for expected_position in [160, 320] {
        let actual = FrameDecoder::default()
            .read_evidence_object(&mut reader)
            .unwrap();
        assert_eq!(reader.position(), expected_position);
        assert_signed_bytes(&actual, &expected, &pae);
    }
    assert!(
        matches!(FrameDecoder::default().read_evidence_object(&mut reader), Err(DecoderError::Io(ref e)) if e.kind()==io::ErrorKind::UnexpectedEof)
    );
}

#[test]
fn generic_reader_still_accepts_65537_byte_raw_body() {
    let body = vec![0x5a; 65_537];
    let mut wire = vec![0x00, 0x01, 0x00, 0x01];
    wire.extend_from_slice(&body);
    let mut reader = Cursor::new(wire);
    assert_eq!(
        FrameDecoder::new(1_048_576)
            .read_frame(&mut reader)
            .unwrap(),
        body
    );
    assert_eq!(reader.position(), 65_541);
}

#[test]
fn generic_constructor_hard_clamp_and_default_ceiling_are_unchanged() {
    let mut hard = PoisonBodyReader::new([0x00, 0x10, 0x00, 0x01]);
    assert!(matches!(
        FrameDecoder::new(usize::MAX).read_frame(&mut hard),
        Err(DecoderError::FrameTooLarge(1_048_577, 1_048_576))
    ));
    assert_no_body(&hard);
    let mut default = PoisonBodyReader::new([0x00, 0x01, 0x00, 0x01]);
    assert!(matches!(
        FrameDecoder::default().read_frame(&mut default),
        Err(DecoderError::FrameTooLarge(65_537, 65_536))
    ));
    assert_no_body(&default);
}
