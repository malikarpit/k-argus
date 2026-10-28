//! Independent standard Base64 producer vectors from RFC 4648 section 10.
use kargus_obs::evidence::serde_bytes_base64::encode_b64;

#[test]
fn rfc4648_producer_vectors() {
    for (plain, encoded) in [
        ("", ""),
        ("f", "Zg=="),
        ("fo", "Zm8="),
        ("foo", "Zm9v"),
        ("foob", "Zm9vYg=="),
        ("fooba", "Zm9vYmE="),
        ("foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(encode_b64(plain.as_bytes()), encoded);
    }
}

// H06: public serde seams only; no files, sockets, subprocesses or runtime fixtures.
use kargus_obs::evidence::{EvidenceObject, EvidenceSigner, PaeEncoder, SignatureEntry};
use serde_json::json;

fn assert_rejected(vectors: &[&str]) {
    let mut accepted = Vec::new();
    for &encoded in vectors {
        for field in ["payload", "sig"] {
            let result = std::panic::catch_unwind(|| {
                if field == "payload" {
                    serde_json::from_value::<EvidenceObject>(json!({
                        "payloadType": "test", "payload": encoded, "signatures": []
                    }))
                    .map(|_| ())
                } else {
                    serde_json::from_value::<SignatureEntry>(json!({
                        "keyId": "test", "sig": encoded
                    }))
                    .map(|_| ())
                }
            });
            let result = result.expect("malformed Base64 must return an error without panic");
            match result {
                Ok(()) => accepted.push((field, encoded)),
                Err(error) => assert!(error.is_data(), "serde must propagate a data error"),
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted malformed fields: {accepted:?}"
    );
}

#[test]
fn rejects_malformed_middle_and_extra_padding() {
    assert_rejected(&[
        "=", "====", "=AAA", "A===", "A=AA", "AA=A", "Z=g=", "Zg=", "Zg===", "Zg======",
        "Zm9v====", "Zm9v=", "Zm8==",
    ]);
}

#[test]
fn rejects_data_after_padding() {
    assert_rejected(&["Zg==AAAA", "Zm8=AAAA", "Zg==!", "Zg==Zm8=", "Zg==\u{0000}"]);
}

#[test]
fn rejects_invalid_alphabet() {
    assert_rejected(&["!AAA", "AA?A", "AA.A", "AA\u{0000}A", "éAA", "ＡAAA"]);
}

#[test]
fn rejects_truncated_quartets_and_missing_padding() {
    assert_rejected(&["A", "Zg", "Zm8", "Zm9vA", "Zm9vZg", "Zm9vZm8"]);
}

#[test]
fn rejects_nonzero_unused_bits() {
    assert_rejected(&[
        "Zh==", "Zv==", "Zm9=", "Zm/=", "AB==", "AAB=", "__==", "___=",
    ]);
}

#[test]
fn rejects_whitespace_inside_base64_strings() {
    // RFC 4648 section 3.3: DSSE does not grant a MIME whitespace exception.
    assert_rejected(&[
        " ",
        "\r\n\t",
        " Zg==",
        "Zg== ",
        "Z g==",
        "Zm9v\r\n",
        "Zm\t9v",
        "Zm\u{000b}9v",
        "Zm\u{000c}9v",
        "Zg==\nAAAA",
        "Zg==\u{00a0}",
    ]);
}

#[test]
fn rejects_mixed_base64_alphabets() {
    assert_rejected(&["+__=", "-//="]);
}

#[test]
fn public_serde_decodes_fixed_vectors_for_both_byte_fields() {
    // RFC 4648 section 10 plus fixed binary vectors covering both DSSE alphabets.
    for (encoded, expected) in [
        ("", &b""[..]),
        ("Zg==", &b"f"[..]),
        ("Zm8=", &b"fo"[..]),
        ("Zm9v", &b"foo"[..]),
        ("Zm9vYg==", &b"foob"[..]),
        ("Zm9vYmE=", &b"fooba"[..]),
        ("Zm9vYmFy", &b"foobar"[..]),
        ("AA==", &[0][..]),
        ("AAE=", &[0, 1][..]),
        ("+w==", &[251][..]),
        ("-w==", &[251][..]),
        ("//8=", &[255, 255][..]),
        ("__8=", &[255, 255][..]),
        ("+///", &[251, 255, 255][..]),
        ("-___", &[251, 255, 255][..]),
    ] {
        // JSON formatting whitespace is independent of whitespace inside encoded strings.
        let wire = format!(
            "{{\n \"payloadType\":\"test\", \"payload\":\"{encoded}\", \
             \"signatures\":[{{\"keyId\":\"test\",\"sig\":\"{encoded}\"}}]\n}}"
        );
        let envelope: EvidenceObject = serde_json::from_str(&wire).unwrap();
        assert_eq!(envelope.payload, expected, "payload {encoded}");
        assert_eq!(envelope.signatures[0].sig, expected, "sig {encoded}");
    }
}

#[test]
fn public_serde_rejects_non_string_byte_fields_without_panic() {
    for value in [json!(null), json!(12), json!([]), json!({})] {
        let payload = std::panic::catch_unwind(|| {
            serde_json::from_value::<EvidenceObject>(json!({
                "payloadType": "test", "payload": value, "signatures": []
            }))
        });
        assert!(payload.unwrap().is_err());
        let signature = std::panic::catch_unwind(|| {
            serde_json::from_value::<SignatureEntry>(json!({"keyId": "test", "sig": value}))
        });
        assert!(signature.unwrap().is_err());
    }
}

#[test]
fn signed_dsse_roundtrips_preserve_fixed_bytes_pae_and_verification() {
    let payload_type = "http://example.com/HelloWorld";
    // Public synthetic test seed, never a production credential. Fixed signatures were
    // independently computed with Python cryptography/OpenSSL over the literal PAE.
    let signer = EvidenceSigner::from_bytes(&[0x12; 32]);
    for (payload, encoded, expected_pae, signature) in [
        (
            &b""[..],
            "",
            &b"DSSEv1 29 http://example.com/HelloWorld 0 "[..],
            "RTv2tUAFD5uleTw2kcTQgnjRg8juWovCFe4boLP8S6amQpKg4oMdFbNrKzZX3cuzDPETWrVwmuMEQ4osjT13Dg==",
        ),
        (
            &b"\x00\xff\x80foo"[..],
            "AP+AZm9v",
            &b"DSSEv1 29 http://example.com/HelloWorld 6 \x00\xff\x80foo"[..],
            "BXU5nxuugh17gRQjOnyXGoVINzMNDIg1AMeQjLahMHFuV2cJxM0HWpNH3TElBFpz3Sz9YqstBuw19HZRSkYzCw==",
        ),
    ] {
        let wire = json!({
            "payloadType": payload_type, "payload": encoded,
            "signatures": [{"keyId": signer.key_id(), "sig": signature}]
        });
        let original: EvidenceObject = serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(original.payload, payload);
        assert_eq!(PaeEncoder::encode_to_vec(payload_type, payload), expected_pae);
        original.verify_signature(signer.verifying_key()).unwrap();
        assert_eq!(
            EvidenceObject::create_signed(&signer, payload_type, payload.to_vec()),
            original
        );
        assert_eq!(serde_json::to_value(&original).unwrap(), wire);
        let roundtrip: EvidenceObject =
            serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
        assert_eq!(roundtrip, original);
        roundtrip.verify_signature(signer.verifying_key()).unwrap();
        let mut url_wire = wire;
        url_wire["payload"] = json!(encoded.replace('+', "-").replace('/', "_"));
        url_wire["signatures"][0]["sig"] = json!(signature.replace('+', "-").replace('/', "_"));
        let url: EvidenceObject = serde_json::from_value(url_wire).unwrap();
        assert_eq!(url, original);
        url.verify_signature(signer.verifying_key()).unwrap();
        let mut tampered = roundtrip;
        tampered.payload.push(0);
        assert!(tampered.verify_signature(signer.verifying_key()).is_err());
        tampered = original;
        tampered.signatures[0].sig[0] ^= 1;
        assert!(tampered.verify_signature(signer.verifying_key()).is_err());
    }
}
