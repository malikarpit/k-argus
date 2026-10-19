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
