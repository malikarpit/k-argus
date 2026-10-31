# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F09 — Zero-Copy Ed25519 C-FFI Crate.
Validates pure Ed25519 C-ABI interface contracts: key lifecycle, chunked DSSE
streaming verification, return codes, and batch verification.
"""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_not_equal,
    assert_true,
)
from e2e.common.crypto_oracle import (
    Ed25519Oracle,
    format_dsse_pae,
    FFI_OK,
    FFI_ERR_INVALID_SIGNATURE,
    FFI_ERR_MALFORMED_PUBLIC_KEY,
    FFI_ERR_MALFORMED_SIGNATURE,
    FFI_ERR_NULL_POINTER,
    FFI_ERR_MALFORMED_PAE,
    FFI_ERR_BUFFER_TOO_LARGE,
)


def test_f09_verifying_key_lifecycle():
    """Test 1: Keypair generation and public verifying key byte format (32 bytes)."""
    priv, pub = Ed25519Oracle.generate_keypair()
    assert_equal(len(priv), 32)
    assert_equal(len(pub), 32)


def test_f09_verify_dsse_chunked_valid():
    """Test 2: Valid chunked PAE prefix and payload verification returns FFI_OK (0)."""
    priv, pub = Ed25519Oracle.generate_keypair()
    payload_type = "application/vnd.kargus.evidence.v1+proto"
    payload = b'{"event":"exec","binary":"/usr/bin/python3"}'
    pae_prefix = f"DSSEv1 {len(payload_type)} {payload_type} {len(payload)} ".encode("utf-8")
    full_message = pae_prefix + payload

    sig = Ed25519Oracle.sign(priv, full_message)
    res = Ed25519Oracle.verify_chunked(pub, sig, pae_prefix, payload)
    assert_equal(res, FFI_OK, "Valid signature must return FFI_OK (0)")


def test_f09_verify_dsse_chunked_invalid_sig():
    """Test 3: Corrupted or tampered signature returns FFI_ERR_INVALID_SIGNATURE (-1)."""
    priv, pub = Ed25519Oracle.generate_keypair()
    payload = b"payload_content"
    pae_prefix = b"DSSEv1 10 dummy_type 15 "
    sig = Ed25519Oracle.sign(priv, pae_prefix + payload)

    # Corrupt last byte of signature
    tampered_sig = bytearray(sig)
    tampered_sig[-1] ^= 0x01
    res = Ed25519Oracle.verify_chunked(pub, bytes(tampered_sig), pae_prefix, payload)
    assert_equal(res, FFI_ERR_INVALID_SIGNATURE, "Tampered signature must return -1")


def test_f09_verify_dsse_chunked_null_and_malformed():
    """Test 4: Null pointers and malformed lengths map to exact C-ABI error codes."""
    priv, pub = Ed25519Oracle.generate_keypair()
    sig = b"\x00" * 64
    pae = b"DSSEv1 4 type 4 "
    pay = b"test"

    # Null pointer
    assert_equal(Ed25519Oracle.verify_chunked(None, sig, pae, pay), FFI_ERR_NULL_POINTER)
    # Malformed public key (31 bytes instead of 32)
    assert_equal(Ed25519Oracle.verify_chunked(b"\x00" * 31, sig, pae, pay), FFI_ERR_MALFORMED_PUBLIC_KEY)
    # Malformed signature (63 bytes instead of 64)
    assert_equal(Ed25519Oracle.verify_chunked(pub, b"\x00" * 63, pae, pay), FFI_ERR_MALFORMED_SIGNATURE)
    # Malformed PAE prefix (missing DSSEv1 tag)
    assert_equal(Ed25519Oracle.verify_chunked(pub, sig, b"INVALID_PAE ", pay), FFI_ERR_MALFORMED_PAE)


def test_f09_verify_dsse_batch_multiple():
    """Test 5: Batch verification handles multiple items returning individual status codes."""
    priv1, pub1 = Ed25519Oracle.generate_keypair()
    priv2, pub2 = Ed25519Oracle.generate_keypair()

    msg1, msg2 = b"message_1", b"message_2"
    sig1 = Ed25519Oracle.sign(priv1, msg1)
    sig2 = Ed25519Oracle.sign(priv2, msg2)

    # Item 1 valid, Item 2 valid, Item 3 invalid signature
    items = [
        (pub1, msg1, sig1),
        (pub2, msg2, sig2),
        (pub1, msg1, sig2),  # Mismatched signature
    ]
    results = Ed25519Oracle.verify_batch(items)
    assert_equal(results, [FFI_OK, FFI_OK, FFI_ERR_INVALID_SIGNATURE])


def run_all_tests():
    test_f09_verifying_key_lifecycle()
    test_f09_verify_dsse_chunked_valid()
    test_f09_verify_dsse_chunked_invalid_sig()
    test_f09_verify_dsse_chunked_null_and_malformed()
    test_f09_verify_dsse_batch_multiple()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f09_crypto_c_ffi (5/5 tests)")
