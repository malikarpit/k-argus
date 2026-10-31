# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F09 — Zero-Copy Ed25519 C-FFI Crate."""

import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from e2e.common.assertions import (
    assert_equal,
    assert_true,
)
from e2e.common.crypto_oracle import (
    Ed25519Oracle,
    FFI_OK,
    FFI_ERR_BUFFER_TOO_LARGE,
    FFI_ERR_INVALID_SIGNATURE,
)


def test_b09_buffer_size_boundary_65536_bytes():
    """B9.1: Total payload buffer exceeding 65,536 bytes returns FFI_ERR_BUFFER_TOO_LARGE (-6)."""
    priv, pub = Ed25519Oracle.generate_keypair()
    sig = b"\x00" * 64
    pae = b"DSSEv1 4 type 65530 "
    large_payload = b"X" * 65537
    res = Ed25519Oracle.verify_chunked(pub, sig, pae, large_payload)
    assert_equal(res, FFI_ERR_BUFFER_TOO_LARGE)


def test_b09_batch_size_zero_items():
    """B9.2: Batch verification with 0 items returns an empty result list without crashing."""
    results = Ed25519Oracle.verify_batch([])
    assert_equal(results, [])


def test_b09_batch_size_64_items():
    """B9.3: Batch size of 64 items verified cleanly."""
    priv, pub = Ed25519Oracle.generate_keypair()
    msg = b"batch_item"
    sig = Ed25519Oracle.sign(priv, msg)
    items = [(pub, msg, sig)] * 64
    results = Ed25519Oracle.verify_batch(items)
    assert_equal(len(results), 64)
    assert_true(all(r == FFI_OK for r in results))


def test_b09_all_zero_public_key():
    """B9.4: 32 zero bytes public key handled without panic."""
    zero_pub = b"\x00" * 32
    res = Ed25519Oracle.verify_chunked(zero_pub, b"\x00" * 64, b"DSSEv1 4 test 4 ", b"data")
    assert_equal(res, FFI_ERR_INVALID_SIGNATURE)


def test_b09_all_zero_signature():
    """B9.5: 64 zero bytes signature returns FFI_ERR_INVALID_SIGNATURE (-1)."""
    priv, pub = Ed25519Oracle.generate_keypair()
    zero_sig = b"\x00" * 64
    res = Ed25519Oracle.verify_chunked(pub, zero_sig, b"DSSEv1 4 test 4 ", b"data")
    assert_equal(res, FFI_ERR_INVALID_SIGNATURE)


def run_all_tests():
    test_b09_buffer_size_boundary_65536_bytes()
    test_b09_batch_size_zero_items()
    test_b09_batch_size_64_items()
    test_b09_all_zero_public_key()
    test_b09_all_zero_signature()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b09_crypto_ffi_boundary (5/5 tests)")
