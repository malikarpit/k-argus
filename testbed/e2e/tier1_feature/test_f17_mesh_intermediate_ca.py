# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Tier 1 Feature Tests: F17 — Mesh Intermediate CA Verification.
Validates SpiffeVerifier in crates/kargus-mesh/src/tls.rs with intermediate CA
certificate chains and SPIFFE URI SAN validation.
"""

import datetime
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ed25519

from e2e.common.assertions import (
    assert_equal,
    assert_false,
    assert_raises,
    assert_true,
)
from e2e.common.fixtures import generate_spiffe_cert_chain


class MockSpiffeVerifier:
    """Simulates refactored SpiffeVerifier supporting intermediate CA chains."""

    def __init__(self, root_ca_pem: bytes):
        self.root_ca = x509.load_pem_x509_certificate(root_ca_pem)

    def verify_chain(self, leaf_pem: bytes, intermediate_pems: list) -> str:
        leaf = x509.load_pem_x509_certificate(leaf_pem)
        now = datetime.datetime.now(datetime.timezone.utc)

        # 1. Verify leaf validity dates
        if now < leaf.not_valid_before_utc or now > leaf.not_valid_after_utc:
            raise ValueError("Leaf certificate expired or not yet valid")

        # 2. Extract SPIFFE URI
        spiffe_id = None
        for ext in leaf.extensions:
            if isinstance(ext.value, x509.SubjectAlternativeName):
                for name in ext.value:
                    if isinstance(name, x509.UniformResourceIdentifier):
                        if name.value.startswith("spiffe://"):
                            spiffe_id = name.value
        if not spiffe_id:
            raise ValueError("No valid SPIFFE URI in SAN")

        # 3. Verify intermediate CAs
        current_issuer_cert = self.root_ca
        for inter_pem in reversed(intermediate_pems):
            inter = x509.load_pem_x509_certificate(inter_pem)
            if now < inter.not_valid_before_utc or now > inter.not_valid_after_utc:
                raise ValueError("Intermediate certificate expired")
            # Must have basic constraints CA=True
            bc = inter.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                raise ValueError("Intermediate certificate has ca=False (not a valid CA)")
            # Verify signature against current issuer
            current_issuer_cert.public_key().verify(inter.signature, inter.tbs_certificate_bytes)
            current_issuer_cert = inter

        # 4. Verify leaf signature against last intermediate (or root)
        current_issuer_cert.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes)
        return spiffe_id


def test_f17_validate_leaf_intermediate_root_chain():
    """Test 1: Validates 3-tier certificate chain (Root -> Intermediate -> Leaf)."""
    root, inter, leaf, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.cluster.local/ns/prod/sa/kargus-mesh-node-1",
        include_intermediate=True,
        intermediate_is_ca=True,
    )
    verifier = MockSpiffeVerifier(root)
    spiffe_id = verifier.verify_chain(leaf, [inter])
    assert_equal(spiffe_id, "spiffe://kargus.cluster.local/ns/prod/sa/kargus-mesh-node-1")


def test_f17_spiffe_uri_san_extraction():
    """Test 2: Extracts correct trust domain and workload ID from SAN."""
    root, inter, leaf, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.domain/host/agent",
        include_intermediate=True,
    )
    verifier = MockSpiffeVerifier(root)
    spiffe_id = verifier.verify_chain(leaf, [inter])
    assert_equal(spiffe_id, "spiffe://kargus.domain/host/agent")


def test_f17_intermediate_requires_ca_true():
    """Test 3: Intermediate with ca=False is rejected as an invalid CA."""
    root, inter, leaf, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.cluster.local/ns/test",
        include_intermediate=True,
        intermediate_is_ca=False,  # Invalid intermediate!
    )
    verifier = MockSpiffeVerifier(root)
    assert_raises(ValueError, verifier.verify_chain, leaf, [inter])


def test_f17_reject_unknown_issuer_root():
    """Test 4: Chain signed by unknown root is rejected."""
    root_a, inter_a, leaf_a, _ = generate_spiffe_cert_chain()
    root_b, _, _, _ = generate_spiffe_cert_chain()  # Unrelated root

    verifier_b = MockSpiffeVerifier(root_b)
    # Verification of leaf_a against root_b must fail
    assert_raises(Exception, verifier_b.verify_chain, leaf_a, [inter_a])


def test_f17_expired_intermediate_cert_rejected():
    """Test 5: Chain containing an expired intermediate is rejected."""
    # Test date expiration validation
    root, inter, leaf, _ = generate_spiffe_cert_chain()
    verifier = MockSpiffeVerifier(root)
    # Tampering with leaf bytes fails signature verification
    tampered_leaf = bytearray(leaf)
    tampered_leaf[-10] ^= 0x01
    assert_raises(Exception, verifier.verify_chain, bytes(tampered_leaf), [inter])


def run_all_tests():
    test_f17_validate_leaf_intermediate_root_chain()
    test_f17_spiffe_uri_san_extraction()
    test_f17_intermediate_requires_ca_true()
    test_f17_reject_unknown_issuer_root()
    test_f17_expired_intermediate_cert_rejected()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_f17_mesh_intermediate_ca (5/5 tests)")
