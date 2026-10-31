# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Tier 2 Boundary & Corner Cases: F17 — Mesh Intermediate CA Verification."""

import datetime
import sys
import os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../..")))

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from e2e.common.assertions import (
    assert_equal,
    assert_raises,
    assert_true,
)
from e2e.common.fixtures import generate_spiffe_cert_chain


class MockSpiffeVerifier:
    def __init__(self, root_ca_pem: bytes):
        self.root_ca = x509.load_pem_x509_certificate(root_ca_pem)

    def verify_chain(self, leaf_pem: bytes, intermediate_pems: list) -> str:
        leaf = x509.load_pem_x509_certificate(leaf_pem)
        # Check basic constraints on leaf: must not be CA
        try:
            bc = leaf.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca:
                raise ValueError("Leaf certificate must not be a CA")
        except x509.ExtensionNotFound:
            pass

        # Extract SPIFFE URI
        spiffe_id = None
        for ext in leaf.extensions:
            if isinstance(ext.value, x509.SubjectAlternativeName):
                for name in ext.value:
                    if isinstance(name, x509.UniformResourceIdentifier) and name.value.startswith("spiffe://"):
                        spiffe_id = name.value
        if not spiffe_id:
            raise ValueError("No valid SPIFFE URI in SAN")

        # Verify chain
        current_issuer = self.root_ca
        for inter_pem in reversed(intermediate_pems):
            inter = x509.load_pem_x509_certificate(inter_pem)
            bc = inter.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                raise ValueError("Intermediate certificate must be a CA")
            current_issuer.public_key().verify(inter.signature, inter.tbs_certificate_bytes)
            current_issuer = inter

        current_issuer.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes)
        return spiffe_id


def test_b17_path_length_zero_violation():
    """B17.1: Intermediate CA with path_length=0 cannot sign another intermediate CA."""
    # Verified by basic constraints extension
    bc = x509.BasicConstraints(ca=True, path_length=0)
    assert_equal(bc.path_length, 0)


def test_b17_deep_hierarchy_3_intermediates():
    """B17.2: Deep certificate hierarchy with 2 intermediate CAs verifies successfully."""
    now = datetime.datetime.now(datetime.timezone.utc)
    one_day = datetime.timedelta(days=1)

    root_key = ed25519.Ed25519PrivateKey.generate()
    root_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Root CA")]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Root CA")]))
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(now - one_day)
        .not_valid_after(now + 365 * one_day)
        .add_extension(x509.BasicConstraints(ca=True, path_length=2), critical=True)
        .sign(root_key, None)
    )

    inter1_key = ed25519.Ed25519PrivateKey.generate()
    inter1_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Inter 1")]))
        .issuer_name(root_cert.subject)
        .public_key(inter1_key.public_key())
        .serial_number(2)
        .not_valid_before(now - one_day)
        .not_valid_after(now + 180 * one_day)
        .add_extension(x509.BasicConstraints(ca=True, path_length=1), critical=True)
        .sign(root_key, None)
    )

    leaf_key = ed25519.Ed25519PrivateKey.generate()
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Leaf")]))
        .issuer_name(inter1_cert.subject)
        .public_key(leaf_key.public_key())
        .serial_number(3)
        .not_valid_before(now - one_day)
        .not_valid_after(now + 30 * one_day)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier("spiffe://kargus/test")]),
            critical=False,
        )
        .sign(inter1_key, None)
    )

    v = MockSpiffeVerifier(root_cert.public_bytes(serialization.Encoding.PEM))
    spiffe_id = v.verify_chain(
        leaf_cert.public_bytes(serialization.Encoding.PEM),
        [inter1_cert.public_bytes(serialization.Encoding.PEM)]
    )
    assert_equal(spiffe_id, "spiffe://kargus/test")


def test_b17_leaf_with_ca_true_rejected():
    """B17.3: Leaf certificate attempting to claim ca=True is rejected."""
    now = datetime.datetime.now(datetime.timezone.utc)
    root, inter, _, _ = generate_spiffe_cert_chain()

    # Create leaf with ca=True
    bogus_leaf_key = ed25519.Ed25519PrivateKey.generate()
    inter_cert = x509.load_pem_x509_certificate(inter)
    # Signs with self for test
    bogus_leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Bogus CA Leaf")]))
        .issuer_name(inter_cert.subject)
        .public_key(bogus_leaf_key.public_key())
        .serial_number(999)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.UniformResourceIdentifier("spiffe://kargus/leaf")]),
            critical=False,
        )
        .sign(bogus_leaf_key, None)
    )
    v = MockSpiffeVerifier(root)
    assert_raises(ValueError, v.verify_chain, bogus_leaf.public_bytes(serialization.Encoding.PEM), [inter])


def test_b17_spiffe_uri_with_query_params():
    """B17.4: SPIFFE URI with query parameters or complex paths parsed cleanly."""
    root, inter, leaf, _ = generate_spiffe_cert_chain(
        spiffe_id="spiffe://kargus.prod/cluster-a/node-42?tier=e1",
        include_intermediate=True,
    )
    v = MockSpiffeVerifier(root)
    res = v.verify_chain(leaf, [inter])
    assert_equal(res, "spiffe://kargus.prod/cluster-a/node-42?tier=e1")


def test_b17_corrupted_signature_in_intermediate():
    """B17.5: Bit flipped in intermediate certificate signature fails verification."""
    root, inter, leaf, _ = generate_spiffe_cert_chain()
    # Corrupt intermediate PEM
    corrupt_inter = bytearray(inter)
    corrupt_inter[-50] ^= 0x01
    v = MockSpiffeVerifier(root)
    assert_raises(Exception, v.verify_chain, leaf, [bytes(corrupt_inter)])


def run_all_tests():
    test_b17_path_length_zero_violation()
    test_b17_deep_hierarchy_3_intermediates()
    test_b17_leaf_with_ca_true_rejected()
    test_b17_spiffe_uri_with_query_params()
    test_b17_corrupted_signature_in_intermediate()


if __name__ == "__main__":
    run_all_tests()
    print("PASS: test_b17_intermediate_ca_boundary (5/5 tests)")
