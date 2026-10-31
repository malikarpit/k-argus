# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""
Authoritative cryptographic oracle for Ed25519, DSSE envelope verification,
and BLAKE3 audit hash chaining conforming to K-ARGUS specifications.
"""

import hashlib
import struct
from typing import List, Tuple, Optional
from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.exceptions import InvalidSignature

try:
    import blake3
    _HAS_BLAKE3 = True
except ImportError:
    _HAS_BLAKE3 = False

AUDIT_V2_DOMAIN_TAG: bytes = b"KARGUS-AUDIT-V2\0"
MAX_AUDIT_STRING_LEN: int = 4096

# C-FFI return codes as defined in PROJECT.md and SPEC-REMED-2026-01
FFI_OK: int = 0
FFI_ERR_INVALID_SIGNATURE: int = -1
FFI_ERR_MALFORMED_PUBLIC_KEY: int = -2
FFI_ERR_MALFORMED_SIGNATURE: int = -3
FFI_ERR_NULL_POINTER: int = -4
FFI_ERR_MALFORMED_PAE: int = -5
FFI_ERR_BUFFER_TOO_LARGE: int = -6
FFI_ERR_PANIC: int = -99


class FieldTooLongError(ValueError):
    """Raised when an audit record string field exceeds MAX_AUDIT_STRING_LEN."""
    pass


def b3_digest(data: bytes) -> bytes:
    """Compute 32-byte BLAKE3 digest, falling back to BLAKE2b (32-byte) if blake3 is not installed."""
    if _HAS_BLAKE3:
        return blake3.blake3(data).digest()
    return hashlib.blake2b(data, digest_size=32).digest()


def compute_audit_record_hash_v1(
    audit_id: str,
    capability_id: str,
    proposal_id: str,
    outcome: int,
    admission_time_ns: int,
    actuation_latency_ns: int,
    pep_id: str,
    prev_record_hash: bytes,
    confirmation_level: int,
    fencing_token: int,
) -> bytes:
    """Legacy V1 hash computation without length prefixes (SEC-AUDIT-001 vulnerable)."""
    buf = bytearray()
    buf.extend(audit_id.encode("utf-8"))
    buf.extend(capability_id.encode("utf-8"))
    buf.extend(proposal_id.encode("utf-8"))
    buf.extend(struct.pack(">i", outcome))
    buf.extend(struct.pack(">Q", admission_time_ns))
    buf.extend(struct.pack(">Q", actuation_latency_ns))
    buf.extend(pep_id.encode("utf-8"))
    buf.extend(prev_record_hash)
    buf.extend(struct.pack(">i", confirmation_level))
    buf.extend(struct.pack(">Q", fencing_token))
    return b3_digest(bytes(buf))


def compute_audit_record_hash_v2(
    audit_id: str,
    capability_id: str,
    proposal_id: str,
    outcome: int,
    admission_time_ns: int,
    actuation_latency_ns: int,
    pep_id: str,
    prev_record_hash: bytes,
    confirmation_level: int,
    fencing_token: int,
) -> bytes:
    """
    Canonical V2 hash computation with domain tag and big-endian u32 length prefixes.
    Eliminates preimage collisions per SEC-AUDIT-001 remediation.
    """
    if len(prev_record_hash) != 32:
        raise ValueError("prev_record_hash must be exactly 32 bytes")

    buf = bytearray()
    buf.extend(AUDIT_V2_DOMAIN_TAG)

    for field_name, s in [
        ("audit_id", audit_id),
        ("capability_id", capability_id),
        ("proposal_id", proposal_id),
        ("pep_id", pep_id),
    ]:
        b = s.encode("utf-8")
        if len(b) > MAX_AUDIT_STRING_LEN:
            raise FieldTooLongError(
                f"Field '{field_name}' length {len(b)} exceeds MAX_AUDIT_STRING_LEN ({MAX_AUDIT_STRING_LEN})"
            )
        buf.extend(struct.pack(">I", len(b)))
        buf.extend(b)

    buf.extend(struct.pack(">i", outcome))
    buf.extend(struct.pack(">Q", admission_time_ns))
    buf.extend(struct.pack(">Q", actuation_latency_ns))
    buf.extend(prev_record_hash)
    buf.extend(struct.pack(">i", confirmation_level))
    buf.extend(struct.pack(">Q", fencing_token))

    return b3_digest(bytes(buf))


def format_dsse_pae(payload_type: str, raw_payload: bytes) -> bytes:
    """Format in-toto Pre-Authentication Encoding (PAE) for DSSE v1."""
    pt_bytes = payload_type.encode("utf-8")
    prefix = f"DSSEv1 {len(pt_bytes)} ".encode("utf-8") + pt_bytes + f" {len(raw_payload)} ".encode("utf-8")
    return prefix + raw_payload


class Ed25519Oracle:
    """Oracle for Ed25519 key generation, DSSE signing, and verification."""

    @staticmethod
    def generate_keypair() -> Tuple[bytes, bytes]:
        priv = ed25519.Ed25519PrivateKey.generate()
        priv_bytes = priv.private_bytes_raw()
        pub_bytes = priv.public_key().public_bytes_raw()
        return priv_bytes, pub_bytes

    @staticmethod
    def sign(priv_bytes: bytes, message: bytes) -> bytes:
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(priv_bytes)
        return priv.sign(message)

    @staticmethod
    def verify(pub_bytes: bytes, message: bytes, signature: bytes) -> bool:
        if len(pub_bytes) != 32 or len(signature) != 64:
            return False
        # Enforce strict Ed25519 point validation: all-zero public keys and signatures are small-order/invalid
        if pub_bytes == b"\x00" * 32 or signature == b"\x00" * 64:
            return False
        try:
            pub = ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
            pub.verify(signature, message)
            return True
        except (InvalidSignature, ValueError):
            return False

    @staticmethod
    def verify_chunked(
        pub_bytes: Optional[bytes],
        sig_bytes: Optional[bytes],
        pae_prefix: Optional[bytes],
        payload: Optional[bytes],
    ) -> int:
        """Simulate kargus_verify_dsse_chunked return codes."""
        if pub_bytes is None or sig_bytes is None or pae_prefix is None or payload is None:
            return FFI_ERR_NULL_POINTER
        if len(pub_bytes) != 32:
            return FFI_ERR_MALFORMED_PUBLIC_KEY
        if len(sig_bytes) != 64:
            return FFI_ERR_MALFORMED_SIGNATURE
        if len(pae_prefix) + len(payload) > 65536:
            return FFI_ERR_BUFFER_TOO_LARGE
        if not pae_prefix.startswith(b"DSSEv1 "):
            return FFI_ERR_MALFORMED_PAE

        full_message = pae_prefix + payload
        ok = Ed25519Oracle.verify(pub_bytes, full_message, sig_bytes)
        return FFI_OK if ok else FFI_ERR_INVALID_SIGNATURE

    @staticmethod
    def verify_batch(items: List[Tuple[bytes, bytes, bytes]]) -> List[int]:
        """
        Simulate kargus_verify_dsse_batch.
        Each item is (pub_key_32, message_bytes, signature_64).
        """
        results = []
        for pub_bytes, msg, sig in items:
            if pub_bytes is None or sig is None or msg is None:
                results.append(FFI_ERR_NULL_POINTER)
            elif len(pub_bytes) != 32:
                results.append(FFI_ERR_MALFORMED_PUBLIC_KEY)
            elif len(sig) != 64:
                results.append(FFI_ERR_MALFORMED_SIGNATURE)
            else:
                ok = Ed25519Oracle.verify(pub_bytes, msg, sig)
                results.append(FFI_OK if ok else FFI_ERR_INVALID_SIGNATURE)
        return results
