"""Fail-closed public signer revocation policy for release artifacts."""

import hashlib
import json
import os
import re
import stat
from pathlib import Path

POLICY_PATH = Path(__file__).with_name("revoked_signers.json")
RETIRED_SIGNER_SHA256 = "090b4150bd0f4d279376c468004cdb240fb18465436f813af5dcf908134ffbd4"
_MAX_POLICY_BYTES = 16 * 1024
_FINGERPRINT = re.compile(r"[0-9a-f]{64}\Z")


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("REVOCATION_POLICY_DUPLICATE_FIELD")
        result[key] = value
    return result


def load_revocations(path=POLICY_PATH):
    """Read and strictly validate the small, public revocation policy."""
    path = os.fspath(path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise ValueError("REVOCATION_POLICY_UNAVAILABLE") from exc

    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > _MAX_POLICY_BYTES:
            raise ValueError("REVOCATION_POLICY_UNSAFE_FILE")
        with os.fdopen(fd, "rb", closefd=False) as policy_file:
            raw = policy_file.read(_MAX_POLICY_BYTES + 1)
        if len(raw) > _MAX_POLICY_BYTES:
            raise ValueError("REVOCATION_POLICY_TOO_LARGE")
    finally:
        os.close(fd)

    try:
        policy = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_object)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("REVOCATION_POLICY_MALFORMED") from exc

    if not isinstance(policy, dict) or set(policy) != {"version", "revoked_signer_sha256"}:
        raise ValueError("REVOCATION_POLICY_SCHEMA_INVALID")
    if type(policy["version"]) is not int or policy["version"] != 1:
        raise ValueError("REVOCATION_POLICY_VERSION_INVALID")
    fingerprints = policy["revoked_signer_sha256"]
    if not isinstance(fingerprints, list) or any(
        not isinstance(item, str) or not _FINGERPRINT.fullmatch(item)
        for item in fingerprints
    ):
        raise ValueError("REVOCATION_POLICY_FINGERPRINT_INVALID")
    if len(set(fingerprints)) != len(fingerprints):
        raise ValueError("REVOCATION_POLICY_DUPLICATE_FINGERPRINT")
    revoked = set(fingerprints)
    if RETIRED_SIGNER_SHA256 not in revoked:
        raise ValueError("REVOCATION_POLICY_RETIRED_IDENTITY_MISSING")
    return revoked


def validate_signer(public_key_bytes, expected_fingerprint=None, policy_path=POLICY_PATH):
    """Validate fingerprint selection and the irrevocably retired identity."""
    fingerprint = hashlib.sha256(public_key_bytes).hexdigest()
    if expected_fingerprint is not None:
        if not isinstance(expected_fingerprint, str) or not _FINGERPRINT.fullmatch(expected_fingerprint):
            raise ValueError("EXPECTED_SIGNER_FINGERPRINT_INVALID")
        if fingerprint != expected_fingerprint:
            raise ValueError("EXPECTED_SIGNER_FINGERPRINT_MISMATCH")
    if fingerprint in load_revocations(policy_path):
        raise ValueError("SIGNER_REVOKED")
    return fingerprint
