import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from tools.release.release_policy import (
    RETIRED_SIGNER_SHA256,
    load_revocations,
    validate_signer,
)
from tools.release.verify_provenance import compute_pae, verify_dsse_envelope
from testbed.scripts import test_c12_b05_package_artifact as package_oracle

REPO_ROOT = Path(__file__).resolve().parents[2]
HISTORICAL_PUBLIC_KEY_HEX = "1410313724276ca5f5d4c2259ff45dc84754fa01328709d319bbe2f63b6307ae"


def write_policy(path, fingerprints, extra=""):
    body = {
        "version": 1,
        "revoked_signer_sha256": fingerprints,
    }
    path.write_text(json.dumps(body) + extra, encoding="utf-8")


def make_envelope(private_key, statement=b'{"fixture":"release"}'):
    payload_type = "application/vnd.in-toto+json"
    signature = private_key.sign(compute_pae(payload_type, statement))
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(statement).decode("ascii"),
        "signatures": [{"sig": base64.b64encode(signature).decode("ascii")}],
    }


def public_bytes(private_key):
    return private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


class ReleaseRevocationTests(unittest.TestCase):
    @unittest.skipUnless((REPO_ROOT / "dist/provenance-attestation.json").is_file(), "Historical dist/ attestation omitted from public repository")
    def test_tracked_historical_signature_is_valid_but_retired(self):
        attestation = REPO_ROOT / "dist/provenance-attestation.json"
        envelope = json.loads(attestation.read_text(encoding="utf-8"))
        payload = base64.b64decode(envelope["payload"], validate=True)
        signature = base64.b64decode(envelope["signatures"][0]["sig"], validate=True)
        public_key = Ed25519PublicKey.from_public_bytes(
            bytes.fromhex(HISTORICAL_PUBLIC_KEY_HEX)
        )
        public_key.verify(signature, compute_pae(envelope["payloadType"], payload))

        valid, reason, statement = verify_dsse_envelope(
            str(attestation), HISTORICAL_PUBLIC_KEY_HEX
        )
        self.assertFalse(valid)
        self.assertEqual(reason, "SIGNER_REVOKED")
        self.assertIsNone(statement)

    @unittest.skipUnless((REPO_ROOT / "dist/provenance-attestation.json").is_file(), "Historical dist/ attestation omitted from public repository")
    def test_package_gate_rejects_historical_identity_normally_and_optimized(self):
        output = StringIO()
        with redirect_stdout(output), self.assertRaisesRegex(
            RuntimeError, "Historical provenance is not accepted.*SIGNER_REVOKED"
        ):
            package_oracle.gate6_slsa_provenance_and_sbom()
        self.assertNotIn("[PASS] Gate 6:", output.getvalue())

        result = subprocess.run(
            [
                sys.executable,
                "-O",
                "-c",
                "from testbed.scripts.test_c12_b05_package_artifact import "
                "gate6_slsa_provenance_and_sbom; gate6_slsa_provenance_and_sbom()",
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Historical provenance is not accepted", result.stderr)
        self.assertIn("SIGNER_REVOKED", result.stderr)
        self.assertNotIn("[PASS] Gate 6:", result.stdout)

    def test_package_gate_accepts_only_a_disposable_scoped_fixture(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            (root / "dist").mkdir()
            release = root / "target/release"
            release.mkdir(parents=True)
            names = [f"fixture-{index}" for index in range(10)]
            subjects = []
            for name in names:
                artifact = release / name
                artifact.write_bytes(f"disposable fixture {name}".encode())
                subjects.append({
                    "name": name,
                    "digest": {"sha256": hashlib.sha256(artifact.read_bytes()).hexdigest()},
                })

            private_key = Ed25519PrivateKey.generate()
            pub_bytes = public_bytes(private_key)
            statement = json.dumps({"subject": subjects}, sort_keys=True, separators=(",", ":")).encode()
            envelope = make_envelope(private_key, statement)
            (root / "dist/provenance-attestation.json").write_text(
                json.dumps(envelope), encoding="utf-8"
            )
            (root / "dist/release.pub").write_text(pub_bytes.hex(), encoding="ascii")
            cdx = {
                "components": [{"name": "fixture-component", "version": "1.0"}],
            }
            (root / "dist/sbom-cyclonedx.json").write_text(json.dumps(cdx), encoding="utf-8")
            (root / "dist/sbom-spdx.spdx").write_text(
                "PackageName: fixture-component\nPackageVersion: 1.0\n", encoding="utf-8"
            )

            output = StringIO()
            with patch.object(package_oracle, "REPO_ROOT", root), redirect_stdout(output):
                result = package_oracle.gate6_slsa_provenance_and_sbom()

        self.assertEqual(result["verified_subjects_count"], 10)
        self.assertIn("[PASS] Gate 6: DSSE signature and dual-format SBOM verified.", output.getvalue())
        self.assertNotIn("SLSA Level 3", output.getvalue())

    def test_disposable_signer_verifies_with_independent_public_key(self):
        private_key = Ed25519PrivateKey.generate()
        pub_bytes = public_bytes(private_key)
        fingerprint = hashlib.sha256(pub_bytes).hexdigest()
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            policy = temp / "revocations.json"
            write_policy(policy, [RETIRED_SIGNER_SHA256])
            validate_signer(pub_bytes, fingerprint, policy)
            envelope_path = temp / "attestation.json"
            envelope_path.write_text(json.dumps(make_envelope(private_key)), encoding="utf-8")
            valid, reason, statement = verify_dsse_envelope(
                str(envelope_path), pub_bytes.hex()
            )
        self.assertTrue(valid, reason)
        self.assertEqual(statement, {"fixture": "release"})

    def test_signer_fingerprint_mismatch_and_revoked_identity_reject(self):
        disposable = public_bytes(Ed25519PrivateKey.generate())
        with self.assertRaisesRegex(ValueError, "EXPECTED_SIGNER_FINGERPRINT_MISMATCH"):
            validate_signer(disposable, "0" * 64)
        with self.assertRaisesRegex(ValueError, "SIGNER_REVOKED"):
            validate_signer(bytes.fromhex(HISTORICAL_PUBLIC_KEY_HEX))

    def test_missing_malformed_and_weakened_policy_fail_closed(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_UNAVAILABLE"):
                load_revocations(temp / "missing.json")

            malformed = temp / "malformed.json"
            malformed.write_text('{"version":1,"version":1}', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_MALFORMED"):
                load_revocations(malformed)

            missing_retired = temp / "missing-retired.json"
            write_policy(missing_retired, ["a" * 64])
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_RETIRED_IDENTITY_MISSING"):
                load_revocations(missing_retired)

            wrong_version = temp / "wrong-version.json"
            wrong_version.write_text(
                json.dumps({"version": True, "revoked_signer_sha256": [RETIRED_SIGNER_SHA256]}),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_VERSION_INVALID"):
                load_revocations(wrong_version)

            unknown_field = temp / "unknown-field.json"
            unknown_field.write_text(
                json.dumps({
                    "version": 1,
                    "revoked_signer_sha256": [RETIRED_SIGNER_SHA256],
                    "allow_override": True,
                }),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_SCHEMA_INVALID"):
                load_revocations(unknown_field)

            invalid_fingerprint = temp / "invalid-fingerprint.json"
            write_policy(invalid_fingerprint, [RETIRED_SIGNER_SHA256.upper()])
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_FINGERPRINT_INVALID"):
                load_revocations(invalid_fingerprint)

            invalid_list = temp / "invalid-list.json"
            write_policy(invalid_list, RETIRED_SIGNER_SHA256)
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_FINGERPRINT_INVALID"):
                load_revocations(invalid_list)

            oversized = temp / "oversized.json"
            oversized.write_bytes(b" " * (16 * 1024 + 1))
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_UNSAFE_FILE"):
                load_revocations(oversized)

            directory = temp / "directory"
            directory.mkdir()
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_UNSAFE_FILE"):
                load_revocations(directory)

            fifo = temp / "fifo"
            os.mkfifo(fifo)
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_UNSAFE_FILE"):
                load_revocations(fifo)

    def test_verifier_fails_closed_for_missing_and_malformed_policy(self):
        private_key = Ed25519PrivateKey.generate()
        pub_bytes = public_bytes(private_key)
        with tempfile.TemporaryDirectory() as temp_dir:
            envelope_path = Path(temp_dir) / "attestation.json"
            envelope_path.write_text(json.dumps(make_envelope(private_key)), encoding="utf-8")
            for reason in ("REVOCATION_POLICY_UNAVAILABLE", "REVOCATION_POLICY_MALFORMED"):
                with self.subTest(reason=reason), patch(
                    "tools.release.verify_provenance.validate_signer",
                    side_effect=ValueError(reason),
                ):
                    valid, returned_reason, statement = verify_dsse_envelope(
                        str(envelope_path), pub_bytes.hex()
                    )
                self.assertFalse(valid)
                self.assertEqual(returned_reason, reason)
                self.assertIsNone(statement)

    def test_policy_duplicate_fingerprints_and_symlinks_reject(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            temp = Path(temp_dir)
            duplicated = temp / "duplicated.json"
            write_policy(duplicated, [RETIRED_SIGNER_SHA256, RETIRED_SIGNER_SHA256])
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_DUPLICATE_FINGERPRINT"):
                load_revocations(duplicated)

            target = temp / "target.json"
            write_policy(target, [RETIRED_SIGNER_SHA256])
            link = temp / "link.json"
            link.symlink_to(target)
            with self.assertRaisesRegex(ValueError, "REVOCATION_POLICY_UNAVAILABLE"):
                load_revocations(link)


if __name__ == "__main__":
    unittest.main()
