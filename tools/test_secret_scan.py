"""Policy controls use inert canaries; real public-source bytes are verified separately."""
import contextlib
import hashlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import verify_project as scanner


PUBLIC_PATH = "artifacts/roadmap-execution/C01-B01-S02/vendor/pem-3.0.6/README.md"


def canary(kind="RSA"):
    label = (kind + " " if kind else "") + "PRIVATE KEY"
    return ("-----BEGIN " + label + "-----\nINERT_SCAN_CANARY\n").encode()


class SecretScanTests(unittest.TestCase):
    def scan(self, relative, data, allow=None, unreadable=False, extra=None):
        with tempfile.TemporaryDirectory(prefix="kargus-scan-control-") as owned:
            root = Path(owned)
            path = root / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            if extra:
                (path.parent / ".cargo-checksum.json").write_text(extra)
            original_open = Path.open

            def open_control(target, *args, **kwargs):
                if unreadable and target == path:
                    raise PermissionError("owned unreadable fixture")
                return original_open(target, *args, **kwargs)

            output = io.StringIO()
            with mock.patch.object(scanner, "WORKSPACE", root), mock.patch.object(
                scanner, "PUBLIC_FIXTURE_FILE_HASHES", allow or {}, create=True
            ), mock.patch.object(Path, "open", open_control), contextlib.redirect_stdout(output):
                passed = scanner.verify_confidentiality_and_quarantine()
            self.assertNotIn("INERT_SCAN_CANARY", output.getvalue())
            return passed

    def test_unknown_key_algorithms_are_rejected_without_logging_bytes(self):
        for kind in ["RSA", "OPENSSH", "EC", "DSA"]:
            with self.subTest(kind=kind):
                self.assertFalse(self.scan("fixture.rs", canary(kind)))

    def test_untyped_pkcs8_key_is_rejected(self):
        self.assertFalse(self.scan("fixture.rs", canary("")))

    def test_encrypted_pkcs8_key_is_rejected(self):
        self.assertFalse(self.scan("fixture.rs", canary("ENCRYPTED")))

    def test_exact_reviewed_public_fixture_has_a_visible_disposition(self):
        data = canary()
        allow = {PUBLIC_PATH: hashlib.sha256(data).hexdigest()}
        self.assertTrue(self.scan(PUBLIC_PATH, data, allow))

    def test_changed_public_fixture_is_rejected(self):
        data = canary()
        allow = {PUBLIC_PATH: hashlib.sha256(data).hexdigest()}
        self.assertFalse(self.scan(PUBLIC_PATH, data + b"changed", allow))

    def test_same_bytes_at_another_path_are_rejected(self):
        data = canary()
        allow = {PUBLIC_PATH: hashlib.sha256(data).hexdigest()}
        self.assertFalse(self.scan("project.rs", data, allow))

    def test_public_fixture_does_not_bypass_other_rules(self):
        data = canary() + b"AKIA" + b"A" * 16
        allow = {PUBLIC_PATH: hashlib.sha256(data).hexdigest()}
        self.assertFalse(self.scan(PUBLIC_PATH, data, allow))

    def test_unreadable_scanned_input_fails_closed(self):
        self.assertFalse(self.scan("fixture.rs", b"no secret", unreadable=True))

    def test_untrusted_cargo_checksum_metadata_cannot_allow_a_key(self):
        data = canary()
        metadata = '{"files":{"README.md":"' + hashlib.sha256(data).hexdigest() + '"}}'
        self.assertFalse(self.scan(PUBLIC_PATH, data, extra=metadata))


if __name__ == "__main__":
    unittest.main()
