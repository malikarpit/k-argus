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

    def test_python_sealer_marker_assertion_is_not_a_private_key(self):
        marker = canary("").splitlines()[0]
        source = b"data = b'public evidence'\nassert " + repr(marker).encode() + b" not in data\n"
        self.assertTrue(self.scan("sealer.py", source))

    def test_detector_assertion_does_not_hide_other_key_material(self):
        marker = canary("").splitlines()[0]
        guard = b"assert " + repr(marker).encode() + b" not in data\n"
        for extra in [
            b"key = " + repr(canary()).encode() + b"\n",
            b"assert " + repr(canary()).encode() + b" not in data\n",
            b"# " + canary().replace(b"\n", b"\n# "),
        ]:
            with self.subTest(extra=extra[:6]):
                self.assertFalse(self.scan("sealer.py", guard + extra))

    def test_negative_line_prefix_detector_is_not_a_private_key(self):
        marker = repr(canary("").splitlines()[0]).encode()
        source = (b"assert not any(line.strip().startswith((" + marker
                  + b",)) for line in data.splitlines())\n")
        self.assertTrue(self.scan("sealer.py", source))
        self.assertFalse(self.scan("sealer.py", source + b"key = " + repr(canary()).encode()))

    def test_header_literals_outside_negative_assertions_are_rejected(self):
        marker = repr(canary("").splitlines()[0]).encode()
        for source in [
            b"marker = " + marker + b"\n",
            b"assert " + marker + b" == data\n",
            b"if " + marker + b" not in data: pass\n",
        ]:
            with self.subTest(source=source[:6]):
                self.assertFalse(self.scan("fixture.py", source))

    def test_invalid_source_and_non_python_detector_text_fail_closed(self):
        marker = repr(canary("").splitlines()[0]).encode()
        guard = b"assert " + marker + b" not in data\n"
        for relative, source in [
            ("fixture.rs", guard),
            ("sealer.py", guard + b"def broken(\n"),
            ("sealer.py", b"# \xff\n" + guard),
        ]:
            with self.subTest(relative=relative, prefix=source[:6]):
                self.assertFalse(self.scan(relative, source))

    def test_detector_assertion_does_not_bypass_credentials_or_telemetry(self):
        marker = repr(canary("").splitlines()[0]).encode()
        guard = b"assert " + marker + b" not in data\n"
        for value in [b"AKIA" + b"A" * 16, b"https://" + b"segment.io/collect"]:
            with self.subTest(kind=value[:4]):
                source = guard + b"value = " + repr(value).encode() + b"\n"
                self.assertFalse(self.scan("sealer.py", source))

    def test_unicode_columns_and_multiple_detector_literals_are_scanned_exactly(self):
        marker = repr(canary("").splitlines()[0]).encode()
        other = repr(canary("OPENSSH").splitlines()[0]).encode()
        source = "label = 'é'; ".encode() + b"assert " + marker + b" not in data\n"
        source += b"assert " + other + b" not in data\n"
        self.assertTrue(self.scan("sealer.py", source))
        self.assertFalse(self.scan("sealer.py", source + b"leak = " + marker + b"\n"))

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
