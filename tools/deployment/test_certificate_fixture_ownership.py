"""Generator receiving-boundary controls use only owned temporary paths."""
import argparse
import ast
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr
import io
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

GENERATOR = Path(__file__).resolve().parents[1] / "gen_test_spiffe_certs.py"


class CertificateFixtureOwnershipTests(unittest.TestCase):
    def setUp(self):
        self.owned = tempfile.TemporaryDirectory(prefix="kargus-cert-oracle-")
        self.addCleanup(self.owned.cleanup)
        self.root = Path(self.owned.name)

    def generate(self, output):
        return subprocess.run(
            [sys.executable, str(GENERATOR), "--output-dir", str(output)],
            capture_output=True, timeout=20, check=False,
        )

    def test_existing_bundle_is_rejected_without_replacing_a_key(self):
        bundle = self.root / "existing"
        bundle.mkdir()
        sentinel = bundle / "mesh-ca.key"
        sentinel.write_bytes(b"OWNED_ORACLE_SENTINEL")
        result = self.generate(bundle)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(sentinel.read_bytes(), b"OWNED_ORACLE_SENTINEL")
        self.assertEqual(list(bundle.iterdir()), [sentinel])

    def test_symlink_cannot_redirect_bundle_writes(self):
        target = self.root / "target"
        target.mkdir()
        sentinel = target / "mesh-ca.key"
        sentinel.write_bytes(b"OWNED_ORACLE_SENTINEL")
        link = self.root / "link"
        link.symlink_to(target, target_is_directory=True)
        self.assertNotEqual(self.generate(link).returncode, 0)
        self.assertTrue(link.is_symlink())
        self.assertEqual(sentinel.read_bytes(), b"OWNED_ORACLE_SENTINEL")
        self.assertEqual(list(target.iterdir()), [sentinel])

    def test_new_bundle_and_all_private_keys_are_private(self):
        bundle = self.root / "fresh"
        self.assertEqual(self.generate(bundle).returncode, 0)
        self.assertEqual(stat.S_IMODE(bundle.stat().st_mode), 0o700)
        keys = list(bundle.glob("*.key"))
        self.assertEqual(len(keys), 9)
        for key in keys:
            self.assertEqual(stat.S_IMODE(key.stat().st_mode), 0o600)
        self.assertTrue((bundle / "node-a.der").is_file())
        self.assertTrue((bundle / "node-b.der").is_file())

    def test_concurrent_same_destination_has_exactly_one_owner(self):
        bundle = self.root / "contended"
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(self.generate, [bundle, bundle]))
        self.assertEqual(sum(item.returncode == 0 for item in results), 1)
        self.assertEqual(len(list(bundle.glob("*.key"))), 9)

    def test_output_argument_is_required_without_invoking_generation(self):
        # Exercise the real argparse block while trapping generation. Never
        # execute a legacy no-argument default against a shared /tmp path.
        tree = ast.parse(GENERATOR.read_text())
        main = next(node for node in tree.body if isinstance(node, ast.If)
                    and isinstance(node.test, ast.Compare)
                    and isinstance(node.test.left, ast.Name)
                    and node.test.left.id == "__name__")
        code = compile(ast.Module(body=main.body, type_ignores=[]), str(GENERATOR), "exec")
        generate = Mock()
        with patch.object(sys, "argv", [str(GENERATOR)]), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as rejected:
                exec(code, {"argparse": argparse, "gen_cert_bundle": generate})
        self.assertEqual(rejected.exception.code, 2)
        generate.assert_not_called()


if __name__ == "__main__":
    unittest.main()
