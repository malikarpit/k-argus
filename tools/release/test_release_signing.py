"""F01 disposable-key integration and failure-injection oracles (L0/L1/L4/L6)."""

import base64
import concurrent.futures
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from tools.release import generate_sbom as generator
from tools.release.release_policy import POLICY_PATH, RETIRED_SIGNER_SHA256
from tools.release.verify_provenance import verify_dsse_envelope

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/release/generate_sbom.py"
SIGNER = ROOT / "target/debug/kargus-release-sign"


class ReleaseSigningTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        result = subprocess.run(
            ["cargo", "build", "--offline", "--locked", "-p", "kargus-release-sign"],
            cwd=ROOT, capture_output=True, timeout=120,
        )
        if result.returncode:
            raise RuntimeError("Required offline signer build failed: " + result.stderr.decode())

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="f01-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.key = Ed25519PrivateKey.generate()
        self.seed = self.key.private_bytes_raw()
        self.key_file = self.root / "dedicated-release.key"
        self.key_file.write_bytes(self.seed)
        self.key_file.chmod(0o600)
        self.pub = self.key.public_key().public_bytes_raw()
        self.fp = hashlib.sha256(self.pub).hexdigest()
        self.dist = self.root / "dist"

    def options(self, dist=None):
        return ["--workspace", str(ROOT), "--dist", str(dist or self.dist),
                "--signer-bin", str(SIGNER), "--signing-key-file", str(self.key_file),
                "--expected-signer-sha256", self.fp]

    def cli(self, options=None, optimized=False, prelude=None):
        command = [sys.executable] + (["-O"] if optimized else [])
        if prelude:
            command += ["-c", "import sys; from tools.release import generate_sbom as g; "
                        + prelude + "; sys.exit(g.main())"]
        else:
            command.append(str(SCRIPT))
        command += self.options() if options is None else options
        result = subprocess.run(command, cwd=ROOT, capture_output=True, timeout=20)
        self.assert_secret_absent(result.stdout + result.stderr + repr(command).encode())
        if self.dist.exists():
            for path in self.dist.iterdir():
                if path.is_file():
                    self.assert_secret_absent(path.read_bytes())
        return result

    def assert_secret_absent(self, content):
        for secret in (self.seed, self.seed.hex().encode(), self.seed.hex().upper().encode(),
                       base64.b64encode(self.seed)):
            self.assertFalse(secret in content, "disposable secret leaked")

    def rejected_without_outputs(self, result):
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"DSSE_SIGNING_COMPLETE", result.stdout)
        self.assertFalse(self.dist.exists(), "signing failure modified destination")

    def fake_helper(self, body):
        path = self.root / "fake-helper"
        path.write_text("#!" + sys.executable + "\nimport sys, time\n" + body + "\n")
        path.chmod(0o700)
        return path

    def helper(self, statement=b'{"test":"public"}', key=None, fingerprint=None, policy=None):
        result = subprocess.run(
            [str(SIGNER), "--signing-key-file", str(key or self.key_file),
             "--expected-signer-sha256", fingerprint or self.fp,
             "--revocation-policy", str(policy or POLICY_PATH)],
            input=statement, capture_output=True, timeout=10,
        )
        self.assert_secret_absent(result.stdout + result.stderr)
        return result

    def test_real_signer_exact_pae_and_key_continuity(self):
        statement = b'{"public":"disposable fixture"}'
        one = self.helper(statement)
        two = self.helper(statement)
        self.assertEqual(one.returncode, 0, one.stderr)
        self.assertEqual(one.stdout, two.stdout)
        response = json.loads(one.stdout)
        self.assertEqual(bytes.fromhex(response["public_key"]), self.pub)
        # Independent oracle constructs PAE, without importing the Rust implementation.
        payload_type = b"application/vnd.in-toto+json"
        pae = b"DSSEv1 " + str(len(payload_type)).encode() + b" " + payload_type
        pae += b" " + str(len(statement)).encode() + b" " + statement
        Ed25519PublicKey.from_public_bytes(self.pub).verify(bytes.fromhex(response["signature"]), pae)
        other = Ed25519PrivateKey.generate()
        other_file = self.root / "other.key"
        other_file.write_bytes(other.private_bytes_raw())
        other_file.chmod(0o400)
        other_fp = hashlib.sha256(other.public_key().public_bytes_raw()).hexdigest()
        different = self.helper(statement, other_file, other_fp)
        self.assertEqual(different.returncode, 0)
        self.assertNotEqual(json.loads(different.stdout)["public_key"], response["public_key"])

    def test_cli_positive_optimized_and_no_network_calls(self):
        # Audit hooks deny network operations for the parent; helper is additionally OS-sandboxed below.
        prelude = ("sys.addaudithook(lambda event, args: (_ for _ in ()).throw(RuntimeError('NETWORK_DENIED')) "
                   "if event in ('socket.connect', 'socket.bind', 'socket.getaddrinfo') else None)")
        result = self.cli(optimized=True, prelude=prelude)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b"DSSE_SIGNING_COMPLETE", result.stdout)
        valid, reason, _ = verify_dsse_envelope(str(self.dist / "provenance-attestation.json"), self.pub.hex())
        self.assertTrue(valid, reason)
        self.assertEqual((self.dist / "release.pub").read_text(), self.pub.hex())

    def test_missing_configuration_and_relative_helper(self):
        original = self.options()
        for flag in ("--signer-bin", "--signing-key-file", "--expected-signer-sha256"):
            with self.subTest(flag=flag):
                options = original.copy()
                index = options.index(flag)
                del options[index:index + 2]
                self.rejected_without_outputs(self.cli(options, optimized=True))
        options = original.copy()
        options[options.index("--signer-bin") + 1] = "kargus-release-sign"
        self.rejected_without_outputs(self.cli(options))

    def test_missing_wrong_and_retired_identity(self):
        for fingerprint in ("0" * 64, RETIRED_SIGNER_SHA256, "A" * 64, "short"):
            with self.subTest(fingerprint=fingerprint):
                options = self.options()
                options[-1] = fingerprint
                self.rejected_without_outputs(self.cli(options, optimized=True))
        self.key_file.unlink()
        self.rejected_without_outputs(self.cli())

    def test_exact_key_representation_and_permissions(self):
        for value in (b"", os.urandom(31), os.urandom(33), os.urandom(64),
                      self.seed.hex().encode(), b"-----BEGIN " + b"X" * 90):
            with self.subTest(size=len(value)):
                self.key_file.write_bytes(value)
                result = self.helper()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")
        self.key_file.write_bytes(self.seed)
        # macOS may strip setuid/setgid at chmod; Rust metadata tests cover those bits directly.
        for mode in (0o644, 0o660, 0o700, 0o000, 0o1600):
            self.key_file.chmod(mode)
            self.assertNotEqual(self.helper().returncode, 0)

    def test_helper_policy_is_required_strict_and_irrevocable(self):
        policy = self.root / "policy.json"
        bodies = ["", "[]", "{}", '{"version":true,"revoked_signer_sha256":[]}',
                  json.dumps({"version": 1, "revoked_signer_sha256": []}),
                  json.dumps({"version": 1, "revoked_signer_sha256": [RETIRED_SIGNER_SHA256] * 2}),
                  json.dumps({"version": 1, "revoked_signer_sha256": [RETIRED_SIGNER_SHA256], "allow": True}),
                  '{"version":1,"version":1,"revoked_signer_sha256":["' + RETIRED_SIGNER_SHA256 + '"]}',
                  " " * (16 * 1024 + 1)]
        self.assertNotEqual(self.helper(policy=policy).returncode, 0)
        for body in bodies:
            with self.subTest(size=len(body)):
                policy.write_text(body)
                result = self.helper(policy=policy)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b"")

    def test_unsafe_key_paths_do_not_hang(self):
        symlink = self.root / "symlink"
        symlink.symlink_to(self.key_file)
        hardlink = self.root / "hardlink"
        os.link(self.key_file, hardlink)
        fifo = self.root / "fifo"
        os.mkfifo(fifo, 0o600)
        directory = self.root / "directory"
        directory.mkdir()
        for path in (symlink, hardlink, fifo, directory, self.key_file):
            with self.subTest(path=path.name):
                self.assertNotEqual(self.helper(key=path).returncode, 0)
        hardlink.unlink()
        ancestor = self.root / "ancestor"
        ancestor.symlink_to(self.root, target_is_directory=True)
        self.assertNotEqual(self.helper(key=ancestor / self.key_file.name).returncode, 0)
        traversal = str(self.root) + "/directory/../" + self.key_file.name
        self.assertNotEqual(self.helper(key=traversal).returncode, 0)

    def test_compromised_key_is_rejected_by_helper(self):
        # Reconstruct the already compromised historical identity only for this negative case.
        # No reusable private fixture or replacement production identity is stored in source.
        legacy = hashlib.blake2s(b"KARGUS_CANONICAL_RELEASE_SIGNING_KEY_DAY25").digest()
        self.key_file.write_bytes(legacy)
        result = self.helper(fingerprint=RETIRED_SIGNER_SHA256)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout, b"")
        self.assertNotIn(legacy, result.stderr)
        self.assertNotIn(legacy.hex().encode(), result.stderr)

    def test_helper_statement_limit(self):
        self.assertNotEqual(self.helper(b"").returncode, 0)
        self.assertNotEqual(self.helper(b"x" * (generator.MAX_STATEMENT_BYTES + 1)).returncode, 0)
        self.assertEqual(self.helper(b"x" * generator.MAX_STATEMENT_BYTES).returncode, 0)

    def test_helper_protocol_failures_publish_nothing(self):
        bodies = ["sys.exit(7)", "print('{')", "print('null')", "print('{}')",
                  "print('x' * 100000)", "sys.stderr.write('x' * 100000)",
                  "print('{\"public_key\":\"\",\"public_key\":\"\",\"signature\":\"\"}')",
                  "print('{\"public_key\":\"' + '00'*32 + '\",\"signature\":\"' + '00'*64 + '\"}')",
                  "sys.stdout.close(); sys.stderr.close(); time.sleep(30)", "time.sleep(30)"]
        for body in bodies:
            with self.subTest(body=body):
                options = self.options()
                options[options.index("--signer-bin") + 1] = str(self.fake_helper(body))
                self.rejected_without_outputs(self.cli(options, prelude="g.SIGNER_TIMEOUT_SECONDS = 0.2"))

    def test_false_success_and_tampered_public_response_reject_before_publication(self):
        statement = generator.build_statement(str(ROOT), generator.get_git_commit(str(ROOT)), str(self.dist))
        good = {"public_key": self.pub.hex(), "signature": self.key.sign(
            generator.compute_pae(generator.DSSE_PAYLOAD_TYPE, statement)).hex()}
        responses = [
            dict(good, signature=self.key.sign(generator.compute_pae(generator.DSSE_PAYLOAD_TYPE, statement + b" ")).hex()),
            dict(good, signature=self.key.sign(generator.compute_pae("application/unsupported", statement)).hex()),
            dict(good, signature=(bytes([int(good["signature"][:2], 16) ^ 1]) + bytes.fromhex(good["signature"])[1:]).hex()),
            dict(good, public_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex()),
            dict(good, success=True),
            dict(good, signature=42),
        ]
        for response in responses:
            with self.subTest(response_fields=sorted(response)):
                options = self.options()
                body = "sys.stdin.buffer.read(); print(" + repr(json.dumps(response)) + ")"
                options[options.index("--signer-bin") + 1] = str(self.fake_helper(body))
                self.rejected_without_outputs(self.cli(options, optimized=True))

    def test_false_success_is_rejected_for_nonzero_exit_and_truncated_response(self):
        statement = generator.build_statement(str(ROOT), generator.get_git_commit(str(ROOT)), str(self.dist))
        response = json.dumps({"public_key": self.pub.hex(), "signature": self.key.sign(
            generator.compute_pae(generator.DSSE_PAYLOAD_TYPE, statement)).hex()})
        for body in ("sys.stdin.buffer.read(); print(" + repr(response) + "); sys.exit(1)",
                     "sys.stdin.buffer.read(); print(" + repr(response[:-4]) + ")"):
            options = self.options()
            options[options.index("--signer-bin") + 1] = str(self.fake_helper(body))
            self.rejected_without_outputs(self.cli(options))

    def test_existing_outputs_and_sbom_only_refuse_stale_signature(self):
        result = self.cli()
        self.assertEqual(result.returncode, 0, result.stderr)
        originals = {path.name: path.read_bytes() for path in self.dist.iterdir()}
        for options in (self.options(), ["--workspace", str(ROOT), "--dist", str(self.dist), "--sbom-only"]):
            rejected = self.cli(options, optimized=True)
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(originals, {path.name: path.read_bytes() for path in self.dist.iterdir()})
        inventory = self.root / "inventory"
        result = self.cli(["--workspace", str(ROOT), "--dist", str(inventory), "--sbom-only"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual({p.name for p in inventory.iterdir()}, set(generator.SBOM_OUTPUTS))
        self.assertNotIn(b"DSSE_SIGNING_COMPLETE", result.stdout)

    def test_output_symlinks_readonly_and_interrupted_publication(self):
        self.dist.mkdir()
        (self.dist / "release.pub").symlink_to(self.root / "absent")
        self.assertNotEqual(self.cli().returncode, 0)
        self.assertTrue((self.dist / "release.pub").is_symlink())
        (self.dist / "release.pub").unlink()
        self.dist.chmod(0o500)
        try:
            self.assertNotEqual(self.cli().returncode, 0)
            self.assertEqual(list(self.dist.iterdir()), [])
        finally:
            self.dist.chmod(0o700)
        # Fail after one complete file is published; no attestation or success may be emitted.
        prelude = ("from unittest.mock import patch; original=g.os.link; counter=iter(range(10)); "
                   "g.os.link=lambda *a, **k: original(*a, **k) if next(counter)==0 "
                   "else (_ for _ in ()).throw(OSError('injected publication failure'))")
        result = self.cli(prelude=prelude)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"DSSE_SIGNING_COMPLETE", result.stdout)
        self.assertIn(b"output_may_be_incomplete", result.stderr)
        self.assertFalse((self.dist / "provenance-attestation.json").exists())

    def test_sbom_only_rechecks_signed_output_conflicts_at_publication(self):
        self.dist.mkdir()
        prelude = ("original=g.publish_outputs; "
                   "g.publish_outputs=lambda stage, dest, outputs: "
                   "(g.Path(dest, 'release.pub').write_text('concurrent-existing-key'), "
                   "original(stage, dest, outputs))[-1]")
        options = ["--workspace", str(ROOT), "--dist", str(self.dist), "--sbom-only"]
        result = self.cli(options, prelude=prelude, optimized=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn(b"SBOM_ONLY_COMPLETE", result.stdout)
        self.assertEqual({p.name for p in self.dist.iterdir()}, {"release.pub"})
        self.assertEqual((self.dist / "release.pub").read_text(), "concurrent-existing-key")

    def test_parallel_runs_have_private_outputs_and_no_shared_cleanup(self):
        destinations = [self.root / "one", self.root / "two"]
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(lambda dest: self.cli(self.options(dest)), destinations))
        self.assertEqual([result.returncode for result in results], [0, 0])
        for destination in destinations:
            self.assertEqual({p.name for p in destination.iterdir()}, set(generator.SBOM_OUTPUTS + generator.SIGNED_OUTPUTS))


if __name__ == "__main__":
    unittest.main()
