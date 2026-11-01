"""Configuration contracts only; Linux peer-credential behavior needs runtime tests."""
from pathlib import Path
import shlex
import unittest

ROOT = Path(__file__).resolve().parents[2]


def service_arguments(name):
    text = (ROOT / "deploy/systemd" / name).read_text().replace("\\\n", " ")
    command = next(line.removeprefix("ExecStart=") for line in text.splitlines()
                   if line.startswith("ExecStart="))
    return shlex.split(command)


class SignedIngressConfigurationTests(unittest.TestCase):
    def test_assessor_enrolls_distinct_observer_and_mesh_accounts(self):
        arguments = service_arguments("kargus-assess.service")
        self.assertEqual(arguments[arguments.index("--allowed-peer-user") + 1], "_kargus-obs")
        self.assertEqual(arguments[arguments.index("--allowed-peer-mesh-user") + 1], "_kargus-mesh")

    def test_mesh_authenticates_explicit_assessor_uid(self):
        arguments = service_arguments("kargus-mesh.service")
        self.assertEqual(arguments[arguments.index("--assessor-uid") + 1], "${KARGUS_ASSESSOR_UID}")
        example = (ROOT / "deploy/systemd/kargus-mesh.env.example").read_text()
        self.assertIn('KARGUS_ASSESSOR_UID=""', example)

    def test_remote_observer_keys_are_explicitly_separate_from_local_enrollment(self):
        arguments = service_arguments("kargus-assess.service")
        self.assertEqual(arguments[arguments.index("--mesh-evidence-key-file") + 1],
                         "${KARGUS_MESH_VERIFY_KEY_ID}=${KARGUS_MESH_VERIFY_KEY_FILE}")
        example = (ROOT / "deploy/systemd/kargus-assess.env.example").read_text()
        self.assertIn("KARGUS_MESH_VERIFY_KEY_ID=spiffe://", example)
        self.assertIn("KARGUS_MESH_VERIFY_KEY_FILE=", example)
        self.assertEqual(arguments[arguments.index("--mesh-state-dir") + 1], "/var/lib/kargus-assess")
        unit = (ROOT / "deploy/systemd/kargus-assess.service").read_text()
        self.assertIn("StateDirectory=kargus-assess", unit)
        self.assertIn("StateDirectoryMode=0700", unit)


if __name__ == "__main__":
    unittest.main()
