import unittest
from pathlib import Path

from check_assessor_unit import violations


BASE = (Path(__file__).resolve().parents[2] / "deploy/systemd/kargus-assess.service").read_text()


class AssessorUnitPolicyTests(unittest.TestCase):
    def test_repository_base_unit(self):
        self.assertEqual(violations(BASE), [])

    def test_capability_grant_or_missing_reset_is_rejected(self):
        for key in ("CapabilityBoundingSet", "AmbientCapabilities"):
            with self.subTest(key=key):
                self.assertTrue(violations(BASE.replace(key + "=\n", key + "=CAP_SYS_PTRACE\n")))
                self.assertTrue(violations(BASE.replace(key + "=\n", "")))

    def test_privileged_executable_or_account_is_rejected(self):
        for prefix in ("+", "!", "!!", "-!", "|+", "@-:+", '"!'):
            with self.subTest(prefix=prefix):
                self.assertTrue(violations(BASE.replace("ExecStart=", "ExecStart=" + prefix)))
        self.assertTrue(violations(BASE.replace("User=_kargus-assess", "User=root")))

    def test_privilege_or_network_relaxation_is_rejected(self):
        for old, new in (("NoNewPrivileges=true", "NoNewPrivileges=false"),
                         ("PrivateNetwork=true", "PrivateNetwork=false"),
                         ("RestrictAddressFamilies=AF_UNIX", "RestrictAddressFamilies=AF_UNIX AF_INET")):
            with self.subTest(old=old):
                self.assertTrue(violations(BASE.replace(old, new)))

    def test_ambiguous_base_unit_is_rejected(self):
        self.assertTrue(violations("[Unit]\nDescription=Missing service\n"))
        self.assertTrue(violations(BASE + "\n[Service]\nUser=root\n"))


if __name__ == "__main__":
    unittest.main()
