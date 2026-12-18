"""Bounded bystander writer and failed-start cleanup checks on the host."""
from pathlib import Path
import os
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from testbed.phase2.guest import d19_live_fixture as fixture


class BystanderTests(unittest.TestCase):
    def test_counter_writes_only_its_fresh_owned_file(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o700)
            with patch.object(fixture.time, "monotonic", side_effect=[0, 0, 21]), \
                    patch.object(fixture.time, "sleep"):
                fixture.counter(root / "heartbeat")
            self.assertEqual((root / "heartbeat").read_bytes(), b"1\n")
            self.assertEqual((root / "heartbeat").stat().st_uid, os.geteuid())
            with self.assertRaises(FileExistsError):
                fixture.counter(root / "heartbeat")

    def test_counter_refuses_writable_parent_and_symlink(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            root.chmod(0o755)
            with self.assertRaises(ValueError):
                fixture.counter(root / "heartbeat")
            root.chmod(0o700)
            other = root / "bystander"
            other.write_bytes(b"unchanged")
            (root / "heartbeat").symlink_to(other)
            with self.assertRaises(OSError):
                fixture.counter(root / "heartbeat")
            self.assertEqual(other.read_bytes(), b"unchanged")

    def test_failed_bystander_start_still_stops_and_reaps_only_its_unit(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            launcher = Mock()
            props = {"LoadState": "not-found", "MainPID": "0", "ActiveState": "inactive"}
            with (patch.object(fixture.sys, "platform", "linux"),
                  patch.object(fixture.os, "geteuid", return_value=0),
                  patch.object(fixture.os, "chown"),
                  patch.object(fixture.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=501, pw_gid=20)),
                  patch.object(fixture.guest, "_properties", return_value=props),
                  patch.object(fixture.subprocess, "Popen", return_value=launcher),
                  patch.object(fixture.time, "monotonic", side_effect=[0, 4]),
                  patch.object(fixture.controller, "publish"),
                  patch.object(fixture.guest, "_command") as command):
                with self.assertRaisesRegex(TimeoutError, "bystander"):
                    with fixture.bystander(root, root, {"PYTHONPATH": str(root)}):
                        self.fail("unready bystander must not release trial")
                command.assert_called_once_with(["systemctl", "stop", "kargus-d19-control-" + root.name], timeout=5)
                launcher.wait.assert_called_once_with(timeout=5)
