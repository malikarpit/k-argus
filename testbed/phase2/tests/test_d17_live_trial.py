"""Exercise the D17 relay frame boundary without starting systemd units."""
from contextlib import ExitStack
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import time
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from testbed.phase2.guest import d17_live_trial as trial
from testbed.phase2.guest import d17_freezer_probe as freezer_probe


class FreezerDelegationTests(unittest.TestCase):
    def test_denied_reduced_uid_open_blocks_release(self):
        with tempfile.TemporaryDirectory() as temporary:
            leaf = Path(temporary)
            (leaf / "cgroup.freeze").write_text("0\n")
            real_fstat = os.fstat
            owner = [0]
            pep = SimpleNamespace(pw_uid=1234, pw_gid=2345)

            def metadata(fd):
                value = real_fstat(fd)
                return SimpleNamespace(st_ino=value.st_ino, st_dev=value.st_dev,
                                       st_mode=value.st_mode, st_uid=owner[0], st_gid=pep.pw_gid)

            with (patch.object(trial.os, "fstat", side_effect=metadata),
                  patch.object(trial.os, "fchown", side_effect=lambda *_: owner.__setitem__(0, pep.pw_uid)),
                  patch.object(trial.subprocess, "run", side_effect=subprocess.CalledProcessError(1, "probe")) as check):
                with self.assertRaises(subprocess.CalledProcessError):
                    trial.delegate_freezer({"cgroup": {"path": str(leaf), "inode": leaf.stat().st_ino}}, pep)
                command = check.call_args.args[0]
                self.assertEqual(command[0], "setpriv")
                for option in ("--clear-groups", "--bounding-set=-all", "--inh-caps=-all", "--ambient-caps=-all"):
                    self.assertIn(option, command)

    def test_permission_failure_never_sends_go(self):
        gate, connection = Mock(), Mock()
        gate.accept.return_value = connection, None
        connection.__enter__ = Mock(return_value=connection)
        connection.__exit__ = Mock(return_value=False)
        parent, child = SimpleNamespace(host_pid=101), SimpleNamespace(host_pid=102)
        anchors = {role: ({"message": SimpleNamespace(exec=SimpleNamespace(anchor=anchor))},)
                   for role, anchor in (("parent", parent), ("child", child))}
        props = {"MainPID": "101", "ControlGroup": "/owned", "ActiveState": "active",
                 "KillMode": "control-group", "InvocationID": "fresh"}

        def captured(*args):
            role = args[5]
            def event(uid, cgroup):
                return SimpleNamespace(exec=SimpleNamespace(uid=uid, anchor=SimpleNamespace(
                    host_pid=101, cgroup_uuid=cgroup)))
            self.assertIsNone(role("exec", event(0, "77")))
            self.assertIsNone(role("exec", event(1234, "88")))
            self.assertEqual(role("exec", event(1234, "77")), "parent")
            return anchors

        with (patch.object(trial.witness, "ready_child", return_value=102),
              patch.object(trial.guest, "_properties", return_value=props),
              patch.object(trial.guest, "_cgroup_snapshot", return_value={"inode": 77}),
              patch.object(trial.capture, "wait_for", side_effect=captured),
              patch.object(trial.witness, "live_scope", return_value={}),
              patch.object(trial, "delegate_freezer", side_effect=PermissionError("no DAC access")),
              patch.object(trial, "publish") as publish):
            with self.assertRaisesRegex(PermissionError, "no DAC access"):
                trial.release_child(gate, "owned", "/owned", 1234, 9, Mock(),
                                    (Path("/run/producer"), Path("/run/receiver")), b"key", Mock(), Mock())
        connection.sendall.assert_not_called()
        publish.assert_not_called()


class FreezerProbeTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.leaf = Path(self.temporary.name)
        self.control = self.leaf / "cgroup.freeze"
        self.control.write_bytes(b"0\n")
        info = self.control.stat()
        self.args = [self.leaf, info.st_dev, self.leaf.stat().st_ino, info.st_ino,
                     os.geteuid(), os.getegid()]

    def test_exact_file_open_does_not_change_bytes(self):
        with patch.object(freezer_probe.os, "write", side_effect=AssertionError("must not write")):
            freezer_probe.probe(*self.args)
        self.assertEqual(self.control.read_bytes(), b"0\n")

    def test_wrong_user_or_replaced_directory_refused_before_control_open(self):
        self.args[-2] += 1
        with self.assertRaises(PermissionError):
            freezer_probe.probe(*self.args)
        self.args[-2] -= 1
        self.args[2] += 1
        with self.assertRaisesRegex(ValueError, "cgroup changed"):
            freezer_probe.probe(*self.args)
        self.assertEqual(self.control.read_bytes(), b"0\n")

    def test_replaced_file_and_symlink_refused_without_write(self):
        self.args[3] += 1
        with self.assertRaisesRegex(ValueError, "freezer identity"):
            freezer_probe.probe(*self.args)
        self.control.unlink()
        bystander = self.leaf / "bystander"
        bystander.write_bytes(b"unchanged\n")
        self.control.symlink_to(bystander)
        with self.assertRaises(OSError):
            freezer_probe.probe(*self.args)
        self.assertEqual(bystander.read_bytes(), b"unchanged\n")


class TrialTransportTests(unittest.TestCase):
    def test_effect_wait_is_bounded_and_receipt_binds_original_incarnation(self):
        import json
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            with patch.object(trial, "remaining", side_effect=TimeoutError("no effect oracle")):
                with self.assertRaisesRegex(TimeoutError, "no effect oracle"):
                    trial.await_effect_observation(root, 101, 77)
            receipt = root / "effect-observation.json"
            receipt.write_text(json.dumps({"status": "OBSERVED", "target_pid": 101, "start_ticks": 77}))
            actual = trial.os.fstat
            with patch.object(trial.os, "fstat", side_effect=lambda fd: SimpleNamespace(
                    st_mode=actual(fd).st_mode, st_uid=0, st_size=actual(fd).st_size)):
                trial.await_effect_observation(root, 101, 77)
                with self.assertRaisesRegex(ValueError, "incarnation"):
                    trial.await_effect_observation(root, 101, 88)

    def test_cleanup_still_stops_and_waits_after_freeze_timeout_or_stop_failure(self):
        launcher = Mock()
        with (patch.object(trial.Path, "exists", return_value=True),
              patch.object(trial.Path, "read_text", return_value="frozen 1\n"),
              patch.object(trial, "remaining", side_effect=TimeoutError("freeze unresolved")),
              patch.object(trial.guest, "_command") as command):
            with self.assertRaisesRegex(TimeoutError, "freeze unresolved"):
                trial.stop_workload("kargus-d17-test", "/owned", launcher)
            command.assert_called_once_with(["systemctl", "stop", "kargus-d17-test"], timeout=5)
            launcher.wait.assert_called_once_with(timeout=5)
            launcher.reset_mock()
            command.side_effect = RuntimeError("stop failed")
            with self.assertRaisesRegex(RuntimeError, "stop failed"):
                trial.stop_workload("kargus-d17-test", "/owned", launcher)
            launcher.wait.assert_called_once_with(timeout=5)

    def test_relay_discards_ordinary_proposal_and_retains_exact_controlled_bytes(self):
        schema = trial.proposal_type(Path(__file__).resolve().parents[3])
        ordinary = schema(analytical_model_version="b0;consequence=UNKNOWN").SerializeToString()
        controlled = schema(analytical_model_version="d17-controlled-live-v1;model=test").SerializeToString()
        listener = Mock()
        incoming = []
        with ExitStack() as sockets:
            for proposal in (ordinary, controlled):
                sender, receiver = [sockets.enter_context(s) for s in socket.socketpair()]
                prefix = struct.pack(">I", len(proposal))
                sender.sendall(prefix[:1])
                sender.sendall(prefix[1:] + proposal)
                stream = Mock(wraps=receiver)
                stream.getsockopt.return_value = struct.pack("3i", 109, 501, 20)
                incoming.append((stream, None))
            listener.accept.side_effect = incoming
            with patch.object(socket, "SO_PEERCRED", 17, create=True):
                stream, forwarded, parsed, deadline = trial.read_proposal(listener, 501, schema, time.monotonic() + 1)
            self.assertIs(stream, incoming[1][0])
            self.assertEqual(forwarded, controlled)
            self.assertTrue(parsed.analytical_model_version.startswith("d17-controlled-live-v1;"))
            self.assertGreater(deadline, time.monotonic())
            incoming[0][0].close.assert_called_once()

    def test_truncated_frame_refused(self):
        sender, receiver = socket.socketpair()
        with sender, receiver:
            sender.sendall(b"\x00\x00\x00\x03ab")
            sender.shutdown(socket.SHUT_WR)
            with self.assertRaises(EOFError):
                trial.receive_frame(receiver, time.monotonic() + 1)
