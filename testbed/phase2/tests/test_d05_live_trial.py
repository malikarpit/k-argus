import importlib.util
from pathlib import Path
import selectors
import os
import tempfile
import unittest
from unittest import mock
from types import SimpleNamespace

SCRIPT = Path(__file__).resolve().parents[1] / "guest" / "d05_live_trial.py"
spec = importlib.util.spec_from_file_location("d05_live_trial", SCRIPT)
trial = importlib.util.module_from_spec(spec)
spec.loader.exec_module(trial)


class LiveTrialCommandTests(unittest.TestCase):
    @mock.patch.object(trial.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=991))
    def test_command_is_fixed_and_has_live_limits(self, _user):
        argv = trial.unit_argv("kargus-d05-" + "a" * 32, "incident", Path("/run/private/work"), 32123,
                               Path("/run/private/gate.sock"))
        joined = " ".join(argv)
        self.assertIn("--property=RuntimeMaxSec=30s", argv)
        self.assertIn("--property=KillMode=control-group", argv)
        self.assertIn("--property=MemoryMax=128M", argv)
        self.assertIn("--property=TasksMax=64", argv)
        self.assertIn("--property=CPUQuota=50%", argv)
        self.assertIn("--property=NoNewPrivileges=true", argv)
        self.assertIn(f"--property=NetworkNamespacePath={trial.NETNS}", argv)
        self.assertIn("--property=CapabilityBoundingSet=", argv)
        self.assertNotIn("--shell", joined)
        self.assertEqual(argv[-5:-3], ["--gate", "incident"])

    def test_arbitrary_recipes_and_units_are_refused(self):
        with self.assertRaises(ValueError):
            trial.unit_argv("kargus-d05-" + "a" * 32, "upload", Path("/tmp/w"), 1, Path("/tmp/g"))
        with self.assertRaises(ValueError):
            trial.unit_argv("other-" + "a" * 32, "benign", Path("/tmp/w"), 1, Path("/tmp/g"))
        self.assertEqual(trial._gate("upload", "/tmp", 1, "/tmp/gate"), 64)

    def test_stream_drain_keeps_bounded_log_and_counts_all_bytes(self):
        read_fd, write_fd = os.pipe()
        selector = selectors.DefaultSelector()
        logs = {"stdout": bytearray(), "stderr": bytearray()}
        totals = {"stdout": 0, "stderr": 0}
        try:
            os.set_blocking(read_fd, False)
            selector.register(read_fd, selectors.EVENT_READ)
            os.write(write_fd, b"x" * (trial.MAX_LOG + 9000))
            os.close(write_fd)
            write_fd = -1
            while selector.get_map():
                trial._drain(selector, {read_fd: "stdout"}, logs, totals)
            self.assertEqual(len(logs["stdout"]), trial.MAX_LOG)
            self.assertEqual(totals["stdout"], trial.MAX_LOG + 9000)
        finally:
            selector.close()
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)

    def test_marker_snapshot_binds_regular_file_identity_and_rejects_symlink(self):
        with tempfile.TemporaryDirectory() as temp:
            marker = Path(temp) / "marker"
            marker.write_bytes(b"untouched")
            marker.chmod(0o400)
            before = trial._marker_snapshot(marker, os.getuid())
            self.assertEqual(trial._marker_snapshot(marker, os.getuid(), before["identity"]), before)
            marker.unlink()
            marker.symlink_to(Path(temp) / "other")
            with self.assertRaises(OSError):
                trial._marker_snapshot(marker, os.getuid())

    def test_heartbeat_reads_decimal_counter_without_following_symlinks(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "heartbeat"
            path.write_text("4\n")
            self.assertEqual(trial._heartbeat(path, os.getuid()), ("4", 4))
            path.unlink()
            path.symlink_to(Path(temp) / "outside")
            with self.assertRaises(OSError):
                trial._heartbeat(path, os.getuid())

    def test_traverse_only_ancestor_allows_known_path_without_listing(self):
        with tempfile.TemporaryDirectory() as temp:
            transit = Path(temp) / "transit"
            transit.mkdir()
            child = transit / "known"
            child.write_text("receipt")
            transit.chmod(0o711)
            trial._check_transit_directory(transit, os.getuid())
            self.assertEqual(child.read_text(), "receipt")

    @mock.patch.object(trial, "_process")
    @mock.patch.object(trial, "_cgroup_snapshot")
    def test_gate_refuses_limits_that_do_not_match_the_contract(self, cgroup, process):
        process.return_value = {"pid": 42, "uid": 991, "cap_eff": "0000000000000000", "no_new_privs": 1,
                                "cgroup": "/system.slice/placeholder", "netns_inode": 5}
        cgroup.return_value = {"processes": [42], "nested_cgroups": [],
                               "memory_max": "134217728", "pids_max": "64",
                               "cpu_max": "50000 100000"}
        name = "kargus-d05-" + "a" * 32
        process.return_value["cgroup"] = f"/system.slice/{name}.service"
        props = {"ActiveState": "active", "KillMode": "control-group", "MainPID": "42",
                 "InvocationID": "run", "ControlGroup": f"/system.slice/{name}.service",
                 "MemoryMax": "134217728", "TasksMax": "64", "RuntimeMaxUSec": "30s"}
        self.assertEqual(trial._check_gate(42, props, 5, 991, name)["process"]["pid"], 42)
        cgroup.return_value["pids_max"] = "63"
        with self.assertRaisesRegex(RuntimeError, "readback failed"):
            trial._check_gate(42, props, 5, 991, name)

    def test_live_trial_refuses_non_linux_host_before_any_side_effect(self):
        with mock.patch.object(trial.sys, "platform", "darwin"), mock.patch.object(trial.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(RuntimeError, "requires Linux guest root"):
                trial._trial("benign")

    def test_coverage_remains_a_fixed_bounded_recipe(self):
        with mock.patch.object(trial.pwd, "getpwnam", return_value=SimpleNamespace(pw_uid=991)):
            argv = trial.unit_argv("kargus-d05-" + "b" * 32, "coverage", Path("/run/work"),
                                   12345, Path("/run/gate.sock"))
        self.assertIn("--property=MemoryMax=128M", argv)
        self.assertEqual(argv[-5:-3], ["--gate", "coverage"])

    def test_sink_requires_a_live_pidfd_and_owned_process_before_ack(self):
        sink = object.__new__(trial.Sink)
        sink.expected_cgroup = "/system.slice/owned.service"
        sink.expected_uid = 991
        process = {"pid": 42, "parent_pid": 41, "uid": 991,
                   "cgroup": sink.expected_cgroup}
        with mock.patch.object(trial.os, "pidfd_open", return_value=77, create=True), \
                mock.patch.object(trial.os, "close") as close, \
                mock.patch.object(trial, "_process", return_value=process), \
                mock.patch.object(trial.Path, "read_text", return_value="Pid:\t42\n") as info:
            self.assertTrue(sink.witness({"pid": 42, "ppid": 41})["pidfd_alive_at_readback"])
            info.return_value = "Pid:\t-1\n"
            with self.assertRaises(ValueError):
                sink.witness({"pid": 42, "ppid": 41})
            info.return_value = "Pid:\t42\n"
            process["cgroup"] = "/system.slice/bystander.service"
            with self.assertRaises(ValueError):
                sink.witness({"pid": 42, "ppid": 41})
            self.assertEqual(close.call_count, 3)


if __name__ == "__main__":
    unittest.main()
