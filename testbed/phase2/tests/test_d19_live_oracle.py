"""Independent fixtures for finite D19 observation predicates and identity."""
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from testbed.phase2.guest import d19_live_oracle as oracle


class OracleTests(unittest.TestCase):
    def test_pid_reuse_namespace_and_cgroup_changes_refuse(self):
        original = {"pid": 42, "start_ticks": 200, "uid": 993, "gid": 984,
                    "host_boot_uuid": "boot", "mount_namespace": 10, "time_namespace": 12, "netns_inode": 11,
                    "cgroup": "/owned", "cgroup_id": 77}
        for field in oracle.IDENTITY:
            changed = dict(original)
            changed[field] = "changed" if isinstance(changed[field], str) else changed[field] + 1
            with self.subTest(field=field), self.assertRaises(ValueError):
                oracle.match(changed, original)
        oracle.match(dict(original), original)

    def sequence(self):
        return [
            {"boottime_ns": 1, "frozen": False, "heartbeat": 1, "bystander_counter": 10},
            {"boottime_ns": 2, "frozen": True, "heartbeat": 2, "bystander_counter": 11},
            {"boottime_ns": 3, "frozen": True, "heartbeat": 2, "bystander_counter": 12},
            {"boottime_ns": 4, "frozen": False, "heartbeat": 3, "bystander_counter": 13},
        ]

    def test_stall_resume_and_bystander_progress_required_together(self):
        samples = self.sequence()
        result = oracle.terminal(samples)
        self.assertTrue(result["complete_observation"])
        self.assertEqual(result["gate_acceptance"], "UNADJUDICATED")
        self.assertFalse(oracle.terminal(samples, "identity changed")["complete_observation"])
        for change in ("no_resume", "bystander_stall", "target_progress_while_frozen", "no_before"):
            rows = self.sequence()
            if change == "no_resume":
                rows[-1]["heartbeat"] = 2
            elif change == "bystander_stall":
                rows[2]["bystander_counter"] = 11
            elif change == "target_progress_while_frozen":
                rows[2]["heartbeat"] = 3
            else:
                rows = rows[1:]
            with self.subTest(change=change):
                self.assertFalse(oracle.terminal(rows)["complete_observation"])

    def test_counter_refuses_symlink_and_invalid_or_oversized_data(self):
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "heartbeat"
            path.write_text("7\n")
            self.assertEqual(oracle.counter(path, path.stat().st_uid), 7)
            for data in ("0", "not-a-counter", "1" * 65):
                path.write_text(data)
                with self.assertRaises(ValueError):
                    oracle.counter(path, path.stat().st_uid)
            path.write_text("7")
            alias = path.with_name("alias")
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                oracle.counter(alias, path.stat().st_uid)

    def test_deadline_and_stop_preserve_explicit_incomplete_summary(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for stopped in (False, True):
                stop = threading.Event()
                if stopped:
                    stop.set()
                output = root / ("stopped.ndjson" if stopped else "expired.ndjson")
                with patch.object(oracle, "process") as read:
                    result = oracle.observe(root, output, time.monotonic() - 1, {}, stop)
                read.assert_not_called()
                self.assertFalse(result["complete_observation"])
                self.assertEqual(json.loads(output.read_text())["kind"], "summary")

    def test_initial_heartbeat_waits_but_later_disappearance_refuses(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "workload").mkdir()
            bystander = root / "bystander"
            bystander.write_text("1")
            uid = bystander.stat().st_uid
            self.assertIsNone(oracle.progress(root, uid, bystander, uid, False))
            heartbeat = root / "workload/heartbeat"
            heartbeat.write_text("2")
            self.assertEqual(oracle.progress(root, uid, bystander, uid, False), (2, 1))
            heartbeat.unlink()
            with self.assertRaises(FileNotFoundError):
                oracle.progress(root, uid, bystander, uid, True)

    def test_independent_proc_parser_uses_kernel_fields(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            proc = root / "proc/42"
            (proc / "ns").mkdir(parents=True)
            fields = ["0"] * 20
            fields[19] = "987"
            (proc / "stat").write_text("42 (name with ) punctuation) " + " ".join(fields))
            (proc / "status").write_text("Uid:\t993 993 993 993\nGid:\t984 984 984 984\n")
            (proc / "cgroup").write_text("0::/owned\n")
            for name in ("mnt", "net", "time"):
                (proc / "ns" / name).touch()
            (root / "proc/sys/kernel/random").mkdir(parents=True)
            (root / "proc/sys/kernel/random/boot_id").write_text("boot\n")
            (root / "sys/fs/cgroup/owned").mkdir(parents=True)
            real_path = Path
            def local(value):
                value = str(value)
                return root / value.lstrip("/") if value.startswith("/") else real_path(value)
            with patch.object(oracle, "Path", side_effect=local):
                observed = oracle.process(42)
            self.assertEqual(observed["start_ticks"], 987)
            self.assertEqual(observed["uid"], 993)
            self.assertEqual(observed["gid"], 984)
            self.assertEqual(observed["host_boot_uuid"], "boot")
            self.assertEqual(observed["cgroup_id"], (root / "sys/fs/cgroup/owned").stat().st_ino)


if __name__ == "__main__":
    unittest.main()
