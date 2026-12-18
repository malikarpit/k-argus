"""Check exact-target fixture authority without changing host processes."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from testbed.phase2.guest import d18_live_fixture as fixture


class FixtureTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.child = {"pid": 123, "clock_tick_hz": 100, "start_ticks": 12,
                      "uid": 501, "cgroup": "/system.slice/owned.service"}
        self.scope = {"processes": [{"pid": 122}, self.child], "cgroup": {"inode": 77}}
        (self.root / "scope.json").write_text(json.dumps(self.scope))
        self.target = {"target_pid": 123, "target_cgroup": "77", "target_birth_ns": 120_000_001}

    def test_changed_identity_is_never_mutation_authority(self):
        for key, value in (("target_pid", 124), ("target_cgroup", "88"), ("target_birth_ns", 100_000_000)):
            with self.subTest(field=key), patch.object(fixture.guest, "_process", return_value=self.child), \
                    patch.object(fixture.os, "pidfd_open", create=True) as opened:
                with self.assertRaises(ValueError):
                    fixture.apply_change(self.root, dict(self.target, **{key: value}), "target-exit", [])
                opened.assert_not_called()

    def test_pidfd_pinned_then_rechecked_before_exit(self):
        handles = []
        with (patch.object(fixture.guest, "_process", return_value=self.child),
              patch.object(fixture.os, "pidfd_open", return_value=88, create=True),
              patch.object(fixture.signal, "pidfd_send_signal", create=True) as terminate,
              patch.object(fixture.select, "select", return_value=([88], [], []))):
            result = fixture.apply_change(self.root, self.target, "target-exit", handles)
            terminate.assert_called_once_with(88, fixture.signal.SIGTERM)
        self.assertTrue(result["old_pidfd_exited"])
        self.assertEqual(handles, [88])

    def test_changed_process_after_pin_is_not_signalled(self):
        with (patch.object(fixture.guest, "_process", side_effect=[self.child, dict(self.child, start_ticks=99)]),
              patch.object(fixture.os, "pidfd_open", return_value=88, create=True),
              patch.object(fixture.signal, "pidfd_send_signal", create=True) as terminate):
            with self.assertRaisesRegex(ValueError, "after pidfd"):
                fixture.apply_change(self.root, self.target, "target-exit", [])
            terminate.assert_not_called()

    def test_restart_requires_distinct_actual_invocation_and_original_pidfd_exit(self):
        handles = []
        with (patch.object(fixture.guest, "_process", return_value=self.child),
              patch.object(fixture.os, "pidfd_open", return_value=88, create=True),
              patch.object(fixture.guest, "_command") as command,
              patch.object(fixture.guest, "_properties", return_value={"ActiveState": "active", "MainPID": "122"}),
              patch.object(fixture.select, "select", return_value=([88], [], []))):
            with self.assertRaisesRegex(ValueError, "distinct incarnation"):
                fixture.apply_change(self.root, self.target, "target-restart", handles)
            command.assert_called_once_with(["systemctl", "restart", "kargus-d17-" + self.root.name], timeout=3)

    def test_restart_waits_for_final_workload_uid_and_not_privileged_launcher(self):
        final = dict(self.child, pid=456, gid=20, no_new_privs=1, cap_eff="0000000000000000")
        self.child.update(gid=20)
        (self.root / "scope.json").write_text(json.dumps(self.scope))
        launcher = dict(final, uid=0, gid=0, no_new_privs=0, cap_eff="000001ffffffffff")
        with (patch.object(fixture.guest, "_process", side_effect=[self.child, self.child, launcher, final, final]),
              patch.object(fixture.os, "pidfd_open", return_value=88, create=True),
              patch.object(fixture.guest, "_command"),
              patch.object(fixture.guest, "_properties", return_value={"ActiveState": "active", "MainPID": "456"}),
              patch.object(fixture.select, "select", return_value=([88], [], []))):
            result = fixture.apply_change(self.root, self.target, "target-restart", [])
        self.assertEqual(result["replacement_parent"], final)

    def test_cleanup_attempts_all_owned_handles_even_after_close_error(self):
        with patch.object(fixture.os, "close", side_effect=[OSError("first"), None]) as close:
            with self.assertRaisesRegex(RuntimeError, "incomplete"):
                fixture.cleanup_handles([11, 22])
            self.assertEqual([call.args[0] for call in close.call_args_list], [22, 11])

    def test_live_worker_never_races_handle_cleanup_and_records_incomplete(self):
        from unittest.mock import Mock
        thread = Mock()
        thread.is_alive.return_value = True
        with patch.object(fixture, "cleanup_handles") as cleanup:
            with self.assertRaisesRegex(RuntimeError, "outer reconciliation"):
                fixture.finish_handles(self.root, thread, [11])
            cleanup.assert_not_called()
        self.assertFalse(json.loads((self.root / "fixture-cleanup.json").read_text())["restored"])

    def test_owned_relay_group_is_checked_even_after_wrapper_exits(self):
        from unittest.mock import Mock
        relay = Mock(pid=12345)
        checks = 0
        def group_signal(pid, sig):
            nonlocal checks
            if sig == 0:
                checks += 1
                if checks > 1:
                    raise ProcessLookupError()
        with patch.object(fixture.os, "killpg", side_effect=group_signal) as kill:
            fixture.stop_relay(relay)
        self.assertEqual(kill.call_args_list[1].args, (12345, fixture.signal.SIGTERM))
        relay.wait.assert_called_once_with(timeout=2)

    def test_post_delivery_reads_replacement_leaf_and_refuses_frozen_state(self):
        leaf = self.root / "owned"
        leaf.mkdir()
        (leaf / "cgroup.freeze").write_text("0\n")
        (leaf / "cgroup.events").write_text("populated 1\nfrozen 0\n")
        process = dict(self.child, pid=456, cgroup="/owned", cgroup_id=leaf.stat().st_ino)
        change = {"scenario": "target-restart", "replacement_parent": process}
        with (patch.object(fixture.guest, "_process", return_value=process),
              patch.object(fixture, "Path", side_effect=lambda value: self.root if value == "/sys/fs/cgroup" else Path(value)),
              patch.object(fixture.time, "CLOCK_BOOTTIME", 7, create=True),
              patch.object(fixture.time, "clock_gettime_ns", return_value=42)):
            result = fixture.post_delivery_state(change, {"outcome_code": 5})
            self.assertEqual(result["inode"], leaf.stat().st_ino)
            self.assertEqual(result["kernel_state"]["cgroup.freeze"], "0")
            self.assertEqual(result["process"]["pid"], 456)
            (leaf / "cgroup.freeze").write_text("1\n")
            with self.assertRaisesRegex(ValueError, "frozen or unknown"):
                fixture.post_delivery_state(change, {"outcome_code": 5})
