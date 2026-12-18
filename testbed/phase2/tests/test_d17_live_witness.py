"""Check the live-witness joins against explicitly simulated proc readbacks."""
import hashlib
import json
import socket
import struct
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

from testbed.phase2.guest import d17_live_witness as model


class LiveWitnessTests(unittest.TestCase):
    def test_ready_line_cannot_claim_a_different_pid(self):
        connection = Mock()
        connection.getsockopt.return_value = struct.pack("3i", 202, 501, 20)
        with patch.object(socket, "SO_PEERCRED", 17, create=True):
            connection.recv.side_effect = [b"READY ", b"202\n"]
            self.assertEqual(model.ready_child(connection, 501), 202)
            connection.recv.side_effect = [b"READY 201\n"]
            with self.assertRaisesRegex(ValueError, "peer identity"):
                model.ready_child(connection, 501)

    def test_leaf_reads_bind_both_signed_anchors_and_reject_extra_member(self):
        boot = "9f5b1d2d-276c-47b3-8522-68b82fa7cc9e"
        group = "/system.slice/kargus-d17-" + "a" * 32 + ".service"
        parent = SimpleNamespace(host_boot_uuid=boot, cgroup_uuid="5269", pidfd_birth_nsec=1_000_000_003,
                                 host_pid=201, mnt_ns_id=77)
        child = SimpleNamespace(host_boot_uuid=boot, cgroup_uuid="5269", pidfd_birth_nsec=1_100_000_002,
                                host_pid=202, mnt_ns_id=77)
        common = dict(uid=501, cgroup=group, cgroup_id=5269, netns_inode=22, no_new_privs=1,
                      cap_eff="0000000000000000", host_boot_uuid=boot, clock_tick_hz=100, mount_namespace=77)
        rows = [dict(common, pid=201, parent_pid=1, start_ticks=100),
                dict(common, pid=202, parent_pid=201, start_ticks=110)]
        leaf = dict(inode=5269, processes=[201, 202], nested_cgroups=[])
        with (patch.object(model.os, "pidfd_open", side_effect=lambda pid: pid + 1000, create=True),
              patch.object(model.os, "close") as close,
              patch.object(model.trial, "_cgroup_snapshot", return_value=leaf) as snapshot,
              patch.object(model.trial, "_process", side_effect=lambda pid: rows[pid - 201]),
              patch.object(model.Path, "read_text", side_effect=["Pid:\t201\n", "Pid:\t202\n"]),
              patch.object(model.time, "CLOCK_BOOTTIME", 7, create=True),
              patch.object(model.time, "clock_gettime_ns", return_value=2_000_000_000)):
            witness = model.live_scope(group, parent, child, 501, 22)
            self.assertEqual([row["pid"] for row in witness["processes"]], [201, 202])
            digest = hashlib.sha256(json.dumps(witness, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
            encoded = model.model_bytes(witness, parent, child, "/var/lib/demo/marker", 8082).decode()
            self.assertIn(f"independent_witness=sha256:{digest}\n", encoded)
            self.assertIn(f"current_members=proc:v1:{boot}:5269:1000000003:201:77|"
                          f"proc:v1:{boot}:5269:1100000002:202:77\n", encoded)
            self.assertIn("valid_until_boottime_ns=32000000000\n", encoded)
            with self.assertRaisesRegex(ValueError, "input limit"):
                model.model_bytes(witness, parent, child, "/" + "x" * 4090 + "/marker", 8082)
            snapshot.return_value = dict(leaf, processes=[201, 202, 203])
            with self.assertRaisesRegex(ValueError, "membership"):
                model.live_scope(group, parent, child, 501, 22)
            self.assertEqual([call.args[0] for call in close.call_args_list], [1202, 1201, 1202, 1201])
