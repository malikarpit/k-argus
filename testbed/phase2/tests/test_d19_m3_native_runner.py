"""Zero-skip host unit tests for D19/M3 freeze/thaw, external heartbeat oracle, and 9 bystanders."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from testbed.phase2.guest import d17_m3_native_runner as d17
from testbed.phase2.guest import d19_m3_native_runner as d19
from testbed.phase2.tests.test_d17_m3_native_runner import (
    MockLimaController,
    _sign_dsse,
    build_audit_v2_hex,
    build_o5_payload,
    build_pep_reply_hex,
    build_valid_enrollment_and_boots,
    make_mock_build_dir,
)


def _proc_identity(pid: int, cgroup_id: int, boot_id: str, cgroup_path: str) -> dict:
    return {
        "pid": pid,
        "start_ticks": 1000 + pid,
        "uid": 62600,
        "gid": 62600,
        "host_boot_uuid": boot_id,
        "mount_namespace": 4026531840,
        "netns_inode": 4026532000,
        "cgroup": cgroup_path,
        "cgroup_id": cgroup_id,
    }


class D19M3RunnerTests(unittest.TestCase):
    def _build_capture(self, root: Path) -> Path:
        boots, enrollment, secrets = build_valid_enrollment_and_boots()
        nodes_payload = {}
        for idx, node in enumerate(d17.NODES, 1):
            cid = enrollment[node]["cgroup_id"]
            boot_id = enrollment[node]["boot_id"]
            auth_priv = secrets[node]["authority_priv"]
            bystanders = [n for n in d17.NODES if n != node]
            mode = "admitted_thaw" if idx % 2 == 1 else "bounded_expiry"

            freeze_cap = f"cap-d19-freeze-{node}"
            freeze_o5 = build_o5_payload(
                cap_id=freeze_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                action_type=d17.M3_ACTION_TYPES["CgroupFreeze"],
            )
            freeze_audit, _ = build_audit_v2_hex(
                audit_id=f"audit-freeze-{node}", cap_id=freeze_cap,
                proposal_id=f"prop-{freeze_cap}", outcome=1, pep_id=node,
            )
            freeze_action = {
                "boottime_ns": 5_000_000,
                "o5_payload_hex": freeze_o5.hex(),
                "o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", freeze_o5)).decode("ascii"),
                "pep_reply_hex": build_pep_reply_hex(1, 3, 100_000),
                "audit_record_hex": freeze_audit,
            }

            thaw_cap = f"cap-d19-thaw-{node}"
            thaw_o5 = build_o5_payload(
                cap_id=thaw_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                action_type=d17.M3_ACTION_TYPES["CgroupThaw"],
            )
            thaw_audit, _ = build_audit_v2_hex(
                audit_id=f"audit-thaw-{node}", cap_id=thaw_cap,
                proposal_id=f"prop-{thaw_cap}", outcome=1, pep_id=node,
            )
            thaw_action = {
                "boottime_ns": 8_000_000,
                "o5_payload_hex": thaw_o5.hex(),
                "o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", thaw_o5)).decode("ascii"),
                "pep_reply_hex": build_pep_reply_hex(1, 3, 95_000),
                "audit_record_hex": thaw_audit,
            }

            target_id = _proc_identity(2000 + idx, cid, boot_id, f"/system.slice/kargus-d19-{node}.service")
            controls = [
                {
                    "phase": phase,
                    "oracle_heartbeat": 50 + p_idx * 10,
                    "processes": {
                        role: _proc_identity(3000 + idx * 10 + r_idx, 90000 + idx, boot_id, f"/system.slice/{role}.service")
                        for r_idx, role in enumerate(d19.CONTROL_ROLES)
                    },
                }
                for p_idx, phase in enumerate(("before", "frozen", "after"), 1)
            ]
            samples = [
                {"boottime_ns": 1_000_000, "frozen": False, "cgroup_freeze_readback": "0", "heartbeat": 10,
                 "bystander_heartbeats": {b: 100 + bi for bi, b in enumerate(bystanders)}},
                {"boottime_ns": 2_000_000, "frozen": False, "cgroup_freeze_readback": "0", "heartbeat": 20,
                 "bystander_heartbeats": {b: 110 + bi for bi, b in enumerate(bystanders)}},
                {"boottime_ns": 3_000_000, "frozen": True, "cgroup_freeze_readback": "1", "heartbeat": 20,
                 "bystander_heartbeats": {b: 120 + bi for bi, b in enumerate(bystanders)}},
                {"boottime_ns": 4_000_000, "frozen": True, "cgroup_freeze_readback": "1", "heartbeat": 20,
                 "bystander_heartbeats": {b: 130 + bi for bi, b in enumerate(bystanders)}},
                {"boottime_ns": 5_000_000, "frozen": False, "cgroup_freeze_readback": "0", "heartbeat": 31,
                 "bystander_heartbeats": {b: 140 + bi for bi, b in enumerate(bystanders)}},
            ]
            node_rec = {
                "node_id": node,
                "recovery_mode": mode,
                "freeze_action": freeze_action,
                "negatives": {
                    "parent_cgroup_write_refused": {"boottime_ns": 1_000_000, "pep_reply_hex": build_pep_reply_hex(10, 0, 1000), "post_freeze_readback": "0"},
                    "control_cgroup_write_refused": {"boottime_ns": 2_000_000, "pep_reply_hex": build_pep_reply_hex(10, 0, 1000), "post_freeze_readback": "0"},
                    "wrong_target_undo_refused": {"boottime_ns": 3_000_000, "pep_reply_hex": build_pep_reply_hex(5, 0, 1000), "post_freeze_readback": "0"},
                },
                "target_identity_before": target_id,
                "target_identity_after": dict(target_id),
                "controls": controls,
                "samples": samples,
                "stages": {
                    "attempted": {"action": "CgroupFreeze", "cgroup_id": cid},
                    "admitted": {"outcome_code": 1, "capability_id": freeze_cap},
                    "applied": {"freeze_written": "1", "cgroup_id": cid},
                    "observed": {"paused_heartbeat": 20, "bystanders_live": 9},
                    "recovered": {"resumed_heartbeat": 31, "post_freeze_state": "0"},
                },
            }
            if mode == "admitted_thaw":
                node_rec["thaw_action"] = thaw_action
            else:
                node_rec["pep_stdout"] = f"Supervised restoration for expired lease {freeze_cap}: FullyThawed\n"
            nodes_payload[node] = node_rec

        capture_dir = root / "capture"
        capture_dir.mkdir(parents=True, exist_ok=True)
        binding = d17.bind_phase2_lima()
        (capture_dir / "d19-m3-result.json").write_text(
            json.dumps({
                "schema": "kargus.d19.m3.native-result.v1",
                "lima_home": str(binding.lima_home),
                "cases": list(d19.REQUIRED_D19_CASES),
                "boots": boots,
                "enrollment": enrollment,
                "nodes": nodes_payload,
            })
        )
        return capture_dir

    def test_valid_10_node_d19_capture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            report = d19.verify_d19_m3_capture(capture)
            self.assertEqual(report["status"], "PASS_D19_M3_HOST_VERIFIED")
            self.assertEqual(report["nodes_verified"], 10)

    def test_rejects_bystander_stall_target_restart_and_bad_thaw_sig(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            raw = json.loads((capture / "d19-m3-result.json").read_text())

            stalled = copy.deepcopy(raw)
            stalled["nodes"]["node-01"]["samples"][3]["bystander_heartbeats"]["node-09"] = (
                stalled["nodes"]["node-01"]["samples"][1]["bystander_heartbeats"]["node-09"]
            )
            (capture / "d19-m3-result.json").write_text(json.dumps(stalled))
            with self.assertRaisesRegex(d17.RunnerError, "bystander node-09 stalled"):
                d19.verify_d19_m3_capture(capture)

            restarted = copy.deepcopy(raw)
            restarted["nodes"]["node-03"]["target_identity_after"]["start_ticks"] += 1
            (capture / "d19-m3-result.json").write_text(json.dumps(restarted))
            with self.assertRaisesRegex(d17.RunnerError, "changed incarnation"):
                d19.verify_d19_m3_capture(capture)

            bad_thaw = copy.deepcopy(raw)
            sig = bytearray(base64.b64decode(bad_thaw["nodes"]["node-01"]["thaw_action"]["o5_sig_b64"]))
            sig[0] ^= 0xFF
            bad_thaw["nodes"]["node-01"]["thaw_action"]["o5_sig_b64"] = base64.b64encode(bytes(sig)).decode("ascii")
            (capture / "d19-m3-result.json").write_text(json.dumps(bad_thaw))
            with self.assertRaisesRegex(d17.RunnerError, "DSSE Ed25519"):
                d19.verify_d19_m3_capture(capture)

    def test_activate_mocked_2vm_and_plan_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_dir = make_mock_build_dir(tmp_path / "build")
            with self.assertRaisesRegex(d17.RunnerError, "--activate"):
                d19.run_live_d19_m3(activate=False, out_dir=tmp_path / "out", build_dir=build_dir)
            fixture_cap = self._build_capture(tmp_path / "fixture")
            cap_json = json.loads((fixture_cap / "d19-m3-result.json").read_text())
            ok_lima = MockLimaController(capture_json=cap_json)
            live_out = tmp_path / "live"
            with mock.patch.object(d17, "_default_lima_exec", side_effect=ok_lima):
                rc = d19.main(["--activate", "--out-dir", str(live_out), "--build-dir", str(build_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((live_out / "d19-m3-result.json").is_file())
            self.assertEqual(ok_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            self.assertEqual(d19.main(["--plan", str(tmp_path / "plan")]), 0)
            self.assertTrue((tmp_path / "plan/d19-m3-plan.json").is_file())


if __name__ == "__main__":
    unittest.main()
