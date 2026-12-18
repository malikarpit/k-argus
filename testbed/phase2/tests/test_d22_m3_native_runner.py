"""Zero-skip host unit tests for D22/M3 all-backends crash/SIGKILL/expiry/partial-undo matrix."""
from __future__ import annotations

import base64
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from testbed.phase2.guest import d17_m3_native_runner as d17
from testbed.phase2.guest import d22_m3_native_runner as d22
from testbed.phase2.tests.test_d17_m3_native_runner import (
    MockLimaController,
    _sign_dsse,
    build_audit_v2_hex,
    build_bpftool_map_raw,
    build_o5_payload,
    build_pep_reply_hex,
    build_valid_enrollment_and_boots,
    make_mock_build_dir,
)


class D22M3RunnerTests(unittest.TestCase):
    def _build_capture(self, root: Path) -> Path:
        boots, enrollment, secrets = build_valid_enrollment_and_boots()
        matrix = {}
        preserved_audits: list[str] = []
        node_idx = 0
        for backend in d22.BACKENDS:
            matrix[backend] = {}
            for scenario in d22.FAULT_SCENARIOS:
                node_idx += 1
                node = d17.NODES[(node_idx - 1) % len(d17.NODES)]
                cid = enrollment[node]["cgroup_id"]
                boot_id = enrollment[node]["boot_id"]
                auth_priv = secrets[node]["authority_priv"]
                peer_key = 77700 + node_idx
                bystanders = [n for n in d17.NODES if n != node]

                init_cap = f"cap-d22-{backend}-{scenario}-{node}"
                init_o5 = build_o5_payload(
                    cap_id=init_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                    action_type=d17.M3_ACTION_TYPES[backend],
                )
                init_audit, init_hash = build_audit_v2_hex(
                    audit_id=f"audit-d22-{node_idx}", cap_id=init_cap,
                    proposal_id=f"prop-{init_cap}", outcome=1, pep_id=node,
                )
                preserved_audits.append(init_audit)

                timeline = []
                for i, ev in enumerate(d22.EXPECTED_TIMELINE, 1):
                    row = {
                        "event": ev,
                        "boottime_ns": 1_000_000_000 + i * 100_000_000,
                        "wall_ns": 1_700_000_000_000_000_000 + i * 100_000_000,
                    }
                    if ev in ("before", "held", "recovered"):
                        delta = 0 if ev == "before" else 10
                        row["bystander_heartbeats"] = {b: 500 + bi + delta for bi, b in enumerate(bystanders)}
                    timeline.append(row)

                terminal_map = {
                    "EXPIRY": "RECOVERED_ON_EXPIRY",
                    "PEP_SIGKILL": "RECOVERED_ON_STARTUP_EXPIRY",
                    "AUTHORITY_LOSS": "SAFE_HOLD_TO_EXPIRY",
                    "REPLAY_AFTER_RESTART": "REPLAY_REJECTED",
                    "PARTIAL_EFFECT": "RECONCILED_SAFE_ROLLBACK",
                    "FAILED_UNDO": "UNDO_REFUSED_BOUNDED_EXPIRY",
                    "AMBIGUOUS_ORACLE": "UNKNOWN",
                }
                flags_val = 7 if backend == "BpfLsmBlock" else 2
                map_during_raw = build_bpftool_map_raw({
                    cid: (flags_val, 9_000_000_000, 9_000_000_000, 9_000_000_000),
                    peer_key: (2, 0, 9_500_000_000, 0),
                })
                if scenario == "AMBIGUOUS_ORACLE":
                    map_after_raw = map_during_raw
                    post_freeze = "1"
                else:
                    map_after_raw = build_bpftool_map_raw({
                        peer_key: (2, 0, 9_500_000_000, 0),
                    })
                    post_freeze = "0"

                cell = {
                    "backend": backend,
                    "scenario": scenario,
                    "node_id": node,
                    "terminal_state": terminal_map[scenario],
                    "timeline": timeline,
                    "initial_o5_payload_hex": init_o5.hex(),
                    "initial_o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", init_o5)).decode("ascii"),
                    "initial_pep_reply_hex": build_pep_reply_hex(1, 3, 90_000),
                    "initial_audit_record_hex": init_audit,
                    "post_freeze_readback": post_freeze,
                    "map_during_raw": map_during_raw,
                    "map_after_raw": map_after_raw,
                    "preserved_peer_map_keys": [peer_key],
                    "stages": {
                        "attempted": {"backend": backend, "scenario": scenario},
                        "admitted": {"outcome_code": 1, "audit_hash_hex": init_hash.hex()},
                        "applied": {"cgroup_id": cid, "backend": backend},
                        "observed": {"oracle_status": "UNKNOWN" if scenario == "AMBIGUOUS_ORACLE" else "VERIFIED"},
                        "recovered": {"post_freeze_readback": post_freeze},
                    },
                }
                if scenario == "EXPIRY":
                    cell["journal_after"] = {
                        "state": "RecoveredOnExpiry",
                        "lease_valid_until_unix_ns": 1_700_000_000_250_000_000,
                    }
                    cell["post_expiry_replay_pep_reply_hex"] = build_pep_reply_hex(7, 0, 10_000)
                elif scenario == "PEP_SIGKILL":
                    cell["old_pep"] = {"pid": 5001, "invocation": "inv-1"}
                    cell["new_pep"] = {"pid": 5099, "invocation": "inv-2"}
                    cell["journal_after"] = {"pep_pid": 5001, "state": "RecoveredOnExpiry"}
                elif scenario == "AUTHORITY_LOSS":
                    cell["outage_proposal_wire_reply_hex"] = ""
                elif scenario == "REPLAY_AFTER_RESTART":
                    cell["replay_pep_reply_hex"] = build_pep_reply_hex(9, 0, 8_000)
                    r_audit, _ = build_audit_v2_hex(
                        audit_id=f"audit-replay-{node_idx}", cap_id=init_cap,
                        proposal_id=f"prop-{init_cap}", outcome=9, pep_id=node, conf_level=0,
                    )
                    cell["replay_audit_record_hex"] = r_audit
                elif scenario == "PARTIAL_EFFECT":
                    bad_ah = bytearray.fromhex(init_audit)
                    bad_ah[-20] ^= 0xFF
                    cell["corrupt_audit_record_hex"] = bytes(bad_ah).hex()
                    rep_cap = f"cap-rep-{node_idx}"
                    rep_o5 = build_o5_payload(
                        cap_id=rep_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                        action_type=d17.M3_ACTION_TYPES["CgroupThaw"],
                    )
                    cell["repair_o5_payload_hex"] = rep_o5.hex()
                    cell["repair_o5_sig_b64"] = base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", rep_o5)).decode("ascii")
                    cell["repair_pep_reply_hex"] = build_pep_reply_hex(1, 3, 70_000)
                elif scenario == "FAILED_UNDO":
                    cell["wrong_undo_pep_reply_hex"] = build_pep_reply_hex(5, 0, 12_000)
                    cell["changed_context_rollback_pep_reply_hex"] = build_pep_reply_hex(15, 0, 12_000)
                elif scenario == "AMBIGUOUS_ORACLE":
                    cell["verdict"] = "BLOCKED_UNKNOWN"
                matrix[backend][scenario] = cell

        pos_node = "node-01"
        pos_o5 = build_o5_payload(
            cap_id="cap-d22-post-fault", node=pos_node,
            boot_id=enrollment[pos_node]["boot_id"],
            cgroup_id=enrollment[pos_node]["cgroup_id"],
            action_type=d17.M3_ACTION_TYPES["CgroupFreeze"],
        )
        pos_sig = _sign_dsse(secrets[pos_node]["authority_priv"], "application/vnd.kargus.capability+proto", pos_o5)

        capture_dir = root / "capture"
        capture_dir.mkdir(parents=True, exist_ok=True)
        binding = d17.bind_phase2_lima()
        (capture_dir / "d22-m3-result.json").write_text(
            json.dumps({
                "schema": "kargus.d22.m3.native-result.v1",
                "lima_home": str(binding.lima_home),
                "cases": list(d22.REQUIRED_D22_CASES),
                "boots": boots,
                "enrollment": enrollment,
                "matrix": matrix,
                "shared_vm_failure": {
                    "stopped_shard": "b",
                    "vm_inventory": {"kargus-demo": "Running", "kargus-vm": "Stopped"},
                    "peer_heartbeat_ages_ns": {
                        **{f"node-{i:02d}": 50_000_000 for i in range(1, 6)},
                        **{f"node-{i:02d}": None for i in range(6, 11)},
                    },
                    "node_statuses": {
                        **{f"node-{i:02d}": "LIVE_DEGRADED_PEER_PARTITION" for i in range(1, 6)},
                        **{f"node-{i:02d}": "UNAVAILABLE_COMMON_DOMAIN" for i in range(6, 11)},
                    },
                    "neff_independent_fresh_nodes": 1,
                },
                "post_fault_positive_recovery": {
                    "preserved_prior_audit_records_hex": preserved_audits[:3],
                    "positive_node_id": pos_node,
                    "positive_o5_payload_hex": pos_o5.hex(),
                    "positive_o5_sig_b64": base64.b64encode(pos_sig).decode("ascii"),
                    "positive_pep_reply_hex": build_pep_reply_hex(1, 3, 85_000),
                    "ready_nodes_ping_boottime_ns": {n: 9_999_000 + i for i, n in enumerate(d17.NODES, 1)},
                },
            })
        )
        return capture_dir

    def test_valid_21_cell_d22_matrix_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            report = d22.verify_d22_m3_capture(capture)
            self.assertEqual(report["status"], "PASS_D22_M3_HOST_VERIFIED")
            self.assertEqual(report["matrix_cells_verified"], 21)
            self.assertEqual(len(report["distinct_nodes_exercised"]), 10)

    def test_rejects_false_green_ambiguous_oracle_bad_audit_and_broad_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            raw = json.loads((capture / "d22-m3-result.json").read_text())

            # 1. Ambiguous oracle claiming READY / PASS instead of UNKNOWN must fail.
            false_green = copy.deepcopy(raw)
            false_green["matrix"]["BpfLsmBlock"]["AMBIGUOUS_ORACLE"]["verdict"] = "READY"
            (capture / "d22-m3-result.json").write_text(json.dumps(false_green))
            with self.assertRaisesRegex(d17.RunnerError, "BLOCKED_UNKNOWN"):
                d22.verify_d22_m3_capture(capture)

            # 2. Tampered initial V2 audit record in matrix cell must fail BLAKE3 check.
            bad_audit = copy.deepcopy(raw)
            ah = bytearray.fromhex(bad_audit["matrix"]["CgroupFreeze"]["EXPIRY"]["initial_audit_record_hex"])
            ah[-20] ^= 0xFF
            bad_audit["matrix"]["CgroupFreeze"]["EXPIRY"]["initial_audit_record_hex"] = bytes(ah).hex()
            (capture / "d22-m3-result.json").write_text(json.dumps(bad_audit))
            with self.assertRaisesRegex(d17.RunnerError, "V2 BLAKE3"):
                d22.verify_d22_m3_capture(capture)

            # 3. Broad cleanup wiping peer map rule in raw map_after_raw must fail.
            broad = copy.deepcopy(raw)
            broad["matrix"]["NetworkIsolate"]["PEP_SIGKILL"]["map_after_raw"] = build_bpftool_map_raw({})
            (capture / "d22-m3-result.json").write_text(json.dumps(broad))
            with self.assertRaisesRegex(d17.RunnerError, "disrupted"):
                d22.verify_d22_m3_capture(capture)

    def test_activate_mocked_2vm_and_plan_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_dir = make_mock_build_dir(tmp_path / "build")
            with self.assertRaisesRegex(d17.RunnerError, "--activate"):
                d22.run_live_d22_m3(activate=False, out_dir=tmp_path / "out", build_dir=build_dir)
            fixture_cap = self._build_capture(tmp_path / "fixture")
            cap_json = json.loads((fixture_cap / "d22-m3-result.json").read_text())
            ok_lima = MockLimaController(capture_json=cap_json)
            live_out = tmp_path / "live"
            with mock.patch.object(d17, "_default_lima_exec", side_effect=ok_lima):
                rc = d22.main(["--activate", "--out-dir", str(live_out), "--build-dir", str(build_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((live_out / "d22-m3-result.json").is_file())
            self.assertTrue(any("d20_bpf_probe.c" in c for c in ok_lima.copied))
            self.assertTrue(any("d21_sink_probe.py" in c for c in ok_lima.copied))
            # Verify TEST-D2-102 stopped and restarted kargus-vm, and final cleanup stopped both VMs.
            stops = [c[0][2] for c in ok_lima.calls if len(c[0]) >= 3 and c[0][1] == "stop"]
            self.assertGreaterEqual(stops.count("kargus-vm"), 2)
            self.assertEqual(ok_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            self.assertEqual(d22.main(["--plan", str(tmp_path / "plan")]), 0)
            self.assertTrue((tmp_path / "plan/d22-m3-plan.json").is_file())


if __name__ == "__main__":
    unittest.main()
