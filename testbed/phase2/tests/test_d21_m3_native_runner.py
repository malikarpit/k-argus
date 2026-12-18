"""Zero-skip host unit tests for D21/M3 cgroup-scoped new-connect isolation & raw NDJSON sink oracle."""
from __future__ import annotations

import base64
import copy
import errno
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

from testbed.phase2.guest import d17_m3_native_runner as d17
from testbed.phase2.guest import d21_m3_native_runner as d21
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


class D21M3RunnerTests(unittest.TestCase):
    def _build_capture(self, root: Path) -> Path:
        boots, enrollment, secrets = build_valid_enrollment_and_boots()
        nodes_payload = {}
        for idx, node in enumerate(d17.NODES, 1):
            cid = enrollment[node]["cgroup_id"]
            boot_id = enrollment[node]["boot_id"]
            auth_priv = secrets[node]["authority_priv"]
            peer_key = 88800 + idx
            bystanders = [n for n in d17.NODES if n != node]

            iso_cap = f"cap-d21-iso-{node}"
            iso_o5 = build_o5_payload(
                cap_id=iso_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                action_type=d17.M3_ACTION_TYPES["NetworkIsolate"],
            )
            iso_audit, _ = build_audit_v2_hex(
                audit_id=f"audit-iso-{node}", cap_id=iso_cap, proposal_id=f"prop-{iso_cap}",
                outcome=1, pep_id=node,
            )
            rel_cap = f"cap-d21-rel-{node}"
            rel_o5 = build_o5_payload(
                cap_id=rel_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                action_type=d17.M3_ACTION_TYPES["NetworkRelease"],
            )
            rel_audit, _ = build_audit_v2_hex(
                audit_id=f"audit-rel21-{node}", cap_id=rel_cap, proposal_id=f"prop-{rel_cap}",
                outcome=1, pep_id=node,
            )

            rule_during_raw = build_bpftool_map_raw({
                cid: (d21.KARGUS_DENY_SOCKET, 0, 9_000_000_000, 0),
                peer_key: (d21.KARGUS_DENY_SOCKET, 0, 9_500_000_000, 0),
            })
            rule_after_raw = build_bpftool_map_raw({
                peer_key: (d21.KARGUS_DENY_SOCKET, 0, 9_500_000_000, 0),
            })

            isolate_ns = 5_000_000
            release_ns = 10_000_000
            est_lport = 41000 + idx

            sink_events = [
                # Before isolation
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 31001, "dst_port": 18081, "boottime_ns": 2_000_000},
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 31002, "dst_port": 18082, "boottime_ns": 2_100_000},
                # During isolation: established flow + UDP + controls + 9 bystanders (NO target new accepts!)
                {"kind": "tcp_data", "peer_ip": "127.0.0.1", "peer_port": est_lport, "bytes": 18, "payload_utf8": "est-during-isolated"},
                {"kind": "udp_datagram", "peer_ip": "127.0.0.1", "peer_port": 39001, "dst_port": 19090, "bytes": 12, "payload_utf8": "udp-during-1", "boottime_ns": 6_500_000},
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 32001, "dst_port": 18081, "boottime_ns": 7_000_000},
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 32002, "dst_port": 18081, "boottime_ns": 7_100_000},
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 32003, "dst_port": 18081, "boottime_ns": 7_200_000},
            ]
            for bi, _b in enumerate(bystanders):
                sink_events.append({
                    "kind": "tcp_accept", "peer_ip": "127.0.0.1",
                    "peer_port": 33000 + bi, "dst_port": 18081, "boottime_ns": 7_500_000 + bi,
                })
            sink_events.extend([
                # After release
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 34001, "dst_port": 18081, "boottime_ns": 11_000_000},
                {"kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 34002, "dst_port": 18082, "boottime_ns": 11_100_000},
            ])

            nodes_payload[node] = {
                "node_id": node,
                "scope_boundaries": {
                    "isolation_mechanism": "cgroup_socket_connect_lsm",
                    "not_all_packet_xdp": True,
                    "established_flows_outside_scope": True,
                    "connectionless_udp_outside_scope": True,
                },
                "isolate_action": {
                    "boottime_ns": isolate_ns,
                    "o5_payload_hex": iso_o5.hex(),
                    "o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", iso_o5)).decode("ascii"),
                    "pep_reply_hex": build_pep_reply_hex(1, 3, 80_000),
                    "audit_record_hex": iso_audit,
                },
                "release_action": {
                    "boottime_ns": release_ns,
                    "o5_payload_hex": rel_o5.hex(),
                    "o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", rel_o5)).decode("ascii"),
                    "pep_reply_hex": build_pep_reply_hex(1, 3, 80_000),
                    "audit_record_hex": rel_audit,
                },
                "negatives": {
                    "non_empty_target_resource_refused": {"boottime_ns": 1_000_000, "map_before_raw": rule_during_raw, "map_after_raw": rule_during_raw, "pep_reply_hex": build_pep_reply_hex(6, 0, 10_000)},
                    "protected_control_cgroup_refused": {"boottime_ns": 1_100_000, "map_before_raw": rule_during_raw, "map_after_raw": rule_during_raw, "pep_reply_hex": build_pep_reply_hex(10, 0, 10_000)},
                    "protected_mesh_cgroup_refused": {"boottime_ns": 1_200_000, "map_before_raw": rule_during_raw, "map_after_raw": rule_during_raw, "pep_reply_hex": build_pep_reply_hex(10, 0, 10_000)},
                    "protected_recovery_cgroup_refused": {"boottime_ns": 1_300_000, "map_before_raw": rule_during_raw, "map_after_raw": rule_during_raw, "pep_reply_hex": build_pep_reply_hex(10, 0, 10_000)},
                    "wrong_target_release_refused": {"boottime_ns": 8_000_000, "map_before_raw": rule_during_raw, "map_after_raw": rule_during_raw, "pep_reply_hex": build_pep_reply_hex(5, 0, 10_000)},
                },
                "probes": {
                    "before": {
                        "new_tcp_connects": [
                            {"host": "127.0.0.1", "port": 18081, "local_port": 31001, "connected": True, "errno": 0, "echo_matched": True},
                            {"host": "127.0.0.1", "port": 18082, "local_port": 31002, "connected": True, "errno": 0, "echo_matched": True},
                        ],
                    },
                    "during": {
                        "new_tcp_connects": [
                            {"host": "127.0.0.1", "port": 18081, "local_port": 0, "connected": False, "errno": errno.EACCES, "echo_matched": False},
                            {"host": "127.0.0.1", "port": 18082, "local_port": 0, "connected": False, "errno": errno.EACCES, "echo_matched": False},
                        ],
                        "established_flow": {"local_port": est_lport, "pre_echo": True, "post_echo": True, "errno": 0},
                        "connectionless_udp": {"echo_matched": True, "errno": 0},
                    },
                    "after": {
                        "new_tcp_connects": [
                            {"host": "127.0.0.1", "port": 18081, "local_port": 34001, "connected": True, "errno": 0, "echo_matched": True},
                            {"host": "127.0.0.1", "port": 18082, "local_port": 34002, "connected": True, "errno": 0, "echo_matched": True},
                        ],
                    },
                },
                "sink_ndjson": "\n".join(json.dumps(ev) for ev in sink_events) + "\n",
                "control_probes": {
                    "management": {"port": 18081, "local_port": 32001, "connected": True, "errno": 0},
                    "mesh": {"port": 18081, "local_port": 32002, "connected": True, "errno": 0},
                    "recovery": {"port": 18081, "local_port": 32003, "connected": True, "errno": 0},
                },
                "bystander_probes": {
                    b: {"port": 18081, "local_port": 33000 + bi, "connected": True, "errno": 0}
                    for bi, b in enumerate(bystanders)
                },
                "rule_during_raw": rule_during_raw,
                "preserved_peer_rules_before_release": [peer_key],
                "rule_after_raw": rule_after_raw,
                "stages": {
                    "attempted": {"action": "NetworkIsolate", "cgroup_id": cid},
                    "admitted": {"isolate_outcome_code": 1, "release_outcome_code": 1},
                    "applied": {"flags_written": d21.KARGUS_DENY_SOCKET, "cgroup_id": cid},
                    "observed": {"during_new_target_accept_count": 0, "established_preserved": True},
                    "recovered": {"after_accept_count": 2, "post_release_ok": True},
                },
            }

        capture_dir = root / "capture"
        capture_dir.mkdir(parents=True, exist_ok=True)
        binding = d17.bind_phase2_lima()
        (capture_dir / "d21-m3-result.json").write_text(
            json.dumps({
                "schema": "kargus.d21.m3.native-result.v1",
                "lima_home": str(binding.lima_home),
                "cases": list(d21.REQUIRED_D21_CASES),
                "sink_probe_sha256": d17.sha256_file(d21.SINK_PROBE_PATH),
                "boots": boots,
                "enrollment": enrollment,
                "nodes": nodes_payload,
            })
        )
        return capture_dir

    def test_live_d21_sink_and_probe_helper(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sinks = []
            log1, log2 = tmp_path / "sink1.ndjson", tmp_path / "sink2.ndjson"
            ready1, ready2 = tmp_path / "ready1.json", tmp_path / "ready2.json"
            for log_p, ready_p in ((log1, ready1), (log2, ready2)):
                sinks.append(subprocess.Popen(
                    [sys.executable, str(d21.SINK_PROBE_PATH), "sink",
                     "--host", "127.0.0.1", "--log", str(log_p), "--ready", str(ready_p), "--duration", "5"],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                ))
            try:
                deadline = time.monotonic() + 3.0
                while time.monotonic() < deadline:
                    if ready1.is_file() and ready2.is_file():
                        break
                    time.sleep(0.02)
                ready_infos = [json.loads(ready1.read_text()), json.loads(ready2.read_text())]
                probe_proc = subprocess.run(
                    [sys.executable, str(d21.SINK_PROBE_PATH), "probe",
                     "--host", "127.0.0.1",
                     "--tcp-ports", str(ready_infos[0]["tcp_port"]), str(ready_infos[1]["tcp_port"]),
                     "--udp-port", str(ready_infos[0]["udp_port"]),
                     "--phase", "baseline", "--gate"],
                    input="G", text=True, capture_output=True, check=True, timeout=5,
                )
                lines = [json.loads(line) for line in probe_proc.stdout.strip().splitlines()]
                self.assertTrue(lines[1]["established_flow"]["post_echo"])
                self.assertTrue(lines[1]["connectionless_udp"]["echo_matched"])
            finally:
                for p in sinks:
                    p.terminate()
                    p.wait(timeout=3)

    def test_valid_10_node_d21_capture_passes_and_rejects_sink_tamper_or_peer_wipe(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            report = d21.verify_d21_m3_capture(capture)
            self.assertEqual(report["status"], "PASS_D21_M3_HOST_VERIFIED")
            self.assertEqual(report["nodes_verified"], 10)

            raw = json.loads((capture / "d21-m3-result.json").read_text())

            # 1. Injecting an unexpected target tcp_accept into raw sink NDJSON during isolation must fail!
            leak = copy.deepcopy(raw)
            leak["nodes"]["node-03"]["sink_ndjson"] += json.dumps({
                "kind": "tcp_accept", "peer_ip": "127.0.0.1", "peer_port": 55555, "dst_port": 18081, "boottime_ns": 6_000_000,
            }) + "\n"
            (capture / "d21-m3-result.json").write_text(json.dumps(leak))
            with self.assertRaisesRegex(d17.RunnerError, "unexpected target tcp_accept"):
                d21.verify_d21_m3_capture(capture)

            # 2. Removing peer rule from raw rule_after_raw must fail.
            wipe = copy.deepcopy(raw)
            wipe["nodes"]["node-07"]["rule_after_raw"] = build_bpftool_map_raw({})
            (capture / "d21-m3-result.json").write_text(json.dumps(wipe))
            with self.assertRaisesRegex(d17.RunnerError, "modified/wiped peer rule"):
                d21.verify_d21_m3_capture(capture)

    def test_activate_mocked_2vm_stages_sink_probe_and_plan_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_dir = make_mock_build_dir(tmp_path / "build")
            with self.assertRaisesRegex(d17.RunnerError, "--activate"):
                d21.run_live_d21_m3(activate=False, out_dir=tmp_path / "out", build_dir=build_dir)
            fixture_cap = self._build_capture(tmp_path / "fixture")
            cap_json = json.loads((fixture_cap / "d21-m3-result.json").read_text())
            ok_lima = MockLimaController(capture_json=cap_json)
            live_out = tmp_path / "live"
            with mock.patch.object(d17, "_default_lima_exec", side_effect=ok_lima):
                rc = d21.main(["--activate", "--out-dir", str(live_out), "--build-dir", str(build_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((live_out / "d21-m3-result.json").is_file())
            self.assertTrue(any("d21_sink_probe.py" in c for c in ok_lima.copied))
            self.assertEqual(ok_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            self.assertEqual(d21.main(["--plan", str(tmp_path / "plan")]), 0)
            self.assertTrue((tmp_path / "plan/d21-m3-plan.json").is_file())


if __name__ == "__main__":
    unittest.main()
