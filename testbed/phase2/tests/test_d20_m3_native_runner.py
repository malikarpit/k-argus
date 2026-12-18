"""Zero-skip host unit tests for D20/M3 scoped BPF block/release and C syscall probe."""
from __future__ import annotations

import base64
import copy
import errno
import json
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from testbed.phase2.guest import d06_reconcile
from testbed.phase2.guest import d17_m3_native_runner as d17
from testbed.phase2.guest import d20_m3_native_runner as d20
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


def _probe_ok(phase: str = "before") -> dict:
    return {
        "phase": phase,
        "pid": 4001,
        "uid": 62201,
        "euid": 62201,
        "no_new_privs": 1,
        "exec": {"ok": True, "errno": 0, "detail": 0},
        "connect": {"ok": True, "errno": 0},
        "open_wronly": {"ok": True, "errno": 0},
        "open_rdwr": {"ok": True, "errno": 0},
        "open_creat": {"ok": True, "errno": 0},
        "open_rdonly": {"ok": True, "errno": 0},
        "preexisting_fd": {"tested": True, "ok": True, "errno": 0},
    }


def _probe_blocked() -> dict:
    return {
        "phase": "during",
        "pid": 4001,
        "uid": 62201,
        "euid": 62201,
        "no_new_privs": 1,
        "exec": {"ok": False, "errno": errno.EPERM, "detail": 127},
        "connect": {"ok": False, "errno": errno.EACCES},
        "open_wronly": {"ok": False, "errno": errno.EACCES},
        "open_rdwr": {"ok": False, "errno": errno.EACCES},
        "open_creat": {"ok": False, "errno": errno.EACCES},
        "open_rdonly": {"ok": True, "errno": 0},
        "preexisting_fd": {"tested": True, "ok": True, "errno": 0},
    }


def _o2_file_envelope(
    *,
    obs_priv,
    key_id: str,
    boot_id: str,
    cgroup_id: int,
    open_flags: int,
    observe_time_ns: int,
    event_id: str,
) -> dict:
    msg = d06_reconcile.load_messages()["kargus.v1.ObservationEvent"]()
    msg.event_id = event_id
    msg.kernel_sequence = 42
    msg.syscall_type = 3
    msg.temporal.event_time_ns = observe_time_ns - 10
    msg.temporal.observe_time_ns = observe_time_ns
    msg.temporal.receive_time_ns = observe_time_ns + 10
    msg.temporal.process_time_ns = observe_time_ns + 20
    msg.temporal.validity_time_ns = observe_time_ns + 5_000_000_000
    msg.file.anchor.host_boot_uuid = boot_id
    msg.file.anchor.cgroup_uuid = str(cgroup_id)
    msg.file.anchor.pidfd_birth_nsec = 1_000_000
    msg.file.anchor.host_pid = 4001
    msg.file.anchor.mnt_ns_id = 4026531840
    msg.file.file_path = "/tmp/d20-read.txt"
    msg.file.open_flags = open_flags
    payload = msg.SerializeToString(deterministic=True)
    ptype = "application/vnd.kargus.observation.v1+proto"
    sig = _sign_dsse(obs_priv, ptype, payload)
    return {
        "payloadType": ptype,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyId": key_id, "sig": base64.b64encode(sig).decode("ascii")}],
    }


class D20M3RunnerTests(unittest.TestCase):
    def _build_capture(self, root: Path) -> Path:
        boots, enrollment, secrets = build_valid_enrollment_and_boots()
        self._secrets = secrets
        nodes_payload = {}
        for idx, node in enumerate(d17.NODES, 1):
            cid = enrollment[node]["cgroup_id"]
            boot_id = enrollment[node]["boot_id"]
            auth_priv = secrets[node]["authority_priv"]
            obs_priv = secrets[node]["observer_priv"]
            peer_key = 99900 + idx
            bystanders = [n for n in d17.NODES if n != node]

            blk_cap = f"cap-d20-blk-{node}"
            blk_o5 = build_o5_payload(
                cap_id=blk_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                action_type=d17.M3_ACTION_TYPES["BpfLsmBlock"],
            )
            blk_audit, _ = build_audit_v2_hex(
                audit_id=f"audit-blk-{node}", cap_id=blk_cap, proposal_id=f"prop-{blk_cap}",
                outcome=1, pep_id=node,
            )
            rel_cap = f"cap-d20-rel-{node}"
            rel_o5 = build_o5_payload(
                cap_id=rel_cap, node=node, boot_id=boot_id, cgroup_id=cid,
                action_type=d17.M3_ACTION_TYPES["BpfLsmRelease"],
            )
            rel_audit, _ = build_audit_v2_hex(
                audit_id=f"audit-rel-{node}", cap_id=rel_cap, proposal_id=f"prop-{rel_cap}",
                outcome=1, pep_id=node,
            )

            map_during_raw = build_bpftool_map_raw({
                cid: (d20.ALL_BLOCK_FLAGS, 9_000_000_000, 9_000_000_000, 9_000_000_000),
                peer_key: (d20.KARGUS_DENY_SOCKET, 0, 9_500_000_000, 0),
            })
            map_after_raw = build_bpftool_map_raw({
                peer_key: (d20.KARGUS_DENY_SOCKET, 0, 9_500_000_000, 0),
            })
            rdonly_env = _o2_file_envelope(
                obs_priv=obs_priv,
                key_id=secrets[node]["observer_key_id"],
                boot_id=boot_id,
                cgroup_id=cid,
                open_flags=0,
                observe_time_ns=5_500_000,
                event_id=f"evt-rdonly-{node}",
            )

            nodes_payload[node] = {
                "node_id": node,
                "node_pep_bpf_fds": 0,
                "block_action": {
                    "boottime_ns": 4_000_000,
                    "o5_payload_hex": blk_o5.hex(),
                    "o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", blk_o5)).decode("ascii"),
                    "pep_reply_hex": build_pep_reply_hex(1, 3, 90_000),
                    "audit_record_hex": blk_audit,
                },
                "release_action": {
                    "boottime_ns": 9_000_000,
                    "o5_payload_hex": rel_o5.hex(),
                    "o5_sig_b64": base64.b64encode(_sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", rel_o5)).decode("ascii"),
                    "pep_reply_hex": build_pep_reply_hex(1, 3, 85_000),
                    "audit_record_hex": rel_audit,
                },
                "negatives": {
                    "wrong_node_map_refusal": {"boottime_ns": 6_000_000, "map_before_raw": map_during_raw, "map_after_raw": map_during_raw, "wire_reply_bytes_hex": ""},
                    "wrong_peer_owner_refusal": {"boottime_ns": 6_500_000, "map_before_raw": map_during_raw, "map_after_raw": map_during_raw, "wire_reply_bytes_hex": ""},
                    "wrong_kernel_refusal": {"boottime_ns": 7_000_000, "map_before_raw": map_during_raw, "map_after_raw": map_during_raw, "wire_reply_bytes_hex": ""},
                    "wrong_target_release_refusal": {"boottime_ns": 7_500_000, "map_before_raw": map_during_raw, "map_after_raw": map_during_raw, "pep_reply_hex": build_pep_reply_hex(5, 0, 12_000)},
                },
                "probes": {
                    "before": _probe_ok("before"),
                    "during": _probe_blocked(),
                    "after": _probe_ok("after"),
                },
                "map_during_raw": map_during_raw,
                "preserved_peer_map_keys_before_release": [peer_key],
                "map_after_raw": map_after_raw,
                "bystander_probes": {b: _probe_ok("bystander") for b in bystanders},
                "evidence_fidelity": {
                    "denied_probe_window_start_ns": 5_000_000,
                    "denied_probe_window_end_ns": 6_000_000,
                    "observer_stream_envelopes": [rdonly_env],
                },
                "stages": {
                    "attempted": {"action": "BpfLsmBlock", "flags": d20.ALL_BLOCK_FLAGS},
                    "admitted": {"block_outcome_code": 1, "release_outcome_code": 1},
                    "applied": {"map_flags_written": d20.ALL_BLOCK_FLAGS, "cgroup_id": cid},
                    "observed": {"exec_errno": errno.EPERM, "open_rdonly_ok": True},
                    "recovered": {"released_flags": d20.ALL_BLOCK_FLAGS, "post_release_exec_ok": True},
                },
            }

        capture_dir = root / "capture"
        capture_dir.mkdir(parents=True, exist_ok=True)
        binding = d17.bind_phase2_lima()
        (capture_dir / "d20-m3-result.json").write_text(
            json.dumps({
                "schema": "kargus.d20.m3.native-result.v1",
                "lima_home": str(binding.lima_home),
                "cases": list(d20.REQUIRED_D20_CASES),
                "probe_c_sha256": d17.sha256_file(d20.PROBE_C_PATH),
                "boots": boots,
                "enrollment": enrollment,
                "nodes": nodes_payload,
            })
        )
        return capture_dir

    def test_compile_and_execute_d20_bpf_probe_c(self) -> None:
        cc = shutil.which("cc") or shutil.which("clang") or shutil.which("gcc")
        self.assertIsNotNone(cc)
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            bin_path = tmp_path / "d20_bpf_probe"
            subprocess.run(
                [cc, "-O2", "-Wall", "-Wextra", "-Werror", str(d20.PROBE_C_PATH), "-o", str(bin_path)],
                check=True, capture_output=True, text=True,
            )
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.bind(("127.0.0.1", 0))
            srv.listen(4)
            port = srv.getsockname()[1]
            stop = threading.Event()

            def accept_loop() -> None:
                srv.settimeout(0.1)
                while not stop.is_set():
                    try:
                        conn, _ = srv.accept()
                        conn.close()
                    except socket.timeout:
                        continue
                    except OSError:
                        break

            t = threading.Thread(target=accept_loop, daemon=True)
            t.start()
            try:
                write_file = tmp_path / "write.txt"
                write_file.write_text("init")
                creat_file = tmp_path / "creat.txt"
                read_file = tmp_path / "read.txt"
                read_file.write_text("ro")
                preopen_file = tmp_path / "preopen.txt"
                proc = subprocess.run(
                    [str(bin_path), "preopen-cycle", "/usr/bin/true", "127.0.0.1", str(port),
                     str(write_file), str(creat_file), str(read_file), str(preopen_file), "baseline"],
                    input="G", text=True, capture_output=True, check=True, timeout=5,
                )
                lines = [json.loads(line) for line in proc.stdout.strip().splitlines()]
                self.assertEqual(lines[0]["event"], "preopened")
                self.assertTrue(lines[1]["exec"]["ok"])
                self.assertTrue(lines[1]["preexisting_fd"]["ok"])
            finally:
                stop.set()
                srv.close()
                t.join(timeout=1.0)

    def test_valid_10_node_d20_capture_passes_and_rejects_broad_clear_or_fabricated_o2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            report = d20.verify_d20_m3_capture(capture)
            self.assertEqual(report["status"], "PASS_D20_M3_HOST_VERIFIED")
            self.assertEqual(report["nodes_verified"], 10)

            raw = json.loads((capture / "d20-m3-result.json").read_text())

            # 1. Broad map clear (raw map_after_raw drops peer entry) must fail.
            broad = copy.deepcopy(raw)
            broad["nodes"]["node-04"]["map_after_raw"] = build_bpftool_map_raw({})
            (capture / "d20-m3-result.json").write_text(json.dumps(broad))
            with self.assertRaisesRegex(d17.RunnerError, "broad map clear"):
                d20.verify_d20_m3_capture(capture)

            # 2. Signed O2 envelope with wrong cgroup_id -> fails decoded O1/O2 protobuf cgroup_id check.
            fab = copy.deepcopy(raw)
            cid1 = raw["enrollment"]["node-01"]["cgroup_id"]
            boot1 = raw["enrollment"]["node-01"]["boot_id"]
            bad_env = _o2_file_envelope(
                obs_priv=self._secrets["node-01"]["observer_priv"],
                key_id=self._secrets["node-01"]["observer_key_id"],
                boot_id=boot1,
                cgroup_id=cid1 + 55,
                open_flags=0,
                observe_time_ns=5_500_000,
                event_id="evt-wrong-cg",
            )
            fab["nodes"]["node-01"]["evidence_fidelity"]["observer_stream_envelopes"] = [bad_env]
            (capture / "d20-m3-result.json").write_text(json.dumps(fab))
            with self.assertRaisesRegex(d17.RunnerError, "cgroup_id mismatch"):
                d20.verify_d20_m3_capture(capture)

            # 3. Fabricated write-intent O2 envelope inside denied probe window -> must fail.
            write_env = _o2_file_envelope(
                obs_priv=self._secrets["node-01"]["observer_priv"],
                key_id=self._secrets["node-01"]["observer_key_id"],
                boot_id=boot1,
                cgroup_id=cid1,
                open_flags=1,  # O_WRONLY
                observe_time_ns=5_500_000,
                event_id="evt-write-denied",
            )
            fab["nodes"]["node-01"]["evidence_fidelity"]["observer_stream_envelopes"] = [write_env]
            (capture / "d20-m3-result.json").write_text(json.dumps(fab))
            with self.assertRaisesRegex(d17.RunnerError, "fabricated write-intent"):
                d20.verify_d20_m3_capture(capture)

    def test_activate_mocked_2vm_stages_bpf_probe_and_plan_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_dir = make_mock_build_dir(tmp_path / "build")
            with self.assertRaisesRegex(d17.RunnerError, "--activate"):
                d20.run_live_d20_m3(activate=False, out_dir=tmp_path / "out", build_dir=build_dir)
            fixture_cap = self._build_capture(tmp_path / "fixture")
            cap_json = json.loads((fixture_cap / "d20-m3-result.json").read_text())
            ok_lima = MockLimaController(capture_json=cap_json)
            live_out = tmp_path / "live"
            with mock.patch.object(d17, "_default_lima_exec", side_effect=ok_lima):
                rc = d20.main(["--activate", "--out-dir", str(live_out), "--build-dir", str(build_dir)])
            self.assertEqual(rc, 0)
            self.assertTrue((live_out / "d20-m3-result.json").is_file())
            self.assertTrue(any("d20_bpf_probe.c" in c for c in ok_lima.copied))
            self.assertEqual(ok_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            self.assertEqual(d20.main(["--plan", str(tmp_path / "plan")]), 0)
            self.assertTrue((tmp_path / "plan/d20-m3-plan.json").is_file())


if __name__ == "__main__":
    unittest.main()
