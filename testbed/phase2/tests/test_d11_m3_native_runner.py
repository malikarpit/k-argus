# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Zero-skip host unit tests for D11/M3 fairness, durable faults, retention, and compaction."""
from __future__ import annotations

import base64
import copy
from pathlib import Path
import struct
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testbed.phase2.guest import d08_m3_cases_runner as d08
from testbed.phase2.guest import d11_m3_native_runner as d11
from testbed.phase2.tests.test_d08_m3_cases_runner import make_archive, make_wal_triplet


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_kgsp_spool(entries: list[tuple[int, bytes]]) -> bytes:
    buf = bytearray()
    for expiry_ns, payload in entries:
        hdr = bytearray(d11.SPOOL_HEADER_LEN)
        hdr[:4] = d11.SPOOL_MAGIC
        struct.pack_into(">H", hdr, 4, 1)
        struct.pack_into(">Q", hdr, 8, expiry_ns)
        struct.pack_into(">I", hdr, 16, len(payload))
        hdr[20:28] = d08.b3(payload)[:8]
        buf.extend(hdr)
        buf.extend(payload)
    return bytes(buf)


def _make_d11_fixture() -> dict:
    boots = {
        "a": "44444444-4444-4444-8444-444444444401",
        "b": "44444444-4444-4444-8444-444444444402",
    }
    boot_raw = {s: d08.parse_uuid_bytes(v) for s, v in boots.items()}
    sender = "node-01"
    faulted = "node-07"

    fair_bind = d08.b3(b"fairness-outbound")
    faulted_att = d08.b3(b"att-faulted-node-07")
    fair_recs = [(1, 0, faulted_att, b"ctx", b"frame-07")]
    healthy_siblings = {}
    for n in d08.NODES:
        if n in (sender, faulted):
            continue
        att_id = d08.b3(f"att-{n}".encode())
        work_id = d08.b3(f"work-{n}".encode())
        req = f"req-{n}".encode()
        shard = "a" if int(n[-2:]) <= 5 else "b"
        kmr = b"KMR2\x01\x00\x00\x00" + boot_raw[shard] + work_id + d08.b3(req)
        fair_recs.append((1, 0, att_id, b"ctx", req))
        fair_recs.append((2, 1, att_id, b"", b""))
        healthy_siblings[n] = {
            "attempt_id_hex": att_id.hex(),
            "work_id_hex": work_id.hex(),
            "mesh_request_b64": _b64(req),
            "kmr2_hex": kmr.hex(),
        }

    compact_now = 70_000_000_000
    spool_before = _make_kgsp_spool([(5_000_000_000, b"expired-1"), (100_000_000_000, b"active-within-60s")])
    spool_after = _make_kgsp_spool([(100_000_000_000, b"active-within-60s")])

    # Crash cut-points
    bc_bind = d08.b3(b"bc")
    bc_id = d08.b3(b"bc-work")
    bc_empty = make_wal_triplet(bc_bind, [])
    bc_retry = make_wal_triplet(bc_bind, [(1, 0, bc_id, b"c", b"f"), (2, 1, bc_id, b"", b"")])
    bc_kmr = b"KMR2\x01\x00\x00\x00" + boot_raw["b"] + bc_id + d08.b3(b"bc-req")

    ac_bind = d08.b3(b"ac")
    ac_id = d08.b3(b"ac-work")
    ac_crash = make_wal_triplet(ac_bind, [(1, 0, ac_id, b"c", b"f")])
    ac_restart = make_wal_triplet(ac_bind, [(1, 0, ac_id, b"c", b"f"), (2, 1, ac_id, b"", b"")])
    ac_kmr = b"KMR2\x01\x00\x00\x00" + boot_raw["b"] + ac_id + d08.b3(b"ac-req")

    la_rx_bind, la_tx_bind = d08.b3(b"la-rx"), d08.b3(b"la-tx")
    la_rx_id, la_tx_id = d08.b3(b"la-rx-id"), d08.b3(b"la-tx-id")
    la_req = b"la-mesh-req"
    la_kmr = b"KMR2\x01\x00\x00\x00" + boot_raw["b"] + la_rx_id + d08.b3(la_req)

    empty_wal = make_wal_triplet(d08.b3(b"empty"), [])
    fs_bind = d08.b3(b"fs")
    fs_id = d08.b3(b"fs-id")
    fs_wal = make_wal_triplet(fs_bind, [(1, 0, fs_id, b"c", b"f")])

    # Corrupted WAL: flip byte inside committed WAL while keeping old head
    corrupt_wal = copy.deepcopy(fs_wal)
    cw = bytearray(base64.b64decode(corrupt_wal["wal_b64"]))
    cw[-1] ^= 0xAA
    corrupt_wal["wal_b64"] = _b64(bytes(cw))

    fault_prefix_arch = make_archive([b"fault-record-1"])
    final_arch = make_archive([b"fault-record-1", b"post-fault-positive-1"])
    pos_kmrs = {
        n: (b"KMR2\x01\x00\x00\x00" + boot_raw["a" if int(n[-2:]) <= 5 else "b"] + d08.b3(f"p-{n}".encode()) + d08.b3(b"r")).hex()
        for n in d08.NODES
    }

    return {
        "schema": "kargus.d11.m3.native-packet.v1",
        "run_id": "d11m3test" + "0" * 23,
        "lima_home": str(REPO_ROOT / "phase2-vm" / "lima"),
        "both_stopped": True,
        "cleanup_errors": [],
        "configs_restored": {"a": True, "b": True},
        "boots": boots,
        "per_recipient_fairness": {
            "sender": sender,
            "faulted_peer": faulted,
            "sender_binding_hex": fair_bind.hex(),
            "faulted_attempt_id_hex": faulted_att.hex(),
            "sender_outbound_wal": make_wal_triplet(fair_bind, fair_recs),
            "healthy_siblings": healthy_siblings,
        },
        "retention_and_compaction": {
            "retention_window_ns": d11.RETENTION_WINDOW_NS,
            "compact_now_ns": compact_now,
            "spool_before_b64": _b64(spool_before),
            "spool_after_b64": _b64(spool_after),
        },
        "queue_reconciliation": {
            "total_obligations": 100,
            "pending": 5,
            "delivered": 75,
            "expired": 12,
            "retained": 8,
            "reclaimed": 12,
        },
        "cases": {
            "TEST-D2-045": {
                "crash_before_commit": {
                    "binding_hex": bc_bind.hex(),
                    "work_id_hex": bc_id.hex(),
                    "wal_before": bc_empty,
                    "wal_after_crash": bc_empty,
                    "wal_after_retry": bc_retry,
                    "ack_emitted": False,
                    "retry_kmr2_hex": bc_kmr.hex(),
                },
                "crash_after_commit_before_send": {
                    "binding_hex": ac_bind.hex(),
                    "work_id_hex": ac_id.hex(),
                    "wal_after_crash": ac_crash,
                    "wal_after_restart": ac_restart,
                    "kmr2_hex": ac_kmr.hex(),
                },
                "crash_after_send_before_ack": {
                    "bridge_dropped_return_bytes": 512,
                    "receiver_binding_hex": la_rx_bind.hex(),
                    "sender_binding_hex": la_tx_bind.hex(),
                    "receiver_work_id_hex": la_rx_id.hex(),
                    "sender_attempt_id_hex": la_tx_id.hex(),
                    "receiver_wal_during_drop": make_wal_triplet(la_rx_bind, [(1, 0, la_rx_id, b"c", b"f"), (2, 1, la_rx_id, b"", b"")]),
                    "sender_wal_during_drop": make_wal_triplet(la_tx_bind, [(1, 0, la_tx_id, b"c", b"f")]),
                    "sender_wal_after_heal": make_wal_triplet(la_tx_bind, [(1, 0, la_tx_id, b"c", b"f"), (2, 1, la_tx_id, b"", b"")]),
                    "mesh_request_b64": _b64(la_req),
                    "receiver_archive_b64": _b64(make_archive([la_req])),
                    "kmr2_hex": la_kmr.hex(),
                },
                "downstream_restart": {
                    "archive_before_restart_b64": _b64(fault_prefix_arch),
                    "archive_after_replay_b64": _b64(fault_prefix_arch),
                },
            },
            "TEST-D2-046": {
                "truncated_frame_b64": _b64((64).to_bytes(4, "big") + b"\x0a"),
                "binding_hex": d08.b3(b"empty").hex(),
                "wal_before": empty_wal,
                "wal_after_truncated": empty_wal,
                "fresh_kmr2_hex": bc_kmr.hex(),
            },
            "TEST-D2-054": {
                "archive_before_restart_b64": _b64(fault_prefix_arch),
                "archive_after_replay_b64": _b64(fault_prefix_arch),
                "lost_reported_retained": False,
            },
            "TEST-D2-099": {
                "dropped_request_b64": _b64(b"dropped-req"),
                "fresh_request_b64": _b64(b"fresh-after-restore"),
                "receiver_archive_b64": _b64(make_archive([b"fresh-after-restore"])),
            },
            "TEST-D2-100": {
                "wal_full": {
                    "overflow_outcome": "REJECTED_RESOURCE_LIMIT",
                    "spool_before_overflow_b64": _b64(spool_before),
                    "spool_after_overflow_b64": _b64(spool_before),
                },
                "failed_sync": {
                    "binding_hex": fs_bind.hex(),
                    "wal_before_b64": fs_wal["wal_b64"],
                    "wal_after_fail_b64": fs_wal["wal_b64"],
                    "head_before_b64": fs_wal["head_b64"],
                    "head_after_fail_b64": fs_wal["head_b64"],
                    "guard_b64": fs_wal["guard_b64"],
                    "false_ack_emitted": False,
                },
            },
            "TEST-D2-101": {
                "archive_before_replay_b64": _b64(fault_prefix_arch),
                "archive_after_replay_b64": _b64(fault_prefix_arch),
                "pep_binding_hex": d08.b3(b"empty").hex(),
                "pep_wal_before": empty_wal,
                "pep_wal_after": empty_wal,
            },
            "TEST-D2-104": {
                "binding_hex": fs_bind.hex(),
                "corrupted_wal": corrupt_wal,
                "corrupted_request_b64": _b64(b"corrupted-req"),
                "archive_after_b64": _b64(fault_prefix_arch),
            },
            "TEST-D2-105": {
                "fresh_kmr2_by_node": pos_kmrs,
                "fault_archive_prefix_b64": _b64(fault_prefix_arch),
                "final_archive_b64": _b64(final_arch),
            },
        },
    }


class D11M3NativeRunnerTests(unittest.TestCase):
    def test_lima_home_and_plan_bound_to_phase2_vm(self) -> None:
        with self.assertRaises(d08.RunnerError):
            d08.bind_phase2_lima_home(REPO_ROOT, env={"LIMA_HOME": str(REPO_ROOT / ".lima")})
        with tempfile.TemporaryDirectory() as tmp:
            res = d11.run_d11_native(Path(tmp), dry_run=True)
            self.assertEqual(res["status"], "DRY_RUN_PLAN_READY")
            self.assertEqual(res["plan"]["retention_window_ns"], 60_000_000_000)

    def test_kgsp_spool_parser_and_checksum_rejection(self) -> None:
        spool = _make_kgsp_spool([(10_000, b"rec-a"), (80_000, b"rec-b")])
        parsed = d11.parse_kgsp_spool(spool)
        self.assertEqual([r["expiry_ns"] for r in parsed], [10_000, 80_000])
        tampered = bytearray(spool)
        tampered[-1] ^= 0xFF
        with self.assertRaises(d08.RunnerError):
            d11.parse_kgsp_spool(bytes(tampered))

    def test_valid_d11_packet_passes_oracle(self) -> None:
        pkt = _make_d11_fixture()
        report = d11.verify_d11_packet(pkt)
        self.assertEqual(report["status"], "PASS_D11_M3_DURABLE_FAULT_MATRIX")
        self.assertEqual(report["fairness"]["healthy_delivered"], 8)

    def test_blocked_healthy_sibling_in_wal_or_missing_kmr2_fails_d11(self) -> None:
        base_pkt = _make_d11_fixture()

        # Healthy sibling stuck in PENDING (no DOWNSTREAM_OWNED terminal in WAL) -> FAILS
        blocked_wal = copy.deepcopy(base_pkt)
        sib_att = bytes.fromhex(blocked_wal["per_recipient_fairness"]["healthy_siblings"]["node-03"]["attempt_id_hex"])
        bind = bytes.fromhex(blocked_wal["per_recipient_fairness"]["sender_binding_hex"])
        recs = d08.parse_wal_triplet(blocked_wal["per_recipient_fairness"]["sender_outbound_wal"], bind.hex(), "orig")
        filtered = [(r.kind, r.disposition, r.identity, r.context, r.frame)
                    for r in recs if not (r.kind == 2 and r.identity == sib_att)]
        blocked_wal["per_recipient_fairness"]["sender_outbound_wal"] = make_wal_triplet(bind, filtered)
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(blocked_wal)

        # Forged KMR2 on healthy sibling -> FAILS
        bad_kmr = copy.deepcopy(base_pkt)
        bad_kmr["per_recipient_fairness"]["healthy_siblings"]["node-03"]["kmr2_hex"] = "00" * 88
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(bad_kmr)

    def test_compaction_wal_full_failed_sync_and_corruption_failures(self) -> None:
        base_pkt = _make_d11_fixture()

        # Compaction that drops active record fails
        dropped_active = copy.deepcopy(base_pkt)
        dropped_active["retention_and_compaction"]["spool_after_b64"] = _b64(b"")
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(dropped_active)

        # Compaction that retains expired record fails
        kept_expired = copy.deepcopy(base_pkt)
        kept_expired["retention_and_compaction"]["spool_after_b64"] = kept_expired["retention_and_compaction"]["spool_before_b64"]
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(kept_expired)

        # Non-corrupted WAL passed to TEST-D2-104 (corruption check) MUST fail!
        not_corrupt = copy.deepcopy(base_pkt)
        not_corrupt["cases"]["TEST-D2-104"]["corrupted_wal"] = not_corrupt["cases"]["TEST-D2-045"]["crash_after_commit_before_send"]["wal_after_crash"]
        not_corrupt["cases"]["TEST-D2-104"]["binding_hex"] = not_corrupt["cases"]["TEST-D2-045"]["crash_after_commit_before_send"]["binding_hex"]
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(not_corrupt)

        # Duplicate request in archive on lost-ACK cut point fails
        dup_la = copy.deepcopy(base_pkt)
        la_req = base64.b64decode(dup_la["cases"]["TEST-D2-045"]["crash_after_send_before_ack"]["mesh_request_b64"])
        dup_la["cases"]["TEST-D2-045"]["crash_after_send_before_ack"]["receiver_archive_b64"] = _b64(make_archive([la_req, la_req]))
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(dup_la)

        # Queue conservation mismatch fails
        bad_q = copy.deepcopy(base_pkt)
        bad_q["queue_reconciliation"]["pending"] = 99
        with self.assertRaises(d08.RunnerError):
            d11.verify_d11_packet(bad_q)

    def test_default_activate_path_stages_scripts_starts_bridge_and_verifies(self) -> None:
        import io
        import json
        import types

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "phase2-vm" / "lima" / "kargus-demo").mkdir(parents=True)
            (root / "phase2-vm" / "lima" / "kargus-vm").mkdir(parents=True)
            (root / "phase2-vm" / "tmp").mkdir(parents=True)
            orig_yaml = b"arch: aarch64\nplain: true\n"
            for vm in ("kargus-demo", "kargus-vm"):
                (root / "phase2-vm" / "lima" / vm / "lima.yaml").write_bytes(orig_yaml)
            art_dir = root / "artifacts"
            art_dir.mkdir()
            (art_dir / "artifacts.json").write_text(json.dumps({"files": {}}))

            out_dir = Path(tmp) / "out"
            with self.assertRaises(d08.RunnerError):
                d11.run_d11_native(out_dir, root=root, activate=False, artifacts_dir=art_dir)

            states = {"kargus-demo": "Stopped", "kargus-vm": "Stopped"}
            boots = {"kargus-demo": "44444444-4444-4444-8444-444444444401", "kargus-vm": "44444444-4444-4444-8444-444444444402"}
            copied: dict[str, dict[str, bytes]] = {"kargus-demo": {}, "kargus-vm": {}}
            popen_cmds: list[list[str]] = []
            bridge_cmds: list[str] = []
            port_counter = [42000]

            class MockBridgeStdin:
                def write(self, data: str) -> int:
                    bridge_cmds.append(json.loads(data)["command"])
                    return len(data)
                def flush(self) -> None:
                    pass

            class MockBridgeStdout:
                def __init__(self) -> None:
                    self._idx = -1
                def readline(self) -> str:
                    if self._idx == -1:
                        self._idx += 1
                        return json.dumps({"command": "started", "receipt": {"listen_address": ["127.0.0.1", 59999]}}) + "\n"
                    cmd = bridge_cmds[self._idx]
                    self._idx += 1
                    return json.dumps({"command": cmd, "receipt": {"ok": True}}) + "\n"

            class MockPopen:
                def __init__(self, cmd, **_kw):
                    popen_cmds.append(list(cmd))
                    self.terminated = False
                    self.stdin = MockBridgeStdin()
                    self.stdout = MockBridgeStdout()
                def poll(self):
                    return 0 if self.terminated else None
                def terminate(self):
                    self.terminated = True
                def wait(self, timeout=5):
                    return 0

            def mock_run(cmd, env=None, **_kwargs):
                self.assertEqual(env["LIMA_HOME"], str((root / "phase2-vm" / "lima").resolve()))
                if cmd[:2] == ["limactl", "list"]:
                    rows = [{"name": vm, "status": states[vm]} for vm in ("kargus-demo", "kargus-vm")]
                    return types.SimpleNamespace(stdout="\n".join(json.dumps(r) for r in rows), returncode=0)
                if cmd[:2] == ["limactl", "start"]:
                    states[cmd[2]] = "Running"
                    return types.SimpleNamespace(stdout="", returncode=0)
                if cmd[:2] == ["limactl", "stop"]:
                    states[cmd[2]] = "Stopped"
                    return types.SimpleNamespace(stdout="", returncode=0)
                if cmd[:2] == ["limactl", "copy"]:
                    src, dst = Path(cmd[2]), cmd[3]
                    vm, rpath = dst.split(":", 1)
                    copied[vm][rpath] = src.read_bytes()
                    return types.SimpleNamespace(stdout="", returncode=0)
                if cmd[:2] == ["limactl", "shell"]:
                    vm = cmd[3]
                    full = " ".join(cmd)
                    if "boot_id" in full:
                        return types.SimpleNamespace(stdout=boots[vm] + "\n", returncode=0)
                    if "getsockname" in full:
                        port_counter[0] += 1
                        return types.SimpleNamespace(stdout=f"{port_counter[0]}\n", returncode=0)
                    if "hashlib.sha256" in full:
                        rdir, names_json = cmd[-2], cmd[-1]
                        pins = {n: d08.sha256_hex(copied[vm][f"{rdir}/{n}"]) for n in json.loads(names_json)}
                        return types.SimpleNamespace(stdout=json.dumps(pins), returncode=0)
                    if "--guest-shard" in cmd:
                        shard = cmd[cmd.index("--guest-shard") + 1]
                        base_pkt = _make_d11_fixture()
                        if shard == "a":
                            res = {
                                "per_recipient_fairness": base_pkt["per_recipient_fairness"],
                                "retention_and_compaction": base_pkt["retention_and_compaction"],
                                "queue_reconciliation": base_pkt["queue_reconciliation"],
                                "cases": {k: base_pkt["cases"][k] for k in ("TEST-D2-045", "TEST-D2-046", "TEST-D2-054", "TEST-D2-099")},
                            }
                        else:
                            res = {"cases": {k: base_pkt["cases"][k] for k in ("TEST-D2-100", "TEST-D2-101", "TEST-D2-104", "TEST-D2-105")}}
                        return types.SimpleNamespace(stdout=json.dumps(res), returncode=0)
                    return types.SimpleNamespace(stdout="", returncode=0)
                return types.SimpleNamespace(stdout="", returncode=0)

            report = d11.run_d11_native(
                out_dir, root=root, activate=True, run_subprocess=mock_run,
                popen_factory=MockPopen, artifacts_dir=art_dir,
            )
            self.assertEqual(report["status"], "PASS_D11_M3_DURABLE_FAULT_MATRIX")
            self.assertEqual(bridge_cmds, ["arm", "restore", "close"])
            self.assertTrue(any("bridge_process.py" in " ".join(c) for c in popen_cmds))
            ssh_cmds = [c for c in popen_cmds if c[0].endswith("ssh")]
            self.assertEqual(len(ssh_cmds), 2)
            self.assertTrue(all("-L" in c and "-R" in c for c in ssh_cmds))
            self.assertTrue((out_dir / "report.json").is_file())
            self.assertEqual(states, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})

    def test_flat_staged_guest_import_and_guest_spool_wal_packers(self) -> None:
        import os
        import shutil
        import subprocess

        with tempfile.TemporaryDirectory() as flat:
            flat_dir = Path(flat)
            sources = d08.base_guest_sources(REPO_ROOT)
            for name in ("d08_m3_cases_runner.py", "d06_reconcile.py", "native_service_plan.py"):
                shutil.copy2(sources[name], flat_dir / name)
            shutil.copy2(Path(d11.__file__), flat_dir / "d11_m3_native_runner.py")
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(flat_dir / "d11_m3_native_runner.py"),
                    "--guest-shard", "a", "--run-id", "flatd11",
                    "--boot-id", "44444444-4444-4444-8444-444444444401",
                    "--bin-dir", str(flat_dir), "--enroll-dir", str(flat_dir),
                ],
                cwd=str(flat_dir),
                env={"PATH": os.environ.get("PATH", "")},
                capture_output=True,
                text=True,
                timeout=15,
            )
            self.assertNotEqual(proc.returncode, 0)
            self.assertNotIn("ModuleNotFoundError", proc.stderr)
            self.assertIn("guest shard runner requires root on Linux", proc.stderr)

        spool = d11._pack_kgsp_spool([(50_000, b"alpha"), (120_000, b"beta")])
        self.assertEqual([r["payload"] for r in d11.parse_kgsp_spool(spool)], [b"alpha", b"beta"])
        bind = d08.b3(b"d11-pack")
        wid = d08.b3(b"d11-w")
        ok_wal = d11._pack_wal_triplet(bind, [(1, 0, wid, b"c", b"f"), (2, 1, wid, b"", b"")])
        self.assertEqual([r.state for r in d08.parse_wal_triplet(ok_wal, bind.hex(), "ok")], ["PENDING", "DOWNSTREAM_OWNED"])
        bad_wal = d11._pack_wal_triplet(bind, [(1, 0, wid, b"c", b"f")], corrupt_last=True)
        with self.assertRaises(d08.RunnerError):
            d08.parse_wal_triplet(bad_wal, bind.hex(), "bad")


if __name__ == "__main__":
    unittest.main()
