# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Zero-skip host unit tests for D09/M3 freshness, rollback, suspend, and reboot oracle."""
from __future__ import annotations

import base64
import copy
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testbed.phase2.guest import d08_m3_cases_runner as d08
from testbed.phase2.guest import d09_m3_native_runner as d09
from testbed.phase2.tests.test_d08_m3_cases_runner import (
    make_archive,
    make_dsse,
    make_obs_payload,
    make_wal_triplet,
    pub_bytes,
)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_freshness_triplet(
    origin_boot_id: str,
    receiver_boot_id: str,
    deadlines: list[int],
    *,
    require_closed: bool = False,
) -> dict:
    dsse = b"original-dsse-envelope-bytes"
    frame_digest = d08.b3(dsse)
    origin_boot = d08.parse_uuid_bytes(origin_boot_id)
    receiver_boot = d08.parse_uuid_bytes(receiver_boot_id)
    domain = 2
    quality = 1
    sample_origin = 1_000_000_000
    validity_ns = 11_000_000_000
    sample_utc = 1_700_000_000_000_000_000
    uncertainty = 1_000_000
    span = 500_000
    expiry_utc = sample_utc + (validity_ns - sample_origin)
    origin_bound = uncertainty + span
    receiver_bound = 1_000_000
    timing = {
        "boot_id": origin_boot_id,
        "domain": domain,
        "validity_ns": validity_ns,
        "sample_origin_ns": sample_origin,
        "sample_utc_ns": sample_utc,
        "uncertainty_ns": uncertainty,
        "span_ns": span,
        "valid_until_utc_ns": expiry_utc,
        "clock_quality": quality,
    }
    facts_hash = d08.b3(
        b"kargus authenticated original timing facts v1\0"
        + origin_boot
        + struct.pack("<I", domain)
        + struct.pack("<Q", validity_ns)
        + origin_boot
        + struct.pack("<I", domain)
        + struct.pack("<5Q", sample_origin, sample_utc, uncertainty, span, expiry_utc)
        + struct.pack("<I", quality)
    )
    binding = d08.b3(b"freshness-binding")
    records = []
    prev_id = bytes(32)
    utc_floor = sample_utc
    for gen, dl in enumerate(deadlines, 1):
        remaining = expiry_utc - utc_floor - origin_bound - receiver_bound
        last_boot = dl - remaining
        cp = bytearray(160)
        cp[:8] = b"KGMFRC01"
        struct.pack_into("<I", cp, 8, 1)
        cp[16:48] = frame_digest
        cp[48:64] = receiver_boot
        struct.pack_into("<6Q", cp, 64, expiry_utc, origin_bound, receiver_bound, dl, last_boot, utc_floor)
        cp[128:160] = d08.b3(bytes(cp[:128]))

        ctx = bytearray(240)
        ctx[:8] = b"KGMFLW01"
        struct.pack_into("<Q", ctx, 8, gen)
        ctx[16:48] = prev_id
        ctx[48:80] = facts_hash
        ctx[80:240] = cp
        ident = d08.b3(b"kargus selected freshness generation v1\0" + frame_digest + bytes(ctx))
        records.append((1, 0, ident, bytes(ctx), dsse))
        prev_id = ident
        utc_floor += 1_000_000_000
    if require_closed:
        records.append((2, 3, prev_id, b"", b""))
    triplet = make_wal_triplet(binding, records)
    return {
        **triplet,
        "binding_hex": binding.hex(),
        "original_dsse_b64": _b64(dsse),
        "origin_timing": timing,
    }


def _make_d09_fixture() -> tuple[dict, dict]:
    keys = {n: Ed25519PrivateKey.generate() for n in d08.NODES}
    enrollment = {"nodes": {}}
    boots_before = {"a": "22222222-2222-4222-8222-222222222201", "b": "22222222-2222-4222-8222-222222222202"}
    boots_after = {"a": "22222222-2222-4222-8222-222222222203", "b": "22222222-2222-4222-8222-222222222204"}
    nodes = {}

    for idx, node_id in enumerate(d08.NODES, 1):
        priv = keys[node_id]
        pub = pub_bytes(priv)
        kid = d08.key_id_for_public_bytes(pub)
        enrollment["nodes"][node_id] = {"observer_public_key_hex": pub.hex(), "observer_key_id": kid}
        shard = "a" if idx <= 5 else "b"
        b_pre, b_post = boots_before[shard], boots_after[shard]
        b_post_raw = d08.parse_uuid_bytes(b_post)

        def mk_obs(ev: str, seq: int, boot: str, valid_ns: int):
            pl = make_obs_payload(ev, boot, seq, (100, 200, 300, 400, valid_ns), v2=True)
            env = make_dsse(pl, priv, d08.V2_TYPE)
            _, wire = d08.verify_dsse_json(env, pub, kid, d08.V2_TYPE)
            return env, wire

        e28_exp, _ = mk_obs(f"d09-28e-{node_id}", 1, b_pre, 1_000_000)
        e28_f, w28_f = mk_obs(f"d09-28f-{node_id}", 2, b_pre, 9_000_000)
        bind28 = d08.b3(f"out28-{node_id}".encode())
        exp28_id = d08.b3(f"att28-{node_id}".encode())
        out28_wal = make_wal_triplet(bind28, [(1, 0, exp28_id, b"c", b"f"), (2, 2, exp28_id, b"", b"")])

        e29_s, _ = mk_obs(f"d09-29s-{node_id}", 3, b_pre, 1_000_000)
        e29_f, w29_f = mk_obs(f"d09-29f-{node_id}", 4, b_pre, 9_000_000)

        e51_s, _ = mk_obs(f"d09-51s-{node_id}", 5, b_pre, 1_000_000)
        e51_f, w51_f = mk_obs(f"d09-51f-{node_id}", 6, b_pre, 9_000_000)
        bind51 = d08.b3(f"out51-{node_id}".encode())
        s51_id = d08.b3(f"att51-{node_id}".encode())
        out51_wal = make_wal_triplet(bind51, [(1, 0, s51_id, b"c", b"f"), (2, 2, s51_id, b"", b"")])

        arch54 = make_archive([w28_f, w29_f])

        bind128 = d08.b3(f"in128-{node_id}".encode())
        r128_id = d08.b3(f"work128-{node_id}".encode())
        in128_wal = make_wal_triplet(bind128, [(1, 0, r128_id, b"c", b"f"), (2, 1, r128_id, b"", b"")])
        kmr128 = b"KMR2\x01\x00\x00\x00" + b_post_raw + r128_id + d08.b3(b"req128")
        e128_s, _ = mk_obs(f"d09-128s-{node_id}", 7, b_pre, 1_000_000)
        e128_f, w128_f = mk_obs(f"d09-128f-{node_id}", 8, b_post, 9_000_000)

        nodes[node_id] = {
            "node_id": node_id,
            "clock_before": {"adjtimex_return": 0, "status": 0, "maxerror_us": 500, "esterror_us": 200},
            "clock_after": {"adjtimex_return": 0, "status": 0, "maxerror_us": 600, "esterror_us": 250},
            "expired_lease_wal": _make_freshness_triplet(b_pre, b_pre, [20_000_000_000], require_closed=True),
            "retried_lease_wal": _make_freshness_triplet(b_pre, b_pre, [20_000_000_000, 19_999_000_000], require_closed=False),
            "TEST-D2-028": {
                "payload_type": d08.V2_TYPE,
                "expired_dsse": e28_exp,
                "fresh_dsse": e28_f,
                "sender_binding_hex": bind28.hex(),
                "expired_attempt_id_hex": exp28_id.hex(),
                "sender_outbound_wal": out28_wal,
                "receiver_archive_b64": _b64(make_archive([w28_f])),
            },
            "TEST-D2-029": {
                "payload_type": d08.V2_TYPE,
                "wall_clock_before_ns": 1_700_000_010_000_000_000,
                "wall_clock_rolled_back_ns": 1_699_999_000_000_000_000,
                "boottime_before_ns": 5_000_000_000,
                "boottime_after_ns": 8_000_000_000,
                "stale_dsse": e29_s,
                "fresh_dsse": e29_f,
                "receiver_archive_b64": _b64(make_archive([w29_f])),
            },
            "TEST-D2-051": {
                "payload_type": d08.V2_TYPE,
                "original_ttl_ns": 10_000_000_000,
                "partition_duration_ns": 12_000_000_000,
                "stale_dsse": e51_s,
                "fresh_dsse": e51_f,
                "sender_binding_hex": bind51.hex(),
                "stale_attempt_id_hex": s51_id.hex(),
                "sender_outbound_wal": out51_wal,
                "receiver_archive_b64": _b64(make_archive([w51_f])),
            },
            "TEST-D2-054": {
                "archive_before_restart_b64": _b64(arch54),
                "archive_after_replay_b64": _b64(arch54),
            },
            "TEST-D2-128": {
                "payload_type": d08.V2_TYPE,
                "boot_before": b_pre,
                "boot_after": b_post,
                "suspend_elapsed_ns": 3_000_000_000,
                "receiver_binding_hex": bind128.hex(),
                "retry_work_id_hex": r128_id.hex(),
                "receiver_inbound_wal": in128_wal,
                "retry_kmr2_hex": kmr128.hex(),
                "stale_after_reboot_dsse": e128_s,
                "fresh_after_reboot_dsse": e128_f,
                "post_reboot_archive_b64": _b64(make_archive([w128_f])),
            },
        }
    packet = {
        "schema": "kargus.d09.m3.native-packet.v1",
        "run_id": "d09m3test" + "0" * 23,
        "lima_home": str(REPO_ROOT / "phase2-vm" / "lima"),
        "both_stopped": True,
        "cleanup_errors": [],
        "configs_restored": {"a": True, "b": True},
        "boots_before": boots_before,
        "boots_after": boots_after,
        "nodes": nodes,
    }
    return packet, enrollment


class D09M3NativeRunnerTests(unittest.TestCase):
    def test_lima_home_and_plan_bound_to_phase2_vm(self) -> None:
        with self.assertRaises(d08.RunnerError):
            d08.bind_phase2_lima_home(REPO_ROOT, env={"LIMA_HOME": str(REPO_ROOT / ".lima")})
        with tempfile.TemporaryDirectory() as tmp:
            res = d09.run_d09_native(Path(tmp), dry_run=True)
            self.assertEqual(res["status"], "DRY_RUN_PLAN_READY")
            self.assertEqual(set(res["plan"]["node_plans"]), set(d08.NODES))

    def test_valid_10_node_d09_packet_with_binary_wal_and_archives_passes(self) -> None:
        pkt, enrollment = _make_d09_fixture()
        report = d09.verify_d09_packet(pkt, enrollment)
        self.assertEqual(report["status"], "PASS_D09_M3_FRESHNESS_MESH")
        self.assertEqual(report["node_count"], 10)

    def test_stale_revival_deadline_extension_and_forged_wal_fail_d09(self) -> None:
        base_pkt, enrollment = _make_d09_fixture()
        b_pre = base_pkt["boots_before"]["b"]
        b_post = base_pkt["boots_after"]["b"]

        # Helper to craft archive containing stale item (simulating stale revival)
        bad_wal_ext = _make_freshness_triplet(b_pre, b_pre, [20_000_000_000, 25_000_000_000], require_closed=False)
        bind_owned = d08.b3(b"owned-instead-of-expired")
        att_owned = d08.b3(b"att-owned")
        owned_wal = make_wal_triplet(bind_owned, [(1, 0, att_owned, b"c", b"f"), (2, 1, att_owned, b"", b"")])

        mutations = [
            ("deadline_extended_in_wal", lambda n: n.update({"retried_lease_wal": bad_wal_ext})),
            ("expired_became_owned_in_wal_028", lambda n: n["TEST-D2-028"].update({
                "sender_binding_hex": bind_owned.hex(),
                "expired_attempt_id_hex": att_owned.hex(),
                "sender_outbound_wal": owned_wal,
            })),
            ("rollback_revived_stale_029", lambda n: n["TEST-D2-029"].update({"stale_dsse": n["TEST-D2-029"]["fresh_dsse"]})),
            ("partition_stale_became_owned_051", lambda n: n["TEST-D2-051"].update({
                "sender_binding_hex": bind_owned.hex(),
                "stale_attempt_id_hex": att_owned.hex(),
                "sender_outbound_wal": owned_wal,
            })),
            ("custody_mutated_054", lambda n: n["TEST-D2-054"].update({"archive_after_replay_b64": _b64(make_archive([]))})),
            ("reboot_stale_revived_128", lambda n: n["TEST-D2-128"].update({"post_reboot_archive_b64": _b64(make_archive([]))})),
            ("clock_unsync", lambda n: n["clock_after"].update({"status": 64})),
        ]
        for label, mutate in mutations:
            pkt = copy.deepcopy(base_pkt)
            mutate(pkt["nodes"]["node-07"])
            with self.subTest(case=label), self.assertRaises(d08.RunnerError):
                d09.verify_d09_packet(pkt, enrollment)

        # Fake reboot (unchanged boot_id) fails closed
        no_reboot = copy.deepcopy(base_pkt)
        no_reboot["boots_after"]["b"] = b_pre
        with self.assertRaises(d08.RunnerError):
            d09.verify_d09_packet(no_reboot, enrollment)

    def test_default_activate_path_stages_scripts_reboots_and_verifies(self) -> None:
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
                d09.run_d09_native(out_dir, root=root, activate=False, artifacts_dir=art_dir)

            states = {"kargus-demo": "Stopped", "kargus-vm": "Stopped"}
            boot_seq = {"kargus-demo": 0, "kargus-vm": 0}
            boot_map = {
                ("kargus-demo", 1): "22222222-2222-4222-8222-222222222201",
                ("kargus-vm", 1): "22222222-2222-4222-8222-222222222202",
                ("kargus-demo", 2): "22222222-2222-4222-8222-222222222203",
                ("kargus-vm", 2): "22222222-2222-4222-8222-222222222204",
            }
            copied: dict[str, dict[str, bytes]] = {"kargus-demo": {}, "kargus-vm": {}}
            tunnels: list[list[str]] = []
            calls: list[list[str]] = []
            port_counter = [40000]

            class MockPopen:
                def __init__(self, cmd, **_kw):
                    tunnels.append(list(cmd))
                    self.terminated = False
                def poll(self):
                    return 0 if self.terminated else None
                def terminate(self):
                    self.terminated = True
                def wait(self, timeout=5):
                    return 0

            def mock_run(cmd, env=None, **_kwargs):
                calls.append(list(cmd))
                self.assertEqual(env["LIMA_HOME"], str((root / "phase2-vm" / "lima").resolve()))
                if cmd[:2] == ["limactl", "list"]:
                    rows = [{"name": vm, "status": states[vm]} for vm in ("kargus-demo", "kargus-vm")]
                    return types.SimpleNamespace(stdout="\n".join(json.dumps(r) for r in rows), returncode=0)
                if cmd[:2] == ["limactl", "start"]:
                    states[cmd[2]] = "Running"
                    boot_seq[cmd[2]] += 1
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
                        return types.SimpleNamespace(stdout=boot_map[(vm, boot_seq[vm])] + "\n", returncode=0)
                    if "getsockname" in full:
                        port_counter[0] += 1
                        return types.SimpleNamespace(stdout=f"{port_counter[0]}\n", returncode=0)
                    if "hashlib.sha256" in full:
                        rdir, names_json = cmd[-2], cmd[-1]
                        pins = {n: d08.sha256_hex(copied[vm][f"{rdir}/{n}"]) for n in json.loads(names_json)}
                        return types.SimpleNamespace(stdout=json.dumps(pins), returncode=0)
                    if "--guest-shard" in cmd:
                        shard = cmd[cmd.index("--guest-shard") + 1]
                        phase = cmd[cmd.index("--phase") + 1]
                        if phase == "pre-reboot":
                            return types.SimpleNamespace(stdout=json.dumps({"phase": "pre"}), returncode=0)
                        seed = next(v for k, v in copied[vm].items() if k.endswith("/enrollment/observer.seed"))
                        priv = Ed25519PrivateKey.from_private_bytes(seed)
                        pub = pub_bytes(priv)
                        kid = d08.key_id_for_public_bytes(pub)
                        base_pkt, _ = _make_d09_fixture()
                        shard_nodes = {}
                        for n in d08.SHARDS[shard]:
                            nid = f"node-{n:02d}"
                            row = copy.deepcopy(base_pkt["nodes"][nid])
                            for cname, fields in (
                                ("TEST-D2-028", ("expired_dsse", "fresh_dsse")),
                                ("TEST-D2-029", ("stale_dsse", "fresh_dsse")),
                                ("TEST-D2-051", ("stale_dsse", "fresh_dsse")),
                                ("TEST-D2-128", ("stale_after_reboot_dsse", "fresh_after_reboot_dsse")),
                            ):
                                for fn in fields:
                                    pl = base64.b64decode(row[cname][fn]["payload"])
                                    row[cname][fn] = make_dsse(pl, priv, d08.V2_TYPE)
                            for cname, fn, afn in (
                                ("TEST-D2-028", "fresh_dsse", "receiver_archive_b64"),
                                ("TEST-D2-029", "fresh_dsse", "receiver_archive_b64"),
                                ("TEST-D2-051", "fresh_dsse", "receiver_archive_b64"),
                                ("TEST-D2-128", "fresh_after_reboot_dsse", "post_reboot_archive_b64"),
                            ):
                                _, w = d08.verify_dsse_json(row[cname][fn], pub, kid, d08.V2_TYPE)
                                row[cname][afn] = _b64(make_archive([w]))
                            _, w28 = d08.verify_dsse_json(row["TEST-D2-028"]["fresh_dsse"], pub, kid, d08.V2_TYPE)
                            _, w29 = d08.verify_dsse_json(row["TEST-D2-029"]["fresh_dsse"], pub, kid, d08.V2_TYPE)
                            a54 = make_archive([w28, w29])
                            row["TEST-D2-054"]["archive_before_restart_b64"] = _b64(a54)
                            row["TEST-D2-054"]["archive_after_replay_b64"] = _b64(a54)
                            shard_nodes[nid] = row
                        return types.SimpleNamespace(stdout=json.dumps({"nodes": shard_nodes}), returncode=0)
                    return types.SimpleNamespace(stdout="", returncode=0)
                return types.SimpleNamespace(stdout="", returncode=0)

            report = d09.run_d09_native(
                out_dir, root=root, activate=True, run_subprocess=mock_run,
                popen_factory=MockPopen, artifacts_dir=art_dir,
            )
            self.assertEqual(report["status"], "PASS_D09_M3_FRESHNESS_MESH")
            self.assertEqual(sum(1 for c in calls if c[:2] == ["limactl", "start"]), 4)
            self.assertTrue(all("-L" in t and "-R" in t for t in tunnels))
            self.assertTrue((out_dir / "report.json").is_file())
            self.assertTrue(any(k.endswith("-post/enrollment/mesh-ca.crt") for k in copied["kargus-demo"]))

    def test_flat_staged_guest_import_and_freshness_lease_builder(self) -> None:
        import os
        import shutil
        import subprocess

        with tempfile.TemporaryDirectory() as flat:
            flat_dir = Path(flat)
            sources = d08.base_guest_sources(REPO_ROOT)
            for name in ("d08_m3_cases_runner.py", "d06_reconcile.py", "native_service_plan.py"):
                shutil.copy2(sources[name], flat_dir / name)
            shutil.copy2(Path(d09.__file__), flat_dir / "d09_m3_native_runner.py")
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(flat_dir / "d09_m3_native_runner.py"),
                    "--guest-shard", "a", "--phase", "pre-reboot", "--run-id", "flatd09",
                    "--boot-id", "22222222-2222-4222-8222-222222222201",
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

        boot_raw = d08.parse_uuid_bytes("22222222-2222-4222-8222-222222222201")
        timing = {
            "boot_id": "22222222-2222-4222-8222-222222222201",
            "domain": 2,
            "validity_ns": 25_000_000_000,
            "sample_origin_ns": 5_000_000_000,
            "sample_utc_ns": 1_700_000_000_000_000_000,
            "uncertainty_ns": 1_000,
            "span_ns": 0,
            "valid_until_utc_ns": 1_700_000_020_000_000_000,
            "clock_quality": 1,
        }
        closed = d09._build_freshness_lease_triplet(boot_raw, boot_raw, d08.b3(b"c1"), b"dsse-1", timing, [24_999_998_000], require_closed=True)
        res_c = d09._verify_wal_freshness_triplet("node-01", closed, "22222222-2222-4222-8222-222222222201", require_closed=True)
        self.assertTrue(res_c["closed"])
        retried = d09._build_freshness_lease_triplet(boot_raw, boot_raw, d08.b3(b"r1"), b"dsse-2", timing, [24_999_998_000, 24_990_000_000], require_closed=False)
        res_r = d09._verify_wal_freshness_triplet("node-01", retried, "22222222-2222-4222-8222-222222222201", require_closed=False)
        self.assertEqual(res_r["generations"], 2)


if __name__ == "__main__":
    unittest.main()
