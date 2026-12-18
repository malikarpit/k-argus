# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Zero-skip host unit tests for D10/M3 all-90 routes, relay, fanout, and KMR2 oracle."""
from __future__ import annotations

import base64
import copy
from pathlib import Path
import sys
import tempfile
import unittest
import uuid

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testbed.phase2.guest import d08_m3_cases_runner as d08
from testbed.phase2.guest import d10_m3_native_runner as d10
from testbed.phase2.tests.test_d08_m3_cases_runner import (
    make_archive,
    make_dsse,
    make_mesh_frame,
    make_obs_payload,
    make_wal_triplet,
    pub_bytes,
)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_route_entry(
    src: str,
    dst: str,
    dot: int,
    priv: Ed25519PrivateKey,
    boots: dict[str, str],
) -> tuple[dict, bytes, bytes]:
    src_shard = "a" if int(src[-2:]) <= 5 else "b"
    dst_shard = "a" if int(dst[-2:]) <= 5 else "b"
    dst_boot_raw = d08.parse_uuid_bytes(boots[dst_shard])
    pub = pub_bytes(priv)
    kid = d08.key_id_for_public_bytes(pub)
    payload = make_obs_payload(f"v2-{src}-{dst}-{dot}", boots[src_shard], dot, v2=True)
    dsse = make_dsse(payload, priv, d08.V2_TYPE)
    _, wire_dsse = d08.verify_dsse_json(dsse, pub, kid, d08.V2_TYPE)
    frame = make_mesh_frame(
        f"spiffe://kargus.mesh/node/{src}",
        f"spiffe://kargus.mesh/node/{dst}",
        dot,
        1,
        wire_dsse,
        payload,
    )
    msg_id = f"00000000-0000-4000-8000-{dot:012x}"
    ack_raw = (
        d08.field_bytes(1, msg_id.encode("utf-8"))
        + d08.field_int(2, dot)
        + d08.field_int(3, 1)
        + d08.field_int(5, 1_700_000_000_000_000_000 + dot)
    )
    mesh_req = f"mesh-ingress-{src}-{dst}-{dot}".encode()
    work_id = d08.b3(f"work-{src}-{dst}-{dot}".encode())
    kmr2 = b"KMR2\x01\x00\x00\x00" + dst_boot_raw + work_id + d08.b3(mesh_req)
    entry = {
        "src": src,
        "dst": dst,
        "payload_type": d08.V2_TYPE,
        "origin_dsse": dsse,
        "outbound_frame_b64": _b64(frame),
        "outbound_frame_blake3": d08.b3(frame).hex(),
        "message_id": msg_id,
        "sequence_dot": dot,
        "peer_ack_hex": ack_raw.hex(),
        "receiver_work_id": work_id.hex(),
        "mesh_request_b64": _b64(mesh_req),
        "dest_archive_b64": _b64(make_archive([mesh_req])),
        "kmr2_hex": kmr2.hex(),
    }
    return entry, wire_dsse, frame


def _make_d10_fixture() -> tuple[dict, dict]:
    keys = {n: Ed25519PrivateKey.generate() for n in d08.NODES}
    enrollment = {"nodes": {}}
    for n, priv in keys.items():
        pub = pub_bytes(priv)
        enrollment["nodes"][n] = {
            "observer_public_key_hex": pub.hex(),
            "observer_key_id": d08.key_id_for_public_bytes(pub),
        }
    boots = {
        "a": "33333333-3333-4333-8333-333333333301",
        "b": "33333333-3333-4333-8333-333333333302",
    }
    routes = [_make_route_entry(src, dst, dot, keys[src], boots)[0] for dot, (src, dst) in enumerate(d10.ALL_90_ROUTES, 1)]

    # Helpers for cases 042..055, 127
    p42 = make_obs_payload("c42", boots["a"], 200, v2=True)
    e42 = make_dsse(p42, keys["node-01"], d08.V2_TYPE)
    _, w42 = d08.verify_dsse_json(e42, pub_bytes(keys["node-01"]), enrollment["nodes"]["node-01"]["observer_key_id"], d08.V2_TYPE)

    empty_wal = make_wal_triplet(d08.b3(b"pep"), [])
    r43, _, _ = _make_route_entry("node-01", "node-06", 201, keys["node-01"], boots)
    r52, _, _ = _make_route_entry("node-02", "node-07", 202, keys["node-02"], boots)
    r55, _, _ = _make_route_entry("node-03", "node-08", 203, keys["node-03"], boots)

    p47 = make_obs_payload("c47", boots["a"], 204, v2=True)
    e47 = make_dsse(p47, keys["node-01"], d08.V2_TYPE)
    _, w47 = d08.verify_dsse_json(e47, pub_bytes(keys["node-01"]), enrollment["nodes"]["node-01"]["observer_key_id"], d08.V2_TYPE)
    bind47 = d08.b3(b"in47")
    in47 = make_wal_triplet(bind47, [(1, 0, d08.b3(b"w47"), b"c", w47), (2, 1, d08.b3(b"w47"), b"", b"")])

    p48_early = make_obs_payload("c48e", boots["a"], 205, (100, 200, 300, 400, 5_000_000_000), v2=True)
    p48_late = make_obs_payload("c48l", boots["a"], 206, (500, 600, 700, 800, 6_000_000_000), v2=True)
    e48_e = make_dsse(p48_early, keys["node-01"], d08.V2_TYPE)
    e48_l = make_dsse(p48_late, keys["node-01"], d08.V2_TYPE)
    _, w48_e = d08.verify_dsse_json(e48_e, pub_bytes(keys["node-01"]), enrollment["nodes"]["node-01"]["observer_key_id"], d08.V2_TYPE)
    _, w48_l = d08.verify_dsse_json(e48_l, pub_bytes(keys["node-01"]), enrollment["nodes"]["node-01"]["observer_key_id"], d08.V2_TYPE)

    p49_a = make_obs_payload("c49a", boots["a"], 207, v2=True)
    p49_b = make_obs_payload("c49b", boots["b"], 208, v2=True)
    e49_a = make_dsse(p49_a, keys["node-01"], d08.V2_TYPE)
    e49_b = make_dsse(p49_b, keys["node-06"], d08.V2_TYPE)
    _, w49_a = d08.verify_dsse_json(e49_a, pub_bytes(keys["node-01"]), enrollment["nodes"]["node-01"]["observer_key_id"], d08.V2_TYPE)
    _, w49_b = d08.verify_dsse_json(e49_b, pub_bytes(keys["node-06"]), enrollment["nodes"]["node-06"]["observer_key_id"], d08.V2_TYPE)

    fanout_routes = [_make_route_entry("node-01", f"node-{i:02d}", 300 + i, keys["node-01"], boots)[0] for i in range(2, 11)]
    bind127 = d08.b3(b"fanout127")
    inv_ids = {k: d08.b3(k.encode()) for k in ("wrong_recipient", "wrong_digest", "false_ack", "missing_ack")}
    inv_wal = make_wal_triplet(bind127, [(1, 0, v, b"c", b"f") for v in inv_ids.values()])

    packet = {
        "schema": "kargus.d10.m3.native-packet.v1",
        "run_id": "d10m3test" + "0" * 23,
        "lima_home": str(REPO_ROOT / "phase2-vm" / "lima"),
        "both_stopped": True,
        "cleanup_errors": [],
        "configs_restored": {"a": True, "b": True},
        "boots": boots,
        "routes": routes,
        "cases": {
            "TEST-D2-042": {
                "src": "node-01",
                "hop_chain": ["node-01", "node-06", "node-08"],
                "relay_flag_used": "--relay-peer",
                "origin_dsse": e42,
                "destination_dsse": e42,
                "dest_archive_b64": _b64(make_archive([w42])),
            },
            "TEST-D2-043": {
                "archive_before_b64": _b64(make_archive([w42])),
                "archive_after_unauth_b64": _b64(make_archive([w42])),
                "authorized_route": r43,
            },
            "TEST-D2-044": {
                "kmr2_hex": r43["kmr2_hex"],
                "pep_binding_hex": d08.b3(b"pep").hex(),
                "pep_wal_before": empty_wal,
                "pep_wal_after": empty_wal,
                "auth_rejected": True,
                "pep_rejected": True,
            },
            "TEST-D2-047": {
                "src": "node-01",
                "relay_paths": ["node-01->node-06->node-09", "node-01->node-07->node-09"],
                "origin_dsse": e47,
                "receiver_binding_hex": bind47.hex(),
                "receiver_inbound_wal": in47,
                "receiver_archive_b64": _b64(make_archive([w47])),
            },
            "TEST-D2-048": {
                "src": "node-01",
                "earlier_dsse": e48_e,
                "later_dsse": e48_l,
                "receiver_archive_b64": _b64(make_archive([w48_l, w48_e])),
            },
            "TEST-D2-049": {
                "peer_a": "node-01",
                "peer_b": "node-06",
                "claim_a_dsse": e49_a,
                "claim_b_dsse": e49_b,
                "receiver_archive_b64": _b64(make_archive([w49_a, w49_b])),
                "pep_binding_hex": d08.b3(b"pep").hex(),
                "pep_wal_before": empty_wal,
                "pep_wal_after": empty_wal,
            },
            "TEST-D2-050": {
                "cross_node_map_outcome": "REJECTED_CROSS_NODE_SCOPE",
                "target_map_before_b64": _b64(b"pinned-bpf-map-state"),
                "target_map_after_b64": _b64(b"pinned-bpf-map-state"),
            },
            "TEST-D2-052": {
                "archive_before_b64": _b64(make_archive([w42])),
                "archive_after_spoof_b64": _b64(make_archive([w42])),
                "valid_route": r52,
            },
            "TEST-D2-053": {
                "loop_dsse_b64": _b64(b"loop-dsse-never-admitted"),
                "archive_after_b64": _b64(make_archive([w42])),
                "receiver_binding_hex": bind47.hex(),
                "receiver_inbound_wal": in47,
                "hop_budget_enforced": True,
            },
            "TEST-D2-055": {
                "primary_disabled": True,
                "failover_relay": "node-07",
                "failover_route": r55,
            },
            "TEST-D2-127": {
                "fanout_routes": fanout_routes,
                "sender_binding_hex": bind127.hex(),
                "invalid_probes_wal": inv_wal,
                "wrong_recipient_id_hex": inv_ids["wrong_recipient"].hex(),
                "wrong_digest_id_hex": inv_ids["wrong_digest"].hex(),
                "false_ack_id_hex": inv_ids["false_ack"].hex(),
                "missing_ack_id_hex": inv_ids["missing_ack"].hex(),
            },
        },
    }
    return packet, enrollment


class D10M3NativeRunnerTests(unittest.TestCase):
    def test_plan_binds_phase2_lima_and_includes_90_routes_and_relay_peer(self) -> None:
        with self.assertRaises(d08.RunnerError):
            d08.bind_phase2_lima_home(REPO_ROOT, env={"LIMA_HOME": str(REPO_ROOT / ".lima")})
        with tempfile.TemporaryDirectory() as tmp:
            res = d10.run_d10_native(Path(tmp), dry_run=True)
            plan = res["plan"]
            self.assertEqual(plan["route_count"], 90)
            self.assertIn("--trace-demo-receipts", plan["node_plans"]["node-01"]["argv"]["mesh"])
            self.assertIn("--relay-peer", plan["node_plans"]["node-01"]["argv"]["mesh"])

    def test_valid_90_route_packet_passes_oracle(self) -> None:
        packet, enrollment = _make_d10_fixture()
        report = d10.verify_d10_packet(packet, enrollment)
        self.assertEqual(report["status"], "PASS_D10_M3_ALL_90_ROUTES_AND_RECEIPTS")
        self.assertEqual(report["verified_route_count"], 90)

    def test_one_missing_route_or_tampered_receipt_or_frame_out_of_90_fails_d10(self) -> None:
        base_pkt, enrollment = _make_d10_fixture()

        missing_route = copy.deepcopy(base_pkt)
        missing_route["routes"].pop(42)
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(missing_route, enrollment)

        bad_kmr = copy.deepcopy(base_pkt)
        raw = bytearray.fromhex(bad_kmr["routes"][89]["kmr2_hex"])
        raw[8] ^= 0x01
        bad_kmr["routes"][89]["kmr2_hex"] = bytes(raw).hex()
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_kmr, enrollment)

        # Outbound frame not wrapping wire_dsse fails!
        bad_frame = copy.deepcopy(base_pkt)
        bad_frame["routes"][0]["outbound_frame_b64"] = bad_frame["routes"][1]["outbound_frame_b64"]
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_frame, enrollment)

        # MeshIngress request absent from destination KARGEV01 archive fails!
        bad_arch = copy.deepcopy(base_pkt)
        bad_arch["routes"][10]["dest_archive_b64"] = _b64(make_archive([]))
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_arch, enrollment)

    def test_trace_parser_and_d10_binary_negative_invariants(self) -> None:
        work = "aa" * 32
        kmr = b"KMR2\x01\x00\x00\x00" + b"\x11" * 16 + bytes.fromhex(work) + b"\x22" * 32
        line = f"component=kargus-mesh event=DEMO_RECEIPT direction=assessor_rx identity={work} raw_hex={kmr.hex()}\n"
        self.assertEqual(len(d10.parse_demo_receipt_traces(line)), 1)
        with self.assertRaises(d08.RunnerError):
            d10.parse_demo_receipt_traces(line * 257)

        base_pkt, enrollment = _make_d10_fixture()
        c47 = base_pkt["cases"]["TEST-D2-047"]
        bad_dup = copy.deepcopy(base_pkt)
        bad_dup["cases"]["TEST-D2-047"]["receiver_archive_b64"] = _b64(
            make_archive(d08.parse_assessor_archive(base64.b64decode(c47["receiver_archive_b64"])) * 2)
        )
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_dup, enrollment)

        bad_conflict = copy.deepcopy(base_pkt)
        bad_conflict["cases"]["TEST-D2-049"]["receiver_archive_b64"] = _b64(
            make_archive([d08.parse_assessor_archive(base64.b64decode(base_pkt["cases"]["TEST-D2-049"]["receiver_archive_b64"]))[1]])
        )
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_conflict, enrollment)

        bad_map = copy.deepcopy(base_pkt)
        bad_map["cases"]["TEST-D2-050"]["target_map_after_b64"] = _b64(b"mutated-map")
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_map, enrollment)

        # Invalid fanout probe retiring obligation in WAL MUST fail!
        bad_fanout = copy.deepcopy(base_pkt)
        bind127 = bytes.fromhex(bad_fanout["cases"]["TEST-D2-127"]["sender_binding_hex"])
        false_ack_id = bytes.fromhex(bad_fanout["cases"]["TEST-D2-127"]["false_ack_id_hex"])
        bad_fanout["cases"]["TEST-D2-127"]["invalid_probes_wal"] = make_wal_triplet(
            bind127, [(1, 0, false_ack_id, b"c", b"f"), (2, 1, false_ack_id, b"", b"")]
        )
        with self.assertRaises(d08.RunnerError):
            d10.verify_d10_packet(bad_fanout, enrollment)

    def test_default_activate_path_stages_scripts_opens_lr_tunnels_and_verifies_90_routes(self) -> None:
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
                d10.run_d10_native(out_dir, root=root, activate=False, artifacts_dir=art_dir)

            states = {"kargus-demo": "Stopped", "kargus-vm": "Stopped"}
            boots = {"kargus-demo": "33333333-3333-4333-8333-333333333301", "kargus-vm": "33333333-3333-4333-8333-333333333302"}
            copied: dict[str, dict[str, bytes]] = {"kargus-demo": {}, "kargus-vm": {}}
            tunnels_started: list[list[str]] = []
            port_counter = [41000]

            class MockPopen:
                def __init__(self, cmd, **_kw):
                    tunnels_started.append(list(cmd))
                    self.terminated = False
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
                        seed_a = next(v for k, v in copied["kargus-demo"].items() if k.endswith("/enrollment/observer.seed"))
                        seed_b = next(v for k, v in copied["kargus-vm"].items() if k.endswith("/enrollment/observer.seed"))
                        priv_a = Ed25519PrivateKey.from_private_bytes(seed_a)
                        priv_b = Ed25519PrivateKey.from_private_bytes(seed_b)
                        keys_by_node = {f"node-{i:02d}": (priv_a if i <= 5 else priv_b) for i in range(1, 11)}
                        shard_boots = {"a": boots["kargus-demo"], "b": boots["kargus-vm"]}
                        shard_routes = [
                            _make_route_entry(src, dst, dot, keys_by_node[src], shard_boots)[0]
                            for dot, (src, dst) in enumerate(d10.ALL_90_ROUTES, 1)
                            if (int(src[-2:]) <= 5) == (shard == "a")
                        ]
                        base_pkt, _ = _make_d10_fixture()
                        cases = {}
                        if shard == "a":
                            # Re-sign shard-a cases with live staged observer keys
                            p42 = make_obs_payload("c42", shard_boots["a"], 200, v2=True)
                            e42 = make_dsse(p42, priv_a, d08.V2_TYPE)
                            _, w42 = d08.verify_dsse_json(e42, pub_bytes(priv_a), d08.key_id_for_public_bytes(pub_bytes(priv_a)), d08.V2_TYPE)
                            r43, _, _ = _make_route_entry("node-01", "node-06", 201, priv_a, shard_boots)
                            r52, _, _ = _make_route_entry("node-02", "node-07", 202, priv_a, shard_boots)
                            r55, _, _ = _make_route_entry("node-03", "node-08", 203, priv_a, shard_boots)
                            p47 = make_obs_payload("c47", shard_boots["a"], 204, v2=True)
                            e47 = make_dsse(p47, priv_a, d08.V2_TYPE)
                            _, w47 = d08.verify_dsse_json(e47, pub_bytes(priv_a), d08.key_id_for_public_bytes(pub_bytes(priv_a)), d08.V2_TYPE)
                            bind47 = d08.b3(b"in47")
                            in47 = make_wal_triplet(bind47, [(1, 0, d08.b3(b"w47"), b"c", w47), (2, 1, d08.b3(b"w47"), b"", b"")])
                            p48_e = make_obs_payload("c48e", shard_boots["a"], 205, (100, 200, 300, 400, 5_000_000_000), v2=True)
                            p48_l = make_obs_payload("c48l", shard_boots["a"], 206, (500, 600, 700, 800, 6_000_000_000), v2=True)
                            e48_e, e48_l = make_dsse(p48_e, priv_a, d08.V2_TYPE), make_dsse(p48_l, priv_a, d08.V2_TYPE)
                            _, w48_e = d08.verify_dsse_json(e48_e, pub_bytes(priv_a), d08.key_id_for_public_bytes(pub_bytes(priv_a)), d08.V2_TYPE)
                            _, w48_l = d08.verify_dsse_json(e48_l, pub_bytes(priv_a), d08.key_id_for_public_bytes(pub_bytes(priv_a)), d08.V2_TYPE)
                            p49_a = make_obs_payload("c49a", shard_boots["a"], 207, v2=True)
                            p49_b = make_obs_payload("c49b", shard_boots["b"], 208, v2=True)
                            e49_a, e49_b = make_dsse(p49_a, priv_a, d08.V2_TYPE), make_dsse(p49_b, priv_b, d08.V2_TYPE)
                            _, w49_a = d08.verify_dsse_json(e49_a, pub_bytes(priv_a), d08.key_id_for_public_bytes(pub_bytes(priv_a)), d08.V2_TYPE)
                            _, w49_b = d08.verify_dsse_json(e49_b, pub_bytes(priv_b), d08.key_id_for_public_bytes(pub_bytes(priv_b)), d08.V2_TYPE)
                            fanout = [_make_route_entry("node-01", f"node-{i:02d}", 300 + i, priv_a, shard_boots)[0] for i in range(2, 11)]
                            cases = copy.deepcopy(base_pkt["cases"])
                            cases["TEST-D2-042"].update({"origin_dsse": e42, "destination_dsse": e42, "dest_archive_b64": _b64(make_archive([w42]))})
                            cases["TEST-D2-043"].update({"archive_before_b64": _b64(make_archive([w42])), "archive_after_unauth_b64": _b64(make_archive([w42])), "authorized_route": r43})
                            cases["TEST-D2-047"].update({"origin_dsse": e47, "receiver_inbound_wal": in47, "receiver_archive_b64": _b64(make_archive([w47]))})
                            cases["TEST-D2-048"].update({"earlier_dsse": e48_e, "later_dsse": e48_l, "receiver_archive_b64": _b64(make_archive([w48_l, w48_e]))})
                            cases["TEST-D2-049"].update({"claim_a_dsse": e49_a, "claim_b_dsse": e49_b, "receiver_archive_b64": _b64(make_archive([w49_a, w49_b]))})
                            cases["TEST-D2-052"].update({"valid_route": r52})
                            cases["TEST-D2-055"].update({"failover_route": r55})
                            cases["TEST-D2-127"]["fanout_routes"] = fanout
                        return types.SimpleNamespace(stdout=json.dumps({"routes": shard_routes, "cases": cases}), returncode=0)
                    return types.SimpleNamespace(stdout="", returncode=0)
                return types.SimpleNamespace(stdout="", returncode=0)

            report = d10.run_d10_native(
                out_dir, root=root, activate=True, run_subprocess=mock_run,
                popen_factory=MockPopen, artifacts_dir=art_dir,
            )
            self.assertEqual(report["status"], "PASS_D10_M3_ALL_90_ROUTES_AND_RECEIPTS")
            self.assertEqual(report["verified_route_count"], 90)
            self.assertEqual(len(tunnels_started), 2)
            self.assertTrue(all("-L" in t and "-R" in t for t in tunnels_started))
            self.assertTrue((out_dir / "report.json").is_file())

    def test_flat_staged_guest_import_and_cross_vm_route_half_join(self) -> None:
        import os
        import shutil
        import subprocess

        with tempfile.TemporaryDirectory() as flat:
            flat_dir = Path(flat)
            sources = d08.base_guest_sources(REPO_ROOT)
            for name in ("d08_m3_cases_runner.py", "d06_reconcile.py", "native_service_plan.py"):
                shutil.copy2(sources[name], flat_dir / name)
            shutil.copy2(Path(d10.__file__), flat_dir / "d10_m3_native_runner.py")
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(flat_dir / "d10_m3_native_runner.py"),
                    "--guest-shard", "a", "--run-id", "flatd10",
                    "--boot-id", "33333333-3333-4333-8333-333333333301",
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

        # Split 90 routes into intra-shard routes + cross-VM sender/receiver halves and join
        base_pkt, enrollment = _make_d10_fixture()
        raw_shards = {
            "a": {"routes": [], "sender_halves": [], "receiver_halves": []},
            "b": {"routes": [], "sender_halves": [], "receiver_halves": []},
        }
        sender_keys = ("src", "dst", "payload_type", "origin_dsse", "outbound_frame_b64", "outbound_frame_blake3", "message_id", "sequence_dot", "peer_ack_hex")
        receiver_keys = ("src", "dst", "receiver_work_id", "mesh_request_b64", "dest_archive_b64", "kmr2_hex")
        for r in base_pkt["routes"]:
            s_shard = "a" if int(r["src"][-2:]) <= 5 else "b"
            d_shard = "a" if int(r["dst"][-2:]) <= 5 else "b"
            if s_shard == d_shard:
                raw_shards[s_shard]["routes"].append(r)
            else:
                raw_shards[s_shard]["sender_halves"].append({k: r[k] for k in sender_keys if k in r})
                raw_shards[d_shard]["receiver_halves"].append({k: r[k] for k in receiver_keys if k in r})

        joined_pkt = copy.deepcopy(base_pkt)
        joined_pkt["routes"] = d10.join_shard_route_halves(raw_shards)
        report = d10.verify_d10_packet(joined_pkt, enrollment)
        self.assertEqual(report["verified_route_count"], 90)

        # Missing 1 cross-VM receiver half must fail closed
        raw_shards["b"]["receiver_halves"].pop()
        with self.assertRaises(d08.RunnerError):
            d10.join_shard_route_halves(raw_shards)


if __name__ == "__main__":
    unittest.main()
