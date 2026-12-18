# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Zero-skip host unit tests for D08/M3 unified runner and independent binary/crypto oracle."""
from __future__ import annotations

import base64
import copy
from pathlib import Path
import struct
import sys
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

REPO_ROOT = Path(__file__).resolve().parents[3]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from testbed.phase2.guest import d08_m3_cases_runner as d08


def pub_bytes(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def make_obs_payload(
    event_id: str,
    boot_id: str,
    seq: int = 1,
    temporal: tuple[int, int, int, int, int] = (100, 200, 300, 400, 5_000_000_000),
    *,
    v2: bool = False,
) -> bytes:
    anchor = (
        d08.field_text(1, boot_id)
        + d08.field_text(2, "1001")
        + d08.field_int(3, 1_000_000)
        + d08.field_int(4, 2000 + seq)
        + d08.field_int(5, 4026531840)
    )
    temp_pb = b"".join(d08.field_int(i, temporal[i - 1]) for i in range(1, 6))
    body = d08.field_bytes(1, anchor) + d08.field_text(2, "/usr/bin/sleep")
    ev = (
        d08.field_text(1, event_id)
        + d08.field_bytes(2, temp_pb)
        + d08.field_int(3, 1)
        + d08.field_int(4, seq)
        + d08.field_bytes(5, body)
    )
    if not v2:
        return ev
    timing = (
        d08.field_text(1, boot_id)
        + d08.field_int(2, 2)
        + d08.field_int(3, temporal[3])
        + d08.field_int(4, 1_700_000_000_000_000_000)
        + d08.field_int(5, 1_000_000)
        + d08.field_int(6, 500_000)
        + d08.field_int(7, 1_700_000_005_000_000_000)
        + d08.field_int(8, 1)
    )
    return d08.field_int(1, 2) + d08.field_int(2, 1) + d08.field_bytes(3, ev) + d08.field_bytes(4, timing)


def make_dsse(payload: bytes, priv: Ed25519PrivateKey, payload_type: str = d08.V1_TYPE) -> dict:
    pub = pub_bytes(priv)
    kid = d08.key_id_for_public_bytes(pub)
    sig = priv.sign(d08.pae(payload_type, payload))
    return {
        "payloadType": payload_type,
        "payload": base64.b64encode(payload).decode("ascii"),
        "signatures": [{"keyId": kid, "sig": base64.b64encode(sig).decode("ascii")}],
    }


def make_wal_triplet(binding: bytes, records: list[tuple[int, int, bytes, bytes, bytes]]) -> dict[str, str]:
    hdr = bytearray(80)
    hdr[:8] = d08.HEADER_MAGIC
    struct.pack_into("<I", hdr, 8, 2)
    hdr[16:48] = binding
    hdr[48:80] = d08.b3(bytes(hdr[:48]))
    rolling = d08.b3(bytes(hdr))
    wal = bytearray(hdr)
    for kind, reason, identity, context, frame in records:
        rec = bytearray(112)
        rec[:8] = d08.RECORD_MAGIC
        rec[8] = kind
        rec[9] = reason
        struct.pack_into("<H", rec, 10, len(context))
        struct.pack_into("<I", rec, 12, len(frame))
        rec[16:48] = identity
        rec[48:80] = d08.b3(bytes(rec[:48]) + context + frame)
        rec[80:112] = d08.b3(bytes(rec[:80]))
        rolling = d08.b3(b"kargus admission committed prefix v1\0" + rolling + bytes(rec) + context + frame)
        wal.extend(rec)
        wal.extend(context)
        wal.extend(frame)
    head = bytearray(128)
    head[:8] = d08.HEAD_MAGIC
    struct.pack_into("<I", head, 8, 1)
    head[16:48] = d08.b3(bytes(hdr))
    struct.pack_into("<QQ", head, 48, len(records), len(wal))
    head[64:96] = rolling
    head[96:128] = d08.b3(bytes(head[:96]))
    guard = bytearray(80)
    guard[:8] = d08.GUARD_MAGIC
    struct.pack_into("<I", guard, 8, 1)
    guard[16:48] = d08.b3(bytes(hdr))
    guard[48:80] = d08.b3(bytes(guard[:48]))
    return {
        "wal_b64": base64.b64encode(bytes(wal)).decode("ascii"),
        "head_b64": base64.b64encode(bytes(head)).decode("ascii"),
        "guard_b64": base64.b64encode(bytes(guard)).decode("ascii"),
    }


def make_archive(bodies: list[bytes]) -> bytes:
    """Build a valid KARGEV01 assessor custody archive containing `bodies`."""
    ring_data = bytearray()
    for gen, body in enumerate(bodies, 1):
        pad_len = (8 - (len(body) % 8)) % 8
        total = 104 + len(body) + pad_len
        hdr = bytearray(104)
        hdr[:4] = b"KAEV"
        struct.pack_into("<HH", hdr, 4, 1, 2)
        struct.pack_into("<QQ", hdr, 8, total, gen)
        struct.pack_into("<I", hdr, 24, len(body))
        hdr[40:72] = d08.b3(body)
        hdr[72:104] = d08.b3(bytes(hdr[:72]))
        ring_data.extend(hdr)
        ring_data.extend(body)
        ring_data.extend(bytes(pad_len))
    ring_size = max(4096, len(ring_data) + 64)
    capacity = 320 + ring_size
    sb0 = bytearray(160)
    sb0[:8] = b"KARGEV01"
    struct.pack_into("<3Q", sb0, 8, 1, capacity, ring_size)
    struct.pack_into("<2I", sb0, 32, 64, len(bodies))
    struct.pack_into("<4Q", sb0, 40, 0, len(ring_data) % ring_size, len(ring_data), len(bodies) + 1)
    struct.pack_into("<4Q", sb0, 88, 0, 0, 0, 0)
    sb0[120:152] = d08.b3(bytes(sb0[:120]))

    sb1 = bytearray(160)
    sb1[:8] = b"KARGEV01"
    struct.pack_into("<3Q", sb1, 8, 2, capacity, ring_size)
    struct.pack_into("<2I", sb1, 32, 64, len(bodies))
    struct.pack_into("<4Q", sb1, 40, 0, len(ring_data) % ring_size, len(ring_data), len(bodies) + 1)
    struct.pack_into("<4Q", sb1, 88, 0, 0, 0, 0)
    sb1[120:152] = d08.b3(bytes(sb1[:120]))

    buf = bytearray(sb0) + bytearray(sb1) + ring_data + bytearray(ring_size - len(ring_data))
    return bytes(buf)


def make_replay_index_bytes(boot: str, entries: list[tuple[str, str, int]]) -> bytes:
    capacity = 65_536
    header = struct.pack("<8sQ36s44x", b"KARGRP01", capacity, boot.encode("ascii"))
    out = bytearray(header + d08.b3(header))
    for scope, key, sequence in entries:
        text = [v.encode("ascii") for v in (boot, scope, key)]
        ident = (
            b"kargus-local-replay-v1\x00"
            + b"".join(struct.pack("<Q", len(r)) + r for r in text)
            + struct.pack("<5Q", 1, 1, 1, sequence, 1)
        )
        rec = d08.b3(ident) + b"\xff" * 8
        out.extend(rec + d08.b3(rec))
    out.extend(bytes((capacity - len(entries)) * 72))
    return bytes(out)


def make_mesh_frame(sender: str, recipient: str, dot: int, incarnation: int, wire_dsse: bytes, payload: bytes) -> bytes:
    hdr = (
        d08.field_text(1, f"00000000-0000-4000-8000-{dot:012x}")
        + d08.field_text(2, sender)
        + d08.field_text(3, recipient)
        + d08.field_int(4, dot)
        + d08.field_int(5, incarnation)
        + d08.field_int(6, 1_700_000_000_000_000_000 + dot)
    )
    return (
        d08.field_bytes(1, hdr)
        + d08.field_bytes(2, wire_dsse)
        + d08.field_bytes(3, d08.b3(payload))
        + d08.field_text(4, f"kargus-outbound-{dot:016x}")
    )


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_d08_fixture() -> tuple[dict, dict]:
    keys = {n: Ed25519PrivateKey.generate() for n in d08.NODES}
    unknown_priv = Ed25519PrivateKey.generate()
    revoked_priv = Ed25519PrivateKey.generate()
    boots = {
        "a": "11111111-1111-4111-8111-111111111101",
        "b": "11111111-1111-4111-8111-111111111102",
    }
    enrollment = {"nodes": {}}
    nodes = {}

    for idx, node_id in enumerate(d08.NODES, 1):
        priv = keys[node_id]
        pub = pub_bytes(priv)
        kid = d08.key_id_for_public_bytes(pub)
        boot = boots["a" if idx <= 5 else "b"]
        boot_raw = d08.parse_uuid_bytes(boot)
        enrollment["nodes"][node_id] = {"observer_public_key_hex": pub.hex(), "observer_key_id": kid}

        def obs(evt_id: str, seq: int, temp: tuple[int, int, int, int, int] = (100, 200, 300, 400, 5_000_000_000), *, v2: bool = False, signer: Ed25519PrivateKey = priv):
            pt = d08.V2_TYPE if v2 else d08.V1_TYPE
            pl = make_obs_payload(evt_id, boot, seq, temp, v2=v2)
            env = make_dsse(pl, signer, pt)
            _, wire = d08.verify_dsse_json(env, pub_bytes(signer), d08.key_id_for_public_bytes(pub_bytes(signer)), pt)
            return env, pl, wire

        e26, _, w26 = obs(f"e26-{node_id}", 1)
        arch26 = make_archive([w26])
        kmr26 = b"KMR2\x01\x00\x00\x00" + boot_raw + d08.b3(b"w26") + d08.b3(w26)

        e27_orig, p27_orig, _ = obs(f"e27o-{node_id}", 2)
        e27_tamp = copy.deepcopy(e27_orig)
        tb = bytearray(p27_orig)
        tb[0] ^= 0xFF
        e27_tamp["payload"] = _b64(bytes(tb))
        e27_pos, _, w27_pos = obs(f"e27p-{node_id}", 3)

        e28_exp, _, _ = obs(f"e28e-{node_id}", 4, (100, 200, 300, 400, 1_000_000), v2=True)
        e28_fresh, _, w28_fresh = obs(f"e28f-{node_id}", 5, (100, 200, 300, 400, 9_000_000), v2=True)

        e29_stale, _, _ = obs(f"e29s-{node_id}", 6, (100, 200, 300, 400, 1_000_000), v2=True)
        e29_fresh, _, w29_fresh = obs(f"e29f-{node_id}", 7, (100, 200, 300, 400, 9_000_000), v2=True)

        e30_orig, _, w30_orig = obs(f"e30o-{node_id}", 8)
        e30_new, _, w30_new = obs(f"e30n-{node_id}", 9)
        ridx_b = make_replay_index_bytes(boot, [("local-v1-event-id", f"e30o-{node_id}", 1)])
        ridx_a = make_replay_index_bytes(boot, [("local-v1-event-id", f"e30o-{node_id}", 1), ("local-v1-event-id", f"e30n-{node_id}", 1)])

        e33_unk, _, _ = obs(f"e33u-{node_id}", 10, signer=unknown_priv)
        e33_rev, _, _ = obs(f"e33r-{node_id}", 11, signer=revoked_priv)
        e33_pos, _, w33_pos = obs(f"e33p-{node_id}", 12)

        e34_pos, _, w34_pos = obs(f"e34p-{node_id}", 13)
        e35_bad, _, _ = obs(f"e35b-{node_id}", 14, (100, 300, 200, 400, 5_000_000))

        rem_idx = 6 if idx <= 5 else 1
        rem_node = f"node-{rem_idx:02d}"
        rem_boot = boots["b" if idx <= 5 else "a"]
        rem_priv = keys[rem_node]
        rem_pl = make_obs_payload(f"e36r-{node_id}", rem_boot, 15, v2=True)
        e36_rem = make_dsse(rem_pl, rem_priv, d08.V2_TYPE)
        _, w36_rem = d08.verify_dsse_json(e36_rem, pub_bytes(rem_priv), d08.key_id_for_public_bytes(pub_bytes(rem_priv)), d08.V2_TYPE)
        zero_wal = make_wal_triplet(d08.b3(b"empty"), [])

        e37_false, _, w37_false = obs(f"e37f-{node_id}", 16)
        e37_alt = copy.deepcopy(e37_false)
        fb = bytearray(base64.b64decode(e37_false["payload"]))
        fb[0] ^= 0x01
        e37_alt["payload"] = _b64(bytes(fb))

        e39_pos, _, w39_pos = obs(f"e39p-{node_id}", 17)
        e40_old, _, w40_old = obs(f"e40o-{node_id}", 18)
        e40_new, _, w40_new = obs(f"e40n-{node_id}", 19)

        peer_spiffe = f"spiffe://kargus.mesh/node/{rem_node}"
        _, p_eq1, w_eq1 = obs(f"eq1-{node_id}", 20, v2=True)
        _, p_eq2, w_eq2 = obs(f"eq2-{node_id}", 21, v2=True)
        eq_f1 = make_mesh_frame(peer_spiffe, f"spiffe://kargus.mesh/node/{node_id}", 7, 3, w_eq1, p_eq1)
        eq_f2 = make_mesh_frame(peer_spiffe, f"spiffe://kargus.mesh/node/{node_id}", 7, 3, w_eq2, p_eq2)
        oi_f = make_mesh_frame(peer_spiffe, f"spiffe://kargus.mesh/node/{node_id}", 8, 2, w_eq2, p_eq2)

        nodes[node_id] = {
            "cases": {
                "TEST-D2-026": {
                    "payload_type": d08.V1_TYPE,
                    "dsse_envelope": e26,
                    "archive_b64": _b64(arch26),
                    "kmr2_hex": kmr26.hex(),
                },
                "TEST-D2-027": {
                    "payload_type": d08.V1_TYPE,
                    "tampered_dsse": e27_tamp,
                    "archive_before_b64": _b64(arch26),
                    "archive_after_tamper_b64": _b64(arch26),
                    "followup_positive_dsse": e27_pos,
                    "archive_after_positive_b64": _b64(make_archive([w26, w27_pos])),
                },
                "TEST-D2-028": {
                    "payload_type": d08.V2_TYPE,
                    "receiver_monotonic_ns": 2_000_000,
                    "expired_dsse": e28_exp,
                    "archive_before_b64": _b64(arch26),
                    "archive_after_expired_b64": _b64(arch26),
                    "fresh_dsse": e28_fresh,
                    "archive_after_fresh_b64": _b64(make_archive([w26, w28_fresh])),
                },
                "TEST-D2-029": {
                    "payload_type": d08.V2_TYPE,
                    "wall_clock_before_ns": 5_000_000_000,
                    "wall_clock_after_ns": 1_000_000_000,
                    "monotonic_before_ns": 2_000_000,
                    "monotonic_after_ns": 2_500_000,
                    "stale_dsse": e29_stale,
                    "fresh_dsse": e29_fresh,
                    "archive_after_rollback_b64": _b64(make_archive([w26, w29_fresh])),
                },
                "TEST-D2-030": {
                    "payload_type": d08.V1_TYPE,
                    "original_dsse": e30_orig,
                    "new_nonce_dsse": e30_new,
                    "replay_index_before_b64": _b64(ridx_b),
                    "replay_index_after_replay_b64": _b64(ridx_b),
                    "replay_index_after_new_b64": _b64(ridx_a),
                    "archive_before_replay_b64": _b64(make_archive([w30_orig])),
                    "archive_after_replay_b64": _b64(make_archive([w30_orig])),
                    "archive_after_new_b64": _b64(make_archive([w30_orig, w30_new])),
                },
                "TEST-D2-033": {
                    "payload_type": d08.V1_TYPE,
                    "archive_before_b64": _b64(arch26),
                    "unknown_issuer": {
                        "signer_public_key_hex": pub_bytes(unknown_priv).hex(),
                        "dsse": e33_unk,
                        "archive_after_b64": _b64(arch26),
                    },
                    "revoked_issuer": {
                        "signer_public_key_hex": pub_bytes(revoked_priv).hex(),
                        "dsse": e33_rev,
                        "archive_after_b64": _b64(arch26),
                    },
                    "enrolled_positive_dsse": e33_pos,
                    "archive_after_positive_b64": _b64(make_archive([w26, w33_pos])),
                },
                "TEST-D2-034": {
                    "payload_type": d08.V1_TYPE,
                    "probes": {
                        "zero_length": {"frame_b64": _b64(b"\x00\x00\x00\x00")},
                        "oversized_header": {"frame_b64": _b64(b"\xff\xff\xff\xff")},
                        "unsupported_version": {"frame_b64": _b64(b"\x00\x00\x00\x04badv")},
                        "malformed_payload": {"frame_b64": _b64(b"\x00\x00\x00\x01\xff")},
                        "truncated_payload": {"frame_b64": _b64((64).to_bytes(4, "big") + b"\x0a")},
                    },
                    "archive_before_b64": _b64(arch26),
                    "archive_after_negatives_b64": _b64(arch26),
                    "followup_positive_dsse": e34_pos,
                    "archive_after_positive_b64": _b64(make_archive([w26, w34_pos])),
                },
                "TEST-D2-035": {
                    "payload_type": d08.V1_TYPE,
                    "dsse": e35_bad,
                    "archive_before_b64": _b64(arch26),
                    "archive_after_b64": _b64(arch26),
                },
                "TEST-D2-036": {
                    "payload_type": d08.V2_TYPE,
                    "remote_observer_public_key_hex": pub_bytes(rem_priv).hex(),
                    "remote_boot_id": rem_boot,
                    "remote_dsse": e36_rem,
                    "archive_after_b64": _b64(make_archive([w26, w36_rem])),
                    "auth_wal_binding_hex": d08.b3(b"empty").hex(),
                    "pep_wal_binding_hex": d08.b3(b"empty").hex(),
                    "auth_wal_before": zero_wal,
                    "auth_wal_after": zero_wal,
                    "pep_wal_before": zero_wal,
                    "pep_wal_after": zero_wal,
                },
                "TEST-D2-037": {
                    "payload_type": d08.V1_TYPE,
                    "signed_false_claim_dsse": e37_false,
                    "altered_claim_dsse": e37_alt,
                    "archive_after_false_b64": _b64(make_archive([w26, w37_false])),
                    "archive_after_altered_b64": _b64(make_archive([w26, w37_false])),
                },
                "TEST-D2-038": {
                    "archive_before_b64": _b64(arch26),
                    "archive_after_b64": _b64(arch26),
                },
                "TEST-D2-039": {
                    "payload_type": d08.V1_TYPE,
                    "positive_dsse": e39_pos,
                    "archive_before_b64": _b64(arch26),
                    "archive_after_b64": _b64(make_archive([w26, w39_pos])),
                },
                "TEST-D2-040": {
                    "payload_type": d08.V1_TYPE,
                    "issuer_pid_before": 100 + idx,
                    "issuer_pid_after": 200 + idx,
                    "receiver_pid_before": 300 + idx,
                    "receiver_pid_after": 400 + idx,
                    "consumed_dsse": e40_old,
                    "fresh_after_restart_dsse": e40_new,
                    "archive_before_restart_b64": _b64(make_archive([w40_old])),
                    "archive_after_replay_b64": _b64(make_archive([w40_old])),
                    "archive_after_fresh_b64": _b64(make_archive([w40_old, w40_new])),
                },
                "equivocation": {
                    "peer_public_key_hex": pub_bytes(rem_priv).hex(),
                    "first_mesh_frame_b64": _b64(eq_f1),
                    "second_mesh_frame_b64": _b64(eq_f2),
                    "archive_after_b64": _b64(make_archive([w_eq1])),
                },
                "old_incarnation": {
                    "current_incarnation": 5,
                    "stale_mesh_frame_b64": _b64(oi_f),
                    "archive_before_b64": _b64(arch26),
                    "archive_after_b64": _b64(arch26),
                },
            }
        }
    packet = {
        "schema": "kargus.d08.m3.native-packet.v1",
        "run_id": "d08m3test" + "0" * 23,
        "lima_home": str(REPO_ROOT / "phase2-vm" / "lima"),
        "both_stopped": True,
        "cleanup_errors": [],
        "configs_restored": {"a": True, "b": True},
        "boots": boots,
        "nodes": nodes,
    }
    return packet, enrollment


class D08M3CasesRunnerTests(unittest.TestCase):
    def test_lima_home_binds_phase2_and_fails_on_dot_lima(self) -> None:
        binding = d08.bind_phase2_lima_home(REPO_ROOT, env={})
        self.assertEqual(binding["lima_home"], (REPO_ROOT / "phase2-vm" / "lima").resolve())
        for bad in (str(REPO_ROOT / ".lima"), "/tmp/.lima", "/tmp/other-lima"):
            with self.subTest(bad=bad), self.assertRaises(d08.RunnerError):
                d08.bind_phase2_lima_home(REPO_ROOT, env={"LIMA_HOME": bad})

    def test_dry_run_plan_covers_10_nodes_and_all_cases(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            res = d08.run_d08_native(Path(tmp), dry_run=True)
            self.assertEqual(res["status"], "DRY_RUN_PLAN_READY")
            self.assertEqual(set(res["plan"]["node_plans"]), set(d08.NODES))
            self.assertEqual(tuple(res["plan"]["cases"]), d08.D08_CASES)

    def test_valid_10_node_packet_passes_oracle(self) -> None:
        packet, enrollment = _make_d08_fixture()
        report = d08.verify_d08_packet(packet, enrollment)
        self.assertEqual(report["status"], "PASS_D08_M3_NATIVE_CASES")
        self.assertEqual(report["node_count"], 10)

    def test_missing_node_or_dot_lima_or_wrong_boot_in_dsse_fails(self) -> None:
        packet, enrollment = _make_d08_fixture()
        bad_nodes = copy.deepcopy(packet)
        del bad_nodes["nodes"]["node-10"]
        with self.assertRaises(d08.RunnerError):
            d08.verify_d08_packet(bad_nodes, enrollment)

        bad_lima = copy.deepcopy(packet)
        bad_lima["lima_home"] = str(REPO_ROOT / ".lima")
        with self.assertRaises(d08.RunnerError):
            d08.verify_d08_packet(bad_lima, enrollment)

        # Swapping shard boots violates anchor host_boot_uuid binding inside DSSE!
        wrong_boot = copy.deepcopy(packet)
        wrong_boot["boots"]["a"], wrong_boot["boots"]["b"] = wrong_boot["boots"]["b"], wrong_boot["boots"]["a"]
        with self.assertRaises(d08.RunnerError):
            d08.verify_d08_packet(wrong_boot, enrollment)

    def test_tamper_equivocation_and_negative_controls_fail_closed(self) -> None:
        base_pkt, enrollment = _make_d08_fixture()
        mutations = [
            ("tamper_valid_dsse", lambda n: n["TEST-D2-027"].update({"tampered_dsse": n["TEST-D2-026"]["dsse_envelope"]})),
            ("expired_mutates_archive", lambda n: n["TEST-D2-028"].update({"archive_after_expired_b64": n["TEST-D2-028"]["archive_after_fresh_b64"]})),
            ("rollback_revives_stale", lambda n: n["TEST-D2-029"].update({"stale_dsse": n["TEST-D2-029"]["fresh_dsse"]})),
            ("replay_mutates_ridx", lambda n: n["TEST-D2-030"].update({"replay_index_after_replay_b64": n["TEST-D2-030"]["replay_index_after_new_b64"]})),
            ("revoked_mutates_archive", lambda n: n["TEST-D2-033"]["revoked_issuer"].update({"archive_after_b64": n["TEST-D2-033"]["archive_after_positive_b64"]})),
            ("malformed_bad_zero_frame", lambda n: n["TEST-D2-034"]["probes"]["zero_length"].update({"frame_b64": _b64(b"\x00\x00\x00\x01")})),
            ("temporal_valid_rejected_failed", lambda n: n["TEST-D2-035"].update({"dsse": n["TEST-D2-026"]["dsse_envelope"]})),
            ("remote_mints_pep_wal", lambda n: n["TEST-D2-036"].update({"pep_wal_after": make_wal_triplet(d08.b3(b"empty"), [(1, 0, d08.b3(b"x"), b"c", b"f")])})),
            ("custody_mutated_038", lambda n: n["TEST-D2-038"].update({"archive_after_b64": n["TEST-D2-039"]["archive_after_b64"]})),
            ("post_negative_skipped_039", lambda n: n["TEST-D2-039"].update({"archive_after_b64": n["TEST-D2-039"]["archive_before_b64"]})),
            ("restart_reused_event_040", lambda n: n["TEST-D2-040"].update({"fresh_after_restart_dsse": n["TEST-D2-040"]["consumed_dsse"]})),
            ("equivocation_second_admitted", lambda n: n["equivocation"].update({"archive_after_b64": n["TEST-D2-026"]["archive_b64"]})),
            ("old_incarnation_too_new", lambda n: n["old_incarnation"].update({"current_incarnation": 1})),
        ]
        for name, mutate in mutations:
            pkt = copy.deepcopy(base_pkt)
            mutate(pkt["nodes"]["node-04"]["cases"])
            with self.subTest(mutation=name), self.assertRaises(d08.RunnerError):
                d08.verify_d08_packet(pkt, enrollment)

    def test_default_activate_path_stages_scripts_verifies_sha256_and_runs_guest_shard(self) -> None:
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
            for vm in ("kargus-demo", "kargus-vm"):
                (art_dir / f"{vm}-original.yaml").write_bytes(orig_yaml)
                (art_dir / f"{vm}-session.json").write_text(json.dumps({"plain": True, "mounts": []}))

            out_dir = Path(tmp) / "out"
            with self.assertRaises(d08.RunnerError):
                d08.run_d08_native(out_dir, root=root, activate=False, artifacts_dir=art_dir)

            states = {"kargus-demo": "Stopped", "kargus-vm": "Stopped"}
            boots = {"kargus-demo": "11111111-1111-4111-8111-111111111101", "kargus-vm": "11111111-1111-4111-8111-111111111102"}
            copied: dict[str, dict[str, bytes]] = {"kargus-demo": {}, "kargus-vm": {}}
            guest_cmds: list[list[str]] = []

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
                    if "hashlib.sha256" in full:
                        rdir, names_json = cmd[-2], cmd[-1]
                        pins = {
                            n: d08.sha256_hex(copied[vm][f"{rdir}/{n}"])
                            for n in json.loads(names_json)
                        }
                        return types.SimpleNamespace(stdout=json.dumps(pins), returncode=0)
                    if "--guest-shard" in cmd:
                        guest_cmds.append(list(cmd))
                        shard = cmd[cmd.index("--guest-shard") + 1]
                        seed = next(v for k, v in copied[vm].items() if k.endswith("/enrollment/observer.seed"))
                        priv = Ed25519PrivateKey.from_private_bytes(seed)
                        # Build real 5-node shard signed with the live staged observer.seed
                        base_pkt, _ = _make_d08_fixture()
                        shard_nodes = {}
                        for n in d08.SHARDS[shard]:
                            nid = f"node-{n:02d}"
                            # Re-sign positive/negative DSSEs with this shard's staged observer seed
                            node_row = copy.deepcopy(base_pkt["nodes"][nid])
                            pub = pub_bytes(priv)
                            kid = d08.key_id_for_public_bytes(pub)
                            boot = boots[vm]
                            for cname, field, v2 in (
                                ("TEST-D2-026", "dsse_envelope", False),
                                ("TEST-D2-027", "followup_positive_dsse", False),
                                ("TEST-D2-028", "expired_dsse", True),
                                ("TEST-D2-028", "fresh_dsse", True),
                                ("TEST-D2-029", "stale_dsse", True),
                                ("TEST-D2-029", "fresh_dsse", True),
                                ("TEST-D2-030", "original_dsse", False),
                                ("TEST-D2-030", "new_nonce_dsse", False),
                                ("TEST-D2-033", "enrolled_positive_dsse", False),
                                ("TEST-D2-034", "followup_positive_dsse", False),
                                ("TEST-D2-035", "dsse", False),
                                ("TEST-D2-037", "signed_false_claim_dsse", False),
                                ("TEST-D2-039", "positive_dsse", False),
                                ("TEST-D2-040", "consumed_dsse", False),
                                ("TEST-D2-040", "fresh_after_restart_dsse", False),
                            ):
                                orig_env = node_row["cases"][cname][field]
                                pl = base64.b64decode(orig_env["payload"])
                                new_env = make_dsse(pl, priv, orig_env["payloadType"])
                                node_row["cases"][cname][field] = new_env
                            # Rebuild dependent archives/kmr2/ridx with re-signed wire bytes
                            c26 = node_row["cases"]["TEST-D2-026"]
                            _, w26 = d08.verify_dsse_json(c26["dsse_envelope"], pub, kid, d08.V1_TYPE)
                            a26 = make_archive([w26])
                            c26["archive_b64"] = _b64(a26)
                            c26["kmr2_hex"] = (b"KMR2\x01\x00\x00\x00" + d08.parse_uuid_bytes(boot) + d08.b3(b"w26") + d08.b3(w26)).hex()
                            for c_keep in ("TEST-D2-027", "TEST-D2-028", "TEST-D2-033", "TEST-D2-034", "TEST-D2-035", "TEST-D2-038", "TEST-D2-039", "old_incarnation"):
                                if "archive_before_b64" in node_row["cases"][c_keep]:
                                    node_row["cases"][c_keep]["archive_before_b64"] = _b64(a26)
                            for c_neg, fk in (("TEST-D2-027", "archive_after_tamper_b64"), ("TEST-D2-028", "archive_after_expired_b64"), ("TEST-D2-034", "archive_after_negatives_b64"), ("TEST-D2-035", "archive_after_b64"), ("TEST-D2-038", "archive_after_b64"), ("old_incarnation", "archive_after_b64")):
                                node_row["cases"][c_neg][fk] = _b64(a26)
                            for sub in ("unknown_issuer", "revoked_issuer"):
                                node_row["cases"]["TEST-D2-033"][sub]["archive_after_b64"] = _b64(a26)
                            for cname, f_dsse, f_arch, pt in (
                                ("TEST-D2-027", "followup_positive_dsse", "archive_after_positive_b64", d08.V1_TYPE),
                                ("TEST-D2-028", "fresh_dsse", "archive_after_fresh_b64", d08.V2_TYPE),
                                ("TEST-D2-029", "fresh_dsse", "archive_after_rollback_b64", d08.V2_TYPE),
                                ("TEST-D2-033", "enrolled_positive_dsse", "archive_after_positive_b64", d08.V1_TYPE),
                                ("TEST-D2-034", "followup_positive_dsse", "archive_after_positive_b64", d08.V1_TYPE),
                                ("TEST-D2-039", "positive_dsse", "archive_after_b64", d08.V1_TYPE),
                            ):
                                _, wf = d08.verify_dsse_json(node_row["cases"][cname][f_dsse], pub, kid, pt)
                                node_row["cases"][cname][f_arch] = _b64(make_archive([w26, wf]))
                            _, w30o = d08.verify_dsse_json(node_row["cases"]["TEST-D2-030"]["original_dsse"], pub, kid, d08.V1_TYPE)
                            _, w30n = d08.verify_dsse_json(node_row["cases"]["TEST-D2-030"]["new_nonce_dsse"], pub, kid, d08.V1_TYPE)
                            node_row["cases"]["TEST-D2-030"]["archive_before_replay_b64"] = _b64(make_archive([w30o]))
                            node_row["cases"]["TEST-D2-030"]["archive_after_replay_b64"] = _b64(make_archive([w30o]))
                            node_row["cases"]["TEST-D2-030"]["archive_after_new_b64"] = _b64(make_archive([w30o, w30n]))
                            _, w37 = d08.verify_dsse_json(node_row["cases"]["TEST-D2-037"]["signed_false_claim_dsse"], pub, kid, d08.V1_TYPE)
                            node_row["cases"]["TEST-D2-037"]["archive_after_false_b64"] = _b64(make_archive([w26, w37]))
                            node_row["cases"]["TEST-D2-037"]["archive_after_altered_b64"] = _b64(make_archive([w26, w37]))
                            _, w40o = d08.verify_dsse_json(node_row["cases"]["TEST-D2-040"]["consumed_dsse"], pub, kid, d08.V1_TYPE)
                            _, w40n = d08.verify_dsse_json(node_row["cases"]["TEST-D2-040"]["fresh_after_restart_dsse"], pub, kid, d08.V1_TYPE)
                            node_row["cases"]["TEST-D2-040"]["archive_before_restart_b64"] = _b64(make_archive([w40o]))
                            node_row["cases"]["TEST-D2-040"]["archive_after_replay_b64"] = _b64(make_archive([w40o]))
                            node_row["cases"]["TEST-D2-040"]["archive_after_fresh_b64"] = _b64(make_archive([w40o, w40n]))
                            shard_nodes[nid] = node_row
                        return types.SimpleNamespace(stdout=json.dumps({"nodes": shard_nodes}), returncode=0)
                    return types.SimpleNamespace(stdout="", returncode=0)
                return types.SimpleNamespace(stdout="", returncode=0)

            # Exercise REAL guest_executor=None path!
            report = d08.run_d08_native(
                out_dir, root=root, activate=True, run_subprocess=mock_run, artifacts_dir=art_dir,
            )
            self.assertEqual(report["status"], "PASS_D08_M3_NATIVE_CASES")
            self.assertEqual(len(guest_cmds), 2)
            for vm in ("kargus-demo", "kargus-vm"):
                self.assertTrue(any(p.endswith("/d08_m3_cases_runner.py") for p in copied[vm]))
                self.assertTrue(any(p.endswith("/guest_native_stack.py") for p in copied[vm]))
                self.assertTrue(any(p.endswith("/native_evidence_probes.py") for p in copied[vm]))
                self.assertEqual((root / "phase2-vm" / "lima" / vm / "lima.yaml").read_bytes(), orig_yaml)
            self.assertEqual(states, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            self.assertTrue((out_dir / "packet.json").is_file() and (out_dir / "report.json").is_file())

    def test_flat_staged_guest_import_bridge_and_wire_encoders(self) -> None:
        import os
        import shutil
        import socket
        import subprocess
        import threading

        # 1. Verify flat guest staging directory import works with zero repo demo package on sys.path
        with tempfile.TemporaryDirectory() as flat:
            flat_dir = Path(flat)
            sources = d08.base_guest_sources(REPO_ROOT)
            for name in ("d08_m3_cases_runner.py", "d06_reconcile.py", "native_service_plan.py"):
                shutil.copy2(sources[name], flat_dir / name)
            self.assertIn("native_workloads.py", sources)
            self.assertIn("native_modalities.py", sources)
            self.assertIn("native_accounting.py", sources)
            proc = subprocess.run(
                [
                    sys.executable, "-B", str(flat_dir / "d08_m3_cases_runner.py"),
                    "--guest-shard", "a", "--run-id", "flatrun1",
                    "--boot-id", "11111111-1111-4111-8111-111111111101",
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

            # Confirm load_service_plan_module falls back cleanly to flat native_service_plan.py
            sp_check = subprocess.run(
                [
                    sys.executable, "-B", "-c",
                    "import d08_m3_cases_runner as r; sp = r.load_service_plan_module(); print(sp.MESH_PORT)",
                ],
                cwd=str(flat_dir),
                env={"PATH": os.environ.get("PATH", "")},
                capture_output=True,
                text=True,
                check=True,
                timeout=15,
            )
            self.assertEqual(sp_check.stdout.strip(), "51820")

        # 2. Verify TCP bridge loop forwards traffic end-to-end and terminates cleanly
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv_port = srv.getsockname()[1]

        def _echo() -> None:
            conn, _ = srv.accept()
            with conn:
                data = conn.recv(1024)
                conn.sendall(b"ack:" + data)

        t = threading.Thread(target=_echo, daemon=True)
        t.start()
        bridge_proc, bridge_port = d08.start_tcp_bridge_process(
            "127.0.0.1:0", f"127.0.0.1:{srv_port}", runner_path=Path(d08.__file__)
        )
        try:
            with socket.create_connection(("127.0.0.1", bridge_port), timeout=3.0) as cli:
                cli.sendall(b"mesh-ping")
                cli.shutdown(socket.SHUT_WR)
                reply = cli.recv(1024)
            self.assertEqual(reply, b"ack:mesh-ping")
        finally:
            d08.stop_processes([bridge_proc])
            t.join(timeout=2)
            srv.close()

        # 3. Verify wire encoders round-trip cleanly through D08 oracle parsers
        priv = Ed25519PrivateKey.generate()
        pub = pub_bytes(priv)
        kid = d08.key_id_for_public_bytes(pub)
        boot = "11111111-1111-4111-8111-111111111101"
        pl = d08.build_observation_payload("e-enc-1", boot, 1, (100, 200, 300, 400, 9_000_000), v2=True)
        env = make_dsse(pl, priv, d08.V2_TYPE)
        wire = d08.encode_dsse_wire(env)
        obs = d08.verify_signed_observation(env, pub, kid, boot, d08.V2_TYPE)
        self.assertEqual(wire, obs["wire_dsse"])
        frame = d08.build_mesh_evidence_frame("m-1", "spiffe://kargus.mesh/node/node-01", "spiffe://kargus.mesh/node/node-02", 1, 1, 1000, wire, pl)
        ing = d08.build_mesh_ingress_request(d08.b3(frame), d08.parse_uuid_bytes(boot), 1000, "spiffe://kargus.mesh/node/node-01", "spiffe://kargus.mesh/node/node-01", frame)
        self.assertIn(frame, ing)


if __name__ == "__main__":
    unittest.main()
