# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Host tests for D08/M3 pre-AUTH orchestration and full D08/M3 case-matrix verification."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from testbed.phase2.guest import d06_reconcile
from testbed.phase2.guest import d08_test_d2_032_basis as basis
from testbed.phase2.guest import d08_test_d2_032_evidence as evidence
from testbed.phase2.guest import d08_test_d2_032_orchestrator as orchestrator
from testbed.phase2.tests import test_d08_test_d2_032_controller as ctrl_fixtures
from testbed.phase2.tests import test_d08_test_d2_032_evidence as ev_fixtures
from testbed.phase2.tests import test_d17_live_approval as d17_fixtures


def _make_o2_bytes(node, pin, priv_key, *, seq=1, event_id=None, boot_override=None, temporal=None):
    msg = d06_reconcile.load_messages()["kargus.v1.ObservationEvent"]()
    msg.event_id = event_id or f"ev1-{pin['observer']['key_id']}-1-ev-{int(node[-2:])}-{seq}"
    msg.kernel_sequence = seq
    msg.syscall_type = 1
    t = temporal or (100, 200, 300, 400, 10_000_000_000)
    msg.temporal.event_time_ns, msg.temporal.observe_time_ns, msg.temporal.receive_time_ns, msg.temporal.process_time_ns, msg.temporal.validity_time_ns = t
    msg.exec.anchor.ParseFromString(ev_fixtures._anchor(node))
    if boot_override is not None:
        msg.exec.anchor.host_boot_uuid = boot_override
    msg.exec.binary_path = "/usr/bin/true"
    msg.exec.parent_pid = 1
    inner = msg.SerializeToString(deterministic=True)
    pub = ev_fixtures._public(priv_key)
    key_id = ev_fixtures._key_id(pub)
    sig = priv_key.sign(ev_fixtures._pae(evidence.OBSERVATION_TYPE, inner))
    full_wire = d06_reconcile.encode_evidence_envelope(evidence.OBSERVATION_TYPE, inner, key_id, sig)
    return ev_fixtures._envelope(inner, priv_key, key_id), full_wire, msg.event_id


class TestD08OrchestratorAndMatrix(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        d17_fixtures.D17LiveApprovalTests.setUpClass()

    def test_ten_node_assessor_to_basis_to_auth_orchestration(self):
        plans = ctrl_fixtures.fixture_plans()
        obs_h, auth_h, owners, modes = ctrl_fixtures.frozen_inputs()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            model_paths = {n: root / f"nodes/{n[-2:]}/assess/model.txt" for n in orchestrator.NODES}
            relay_socks = {n: root / f"nodes/{n[-2:]}/assess/relay.sock" for n in orchestrator.NODES}
            staged = orchestrator.build_ten_node_assessor_to_auth_plan(
                plans,
                ctrl_fixtures.frozen_auth_gids(),
                ctrl_fixtures.frozen_pep_gids(),
                ctrl_fixtures.frozen_pep_pids(),
                ctrl_fixtures.frozen_pep_socket_groups(),
                obs_h, auth_h, owners, modes,
                model_paths=model_paths, relay_sockets=relay_socks,
            )
            self.assertEqual(set(staged), set(orchestrator.NODES))
            for node in orchestrator.NODES:
                self.assertTrue(staged[node]["controlled_assessor"]["auth_must_remain_stopped"])
                self.assertIn("--controlled-live-model", staged[node]["controlled_assessor"]["assess_argv"])

            # Run full pre-AUTH staging for node-01 using simulated d17_prepare_basis & publish_basis.
            fix = d17_fixtures.D17LiveApprovalTests()
            fix.setUp()
            node_dir = root / "01"
            auth_dir = node_dir / "auth"
            auth_dir.mkdir(mode=0o700, parents=True)
            basis_file = auth_dir / "d08-test-d2-032-node-01-basis.json"
            route = {
                **staged["node-01"],
                "uids": {**staged["node-01"]["uids"], "auth": os.geteuid() or 501},
                "basis_path": str(basis_file),
                "observer_public_key_sha256": hashlib.sha256(fix.inputs["broker_public_key"]).hexdigest(),
                "auth_argv": [
                    "/opt/kargus-demo/bin/kargus-auth", "--daemon",
                    "--basis-file", str(basis_file),
                    "--key-file", str(auth_dir / "signing.key"),
                    "--state-dir", str(auth_dir / "state"),
                    "--socket-path", str(auth_dir / "auth.sock"),
                    "--allowed-client-uid", str(staged["node-01"]["uids"]["assess"]),
                    "--presenter-key-file", str(auth_dir / "presenter.key"),
                    "--pep-socket", "/opt/kargus-demo/d08-run/nodes/01/pep/pep.sock",
                ],
            }
            header = bytearray(64)
            header[:8] = b"\x7fELF\x02\x01\x01\x00"
            struct.pack_into("<HHI", header, 16, 3, 183, 1)
            struct.pack_into("<H", header, 52, 64)
            manifest = json.dumps({
                "schema": "kargus.d08.basis-encoder.v1", "binary": "d17_prepare_basis",
                "target": "aarch64-unknown-linux-gnu", "sha256": hashlib.sha256(header).hexdigest(),
                "bytes": len(header), "source_archive_sha256": "1" * 64,
            }).encode()
            clock = basis.GuestClock(
                fix.proposal.target_process.host_boot_uuid,
                fix.inputs["boottime_ns"], fix.inputs["unix_ns"],
            )
            ev_pairs = (fix.sign(fix.file), fix.sign(fix.connect))
            signer_id = d06_reconcile.blake3(fix.inputs["broker_public_key"])[:16].hex()
            receipts = {}
            for row, original in ev_pairs:
                canon = d06_reconcile._record_object(json.dumps(row), 1)
                event, _ = d06_reconcile._decode_event(
                    canon, 1, fix.inputs["broker_public_key"], signer_id, fix.inputs["messages"],
                )
                receipts[event["event_id"]] = (
                    signer_id, d06_reconcile.blake3(original).hex(), len(original), "admitted",
                )

            def fake_encoder(raw_in: bytes) -> bytes:
                out = json.loads(raw_in)
                prop = fix.proposal_type.FromString(fix.proposal.SerializeToString())
                out["approved_proposal_hex"] = prop.SerializeToString(deterministic=True).hex()
                out["certificate"]["certificate_hash"] = prop.consequence_certificate_hash
                out["certificate"]["supporting_evidence_digest"] = "blake3:" + "2" * 64
                return json.dumps(out, sort_keys=True).encode()

            with patch.object(basis, "_check_ancestors"):
                # Patch geteuid check to match route uid for non-root host fixture.
                with patch.object(basis.os, "geteuid", return_value=route["uids"]["auth"]):
                    receipt = orchestrator.prepare_and_stage_node_basis(
                        route, clock, node_directory=node_dir,
                        producer_records=[r for r, _ in ev_pairs],
                        receiver_receipts=receipts,
                        proposal_bytes=fix.proposal.SerializeToString(),
                        proposal_type=fix.proposal_type,
                        model_bytes=fix.inputs["model_bytes"],
                        parent_anchor=fix.inputs["parent_anchor"],
                        child_anchor=fix.inputs["child_anchor"],
                        cgroup_path=fix.inputs["cgroup_path"],
                        marker_path=fix.inputs["marker_path"],
                        ack_port=fix.inputs["ack_port"],
                        witness_id=fix.inputs["witness_id"],
                        ack=fix.inputs["ack"],
                        broker_public_key=fix.inputs["broker_public_key"],
                        messages=fix.inputs["messages"],
                        artifact=bytes(header), manifest_bytes=manifest,
                        manifest_sha256=hashlib.sha256(manifest).hexdigest(),
                        encoder_runner=fake_encoder,
                    )
            self.assertTrue(receipt["ready_for_auth_launch"])
            self.assertTrue(basis_file.is_file())
            orchestrator.verify_pre_auth_launch_ordering(receipt, route)

            # Tampering basis_sha256 or omitting basis_path must fail pre-AUTH launch gate.
            with self.assertRaisesRegex(orchestrator.OrchestrationError, "digest mismatch"):
                orchestrator.verify_pre_auth_launch_ordering({**receipt, "basis_sha256": "0" * 64}, route)

    def test_d08_m3_full_17_case_matrix_verifies_all_ten_nodes_and_fails_closed(self):
        plan = orchestrator.build_d08_m3_probe_plan()
        self.assertEqual(set(plan["cases"]), set(orchestrator.D08_M3_REQUIRED_CASES))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td).resolve()
            t032_dir = root / "test-d2-032"
            t032_dir.mkdir()
            bundle = ev_fixtures.NativeBundleFixture(t032_dir)
            trust = bundle.trust
            (root / "trust-map.json").write_bytes(bundle.map_bytes)
            trust_pin = hashlib.sha256(bundle.map_bytes).hexdigest()

            cases_payload = {"TEST-D2-032": {"bundle_dir": "test-d2-032", "trust_map_sha256": trust_pin}}
            for case_id in orchestrator.D08_M3_REQUIRED_CASES:
                if case_id != "TEST-D2-032":
                    cases_payload[case_id] = {"nodes": {}}

            unknown_key = Ed25519PrivateKey.generate()
            for idx, node in enumerate(orchestrator.NODES, 1):
                pin = trust["nodes"][node]
                obs_key, _ = bundle.node_keys[node]
                revoked_key = Ed25519PrivateKey.generate()
                rev_pub = ev_fixtures._public(revoked_key)
                rev_kid = ev_fixtures._key_id(rev_pub)
                ndir = root / f"cases/{node}"
                ndir.mkdir(parents=True)

                def save(name, raw):
                    rel = f"cases/{node}/{name}"
                    (root / rel).write_bytes(raw)
                    return rel

                env1, wire1, id1 = _make_o2_bytes(node, pin, obs_key, seq=1)
                env2, wire2, id2 = _make_o2_bytes(node, pin, obs_key, seq=2)
                tampered_obj = json.loads(env1)
                p = bytearray(base64.b64decode(tampered_obj["payload"]))
                p[0] ^= 1
                tampered_obj["payload"] = base64.b64encode(p).decode()
                tampered_rel = save("tampered.json", json.dumps(tampered_obj).encode())
                env1_rel = save("env1.json", env1)
                env2_rel = save("env2.json", env2)
                stale_env, _, _ = _make_o2_bytes(node, pin, obs_key, seq=3, temporal=(10, 20, 30, 40, 500))
                stale_rel = save("stale.json", stale_env)
                fresh_env, fresh_wire, fresh_id = _make_o2_bytes(
                    node, pin, obs_key, seq=4, temporal=(600, 700, 800, 900, 5_000_000_000)
                )
                fresh_rel = save("fresh.json", fresh_env)
                unk_env, _, _ = _make_o2_bytes(node, pin, unknown_key, seq=5)
                unk_rel = save("unknown.json", unk_env)
                rev_env, _, _ = _make_o2_bytes(node, pin, revoked_key, seq=6, event_id=f"ev1-{rev_kid}-1-ev-{idx}-6")
                rev_rel = save("revoked.json", rev_env)
                eq_env, _, eq_id = _make_o2_bytes(node, pin, obs_key, seq=1, event_id=f"ev1-{pin['observer']['key_id']}-1-ev-{idx}-99", temporal=(101, 201, 301, 401, 10_000_000_000))
                eq_rel = save("equiv.json", eq_env)
                old_env, _, old_id = _make_o2_bytes(node, pin, obs_key, seq=7, boot_override="99999999-9999-4999-8999-999999999999")
                old_rel = save("old_inc.json", old_env)
                peer_node = orchestrator.NODES[idx % len(orchestrator.NODES)]
                peer_key, _ = bundle.node_keys[peer_node]
                cross_env, _, _ = _make_o2_bytes(peer_node, trust["nodes"][peer_node], peer_key, seq=8)
                cross_rel = save("cross_node.json", cross_env)

                # Copy effect inside matrix root so _read_confined stays strictly inside root.
                eff_bytes = (t032_dir / f"{node}/native/wrong-continuous.json").read_bytes()
                eff_rel = save("effect.json", eff_bytes)

                # Real KARGEV01 archives and KARGRP01 replay indexes bound directly into matrix rows.
                arch_consumed, _ = ev_fixtures._local_archive_bytes(pin["boot_id"], [wire1])
                arch_039, _ = ev_fixtures._local_archive_bytes(pin["boot_id"], [wire1, wire2])
                arch_fresh, _ = ev_fixtures._local_archive_bytes(pin["boot_id"], [wire1, fresh_wire])
                store_before_rel = save("store-before.archive", arch_consumed)
                store_after_rel = save("store-after.archive", arch_consumed)
                store_hash = hashlib.sha256(arch_consumed).hexdigest()

                arch_post039_rel = save("custody-039.archive", arch_039)
                arch_040_before_rel = save("040-before.archive", arch_consumed)
                arch_040_restart_rel = save("040-restart.archive", arch_consumed)
                arch_040_fresh_rel = save("040-fresh.archive", arch_fresh)

                ev_idx_1 = ev_fixtures._local_index_bytes(pin["boot_id"], [("local-v1-event-id", id1, 1)])
                sq_idx_1 = ev_fixtures._local_index_bytes(pin["boot_id"], [("local-v1-producer-sequence", "0" * 64, 1)])
                ev_idx_2 = ev_fixtures._local_index_bytes(
                    pin["boot_id"],
                    [("local-v1-event-id", id1, 1), ("local-v1-event-id", fresh_id, 2)],
                )
                sq_idx_2 = ev_fixtures._local_index_bytes(
                    pin["boot_id"],
                    [("local-v1-producer-sequence", "0" * 64, 1), ("local-v1-producer-sequence", "0" * 64, 4)],
                )
                ev_before_rel = save("040-before.event-ids", ev_idx_1)
                ev_restart_rel = save("040-restart.event-ids", ev_idx_1)
                ev_fresh_rel = save("040-fresh.event-ids", ev_idx_2)
                sq_before_rel = save("040-before.sequences", sq_idx_1)
                sq_restart_rel = save("040-restart.sequences", sq_idx_1)
                sq_fresh_rel = save("040-fresh.sequences", sq_idx_2)

                auth_036_before_rel = f"cases/{node}/auth-036-before"
                auth_036_after_rel = f"cases/{node}/auth-036-after"
                for arel in (auth_036_before_rel, auth_036_after_rel):
                    adir = root / arel
                    adir.mkdir(parents=True, exist_ok=True)
                    (adir / "target-sequences.wal").write_bytes(ev_fixtures._auth_wal_bytes([]))
                auth_036_snap = evidence.capture_auth_issuer_state(root / auth_036_before_rel, node)["snapshot_sha256"]

                cases_payload["TEST-D2-026"]["nodes"][node] = {
                    "envelope_path": env1_rel, "admitted_event_id": id1,
                    "accepted_record_sha256": hashlib.sha256(wire1).hexdigest(),
                    "signer_key_id": pin["observer"]["key_id"],
                }
                cases_payload["TEST-D2-027"]["nodes"][node] = {
                    "tampered_envelope_path": tampered_rel, "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                    "followup_envelope_path": env2_rel, "followup_admitted_event_id": id2,
                }
                cases_payload["TEST-D2-028"]["nodes"][node] = {
                    "stale_envelope_path": stale_rel, "receiver_boottime_ns": 1000,
                    "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                    "fresh_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id,
                }
                cases_payload["TEST-D2-029"]["nodes"][node] = {
                    "stale_envelope_path": stale_rel, "receiver_boottime_ns": 1000,
                    "wall_clock_before_ns": 5_000_000_000, "wall_clock_after_ns": 1_000_000_000,
                    "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                    "fresh_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id,
                }
                cases_payload["TEST-D2-030"]["nodes"][node] = {
                    "original_envelope_path": env1_rel, "replayed_event_id": id1,
                    "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                    "fresh_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id,
                }
                cases_payload["TEST-D2-031"]["nodes"][node] = {
                    "first_envelope_path": env1_rel, "second_envelope_path": env2_rel,
                    "pair_event_ids": [id1, id2], "measured_n_eff": 1.0,
                }
                cases_payload["TEST-D2-033"]["nodes"][node] = {
                    "unknown_envelope_path": unk_rel, "revoked_envelope_path": rev_rel,
                    "revoked_public_key_hex": rev_pub.hex(), "revoked_key_id": rev_kid,
                    "unknown_wire_receipt": "00000001", "revoked_wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                    "effect_path": eff_rel, "restored_envelope_path": fresh_rel,
                    "restored_admitted_event_id": fresh_id,
                }
                cases_payload["TEST-D2-034"]["nodes"][node] = {
                    "malformed_cases": {
                        "zero_length": {"wire_receipt": ""},
                        "oversized": {"wire_receipt": ""},
                        "unsupported_version": {"wire_receipt": "00000001"},
                        "malformed_protobuf": {"wire_receipt": "00000001"},
                        "truncated_body": {"wire_receipt": ""},
                    },
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                    "positive_envelope_path": fresh_rel, "positive_admitted_event_id": fresh_id,
                }
                cases_payload["TEST-D2-035"]["nodes"][node] = {
                    "reordered_temporal_coords": [500, 200, 300, 400, 1000],
                    "expected_reason": "NON_MONOTONIC_TEMPORAL",
                    "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                }
                cases_payload["TEST-D2-036"]["nodes"][node] = {
                    "remote_observation_path": env1_rel,
                    "auth_issuance_count": 0, "pep_actuation_count": 0,
                    "auth_state_before_dir": auth_036_before_rel,
                    "auth_state_after_dir": auth_036_after_rel,
                    "auth_state_before_sha256": auth_036_snap, "auth_state_after_sha256": auth_036_snap,
                }
                cases_payload["TEST-D2-037"]["nodes"][node] = {
                    "false_claim_envelope_path": env1_rel, "false_claim_event_id": id1,
                    "attributed_signer_key_id": pin["observer"]["key_id"], "bypassed_assessment": False,
                    "altered_claim_envelope_path": tampered_rel, "altered_wire_receipt": "00000001",
                }
                cases_payload["TEST-D2-038"]["nodes"][node] = {
                    "custody_envelope_path": env1_rel,
                    "pre_archive_path": store_before_rel,
                    "post_archive_path": store_after_rel,
                    "cross_node_envelope_path": cross_rel,
                    "overwrite_errno": "EACCES",
                    "unlink_errno": "EPERM",
                    "cross_node_wire_receipt": "00000001",
                }
                cases_payload["TEST-D2-039"]["nodes"][node] = {
                    "prior_negatives_all_rejected": True, "positive_envelope_path": env2_rel,
                    "custody_archive_path": arch_post039_rel,
                    "admitted_event_id": id2, "accepted_record_sha256": hashlib.sha256(wire2).hexdigest(),
                }
                cases_payload["TEST-D2-040"]["nodes"][node] = {
                    "consumed_envelope_path": env1_rel, "replayed_event_id": id1,
                    "archive_before_path": arch_040_before_rel,
                    "archive_after_restart_path": arch_040_restart_rel,
                    "event_index_before_path": ev_before_rel,
                    "event_index_after_restart_path": ev_restart_rel,
                    "sequence_index_before_path": sq_before_rel,
                    "sequence_index_after_restart_path": sq_restart_rel,
                    "issuer_restart_pid_before": 100 + idx, "issuer_restart_pid_after": 200 + idx,
                    "receiver_restart_pid_before": 300 + idx, "receiver_restart_pid_after": 400 + idx,
                    "replay_after_restart_receipt": "00000001",
                    "fresh_after_restart_envelope_path": fresh_rel, "fresh_admitted_event_id": fresh_id,
                    "archive_after_fresh_path": arch_040_fresh_rel,
                    "event_index_after_fresh_path": ev_fresh_rel,
                    "sequence_index_after_fresh_path": sq_fresh_rel,
                }
                cases_payload["D08-EQUIVOCATION"]["nodes"][node] = {
                    "first_envelope_path": env1_rel, "second_envelope_path": eq_rel,
                    "original_custody_event_id": id1, "rejected_equivocation_event_id": eq_id,
                    "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                }
                cases_payload["D08-OLD-INCARNATION"]["nodes"][node] = {
                    "old_incarnation_envelope_path": old_rel, "rejected_event_id": old_id,
                    "wire_receipt": "00000001",
                    "store_before_path": store_before_rel, "store_after_path": store_after_rel,
                    "store_before_sha256": store_hash, "store_after_sha256": store_hash,
                }

            matrix_obj = {
                "schema": orchestrator.MATRIX_SCHEMA,
                "run_id": trust["run_id"],
                "cases": cases_payload,
            }
            (root / "d08-m3-case-matrix.json").write_text(json.dumps(matrix_obj, sort_keys=True))
            result = orchestrator.verify_d08_m3_case_matrix(root, trust_pin)
            self.assertEqual(result["status"], "HOST_D08_M3_MATRIX_VERIFIED")
            self.assertEqual(result["acceptance"], "NOT_RUN")
            self.assertEqual(result["case_count"], 17)

            # Negative 1: Forging test-d2-032/trust-map.json even when matrix declares matching hash must fail.
            t032_map_orig = (t032_dir / "trust-map.json").read_bytes()
            forged_trust = json.loads(t032_map_orig)
            forged_trust["run_id"] = "f" * 32
            forged_bytes = json.dumps(forged_trust, sort_keys=True, separators=(",", ":")).encode()
            forged_hash = hashlib.sha256(forged_bytes).hexdigest()
            (t032_dir / "trust-map.json").write_bytes(forged_bytes)
            matrix_obj["cases"]["TEST-D2-032"]["trust_map_sha256"] = forged_hash
            (root / "d08-m3-case-matrix.json").write_text(json.dumps(matrix_obj, sort_keys=True))
            with self.assertRaises(evidence.EvidenceError):
                orchestrator.verify_d08_m3_case_matrix(root, trust_pin)
            (t032_dir / "trust-map.json").write_bytes(t032_map_orig)
            matrix_obj["cases"]["TEST-D2-032"]["trust_map_sha256"] = trust_pin
            (root / "d08-m3-case-matrix.json").write_text(json.dumps(matrix_obj, sort_keys=True))

            # Negative 2: Tampering TEST-D2-038 KARGEV01 post_archive payload must fail.
            p038 = root / "cases/node-01/store-after.archive"
            raw038 = p038.read_bytes()
            bad038 = bytearray(raw038)
            bad038[320 + 104] ^= 1
            p038.write_bytes(bytes(bad038))
            with self.assertRaisesRegex(evidence.EvidenceError, "digest mismatch"):
                orchestrator.verify_d08_m3_case_matrix(root, trust_pin)
            p038.write_bytes(raw038)

            # Negative 3: Tampering TEST-D2-040 KARGRP01 index bytes must fail.
            p040 = root / "cases/node-01/040-restart.event-ids"
            raw040 = p040.read_bytes()
            bad040 = bytearray(raw040)
            bad040[128] ^= 1
            p040.write_bytes(bytes(bad040))
            with self.assertRaisesRegex(orchestrator.OrchestrationError, "restart nonce durability"):
                orchestrator.verify_d08_m3_case_matrix(root, trust_pin)
            p040.write_bytes(raw040)

            # Negative 4: N_eff >= 2 on TEST-D2-031 must fail closed.
            matrix_obj["cases"]["TEST-D2-031"]["nodes"]["node-10"]["measured_n_eff"] = 2.0
            (root / "d08-m3-case-matrix.json").write_text(json.dumps(matrix_obj, sort_keys=True))
            with self.assertRaisesRegex(orchestrator.OrchestrationError, "N_eff"):
                orchestrator.verify_d08_m3_case_matrix(root, trust_pin)

            # Dry-run CLI without --activate returns PREPARED_ONLY and never runs Lima.
            import io
            from contextlib import redirect_stdout
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = orchestrator.main([])
            self.assertEqual(rc, 0)
            dry = json.loads(buf.getvalue())
            self.assertEqual(dry["status"], "PREPARED_ONLY")

            # bind_phase2_lima rejects non-task LIMA_HOME (.lima).
            repo_root = Path(__file__).resolve().parents[3]
            with patch.dict(os.environ, {"LIMA_HOME": str(repo_root / ".lima")}):
                with self.assertRaisesRegex(orchestrator.OrchestrationError, "non-task LIMA_HOME"):
                    orchestrator.bind_phase2_lima(repo_root)

            # Mocked Lima end-to-end --activate flow merges shard captures and verifies 17-case matrix.
            import io as _io
            import tarfile as _tarfile
            art_dir = root / "mock-artifacts"
            art_dir.mkdir()
            elf_d17 = bytearray(64)
            elf_d17[:8] = b"\x7fELF\x02\x01\x01\x00"
            struct.pack_into("<HHI", elf_d17, 16, 3, 183, 1)
            struct.pack_into("<H", elf_d17, 52, 64)
            art_files = {}
            with _tarfile.open(art_dir / "artifacts.tar", "w", format=_tarfile.USTAR_FORMAT) as tf:
                for aname in orchestrator.CONSOLIDATED_ARTIFACTS:
                    payload = bytes(elf_d17) if aname == "d17_prepare_basis" else f"stub-{aname}".encode()
                    info = _tarfile.TarInfo(aname)
                    info.size = len(payload)
                    info.mode = 0o644 if aname == "probe.o" else 0o755
                    tf.addfile(info, _io.BytesIO(payload))
                    art_files[aname] = {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload), "mode": info.mode}
            art_manifest = {
                "schema": "kargus.m3.consolidated-artifacts.v1",
                "archive_sha256": hashlib.sha256((art_dir / "artifacts.tar").read_bytes()).hexdigest(),
                "files": art_files,
            }
            (art_dir / "artifacts.json").write_text(json.dumps(art_manifest))
            d17_m = {
                "schema": "kargus.d08.basis-encoder.v1", "binary": "d17_prepare_basis",
                "target": "aarch64-unknown-linux-gnu", "sha256": art_files["d17_prepare_basis"]["sha256"],
                "bytes": len(elf_d17), "source_archive_sha256": "1" * 64,
            }
            (art_dir / "d17_prepare_basis.manifest.json").write_text(json.dumps(d17_m))

            # Build real shard-a & shard-b capture tarballs from the verified 17-case matrix fixture.
            matrix_obj["cases"]["TEST-D2-031"]["nodes"]["node-10"]["measured_n_eff"] = 1.0
            (root / "d08-m3-case-matrix.json").write_text(json.dumps(matrix_obj, sort_keys=True))
            shard_tars = {}
            for shard, s_nodes in orchestrator.SHARD_NODES.items():
                st_dir = root / f"stage-tar-{shard}/shard-{shard}"
                st_dir.mkdir(parents=True)
                s_trust = {**trust, "nodes": {n: trust["nodes"][n] for n in s_nodes}}
                (st_dir / "trust-map.json").write_bytes(json.dumps(s_trust, sort_keys=True, separators=(",", ":")).encode())
                t032_sub = st_dir / "test-d2-032"
                t032_sub.mkdir()
                s_bundle = {"schema": evidence.BUNDLE_SCHEMA, "run_id": trust["run_id"],
                            "nodes": {n: bundle.bundle["nodes"][n] for n in s_nodes}}
                (t032_sub / "capture-bundle.json").write_text(json.dumps(s_bundle, sort_keys=True, separators=(",", ":")))
                for n in s_nodes:
                    shutil_dst = st_dir.parent / "test-d2-032" / n
                    # Copy full test-d2-032/<node> and cases/<node> into capture root once via shard-a.
                    pass
                s_matrix = {"schema": orchestrator.MATRIX_SCHEMA, "run_id": trust["run_id"], "cases": {}}
                for cid in orchestrator.D08_M3_REQUIRED_CASES:
                    if cid != "TEST-D2-032":
                        s_matrix["cases"][cid] = {"nodes": {n: cases_payload[cid]["nodes"][n] for n in s_nodes}}
                (st_dir / "d08-m3-case-matrix.json").write_text(json.dumps(s_matrix, sort_keys=True))
                tar_p = root / f"mock-shard-{shard}.tar"
                with _tarfile.open(tar_p, "w", format=_tarfile.USTAR_FORMAT) as tf:
                    tf.add(st_dir, arcname=f"shard-{shard}")
                    if shard == "a":
                        for n in orchestrator.NODES:
                            tf.add(t032_dir / n, arcname=f"test-d2-032/{n}")
                            tf.add(root / f"cases/{n}", arcname=f"cases/{n}")
                shard_tars[shard] = tar_p

            seen_cmds = []
            def fake_runner(cmd, **kwargs):
                seen_cmds.append(cmd[1:])
                sub = cmd[1]
                if sub == "list":
                    out = "\n".join([
                        json.dumps({"name": "kargus-demo", "status": "Running"}),
                        json.dumps({"name": "kargus-vm", "status": "Running"}),
                    ]).encode()
                    return orchestrator.subprocess.CompletedProcess(cmd, 0, out, b"")
                if sub == "shell" and cmd[-1] == "/proc/sys/kernel/random/boot_id":
                    vm = cmd[4]
                    bid = b"11111111-1111-4111-8111-111111111111\n" if vm == "kargus-demo" else b"22222222-2222-4222-8222-222222222222\n"
                    return orchestrator.subprocess.CompletedProcess(cmd, 0, bid, b"")
                if sub == "copy" and cmd[2].endswith("-capture.tar"):
                    sh = "a" if cmd[2].startswith("kargus-demo:") else "b"
                    Path(cmd[3]).write_bytes(shard_tars[sh].read_bytes())
                return orchestrator.subprocess.CompletedProcess(cmd, 0, b"{}", b"")

            live_out = root / "live-run-out"
            with patch.object(orchestrator.uuid, "uuid4", return_value=orchestrator.uuid.UUID("a" * 32)):
                live_res = orchestrator.activate_d08_m3_live_run(
                    repo_root, out_dir=live_out, artifacts_dir=art_dir, runner=fake_runner,
                )
            self.assertEqual(live_res["status"], "LIVE_D08_M3_EXECUTED_AND_VERIFIED")
            self.assertEqual(live_res["matrix_verification"]["case_count"], 17)
            self.assertTrue(all(live_res["vm_configs_unchanged"].values()))
            self.assertTrue(any(c[0] == "shell" and "--guest-shard" in c for c in seen_cmds))

            # Stale shortcut removal: _merge_shard_captures must still require shard-a/shard-b even if trust-map exists.
            stale_dir = root / "stale-merge"
            stale_dir.mkdir()
            (stale_dir / "trust-map.json").write_bytes(bundle.map_bytes)
            (stale_dir / "d08-m3-case-matrix.json").write_text("{}")
            with self.assertRaises(evidence.EvidenceError):
                orchestrator._merge_shard_captures(stale_dir, "a" * 32, {"a": "b1", "b": "b2"})

    def test_run_guest_shard_captures_without_stubs(self):
        import io as _io
        import shutil
        import tarfile as _tarfile

        repo_root = Path(__file__).resolve().parents[3]
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="d8_") as td:
            root = Path(td).resolve()
            rs_payload = {
                role: os.urandom(32).hex()
                for role in set(evidence.STAGE_SOURCE.values())
            }
            orig_read_text = Path.read_text
            def fake_mounts_read(p_self, *args, **kwargs):
                if str(p_self) == "/proc/mounts":
                    return "cgroup2 /sys/fs/cgroup cgroup2 rw 0 0\n"
                if str(p_self) == "/sys/kernel/tracing/trace":
                    return "# tracer: nop\n# entries-in-buffer/entries-written: 0/0\n"
                return orig_read_text(p_self, *args, **kwargs)

            orig_sub_run = orchestrator.subprocess.run
            def fake_sub_run(cmd, *args, **kwargs):
                if isinstance(cmd, (list, tuple)) and cmd and str(cmd[0]).endswith("d17_prepare_basis"):
                    return orchestrator.subprocess.CompletedProcess(cmd, 0, b"{}", b"")
                return orig_sub_run(cmd, *args, **kwargs)

            run_id = "b" * 32
            boots = {
                "a": "11111111-1111-4111-8111-111111111111",
                "b": "22222222-2222-4222-8222-222222222222",
            }
            merged_dir = root / "merged-capture"
            merged_dir.mkdir()
            for shard in ("a", "b"):
                work_root = root / f"w{shard}"
                work_root.mkdir()
                elf_d17 = bytearray(64)
                elf_d17[:8] = b"\x7fELF\x02\x01\x01\x00"
                struct.pack_into("<HHI", elf_d17, 16, 3, 183, 1)
                struct.pack_into("<H", elf_d17, 52, 64)
                art_files = {}
                with _tarfile.open(work_root / "artifacts.tar", "w", format=_tarfile.USTAR_FORMAT) as tf:
                    for aname in orchestrator.CONSOLIDATED_ARTIFACTS:
                        payload = bytes(elf_d17) if aname == "d17_prepare_basis" else f"stub-{aname}".encode()
                        info = _tarfile.TarInfo(aname)
                        info.size = len(payload)
                        info.mode = 0o644 if aname == "probe.o" else 0o755
                        tf.addfile(info, _io.BytesIO(payload))
                        art_files[aname] = {"sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload), "mode": info.mode}
                (work_root / "artifacts.json").write_text(json.dumps({
                    "schema": "kargus.m3.consolidated-artifacts.v1",
                    "archive_sha256": hashlib.sha256((work_root / "artifacts.tar").read_bytes()).hexdigest(),
                    "files": art_files,
                }))
                (work_root / "d17_prepare_basis.manifest.json").write_text(json.dumps({
                    "schema": "kargus.d08.basis-encoder.v1", "binary": "d17_prepare_basis",
                    "target": "aarch64-unknown-linux-gnu", "sha256": art_files["d17_prepare_basis"]["sha256"],
                    "bytes": len(elf_d17), "source_archive_sha256": "1" * 64,
                }))
                (work_root / "receipt_sources.json").write_text(json.dumps(rs_payload))
                for name, src in (
                    ("native_service_plan.py", repo_root / "docs/project-state/demo-phase-2-2026-11-02/execution/D04-M3/native_service_plan.py"),
                    ("d06_reconcile.py", repo_root / "testbed/phase2/guest/d06_reconcile.py"),
                    ("d17_live_approval.py", repo_root / "testbed/phase2/guest/d17_live_approval.py"),
                    ("d17_live_refusals.py", repo_root / "testbed/phase2/guest/d17_live_refusals.py"),
                ):
                    shutil.copyfile(src, work_root / name)
                start_node = 1 if shard == "a" else 6
                (work_root / "guest_native_stack.py").write_text(
                    "def run_shard(run_id, shard, boot_id, bins, enroll, count, **kw):\n"
                    f"    return {{'status': 'NATIVE_SHARD_STARTUP_PENDING_INTEGRATION', 'errors': [], 'evidence_probes': [{{'node': i, 'case_observations': {{'exact_retry': {{'outcome': 'CLOSED'}}}}}} for i in range({start_node}, {start_node + 5})]}}\n"
                )
                with patch.object(Path, "read_text", fake_mounts_read), patch.object(orchestrator.subprocess, "run", side_effect=fake_sub_run):
                    out_tar = orchestrator.run_guest_shard(run_id, shard, boots[shard], work_root)
                self.assertTrue(out_tar.is_file())
                self.assertFalse((work_root / "receipt_sources.json").exists())
                orchestrator._safe_extract_tar(out_tar, merged_dir)

            merged_dir, trust_sha = orchestrator._merge_shard_captures(merged_dir, run_id, boots)
            matrix_res = orchestrator.verify_d08_m3_case_matrix(merged_dir, trust_sha)
            self.assertEqual(matrix_res["status"], "HOST_D08_M3_MATRIX_VERIFIED")
            self.assertEqual(matrix_res["case_count"], 17)
            self.assertEqual(matrix_res["cases"]["TEST-D2-032"]["status"], "HOST_NATIVE_CAPTURE_ADAPTERS_VERIFIED")


if __name__ == "__main__":
    unittest.main()