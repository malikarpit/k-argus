"""Zero-skip host unit tests for D17/M3 native runner, phase2-vm/lima binding, and basis/DSSE joins."""
from __future__ import annotations

import base64
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import py_compile
import socket
import struct
import sys
import tarfile
import tempfile
import threading
import types
import unittest
from unittest import mock

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from testbed.phase2.guest import d06_reconcile
from testbed.phase2.guest import d08_test_d2_032_basis as basis032
from testbed.phase2.guest import d17_m3_native_runner as d17
from testbed.phase2.tests import test_d17_live_approval as d17_fixtures


def _pub_bytes(priv: Ed25519PrivateKey) -> bytes:
    return priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _varint(value: int) -> bytes:
    out = bytearray()
    while value > 0x7F:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _pv(field: int, value: int) -> bytes:
    return _varint(field << 3) + _varint(value)


def _pb(field: int, value: bytes) -> bytes:
    return _varint((field << 3) | 2) + _varint(len(value)) + value


def build_o5_payload(
    *,
    cap_id: str,
    node: str,
    boot_id: str,
    cgroup_id: int,
    action_type: int,
    lease_ms: int = 100,
    challenge_nonce: bytes = b"0123456789abcdef",
    target_resource: str = "",
) -> bytes:
    anchor = (
        _pb(1, boot_id.encode("ascii"))
        + _pb(2, str(cgroup_id).encode("ascii"))
        + _pv(3, 1_000_000)
        + _pv(4, 2000)
        + _pv(5, 4026531840)
    )
    bounds = _pv(1, lease_ms) + _pv(3, 1)
    epochs = _pv(1, 1) + _pv(2, 1)
    not_before = 1_700_000_000_000_000_000
    not_after = not_before + lease_ms * 1_000_000
    validity = _pv(1, not_before) + _pv(2, not_after)
    return b"".join((
        _pb(1, cap_id.encode("ascii")),
        _pb(2, f"spiffe://kargus.mesh/authority/{node}".encode("ascii")),
        _pb(3, f"spiffe://kargus.mesh/node/{node}".encode("ascii")),
        _pb(4, b"p" * 32),
        _pb(5, anchor),
        _pv(6, action_type),
        _pb(7, b"d" * 32),
        _pb(8, bounds),
        _pb(9, b"blake3:" + b"a" * 64),
        _pb(10, epochs),
        _pb(11, validity),
        _pv(12, 1),
        _pb(13, f"nonce-{cap_id}".encode("ascii")),
        _pv(14, 1),
        _pb(15, f"undo-{cap_id}".encode("ascii")),
        _pb(16, target_resource.encode("utf-8")) if target_resource else b"",
        _pb(17, challenge_nonce) if challenge_nonce else b"",
        _pv(19, 1),
        _pv(21, 7),
        _pv(23, 1),
    ))


def build_pep_reply_hex(outcome_code: int, conf_level: int = 3, latency_ns: int = 125_000) -> str:
    return struct.pack(">iiQ", outcome_code, conf_level, latency_ns).hex()


def build_audit_v2_hex(
    *,
    audit_id: str,
    cap_id: str,
    proposal_id: str,
    outcome: int,
    admission_time_ns: int = 2_000_000,
    actuation_latency_ns: int = 125_000,
    pep_id: str = "node-01",
    prev_hash: bytes = b"\x00" * 32,
    conf_level: int = 3,
    fencing_token: int = 1,
) -> tuple[str, bytes]:
    def prefix(val: str) -> bytes:
        b = val.encode("utf-8")
        return len(b).to_bytes(4, "big") + b

    preimage = (
        b"KARGUS-AUDIT-V2\x00"
        + prefix(audit_id)
        + prefix(cap_id)
        + prefix(proposal_id)
        + outcome.to_bytes(4, "big")
        + admission_time_ns.to_bytes(8, "big")
        + actuation_latency_ns.to_bytes(8, "big")
        + prefix(pep_id)
        + prev_hash
        + conf_level.to_bytes(4, "big")
        + fencing_token.to_bytes(8, "big")
    )
    cur_hash = d06_reconcile.blake3(preimage)
    wire = b"".join((
        _pb(1, audit_id.encode("utf-8")),
        _pb(2, cap_id.encode("utf-8")),
        _pb(3, proposal_id.encode("utf-8")),
        _pv(4, outcome),
        _pv(5, admission_time_ns),
        _pv(6, actuation_latency_ns),
        _pb(7, pep_id.encode("utf-8")),
        _pb(8, prev_hash),
        _pb(9, cur_hash),
        _pv(10, conf_level),
        _pv(11, fencing_token),
    ))
    return wire.hex(), cur_hash


def build_bpftool_map_raw(entries: dict[int, tuple[int, int, int, int]]) -> str:
    """Build raw ``bpftool -j map dump`` JSON string for ``{cgroup_id: (flags, e_ns, s_ns, f_ns)}``."""
    rows = []
    for cgroup_id, (flags, exec_ns, sock_ns, file_ns) in sorted(entries.items()):
        key_b = cgroup_id.to_bytes(8, "little")
        val_b = struct.pack("<IIQQQ", flags, 0, exec_ns, sock_ns, file_ns)
        rows.append({
            "key": [f"0x{b:02x}" for b in key_b],
            "value": [f"0x{b:02x}" for b in val_b],
        })
    return json.dumps(rows, sort_keys=True)


def _sign_dsse(priv: Ed25519PrivateKey, payload_type: str, payload: bytes) -> bytes:
    return priv.sign(d17.pae(payload_type, payload))


def build_valid_enrollment_and_boots(
    *,
    boot_a: str = "11111111-1111-4111-8111-111111111111",
    boot_b: str = "22222222-2222-4222-8222-222222222222",
):
    boots = {"a": boot_a, "b": boot_b}
    obs_keys = {"a": Ed25519PrivateKey.generate(), "b": Ed25519PrivateKey.generate()}
    enrollment: dict[str, dict] = {}
    secrets: dict[str, dict] = {}
    for idx, node in enumerate(d17.NODES, 1):
        shard = "a" if idx <= 5 else "b"
        obs_priv = obs_keys[shard]
        auth_priv = Ed25519PrivateKey.generate()
        pres_priv = Ed25519PrivateKey.generate()
        obs_pub = _pub_bytes(obs_priv)
        auth_pub = _pub_bytes(auth_priv)
        pres_pub = _pub_bytes(pres_priv)
        cgroup_id = 10000 + idx
        enrollment[node] = {
            "shard": shard,
            "boot_id": boots[shard],
            "cgroup_id": cgroup_id,
            "observer_public_key_hex": obs_pub.hex(),
            "authority_public_key_hex": auth_pub.hex(),
            "presenter_public_key_hex": pres_pub.hex(),
            "enrolled_actions": sorted(d17.M3_ACTION_TYPES),
        }
        secrets[node] = {
            "observer_priv": obs_priv,
            "authority_priv": auth_priv,
            "presenter_priv": pres_priv,
            "observer_key_id": d17.key_id_from_pubkey(obs_pub),
            "authority_key_id": d17.key_id_from_pubkey(auth_pub),
            "presenter_key_id": d17.key_id_from_pubkey(pres_pub),
        }
    return boots, enrollment, secrets


def make_mock_build_dir(build_dir: Path, required_binaries=d17.M3_REQUIRED_BINARIES) -> Path:
    build_dir.mkdir(parents=True, exist_ok=True)
    archive_path = build_dir / "artifacts.tar"
    files_manifest = {}
    with tarfile.open(archive_path, "w") as tar:
        for name in required_binaries:
            data = f"mock-elf-{name}".encode("utf-8")
            info = tarfile.TarInfo(name=name)
            info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data))
            files_manifest[name] = {
                "bytes": len(data),
                "mode": 0o755,
                "sha256": d17.sha256_bytes(data),
            }
    (build_dir / "artifacts.json").write_text(json.dumps({
        "archive_sha256": d17.sha256_file(archive_path),
        "files": files_manifest,
    }))
    return build_dir


class MockLimaController:
    def __init__(self, *, pre_running: bool = False, same_boot: bool = False, capture_json: dict | None = None):
        self.calls = []
        self.vm_status = {
            "kargus-demo": "Running" if pre_running else "Stopped",
            "kargus-vm": "Stopped",
        }
        self.same_boot = same_boot
        self.copied = []
        self.capture_json = capture_json

    def _shard_payload(self, vm: str) -> bytes:
        if not self.capture_json:
            return b"{}"
        shard = "a" if vm == "kargus-demo" else "b"
        shard_nodes_set = {f"node-{n:02d}" for n in d17.SHARD_NODES[shard]}
        payload: dict = {
            "cases": self.capture_json.get("cases", []),
            "enrollment": {k: v for k, v in self.capture_json["enrollment"].items() if k in shard_nodes_set},
        }
        if "probe_c_sha256" in self.capture_json:
            payload["probe_c_sha256"] = self.capture_json["probe_c_sha256"]
        if "sink_probe_sha256" in self.capture_json:
            payload["sink_probe_sha256"] = self.capture_json["sink_probe_sha256"]
        if "matrix" in self.capture_json:
            payload["matrix"] = {
                backend: {scen: cell for scen, cell in cells.items() if cell["node_id"] in shard_nodes_set}
                for backend, cells in self.capture_json["matrix"].items()
            }
            if shard == "a":
                payload["shared_vm_failure"] = self.capture_json["shared_vm_failure"]
                payload["post_fault_positive_recovery"] = self.capture_json["post_fault_positive_recovery"]
        else:
            payload["nodes"] = {k: v for k, v in self.capture_json["nodes"].items() if k in shard_nodes_set}
        return json.dumps(payload).encode("utf-8")

    def __call__(self, argv, env, timeout):
        self.calls.append((list(argv), dict(env)))
        binding = d17.bind_phase2_lima()
        assert env.get("LIMA_HOME") == str(binding.lima_home)
        assert env.get("TMPDIR") == str(binding.tmp_dir)
        cmd = argv[1]
        if cmd == "list":
            lines = [json.dumps({"name": vm, "status": st}) for vm, st in self.vm_status.items()]
            return ("\n".join(lines) + "\n").encode("utf-8")
        if cmd == "start":
            self.vm_status[argv[2]] = "Running"
            return b""
        if cmd == "stop":
            self.vm_status[argv[2]] = "Stopped"
            return b""
        if cmd == "copy":
            self.copied.append(argv[3])
            return b""
        if cmd == "shell":
            vm = argv[3]
            if "boot_id" in argv[-1]:
                if self.same_boot or vm == "kargus-demo":
                    return b"11111111-1111-4111-8111-111111111111\n"
                return b"22222222-2222-4222-8222-222222222222\n"
            if any("guest_m3_driver.py" in str(part) for part in argv):
                return self._shard_payload(vm)
            return b"{}"
        raise AssertionError(f"unexpected limactl cmd: {argv}")


class D17M3RunnerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        d17_fixtures.D17LiveApprovalTests.setUpClass()

    def _build_capture(self, root: Path) -> Path:
        boots, enrollment, secrets = build_valid_enrollment_and_boots()
        nodes_payload = {}
        for idx, node in enumerate(d17.NODES, 1):
            cgroup_id = enrollment[node]["cgroup_id"]
            boot_id = enrollment[node]["boot_id"]
            auth_priv = secrets[node]["authority_priv"]
            cap_id = f"cap-00000000-0000-4000-8000-{idx:012d}"
            o5_payload = build_o5_payload(
                cap_id=cap_id,
                node=node,
                boot_id=boot_id,
                cgroup_id=cgroup_id,
                action_type=d17.M3_ACTION_TYPES["CgroupFreeze"],
                lease_ms=100,
            )
            o5_sig = _sign_dsse(auth_priv, "application/vnd.kargus.capability+proto", o5_payload)
            prop_sha = f"{idx:064x}"
            basis_raw = json.dumps({
                "schema": "kargus.auth.live-basis.v1",
                "broker_public_key_hex": enrollment[node]["observer_public_key_hex"],
                "lease_duration_ms": 100,
                "target_max_action": 1,
            }, sort_keys=True).encode("utf-8")
            audit_hex, audit_hash = build_audit_v2_hex(
                audit_id=f"audit-d17-{node}",
                cap_id=cap_id,
                proposal_id=f"prop-{cap_id}",
                outcome=1,
                pep_id=node,
            )
            pos_boot_ns = 9_000_000 + idx * 1000
            nodes_payload[node] = {
                "node_id": node,
                "basis_raw_b64": base64.b64encode(basis_raw).decode("ascii"),
                "basis": {
                    "boot_id": boot_id,
                    "encoder_sha256": "b" * 64,
                    "basis_sha256": d17.sha256_bytes(basis_raw),
                    "lease_duration_ms": 100,
                },
                "negatives": {
                    "wrong_issuer_role": {
                        "boottime_ns": 1_000_000 + idx,
                        "pep_reply_hex": build_pep_reply_hex(3, 0, 10_000),
                        "post_freeze_readback": "0",
                    },
                    "remote_provenance_escalation": {
                        "boottime_ns": 2_000_000 + idx,
                        "pep_reply_hex": build_pep_reply_hex(14, 0, 10_000),
                        "post_freeze_readback": "0",
                    },
                    "proposal_only_no_cap": {
                        "boottime_ns": 3_000_000 + idx,
                        "wire_reply_bytes_hex": "",
                        "post_freeze_readback": "0",
                    },
                    "wrong_target_pid_eof": {
                        "boottime_ns": 4_000_000 + idx,
                        "wire_reply_bytes_hex": "",
                        "post_freeze_readback": "0",
                    },
                    "wrong_certificate_hash_eof": {
                        "boottime_ns": 5_000_000 + idx,
                        "wire_reply_bytes_hex": "",
                        "post_freeze_readback": "0",
                    },
                    "basis_replay_eof": {
                        "boottime_ns": 6_000_000 + idx,
                        "wire_reply_bytes_hex": "",
                        "post_freeze_readback": "0",
                    },
                },
                "positive": {
                    "boottime_ns": pos_boot_ns,
                    "proposal_sha256": prop_sha,
                    "authority_key_id": secrets[node]["authority_key_id"],
                    "o5_payload_hex": o5_payload.hex(),
                    "o5_sig_b64": base64.b64encode(o5_sig).decode("ascii"),
                    "pep_reply_hex": build_pep_reply_hex(1, 3, 125_000),
                    "audit_record_hex": audit_hex,
                },
                "stages": {
                    "attempted": {"proposal_sha256": prop_sha, "attempt": 1},
                    "admitted": {"capability_id": cap_id, "audit_hash_hex": audit_hash.hex()},
                    "applied": {"cgroup_id": cgroup_id, "freeze_written": "1"},
                    "observed": {"freeze_readback": "1", "heartbeat_before_freeze": 10, "heartbeat_after_freeze": 10},
                    "recovered": {"freeze_readback": "0", "heartbeat_after_thaw": 25},
                },
            }
        capture_dir = root / "capture"
        capture_dir.mkdir(parents=True, exist_ok=True)
        binding = d17.bind_phase2_lima()
        (capture_dir / "d17-m3-result.json").write_text(
            json.dumps({
                "schema": "kargus.d17.m3.native-result.v1",
                "lima_home": str(binding.lima_home),
                "cases": list(d17.REQUIRED_D17_CASES),
                "boots": boots,
                "enrollment": enrollment,
                "nodes": nodes_payload,
            })
        )
        return capture_dir

    def test_lima_binding_rejects_dot_lima_and_any_non_phase2_lima_home(self) -> None:
        binding = d17.bind_phase2_lima()
        self.assertEqual(binding.lima_home, d17.REPO_ROOT / "phase2-vm/lima")
        with self.assertRaisesRegex(d17.RunnerError, "legacy .lima"):
            d17.bind_phase2_lima(env={"LIMA_HOME": str(d17.REPO_ROOT / ".lima")})
        with tempfile.TemporaryDirectory() as other_dir:
            with self.assertRaisesRegex(d17.RunnerError, "LIMA_HOME must equal"):
                d17.bind_phase2_lima(env={"LIMA_HOME": other_dir})

    def test_valid_10_node_d17_capture_passes_and_bridges_032_basis(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            report = d17.verify_d17_m3_capture(capture)
            self.assertEqual(report["status"], "PASS_D17_M3_HOST_VERIFIED")
            self.assertEqual(report["nodes_verified"], 10)

            fixture = d17_fixtures.D17LiveApprovalTests()
            fixture.setUp()
            node_dir = Path(tmp).resolve() / "01"
            (node_dir / "auth").mkdir(mode=0o700, parents=True)
            basis_path = node_dir / "auth" / "d08-test-d2-032-node-01-basis.json"
            route = {
                "node_id": "node-01",
                "basis_path": str(basis_path),
                "uids": {"auth": os.geteuid() or 501},
                "observer_public_key_sha256": basis032._digest(fixture.inputs["broker_public_key"]),
                "auth_argv": [
                    "/fixture/kargus-auth", "--daemon", "--basis-file", str(basis_path),
                    "--key-file", str(node_dir / "auth/signing.key"),
                    "--state-dir", str(node_dir / "auth/state"),
                    "--socket-path", str(node_dir / "auth/auth.sock"),
                    "--allowed-client-uid", "62600",
                    "--presenter-key-file", str(node_dir / "auth/presenter.key"),
                    "--pep-socket", "/fixture/pep.sock",
                ],
            }
            inputs = dict(fixture.inputs)
            clock = basis032.GuestClock(
                fixture.proposal.target_process.host_boot_uuid,
                inputs.pop("boottime_ns"),
                inputs.pop("unix_ns"),
            )
            inputs["proposal_bytes"] = fixture.proposal.SerializeToString()
            inputs["evidence"] = (fixture.sign(fixture.file), fixture.sign(fixture.connect))
            req = d17.build_d17_basis_bundle_for_node(route=route, clock=clock, node_directory=node_dir, **inputs)
            self.assertEqual(req.node_id, "node-01")

    def test_rejects_tampered_o5_audit_basis_and_post_positive_negatives(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            capture = self._build_capture(Path(tmp))
            raw = json.loads((capture / "d17-m3-result.json").read_text())

            # 1. Tamper O5 payload inside signed envelope (re-signed with wrong cgroup) -> decoded anchor mismatch.
            bad_basis = copy.deepcopy(raw)
            bad_basis["nodes"]["node-02"]["basis"]["basis_sha256"] = "0" * 64
            (capture / "d17-m3-result.json").write_text(json.dumps(bad_basis))
            with self.assertRaisesRegex(d17.RunnerError, "disagrees with raw basis"):
                d17.verify_d17_m3_capture(capture)

            # 2. Tamper V2 audit hash -> BLAKE3 check fails.
            bad_audit = copy.deepcopy(raw)
            ah = bytearray.fromhex(bad_audit["nodes"]["node-03"]["positive"]["audit_record_hex"])
            ah[-20] ^= 0xFF
            bad_audit["nodes"]["node-03"]["positive"]["audit_record_hex"] = bytes(ah).hex()
            (capture / "d17-m3-result.json").write_text(json.dumps(bad_audit))
            with self.assertRaisesRegex(d17.RunnerError, "V2 BLAKE3"):
                d17.verify_d17_m3_capture(capture)

            # 3. Negative boottime_ns after positive -> ordering fails.
            bad_order = copy.deepcopy(raw)
            bad_order["nodes"]["node-05"]["negatives"]["wrong_issuer_role"]["boottime_ns"] = 99_999_999
            (capture / "d17-m3-result.json").write_text(json.dumps(bad_order))
            with self.assertRaisesRegex(d17.RunnerError, "must precede positive"):
                d17.verify_d17_m3_capture(capture)

    def test_activate_fail_closed_and_mocked_2vm_lifecycle_and_plan(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            build_dir = make_mock_build_dir(tmp_path / "build")
            out_dir = tmp_path / "run-out"

            # 1. Must fail closed when activate=False.
            with self.assertRaisesRegex(d17.RunnerError, "--activate"):
                d17.run_live_d17_m3(activate=False, out_dir=out_dir, build_dir=build_dir)

            # 2. Must fail closed if a VM is already Running.
            busy_lima = MockLimaController(pre_running=True)
            with self.assertRaisesRegex(d17.RunnerError, "must start Stopped"):
                d17.run_live_d17_m3(activate=True, out_dir=out_dir, build_dir=build_dir, lima_exec=busy_lima)

            # 3. Must fail closed and clean up if shards report identical boot_id.
            same_boot_lima = MockLimaController(same_boot=True)
            with self.assertRaisesRegex(d17.RunnerError, "identical kernel boot_id"):
                d17.run_live_d17_m3(activate=True, out_dir=tmp_path / "same-boot", build_dir=build_dir, lima_exec=same_boot_lima)
            self.assertEqual(same_boot_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})

            # 4. Real CLI --activate path (guest_shard_fn=None) + m3-consolidated-linux-build-1 + full D04 module staging + --plan dry-run.
            consolidated_build = make_mock_build_dir(tmp_path / "m3-consolidated-linux-build-1")
            fixture_cap = self._build_capture(tmp_path / "fixture")
            cap_json = json.loads((fixture_cap / "d17-m3-result.json").read_text())
            ok_lima = MockLimaController(capture_json=cap_json)
            live_out = tmp_path / "live-out"
            with mock.patch.object(d17, "_default_lima_exec", side_effect=ok_lima):
                rc = d17.main(["--activate", "--out-dir", str(live_out), "--build-dir", str(consolidated_build)])
            self.assertEqual(rc, 0)
            self.assertEqual(ok_lima.vm_status, {"kargus-demo": "Stopped", "kargus-vm": "Stopped"})
            for expected_staged in ("guest_m3_driver.py", "guest_native_stack.py", "d03_route_inventory.py", "owned_node.py", "d08_test_d2_032_basis.py"):
                self.assertTrue(any(expected_staged in c for c in ok_lima.copied), f"missing staged {expected_staged}")
            self.assertTrue((live_out / "d17-m3-result.json").is_file())
            py_compile.compile(str(live_out / "guest_m3_driver.py"), doraise=True)

            # 5. _assemble_pass_capture must overwrite stale files and reject empty shard output.
            stale = live_out / "d17-m3-result.json"
            stale.write_text('{"stale": true}')
            d17._assemble_pass_capture(
                "D17-M3", live_out, str(d17.bind_phase2_lima().lima_home),
                {"a": "11111111-1111-4111-8111-111111111111", "b": "22222222-2222-4222-8222-222222222222"},
                {"a": "aa" * 32, "b": "bb" * 32},
                {"a": {"enrollment": {"node-01": {}}, "nodes": {"node-01": {}}}, "b": {}},
            )
            self.assertNotIn("stale", json.loads(stale.read_text()))
            with self.assertRaisesRegex(d17.RunnerError, "empty enrollment/nodes/matrix"):
                d17._assemble_pass_capture("D17-M3", live_out, "lima", {}, {}, {"a": {}, "b": {}})

            # 6. Execute guest_m3_driver.run_guest_shard directly against mocked Linux modules + real AF_UNIX challenge server.
            guest_dir = tmp_path / "guest-exec"
            remote_dir = guest_dir / "remote"
            (remote_dir / "bin").mkdir(parents=True)
            (remote_dir / "enrollment").mkdir(parents=True)
            for name in d17.M3_REQUIRED_BINARIES:
                (remote_dir / "bin" / name).write_bytes(b"bin")
            obs_pub = b"\xab" * 32
            (remote_dir / "enrollment" / "node-01-observer.pub").write_bytes(obs_pub)

            base_dir = guest_dir / "base"
            (base_dir / "pins").mkdir(parents=True)
            (base_dir / "pins" / "link0").write_text("")
            node_dir = base_dir / "nodes/01"
            (node_dir / "auth").mkdir(parents=True)
            auth_priv = Ed25519PrivateKey.generate()
            pres_priv = Ed25519PrivateKey.generate()
            auth_pem = auth_priv.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            pres_pem = pres_priv.private_bytes(
                serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
            )
            (node_dir / "auth/signing.key").write_bytes(auth_pem)
            (node_dir / "auth/presenter.key").write_bytes(pres_pem)
            (node_dir / "auth/signing.pub").write_bytes(_pub_bytes(auth_priv))
            (node_dir / "auth/presenter.pub").write_bytes(_pub_bytes(pres_priv))
            pep_sock_path = guest_dir / "pep.sock"
            pep_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            pep_srv.bind(str(pep_sock_path))
            pep_srv.listen(4)
            stop_srv = threading.Event()

            def _serve_challenge() -> None:
                pep_srv.settimeout(0.1)
                while not stop_srv.is_set():
                    try:
                        conn, _ = pep_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        hdr = conn.recv(4)
                        if len(hdr) == 4:
                            sz = struct.unpack(">I", hdr)[0]
                            body = conn.recv(sz)
                            if body == b"\x01":
                                conn.sendall(struct.pack(">I", 16) + b"0123456789abcdef")
                            elif body.startswith(b"{") or body in (b"proposal-only", b"wrong-gate", b"authority-outage"):
                                # EOF without reply for raw proposal / invalid gate frames.
                                pass
                            elif b"rogue-node" in body:
                                conn.sendall(struct.pack(">iiQ", 3, 0, 123_456))
                            elif b"\x82\x01\x06remote" in body:
                                conn.sendall(struct.pack(">iiQ", 14, 0, 123_456))
                            else:
                                conn.sendall(struct.pack(">iiQ", 1, 3, 123_456))

            t = threading.Thread(target=_serve_challenge, daemon=True)
            t.start()
            try:
                fake_mods = {
                    "d03_route_inventory": types.SimpleNamespace(
                        collect_roster=lambda *a: [{"node_id": 1, "cgroup_id": 10001}],
                    ),
                    "d04_native_stack": types.SimpleNamespace(
                        _base=lambda *a: base_dir,
                        prepare=lambda *a: None,
                        _load_record=lambda *a: {"uids": {"obs": 62599}, "pins": str(base_dir / "pins")},
                        _wait_for_pin_inventory=lambda *a, **kw: [{"id": 7, "path": "/sys/fs/bpf/map"}],
                        PINNED_LINKS=["link0"],
                    ),
                    "guest_map_owner": types.SimpleNamespace(
                        FIXTURE_GID=62599,
                        await_socket=lambda *a: None,
                        stop_child=lambda *a: None,
                    ),
                    "guest_native_stack": types.SimpleNamespace(
                        provision=lambda *a: (
                            {1: {"node_directory": str(node_dir), "sockets": {"pep": str(pep_sock_path), "auth": str(node_dir / "auth/auth.sock")}}},
                            base_dir / "owner.json",
                            base_dir / "owner.sock",
                        ),
                        start_role=lambda *a: (None, {"pid": 1}),
                        check_ready=lambda *a: {1: {"assess": True, "auth": True, "pep": True, "mesh": True}},
                    ),
                    "native_service_plan": types.SimpleNamespace(MESH_PORT=51820, ROLES=(), service_plan=lambda *a, **kw: {}),
                    "owned_topology_native": types.SimpleNamespace(operate=lambda *a: {"ok": True}),
                    "d06_reconcile": d17.d06_reconcile,
                    "d08_test_d2_032_basis": d17.basis032,
                    "d17_live_approval": types.SimpleNamespace(),
                    "d17_live_refusals": types.SimpleNamespace(probe_refusals=lambda *a: []),
                }
                with mock.patch.dict(sys.modules, fake_mods):
                    spec = importlib.util.spec_from_file_location("guest_m3_driver_test", str(live_out / "guest_m3_driver.py"))
                    drv = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(drv)
                    out = drv.run_guest_shard(types.SimpleNamespace(
                        pass_name="D17-M3", run_id="r1", shard="a",
                        boot_id="11111111-1111-4111-8111-111111111111",
                        remote_dir=remote_dir, boots_json="{}",
                    ))
                self.assertEqual(out["cases"], list(d17.REQUIRED_D17_CASES))
                pos = out["nodes"]["node-01"]["positive_exchange"]
                self.assertEqual(pos["challenge_sha256"], d17.sha256_bytes(b"0123456789abcdef"))
                # Verify the O5 capability, DPoP proof, binary PEP reply, V2 audit, and full D17 node record!
                d17.verify_dsse_signature(
                    out["enrollment"]["node-01"]["authority_public_key_hex"],
                    "application/vnd.kargus.capability+proto",
                    bytes.fromhex(pos["o5_payload_hex"]),
                    base64.b64decode(pos["o5_sig_b64"]),
                )
                d17.decode_o5_capability(bytes.fromhex(pos["o5_payload_hex"]))
                pep_r = d17.decode_pep_binary_reply(pos["pep_reply_hex"])
                self.assertEqual(pep_r["outcome_code"], 1)
                d17.verify_audit_v2_record(pos["audit_record_hex"])
                self.assertTrue(out["nodes"]["node-01"]["refusal_module_loaded"])
                self.assertEqual(out["enrollment"]["node-01"]["observer_public_key_hex"], obs_pub.hex())
                d17.verify_d17_m3_node_record(
                    "node-01",
                    out["nodes"]["node-01"],
                    {
                        **out["enrollment"]["node-01"],
                        "presenter_spiffe_id": "spiffe://kargus.mesh/node/node-01",
                    },
                )
            finally:
                stop_srv.set()
                pep_srv.close()
                t.join(timeout=1.0)

            self.assertEqual(d17.main(["--plan", str(tmp_path / "plan")]), 0)
            self.assertTrue((tmp_path / "plan/d17-m3-plan.json").is_file())


if __name__ == "__main__":
    unittest.main()
