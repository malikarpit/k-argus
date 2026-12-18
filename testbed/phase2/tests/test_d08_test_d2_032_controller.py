# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""Host-only contract tests for the D08/M3 TEST-D2-032 controller seam."""

import copy
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from testbed.phase2.guest import d06_reconcile
from testbed.phase2.guest import d08_test_d2_032_controller as controller


def _varint(value):
    output = bytearray()
    while value > 0x7F:
        output.append((value & 0x7F) | 0x80)
        value >>= 7
    output.append(value)
    return bytes(output)


def _v(field, value):
    return _varint(field << 3) + _varint(value)


def _b(field, value):
    return _varint((field << 3) | 2) + _varint(len(value)) + value


def fixture_plans():
    plans = {}
    for index, node in enumerate(controller.NODES, 1):
        root = f"/opt/kargus-demo/d08-run/nodes/{index:02d}"
        auth_dir = f"{root}/auth"
        uids = {"assess": 62600 + (index - 1) * 5,
                "auth": 62601 + (index - 1) * 5,
                "pep": 62602 + (index - 1) * 5,
                "mesh": 62603 + (index - 1) * 5,
                "obs": 62604 + (index - 1) * 5}
        plans[node] = {
            "node_id": node,
            "node_directory": root,
            "uids": uids,
            "observer_public": f"/opt/kargus-demo/d08-run/enrollment/{node}-observer.pub",
            "sockets": {"auth": f"{auth_dir}/auth.sock", "pep": f"{root}/pep/pep.sock"},
            "argv": {
                "assess": ["kargus-assess", "--daemon", "--ipc-socket", f"{root}/assess/assess.sock",
                           "--allowed-peer-uid", str(uids["obs"]), "--evidence-key-file",
                           f"/opt/kargus-demo/d08-run/enrollment/{node}-observer.pub",
                           "--proposal-socket", f"{auth_dir}/auth.sock"],
                "auth": ["/opt/kargus-demo/bin/kargus-auth", "--daemon", "--socket-path", f"{auth_dir}/auth.sock",
                         "--state-dir", f"{auth_dir}/state", "--key-file", f"{auth_dir}/signing.key",
                         "--allowed-client-uid", str(uids["assess"]), "--presenter-id",
                         f"spiffe://kargus.mesh/node/{node}",
                         "--presenter-key-file", f"{auth_dir}/presenter.key", "--pep-socket",
                         f"{root}/pep/pep.sock"],
                "pep": ["/opt/kargus-demo/bin/kargus-pep", "--daemon", "--node-mode", "--owner-socket", f"{root}/owner.sock",
                        "--socket-path", f"{root}/pep/pep.sock", "--allowed-client-uid", str(uids["auth"])],
            },
        }
    return plans


def frozen_inputs():
    observer_hashes = {node: ("a" if int(node[-2:]) <= 5 else "b") * 64
                       for node in controller.NODES}
    authority_hashes = {node: f"{index:02x}" * 32
                        for index, node in enumerate(controller.NODES, 1)}
    owners = {node: 62602 + (index - 1) * 5 for index, node in enumerate(controller.NODES, 1)}
    modes = {node: 0o660 for node in controller.NODES}
    return observer_hashes, authority_hashes, owners, modes


def frozen_auth_gids():
    return {node: 62600 for node in controller.NODES}


def frozen_pep_gids():
    return {node: 62600 for node in controller.NODES}


def frozen_pep_pids():
    return {node: 9000 + index for index, node in enumerate(controller.NODES, 1)}


def frozen_pep_socket_groups():
    return frozen_pep_gids()


def make_candidate(directory: Path, node_id="node-01", payload_override=None, legacy_fence=False):
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)
    public_path = directory / "observer.pub"
    public_path.write_bytes(public_key)
    public_path.chmod(0o600)
    payload_type = b"application/vnd.kargus.capability+proto"
    anchor = (_b(1, b"123e4567-e89b-12d3-a456-426614174000") + _b(2, b"1001") +
              _v(3, 1_000_000) + _v(4, 2001) + _v(5, 4_026_531_840))
    bounds = _v(1, 1000) + _v(3, 1)
    epochs = _v(1, 1) + _v(2, 1)
    validity = _v(1, 1_700_000_000_000_000_000) + _v(2, 1_700_000_005_000_000_000)
    clock = (_v(1, 1_700_000_000_000_000_000) + _v(2, 1) +
             _b(4, b"123e4567-e89b-12d3-a456-426614174000") + _v(5, 1))
    challenge = _b(1, b"x" * 16) + _v(2, 1_000_000) + _v(3, 1000)
    suffix = node_id[-2:]
    payload = b"".join((
        _b(1, f"123e4567-e89b-12d3-a456-4266141740{suffix}".encode()),
        _b(2, f"authority-{node_id}".encode()),
        _b(3, f"spiffe://kargus.mesh/node/{node_id}".encode()),
        _b(4, b"p" * 32), _b(5, anchor), _v(6, 1), _b(7, b"d" * 32),
        _b(8, bounds), _b(9, b"sha256:" + b"a" * 64), _b(10, epochs),
        _b(11, validity), _v(12, 1),
        _b(13, f"123e4567-e89b-12d3-a456-42661417{int(suffix):04x}".encode()),
        _v(14, 1), _b(15, f"undo-{node_id}".encode()), _b(18, clock),
        _v(19, 1), _b(20, challenge), _v(21, 7), _v(22, 6), _v(23, 1),
        *(() if legacy_fence else (_v(24, 1),)),
    ))
    if payload_override is not None:
        payload = payload_override
    signature = private_key.sign(d06_reconcile.dsse_pae(payload_type, payload))
    key_id = d06_reconcile.blake3(public_key)[:16].hex().encode()
    signature_entry = _b(1, key_id) + _b(2, signature)
    envelope = _b(1, payload_type) + _b(2, payload) + _b(3, signature_entry)
    return envelope, public_path, hashlib.sha256(public_key).hexdigest()


def make_fake_proc(route, directory: Path, pid=4321):
    directory.mkdir(parents=True, exist_ok=True)
    executable = directory / "kargus-auth"
    executable.write_bytes(b"synthetic executable for /proc identity test\n")
    executable.chmod(0o755)
    route = dict(route)
    route["auth_binary"] = str(executable)
    route["auth_argv"] = [str(executable), *route["auth_argv"][1:]]
    root = directory / "proc"
    process = root / str(pid)
    process.mkdir(parents=True)
    (process / "stat").write_text(f"{pid} (kargus-auth) S " + "0 " * 18 + "789\n")
    auth_uid = route["uids"]["auth"]
    (process / "status").write_text(
        f"Uid:\t{auth_uid}\t{auth_uid}\t{auth_uid}\t{auth_uid}\n"
        f"Gid:\t{route['auth_gid']}\t{route['auth_gid']}\t{route['auth_gid']}\t{route['auth_gid']}\n"
        "CapEff:\t0000000000000000\n")
    (process / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in route["auth_argv"]) + b"\0")
    (process / "exe").symlink_to(executable)
    return route, root, pid


def make_fake_pep_proc(route, proc_root: Path):
    pid = route["pep_expected_pid"]
    executable = proc_root.parent / "kargus-pep"
    executable.write_bytes(b"synthetic executable for PEP identity test\n")
    executable.chmod(0o755)
    route = dict(route)
    route["pep_binary"] = str(executable)
    route["pep_argv"] = [str(executable), *route["pep_argv"][1:]]
    process = proc_root / str(pid)
    process.mkdir(parents=True)
    (process / "stat").write_text(f"{pid} (kargus-pep) S " + "0 " * 18 + f"{700 + pid}\n")
    pep_uid = route["uids"]["pep"]
    pep_gid = route["pep_gid"]
    (process / "status").write_text(
        f"Uid:\t{pep_uid}\t{pep_uid}\t{pep_uid}\t{pep_uid}\n"
        f"Gid:\t{pep_gid}\t{pep_gid}\t{pep_gid}\t{pep_gid}\n"
        "CapEff:\t0000000000000000\n")
    (process / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in route["pep_argv"]) + b"\0")
    (process / "exe").symlink_to(executable)
    return controller.bind_live_pep_process(route, proc_root)


def make_fake_transient_proc(route, proc_root: Path, pid, argv, supplementary_groups, start_ticks=789):
    process = proc_root / str(pid)
    process.mkdir(parents=True)
    (process / "stat").write_text(f"{pid} (python3) S " + "0 " * 18 + f"{start_ticks}\n")
    auth_uid = route["uids"]["auth"]
    auth_gid = route["auth_gid"]
    (process / "status").write_text(
        f"Uid:\t{auth_uid}\t{auth_uid}\t{auth_uid}\t{auth_uid}\n"
        f"Gid:\t{auth_gid}\t{auth_gid}\t{auth_gid}\t{auth_gid}\n"
        f"Groups:\t{' '.join(str(group) for group in supplementary_groups)}\n"
        "CapEff:\t0000000000000000\n"
        "NoNewPrivs:\t1\n")
    (process / "cmdline").write_bytes(b"\0".join(arg.encode() for arg in argv) + b"\0")
    (process / "exe").symlink_to(sys.executable)
    (process / "ns").mkdir()
    (process / "ns/pid").write_text("private pid namespace\n")
    (proc_root / "self/ns").mkdir(parents=True, exist_ok=True)
    (proc_root / "self/ns/pid").write_text("host pid namespace\n")
    return process


def make_preflight():
    return {
        "schema": controller.PREFLIGHT_SCHEMA,
        "node_id": "node-01",
        "euid": 62601,
        "egid": 62600,
        "effective_capabilities": "0000000000000000",
        "no_new_privs": True,
        "auth_path_access": {name: {"opened": False, "errno": 13}
                             for name in ("signing_key", "presenter_key", "state_directory")},
        "auth_host_process_visible": {name: False for name in ("status", "root", "fd")},
        "pep_socket": {"is_socket": True, "uid": 62602, "gid": 62600, "mode": 0o660,
                       "pep_role_uid": 62602, "pep_role_gid": 62600,
                       "expected_owner_uid": 62602, "expected_group_gid": 62600,
                       "expected_mode": 0o660},
    }


class TestD08TestD2032Controller(unittest.TestCase):
    def setUp(self):
        self.plans = fixture_plans()
        self.frozen = frozen_inputs()
        self.gids = frozen_auth_gids()
        self.pep_gids = frozen_pep_gids()
        self.pep_pids = frozen_pep_pids()
        self.pep_socket_groups = frozen_pep_socket_groups()

    def routes(self, plans=None, frozen=None):
        return controller.build_node_routes(plans or self.plans, self.gids, self.pep_gids,
                                            self.pep_pids, self.pep_socket_groups,
                                            *(frozen or self.frozen))

    def test_builds_ten_node_routes_and_records_observer_key_sharing(self):
        original = copy.deepcopy(self.plans)
        routes = self.routes()
        self.assertEqual(set(routes), set(controller.NODES))
        self.assertEqual(self.plans, original, "route planning must not mutate the D04 plan")
        self.assertEqual(routes["node-01"]["observer_key_groups"][0], list(controller.NODES[:5]))
        self.assertEqual(routes["node-10"]["observer_key_groups"][1], list(controller.NODES[5:]))
        self.assertEqual(routes["node-01"]["authority_public_key_sha256"], self.frozen[1]["node-01"])
        self.assertEqual(routes["node-01"]["auth_argv"][-2:],
                         ["--basis-file", routes["node-01"]["basis_path"]])

    def test_requires_exact_roster_and_correct_role_allowlists(self):
        with self.assertRaises(controller.D08ControllerError):
            self.routes({key: value for key, value in self.plans.items() if key != "node-10"})
        plans = fixture_plans()
        plans["node-03"]["argv"]["pep"][-1] = "62600"
        with self.assertRaisesRegex(controller.D08ControllerError, "PEP client allowlist"):
            self.routes(plans)

    def test_refuses_mismatched_socket_route_or_world_accessible_pep_socket(self):
        plans = fixture_plans()
        plans["node-04"]["argv"]["assess"][-1] = "/tmp/unrelated-auth.sock"
        with self.assertRaisesRegex(controller.D08ControllerError, "socket routes do not agree"):
            self.routes(plans)
        frozen = list(self.frozen)
        frozen[3] = dict(frozen[3], **{"node-04": 0o666})
        with self.assertRaisesRegex(controller.D08ControllerError, "D04 contract"):
            self.routes(frozen=frozen)

    def test_basis_path_is_node_local_and_existing_mismatch_is_refused(self):
        argv = self.plans["node-01"]["argv"]["auth"]
        changed = controller.auth_argv_with_live_basis(argv, "/opt/kargus-demo/d08-run/nodes/01/auth/basis.json")
        self.assertNotIn("--basis-file", argv)
        self.assertEqual(changed[-2:], ["--basis-file", "/opt/kargus-demo/d08-run/nodes/01/auth/basis.json"])
        with self.assertRaisesRegex(controller.D08ControllerError, "AUTH directory"):
            controller.auth_argv_with_live_basis(argv, "/tmp/basis.json")

    def test_live_auth_pid_is_bound_to_executable_uid_capabilities_and_exact_basis_argv(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            route, proc_root, pid = make_fake_proc(routes["node-01"], Path(raw))
            bound = controller.bind_live_auth_process(route, pid, proc_root)
            bound = make_fake_pep_proc(bound, proc_root)
            self.assertEqual(bound["auth_process"]["pid"], pid)
            changed = dict(route)
            changed["auth_argv"] = [*route["auth_argv"], "--unexpected"]
            with self.assertRaises(controller.D08ControllerError):
                controller.bind_live_auth_process(changed, pid, proc_root)
            self.assertEqual(controller.build_isolated_client_argv(
                bound, "kargus-d08-role-a1b2c3d4",
                proc_root=proc_root)[0], "systemd-run")

    def test_transient_probe_isolates_auth_paths_and_passes_paths_only_for_denial_checks(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            route, proc_root, pid = make_fake_proc(routes["node-01"], Path(raw))
            bound = controller.bind_live_auth_process(route, pid, proc_root)
            bound = make_fake_pep_proc(bound, proc_root)
            argv = controller.build_isolated_client_argv(
                bound, "kargus-d08-role-a1b2c3d4",
                proc_root=proc_root)
        joined = "\n".join(argv)
        for value in ("PrivatePIDs=yes", "PrivateMounts=yes", "InaccessiblePaths=", "NoNewPrivileges=yes",
                      "CapabilityBoundingSet=", "RestrictAddressFamilies=AF_UNIX", "--uid=62601",
                      "SupplementaryGroups=62600",
                      "--expected-pep-uid\n62602", "--expected-pep-gid\n62600"):
            self.assertIn(value, joined)
        self.assertIn(routes["node-01"]["auth_directory"], joined)
        self.assertIn(routes["node-01"]["auth_key_path"], argv)
        self.assertNotIn("signing_seed", joined)
        attacked = list(argv)
        attacked[attacked.index(str(controller.MODULE_PATH))] = "/tmp/unreviewed-probe.py"
        with self.assertRaisesRegex(controller.D08ControllerError, "pinned controller script"):
            controller._validate_isolated_client_argv(attacked, bound, proc_root)

    def test_transient_client_process_must_keep_pep_socket_group_and_stable_start_identity(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            route = dict(routes["node-01"])
            # Keep the PEP socket group distinct from AUTH's primary group so
            # this test proves SupplementaryGroups is required.
            route["pep_gid"] = route["pep_socket_group_gid"] = route["auth_gid"] + 1
            route, proc_root, auth_pid = make_fake_proc(route, directory / "proc")
            route = controller.bind_live_auth_process(route, auth_pid, proc_root)
            route = make_fake_pep_proc(route, proc_root)
            argv = controller.build_isolated_client_argv(route, "kargus-d08-role-a1b2c3d4", proc_root)
            process_argv = argv[argv.index("--") + 1:]
            client_pid = 9999
            process = make_fake_transient_proc(route, proc_root, client_pid, process_argv, [route["pep_gid"]])
            self.assertEqual(controller._verify_transient_probe_identity(
                client_pid, process_argv, route, proc_root)["uid"], route["uids"]["auth"])

            (process / "status").write_text(
                f"Uid:\t{route['uids']['auth']}\t{route['uids']['auth']}\t{route['uids']['auth']}\t{route['uids']['auth']}\n"
                f"Gid:\t{route['auth_gid']}\t{route['auth_gid']}\t{route['auth_gid']}\t{route['auth_gid']}\n"
                f"Groups:\t{route['auth_gid']}\n"
                "CapEff:\t0000000000000000\nNoNewPrivs:\t1\n")
            with self.assertRaisesRegex(controller.D08ControllerError, "pinned private-PID AUTH-UID client"):
                controller._verify_transient_probe_identity(client_pid, process_argv, route, proc_root)

            (process / "status").write_text(
                f"Uid:\t{route['uids']['auth']}\t{route['uids']['auth']}\t{route['uids']['auth']}\t{route['uids']['auth']}\n"
                f"Gid:\t{route['auth_gid']}\t{route['auth_gid']}\t{route['auth_gid']}\t{route['auth_gid']}\n"
                f"Groups:\t{route['pep_gid']}\n"
                "CapEff:\t0000000000000000\nNoNewPrivs:\t1\n")
            first_stat = f"{client_pid} (python3) S " + "0 " * 18 + "789\n"
            reused_stat = f"{client_pid} (python3) S " + "0 " * 18 + "790\n"
            real_read = controller._read_proc_file
            stat_reads = iter((first_stat.encode(), reused_stat.encode()))

            def changed_start_stat(path, limit=65_536):
                if Path(path) == process / "stat":
                    return next(stat_reads)
                return real_read(path, limit)

            with patch.object(controller, "_read_proc_file", side_effect=changed_start_stat):
                with self.assertRaisesRegex(controller.D08ControllerError, "pinned private-PID AUTH-UID client"):
                    controller._verify_transient_probe_identity(client_pid, process_argv, route, proc_root)

    def test_preflight_receipt_accepts_only_isolated_private_client(self):
        receipt = make_preflight()
        controller.validate_preflight_receipt(receipt, "node-01", 62601, 62600,
                                              62602, 62600, 62602, 62600, 0o660)
        for changed in (
            {**receipt, "euid": 0},
            {**receipt, "effective_capabilities": "0000000000000001"},
            {**receipt, "no_new_privs": False},
            {**receipt, "auth_path_access": {**receipt["auth_path_access"],
                                               "signing_key": {"opened": True, "errno": None}}},
            {**receipt, "auth_host_process_visible": {**receipt["auth_host_process_visible"], "fd": True}},
            {**receipt, "pep_socket": {**receipt["pep_socket"], "mode": 0o666}},
            {**receipt, "pep_socket": {**receipt["pep_socket"], "gid": 9999}},
        ):
            with self.subTest(changed=changed), self.assertRaises(controller.D08ControllerError):
                controller.validate_preflight_receipt(changed, "node-01", 62601, 62600,
                                                      62602, 62600, 62602, 62600, 0o660)

    def test_candidate_requires_complete_canonical_o5_and_enrolled_observer_signature(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            frame, public_path, digest = make_candidate(Path(raw))
            route = dict(routes["node-01"], observer_public_key_path=str(public_path),
                         observer_public_key_sha256=digest)
            verified = controller.verify_wrong_role_candidate(frame, route)
            self.assertTrue(verified["signature_verified"])
            self.assertEqual(verified["signer_key_id"], d06_reconcile.blake3(public_path.read_bytes())[:16].hex())
            legacy_dir = Path(raw) / "legacy"
            legacy_dir.mkdir()
            legacy, legacy_public, legacy_digest = make_candidate(legacy_dir, legacy_fence=True)
            legacy_route = dict(route, observer_public_key_path=str(legacy_public),
                                observer_public_key_sha256=legacy_digest)
            self.assertTrue(controller.verify_wrong_role_candidate(legacy, legacy_route)["signature_verified"])
            with self.assertRaisesRegex(controller.D08ControllerError, "verify under"):
                controller.verify_wrong_role_candidate(frame[:-1] + bytes([frame[-1] ^ 1]), route)
            malformed_dir = Path(raw) / "malformed"
            malformed_dir.mkdir()
            malformed, _, _ = make_candidate(malformed_dir, payload_override=_v(1, 1))
            with self.assertRaisesRegex(controller.D08ControllerError, "candidate O5 protobuf"):
                controller.verify_wrong_role_candidate(malformed, route)

    def test_reply_decode_is_bounded_and_wrong_role_gate_requires_signature_refusal(self):
        reply_body = struct.pack(">iiQ", 3, 0, 1234)
        result = controller.decode_pep_reply(reply_body)
        self.assertEqual(result["outcome_code"], 3)
        self.assertNotIn("token", result)
        controller._validate_wrong_role_outcome(result)
        with self.assertRaisesRegex(controller.D08ControllerError, "signature check"):
            controller._validate_wrong_role_outcome({"outcome_code": 20})
        with self.assertRaises(controller.D08ControllerError):
            controller.decode_pep_reply(b"short")

    def test_reply_frame_exchange_remains_bounded(self):
        reply_body = struct.pack(">iiQ", 3, 0, 1234)

        class Stream:
            def __init__(self):
                self.sent = b""
                self.pending = struct.pack(">I", len(reply_body)) + reply_body

            def sendall(self, data):
                self.sent += data

            def recv(self, size):
                value, self.pending = self.pending[:size], self.pending[size:]
                return value

        stream = Stream()
        with patch.object(controller, "_socket_peer_credentials", return_value=(9001, 62602, 62600)):
            self.assertEqual(controller.exchange_raw_pep_frame(
                stream, b"candidate", 9001, 62602, 62600)["latency_ns"], 1234)
        self.assertEqual(stream.sent, struct.pack(">I", 9) + b"candidate")
        wrong_peer = Stream()
        with patch.object(controller, "_socket_peer_credentials", return_value=(9002, 62602, 62600)):
            with self.assertRaisesRegex(controller.D08ControllerError, "SO_PEERCRED"):
                controller.exchange_raw_pep_frame(wrong_peer, b"candidate", 9001, 62602, 62600)
        self.assertEqual(wrong_peer.sent, b"")
        with self.assertRaises(controller.D08ControllerError):
            controller.exchange_raw_pep_frame(
                Stream(), b"x" * (controller.MAX_PEP_FRAME + 1), 9001, 62602, 62600)

    def test_transient_peer_verification_yields_only_the_pidfd_pinned_duplicate(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            route, proc_root, auth_pid = make_fake_proc(routes["node-01"], directory / "proc")
            route = controller.bind_live_auth_process(route, auth_pid, proc_root)
            route = make_fake_pep_proc(route, proc_root)
            argv = controller.build_isolated_client_argv(route, "kargus-d08-role-a1b2c3d4", proc_root)
            unit = controller._validate_isolated_client_argv(argv, route, proc_root)
            receipt = {"schema": controller.CONNECTION_SCHEMA, "node_id": "node-01", "peer_pid": 0,
                       "peer_uid": 62602, "peer_gid": 62600, "socket_fd": 7}
            credentials = (route["pep_process"]["pid"], 62602, 62600)
            client, server = socket.socketpair()
            with client, server:
                pidfd_ref = []

                def open_pidfd(_pid, _flags):
                    pidfd_ref.append(os.open(os.devnull, os.O_RDONLY))
                    return pidfd_ref[-1]

                with patch.object(controller, "_systemd_main_pid", return_value=9001), \
                        patch.object(controller.os, "pidfd_open", side_effect=open_pidfd, create=True), \
                        patch.object(controller, "_verify_transient_probe_identity",
                                     return_value={"pid": 9001, "uid": 62601}), \
                        patch.object(controller, "_pidfd_alive", side_effect=(True, True, True)), \
                        patch.object(controller, "_pidfd_getfd",
                                     side_effect=lambda _pidfd, _target_fd: os.dup(client.fileno())) as getfd, \
                        patch.object(controller, "_socket_peer_credentials", return_value=credentials):
                    with controller.verified_transient_pep_connection(
                            receipt, route, unit, argv, 9999999999, proc_root) as (proof, verified):
                        self.assertEqual(proof["pep_pid"], credentials[0])
                        self.assertNotEqual(verified.fileno(), client.fileno())
                        self.assertEqual(getfd.call_args.args, (pidfd_ref[0], receipt["socket_fd"]))
                        self.assertEqual(verified.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE), socket.SOCK_STREAM)

    def test_transient_peer_pid_uid_gid_fd_and_liveness_mismatches_fail_closed(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            route, proc_root, auth_pid = make_fake_proc(routes["node-01"], directory / "proc")
            route = controller.bind_live_auth_process(route, auth_pid, proc_root)
            route = make_fake_pep_proc(route, proc_root)
            argv = controller.build_isolated_client_argv(route, "kargus-d08-role-a1b2c3d4", proc_root)
            unit = controller._validate_isolated_client_argv(argv, route, proc_root)
            base = {"schema": controller.CONNECTION_SCHEMA, "node_id": "node-01", "peer_pid": 0,
                    "peer_uid": 62602, "peer_gid": 62600, "socket_fd": 7}
            expected = (route["pep_process"]["pid"], 62602, 62600)
            for receipt, credentials, alive, fd_result in (
                (dict(base, peer_pid=1), expected, True, "socket"),
                (base, (expected[0] + 1, expected[1], expected[2]), True, "socket"),
                (base, (expected[0], expected[1] + 1, expected[2]), True, "socket"),
                (base, (expected[0], expected[1], expected[2] + 1), True, "socket"),
                (base, expected, False, "socket"),
                (dict(base, socket_fd=2), expected, True, "socket"),
                (base, expected, True, "file"),
            ):
                with self.subTest(receipt=receipt, credentials=credentials, alive=alive):
                    client, server = socket.socketpair()
                    with client, server:
                        def open_pidfd(_pid, _flags):
                            return os.open(os.devnull, os.O_RDONLY)

                        def duplicate_socket(_pidfd, _target_fd):
                            return (os.dup(client.fileno()) if fd_result == "socket"
                                    else os.open(os.devnull, os.O_RDONLY))

                        alive_values = (alive, alive)
                        with patch.object(controller, "_systemd_main_pid", return_value=9001), \
                                patch.object(controller.os, "pidfd_open", side_effect=open_pidfd, create=True), \
                                patch.object(controller, "_verify_transient_probe_identity",
                                             return_value={"pid": 9001}), \
                                patch.object(controller, "_pidfd_alive", side_effect=alive_values), \
                                patch.object(controller, "_pidfd_getfd", side_effect=duplicate_socket) as getfd:
                            if fd_result == "socket":
                                peer_patch = patch.object(controller, "_socket_peer_credentials",
                                                          return_value=credentials)
                            else:
                                peer_patch = patch.object(controller, "_socket_peer_credentials",
                                                          wraps=controller._socket_peer_credentials)
                            with peer_patch:
                                with self.assertRaises(controller.D08ControllerError):
                                    with controller.verified_transient_pep_connection(
                                            receipt, route, unit, argv, 9999999999, proc_root):
                                        self.fail("mismatched transient connection must never be yielded")
                            if alive is False or receipt.get("socket_fd") == 2 or receipt.get("peer_pid") != 0:
                                getfd.assert_not_called()

    def test_transient_unit_mainpid_change_refuses_before_socket_duplication(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            route, proc_root, auth_pid = make_fake_proc(routes["node-01"], directory / "proc")
            route = controller.bind_live_auth_process(route, auth_pid, proc_root)
            route = make_fake_pep_proc(route, proc_root)
            argv = controller.build_isolated_client_argv(route, "kargus-d08-role-a1b2c3d4", proc_root)
            unit = controller._validate_isolated_client_argv(argv, route, proc_root)
            receipt = {"schema": controller.CONNECTION_SCHEMA, "node_id": "node-01", "peer_pid": 0,
                       "peer_uid": 62602, "peer_gid": 62600, "socket_fd": 7}
            pidfd = []

            def open_pidfd(_pid, _flags):
                pidfd.append(os.open(os.devnull, os.O_RDONLY))
                return pidfd[-1]

            with patch.object(controller, "_systemd_main_pid", side_effect=(9001, 9002)), \
                    patch.object(controller.os, "pidfd_open", side_effect=open_pidfd, create=True), \
                    patch.object(controller, "_verify_transient_probe_identity",
                                 return_value={"pid": 9001}), \
                    patch.object(controller, "_pidfd_alive", return_value=True), \
                    patch.object(controller, "_pidfd_getfd") as getfd:
                with self.assertRaisesRegex(controller.D08ControllerError, "changed or exited"):
                    with controller.verified_transient_pep_connection(
                            receipt, route, unit, argv, 9999999999, proc_root):
                        self.fail("changed systemd MainPID must not yield a socket")
            getfd.assert_not_called()

    def test_candidate_stays_host_side_until_pid_proof_then_uses_verified_connection(self):
        routes = self.routes()
        with tempfile.TemporaryDirectory() as raw:
            directory = Path(raw)
            candidate, public_path, digest = make_candidate(directory)
            for proof_ok in (False, True):
                with self.subTest(proof_ok=proof_ok):
                    marker = directory / f"ack-{proof_ok}"
                    child = directory / f"client-{proof_ok}.py"
                    preflight = make_preflight()
                    route, proc_root, auth_pid = make_fake_proc(
                        routes["node-01"], directory / f"proc-{proof_ok}")
                    route = controller.bind_live_auth_process(route, auth_pid, proc_root)
                    route = make_fake_pep_proc(route, proc_root)
                    route["observer_public_key_path"] = str(public_path)
                    route["observer_public_key_sha256"] = digest
                    argv = controller.build_isolated_client_argv(
                        route, "kargus-d08-role-a1b2c3d4", proc_root=proc_root)

                    client, pep_server = socket.socketpair()
                    socket_fd = client.fileno()
                    connection = {"schema": controller.CONNECTION_SCHEMA, "node_id": "node-01", "peer_pid": 0,
                                  "peer_uid": 62602, "peer_gid": 62600, "socket_fd": socket_fd}
                    completion = {"schema": "kargus.d08.test-d2-032.pep-client-result.v1", "node_id": "node-01",
                                  "socket_fd": socket_fd, "peer_pid": 0, "peer_uid": 62602,
                                  "peer_gid": 62600, "complete": True}
                    child.write_text(
                        "import json,socket,sys\n"
                        "fd=int(sys.argv[1])\n"
                        f"print(json.dumps({preflight!r},separators=(',',':')),flush=True)\n"
                        "with socket.socket(fileno=fd) as stream:\n"
                        " connection={" + repr("schema") + ":" + repr(controller.CONNECTION_SCHEMA) + ","
                        + repr("node_id") + ":'node-01'," + repr("peer_pid") + ":0,"
                        + repr("peer_uid") + ":62602," + repr("peer_gid") + ":62600,"
                        + repr("socket_fd") + ":stream.fileno()}\n"
                        " print(json.dumps(connection,separators=(',',':')),flush=True)\n"
                        " ack=sys.stdin.buffer.read(" + str(len(controller.PEP_CONNECTION_ACK)) + ")\n"
                        f" open({str(marker)!r},'wb').write(ack)\n"
                        " done=sys.stdin.buffer.read(" + str(len(controller.PEP_REQUEST_COMPLETE)) + ")\n"
                        " if done != " + repr(controller.PEP_REQUEST_COMPLETE) + ": sys.exit(2)\n"
                        f"print(json.dumps({completion!r},separators=(',',':')),flush=True)\n",
                        encoding="utf-8")
                    actual_popen = controller.subprocess.Popen
                    spawned = {}
                    pidfd_values = []

                    def launch_sandbox(_argv, **kwargs):
                        kwargs["pass_fds"] = (socket_fd,)
                        process = actual_popen([sys.executable, str(child), str(socket_fd)], **kwargs)
                        spawned["pid"] = process.pid
                        return process

                    def open_pidfd(pid, _flags):
                        self.assertEqual(pid, spawned["pid"])
                        pidfd_values.append(os.open(os.devnull, os.O_RDONLY))
                        return pidfd_values[-1]

                    def duplicate_socket(pidfd, target_fd):
                        self.assertEqual(pidfd, pidfd_values[-1])
                        self.assertEqual(target_fd, socket_fd)
                        return os.dup(client.fileno())

                    def systemd_main_pid(_unit_name, _deadline):
                        return spawned["pid"]

                    pep_server.settimeout(1)
                    received = {}

                    def recv_exact(size):
                        data = bytearray()
                        while len(data) < size:
                            part = pep_server.recv(size - len(data))
                            if not part:
                                raise AssertionError("PEP peer closed before the complete frame")
                            data.extend(part)
                        return bytes(data)

                    def respond_to_pep():
                        header = recv_exact(4)
                        size = struct.unpack(">I", header)[0]
                        received["frame"] = recv_exact(size)
                        reply_body = struct.pack(">iiQ", 3, 0, 1234)
                        pep_server.sendall(struct.pack(">I", len(reply_body)) + reply_body)

                    server_thread = None
                    if proof_ok:
                        server_thread = threading.Thread(target=respond_to_pep)
                        server_thread.start()

                    peer_pid = route["pep_process"]["pid"] if proof_ok else route["pep_process"]["pid"] + 1

                    with patch.object(controller, "verify_live_pep_socket",
                                      return_value={"pid": route["pep_process"]["pid"]}), \
                            patch.object(controller.subprocess, "Popen", side_effect=launch_sandbox), \
                            patch.object(controller, "_systemd_main_pid", side_effect=systemd_main_pid), \
                            patch.object(controller.os, "pidfd_open", side_effect=open_pidfd, create=True), \
                            patch.object(controller, "_verify_transient_probe_identity",
                                         side_effect=lambda pid, *_args: {"pid": pid, "start_ticks": 1}), \
                            patch.object(controller, "_pidfd_alive", return_value=True), \
                            patch.object(controller, "_pidfd_getfd", side_effect=duplicate_socket) as getfd, \
                            patch.object(controller, "_socket_peer_credentials",
                                         return_value=(peer_pid, 62602, 62600)):
                        if proof_ok:
                            result = controller.run_isolated_client(argv, candidate, route, proc_root=proc_root)
                            self.assertEqual(result["pep_reply"]["outcome_code"], 3)
                            self.assertEqual(result["candidate_sha256"], hashlib.sha256(candidate).hexdigest())
                            self.assertEqual(result["pep_connection"]["pep_pid"], route["pep_process"]["pid"])
                            self.assertEqual(received["frame"], candidate)
                            self.assertEqual(marker.read_bytes(), controller.PEP_CONNECTION_ACK)
                            getfd.assert_called_once_with(pidfd_values[-1], socket_fd)
                        else:
                            with self.assertRaisesRegex(controller.D08ControllerError, "pinned D04 PEP PID"):
                                controller.run_isolated_client(argv, candidate, route, proc_root=proc_root)
                            self.assertFalse(marker.exists())
                            getfd.assert_called_once_with(pidfd_values[-1], socket_fd)
                            with self.assertRaises(TimeoutError):
                                pep_server.recv(1)

                    if server_thread is not None:
                        server_thread.join(timeout=1)
                        self.assertFalse(server_thread.is_alive())
                    client.close()
                    pep_server.close()


if __name__ == "__main__":
    unittest.main()
