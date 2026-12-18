"""Host fixtures for the D08 pre-AUTH basis lifecycle. No processes are started."""

import dataclasses
import json
import os
from pathlib import Path
import stat
import struct
import tempfile
import unittest
from unittest.mock import patch

from testbed.phase2.guest import d06_reconcile as evidence_codec
from testbed.phase2.guest import d08_test_d2_032_basis as basis
from testbed.phase2.tests import test_d17_live_approval as fixtures


class D08BasisTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.D17LiveApprovalTests.setUpClass()

    def setUp(self):
        fixture = fixtures.D17LiveApprovalTests()
        fixture.setUp()
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        path = Path(self.temp.name).resolve() / "01" / "auth"
        path.mkdir(mode=0o700, parents=True)
        selected = path / "d08-test-d2-032-node-01-basis.json"
        self.route = {
            "node_id": "node-01", "basis_path": str(selected),
            "uids": {"auth": os.geteuid() or 501},
            "observer_public_key_sha256": basis._digest(fixture.inputs["broker_public_key"]),
            "auth_argv": [
                "/fixture/kargus-auth", "--daemon", "--basis-file", str(selected),
                "--key-file", str(path / "signing.key"), "--state-dir", str(path / "state"),
                "--socket-path", str(path / "auth.sock"), "--allowed-client-uid", "62600",
                "--presenter-key-file", str(path / "presenter.key"), "--pep-socket", "/fixture/pep.sock",
            ],
        }
        self.capture = dict(fixture.inputs)
        self.clock = basis.GuestClock(
            fixture.proposal.target_process.host_boot_uuid,
            self.capture.pop("boottime_ns"), self.capture.pop("unix_ns"),
        )
        self.capture["proposal_bytes"] = fixture.proposal.SerializeToString()
        self.capture["evidence"] = (fixture.sign(fixture.file), fixture.sign(fixture.connect))
        self.capture["node_directory"] = path.parent
        header = bytearray(64)
        header[:8] = b"\x7fELF\x02\x01\x01\x00"
        struct.pack_into("<HHI", header, 16, 3, 183, 1)
        struct.pack_into("<H", header, 52, 64)
        self.encoder_pin = basis._digest(header)
        self.checks = dict(proposal_type=fixture.proposal_type, clock=self.clock,
                           **self.artifact_receipt(bytes(header)))

    def artifact_receipt(self, artifact):
        manifest_bytes = json.dumps({
            "schema": "kargus.d08.basis-encoder.v1", "binary": "d17_prepare_basis",
            "target": "aarch64-unknown-linux-gnu", "sha256": basis._digest(artifact),
            "bytes": len(artifact), "source_archive_sha256": "1" * 64,
        }).encode()
        return dict(artifact=artifact, manifest_bytes=manifest_bytes, manifest_sha256=basis._digest(manifest_bytes))

    def prepare(self):
        return basis.prepare_basis(self.route, self.clock, **self.capture)

    def simulated_encoder_output(self, request):
        # Compare the structural bindings only. The real Linux helper is a separate check.
        output = json.loads(request.encoder_input)
        proposal = self.capture["proposal_type"].FromString(self.capture["proposal_bytes"])
        output["approved_proposal_hex"] = proposal.SerializeToString(deterministic=True).hex()
        output["certificate"]["certificate_hash"] = proposal.consequence_certificate_hash
        output["certificate"]["supporting_evidence_digest"] = "blake3:" + "2" * 64
        return output

    def test_prepares_exact_original_proposal_and_signed_frames(self):
        request = self.prepare()
        bundle = json.loads(request.encoder_input)
        self.assertEqual(request.node_id, "node-01")
        self.assertEqual(bytes.fromhex(bundle["approved_proposal_hex"]), self.capture["proposal_bytes"])
        self.assertEqual(bundle["evidence_hex"], [raw.hex() for _, raw in self.capture["evidence"]])
        basis.check_encoder_output(request, json.dumps(self.simulated_encoder_output(request)).encode(),
                                   **self.checks)

    def test_rejects_cross_node_route_cross_boot_or_wrong_observer_pin(self):
        for change, error in (
            ({"node_id": "node-02"}, "selected D08 node"),
            ({"observer_public_key_sha256": "0" * 64}, "frozen observer pin"),
            ({"auth_argv": self.route["auth_argv"][0:2] + self.route["auth_argv"][4:]}, "already be routed"),
        ):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, error):
                basis.prepare_basis({**self.route, **change}, self.clock, **self.capture)
        other = dataclasses.replace(self.clock, boot_id="22222222-2222-4222-8222-222222222222")
        with self.assertRaisesRegex(ValueError, "guest boot"):
            basis.prepare_basis(self.route, other, **self.capture)
        with self.assertRaisesRegex(ValueError, "selected D08 node"):
            basis.prepare_basis(self.route, self.clock, **{**self.capture, "node_directory": "/outside/01"})

    def test_rejects_unpinned_encoder_or_altered_output_and_duplicate_keys(self):
        request = self.prepare()
        output = self.simulated_encoder_output(request)
        raw = json.dumps(output).encode()
        with self.assertRaisesRegex(ValueError, "independent pin"):
            basis.check_encoder_output(request, raw, **{**self.checks, "manifest_sha256": "3" * 64})
        with self.assertRaisesRegex(ValueError, "frozen manifest"):
            basis.check_encoder_output(request, raw, **{**self.checks, "artifact": self.checks["artifact"] + b"\x00"})
        wrong_machine = bytearray(self.checks["artifact"])
        struct.pack_into("<H", wrong_machine, 18, 62)
        with self.assertRaisesRegex(ValueError, "ARM64 ELF"):
            basis.check_encoder_output(request, raw, **{**self.checks, **self.artifact_receipt(bytes(wrong_machine))})
        for field, value in (("lease_duration_ms", 101), ("evidence_hex", list(reversed(output["evidence_hex"])))):
            with self.subTest(field=field), self.assertRaisesRegex(ValueError, "encoder altered"):
                basis.check_encoder_output(request, json.dumps({**output, field: value}).encode(), **self.checks)
        with self.assertRaisesRegex(ValueError, "duplicate"):
            basis.check_encoder_output(request, b'{"schema":"x",' + raw[1:], **self.checks)

    def test_rejects_clock_skew_and_expiry_before_publication(self):
        request = self.prepare()
        raw = json.dumps(self.simulated_encoder_output(request)).encode()
        cases = (
            (dataclasses.replace(self.clock, unix_ns=self.clock.unix_ns + 150_000_000), "inconsistent"),
            (dataclasses.replace(self.clock, boottime_ns=self.clock.boottime_ns + 400_000_000,
                                 unix_ns=self.clock.unix_ns + 400_000_000), "cannot cover the lease"),
        )
        for clock, message in cases:
            with self.subTest(clock=clock), self.assertRaisesRegex(ValueError, message):
                basis.check_encoder_output(request, raw, **{**self.checks, "clock": clock})
        self.assertFalse(request.path.exists())

    def test_refuses_unprotected_ancestor(self):
        request = self.prepare()
        path = request.path.parent.parent
        path.chmod(0o777)
        with self.assertRaisesRegex(PermissionError, "unprotected ancestor"):
            basis._check_ancestors(request.path, request.auth_uid)

    @unittest.skipIf(os.geteuid() == 0, "the publication seam requires a non-root AUTH UID")
    def test_publishes_private_exact_bytes_once_with_no_overwrite(self):
        request = self.prepare()
        raw = json.dumps(self.simulated_encoder_output(request)).encode()
        # The host test's system temporary directory is intentionally world writable.
        # The ancestor check is exercised separately. File I/O below is real.
        with patch.object(basis, "_check_ancestors") as ancestors:
            receipt = basis.publish_basis(request, raw, **self.checks)
            ancestors.assert_called_once_with(request.path, request.auth_uid)
            self.assertEqual(receipt["basis_sha256"], basis._digest(raw))
            self.assertEqual(receipt["encoder_input_sha256"], basis._digest(request.encoder_input))
            self.assertEqual(receipt["encoder_sha256"], self.encoder_pin)
            self.assertEqual(receipt["boot_id"], self.clock.boot_id)
            self.assertEqual(request.path.read_bytes(), raw)
            self.assertEqual(stat.S_IMODE(request.path.stat().st_mode), 0o600)
            self.assertEqual(request.path.stat().st_nlink, 1)
            with self.assertRaises(FileExistsError):
                basis.publish_basis(request, raw, **self.checks)
            self.assertEqual(list(request.path.parent.iterdir()), [request.path])

    def test_ordinary_assessor_to_basis_wiring_enforces_pre_auth_order(self):
        assess_route = {
            **self.route,
            "assess_argv": [
                "/fixture/kargus-assess", "--daemon",
                "--ipc-socket", str(Path(self.temp.name).resolve() / "01/assess/obs.sock"),
                "--allowed-peer-uid", "62604",
                "--evidence-key-file", "/fixture/observer.pub",
                "--local-ipc-version", "1",
                "--proposal-socket", str(Path(self.temp.name).resolve() / "01/auth/auth.sock"),
                "--incident-projection-trace",
            ],
        }
        model_path = Path(self.temp.name).resolve() / "01/assess/model.txt"
        relay_sock = Path(self.temp.name).resolve() / "01/assess/relay.sock"
        controlled = basis.prepare_assessor_controlled_route(
            assess_route, model_path=model_path, relay_socket=relay_sock,
        )
        self.assertTrue(controlled["auth_must_remain_stopped"])
        self.assertIn("--controlled-live-model", controlled["assess_argv"])
        idx = controlled["assess_argv"].index("--proposal-socket")
        self.assertEqual(controlled["assess_argv"][idx + 1], str(relay_sock))

        # Refuses if AUTH already started.
        with self.assertRaisesRegex(ValueError, "must not start"):
            basis.prepare_assessor_controlled_route(
                {**assess_route, "auth_process": {"pid": 1234}},
                model_path=model_path, relay_socket=relay_sock,
            )

        # Extract basis inputs directly from ordinary assessor producer/receipts + O4 proposal.
        producer_records = [row for row, _ in self.capture["evidence"]]
        signer_id = evidence_codec.blake3(self.capture["broker_public_key"])[:16].hex()
        receipts = {}
        for row, original in self.capture["evidence"]:
            canonical = evidence_codec._record_object(json.dumps(row), 1)
            event, _ = evidence_codec._decode_event(
                canonical, 1, self.capture["broker_public_key"], signer_id, self.capture["messages"],
            )
            receipts[event["event_id"]] = (
                signer_id, evidence_codec.blake3(original).hex(), len(original), "admitted",
            )
        req = basis.extract_basis_inputs_from_assessor_capture(
            assess_route,
            self.clock,
            node_directory=self.capture["node_directory"],
            producer_records=producer_records,
            receiver_receipts=receipts,
            proposal_bytes=self.capture["proposal_bytes"],
            proposal_type=self.capture["proposal_type"],
            model_bytes=self.capture["model_bytes"],
            parent_anchor=self.capture["parent_anchor"],
            child_anchor=self.capture["child_anchor"],
            cgroup_path=self.capture["cgroup_path"],
            marker_path=self.capture["marker_path"],
            ack_port=self.capture["ack_port"],
            witness_id=self.capture["witness_id"],
            ack=self.capture["ack"],
            broker_public_key=self.capture["broker_public_key"],
            messages=self.capture["messages"],
        )
        self.assertEqual(req.node_id, "node-01")
        with self.assertRaisesRegex(ValueError, "custody differs"):
            bad_receipts = dict(receipts)
            first_id = next(iter(bad_receipts))
            bad_receipts[first_id] = (signer_id, "0" * 64, 1, "admitted")
            basis.extract_basis_inputs_from_assessor_capture(
                assess_route, self.clock,
                node_directory=self.capture["node_directory"],
                producer_records=producer_records,
                receiver_receipts=bad_receipts,
                proposal_bytes=self.capture["proposal_bytes"],
                proposal_type=self.capture["proposal_type"],
                model_bytes=self.capture["model_bytes"],
                parent_anchor=self.capture["parent_anchor"],
                child_anchor=self.capture["child_anchor"],
                cgroup_path=self.capture["cgroup_path"],
                marker_path=self.capture["marker_path"],
                ack_port=self.capture["ack_port"],
                witness_id=self.capture["witness_id"],
                ack=self.capture["ack"],
                broker_public_key=self.capture["broker_public_key"],
                messages=self.capture["messages"],
            )


if __name__ == "__main__":
    unittest.main()
