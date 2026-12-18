"""Host-only signed fixture tests for independent D17 controller approval."""

import base64
from pathlib import Path
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

from testbed.phase2.guest import d06_reconcile as codec
from testbed.phase2.guest import d17_live_approval as approval
from testbed.phase2.guest import d17_live_witness as witness


class D17LiveApprovalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.messages = codec.load_messages()
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "proposal.pb"
            subprocess.run(["protoc", "--proto_path=.", "--include_imports",
                            f"--descriptor_set_out={output}",
                            "contracts/protobuf/kargus/v1/proposal.proto"], cwd=codec.ROOT, check=True)
            descriptor = descriptor_pb2.FileDescriptorSet.FromString(output.read_bytes())
        pool = descriptor_pool.DescriptorPool()
        for schema in descriptor.file:
            pool.AddSerializedFile(schema.SerializeToString())
        cls.proposal_type = message_factory.GetMessageClass(
            pool.FindMessageTypeByName("kargus.v1.ActionProposalObject"))

    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        public = self.key.public_key().public_bytes_raw()
        self.signer = codec.blake3(public)[:16].hex()
        boot = "11111111-1111-4111-8111-111111111111"
        anchor = self.messages["kargus.v1.ProcessAnchor"]
        parent = anchor(host_boot_uuid=boot, cgroup_uuid="77", pidfd_birth_nsec=1000000000,
                        host_pid=100, mnt_ns_id=999)
        child = anchor(host_boot_uuid=boot, cgroup_uuid="77", pidfd_birth_nsec=2000000000,
                       host_pid=101, mnt_ns_id=999)
        cgroup = "/system.slice/kargus-d17-test.service"
        marker = "/run/d17/workspace/marker"
        boot_now = 90_000_000_000
        wall_now = 1_800_000_000_000_000_000
        model = witness.model_bytes({"cgroup": {"inode": 77}, "acquired_boottime_ns": boot_now - 20},
                                    parent, child, marker, 23456)
        witness_id = next(line.split("=", 1)[1] for line in model.decode().splitlines()
                          if line.startswith("independent_witness="))
        parent_id = f"proc:v1:{boot}:77:1000000000:100:999"
        child_id = f"proc:v1:{boot}:77:2000000000:101:999"
        members = f"{parent_id}|{child_id}"
        model_version = (
            f"d17-controlled-live-v1;model={approval._digest(model)};"
            f"graph={approval._digest(members.encode())};"
            "basis=blake3:fd68e3d6fd3c364a7c2aacdd004327ea8769298666616a6d50a99564766b088f;"
            f"scope={approval._digest(f'cgroup:77;members={members}'.encode())};"
            f"witness={witness_id};arrivals=0;queue=0;retries=0;service-rps=8;"
            "queue-capacity=2;horizon-ms=500;freeze-ms=100"
        )
        proposal_id = "d17:" + approval._digest(
            f"{model_version};target={child_id};evidence=file1|socket2".encode())[7:]
        self.proposal = self.proposal_type(
            proposal_id=proposal_id, action_type=1, required_target_incarnation=1,
            supporting_evidence_ids=["file1", "socket2"], analytical_model_version=model_version,
            estimated_security_benefit=1.0, proposal_time_ns=boot_now - 1,
            consequence_certificate_hash="blake3:" + "1" * 64)
        self.proposal.target_process.ParseFromString(child.SerializeToString())
        observed = self.messages["kargus.v1.ObservationEvent"]
        self.file = observed(event_id="file1", kernel_sequence=1, syscall_type=3,
                             file={"anchor": child, "file_path": marker})
        self.connect = observed(event_id="socket2", kernel_sequence=2, syscall_type=2,
                                connect={"anchor": child, "family": 2, "remote_ip": "127.0.0.1",
                                         "remote_port": 23456, "protocol": 6})
        for event in (self.file, self.connect):
            event.temporal.event_time_ns = boot_now - 9 + event.kernel_sequence
            event.temporal.observe_time_ns = boot_now - 5
            event.temporal.receive_time_ns = boot_now - 4
            event.temporal.process_time_ns = boot_now - 3
            event.temporal.validity_time_ns = boot_now + 500_000_000
        ack_process = {"host_boot_uuid": boot, "cgroup_id": 77, "cgroup": cgroup, "pid": 101,
                       "parent_pid": 100, "pidfd_alive_at_readback": True, "start_ticks": 200,
                       "mount_namespace": 999, "clock_tick_hz": 100}
        self.inputs = dict(proposal_type=self.proposal_type, broker_public_key=public,
                           messages=self.messages, model_bytes=model, parent_anchor=parent_id,
                           child_anchor=child_id, cgroup_path=cgroup, marker_path=marker,
                           ack_port=23456, witness_id=witness_id, boottime_ns=boot_now, unix_ns=wall_now,
                           ack={"recipe": "incident", "pid": 101, "ppid": 100,
                                "completed": True, "process_witness": ack_process})

    def sign(self, event):
        payload = event.SerializeToString()
        kind = codec.PAYLOAD_TYPE
        signature = self.key.sign(codec.dsse_pae(kind.encode(), payload))
        record = {"payloadType": kind, "payload": base64.b64encode(payload).decode(),
                  "signatures": [{"keyId": self.signer, "sig": base64.b64encode(signature).decode()}]}
        return record, codec.encode_evidence_envelope(kind, payload, self.signer, signature)

    def prepare(self, evidence=None):
        evidence = evidence or (self.sign(self.file), self.sign(self.connect))
        return approval.prepare_approval(proposal_bytes=self.proposal.SerializeToString(),
                                         evidence=evidence, **self.inputs)

    def test_approves_exact_frames_with_signed_expiry_and_fixed_lease(self):
        frames = self.sign(self.file), self.sign(self.connect)
        bundle = self.prepare(frames)
        self.assertEqual(bundle["evidence_hex"], [frame.hex() for _, frame in frames])
        self.assertEqual(bundle["approved_proposal_hex"], self.proposal.SerializeToString().hex())
        self.assertEqual(bundle["lease_duration_ms"], 100)
        self.assertEqual(bundle["certificate"]["valid_until_ns"], self.inputs["unix_ns"] + 500_000_000)

    def test_requires_completed_ack_from_same_incarnation(self):
        ack = self.inputs["ack"]
        ack["completed"] = False
        with self.assertRaisesRegex(ValueError, "completed"):
            self.prepare()
        ack["completed"] = True
        ack["process_witness"]["start_ticks"] += 1
        with self.assertRaisesRegex(ValueError, "birth time"):
            self.prepare()

    def test_rejects_model_change_and_wrong_assessor_commitment(self):
        original = self.inputs["model_bytes"]
        self.inputs["model_bytes"] = original.replace(b"queue=0", b"queue=1")
        with self.assertRaisesRegex(ValueError, "zero-work"):
            self.prepare()
        self.inputs["model_bytes"] = original
        self.proposal.analytical_model_version += ";freeze-ms=100"
        with self.assertRaisesRegex(ValueError, "commitments"):
            self.prepare()

    def test_rejects_changed_frame_off_scope_marker_and_short_validity(self):
        file_record, file_frame = self.sign(self.file)
        with self.assertRaisesRegex(ValueError, "original frame"):
            self.prepare(((file_record, file_frame + b"\x00"), self.sign(self.connect)))
        self.file.file.open_flags = 1
        with self.assertRaisesRegex(ValueError, "controlled marker"):
            self.prepare()
        self.file.file.open_flags = 0
        self.connect.temporal.validity_time_ns = self.inputs["boottime_ns"] + 100_000_000
        with self.assertRaisesRegex(ValueError, "expiry"):
            self.prepare()


if __name__ == "__main__":
    unittest.main()
