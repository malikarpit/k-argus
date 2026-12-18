import base64
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

ROOT = Path(__file__).resolve().parents[3]
SPEC = importlib.util.spec_from_file_location("d06_reconcile", ROOT / "testbed/phase2/guest/d06_reconcile.py")
d06 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(d06)


class D06ReconcileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.messages = d06.load_messages(ROOT)

    def setUp(self):
        self.private = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.public = self.private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        self.key_id = d06.blake3(self.public)[:16].hex()

    def anchor(self, pid=101, birth=1230000000):
        return {"host_boot_uuid": "11111111-1111-4111-8111-111111111111",
                "cgroup_uuid": "77", "pidfd_birth_nsec": birth,
                "host_pid": pid, "mnt_ns_id": 4026531840}

    def event(self, event_id, kind, pid=101, birth=1230000000, seq=1,
              lifecycle_subtype=2, child=None, mmap_case=None):
        cls = self.messages["kargus.v1.ObservationEvent"]
        event = cls(event_id=event_id, syscall_type=kind, kernel_sequence=seq)
        event.temporal.event_time_ns = 1000 + seq
        event.temporal.observe_time_ns = 1100 + seq
        event.temporal.receive_time_ns = 1200 + seq
        event.temporal.process_time_ns = 1300 + seq
        event.temporal.validity_time_ns = 100000 + seq
        event.temporal.clock_dispersion_ns = 1
        if kind == 1:
            event.exec.anchor.CopyFrom(self.message_anchor(self.anchor(pid, birth)))
            event.exec.binary_path = "/usr/bin/python3"
            event.exec.parent_pid = 101 if pid == 102 else 1
        elif kind == 2:
            event.connect.anchor.CopyFrom(self.message_anchor(self.anchor(pid, birth)))
            event.connect.family = 2
            event.connect.remote_ip = "127.0.0.1"
            event.connect.remote_port = 23456
            event.connect.protocol = 6
        elif kind == 3:
            event.file.anchor.CopyFrom(self.message_anchor(self.anchor(pid, birth)))
            event.file.file_path = "/run/kargus/marker"
            event.file.open_flags = 0
        elif kind == 4:
            event.lifecycle.anchor.CopyFrom(self.message_anchor(self.anchor(pid, birth)))
            event.lifecycle.lifecycle_subtype = lifecycle_subtype
            if child is not None:
                event.lifecycle.child_pid = child["pid"]
                event.lifecycle.child_anchor.CopyFrom(
                    self.message_anchor(self.anchor(child["pid"], child["birth"])))
        elif kind == 5:
            event.mmap.anchor.CopyFrom(self.message_anchor(self.anchor(pid, birth)))
            event.mmap.backing_path = "/usr/bin/true" if mmap_case == "file_rx" else "[anonymous]"
            event.mmap.prot = {"file_rx": 5, "anon_rx": 5, "anon_rwx": 7,
                               "anon_rw_filtered": 3}[mmap_case]
            event.mmap.flags = 2 if mmap_case == "file_rx" else 34
            event.mmap.mmap_flags = 0
            event.mmap.len = 4096
        else:
            raise AssertionError(kind)
        return event

    def message_anchor(self, values):
        anchor = self.messages["kargus.v1.ProcessAnchor"]()
        for key, value in values.items():
            setattr(anchor, key, value)
        return anchor

    def signed_line(self, event):
        payload = event.SerializeToString()
        payload_type = d06.PAYLOAD_TYPE
        pae = d06.dsse_pae(payload_type.encode(), payload)
        signature = self.private.sign(pae)
        envelope = {"payloadType": payload_type,
                    "payload": base64.b64encode(payload).decode(),
                    "signatures": [{"keyId": self.key_id,
                                    "sig": base64.b64encode(signature).decode()}]}
        body = d06.encode_evidence_envelope(payload_type, payload, self.key_id, signature)
        receiver = (f"[D06_RECEIPT] event_id={event.event_id} verified_signer_key_id={self.key_id} "
                    f"body_blake3={d06.blake3(body).hex()} frame_bytes={len(body)} outcome=admitted\n")
        return json.dumps(envelope), receiver

    def expected(self):
        return {"schema": "kargus.d06.expected.v1", "recipe": "benign",
                "signer_key_id": self.key_id,
                "guest": {"host_boot_uuid": "11111111-1111-4111-8111-111111111111",
                          "cgroup_id": 77, "clock_tick_hz": 100,
                          "loopback_port": 23456, "marker_path": "/run/kargus/marker",
                          "marker_before_sha256": "a" * 64,
                          "marker_after_sha256": "a" * 64},
                "expected_events": [
                    {"type": "exec", "role": "parent", "count": 1,
                     "binary_path": "/usr/bin/python3"},
                    {"type": "file", "role": "parent", "count": 1,
                     "file_path": "/run/kargus/marker"},
                    {"type": "connect", "role": "parent", "count": 1,
                     "remote_ip": "127.0.0.1", "remote_port": 23456},
                    {"type": "lifecycle", "role": "parent", "count": 1,
                     "lifecycle_subtype": 2}]}

    def write_bundle(self, root, events, mutate=None, stderr=None, recipe="benign", expected_override=None):
        root.mkdir(parents=True, exist_ok=True)
        producer, receipts = zip(*(self.signed_line(e) for e in events))
        if mutate:
            producer, receipts = mutate(list(producer), list(receipts))
        (root / "producer.ndjson").write_text("\n".join(producer) + "\n")
        (root / "receiver.log").write_text("".join(receipts))
        expected = expected_override or self.expected()
        expected["recipe"] = recipe
        if recipe == "incident":
            expected["expected_events"] = [
                {"type": "exec", "role": "parent", "count": 1,
                 "binary_path": "/usr/bin/python3"},
                {"type": "exec", "role": "child", "count": 1,
                 "binary_path": "/usr/bin/python3"},
                {"type": "lifecycle", "role": "parent", "count": 1,
                 "lifecycle_subtype": 1, "child_role": "child"},
                {"type": "lifecycle", "role": "child", "count": 1,
                 "lifecycle_subtype": 2},
                {"type": "lifecycle", "role": "parent", "count": 1,
                 "lifecycle_subtype": 2},
                {"type": "file", "role": "child", "count": 1,
                 "file_path": "/run/kargus/marker"},
                {"type": "connect", "role": "child", "count": 1,
                 "remote_ip": "127.0.0.1", "remote_port": 23456},
            ]
        elif recipe == "coverage":
            expected["expected_events"].extend([
                {"type": "mmap", "role": "parent", "count": 1,
                 "backing_path": "/usr/bin/true", "prot": 5, "flags": 2, "len": 4096},
                {"type": "mmap", "role": "parent", "count": 1,
                 "label": "anon_rx", "backing_path": "[anonymous]", "prot": 5, "flags": 34, "len": 4096},
                {"type": "mmap", "role": "parent", "count": 1,
                 "label": "anon_rwx", "backing_path": "[anonymous]", "prot": 7, "flags": 34, "len": 4096},
                {"type": "mmap", "role": "parent", "count": 0,
                 "label": "anon_rw_filtered", "backing_path": "[anonymous]", "prot": 3, "flags": 34, "len": 4096},
            ])
        (root / "expected.json").write_text(json.dumps(expected))
        witness = {"pid": 101, "parent_pid": 1, "start_ticks": 123,
                   "mount_namespace": 4026531840,
                   "host_boot_uuid": expected["guest"]["host_boot_uuid"],
                   "cgroup_id": 77, "clock_tick_hz": 100}
        child_witness = {"pid": 102, "parent_pid": 101, "start_ticks": 124,
                         "mount_namespace": 4026531840,
                         "host_boot_uuid": expected["guest"]["host_boot_uuid"],
                         "cgroup_id": 77, "clock_tick_hz": 100}
        peer_witness = child_witness if recipe == "incident" else witness
        peer_pid = peer_witness["pid"]
        peer_ppid = peer_witness["parent_pid"]
        workload = {"recipe": recipe, "marker_bytes_read": 1,
                    "sink": "ACKNOWLEDGED"}
        if recipe == "incident":
            workload = {"recipe": recipe, "child_exit": 0,
                        "child_output": json.dumps({"marker_bytes_read": 1,
                                                    "sink": "ACKNOWLEDGED"})}
        elif recipe == "coverage":
            workload["mmap_facts"] = [
                {"case": "file_rx", "mapped": True},
                {"case": "anon_rx", "mapped": True},
                {"case": "anon_rwx", "mapped": True},
                {"case": "anon_rw_filtered", "mapped": True},
            ]
        receipt = {"schema": "kargus.d05.live-trial.v1", "status": "PASS_D05_M1_SCENARIO",
                   "recipe": recipe, "run_id": "run-a", "boot_id": expected["guest"]["host_boot_uuid"],
                   "error": None,
                   "preflight": {"process": witness, "release_boottime_ns": 1},
                   "marker_before": {"sha256": "a" * 64},
                   "marker_after": {"sha256": "a" * 64},
                   "bystander": {"kept_live": True},
                   "terminal_cgroup": {"processes": [], "nested_cgroups": [],
                                        "cgroup_absent": True},
                   "sink": {"address": "127.0.0.1", "port": 23456,
                            "errors": [],
                            "messages": [{"pid": peer_pid, "ppid": peer_ppid,
                                          "process_witness": peer_witness}]},
                   "workload": workload}
        if recipe == "incident":
            (root / "expected.json").write_text(json.dumps(expected))
            receipt["preflight"]["process"] = witness
        (root / "trial.json").write_text(json.dumps(receipt))
        (root / "public.key").write_bytes(self.public)
        (root / "observer.stderr").write_text(stderr or self.loss_ledger(len(events)))

    def loss_ledger(self, count=4):
        return f"""=== Loss Accounting Ledger ===
  Total Events Processed: {count}
  Kernel Received: {count}
  Kernel Drops: 0
  Broker Queue Drops: 0
  Total Telemetry Loss: 0
  Broker Validated: {count}
  Broker Rejected: 0
  Dedup Duplicates: 0
  Egress Sent: {count}
  Egress Drops: 0
  Egress Abandoned: 0
  Egress Rejected: 0
  Egress Unknown: 0
  Diagnostic Output Drops: 0
  Broker Accounting Closed: true
  Local Egress Accounting Closed: true
"""

    def test_only_witnessed_init_zero_birth_is_counted_as_ambient_rejection(self):
        init = {"pid": 1, "parent_pid": 0, "start_ticks": 0, "clock_tick_hz": 100,
                "cgroup_id": 28, "mount_namespace": 4026531841, "uid": 0, "gid": 0}
        line = ("[REJECT INV-E07] Observation validation failed: "
                "ERR_ZERO_PIDFD_BIRTH: pidfd_birth_nsec must be positive (got 0); "
                "raw_event_type=3 source_pid=1 raw_ppid=0 raw_birth_ns=0 "
                "cgroup_id=28 mount_ns_id=4026531841 uid=0 gid=0 event_id=ev-99-1\n")
        ledger = self.loss_ledger().replace("Kernel Received: 4", "Kernel Received: 5").replace("Broker Rejected: 0", "Broker Rejected: 1")
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            expected = self.expected(); expected["ambient_init"] = init
            self.write_bundle(bundle, self.sample_events(), stderr=line+ledger, expected_override=expected)
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["loss_ledger"]["ambient_init_rejections"], 1)
            for bad_line in [line.replace("source_pid=1 ", "source_pid=101 "),
                             line.replace("cgroup_id=28 ", "cgroup_id=77 "),
                             line.replace("raw_birth_ns=0 ", "raw_birth_ns=1 "),
                             line.replace("ERR_ZERO_PIDFD_BIRTH", "ERR_OTHER"), "", line+line]:
                (bundle/"observer.stderr").write_text(bad_line+ledger)
                with self.assertRaises(d06.D06Error): d06.reconcile_bundle(bundle, root=ROOT)
            (bundle/"observer.stderr").write_text(line+ledger)
            expected["ambient_init"]["start_ticks"] = 1
            (bundle/"expected.json").write_text(json.dumps(expected))
            with self.assertRaises(d06.D06Error): d06.reconcile_bundle(bundle, root=ROOT)

    def test_witnessed_pid2_lifecycle_zero_birth_is_counted_and_mismatches_refuse(self):
        witness = {"pid": 2, "parent_pid": 0, "start_ticks": 0, "clock_tick_hz": 100,
                   "cgroup_id": 1, "mount_namespace": 4026531841, "uid": 0, "gid": 0}
        line = ("[REJECT INV-E07] Observation validation failed: "
                "ERR_ZERO_PIDFD_BIRTH: pidfd_birth_nsec must be positive (got 0); "
                "raw_event_type=4 source_pid=2 raw_ppid=0 raw_birth_ns=0 "
                "cgroup_id=1 mount_ns_id=4026531841 uid=0 gid=0 "
                "event_id=ev-99-2 normalized_lifecycle_child_pid=200 "
                "normalized_lifecycle_child_birth_ns=20\n")
        ledger = (self.loss_ledger().replace("Kernel Received: 4", "Kernel Received: 5")
                  .replace("Broker Rejected: 0", "Broker Rejected: 1"))
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp)
            expected = self.expected()
            expected["ambient_bootstrap"] = [witness]
            self.write_bundle(bundle, self.sample_events(), stderr=line + ledger,
                              expected_override=expected)
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["loss_ledger"]["ambient_bootstrap_rejections"], 1)
            self.assertEqual(result["loss_ledger"]["ambient_init_rejections"], 0)

        bad_lines = (
            line.replace("raw_ppid=0", "raw_ppid=1"),
            line.replace("mount_ns_id=4026531841", "mount_ns_id=4026531842"),
            line.replace("uid=0", "uid=1"),
            line.replace("gid=0", "gid=1"),
            line.replace("raw_event_type=4", "raw_event_type=6"),
            line.replace("event_id=ev-99-2", "event_id=ev-99-1"),
        )
        for bad_line in bad_lines:
            with self.subTest(rejection=bad_line), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp)
                expected = self.expected()
                expected["ambient_bootstrap"] = [witness]
                self.write_bundle(bundle, self.sample_events(), stderr=bad_line + ledger,
                                  expected_override=expected)
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def test_valid_other_cgroup_event_is_verified_globally_but_not_counted_in_scope(self):
        outside = self.event("ev-outside-cgroup", 3, pid=303, birth=3030000000, seq=5)
        outside.file.anchor.cgroup_uuid = "88"
        events = self.sample_events() + [outside]
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, events)
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["producer_records"], 5)
            self.assertEqual(result["receiver_receipts"], 5)
            self.assertEqual(result["time_coordinates_verified"], 5)
            self.assertEqual(result["scenario_eligible_events"], 4)
            self.assertEqual(result["scoped_modalities"]["file"], 1)

    def test_other_cgroup_receipt_or_signed_bytes_tampering_still_refuses(self):
        for tamper in ("receipt", "signed-bytes"):
            with self.subTest(tamper=tamper), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                outside = self.event("ev-outside-cgroup", 3, pid=303,
                                     birth=3030000000, seq=5)
                outside.file.anchor.cgroup_uuid = "88"

                def mutate(lines, receipts):
                    if tamper == "receipt":
                        fields = receipts[-1].split()
                        digest_index = next(i for i, field in enumerate(fields)
                                             if field.startswith("body_blake3="))
                        fields[digest_index] = "body_blake3=" + "0" * 64
                        receipts[-1] = " ".join(fields)
                    else:
                        record = json.loads(lines[-1])
                        payload = bytearray(base64.b64decode(record["payload"]))
                        payload[-1] ^= 1
                        record["payload"] = base64.b64encode(payload).decode()
                        lines[-1] = json.dumps(record)
                    return lines, receipts

                self.write_bundle(bundle, self.sample_events() + [outside], mutate=mutate)
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def sample_events(self):
        return [self.event("ev-exec", 1, seq=1),
                self.event("ev-file", 3, seq=2),
                self.event("ev-connect", 2, seq=3),
                self.event("ev-exit", 4, seq=4)]

    def test_portable_blake3_matches_known_vectors(self):
        self.assertEqual(d06.blake3(b"").hex(),
                         "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        self.assertEqual(d06.blake3(b"abc").hex(),
                         "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")

    def test_reconciles_signed_all_modalities_and_independent_witness(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, self.sample_events())
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["outcome"], "CAPTURE_RECONCILED")
            self.assertEqual(result["producer_records"], 4)
            self.assertEqual(result["receiver_receipts"], 4)
            self.assertEqual(result["scoped_modalities"],
                             {"exec": 1, "file": 1, "connect": 1, "lifecycle": 1, "mmap": 0})

    def test_exact_target_count_rejects_duplicate_but_default_remains_minimum(self):
        events = self.sample_events() + [self.event("ev-exec-repeat", 1, seq=5)]
        for exact, should_reject in ((False, False), (True, True)):
            with self.subTest(exact=exact), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                expected = self.expected()
                expected["expected_events"][0]["exact"] = exact
                self.write_bundle(bundle, events, expected_override=expected)
                if should_reject:
                    with self.assertRaises(d06.D06Error):
                        d06.reconcile_bundle(bundle, root=ROOT)
                else:
                    result = d06.reconcile_bundle(bundle, root=ROOT)
                    self.assertEqual(result["scoped_modalities"]["exec"], 2)

    def test_reconciles_incident_fork_child_exit_and_child_witness(self):
        child_birth = 1240000000
        events = [self.event("parent-exec", 1, seq=1),
                  self.event("child-exec", 1, pid=102, birth=child_birth, seq=2),
                  self.event("fork", 4, lifecycle_subtype=1,
                             child={"pid": 102, "birth": child_birth}, seq=3),
                  self.event("child-exit", 4, pid=102, birth=child_birth, seq=4),
                  self.event("parent-exit", 4, seq=5),
                  self.event("child-file", 3, pid=102, birth=child_birth, seq=6),
                  self.event("child-connect", 2, pid=102, birth=child_birth, seq=7)]
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, events, recipe="incident")
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["scoped_modalities"]["lifecycle"], 3)
            self.assertEqual(result["process_witnesses"], ["child", "parent"])

    def test_reconciles_coverage_mmap_controls(self):
        events = [self.event("exec", 1, seq=1),
                  self.event("file", 3, seq=2),
                  self.event("connect", 2, seq=3),
                  self.event("exit", 4, seq=4)]
        for index, case in enumerate(("file_rx", "anon_rx", "anon_rwx"), 5):
            events.append(self.event(f"mmap-{case}", 5, seq=index, mmap_case=case))
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, events, recipe="coverage")
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["scoped_modalities"]["mmap"], 3)

    def test_signature_tamper_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            def mutate(lines, receipts):
                record = json.loads(lines[0])
                sig = bytearray(base64.b64decode(record["signatures"][0]["sig"]))
                sig[0] ^= 1
                record["signatures"][0]["sig"] = base64.b64encode(sig).decode()
                lines[0] = json.dumps(record)
                return lines, receipts
            self.write_bundle(bundle, self.sample_events(), mutate)
            with self.assertRaises(d06.D06Error):
                d06.reconcile_bundle(bundle, root=ROOT)

    def test_unenrolled_public_key_id_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, self.sample_events())
            expected_path = bundle / "expected.json"
            expected = json.loads(expected_path.read_text())
            expected["signer_key_id"] = "0" * 32
            expected_path.write_text(json.dumps(expected))
            with self.assertRaises(d06.D06Error):
                d06.reconcile_bundle(bundle, root=ROOT)

    def test_missing_signature_and_signed_truncated_protobuf_are_rejected(self):
        for case in ("missing-signature", "truncated-protobuf"):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                def mutate(lines, receipts):
                    record = json.loads(lines[0])
                    if case == "missing-signature":
                        record["signatures"] = []
                    else:
                        payload = b"\x0a\x80"
                        signature = self.private.sign(d06.dsse_pae(d06.PAYLOAD_TYPE.encode(), payload))
                        record["payload"] = base64.b64encode(payload).decode()
                        record["signatures"][0]["sig"] = base64.b64encode(signature).decode()
                    lines[0] = json.dumps(record)
                    return lines, receipts
                self.write_bundle(bundle, self.sample_events(), mutate)
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def test_birth_time_is_compared_at_proc_clock_tick_resolution(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            events = self.sample_events()
            for event in events:
                getattr(event, event.WhichOneof("payload")).anchor.pidfd_birth_nsec = 1234567890
            self.write_bundle(bundle, events)
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["outcome"], "CAPTURE_RECONCILED")

    def test_wrong_receipt_digest_or_byte_count_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            def mutate(lines, receipts):
                receipts[0] = receipts[0].replace("frame_bytes=", "frame_bytes=1")
                return lines, receipts
            self.write_bundle(bundle, self.sample_events(), mutate)
            with self.assertRaises(d06.D06Error):
                d06.reconcile_bundle(bundle, root=ROOT)

    def test_unmatched_or_duplicate_receiver_receipt_is_rejected(self):
        for duplicate in (False, True):
            with self.subTest(duplicate=duplicate), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                def mutate(lines, receipts):
                    receipts.append(receipts[0] if duplicate else
                                    receipts[0].replace("ev-exec", "ev-unknown"))
                    return lines, receipts
                self.write_bundle(bundle, self.sample_events(), mutate)
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def test_anchor_or_tick_quantization_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            events = self.sample_events()
            events[0].exec.anchor.pidfd_birth_nsec = 1240000000
            self.write_bundle(bundle, events)
            with self.assertRaises(d06.D06Error):
                d06.reconcile_bundle(bundle, root=ROOT)

    def test_incomplete_or_nonzero_loss_ledger_is_rejected(self):
        for ledger in ("Kernel Received: 4\n", self.loss_ledger().replace("Kernel Drops: 0", "Kernel Drops: UNKNOWN (observed minimum 1)")):
            with self.subTest(ledger=ledger[:24]), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                self.write_bundle(bundle, self.sample_events(), stderr=ledger)
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def test_diagnostic_drop_and_total_processed_mismatch_are_rejected(self):
        for ledger in (self.loss_ledger().replace("Diagnostic Output Drops: 0", "Diagnostic Output Drops: 1"),
                       self.loss_ledger().replace("Total Events Processed: 4", "Total Events Processed: 3")):
            with self.subTest(ledger=ledger.splitlines()[1]), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                self.write_bundle(bundle, self.sample_events(), stderr=ledger)
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def test_gate_release_excludes_setup_from_scenario_but_keeps_global_receipt(self):
        setup = self.event("setup-exec", 1, pid=999, birth=9990000000, seq=1)
        events = [setup, self.event("ev-exec", 1, seq=2),
                  self.event("ev-file", 3, seq=3), self.event("ev-connect", 2, seq=4),
                  self.event("ev-exit", 4, seq=5)]
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, events)
            receipt_path = bundle / "trial.json"
            receipt = json.loads(receipt_path.read_text())
            receipt["preflight"]["release_boottime_ns"] = 1002
            receipt_path.write_text(json.dumps(receipt))
            result = d06.reconcile_bundle(bundle, root=ROOT)
            self.assertEqual(result["producer_records"], 5)
            self.assertEqual(result["setup_excluded_cgroup_events"], 1)
            self.assertEqual(result["scenario_eligible_events"], 4)
            self.assertEqual(result["scoped_modalities"]["exec"], 1)

    def test_missing_or_invalid_gate_release_bound_is_rejected(self):
        for release in (None, 0, -1, True, "1001"):
            with self.subTest(release=release), tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "bundle"
                self.write_bundle(bundle, self.sample_events())
                receipt_path = bundle / "trial.json"
                receipt = json.loads(receipt_path.read_text())
                if release is None:
                    del receipt["preflight"]["release_boottime_ns"]
                else:
                    receipt["preflight"]["release_boottime_ns"] = release
                receipt_path.write_text(json.dumps(receipt))
                with self.assertRaises(d06.D06Error):
                    d06.reconcile_bundle(bundle, root=ROOT)

    def test_zero_count_assertion_requires_absence(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            events = self.sample_events() + [
                self.event("unexpected-anon-rw", 5, seq=5, mmap_case="anon_rw_filtered")]
            self.write_bundle(bundle, events, recipe="coverage")
            with self.assertRaises(d06.D06Error):
                d06.reconcile_bundle(bundle, root=ROOT)

    def test_changed_marker_is_reported_as_failure(self):
        with tempfile.TemporaryDirectory() as temp:
            bundle = Path(temp) / "bundle"
            self.write_bundle(bundle, self.sample_events())
            receipt_path = bundle / "trial.json"
            receipt = json.loads(receipt_path.read_text())
            receipt["marker_after"]["sha256"] = "b" * 64
            receipt_path.write_text(json.dumps(receipt))
            with self.assertRaises(d06.D06Error):
                d06.reconcile_bundle(bundle, root=ROOT)


if __name__ == "__main__":
    unittest.main()
